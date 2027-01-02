/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2025 QuestDB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

//! Frozen Seam 2 and Seam 3 traits and handles for coordinator discovery and data-plane dialing.

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::types::{
    Cursor, DEFAULT_DISCOVERY_LOOKUP_TIMEOUT, DiscoveryOutcome, DiscoverySnapshot,
    ObservedScopePins, ParsedQwpOrigin, TlsPeerName,
};
use crate::error::{Error, Result};
use std::fmt::{Debug, Formatter};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const WATCH_DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(250);
const WATCH_JOIN_POLL_STEP: Duration = Duration::from_millis(2);
const WATCH_JOIN_INITIAL_STEP: Duration = Duration::from_micros(500);
const WATCH_JOIN_FAST_YIELDS: usize = 16;

/// Asynchronous notification emitted by a coordinator discovery watch stream.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) enum WatchNotification {
    Snapshot(Arc<DiscoverySnapshot>),
    /// Non-fork discovery `ProtocolError` surfaced on watch disconnect before voter rotation.
    NonForkProtocolError(Error),
    /// Permanent Raft history fork; watch has stopped.
    RaftFork(Error),
    /// Watch disconnected or resnapshotting (`connected = false`) vs live (`connected = true`).
    ConnectivityChanged {
        connected: bool,
        resnapshotting: bool,
    },
    /// Shared hub closed; in-process fan-out subscribers should abort active dials and stop.
    Shutdown,
}

/// Callback sink receiving [`WatchNotification`] updates from a discovery watch.
#[allow(dead_code)]
pub(crate) trait WatchListener: Send + Sync + 'static {
    fn on_notification(&self, event: WatchNotification);
}

/// Owning handle for an active background watch thread or in-process fan-out subscription.
///
/// [`Drop`] trips cancellation and joins for at most 250 ms, detaching on timeout and never
/// panicking.
pub(crate) struct WatchHandle {
    stop: LookupAbortHandle,
    join: Mutex<Option<JoinHandle<()>>>,
    unregister: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Debug for WatchHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchHandle")
            .field("aborted", &self.stop.is_aborted())
            .finish()
    }
}

impl WatchHandle {
    /// Builds a watch handle from its cancellation handle and optional background thread handle.
    #[allow(dead_code)]
    pub(crate) fn from_parts(stop: LookupAbortHandle, join: Option<JoinHandle<()>>) -> Self {
        Self {
            stop,
            join: Mutex::new(join),
            unregister: Mutex::new(None),
        }
    }

    /// Builds an in-process fan-out watch handle whose unregister closure runs on stop/drop.
    #[allow(dead_code)]
    pub(crate) fn from_unregister(
        stop: LookupAbortHandle,
        unregister: Box<dyn FnOnce() + Send>,
    ) -> Self {
        Self {
            stop,
            join: Mutex::new(None),
            unregister: Mutex::new(Some(unregister)),
        }
    }

    /// Inert handle returned when a delayed watch (`attach_delay > 0`) degrades cleanly on OS
    /// thread-creation exhaustion (`EAGAIN`).
    #[allow(dead_code)]
    pub(crate) fn noop() -> Self {
        Self {
            stop: LookupAbortHandle::new(),
            join: Mutex::new(None),
            unregister: Mutex::new(None),
        }
    }

    /// Trips cancellation, invokes any fan-out unregister hook, and joins the watch thread within
    /// `max_wait` (detaching on timeout, never panicking).
    pub(crate) fn stop_and_join(&mut self, max_wait: Duration) {
        self.stop.abort();

        let unregister = self
            .unregister
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(cb) = unregister {
            cb();
        }

        let join_handle = self
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(handle) = join_handle else {
            return;
        };

        if handle.is_finished() {
            let _ = handle.join();
            return;
        }
        if max_wait.is_zero() {
            drop(handle);
            return;
        }

        let deadline = Instant::now() + max_wait;
        // Fast path for threads that wake immediately (e.g. cancelled delayed watches joining in < 1 ms).
        for _ in 0..WATCH_JOIN_FAST_YIELDS {
            if handle.is_finished() {
                let _ = handle.join();
                return;
            }
            if Instant::now() >= deadline {
                drop(handle);
                return;
            }
            thread::yield_now();
        }

        let mut step = WATCH_JOIN_INITIAL_STEP;
        loop {
            if handle.is_finished() {
                let _ = handle.join();
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                // Bounded wait expired; detach cleanly without panicking.
                drop(handle);
                return;
            }
            let rem = deadline.saturating_duration_since(now);
            thread::sleep(rem.min(step));
            step = (step * 2).min(WATCH_JOIN_POLL_STEP);
        }
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        self.stop_and_join(WATCH_DROP_JOIN_TIMEOUT);
    }
}

/// Object-safe coordinator discovery client seam consumed by readers, hubs, and managed writers.
#[allow(dead_code)]
pub(crate) trait DiscoveryClient: Send + Sync + 'static {
    /// Fresh linearizable lookup bounded by `timeout` (clamped to `lookup_timeout = 5,000 ms`)
    /// and `abort`. Never returns a cached snapshot.
    fn lookup_fresh(&self, timeout: Duration, abort: &LookupAbortHandle) -> DiscoveryOutcome;

    /// Non-blocking asynchronous watch. Validates local config (`ConfigError`) and closed client
    /// (`Cancelled`) eagerly before spawning.
    fn watch(
        &self,
        after_cursor: Option<Cursor>,
        attach_delay: Duration,
        listener: Arc<dyn WatchListener>,
        parent_stop: Option<LookupAbortHandle>,
    ) -> Result<WatchHandle>;

    /// Returns the currently observed immutable cluster pins for diagnostics and tests.
    fn pinned_scope(&self) -> ObservedScopePins;

    /// Per-call lookup timeout ceiling enforced by this client.
    fn lookup_timeout(&self) -> Duration {
        DEFAULT_DISCOVERY_LOOKUP_TIMEOUT
    }

    /// Returns the latest committed topology snapshot if backed by a shared hub,
    /// or `Err(ProtocolError)` if a Raft history fork has latched.
    fn latest_snapshot(&self) -> Result<Option<Arc<DiscoverySnapshot>>> {
        Ok(None)
    }

    /// Marks the client closed and aborts in-flight work.
    fn close(&self);
}

/// Data-plane dial target derived from a discovered server or active binding.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct DialTarget<'a> {
    pub origin: &'a ParsedQwpOrigin,
    pub tls_identity: &'a TlsPeerName,
}

/// Connected TCP socket and resolved peer address returned by data-plane dialing.
#[allow(dead_code)]
pub(crate) struct DialedSocket {
    pub tcp: crate::ws::nosigpipe::NoSigpipeTcp,
    pub peer_addr: SocketAddr,
}

#[cfg(test)]
pub(crate) struct TestRendezvous {
    parties: usize,
    state: Mutex<TestRendezvousState>,
    cv: std::sync::Condvar,
}

#[cfg(test)]
struct TestRendezvousState {
    arrived: usize,
    aborted: bool,
}

#[cfg(test)]
pub(crate) struct TestRendezvousAbortGuard {
    rendezvous: Arc<TestRendezvous>,
}

#[cfg(test)]
impl Drop for TestRendezvousAbortGuard {
    fn drop(&mut self) {
        self.rendezvous.abort();
    }
}

#[cfg(test)]
impl TestRendezvous {
    pub(crate) fn new(parties: usize) -> Arc<Self> {
        assert!(parties > 0, "TestRendezvous requires at least 1 party");
        Arc::new(Self {
            parties,
            state: Mutex::new(TestRendezvousState {
                arrived: 0,
                aborted: false,
            }),
            cv: std::sync::Condvar::new(),
        })
    }

    pub(crate) fn abort_guard(self: &Arc<Self>) -> TestRendezvousAbortGuard {
        TestRendezvousAbortGuard {
            rendezvous: Arc::clone(self),
        }
    }

    pub(crate) fn abort(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.arrived < self.parties {
            state.aborted = true;
            self.cv.notify_all();
        }
    }

    pub(crate) fn wait(&self) {
        self.wait_timeout(Duration::from_secs(10));
    }

    pub(crate) fn wait_timeout(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.aborted {
            panic!("TestRendezvous aborted by peer");
        }
        state.arrived += 1;
        if state.arrived >= self.parties {
            self.cv.notify_all();
            return;
        }
        while state.arrived < self.parties && !state.aborted {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                state.aborted = true;
                self.cv.notify_all();
                panic!(
                    "TestRendezvous timed out after {:?} ({}/{} arrived)",
                    timeout, state.arrived, self.parties
                );
            }
            let (next, _) = self
                .cv
                .wait_timeout(state, rem)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        if state.aborted && state.arrived < self.parties {
            panic!(
                "TestRendezvous aborted by peer ({}/{} arrived)",
                state.arrived, self.parties
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockClient;

    impl DiscoveryClient for MockClient {
        fn lookup_fresh(&self, _timeout: Duration, _abort: &LookupAbortHandle) -> DiscoveryOutcome {
            DiscoveryOutcome::Unavailable {
                reason: crate::discovery::types::ReasonCode::AuthorityUnavailable,
                quorum_unavailable: true,
                detail: "mock".to_string(),
            }
        }

        fn watch(
            &self,
            _after_cursor: Option<Cursor>,
            _attach_delay: Duration,
            _listener: Arc<dyn WatchListener>,
            _parent_stop: Option<LookupAbortHandle>,
        ) -> Result<WatchHandle> {
            Ok(WatchHandle::noop())
        }

        fn pinned_scope(&self) -> ObservedScopePins {
            ObservedScopePins::default()
        }

        fn close(&self) {}
    }

    #[test]
    fn discovery_client_trait_is_object_safe() {
        let client: Arc<dyn DiscoveryClient> = Arc::new(MockClient);
        let abort = LookupAbortHandle::new();
        assert!(matches!(
            client.lookup_fresh(Duration::from_secs(1), &abort),
            DiscoveryOutcome::Unavailable {
                quorum_unavailable: true,
                ..
            }
        ));
        assert_eq!(client.pinned_scope(), ObservedScopePins::default());
        client.close();
    }

    #[test]
    fn watch_handle_noop_and_unregister_are_idempotent() {
        let mut noop = WatchHandle::noop();
        noop.stop_and_join(Duration::from_millis(50));
        noop.stop_and_join(Duration::from_millis(50));

        let unregistered = Arc::new(AtomicUsize::new(0));
        let u2 = Arc::clone(&unregistered);
        let stop = LookupAbortHandle::new();
        let mut fanout = WatchHandle::from_unregister(
            stop.clone(),
            Box::new(move || {
                u2.fetch_add(1, Ordering::SeqCst);
            }),
        );
        fanout.stop_and_join(Duration::from_millis(50));
        fanout.stop_and_join(Duration::from_millis(50));
        drop(fanout);

        assert!(stop.is_aborted());
        assert_eq!(unregistered.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn watch_handle_stop_and_join_wakes_and_joins_promptly() {
        let stop = LookupAbortHandle::new();
        let exited = Arc::new(AtomicBool::new(false));

        let worker_stop = stop.clone();
        let worker_exited = Arc::clone(&exited);
        let join = thread::spawn(move || {
            let aborted = worker_stop.sleep_until(Instant::now() + Duration::from_secs(10));
            assert!(aborted);
            worker_exited.store(true, Ordering::SeqCst);
        });

        let stop_observer = stop.clone();
        let mut handle = WatchHandle::from_parts(stop, Some(join));
        stop_observer.wait_until_sleeping(Duration::from_secs(2));

        let start = Instant::now();
        handle.stop_and_join(Duration::from_secs(2));
        assert!(exited.load(Ordering::SeqCst));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "expected prompt stop_and_join wakeup, got {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn watch_handle_drop_bounds_wait_and_swallows_worker_panic() {
        struct ReleaseGuard(Arc<(Mutex<bool>, std::sync::Condvar)>);

        impl Drop for ReleaseGuard {
            fn drop(&mut self) {
                let (lock, cv) = &*self.0;
                *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
                cv.notify_all();
            }
        }

        // Worker thread that panics after abort must not panic Drop.
        let stop_panic = LookupAbortHandle::new();
        let s2 = stop_panic.clone();
        let panic_join = thread::spawn(move || {
            s2.sleep_until(Instant::now() + Duration::from_secs(5));
            panic!("intentional watch thread panic");
        });
        let stop_panic_observer = stop_panic.clone();
        let panic_handle = WatchHandle::from_parts(stop_panic, Some(panic_join));
        stop_panic_observer.wait_until_sleeping(Duration::from_secs(2));
        drop(panic_handle);

        // Wedged worker thread must detach after bounded max_wait (~250 ms on Drop).
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let _release_guard = ReleaseGuard(Arc::clone(&release));
        let release_worker = Arc::clone(&release);
        let barrier = TestRendezvous::new(2);
        let _barrier_guard = barrier.abort_guard();
        let b2 = Arc::clone(&barrier);
        let wedged_join = thread::spawn(move || {
            let _worker_guard = b2.abort_guard();
            b2.wait();
            let (lock, cv) = &*release_worker;
            let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !*done {
                done = cv.wait(done).unwrap_or_else(|p| p.into_inner());
            }
        });

        let handle = WatchHandle::from_parts(LookupAbortHandle::new(), Some(wedged_join));
        barrier.wait();
        let drop_start = Instant::now();
        drop(handle);
        let elapsed = drop_start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(2),
            "expected ~250 ms bounded Drop wait, got {elapsed:?}"
        );
    }

    #[test]
    fn test_rendezvous_abort_guard_does_not_mark_aborted_after_completion() {
        let rendezvous = TestRendezvous::new(2);
        {
            let _guard = rendezvous.abort_guard();
            let peer = Arc::clone(&rendezvous);
            let join = thread::spawn(move || {
                let _peer_guard = peer.abort_guard();
                peer.wait();
            });
            rendezvous.wait();
            join.join().unwrap();
        }
        let state = rendezvous.state.lock().unwrap();
        assert_eq!(state.arrived, 2);
        assert!(
            !state.aborted,
            "dropping abort guards after completion must not flip aborted"
        );
    }
}
