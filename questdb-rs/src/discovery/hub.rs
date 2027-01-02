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

//! Pool-scoped shared coordinator discovery hub.
//!
//! Owns a single discovery client and at most one coordinator watch stream per pool,
//! exposing an in-process fan-out [`DiscoveryClient`] view (`shared_client()`), a
//! single-flight read refresh (`refresh_for_read()`), quorum-confirmed staleness
//! tracking, permanent Raft history-fork latching, and bounded teardown (`close()`).

// Partial Cargo feature subsets (such as sender-only builds without egress) leave some
// hub helpers unused; keep full `dead_code` checks active under `#[cfg(test)]`.
#![cfg_attr(not(test), allow(dead_code))]

use crate::discovery::abort::{AbortWaitOutcome, LookupAbortHandle, WakeRegistration};
use crate::discovery::seam::{DiscoveryClient, WatchHandle, WatchListener, WatchNotification};
use crate::discovery::tls::TlsRootsReloader;
use crate::discovery::types::{
    Cursor, DiscoveryOutcome, DiscoverySnapshot, ObservedScopePins, ReasonCode,
    validate_cursor_progression, validate_historical_prefix,
};
use crate::error::{Error, ErrorCode, Result};
use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

const MAX_HUB_CLOSE_JOIN_TIMEOUT: Duration = Duration::from_millis(1_000);
const HUB_DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(250);
const FORK_WATCH_STOP_TIMEOUT: Duration = Duration::from_millis(250);
const FALLBACK_FAR_FUTURE_SECS: u64 = 86_400 * 365;
/// Matches the minimum multi-voter discovery lookup retry backoff (`LOOKUP_BACKOFF_MIN_MS`).
const MIN_DISCOVERY_RETRY_BACKOFF: Duration = Duration::from_millis(50);

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn cancelled_err(msg: &str) -> Error {
    Error::new(ErrorCode::Cancelled, msg)
}

fn raft_fork_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_raft_history_fork()
}

fn deadline_from_timeout(now: Instant, timeout: Duration) -> Instant {
    now.checked_add(timeout)
        .or_else(|| now.checked_add(Duration::from_secs(FALLBACK_FAR_FUTURE_SECS)))
        .unwrap_or(now)
}

/// Links `root` and `extra` into a fresh child handle that aborts if either parent aborts,
/// without tripping either parent when the child aborts.
fn link_abort_handles(
    root: &LookupAbortHandle,
    extra: &LookupAbortHandle,
) -> (LookupAbortHandle, WakeRegistration) {
    let child = root.child();
    let child_for_cb = child.clone();
    let reg = extra.register_wake_callback(Arc::new(move || {
        child_for_cb.abort();
    }));
    if extra.is_aborted() {
        child.abort();
    }
    (child, reg)
}

struct ReadRefreshFlightOutcome {
    outcome: DiscoveryOutcome,
    /// Executed lookup budget when the leader ran with a budget shorter than
    /// `client.lookup_timeout()` and returned `DiscoveryOutcome::Unavailable`.
    /// Followers whose remaining budget is at least twice this duration elect
    /// a new leader instead of inheriting the truncated failure; staggered
    /// equal-or-shorter-budget followers coalesce and reuse `outcome` directly.
    short_budget_leader_budget: Option<Duration>,
}

struct ReadRefreshFlight {
    id: u64,
    waiters: usize,
    /// `OnceLock` holds the completed outcome for this specific flight id so a later flight
    /// can never overwrite an earlier flight's result before sleeping followers wake up.
    /// Inner `None` means the leader was individually cancelled, unwound, or exited before
    /// issuing a lookup; followers retry on their remaining budget.
    outcome: Arc<OnceLock<Option<ReadRefreshFlightOutcome>>>,
}

struct SubscriberEntry {
    listener: Arc<dyn WatchListener>,
    stop: LookupAbortHandle,
}

struct WatchSlot {
    handle: Option<WatchHandle>,
    joining: bool,
}

struct WatchJoinGuard<'a> {
    watch: &'a Mutex<WatchSlot>,
    watch_cv: &'a Condvar,
}

impl Drop for WatchJoinGuard<'_> {
    fn drop(&mut self) {
        {
            let mut slot = lock_unpoisoned(self.watch);
            slot.joining = false;
        }
        self.watch_cv.notify_all();
    }
}

struct HubState {
    latest: Option<Arc<DiscoverySnapshot>>,
    last_quorum_confirmed_at: Option<Instant>,
    watch_connected: bool,
    watch_resnapshotting: bool,
    latched_fork: Option<Error>,
    shutdown: bool,
    next_sub_id: u64,
    subscribers: HashMap<u64, SubscriberEntry>,
    read_refresh: Option<ReadRefreshFlight>,
    next_refresh_id: u64,
}

impl HubState {
    fn new() -> Self {
        Self {
            latest: None,
            last_quorum_confirmed_at: None,
            watch_connected: false,
            watch_resnapshotting: false,
            latched_fork: None,
            shutdown: false,
            next_sub_id: 1,
            subscribers: HashMap::new(),
            read_refresh: None,
            next_refresh_id: 1,
        }
    }

    fn snapshot_active_subscribers(&mut self) -> Vec<(Arc<dyn WatchListener>, LookupAbortHandle)> {
        self.subscribers.retain(|_, entry| !entry.stop.is_aborted());
        self.subscribers
            .values()
            .map(|entry| (Arc::clone(&entry.listener), entry.stop.clone()))
            .collect()
    }
}

/// Pool-scoped discovery multiplexer sharing one coordinator watch stream and one
/// data-plane CA roots reloader across pooled readers and writers.
pub(crate) struct SharedDiscoveryHub {
    client: Arc<dyn DiscoveryClient>,
    data_plane_roots: Arc<TlsRootsReloader>,
    stale_after: Duration,
    /// Tripped permanently on [`Self::close`]; cascades to `active_abort`.
    hub_abort: LookupAbortHandle,
    /// Child of `hub_abort` tripped on permanent Raft fork (and cascaded on `close`),
    /// stopping the watch stream and waking in-flight hub lookups promptly.
    active_abort: LookupAbortHandle,
    watch: Mutex<WatchSlot>,
    watch_cv: Condvar,
    /// Serializes snapshot fan-out deliveries across watch and lookup paths outside `state`,
    /// holding the highest cursor index already delivered so listeners never observe
    /// out-of-order snapshots. Lock ordering: strictly `snapshot_delivery_lock` -> `state`.
    snapshot_delivery_lock: Mutex<u64>,
    state: Mutex<HubState>,
    refresh_cv: Arc<Condvar>,
    #[cfg(test)]
    parked_refresh_followers: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    watch_join_waiters: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    fork_watch_stop_timeout: Mutex<Option<Duration>>,
}

impl Debug for SharedDiscoveryHub {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let state = lock_unpoisoned(&self.state);
        f.debug_struct("SharedDiscoveryHub")
            .field("stale_after", &self.stale_after)
            .field("shutdown", &state.shutdown)
            .field("watch_connected", &state.watch_connected)
            .field("watch_resnapshotting", &state.watch_resnapshotting)
            .field("has_latest", &state.latest.is_some())
            .field("has_latched_fork", &state.latched_fork.is_some())
            .field("subscriber_count", &state.subscribers.len())
            .finish()
    }
}

impl Drop for SharedDiscoveryHub {
    fn drop(&mut self) {
        self.close(HUB_DROP_JOIN_TIMEOUT);
    }
}

impl SharedDiscoveryHub {
    /// Creates a shared discovery hub and starts its single underlying watch stream.
    ///
    /// Fails closed with `ConfigError` if `stale_after` is zero, or propagates any eager
    /// watch-start error from `client.watch(...)` (such as `ConfigError`, `Cancelled`, or
    /// `SocketError` on OS thread-creation exhaustion).
    pub(crate) fn new(
        client: Arc<dyn DiscoveryClient>,
        data_plane_roots: Arc<TlsRootsReloader>,
        stale_after: Duration,
    ) -> Result<Arc<Self>> {
        if stale_after.is_zero() {
            return Err(Error::new(
                ErrorCode::ConfigError,
                "discovery stale_after must be greater than zero",
            ));
        }

        let hub_abort = LookupAbortHandle::new();
        let active_abort = hub_abort.child();
        let hub = Arc::new(Self {
            client,
            data_plane_roots,
            stale_after,
            hub_abort,
            active_abort,
            watch: Mutex::new(WatchSlot {
                handle: None,
                joining: false,
            }),
            watch_cv: Condvar::new(),
            snapshot_delivery_lock: Mutex::new(0),
            state: Mutex::new(HubState::new()),
            refresh_cv: Arc::new(Condvar::new()),
            #[cfg(test)]
            parked_refresh_followers: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            watch_join_waiters: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fork_watch_stop_timeout: Mutex::new(None),
        });

        let listener: Arc<dyn WatchListener> = Arc::new(HubWatchListener {
            hub: Arc::downgrade(&hub),
        });
        let handle = hub.client.watch(
            None,
            Duration::ZERO,
            listener,
            Some(hub.active_abort.clone()),
        )?;

        {
            let mut watch_guard = lock_unpoisoned(&hub.watch);
            watch_guard.handle = Some(handle);
        }

        // Re-check after installing the handle in case a fast synchronous Raft fork or close
        // ran before `hub.watch` was populated.
        let should_stop = {
            let state = lock_unpoisoned(&hub.state);
            state.shutdown || state.latched_fork.is_some()
        };
        if should_stop {
            hub.stop_watch_outside_lock(hub.fork_watch_stop_timeout());
        }

        Ok(hub)
    }

    /// Returns an in-process fan-out [`DiscoveryClient`] sharing this hub's single watch stream.
    ///
    /// - `lookup_fresh` delegates directly to the coordinator (uncoalesced, zero cached fallback)
    ///   and updates hub state monotonically on success or latches permanent Raft forks.
    /// - `watch` ignores `attach_delay` and registers an in-process subscriber, replaying `latest`
    ///   or `latched_fork` outside the hub lock. If the hub is already closed, `watch` delivers
    ///   `WatchNotification::Shutdown` outside the lock and returns `Err(Cancelled)`.
    /// - `close` is a no-op because the pool owns teardown via [`Self::close`].
    pub(crate) fn shared_client(self: &Arc<Self>) -> Arc<dyn DiscoveryClient> {
        Arc::new(SharedHubClient {
            hub: Arc::clone(self),
        })
    }

    /// Single-flight read refresh coalescing concurrent reader refreshes while bounding each
    /// waiter by its own `timeout` and `abort` handle (`< 50 ms` wakeup).
    pub(crate) fn refresh_for_read(
        &self,
        timeout: Duration,
        abort: &LookupAbortHandle,
    ) -> DiscoveryOutcome {
        let now = Instant::now();
        let deadline = deadline_from_timeout(now, timeout);
        // Link to `active_abort` (child of `hub_abort`) so both `close()` and `latch_fork()`
        // wake parked followers promptly without tripping caller's `abort`.
        let (waiter_abort, _waiter_reg) = link_abort_handles(&self.active_abort, abort);
        let mut waited_as_follower = false;

        loop {
            let leader_or_follow = {
                let mut state = lock_unpoisoned(&self.state);
                if state.shutdown {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "shared discovery hub is closed",
                    ));
                }
                if let Some(fork) = state.latched_fork.as_ref() {
                    return DiscoveryOutcome::Protocol(fork.clone());
                }
                if abort.is_aborted() {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "discovery read refresh cancelled",
                    ));
                }
                if timeout.is_zero() || Instant::now() >= deadline {
                    return DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::RequestTimeout,
                        quorum_unavailable: false,
                        detail: "discovery read refresh timed out".to_string(),
                    };
                }
                if let Some(flight) = state.read_refresh.as_mut() {
                    flight.waiters = flight.waiters.saturating_add(1);
                    Err((flight.id, Arc::clone(&flight.outcome)))
                } else {
                    let id = state.next_refresh_id;
                    state.next_refresh_id = id.wrapping_add(1);
                    let slot = Arc::new(OnceLock::new());
                    state.read_refresh = Some(ReadRefreshFlight {
                        id,
                        waiters: 1,
                        outcome: Arc::clone(&slot),
                    });
                    Ok((id, slot))
                }
            };

            match leader_or_follow {
                Ok((id, slot)) => {
                    let mut guard = RefreshLeaderGuard::new(self, id, slot);
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        guard.finish(None);
                        return DiscoveryOutcome::Unavailable {
                            reason: ReasonCode::RequestTimeout,
                            quorum_unavailable: false,
                            detail: "discovery read refresh timed out".to_string(),
                        };
                    }
                    let lookup_timeout = self.client.lookup_timeout();
                    let short_budget =
                        rem < lookup_timeout && (waited_as_follower || timeout < lookup_timeout);
                    let outcome = self.lookup_fresh_direct(rem, abort);
                    let shared = match &outcome {
                        // Do not propagate one leader's individual cancellation to un-aborted followers.
                        DiscoveryOutcome::Cancelled(_) if !self.hub_abort.is_aborted() => None,
                        // Tag short-budget Unavailable outcomes with the leader's executed budget
                        // so followers with meaningfully larger remaining budgets retry instead of
                        // inheriting an early break, while staggered equal-budget followers
                        // coalesce.
                        DiscoveryOutcome::Unavailable { .. } if short_budget => {
                            Some(ReadRefreshFlightOutcome {
                                outcome: outcome.clone(),
                                short_budget_leader_budget: Some(rem),
                            })
                        }
                        other => Some(ReadRefreshFlightOutcome {
                            outcome: other.clone(),
                            short_budget_leader_budget: None,
                        }),
                    };
                    guard.finish(shared);
                    return outcome;
                }
                Err((flight_id, slot)) => {
                    #[cfg(test)]
                    let mut predicate_calls = 0usize;
                    #[cfg(test)]
                    let mut counted_parked = false;
                    let (mut state, wait_outcome) = waiter_abort.wait_condvar_until(
                        &self.state,
                        &self.refresh_cv,
                        deadline,
                        |s| {
                            let should_wait =
                                !s.shutdown && s.latched_fork.is_none() && slot.get().is_none();
                            #[cfg(test)]
                            {
                                predicate_calls += 1;
                                // The second predicate pass runs after `register_condvar` while
                                // still holding `self.state` right before `condvar.wait_timeout`.
                                if should_wait && predicate_calls == 2 && !counted_parked {
                                    counted_parked = true;
                                    self.parked_refresh_followers
                                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                                }
                            }
                            should_wait
                        },
                    );
                    #[cfg(test)]
                    if counted_parked {
                        self.parked_refresh_followers
                            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                    }
                    if let Some(flight) = state.read_refresh.as_mut()
                        && flight.id == flight_id
                    {
                        flight.waiters = flight.waiters.saturating_sub(1);
                    }
                    if state.shutdown {
                        return DiscoveryOutcome::Cancelled(cancelled_err(
                            "shared discovery hub is closed",
                        ));
                    }
                    if let Some(fork) = state.latched_fork.as_ref() {
                        return DiscoveryOutcome::Protocol(fork.clone());
                    }
                    drop(state);

                    if let Some(shared) = slot.get() {
                        if let Some(flight_outcome) = shared {
                            let should_elect_new_leader = match (
                                flight_outcome.short_budget_leader_budget,
                                &flight_outcome.outcome,
                            ) {
                                (
                                    Some(leader_budget),
                                    DiscoveryOutcome::Unavailable {
                                        reason: ReasonCode::RequestTimeout,
                                        quorum_unavailable: false,
                                        ..
                                    },
                                ) => {
                                    let rem = deadline.saturating_duration_since(Instant::now());
                                    rem > Duration::ZERO && rem >= leader_budget.saturating_mul(2)
                                }
                                (Some(leader_budget), DiscoveryOutcome::Unavailable { .. }) => {
                                    let rem = deadline.saturating_duration_since(Instant::now());
                                    rem >= MIN_DISCOVERY_RETRY_BACKOFF
                                        && rem >= leader_budget.saturating_mul(2)
                                }
                                _ => false,
                            };
                            if !should_elect_new_leader {
                                if wait_outcome == AbortWaitOutcome::Aborted {
                                    return DiscoveryOutcome::Cancelled(cancelled_err(
                                        "discovery read refresh cancelled",
                                    ));
                                }
                                return flight_outcome.outcome.clone();
                            }
                            if abort.is_aborted() {
                                return DiscoveryOutcome::Cancelled(cancelled_err(
                                    "discovery read refresh cancelled",
                                ));
                            }
                            waited_as_follower = true;
                            continue;
                        }
                        if abort.is_aborted() {
                            return DiscoveryOutcome::Cancelled(cancelled_err(
                                "discovery read refresh cancelled",
                            ));
                        }
                        if Instant::now() >= deadline {
                            return DiscoveryOutcome::Unavailable {
                                reason: ReasonCode::RequestTimeout,
                                quorum_unavailable: false,
                                detail: "discovery read refresh timed out".to_string(),
                            };
                        }
                        // Leader exited without a shareable result (individual cancellation or
                        // unwind); loop to claim leadership on remaining budget.
                        waited_as_follower = true;
                        continue;
                    }

                    match wait_outcome {
                        AbortWaitOutcome::Aborted => {
                            return DiscoveryOutcome::Cancelled(cancelled_err(
                                "discovery read refresh cancelled",
                            ));
                        }
                        AbortWaitOutcome::TimedOut => {
                            return DiscoveryOutcome::Unavailable {
                                reason: ReasonCode::RequestTimeout,
                                quorum_unavailable: false,
                                detail: "discovery read refresh timed out".to_string(),
                            };
                        }
                        AbortWaitOutcome::Ready => {
                            waited_as_follower = true;
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Returns the latest committed snapshot, or `Err(RaftFork)` if permanently latched.
    pub(crate) fn latest_snapshot(&self) -> Result<Option<Arc<DiscoverySnapshot>>> {
        let state = lock_unpoisoned(&self.state);
        if let Some(fork) = state.latched_fork.as_ref() {
            return Err(fork.clone());
        }
        Ok(state.latest.clone())
    }

    /// Returns the active waiter count in an in-flight `refresh_for_read` call, if any.
    #[allow(dead_code)]
    pub(crate) fn read_refresh_waiters(&self) -> usize {
        lock_unpoisoned(&self.state)
            .read_refresh
            .as_ref()
            .map_or(0, |f| f.waiters)
    }

    /// Returns the highest applied topology snapshot cursor index, if any.
    #[allow(dead_code)]
    pub(crate) fn latest_snapshot_index(&self) -> Option<u64> {
        lock_unpoisoned(&self.state)
            .latest
            .as_ref()
            .map(|s| s.cursor.index.get())
    }

    fn fork_watch_stop_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            lock_unpoisoned(&self.fork_watch_stop_timeout).unwrap_or(FORK_WATCH_STOP_TIMEOUT)
        }
        #[cfg(not(test))]
        {
            FORK_WATCH_STOP_TIMEOUT
        }
    }

    /// Returns the currently observed immutable cluster pins from the underlying client.
    pub(crate) fn pinned_scope(&self) -> ObservedScopePins {
        self.client.pinned_scope()
    }

    /// Returns the pool-shared QuestDB data-plane CA roots reloader.
    pub(crate) fn data_plane_roots_reloader(&self) -> &Arc<TlsRootsReloader> {
        &self.data_plane_roots
    }

    /// Returns `true` iff the watch is disconnected or resnapshotting, or elapsed time since the
    /// last quorum-confirmed snapshot, event, or lookup reply is `>= stale_after`.
    ///
    /// Never reset by WebSocket Ping/Pong keepalives.
    pub(crate) fn is_stale(&self, now: Instant) -> bool {
        let state = lock_unpoisoned(&self.state);
        if !state.watch_connected || state.watch_resnapshotting {
            return true;
        }
        match state.last_quorum_confirmed_at {
            None => true,
            Some(confirmed_at) => now.saturating_duration_since(confirmed_at) >= self.stale_after,
        }
    }

    /// Returns the cloned Raft-fork `ProtocolError` if permanently latched.
    pub(crate) fn latched_fork(&self) -> Option<Error> {
        lock_unpoisoned(&self.state).latched_fork.clone()
    }

    /// Bounded hub teardown (`join_timeout` clamped to `<= 1,000 ms`).
    ///
    /// Atomically sets `shutdown`, drains subscribers, trips `hub_abort` (waking in-flight hub
    /// lookups and subscriber dials in `< 50 ms`), delivers [`WatchNotification::Shutdown`]
    /// strictly outside the state lock, closes the underlying client, and joins the watch thread.
    pub(crate) fn close(&self, join_timeout: Duration) {
        let bounded_timeout = join_timeout.min(MAX_HUB_CLOSE_JOIN_TIMEOUT);

        let drained_subscribers: Vec<(Arc<dyn WatchListener>, LookupAbortHandle)> = {
            let mut state = lock_unpoisoned(&self.state);
            state.shutdown = true;
            state.watch_connected = false;
            state.watch_resnapshotting = false;
            state
                .subscribers
                .drain()
                .map(|(_, entry)| (entry.listener, entry.stop))
                .collect()
        };

        self.hub_abort.abort();
        self.refresh_cv.notify_all();
        self.client.close();

        for (listener, sub_stop) in drained_subscribers {
            if !sub_stop.is_aborted() {
                listener.on_notification(WatchNotification::Shutdown);
            }
        }

        self.stop_watch_outside_lock(bounded_timeout);
    }

    fn stop_watch_outside_lock(&self, max_wait: Duration) {
        let handle = {
            let mut slot = lock_unpoisoned(&self.watch);
            if let Some(handle) = slot.handle.take() {
                slot.joining = true;
                Some(handle)
            } else {
                if slot.joining && !max_wait.is_zero() {
                    let deadline = deadline_from_timeout(Instant::now(), max_wait);
                    #[cfg(test)]
                    let mut counted_waiter = false;
                    while slot.joining {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        #[cfg(test)]
                        if !counted_waiter {
                            counted_waiter = true;
                            self.watch_join_waiters
                                .fetch_add(1, std::sync::atomic::Ordering::Release);
                        }
                        let (next_slot, _) = self
                            .watch_cv
                            .wait_timeout(slot, rem)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        slot = next_slot;
                    }
                    #[cfg(test)]
                    if counted_waiter {
                        self.watch_join_waiters
                            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                    }
                }
                None
            }
        };

        if let Some(mut handle) = handle {
            let _join_guard = WatchJoinGuard {
                watch: &self.watch,
                watch_cv: &self.watch_cv,
            };
            handle.stop_and_join(max_wait);
        }
    }

    fn lookup_fresh_direct(
        &self,
        timeout: Duration,
        abort: &LookupAbortHandle,
    ) -> DiscoveryOutcome {
        {
            let state = lock_unpoisoned(&self.state);
            if state.shutdown {
                return DiscoveryOutcome::Cancelled(cancelled_err(
                    "shared discovery hub is closed",
                ));
            }
            if let Some(fork) = state.latched_fork.as_ref() {
                return DiscoveryOutcome::Protocol(fork.clone());
            }
        }
        if abort.is_aborted() {
            return DiscoveryOutcome::Cancelled(cancelled_err("discovery lookup cancelled"));
        }

        let (linked_abort, _reg) = link_abort_handles(&self.active_abort, abort);
        let outcome = self.client.lookup_fresh(timeout, &linked_abort);
        self.apply_lookup_outcome(outcome, abort)
    }

    fn apply_lookup_outcome(
        &self,
        outcome: DiscoveryOutcome,
        caller_abort: &LookupAbortHandle,
    ) -> DiscoveryOutcome {
        match outcome {
            DiscoveryOutcome::Ok(snapshot) => {
                let now = Instant::now();
                let (advanced, fork_to_latch) = {
                    let mut state = lock_unpoisoned(&self.state);
                    if state.shutdown {
                        return DiscoveryOutcome::Cancelled(cancelled_err(
                            "shared discovery hub is closed",
                        ));
                    }
                    if let Some(fork) = state.latched_fork.as_ref() {
                        return DiscoveryOutcome::Protocol(fork.clone());
                    }
                    match apply_snapshot_update(&mut state, &snapshot, now, true) {
                        Ok(advanced) => (advanced, None),
                        Err(fork_err) => (false, Some(fork_err)),
                    }
                };
                if let Some(fork_err) = fork_to_latch {
                    self.latch_fork(fork_err.clone(), false);
                    return DiscoveryOutcome::Protocol(fork_err);
                }
                if advanced {
                    self.deliver_advanced_snapshot_outside_lock();
                }
                DiscoveryOutcome::Ok(snapshot)
            }
            DiscoveryOutcome::Protocol(err) if err.is_raft_history_fork() => {
                self.latch_fork(err.clone(), false);
                DiscoveryOutcome::Protocol(err)
            }
            DiscoveryOutcome::Cancelled(err) => {
                let state = lock_unpoisoned(&self.state);
                if state.shutdown {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "shared discovery hub is closed",
                    ));
                }
                if !caller_abort.is_aborted()
                    && let Some(fork) = state.latched_fork.as_ref()
                {
                    return DiscoveryOutcome::Protocol(fork.clone());
                }
                DiscoveryOutcome::Cancelled(err)
            }
            other => {
                let state = lock_unpoisoned(&self.state);
                if state.shutdown {
                    return DiscoveryOutcome::Cancelled(cancelled_err(
                        "shared discovery hub is closed",
                    ));
                }
                if let Some(fork) = state.latched_fork.as_ref() {
                    return DiscoveryOutcome::Protocol(fork.clone());
                }
                other
            }
        }
    }

    /// Delivers the latest committed snapshot to active subscribers strictly outside
    /// `self.state`, serialized by `snapshot_delivery_lock` so concurrent watch and lookup
    /// commits never reach listeners out of cursor order.
    fn deliver_advanced_snapshot_outside_lock(&self) {
        let mut last_delivered = lock_unpoisoned(&self.snapshot_delivery_lock);
        loop {
            let (snapshot, subscribers) = {
                let mut state = lock_unpoisoned(&self.state);
                if state.shutdown || state.latched_fork.is_some() {
                    return;
                }
                let Some(latest) = state.latest.as_ref() else {
                    return;
                };
                let latest_idx = latest.cursor.index.get();
                if latest_idx <= *last_delivered {
                    return;
                }
                *last_delivered = latest_idx;
                (Arc::clone(latest), state.snapshot_active_subscribers())
            };
            for (listener, sub_stop) in subscribers {
                if !sub_stop.is_aborted() {
                    listener.on_notification(WatchNotification::Snapshot(Arc::clone(&snapshot)));
                }
            }
        }
    }

    fn on_watch_notification(&self, event: WatchNotification) {
        match event {
            WatchNotification::Snapshot(snapshot) => {
                let now = Instant::now();
                let (advanced, fork_to_latch) = {
                    let mut state = lock_unpoisoned(&self.state);
                    if state.shutdown || state.latched_fork.is_some() {
                        return;
                    }
                    match apply_snapshot_update(&mut state, &snapshot, now, false) {
                        Ok(advanced) => (advanced, None),
                        Err(fork_err) => (false, Some(fork_err)),
                    }
                };
                if let Some(fork_err) = fork_to_latch {
                    self.latch_fork(fork_err, true);
                    return;
                }
                if advanced {
                    self.deliver_advanced_snapshot_outside_lock();
                }
            }
            WatchNotification::ConnectivityChanged {
                connected,
                resnapshotting,
            } => {
                let subscribers = {
                    let mut state = lock_unpoisoned(&self.state);
                    if state.shutdown || state.latched_fork.is_some() {
                        return;
                    }
                    state.watch_connected = connected;
                    state.watch_resnapshotting = resnapshotting;
                    state.snapshot_active_subscribers()
                };
                for (listener, sub_stop) in subscribers {
                    if !sub_stop.is_aborted() {
                        listener.on_notification(WatchNotification::ConnectivityChanged {
                            connected,
                            resnapshotting,
                        });
                    }
                }
            }
            WatchNotification::NonForkProtocolError(err) => {
                if err.is_raft_history_fork() {
                    self.latch_fork(err, true);
                    return;
                }
                let subscribers = {
                    let mut state = lock_unpoisoned(&self.state);
                    if state.shutdown || state.latched_fork.is_some() {
                        return;
                    }
                    state.snapshot_active_subscribers()
                };
                for (listener, sub_stop) in subscribers {
                    if !sub_stop.is_aborted() {
                        listener
                            .on_notification(WatchNotification::NonForkProtocolError(err.clone()));
                    }
                }
            }
            WatchNotification::RaftFork(err) => {
                self.latch_fork(err, true);
            }
            WatchNotification::Shutdown => {
                let mut state = lock_unpoisoned(&self.state);
                state.watch_connected = false;
                state.watch_resnapshotting = false;
            }
        }
    }

    fn latch_fork(&self, err: Error, from_watch_thread: bool) {
        let fork_err = if err.is_raft_history_fork() {
            err
        } else {
            err.with_raft_history_fork()
        };

        let subscribers = {
            let mut state = lock_unpoisoned(&self.state);
            if state.shutdown || state.latched_fork.is_some() {
                return;
            }
            state.latched_fork = Some(fork_err.clone());
            state.watch_connected = false;
            state.watch_resnapshotting = false;
            state.snapshot_active_subscribers()
        };

        self.active_abort.abort();
        self.refresh_cv.notify_all();

        for (listener, sub_stop) in subscribers {
            if !sub_stop.is_aborted() {
                listener.on_notification(WatchNotification::RaftFork(fork_err.clone()));
            }
        }

        // Avoid joining the watch thread from inside its own notification callback.
        if !from_watch_thread {
            self.stop_watch_outside_lock(self.fork_watch_stop_timeout());
        }
    }
}

/// Validates `snapshot` against `state.latest` and applies non-regressing update rules:
/// - `latest` absent or `snapshot.cursor.index > latest.cursor.index`: validates forward
///   progression, replaces `latest`, and updates `last_quorum_confirmed_at`.
/// - `snapshot.cursor.index == latest.cursor.index`: validates exact cursor and canonical
///   topology equality, keeps `latest` unchanged, and updates `last_quorum_confirmed_at`
///   only for quorum-confirmed `lookup_fresh` replies (`advance_freshness_on_equal == true`).
/// - `snapshot.cursor.index < latest.cursor.index`: validates historical-prefix consistency
///   and never regresses `latest` or advances `last_quorum_confirmed_at`.
fn apply_snapshot_update(
    state: &mut HubState,
    snapshot: &Arc<DiscoverySnapshot>,
    now: Instant,
    advance_freshness_on_equal: bool,
) -> Result<bool> {
    match state.latest.as_ref() {
        None => {
            state.latest = Some(Arc::clone(snapshot));
            state.last_quorum_confirmed_at = Some(now);
            Ok(true)
        }
        Some(prev) => {
            if snapshot.cursor.index > prev.cursor.index {
                let _ = validate_cursor_progression(&prev.cursor, &snapshot.cursor)?;
                state.latest = Some(Arc::clone(snapshot));
                state.last_quorum_confirmed_at = Some(now);
                Ok(true)
            } else if snapshot.cursor.index == prev.cursor.index {
                if snapshot.cursor != prev.cursor || !snapshot.canonically_equal(prev) {
                    return Err(raft_fork_err(format!(
                        "coordinator Raft history fork: conflicting snapshot at cursor index {}",
                        snapshot.cursor.index
                    )));
                }
                if advance_freshness_on_equal {
                    state.last_quorum_confirmed_at = Some(now);
                }
                Ok(false)
            } else {
                validate_historical_prefix(&snapshot.cursor, &prev.cursor)?;
                Ok(false)
            }
        }
    }
}

/// RAII cleanup guard ensuring followers never deadlock if a single-flight refresh leader unwinds.
struct RefreshLeaderGuard<'a> {
    hub: &'a SharedDiscoveryHub,
    id: u64,
    slot: Arc<OnceLock<Option<ReadRefreshFlightOutcome>>>,
    finished: bool,
}

impl<'a> RefreshLeaderGuard<'a> {
    fn new(
        hub: &'a SharedDiscoveryHub,
        id: u64,
        slot: Arc<OnceLock<Option<ReadRefreshFlightOutcome>>>,
    ) -> Self {
        Self {
            hub,
            id,
            slot,
            finished: false,
        }
    }

    fn finish(&mut self, shared: Option<ReadRefreshFlightOutcome>) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut state = lock_unpoisoned(&self.hub.state);
            let _ = self.slot.set(shared);
            if state.read_refresh.as_ref().is_some_and(|f| f.id == self.id) {
                state.read_refresh = None;
            }
        }
        self.hub.refresh_cv.notify_all();
    }
}

impl Drop for RefreshLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(None);
        }
    }
}

struct HubWatchListener {
    hub: Weak<SharedDiscoveryHub>,
}

impl WatchListener for HubWatchListener {
    fn on_notification(&self, event: WatchNotification) {
        if let Some(hub) = self.hub.upgrade() {
            hub.on_watch_notification(event);
        }
    }
}

struct SharedHubClient {
    hub: Arc<SharedDiscoveryHub>,
}

impl DiscoveryClient for SharedHubClient {
    fn lookup_fresh(&self, timeout: Duration, abort: &LookupAbortHandle) -> DiscoveryOutcome {
        self.hub.lookup_fresh_direct(timeout, abort)
    }

    fn lookup_timeout(&self) -> Duration {
        self.hub.client.lookup_timeout()
    }

    fn latest_snapshot(&self) -> Result<Option<Arc<DiscoverySnapshot>>> {
        self.hub.latest_snapshot()
    }

    fn watch(
        &self,
        _after_cursor: Option<Cursor>,
        _attach_delay: Duration,
        listener: Arc<dyn WatchListener>,
        parent_stop: Option<LookupAbortHandle>,
    ) -> Result<WatchHandle> {
        if parent_stop
            .as_ref()
            .is_some_and(LookupAbortHandle::is_aborted)
        {
            return Err(cancelled_err("discovery watch cancelled"));
        }

        let sub_stop = parent_stop
            .as_ref()
            .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);

        let (sub_id, replay) = {
            let mut state = lock_unpoisoned(&self.hub.state);
            if state.shutdown {
                drop(state);
                listener.on_notification(WatchNotification::Shutdown);
                return Err(cancelled_err("shared discovery hub is closed"));
            }
            let sub_id = state.next_sub_id;
            state.next_sub_id = sub_id.wrapping_add(1);
            state.subscribers.insert(
                sub_id,
                SubscriberEntry {
                    listener: Arc::clone(&listener),
                    stop: sub_stop.clone(),
                },
            );
            let replay = if let Some(fork) = state.latched_fork.as_ref() {
                Some(WatchNotification::RaftFork(fork.clone()))
            } else {
                state
                    .latest
                    .as_ref()
                    .map(|snap| WatchNotification::Snapshot(Arc::clone(snap)))
            };
            (sub_id, replay)
        };

        if let Some(event) = replay
            && !sub_stop.is_aborted()
            && !self.hub.hub_abort.is_aborted()
        {
            listener.on_notification(event);
        }

        let hub_weak = Arc::downgrade(&self.hub);
        Ok(WatchHandle::from_unregister(
            sub_stop,
            Box::new(move || {
                if let Some(hub) = hub_weak.upgrade() {
                    let mut state = lock_unpoisoned(&hub.state);
                    state.subscribers.remove(&sub_id);
                }
            }),
        ))
    }

    fn pinned_scope(&self) -> ObservedScopePins {
        self.hub.pinned_scope()
    }

    fn close(&self) {
        // Intentional no-op: the owning pool controls hub teardown via `SharedDiscoveryHub::close`.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::seam::TestRendezvous;
    use crate::discovery::types::{
        DiscoveryServer, DiscoveryServerRole, ParsedQwpOrigin, PrimaryProjection, TlsPeerName,
    };
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    const AUTH_A: &str = "11111111-1111-4111-8111-111111111111";
    const AUTH_B: &str = "22222222-2222-4222-8222-222222222222";
    const DB_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const NODE_1: &str = "33333333-3333-4333-8333-333333333333";
    const NODE_2: &str = "44444444-4444-4444-8444-444444444444";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn test_data_plane_roots() -> Arc<TlsRootsReloader> {
        #[cfg(feature = "tls-webpki-certs")]
        let ca = crate::ingress::CertificateAuthority::WebpkiRoots;
        #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
        let ca = crate::ingress::CertificateAuthority::OsRoots;
        Arc::new(TlsRootsReloader::new(None, None, ca).unwrap())
    }

    fn make_server(node_id: &str, port: u16, zone: &str, read_ready: bool) -> DiscoveryServer {
        DiscoveryServer {
            node_id: node_id.to_string(),
            generation: nz(1),
            endpoint_revision: nz(1),
            role: DiscoveryServerRole::Replica,
            qwp_origin: ParsedQwpOrigin::parse(&format!("wss://qdb.internal:{port}")).unwrap(),
            tls_identity: TlsPeerName::parse("qdb.internal").unwrap(),
            zone: Some(zone.to_string()),
            read_ready,
        }
    }

    fn make_snapshot(index: u64, servers: Vec<DiscoveryServer>) -> Arc<DiscoverySnapshot> {
        make_snapshot_full(AUTH_A, Some(DB_A), 1, 1, index, servers)
    }

    fn make_snapshot_full(
        authority_id: &str,
        database_id: Option<&str>,
        term: u64,
        leader_id: u64,
        index: u64,
        servers: Vec<DiscoveryServer>,
    ) -> Arc<DiscoverySnapshot> {
        Arc::new(DiscoverySnapshot {
            cursor: Cursor {
                authority_id: authority_id.to_string(),
                database_id: database_id.map(str::to_string),
                term: nz(term),
                leader_id,
                index: nz(index),
            },
            primary: PrimaryProjection::NoActive {
                reason: ReasonCode::None,
            },
            servers,
        })
    }

    type LookupHook = dyn Fn(usize, Duration, &LookupAbortHandle) -> DiscoveryOutcome + Send + Sync;
    type WatchHook = dyn Fn(
            Option<Cursor>,
            Duration,
            Arc<dyn WatchListener>,
            Option<LookupAbortHandle>,
        ) -> Result<WatchHandle>
        + Send
        + Sync;

    struct MockDiscoveryClient {
        lookup_calls: AtomicUsize,
        watch_calls: AtomicUsize,
        close_calls: AtomicUsize,
        pinned: Mutex<ObservedScopePins>,
        watch_listener: Mutex<Option<Arc<dyn WatchListener>>>,
        watch_stop: Mutex<Option<LookupAbortHandle>>,
        lookup_hook: Mutex<Arc<LookupHook>>,
        watch_hook: Mutex<Option<Arc<WatchHook>>>,
    }

    impl MockDiscoveryClient {
        fn new() -> Arc<Self> {
            let default_lookup: Arc<LookupHook> =
                Arc::new(|_, _, _| DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "mock default".to_string(),
                });
            Arc::new(Self {
                lookup_calls: AtomicUsize::new(0),
                watch_calls: AtomicUsize::new(0),
                close_calls: AtomicUsize::new(0),
                pinned: Mutex::new(ObservedScopePins {
                    authority_id: Some(AUTH_A.to_string()),
                    cluster: Some("prod".to_string()),
                    database_id: Some(DB_A.to_string()),
                    storage_namespace: None,
                }),
                watch_listener: Mutex::new(None),
                watch_stop: Mutex::new(None),
                lookup_hook: Mutex::new(default_lookup),
                watch_hook: Mutex::new(None),
            })
        }

        fn set_lookup_hook<F>(&self, f: F)
        where
            F: Fn(usize, Duration, &LookupAbortHandle) -> DiscoveryOutcome + Send + Sync + 'static,
        {
            *self.lookup_hook.lock().unwrap() = Arc::new(f);
        }

        fn set_watch_hook<F>(&self, f: F)
        where
            F: Fn(
                    Option<Cursor>,
                    Duration,
                    Arc<dyn WatchListener>,
                    Option<LookupAbortHandle>,
                ) -> Result<WatchHandle>
                + Send
                + Sync
                + 'static,
        {
            *self.watch_hook.lock().unwrap() = Some(Arc::new(f));
        }

        fn emit(&self, event: WatchNotification) {
            let listener = self
                .watch_listener
                .lock()
                .unwrap()
                .as_ref()
                .cloned()
                .expect("watch listener must be registered");
            listener.on_notification(event);
        }

        fn watch_stop_aborted(&self) -> bool {
            self.watch_stop
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(LookupAbortHandle::is_aborted)
        }
    }

    impl DiscoveryClient for MockDiscoveryClient {
        fn lookup_fresh(&self, timeout: Duration, abort: &LookupAbortHandle) -> DiscoveryOutcome {
            let call_num = self.lookup_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let hook = Arc::clone(&self.lookup_hook.lock().unwrap());
            hook(call_num, timeout, abort)
        }

        fn watch(
            &self,
            after_cursor: Option<Cursor>,
            attach_delay: Duration,
            listener: Arc<dyn WatchListener>,
            parent_stop: Option<LookupAbortHandle>,
        ) -> Result<WatchHandle> {
            self.watch_calls.fetch_add(1, Ordering::SeqCst);
            *self.watch_listener.lock().unwrap() = Some(Arc::clone(&listener));
            let hook = self.watch_hook.lock().unwrap().clone();
            if let Some(h) = hook {
                return h(after_cursor, attach_delay, listener, parent_stop);
            }
            let stop = parent_stop
                .as_ref()
                .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
            *self.watch_stop.lock().unwrap() = Some(stop.clone());
            Ok(WatchHandle::from_parts(stop, None))
        }

        fn pinned_scope(&self) -> ObservedScopePins {
            self.pinned.lock().unwrap().clone()
        }

        fn close(&self) {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(stop) = self.watch_stop.lock().unwrap().as_ref() {
                stop.abort();
            }
        }
    }

    type EventCallback = dyn Fn(&WatchNotification) + Send + Sync;

    struct RecordingListener {
        events: Mutex<Vec<WatchNotification>>,
        on_event: Option<Arc<EventCallback>>,
    }

    impl RecordingListener {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: Mutex::new(Vec::new()),
                on_event: None,
            })
        }

        fn with_callback<F>(cb: F) -> Arc<Self>
        where
            F: Fn(&WatchNotification) + Send + Sync + 'static,
        {
            Arc::new(Self {
                events: Mutex::new(Vec::new()),
                on_event: Some(Arc::new(cb)),
            })
        }

        fn take_events(&self) -> Vec<WatchNotification> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }

        fn as_listener(self: &Arc<Self>) -> Arc<dyn WatchListener> {
            Arc::clone(self) as Arc<dyn WatchListener>
        }
    }

    impl WatchListener for RecordingListener {
        fn on_notification(&self, event: WatchNotification) {
            if let Some(cb) = &self.on_event {
                cb(&event);
            }
            self.events.lock().unwrap().push(event);
        }
    }

    struct WedgedWatchGuard {
        release: Arc<(Mutex<bool>, Condvar)>,
        started: Arc<TestRendezvous>,
        exited: Arc<AtomicBool>,
    }

    impl WedgedWatchGuard {
        fn install(client: &MockDiscoveryClient) -> Self {
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let started = TestRendezvous::new(2);
            let exited = Arc::new(AtomicBool::new(false));
            let release_hook = Arc::clone(&release);
            let started_hook = Arc::clone(&started);
            let exited_hook = Arc::clone(&exited);
            client.set_watch_hook(move |_, _, _, parent_stop| {
                let stop = parent_stop
                    .as_ref()
                    .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
                let release = Arc::clone(&release_hook);
                let started = Arc::clone(&started_hook);
                let exited = Arc::clone(&exited_hook);
                let join = thread::spawn(move || {
                    let _started_guard = started.abort_guard();
                    started.wait();
                    let (lock, cv) = &*release;
                    let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
                    while !*done {
                        done = cv.wait(done).unwrap_or_else(|p| p.into_inner());
                    }
                    exited.store(true, Ordering::SeqCst);
                });
                Ok(WatchHandle::from_parts(stop, Some(join)))
            });
            Self {
                release,
                started,
                exited,
            }
        }

        fn wait_started(&self) {
            self.started.wait();
        }

        fn exited_flag(&self) -> Arc<AtomicBool> {
            Arc::clone(&self.exited)
        }

        fn release(&self) {
            let (lock, cv) = &*self.release;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
            cv.notify_all();
        }
    }

    impl Drop for WedgedWatchGuard {
        fn drop(&mut self) {
            self.started.abort();
            self.release();
        }
    }

    fn wait_for_read_refresh_waiters(hub: &SharedDiscoveryHub, expected: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        loop {
            let current = hub.read_refresh_waiters();
            if current >= expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for read_refresh waiters >= {expected} (current={current})"
            );
            if spins < 32 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn wait_for_parked_refresh_followers(
        hub: &SharedDiscoveryHub,
        expected: usize,
        timeout: Duration,
    ) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        loop {
            let current = hub.parked_refresh_followers.load(Ordering::Acquire);
            if current >= expected {
                // Acquiring and dropping `hub.state` after the post-registration predicate pass
                // proves every counted follower has released `hub.state` into `Condvar::wait_timeout`.
                drop(lock_unpoisoned(&hub.state));
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for parked refresh followers >= {expected} (current={current})"
            );
            if spins < 32 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn wait_until<F>(timeout: Duration, label: &str, mut cond: F)
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        loop {
            if cond() {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {label}");
            if spins < 32 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn new_rejects_zero_stale_after_and_propagates_watch_start_error() {
        let client = MockDiscoveryClient::new();
        let roots = test_data_plane_roots();

        let err = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            Arc::clone(&roots),
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert_eq!(client.watch_calls.load(Ordering::SeqCst), 0);

        client.set_watch_hook(|_, _, _, _| {
            Err(Error::new(
                ErrorCode::SocketError,
                "os thread exhaustion simulated",
            ))
        });
        let err = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            roots,
            Duration::from_secs(30),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
        assert_eq!(client.watch_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn single_watch_fanout_replay_and_out_of_lock_reentrant_callbacks() {
        let client = MockDiscoveryClient::new();
        let roots = test_data_plane_roots();
        let seen_attach_delay = Arc::new(Mutex::new(None));
        let seen_attach_delay_cb = Arc::clone(&seen_attach_delay);
        client.set_watch_hook(move |after, delay, _, parent_stop| {
            assert!(after.is_none());
            *seen_attach_delay_cb.lock().unwrap() = Some(delay);
            let stop = parent_stop
                .as_ref()
                .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
            Ok(WatchHandle::from_parts(stop, None))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            Arc::clone(&roots),
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(client.watch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*seen_attach_delay.lock().unwrap(), Some(Duration::ZERO));
        assert!(Arc::ptr_eq(hub.data_plane_roots_reloader(), &roots));
        assert_eq!(hub.pinned_scope().authority_id.as_deref(), Some(AUTH_A));
        assert!(format!("{hub:?}").contains("SharedDiscoveryHub"));

        let shared = hub.shared_client();
        assert_eq!(shared.pinned_scope().cluster.as_deref(), Some("prod"));
        // Calling close() on shared_client() must be a no-op.
        shared.close();
        assert_eq!(client.close_calls.load(Ordering::SeqCst), 0);

        // Register a subscriber whose callback re-enters hub methods to prove state lock is NOT held.
        let hub_for_cb = Arc::clone(&hub);
        let reentered = Arc::new(AtomicBool::new(false));
        let reentered_cb = Arc::clone(&reentered);
        let sub1 = RecordingListener::with_callback(move |ev| {
            if matches!(ev, WatchNotification::Snapshot(_)) {
                let latest = hub_for_cb.latest_snapshot().unwrap();
                assert!(latest.is_some());
                let _ = hub_for_cb.is_stale(Instant::now());
                let _ = hub_for_cb.latched_fork();
                reentered_cb.store(true, Ordering::SeqCst);
            }
        });
        let mut h1 = shared
            .watch(None, Duration::from_secs(10), sub1.as_listener(), None)
            .unwrap();
        // Zero extra coordinator watches opened despite non-zero attach_delay.
        assert_eq!(client.watch_calls.load(Ordering::SeqCst), 1);
        assert!(sub1.take_events().is_empty());

        let snap1 = make_snapshot(1, vec![make_server(NODE_1, 9009, "az-1", true)]);
        client.emit(WatchNotification::Snapshot(Arc::clone(&snap1)));
        assert!(reentered.load(Ordering::SeqCst));
        let evs1 = sub1.take_events();
        assert_eq!(evs1.len(), 1);
        assert!(matches!(&evs1[0], WatchNotification::Snapshot(s) if Arc::ptr_eq(s, &snap1)));
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap1
        ));
        assert_eq!(hub.latest_snapshot_index(), Some(1));

        // Late subscriber immediately receives replay of `latest` outside lock.
        let sub2 = RecordingListener::new();
        let _h2 = shared
            .watch(None, Duration::from_secs(5), sub2.as_listener(), None)
            .unwrap();
        assert_eq!(client.watch_calls.load(Ordering::SeqCst), 1);
        let evs2 = sub2.take_events();
        assert_eq!(evs2.len(), 1);
        assert!(matches!(&evs2[0], WatchNotification::Snapshot(s) if Arc::ptr_eq(s, &snap1)));

        // Stopping/dropping h1 unregisters sub1 so later events reach only sub2.
        h1.stop_and_join(Duration::from_millis(50));
        drop(h1);
        let snap2 = make_snapshot(2, vec![make_server(NODE_1, 9009, "az-1", false)]);
        client.emit(WatchNotification::Snapshot(Arc::clone(&snap2)));
        assert!(sub1.take_events().is_empty());
        let evs2_next = sub2.take_events();
        assert_eq!(evs2_next.len(), 1);
        assert!(matches!(&evs2_next[0], WatchNotification::Snapshot(s) if Arc::ptr_eq(s, &snap2)));

        // Non-fork ProtocolError fans out without latching fork or poisoning latest_snapshot.
        let non_fork =
            Error::new(ErrorCode::ProtocolError, "malformed frame").with_discovery_protocol_error();
        client.emit(WatchNotification::NonForkProtocolError(non_fork));
        assert!(hub.latched_fork().is_none());
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap2
        ));
        let nf_evs = sub2.take_events();
        assert_eq!(nf_evs.len(), 1);
        assert!(matches!(
            &nf_evs[0],
            WatchNotification::NonForkProtocolError(e)
                if e.code() == ErrorCode::ProtocolError
                    && e.is_discovery_protocol_error()
                    && !e.is_raft_history_fork()
        ));
    }

    #[test]
    fn shared_client_lookup_fresh_is_direct_uncoalesced_and_non_regressing() {
        let client = MockDiscoveryClient::new();
        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_millis(100),
        )
        .unwrap();
        let shared = hub.shared_client();

        // Two concurrent shared_client().lookup_fresh calls must both reach coordinator uncoalesced.
        let barrier = TestRendezvous::new(2);
        let b_hook = Arc::clone(&barrier);
        let s_a = make_server(NODE_1, 9009, "az-1", true);
        let s_b = make_server(NODE_2, 9010, "az-2", true);
        let snap5 = make_snapshot(5, vec![s_a.clone(), s_b.clone()]);
        let snap5_hook = Arc::clone(&snap5);
        client.set_lookup_hook(move |_, _, _| {
            let _guard = b_hook.abort_guard();
            b_hook.wait();
            DiscoveryOutcome::Ok(Arc::clone(&snap5_hook))
        });

        let c1 = Arc::clone(&shared);
        let c2 = Arc::clone(&shared);
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t1 = thread::spawn(move || {
            let _guard = b1.abort_guard();
            c1.lookup_fresh(Duration::from_secs(2), &LookupAbortHandle::new())
        });
        let t2 = thread::spawn(move || {
            let _guard = b2.abort_guard();
            c2.lookup_fresh(Duration::from_secs(2), &LookupAbortHandle::new())
        });
        assert!(matches!(t1.join().unwrap(), DiscoveryOutcome::Ok(s) if s.cursor.index == nz(5)));
        assert!(matches!(t2.join().unwrap(), DiscoveryOutcome::Ok(s) if s.cursor.index == nz(5)));
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 2);
        let latest_after_5 = hub.latest_snapshot().unwrap().unwrap();
        assert!(Arc::ptr_eq(&latest_after_5, &snap5));

        // Equal cursor with shuffled replicas keeps `latest` pointer unchanged and updates freshness.
        let snap5_shuffled = make_snapshot(5, vec![s_b.clone(), s_a.clone()]);
        let snap5_shuffled_hook = Arc::clone(&snap5_shuffled);
        client
            .set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap5_shuffled_hook)));
        let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        assert!(matches!(res, DiscoveryOutcome::Ok(_)));
        let latest_still_5 = hub.latest_snapshot().unwrap().unwrap();
        assert!(Arc::ptr_eq(&latest_still_5, &snap5));

        // Valid historical prefix (index 3 < 5) must NOT regress `latest` or advance freshness.
        client.emit(WatchNotification::ConnectivityChanged {
            connected: true,
            resnapshotting: false,
        });
        let old_confirmed_at = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        lock_unpoisoned(&hub.state).last_quorum_confirmed_at = Some(old_confirmed_at);
        assert!(hub.is_stale(Instant::now()));

        let snap3 = make_snapshot(3, vec![s_a.clone()]);
        let snap3_hook = Arc::clone(&snap3);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap3_hook)));
        let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        assert!(matches!(res, DiscoveryOutcome::Ok(s) if s.cursor.index == nz(3)));
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap5
        ));
        assert_eq!(
            lock_unpoisoned(&hub.state).last_quorum_confirmed_at,
            Some(old_confirmed_at)
        );
        assert!(hub.is_stale(Instant::now()));

        // Same invariant holds for historical prefix arriving on the watch stream.
        client.emit(WatchNotification::Snapshot(Arc::clone(&snap3)));
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap5
        ));
        assert_eq!(
            lock_unpoisoned(&hub.state).last_quorum_confirmed_at,
            Some(old_confirmed_at)
        );
        assert!(hub.is_stale(Instant::now()));

        // Non-fork ProtocolError from lookup_fresh does NOT latch fork or poison latest.
        client.set_lookup_hook(|_, _, _| {
            DiscoveryOutcome::Protocol(
                Error::new(ErrorCode::ProtocolError, "http 302 redirect")
                    .with_discovery_protocol_error(),
            )
        });
        let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        assert!(matches!(
            res,
            DiscoveryOutcome::Protocol(ref e)
                if e.code() == ErrorCode::ProtocolError
                    && e.is_discovery_protocol_error()
                    && !e.is_raft_history_fork()
        ));
        assert!(hub.latched_fork().is_none());
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap5
        ));

        // Newer cursor (index 7) replaces `latest`.
        let snap7 = make_snapshot(7, vec![s_a, s_b]);
        let snap7_hook = Arc::clone(&snap7);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap7_hook)));
        let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        assert!(matches!(res, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap7)));
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap7
        ));
    }

    #[test]
    fn is_stale_tracks_connectivity_resnapshot_and_quorum_freshness() {
        let client = MockDiscoveryClient::new();
        let stale_after = Duration::from_secs(30);
        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            stale_after,
        )
        .unwrap();

        let t0 = Instant::now();
        assert!(hub.is_stale(t0));

        // Connected watch without any confirmed snapshot is still stale.
        client.emit(WatchNotification::ConnectivityChanged {
            connected: true,
            resnapshotting: false,
        });
        assert!(hub.is_stale(Instant::now()));

        // Advancing watch snapshot confirms freshness.
        let s1 = make_server(NODE_1, 9009, "az-1", true);
        let s2 = make_server(NODE_2, 9010, "az-2", true);
        let snap1 = make_snapshot(1, vec![s1.clone(), s2.clone()]);
        client.emit(WatchNotification::Snapshot(Arc::clone(&snap1)));
        let confirmed_at = lock_unpoisoned(&hub.state)
            .last_quorum_confirmed_at
            .unwrap();
        assert!(!hub.is_stale(confirmed_at));
        assert!(!hub.is_stale(confirmed_at + Duration::from_secs(29)));
        assert!(hub.is_stale(confirmed_at + stale_after));

        // Resnapshotting or disconnect immediately marks hub stale.
        client.emit(WatchNotification::ConnectivityChanged {
            connected: true,
            resnapshotting: true,
        });
        assert!(hub.is_stale(confirmed_at));

        client.emit(WatchNotification::ConnectivityChanged {
            connected: false,
            resnapshotting: false,
        });
        assert!(hub.is_stale(confirmed_at));

        // Reconnect restores non-stale state while within stale_after.
        client.emit(WatchNotification::ConnectivityChanged {
            connected: true,
            resnapshotting: false,
        });
        assert!(!hub.is_stale(confirmed_at));

        // Backdate confirmation time to prove duplicate watch snapshots do NOT advance freshness,
        // while a quorum-confirmed lookup_fresh at equal cursor DOES advance freshness.
        let old_time = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        lock_unpoisoned(&hub.state).last_quorum_confirmed_at = Some(old_time);
        assert!(hub.is_stale(Instant::now()));

        let snap1_shuffled = make_snapshot(1, vec![s2, s1]);
        client.emit(WatchNotification::Snapshot(Arc::clone(&snap1_shuffled)));
        assert_eq!(
            lock_unpoisoned(&hub.state).last_quorum_confirmed_at,
            Some(old_time)
        );
        assert!(hub.is_stale(Instant::now()));

        let snap1_lookup = Arc::clone(&snap1_shuffled);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap1_lookup)));
        let res = hub
            .shared_client()
            .lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        assert!(matches!(res, DiscoveryOutcome::Ok(_)));
        assert!(!hub.is_stale(Instant::now()));
    }

    #[test]
    fn refresh_for_read_single_flight_coalesces_concurrent_readers() {
        let client = MockDiscoveryClient::new();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let leader_entered = TestRendezvous::new(2);
        let _entered_guard = leader_entered.abort_guard();
        let snap = make_snapshot(10, vec![make_server(NODE_1, 9009, "az-1", true)]);

        let gate_hook = Arc::clone(&gate);
        let entered_hook = Arc::clone(&leader_entered);
        let snap_hook = Arc::clone(&snap);
        client.set_lookup_hook(move |_, _, _| {
            let _hook_guard = entered_hook.abort_guard();
            entered_hook.wait();
            let (lock, cv) = &*gate_hook;
            let mut release = lock.lock().unwrap();
            while !*release {
                release = cv.wait(release).unwrap();
            }
            DiscoveryOutcome::Ok(Arc::clone(&snap_hook))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        let mut threads = Vec::new();
        for _ in 0..4 {
            let h = Arc::clone(&hub);
            threads.push(thread::spawn(move || {
                h.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            }));
        }

        // Wait until the leader is inside `lookup_fresh` and all 3 followers are parked on `refresh_cv`.
        leader_entered.wait();
        wait_for_parked_refresh_followers(&hub, 3, Duration::from_secs(2));

        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }

        for t in threads {
            let outcome = t.join().unwrap();
            assert!(matches!(outcome, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)));
        }
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(
            hub.latest_snapshot().unwrap().as_ref().unwrap(),
            &snap
        ));
    }

    #[test]
    fn refresh_for_read_zero_budget_does_not_claim_leadership_or_poison_followers() {
        let client = MockDiscoveryClient::new();
        let snap = make_snapshot(11, vec![make_server(NODE_1, 9009, "az-1", true)]);
        let snap_hook = Arc::clone(&snap);
        client.set_lookup_hook(move |_, timeout, _| {
            assert!(
                !timeout.is_zero(),
                "zero-budget caller must never reach lookup_fresh"
            );
            DiscoveryOutcome::Ok(Arc::clone(&snap_hook))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        // Zero-budget caller on idle hub returns RequestTimeout with zero I/O and no active flight.
        let out_zero = hub.refresh_for_read(Duration::ZERO, &LookupAbortHandle::new());
        assert!(matches!(
            out_zero,
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::RequestTimeout,
                quorum_unavailable: false,
                ..
            }
        ));
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 0);
        assert!(lock_unpoisoned(&hub.state).read_refresh.is_none());

        // Concurrent races between a Duration::ZERO caller and a 5 s caller never poison the 5 s caller.
        for iter in 0..16usize {
            let start = TestRendezvous::new(2);
            let s1 = Arc::clone(&start);
            let h1 = Arc::clone(&hub);
            let t_zero = thread::spawn(move || {
                let _guard = s1.abort_guard();
                s1.wait();
                h1.refresh_for_read(Duration::ZERO, &LookupAbortHandle::new())
            });
            let s2 = Arc::clone(&start);
            let h2 = Arc::clone(&hub);
            let t_five = thread::spawn(move || {
                let _guard = s2.abort_guard();
                s2.wait();
                h2.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            assert!(matches!(
                t_zero.join().unwrap(),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    ..
                }
            ));
            assert!(matches!(
                t_five.join().unwrap(),
                DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)
            ));
            assert_eq!(client.lookup_calls.load(Ordering::SeqCst), iter + 1);
        }

        // Zero-budget caller arriving while a 5 s leader is in-flight returns immediately without
        // disrupting the leader.
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let leader_entered = TestRendezvous::new(2);
        let _entered_guard = leader_entered.abort_guard();
        let gate_hook = Arc::clone(&gate);
        let entered_hook = Arc::clone(&leader_entered);
        let snap_hook2 = Arc::clone(&snap);
        client.set_lookup_hook(move |_, timeout, _| {
            let _hook_guard = entered_hook.abort_guard();
            assert!(!timeout.is_zero());
            entered_hook.wait();
            let (lock, cv) = &*gate_hook;
            let mut release = lock.lock().unwrap();
            while !*release {
                release = cv.wait(release).unwrap();
            }
            DiscoveryOutcome::Ok(Arc::clone(&snap_hook2))
        });

        let h_leader = Arc::clone(&hub);
        let leader = thread::spawn(move || {
            h_leader.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
        });
        leader_entered.wait();

        let out_mid = hub.refresh_for_read(Duration::ZERO, &LookupAbortHandle::new());
        assert!(matches!(
            out_mid,
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::RequestTimeout,
                quorum_unavailable: false,
                ..
            }
        ));
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        assert!(matches!(
            leader.join().unwrap(),
            DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)
        ));
    }

    #[test]
    fn refresh_for_read_per_waiter_abort_and_timeout_do_not_disrupt_leader() {
        let client = MockDiscoveryClient::new();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let snap = make_snapshot(12, vec![make_server(NODE_1, 9009, "az-1", true)]);

        let gate_hook = Arc::clone(&gate);
        let snap_hook = Arc::clone(&snap);
        client.set_lookup_hook(move |_, _, _| {
            let (lock, cv) = &*gate_hook;
            let mut release = lock.lock().unwrap();
            while !*release {
                release = cv.wait(release).unwrap();
            }
            DiscoveryOutcome::Ok(Arc::clone(&snap_hook))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        let leader_hub = Arc::clone(&hub);
        let leader = thread::spawn(move || {
            leader_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
        });
        wait_for_read_refresh_waiters(&hub, 1, Duration::from_secs(2));

        // Follower A: aborted while parked -> wakes promptly without affecting leader.
        let abort_a = LookupAbortHandle::new();
        let fa_hub = Arc::clone(&hub);
        let fa_abort = abort_a.clone();
        let follower_a =
            thread::spawn(move || fa_hub.refresh_for_read(Duration::from_secs(10), &fa_abort));
        wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

        let t0 = Instant::now();
        abort_a.abort();
        let out_a = follower_a.join().unwrap();
        assert!(matches!(
            out_a,
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "follower abort wakeup took {:?}",
            t0.elapsed()
        );

        // Follower B: short deadline expires -> returns RequestTimeout without affecting leader.
        let out_b = hub.refresh_for_read(Duration::from_millis(20), &LookupAbortHandle::new());
        assert!(matches!(
            out_b,
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::RequestTimeout,
                quorum_unavailable: false,
                ..
            }
        ));

        // Release leader and verify single lookup succeeded.
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        let out_leader = leader.join().unwrap();
        assert!(matches!(out_leader, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)));
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refresh_for_read_leader_individual_abort_lets_follower_take_over() {
        let client = MockDiscoveryClient::new();
        let snap = make_snapshot(20, vec![make_server(NODE_1, 9009, "az-1", true)]);
        let leader_entered = TestRendezvous::new(2);
        let _entered_guard = leader_entered.abort_guard();

        let entered_hook = Arc::clone(&leader_entered);
        let snap_hook = Arc::clone(&snap);
        client.set_lookup_hook(move |call_num, _timeout, abort| {
            if call_num == 1 {
                let _hook_guard = entered_hook.abort_guard();
                entered_hook.wait();
                let aborted = abort.sleep_until(Instant::now() + Duration::from_secs(10));
                assert!(aborted);
                DiscoveryOutcome::Cancelled(cancelled_err("leader cancelled"))
            } else {
                DiscoveryOutcome::Ok(Arc::clone(&snap_hook))
            }
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        let leader_abort = LookupAbortHandle::new();
        let l_hub = Arc::clone(&hub);
        let l_abort = leader_abort.clone();
        let leader =
            thread::spawn(move || l_hub.refresh_for_read(Duration::from_secs(5), &l_abort));
        leader_entered.wait();

        let f_hub = Arc::clone(&hub);
        let follower = thread::spawn(move || {
            f_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
        });
        wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

        // Abort leader only; follower must wake, take over leadership, and succeed.
        leader_abort.abort();
        let leader_out = leader.join().unwrap();
        assert!(matches!(
            leader_out,
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));

        let follower_out = follower.join().unwrap();
        assert!(matches!(follower_out, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)));
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn raft_fork_latches_permanently_from_watch_lookup_and_equal_index_conflict() {
        // Case A: Raft fork emitted via watch stream.
        {
            let client = MockDiscoveryClient::new();
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            let shared = hub.shared_client();

            let sub = RecordingListener::new();
            let _h = shared
                .watch(None, Duration::ZERO, sub.as_listener(), None)
                .unwrap();

            client.emit(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            let snap1 = make_snapshot(1, vec![make_server(NODE_1, 9009, "az-1", true)]);
            client.emit(WatchNotification::Snapshot(snap1));
            let _ = sub.take_events();

            let fork = raft_fork_err("authority_id diverged");
            client.emit(WatchNotification::RaftFork(fork));

            assert!(client.watch_stop_aborted());
            assert!(hub.is_stale(Instant::now()));
            let latched = hub.latched_fork().expect("fork must be latched");
            assert_eq!(latched.code(), ErrorCode::ProtocolError);
            assert!(latched.is_raft_history_fork());
            assert!(latched.is_discovery_protocol_error());

            let latest_err = hub.latest_snapshot().unwrap_err();
            assert_eq!(latest_err.code(), ErrorCode::ProtocolError);
            assert!(latest_err.is_raft_history_fork());

            // Existing subscriber received RaftFork.
            let evs = sub.take_events();
            assert_eq!(evs.len(), 1);
            assert!(matches!(
                &evs[0],
                WatchNotification::RaftFork(e) if e.is_raft_history_fork()
            ));

            // Late subscriber receives RaftFork replay (and NOT the poisoned snapshot).
            let late_sub = RecordingListener::new();
            let _late_h = shared
                .watch(None, Duration::ZERO, late_sub.as_listener(), None)
                .unwrap();
            let late_evs = late_sub.take_events();
            assert_eq!(late_evs.len(), 1);
            assert!(matches!(
                &late_evs[0],
                WatchNotification::RaftFork(e) if e.is_raft_history_fork()
            ));

            // Subsequent lookup_fresh and refresh_for_read fail closed with 0 coordinator calls.
            let lf = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
            assert!(matches!(
                lf,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            let rf = hub.refresh_for_read(Duration::from_secs(1), &LookupAbortHandle::new());
            assert!(matches!(
                rf,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 0);
        }

        // Case B: Raft fork returned by lookup_fresh stops watch thread and notifies subscribers.
        {
            let client = MockDiscoveryClient::new();
            let watch_exited = Arc::new(AtomicBool::new(false));
            let watch_exited_hook = Arc::clone(&watch_exited);
            client.set_watch_hook(move |_, _, _, parent_stop| {
                let stop = parent_stop
                    .as_ref()
                    .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
                let worker_stop = stop.clone();
                let exited = Arc::clone(&watch_exited_hook);
                let join = thread::spawn(move || {
                    let _ = worker_stop.sleep_until(Instant::now() + Duration::from_secs(10));
                    exited.store(true, Ordering::SeqCst);
                });
                Ok(WatchHandle::from_parts(stop, Some(join)))
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            let shared = hub.shared_client();
            let sub = RecordingListener::new();
            let _h = shared
                .watch(None, Duration::ZERO, sub.as_listener(), None)
                .unwrap();

            client.set_lookup_hook(|_, _, _| {
                DiscoveryOutcome::Protocol(raft_fork_err("lookup saw divergent history"))
            });
            let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
            assert!(matches!(
                res,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            assert!(watch_exited.load(Ordering::SeqCst));
            assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
            let evs = sub.take_events();
            assert_eq!(evs.len(), 1);
            assert!(matches!(
                &evs[0],
                WatchNotification::RaftFork(e) if e.is_raft_history_fork()
            ));
        }

        // Case C: Conflicting canonical snapshot at equal cursor index defensively latches fork.
        {
            let client = MockDiscoveryClient::new();
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            let snap_a = make_snapshot(5, vec![make_server(NODE_1, 9009, "az-1", true)]);
            let snap_b = make_snapshot(5, vec![make_server(NODE_2, 9010, "az-2", true)]);
            client.emit(WatchNotification::Snapshot(snap_a));
            client.emit(WatchNotification::Snapshot(snap_b));
            assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
            assert!(hub.latest_snapshot().unwrap_err().is_raft_history_fork());
        }

        // Case D: Authority change on lookup snapshot defensively latches fork.
        {
            let client = MockDiscoveryClient::new();
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            client.emit(WatchNotification::Snapshot(make_snapshot(
                5,
                vec![make_server(NODE_1, 9009, "az-1", true)],
            )));
            let forked_snap = make_snapshot_full(AUTH_B, Some(DB_A), 1, 1, 6, vec![]);
            client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&forked_snap)));
            let res = hub
                .shared_client()
                .lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
            assert!(matches!(
                res,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
        }

        // Case E: Watch Raft fork wakes both an in-flight refresh leader and parked follower promptly.
        {
            let client = MockDiscoveryClient::new();
            let entered = TestRendezvous::new(2);
            let _entered_guard = entered.abort_guard();
            let entered_hook = Arc::clone(&entered);
            client.set_lookup_hook(move |_, _, abort| {
                let _hook_guard = entered_hook.abort_guard();
                entered_hook.wait();
                let aborted = abort.sleep_until(Instant::now() + Duration::from_secs(10));
                assert!(aborted);
                DiscoveryOutcome::Cancelled(cancelled_err("fork aborted in-flight lookup"))
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            let h1 = Arc::clone(&hub);
            let t_leader = thread::spawn(move || {
                h1.refresh_for_read(Duration::from_secs(10), &LookupAbortHandle::new())
            });
            entered.wait();

            let h2 = Arc::clone(&hub);
            let t_follower = thread::spawn(move || {
                h2.refresh_for_read(Duration::from_secs(10), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            let t0 = Instant::now();
            client.emit(WatchNotification::RaftFork(raft_fork_err(
                "concurrent watch fork",
            )));
            let out_leader = t_leader.join().unwrap();
            let out_follower = t_follower.join().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "expected prompt fork wakeup, got {:?}",
                t0.elapsed()
            );
            assert!(matches!(
                out_leader,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            assert!(matches!(
                out_follower,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
        }

        // Case F: Forked historical prefix (`index < prev` with higher term or mismatched authority)
        // latches Raft fork permanently on both lookup and watch paths.
        {
            let client = MockDiscoveryClient::new();
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            client.emit(WatchNotification::Snapshot(make_snapshot_full(
                AUTH_A,
                Some(DB_A),
                2,
                1,
                5,
                vec![make_server(NODE_1, 9009, "az-1", true)],
            )));
            let forked_prefix = make_snapshot_full(AUTH_A, Some(DB_A), 3, 1, 3, vec![]);
            client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&forked_prefix)));
            let res = hub
                .shared_client()
                .lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
            assert!(matches!(
                res,
                DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
            ));
            assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
            assert!(hub.latest_snapshot().unwrap_err().is_raft_history_fork());
        }
        {
            let client = MockDiscoveryClient::new();
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            client.emit(WatchNotification::Snapshot(make_snapshot_full(
                AUTH_A,
                Some(DB_A),
                2,
                1,
                5,
                vec![make_server(NODE_1, 9009, "az-1", true)],
            )));
            let mismatched_auth_prefix = make_snapshot_full(AUTH_B, Some(DB_A), 1, 1, 3, vec![]);
            client.emit(WatchNotification::Snapshot(mismatched_auth_prefix));
            assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
            assert!(hub.latest_snapshot().unwrap_err().is_raft_history_fork());
        }
    }

    #[test]
    fn lookup_fork_notifies_subscribers_before_stopping_wedged_watch() {
        let client = MockDiscoveryClient::new();
        let wedged = WedgedWatchGuard::install(&client);

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        wedged.wait_started();

        let notified_at = Arc::new(Mutex::new(None::<Instant>));
        let joining_during_notify = Arc::new(Mutex::new(None::<bool>));
        let handle_present_during_notify = Arc::new(Mutex::new(None::<bool>));
        let notified_at_cb = Arc::clone(&notified_at);
        let joining_cb = Arc::clone(&joining_during_notify);
        let handle_cb = Arc::clone(&handle_present_during_notify);
        let hub_cb = Arc::clone(&hub);
        let sub = RecordingListener::with_callback(move |ev| {
            if matches!(ev, WatchNotification::RaftFork(_)) {
                let slot = lock_unpoisoned(&hub_cb.watch);
                *joining_cb.lock().unwrap() = Some(slot.joining);
                *handle_cb.lock().unwrap() = Some(slot.handle.is_some());
                *notified_at_cb.lock().unwrap() = Some(Instant::now());
            }
        });
        let shared = hub.shared_client();
        let _h = shared
            .watch(None, Duration::ZERO, sub.as_listener(), None)
            .unwrap();

        client.set_lookup_hook(|_, _, _| {
            DiscoveryOutcome::Protocol(raft_fork_err("lookup fork with wedged watch"))
        });

        let res = shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new());
        let finished_at = Instant::now();
        assert!(matches!(
            res,
            DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
        ));

        let notify_instant = notified_at
            .lock()
            .unwrap()
            .expect("subscriber must receive RaftFork");
        assert_eq!(
            *joining_during_notify.lock().unwrap(),
            Some(false),
            "watch stop join must not have started before subscriber RaftFork notification"
        );
        assert_eq!(
            *handle_present_during_notify.lock().unwrap(),
            Some(true),
            "watch handle must still be installed during subscriber RaftFork notification"
        );
        let post_notify_elapsed = finished_at.saturating_duration_since(notify_instant);
        assert!(
            post_notify_elapsed >= Duration::from_millis(180),
            "expected bounded watch stop join after notification, got {post_notify_elapsed:?}"
        );
    }

    #[test]
    fn close_waits_for_concurrent_fork_watch_stop() {
        struct CloseGateGuard(Arc<(Mutex<(bool, bool)>, Condvar)>);

        impl Drop for CloseGateGuard {
            fn drop(&mut self) {
                let (lock, cv) = &*self.0;
                lock_unpoisoned(lock).1 = true;
                cv.notify_all();
            }
        }

        let client = MockDiscoveryClient::new();
        let wedged = WedgedWatchGuard::install(&client);
        let watch_exited = wedged.exited_flag();

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        // Give `latch_fork`'s watch stop join a generous 5 s window in this concurrency test so
        // OS scheduling jitter across 3 thread hops never expires the default 250 ms timeout before
        // `close_thread` parks on `watch_cv`.
        *lock_unpoisoned(&hub.fork_watch_stop_timeout) = Some(Duration::from_secs(5));
        wedged.wait_started();

        client.set_lookup_hook(|_, _, _| {
            DiscoveryOutcome::Protocol(raft_fork_err("lookup fork racing close"))
        });

        // Pre-spawn `close_thread` and wait until it is parked on `close_gate` before starting
        // `fork_thread` so OS thread creation never consumes `latch_fork`'s 250 ms join window.
        let close_gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let _close_gate_guard = CloseGateGuard(Arc::clone(&close_gate));
        let close_returned = Arc::new(AtomicBool::new(false));
        let exited_on_close_return = Arc::new(AtomicBool::new(false));
        let hub_for_close = Arc::clone(&hub);
        let returned_flag = Arc::clone(&close_returned);
        let exited_for_close = Arc::clone(&watch_exited);
        let exited_recorded = Arc::clone(&exited_on_close_return);
        let close_gate_for_thread = Arc::clone(&close_gate);
        let close_thread = thread::spawn(move || {
            {
                let (lock, cv) = &*close_gate_for_thread;
                let mut state = lock_unpoisoned(lock);
                state.0 = true;
                cv.notify_all();
                while !state.1 {
                    state = cv
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
            hub_for_close.close(Duration::from_millis(1_000));
            exited_recorded.store(exited_for_close.load(Ordering::SeqCst), Ordering::SeqCst);
            returned_flag.store(true, Ordering::SeqCst);
        });
        {
            let (lock, cv) = &*close_gate;
            let mut state = lock_unpoisoned(lock);
            while !state.0 {
                state = cv
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }

        let shared = hub.shared_client();
        let fork_thread = thread::spawn(move || {
            shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new())
        });

        // Wait until `latch_fork` has taken the watch handle and started joining it, then
        // release the pre-spawned `close_thread` immediately.
        wait_until(Duration::from_secs(2), "fork watch join active", || {
            lock_unpoisoned(&hub.watch).joining
        });
        {
            let (lock, cv) = &*close_gate;
            lock_unpoisoned(lock).1 = true;
            cv.notify_all();
        }

        // Wait until `close()` is genuinely parked inside `watch_cv.wait_timeout`.
        wait_until(Duration::from_secs(2), "close parked on watch_cv", || {
            hub.watch_join_waiters.load(Ordering::Acquire) >= 1
        });
        drop(lock_unpoisoned(&hub.watch));
        assert!(!close_returned.load(Ordering::SeqCst));

        // Unblock the watch thread and verify `close()` returns only after the watch thread exits.
        wedged.release();
        close_thread.join().unwrap();
        let fork_out = fork_thread.join().unwrap();
        assert!(matches!(
            fork_out,
            DiscoveryOutcome::Protocol(ref e) if e.is_raft_history_fork()
        ));
        assert!(watch_exited.load(Ordering::SeqCst));
        assert!(exited_on_close_return.load(Ordering::SeqCst));
    }

    #[test]
    fn close_bounds_wedged_watch_aborts_in_flight_work_and_delivers_shutdown_outside_lock() {
        let client = MockDiscoveryClient::new();
        let wedged = WedgedWatchGuard::install(&client);

        let lookup_entered = TestRendezvous::new(3);
        let _entered_guard = lookup_entered.abort_guard();
        let entered_hook = Arc::clone(&lookup_entered);
        client.set_lookup_hook(move |_, _, abort| {
            let _hook_guard = entered_hook.abort_guard();
            entered_hook.wait();
            let aborted = abort.sleep_until(Instant::now() + Duration::from_secs(10));
            assert!(aborted);
            DiscoveryOutcome::Cancelled(cancelled_err("hub aborted"))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        wedged.wait_started();

        let shared = hub.shared_client();
        let reentered_shutdown = Arc::new(AtomicBool::new(false));
        let reentered_cb = Arc::clone(&reentered_shutdown);
        let hub_for_cb = Arc::clone(&hub);
        let sub = RecordingListener::with_callback(move |ev| {
            if matches!(ev, WatchNotification::Shutdown) {
                assert!(hub_for_cb.is_stale(Instant::now()));
                let _ = hub_for_cb.latest_snapshot();
                assert!(hub_for_cb.latched_fork().is_none());
                // Re-entering close() with matching bound from inside Shutdown callback must not deadlock.
                hub_for_cb.close(Duration::from_millis(120));
                reentered_cb.store(true, Ordering::SeqCst);
            }
        });
        let _sub_handle = shared
            .watch(None, Duration::ZERO, sub.as_listener(), None)
            .unwrap();

        let s_for_lookup = Arc::clone(&shared);
        let t_lookup = thread::spawn(move || {
            s_for_lookup.lookup_fresh(Duration::from_secs(10), &LookupAbortHandle::new())
        });
        let h_for_refresh = Arc::clone(&hub);
        let t_refresh = thread::spawn(move || {
            h_for_refresh.refresh_for_read(Duration::from_secs(10), &LookupAbortHandle::new())
        });
        lookup_entered.wait();

        let close_start = Instant::now();
        hub.close(Duration::from_millis(120));
        let close_elapsed = close_start.elapsed();
        assert!(
            close_elapsed >= Duration::from_millis(80) && close_elapsed <= Duration::from_secs(2),
            "expected bounded close join (~120 ms, <= 2000 ms), got {close_elapsed:?}"
        );

        assert!(reentered_shutdown.load(Ordering::SeqCst));
        let sub_evs = sub.take_events();
        assert_eq!(sub_evs.len(), 1);
        assert!(matches!(sub_evs[0], WatchNotification::Shutdown));

        assert!(matches!(
            t_lookup.join().unwrap(),
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));
        assert!(matches!(
            t_refresh.join().unwrap(),
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));

        // Post-close lookups, refreshes, and watches fail closed with Cancelled.
        assert!(matches!(
            shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new()),
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));
        assert!(matches!(
            hub.refresh_for_read(Duration::from_secs(1), &LookupAbortHandle::new()),
            DiscoveryOutcome::Cancelled(ref e) if e.code() == ErrorCode::Cancelled
        ));

        let post_sub = RecordingListener::new();
        let watch_err = shared
            .watch(None, Duration::ZERO, post_sub.as_listener(), None)
            .unwrap_err();
        assert_eq!(watch_err.code(), ErrorCode::Cancelled);
        let post_evs = post_sub.take_events();
        assert_eq!(post_evs.len(), 1);
        assert!(matches!(post_evs[0], WatchNotification::Shutdown));

        // Second close() is an instant idempotent no-op.
        let t_second = Instant::now();
        hub.close(Duration::from_secs(10));
        assert!(
            t_second.elapsed() < Duration::from_secs(2),
            "idempotent second close() took {:?}",
            t_second.elapsed()
        );
    }

    #[test]
    fn close_clamps_excessive_join_timeout_to_1000_ms() {
        let client = MockDiscoveryClient::new();
        let wedged = WedgedWatchGuard::install(&client);

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        wedged.wait_started();

        let start = Instant::now();
        hub.close(Duration::from_secs(30));
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
            "expected close() clamped to <= 1000 ms (well below 30 s), got {elapsed:?}"
        );
    }

    #[test]
    fn drop_closes_hub_stops_watch_and_notifies_subscribers() {
        let client = MockDiscoveryClient::new();
        let watch_exited = Arc::new(AtomicBool::new(false));
        let watch_exited_hook = Arc::clone(&watch_exited);
        client.set_watch_hook(move |_, _, _, parent_stop| {
            let stop = parent_stop
                .as_ref()
                .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
            let worker_stop = stop.clone();
            let exited = Arc::clone(&watch_exited_hook);
            let join = thread::spawn(move || {
                let _ = worker_stop.sleep_until(Instant::now() + Duration::from_secs(10));
                exited.store(true, Ordering::SeqCst);
            });
            Ok(WatchHandle::from_parts(stop, Some(join)))
        });

        let sub = RecordingListener::new();
        let sub_handle = {
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();
            let shared = hub.shared_client();
            shared
                .watch(None, Duration::ZERO, sub.as_listener(), None)
                .unwrap()
            // `shared` and `hub` drop here without calling `hub.close(...)`.
        };

        assert_eq!(client.close_calls.load(Ordering::SeqCst), 1);
        assert!(watch_exited.load(Ordering::SeqCst));
        let evs = sub.take_events();
        assert_eq!(evs.len(), 1);
        assert!(matches!(evs[0], WatchNotification::Shutdown));
        drop(sub_handle);
    }

    #[test]
    fn new_stops_watch_when_fork_latches_synchronously_during_watch_start() {
        let client = MockDiscoveryClient::new();
        let watch_exited = Arc::new(AtomicBool::new(false));
        let watch_exited_hook = Arc::clone(&watch_exited);
        client.set_watch_hook(move |_, _, listener, parent_stop| {
            let stop = parent_stop
                .as_ref()
                .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
            let worker_stop = stop.clone();
            let exited = Arc::clone(&watch_exited_hook);
            let join = thread::spawn(move || {
                let _ = worker_stop.sleep_until(Instant::now() + Duration::from_secs(10));
                exited.store(true, Ordering::SeqCst);
            });
            // Emit RaftFork synchronously before `SharedDiscoveryHub::new` installs `hub.watch`.
            listener.on_notification(WatchNotification::RaftFork(raft_fork_err(
                "synchronous fork during watch startup",
            )));
            Ok(WatchHandle::from_parts(stop, Some(join)))
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        assert!(hub.latched_fork().is_some_and(|e| e.is_raft_history_fork()));
        assert!(watch_exited.load(Ordering::SeqCst));
        assert!(lock_unpoisoned(&hub.watch).handle.is_none());
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn refresh_for_read_leader_unwind_wakes_parked_follower() {
        let client = MockDiscoveryClient::new();
        let snap = make_snapshot(21, vec![make_server(NODE_1, 9009, "az-1", true)]);
        let leader_entered = TestRendezvous::new(2);
        let _entered_guard = leader_entered.abort_guard();
        let panic_gate = Arc::new((Mutex::new(false), Condvar::new()));

        let entered_hook = Arc::clone(&leader_entered);
        let gate_hook = Arc::clone(&panic_gate);
        let snap_hook = Arc::clone(&snap);
        client.set_lookup_hook(move |call_num, _, _| {
            if call_num == 1 {
                let _hook_guard = entered_hook.abort_guard();
                entered_hook.wait();
                let (lock, cv) = &*gate_hook;
                let mut go = lock.lock().unwrap();
                while !*go {
                    go = cv.wait(go).unwrap();
                }
                panic!("simulated leader panic during refresh");
            } else {
                DiscoveryOutcome::Ok(Arc::clone(&snap_hook))
            }
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        let h_leader = Arc::clone(&hub);
        let leader = thread::spawn(move || {
            h_leader.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
        });
        leader_entered.wait();

        let h_follower = Arc::clone(&hub);
        let follower = thread::spawn(move || {
            h_follower.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
        });
        wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

        {
            let (lock, cv) = &*panic_gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }

        assert!(leader.join().is_err());
        let follower_out = follower.join().unwrap();
        assert!(matches!(follower_out, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &snap)));
        assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 2);
        assert!(lock_unpoisoned(&hub.state).read_refresh.is_none());
    }

    #[test]
    fn parent_stop_rejects_pre_aborted_watch_and_suppresses_later_notifications() {
        let client = MockDiscoveryClient::new();
        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        let shared = hub.shared_client();

        let already_aborted = LookupAbortHandle::new();
        already_aborted.abort();
        let pre_sub = RecordingListener::new();
        let err = shared
            .watch(
                None,
                Duration::ZERO,
                pre_sub.as_listener(),
                Some(already_aborted),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(pre_sub.take_events().is_empty());

        let parent_stop = LookupAbortHandle::new();
        let sub = RecordingListener::new();
        let _handle = shared
            .watch(
                None,
                Duration::ZERO,
                sub.as_listener(),
                Some(parent_stop.clone()),
            )
            .unwrap();

        let snap1 = make_snapshot(1, vec![make_server(NODE_1, 9009, "az-1", true)]);
        client.emit(WatchNotification::Snapshot(snap1));
        assert_eq!(sub.take_events().len(), 1);

        // Aborting parent_stop suppresses further deliveries and prunes the subscriber on next emit.
        parent_stop.abort();
        let snap2 = make_snapshot(2, vec![make_server(NODE_1, 9009, "az-1", false)]);
        client.emit(WatchNotification::Snapshot(snap2));
        assert!(sub.take_events().is_empty());
        assert!(lock_unpoisoned(&hub.state).subscribers.is_empty());
    }

    #[test]
    fn refresh_for_read_short_budget_leader_timeout_does_not_poison_followers() {
        fn run_case(warm_stale_snapshot: bool) {
            let client = MockDiscoveryClient::new();
            let stale_snap = make_snapshot(1, vec![make_server(NODE_1, 9009, "az-1", true)]);
            let fresh_snap = make_snapshot(2, vec![make_server(NODE_2, 9010, "az-2", true)]);
            let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

            let entered_hook = Arc::clone(&leader_entered);
            let release_hook = Arc::clone(&release_leader);
            let fresh_hook = Arc::clone(&fresh_snap);
            client.set_lookup_hook(move |call_num, timeout, _| {
                if call_num == 1 {
                    assert!(
                        timeout < Duration::from_secs(5),
                        "expected short-budget leader timeout, got {timeout:?}"
                    );
                    {
                        let (lock, cv) = &*entered_hook;
                        *lock.lock().unwrap() = true;
                        cv.notify_all();
                    }
                    let (lock, cv) = &*release_hook;
                    let mut released = lock.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*released {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        assert!(!rem.is_zero(), "timed out waiting for release_leader");
                        let (guard, _) = cv.wait_timeout(released, rem).unwrap();
                        released = guard;
                    }
                    DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::RequestTimeout,
                        quorum_unavailable: false,
                        detail: "short leader budget expired".to_string(),
                    }
                } else {
                    DiscoveryOutcome::Ok(Arc::clone(&fresh_hook))
                }
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            if warm_stale_snapshot {
                client.emit(WatchNotification::ConnectivityChanged {
                    connected: true,
                    resnapshotting: false,
                });
                client.emit(WatchNotification::Snapshot(Arc::clone(&stale_snap)));
                let old_confirmed = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
                lock_unpoisoned(&hub.state).last_quorum_confirmed_at = Some(old_confirmed);
                assert!(hub.is_stale(Instant::now()));
            }

            let l_hub = Arc::clone(&hub);
            let leader = thread::spawn(move || {
                l_hub.refresh_for_read(Duration::from_secs(1), &LookupAbortHandle::new())
            });

            {
                let (lock, cv) = &*leader_entered;
                let mut entered = lock.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !*entered {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(
                        !rem.is_zero(),
                        "timed out waiting for leader to enter lookup"
                    );
                    let (guard, _) = cv.wait_timeout(entered, rem).unwrap();
                    entered = guard;
                }
            }

            let f_hub = Arc::clone(&hub);
            let follower = thread::spawn(move || {
                f_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            {
                let (lock, cv) = &*release_leader;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }

            let leader_out = leader.join().unwrap();
            assert!(matches!(
                leader_out,
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    ..
                }
            ));

            let follower_out = follower.join().unwrap();
            assert!(matches!(
                follower_out,
                DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &fresh_snap)
            ));
            assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 2);
            assert!(Arc::ptr_eq(
                hub.latest_snapshot().unwrap().as_ref().unwrap(),
                &fresh_snap
            ));
        }

        // Cold hub (no prior snapshot) and warm/stale-snapshot hub both recover via follower takeover.
        run_case(false);
        run_case(true);

        // Full-budget leader RequestTimeout still coalesces with followers (lookup_calls == 1).
        {
            let client = MockDiscoveryClient::new();
            let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_leader = Arc::new((Mutex::new(false), Condvar::new()));
            let entered_hook = Arc::clone(&leader_entered);
            let release_hook = Arc::clone(&release_leader);
            client.set_lookup_hook(move |_, _, _| {
                {
                    let (lock, cv) = &*entered_hook;
                    *lock.lock().unwrap() = true;
                    cv.notify_all();
                }
                let (lock, cv) = &*release_hook;
                let mut released = lock.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !*released {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for release_leader");
                    let (guard, _) = cv.wait_timeout(released, rem).unwrap();
                    released = guard;
                }
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    detail: "full lookup timeout expired".to_string(),
                }
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            let l_hub = Arc::clone(&hub);
            let leader = thread::spawn(move || {
                l_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            {
                let (lock, cv) = &*leader_entered;
                let mut entered = lock.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !*entered {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for leader");
                    let (guard, _) = cv.wait_timeout(entered, rem).unwrap();
                    entered = guard;
                }
            }
            let f_hub = Arc::clone(&hub);
            let follower = thread::spawn(move || {
                f_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));
            {
                let (lock, cv) = &*release_leader;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }

            assert!(matches!(
                leader.join().unwrap(),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    ..
                }
            ));
            assert!(matches!(
                follower.join().unwrap(),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    ..
                }
            ));
            assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn refresh_for_read_short_budget_early_break_unavailable_does_not_poison_longer_follower() {
        for (reason, quorum_unavailable) in [
            (ReasonCode::BootPending, false),
            (ReasonCode::AuthorityUnavailable, false),
            (ReasonCode::AuthorityUnavailable, true),
            (ReasonCode::CapacityExhausted, false),
        ] {
            let client = MockDiscoveryClient::new();
            let fresh_snap = make_snapshot(7, vec![make_server(NODE_2, 9010, "az-2", true)]);
            let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

            let entered_hook = Arc::clone(&leader_entered);
            let release_hook = Arc::clone(&release_leader);
            let fresh_hook = Arc::clone(&fresh_snap);
            client.set_lookup_hook(move |call_num, timeout, _| {
                if call_num == 1 {
                    assert!(
                        timeout <= Duration::from_secs(1),
                        "expected 1 s leader budget, got {timeout:?}"
                    );
                    {
                        let (lock, cv) = &*entered_hook;
                        *lock.lock().unwrap() = true;
                        cv.notify_all();
                    }
                    let (lock, cv) = &*release_hook;
                    let mut released = lock.lock().unwrap();
                    let wait_deadline = Instant::now() + Duration::from_secs(5);
                    while !*released {
                        let rem = wait_deadline.saturating_duration_since(Instant::now());
                        assert!(!rem.is_zero(), "timed out waiting for release_leader");
                        let (guard, _) = cv.wait_timeout(released, rem).unwrap();
                        released = guard;
                    }
                    DiscoveryOutcome::Unavailable {
                        reason,
                        quorum_unavailable,
                        detail: format!("early break on {reason:?}"),
                    }
                } else {
                    DiscoveryOutcome::Ok(Arc::clone(&fresh_hook))
                }
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            let l_hub = Arc::clone(&hub);
            let leader = thread::spawn(move || {
                l_hub.refresh_for_read(Duration::from_secs(1), &LookupAbortHandle::new())
            });

            {
                let (lock, cv) = &*leader_entered;
                let mut entered = lock.lock().unwrap();
                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while !*entered {
                    let rem = wait_deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for leader to enter");
                    let (guard, _) = cv.wait_timeout(entered, rem).unwrap();
                    entered = guard;
                }
            }

            let f_hub = Arc::clone(&hub);
            let follower = thread::spawn(move || {
                f_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            {
                let (lock, cv) = &*release_leader;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }

            let leader_out = leader.join().unwrap();
            assert!(matches!(
                leader_out,
                DiscoveryOutcome::Unavailable {
                    reason: r,
                    quorum_unavailable: q,
                    ..
                } if r == reason && q == quorum_unavailable
            ));

            let follower_out = follower.join().unwrap();
            assert!(
                matches!(follower_out, DiscoveryOutcome::Ok(s) if Arc::ptr_eq(&s, &fresh_snap)),
                "follower must elect a new leader and recover for ({reason:?}, quorum_unavailable={quorum_unavailable})"
            );
            assert_eq!(client.lookup_calls.load(Ordering::SeqCst), 2);
            assert!(Arc::ptr_eq(
                hub.latest_snapshot().unwrap().as_ref().unwrap(),
                &fresh_snap
            ));
        }
    }

    #[test]
    fn refresh_for_read_equal_deadline_short_budget_cohort_coalesces_unavailable() {
        let client = MockDiscoveryClient::new();
        let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

        let entered_hook = Arc::clone(&leader_entered);
        let release_hook = Arc::clone(&release_leader);
        client.set_lookup_hook(move |_call_num, timeout, _| {
            assert!(
                timeout < Duration::from_secs(5),
                "expected 3 s cohort budget (< 5 s lookup_timeout), got {timeout:?}"
            );
            {
                let (lock, cv) = &*entered_hook;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }
            let (lock, cv) = &*release_hook;
            let mut released = lock.lock().unwrap();
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !*released {
                let rem = wait_deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for release_leader");
                let (guard, _) = cv.wait_timeout(released, rem).unwrap();
                released = guard;
            }
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::BootPending,
                quorum_unavailable: false,
                detail: "coordinator still booting".to_string(),
            }
        });

        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();

        // Share a single target deadline 3 s out (< 5 s lookup_timeout) so both
        // threads form an equal-deadline short-budget cohort regardless of spawn jitter.
        let cohort_deadline = Instant::now() + Duration::from_secs(3);

        let l_hub = Arc::clone(&hub);
        let leader = thread::spawn(move || {
            let budget = cohort_deadline.saturating_duration_since(Instant::now());
            l_hub.refresh_for_read(budget, &LookupAbortHandle::new())
        });

        {
            let (lock, cv) = &*leader_entered;
            let mut entered = lock.lock().unwrap();
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !*entered {
                let rem = wait_deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for leader to enter");
                let (guard, _) = cv.wait_timeout(entered, rem).unwrap();
                entered = guard;
            }
        }

        let f_hub = Arc::clone(&hub);
        let follower = thread::spawn(move || {
            let budget = cohort_deadline.saturating_duration_since(Instant::now());
            f_hub.refresh_for_read(budget, &LookupAbortHandle::new())
        });
        wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

        {
            let (lock, cv) = &*release_leader;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }

        assert!(matches!(
            leader.join().unwrap(),
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::BootPending,
                quorum_unavailable: false,
                ..
            }
        ));
        assert!(matches!(
            follower.join().unwrap(),
            DiscoveryOutcome::Unavailable {
                reason: ReasonCode::BootPending,
                quorum_unavailable: false,
                ..
            }
        ));
        assert_eq!(
            client.lookup_calls.load(Ordering::SeqCst),
            1,
            "equal-deadline short-budget cohort must coalesce on BootPending"
        );
    }

    #[test]
    fn refresh_for_read_staggered_short_budget_readers_coalesce_unavailable() {
        for (reason, quorum_unavailable) in [
            (ReasonCode::AuthorityUnavailable, false),
            (ReasonCode::AuthorityUnavailable, true),
            (ReasonCode::BootPending, false),
            (ReasonCode::CapacityExhausted, false),
        ] {
            let client = MockDiscoveryClient::new();
            let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

            let entered_hook = Arc::clone(&leader_entered);
            let release_hook = Arc::clone(&release_leader);
            client.set_lookup_hook(move |_call_num, timeout, _| {
                assert!(
                    timeout < Duration::from_secs(5),
                    "expected 3 s leader budget (< 5 s lookup_timeout), got {timeout:?}"
                );
                {
                    let (lock, cv) = &*entered_hook;
                    *lock.lock().unwrap() = true;
                    cv.notify_all();
                }
                let (lock, cv) = &*release_hook;
                let mut released = lock.lock().unwrap();
                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while !*released {
                    let rem = wait_deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for release_leader");
                    let (guard, _) = cv.wait_timeout(released, rem).unwrap();
                    released = guard;
                }
                DiscoveryOutcome::Unavailable {
                    reason,
                    quorum_unavailable,
                    detail: format!("staggered outage on {reason:?}"),
                }
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            let l_hub = Arc::clone(&hub);
            let leader = thread::spawn(move || {
                l_hub.refresh_for_read(Duration::from_secs(3), &LookupAbortHandle::new())
            });

            {
                let (lock, cv) = &*leader_entered;
                let mut entered = lock.lock().unwrap();
                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while !*entered {
                    let rem = wait_deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for leader to enter");
                    let (guard, _) = cv.wait_timeout(entered, rem).unwrap();
                    entered = guard;
                }
            }

            // Spawn two staggered 3 s followers >= 100 ms apart so their wall-clock deadlines
            // exceed the leader's deadline by > MIN_DISCOVERY_RETRY_BACKOFF while running with
            // the same 3 s budget.
            thread::sleep(Duration::from_millis(100));
            let f1_hub = Arc::clone(&hub);
            let follower1 = thread::spawn(move || {
                f1_hub.refresh_for_read(Duration::from_secs(3), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            thread::sleep(Duration::from_millis(100));
            let f2_hub = Arc::clone(&hub);
            let follower2 = thread::spawn(move || {
                f2_hub.refresh_for_read(Duration::from_secs(3), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 2, Duration::from_secs(2));

            {
                let (lock, cv) = &*release_leader;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }

            for out in [
                leader.join().unwrap(),
                follower1.join().unwrap(),
                follower2.join().unwrap(),
            ] {
                assert!(matches!(
                    out,
                    DiscoveryOutcome::Unavailable {
                        reason: r,
                        quorum_unavailable: q,
                        ..
                    } if r == reason && q == quorum_unavailable
                ));
            }
            assert_eq!(
                client.lookup_calls.load(Ordering::SeqCst),
                1,
                "staggered 3 s readers must coalesce to 1 lookup for ({reason:?}, quorum_unavailable={quorum_unavailable})"
            );
        }
    }

    #[test]
    fn refresh_for_read_staggered_full_budget_readers_coalesce_after_short_leader_handoff() {
        fn wait_flag(gate: &(Mutex<bool>, Condvar), label: &str) {
            let (lock, cv) = gate;
            let mut flag = lock.lock().unwrap();
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !*flag {
                let rem = wait_deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for {label}");
                let (guard, _) = cv.wait_timeout(flag, rem).unwrap();
                flag = guard;
            }
        }

        fn set_flag(gate: &(Mutex<bool>, Condvar)) {
            let (lock, cv) = gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }

        for (reason, quorum_unavailable) in [
            (ReasonCode::AuthorityUnavailable, true),
            (ReasonCode::BootPending, false),
            (ReasonCode::CapacityExhausted, false),
            (ReasonCode::RequestTimeout, false),
        ] {
            let client = MockDiscoveryClient::new();
            let call1_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_call1 = Arc::new((Mutex::new(false), Condvar::new()));
            let call2_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_call2 = Arc::new((Mutex::new(false), Condvar::new()));
            let call3_entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release_call3 = Arc::new((Mutex::new(false), Condvar::new()));

            let c1_in = Arc::clone(&call1_entered);
            let c1_rel = Arc::clone(&release_call1);
            let c2_in = Arc::clone(&call2_entered);
            let c2_rel = Arc::clone(&release_call2);
            let c3_in = Arc::clone(&call3_entered);
            let c3_rel = Arc::clone(&release_call3);

            client.set_lookup_hook(move |call_num, timeout, _| {
                match call_num {
                    1 => {
                        assert!(
                            timeout <= Duration::from_secs(1),
                            "expected 1 s initial leader budget, got {timeout:?}"
                        );
                        set_flag(&c1_in);
                        wait_flag(&c1_rel, "release_call1");
                    }
                    2 => {
                        assert!(
                            timeout < Duration::from_secs(5)
                                && timeout >= Duration::from_millis(2_500),
                            "expected ~4.9 s handoff leader budget (< 5 s lookup_timeout), got {timeout:?}"
                        );
                        set_flag(&c2_in);
                        wait_flag(&c2_rel, "release_call2");
                    }
                    3 => {
                        assert!(
                            timeout >= Duration::from_secs(3),
                            "expected full ~5 s budget in subsequent wave, got {timeout:?}"
                        );
                        set_flag(&c3_in);
                        wait_flag(&c3_rel, "release_call3");
                    }
                    other => panic!("unexpected extra lookup call #{other} (coalescing broken)"),
                }
                DiscoveryOutcome::Unavailable {
                    reason,
                    quorum_unavailable,
                    detail: format!("outage on call #{call_num} ({reason:?})"),
                }
            });

            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                test_data_plane_roots(),
                Duration::from_secs(30),
            )
            .unwrap();

            // Wave 1: initial 1 s leader hands off to a 5 s follower (~4.9 s remaining budget).
            let l1_hub = Arc::clone(&hub);
            let short_leader = thread::spawn(move || {
                l1_hub.refresh_for_read(Duration::from_secs(1), &LookupAbortHandle::new())
            });
            wait_flag(&call1_entered, "call1_entered");

            let f_handoff_hub = Arc::clone(&hub);
            let handoff_follower = thread::spawn(move || {
                f_handoff_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));
            set_flag(&release_call1);

            wait_flag(&call2_entered, "call2_entered");

            // Staggered 5 s followers arriving >= 100 ms apart behind the ~4.9 s handoff leader
            // must coalesce with it rather than re-electing.
            thread::sleep(Duration::from_millis(100));
            let fb_hub = Arc::clone(&hub);
            let staggered_b = thread::spawn(move || {
                fb_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            thread::sleep(Duration::from_millis(100));
            let fc_hub = Arc::clone(&hub);
            let staggered_c = thread::spawn(move || {
                fc_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 2, Duration::from_secs(2));

            set_flag(&release_call2);

            for out in [
                short_leader.join().unwrap(),
                handoff_follower.join().unwrap(),
                staggered_b.join().unwrap(),
                staggered_c.join().unwrap(),
            ] {
                assert!(matches!(
                    out,
                    DiscoveryOutcome::Unavailable {
                        reason: r,
                        quorum_unavailable: q,
                        ..
                    } if r == reason && q == quorum_unavailable
                ));
            }
            assert_eq!(
                client.lookup_calls.load(Ordering::SeqCst),
                2,
                "staggered 5 s followers must coalesce behind ~4.9 s handoff leader for ({reason:?}, quorum_unavailable={quorum_unavailable})"
            );

            // Wave 2: a subsequent staggered 5 s wave also coalesces cleanly (no lingering taint).
            let w2_l_hub = Arc::clone(&hub);
            let wave2_leader = thread::spawn(move || {
                w2_l_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_flag(&call3_entered, "call3_entered");

            thread::sleep(Duration::from_millis(100));
            let w2_f_hub = Arc::clone(&hub);
            let wave2_follower = thread::spawn(move || {
                w2_f_hub.refresh_for_read(Duration::from_secs(5), &LookupAbortHandle::new())
            });
            wait_for_parked_refresh_followers(&hub, 1, Duration::from_secs(2));

            set_flag(&release_call3);

            for out in [wave2_leader.join().unwrap(), wave2_follower.join().unwrap()] {
                assert!(matches!(
                    out,
                    DiscoveryOutcome::Unavailable {
                        reason: r,
                        quorum_unavailable: q,
                        ..
                    } if r == reason && q == quorum_unavailable
                ));
            }
            assert_eq!(
                client.lookup_calls.load(Ordering::SeqCst),
                3,
                "subsequent staggered 5 s wave must coalesce to 1 additional lookup for ({reason:?}, quorum_unavailable={quorum_unavailable})"
            );
        }
    }

    #[test]
    fn shared_client_lookup_advance_notifies_subscribers_outside_lock_in_cursor_order() {
        let client = MockDiscoveryClient::new();
        let hub = SharedDiscoveryHub::new(
            Arc::clone(&client) as Arc<dyn DiscoveryClient>,
            test_data_plane_roots(),
            Duration::from_secs(30),
        )
        .unwrap();
        let shared = hub.shared_client();

        // Register a subscriber whose callback re-enters hub.latest_snapshot() to prove
        // `hub.state` is not held during lookup fan-out.
        let hub_for_cb = Arc::clone(&hub);
        let reentered = Arc::new(AtomicBool::new(false));
        let reentered_cb = Arc::clone(&reentered);
        let sub = RecordingListener::with_callback(move |ev| {
            if matches!(ev, WatchNotification::Snapshot(_)) {
                assert!(hub_for_cb.latest_snapshot().unwrap().is_some());
                reentered_cb.store(true, Ordering::SeqCst);
            }
        });
        let _h = shared
            .watch(None, Duration::ZERO, sub.as_listener(), None)
            .unwrap();

        let snap1 = make_snapshot(1, vec![make_server(NODE_1, 9009, "az-1", true)]);
        let snap1_hook = Arc::clone(&snap1);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap1_hook)));
        assert!(matches!(
            shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new()),
            DiscoveryOutcome::Ok(_)
        ));
        assert!(reentered.load(Ordering::SeqCst));
        let evs1 = sub.take_events();
        assert_eq!(evs1.len(), 1);
        assert!(matches!(&evs1[0], WatchNotification::Snapshot(s) if s.cursor.index == nz(1)));

        // A second lookup advancing to index 2 (e.g. NoActive withdrawal while watch is disconnected)
        // must immediately fan out to active subscribers.
        let snap2 = make_snapshot(2, vec![]);
        let snap2_hook = Arc::clone(&snap2);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap2_hook)));
        assert!(matches!(
            shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new()),
            DiscoveryOutcome::Ok(_)
        ));
        let evs2 = sub.take_events();
        assert_eq!(evs2.len(), 1);
        assert!(matches!(&evs2[0], WatchNotification::Snapshot(s) if s.cursor.index == nz(2)));

        // Equal cursor or historical-prefix lookup does not emit duplicate or regressed snapshots.
        let snap1_old = Arc::clone(&snap1);
        client.set_lookup_hook(move |_, _, _| DiscoveryOutcome::Ok(Arc::clone(&snap1_old)));
        assert!(matches!(
            shared.lookup_fresh(Duration::from_secs(1), &LookupAbortHandle::new()),
            DiscoveryOutcome::Ok(_)
        ));
        assert!(sub.take_events().is_empty());
    }
}
