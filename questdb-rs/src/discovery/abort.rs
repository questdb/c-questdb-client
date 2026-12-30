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

//! Seam 2 cancellation primitive (`LookupAbortHandle`) separating permanent shutdown
//! from per-attempt cancellation with `< 50 ms` cross-platform wakeup.

use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// Upper bound on each `Condvar::wait_timeout` slice in [`LookupAbortHandle::wait_condvar_until`].
///
/// `abort()` cannot lock an external caller's mutex before calling `condvar.notify_all()`, so a
/// narrow race exists between checking `is_aborted()` and entering `wait_timeout`. Capping each
/// slice at 10 ms guarantees `< 50 ms` wakeup even if `abort()` fires in that window, while the
/// common case wakes immediately on `notify_all()`.
const CONDVAR_ABORT_SLICE: Duration = Duration::from_millis(10);

/// Result of [`LookupAbortHandle::wait_condvar_until`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum AbortWaitOutcome {
    Ready,
    TimedOut,
    Aborted,
}

enum WakeTarget {
    Condvar(Weak<Condvar>),
    Callback(Arc<dyn Fn() + Send + Sync>),
}

struct AbortInner {
    aborted: AtomicBool,
    sleep_lock: Mutex<bool>,
    sleep_cv: Arc<Condvar>,
    #[cfg(test)]
    sleep_waiters: std::sync::atomic::AtomicUsize,
    children: Mutex<Vec<Weak<AbortInner>>>,
    next_target_id: AtomicU64,
    wake_targets: Mutex<HashMap<u64, WakeTarget>>,
}

impl AbortInner {
    fn new(aborted: bool) -> Self {
        Self {
            aborted: AtomicBool::new(aborted),
            sleep_lock: Mutex::new(aborted),
            sleep_cv: Arc::new(Condvar::new()),
            #[cfg(test)]
            sleep_waiters: std::sync::atomic::AtomicUsize::new(0),
            children: Mutex::new(Vec::new()),
            next_target_id: AtomicU64::new(1),
            wake_targets: Mutex::new(HashMap::new()),
        }
    }
}

/// RAII guard unregistering a wake target on drop so `abort()` never touches closed OS handles.
#[allow(dead_code)]
pub(crate) struct WakeRegistration {
    inner: Weak<AbortInner>,
    target_id: u64,
}

impl Drop for WakeRegistration {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let mut targets = inner
                .wake_targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            targets.remove(&self.target_id);
        }
    }
}

/// Hierarchical cancellation handle for discovery lookups, watches, and data-plane dials.
#[derive(Clone)]
pub(crate) struct LookupAbortHandle {
    inner: Arc<AbortInner>,
}

impl Debug for LookupAbortHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupAbortHandle")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl LookupAbortHandle {
    /// Creates a fresh un-aborted root handle.
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(AbortInner::new(false)),
        }
    }

    fn new_aborted() -> Self {
        Self {
            inner: Arc::new(AbortInner::new(true)),
        }
    }

    /// Creates a per-attempt child handle.
    ///
    /// Tripping the child does not trip `self`; tripping `self` immediately cascades to all live
    /// children.
    #[allow(dead_code)]
    pub(crate) fn child(&self) -> Self {
        if self.is_aborted() {
            return Self::new_aborted();
        }
        let child = Self::new();
        let parent_aborted = {
            let mut children = self
                .inner
                .children
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.inner.aborted.load(Ordering::Acquire) {
                true
            } else {
                // Prune finished attempt handles so long-lived roots do not accumulate dead refs.
                children.retain(|weak| weak.strong_count() > 0);
                children.push(Arc::downgrade(&child.inner));
                false
            }
        };
        if parent_aborted {
            child.abort();
        }
        child
    }

    /// Trips this handle and cascades to all live descendants, waking all registered waiters
    /// strictly outside internal locks.
    pub(crate) fn abort(&self) {
        let mut stack = vec![Arc::clone(&self.inner)];
        while let Some(node) = stack.pop() {
            if node.aborted.swap(true, Ordering::AcqRel) {
                continue;
            }
            {
                let mut sleep_aborted = node
                    .sleep_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *sleep_aborted = true;
            }
            node.sleep_cv.notify_all();

            let targets: Vec<WakeTarget> = {
                let mut guard = node
                    .wake_targets
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.drain().map(|(_, target)| target).collect()
            };
            for target in targets {
                match target {
                    WakeTarget::Condvar(weak_cv) => {
                        if let Some(cv) = weak_cv.upgrade() {
                            cv.notify_all();
                        }
                    }
                    WakeTarget::Callback(cb) => cb(),
                }
            }

            let children: Vec<Weak<AbortInner>> = {
                let mut guard = node
                    .children
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                std::mem::take(&mut *guard)
            };
            for weak_child in children {
                if let Some(child_inner) = weak_child.upgrade() {
                    stack.push(child_inner);
                }
            }
        }
    }

    /// Returns `true` if this handle (or an ancestor) has been aborted.
    pub(crate) fn is_aborted(&self) -> bool {
        self.inner.aborted.load(Ordering::Acquire)
    }

    /// Sleeps until `deadline` or until `abort()` fires (`< 50 ms` wakeup).
    ///
    /// Returns `true` if aborted before `deadline`, `false` if `deadline` elapsed.
    #[allow(dead_code)]
    pub(crate) fn sleep_until(&self, deadline: Instant) -> bool {
        if self.is_aborted() {
            return true;
        }
        let mut guard = self
            .inner
            .sleep_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if *guard || self.inner.aborted.load(Ordering::Acquire) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let rem = deadline.saturating_duration_since(now);
            #[cfg(test)]
            self.inner.sleep_waiters.fetch_add(1, Ordering::Release);
            let (next_guard, _) = self
                .inner
                .sleep_cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            #[cfg(test)]
            self.inner.sleep_waiters.fetch_sub(1, Ordering::Release);
            guard = next_guard;
        }
    }

    /// Blocks a test caller until another thread has entered `sleep_cv.wait_timeout` inside
    /// [`Self::sleep_until`], preventing fast-path bypass in wakeup tests.
    #[cfg(test)]
    pub(crate) fn wait_until_sleeping(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        while self.inner.sleep_waiters.load(Ordering::Acquire) == 0 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker to enter sleep_until"
            );
            if spins < 16 {
                spins += 1;
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        // Acquiring and dropping sleep_lock proves the worker has released it inside wait_timeout.
        let _guard = self
            .inner
            .sleep_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    fn register_condvar(&self, condvar: &Arc<Condvar>) -> WakeRegistration {
        let id = self.inner.next_target_id.fetch_add(1, Ordering::Relaxed);
        let already_aborted = {
            let mut targets = self
                .inner
                .wake_targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.inner.aborted.load(Ordering::Acquire) {
                true
            } else {
                targets.insert(id, WakeTarget::Condvar(Arc::downgrade(condvar)));
                false
            }
        };
        if already_aborted {
            condvar.notify_all();
            WakeRegistration {
                inner: Weak::new(),
                target_id: 0,
            }
        } else {
            WakeRegistration {
                inner: Arc::downgrade(&self.inner),
                target_id: id,
            }
        }
    }

    /// Waits on `(mutex, condvar)` while `predicate(&guard)` holds until `deadline` or `abort()`
    /// fires (`< 50 ms` wakeup), recovering from poisoned mutexes and registering `condvar` with
    /// an RAII guard so `abort()` notifies `condvar` outside lock.
    #[allow(dead_code)]
    pub(crate) fn wait_condvar_until<'a, T, F>(
        &self,
        mutex: &'a Mutex<T>,
        condvar: &Arc<Condvar>,
        deadline: Instant,
        mut predicate: F,
    ) -> (MutexGuard<'a, T>, AbortWaitOutcome)
    where
        F: FnMut(&T) -> bool,
    {
        let mut guard = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_aborted() {
            return (guard, AbortWaitOutcome::Aborted);
        }
        if !predicate(&*guard) {
            return (guard, AbortWaitOutcome::Ready);
        }

        let _reg = self.register_condvar(condvar);
        loop {
            if self.is_aborted() {
                return (guard, AbortWaitOutcome::Aborted);
            }
            if !predicate(&*guard) {
                return (guard, AbortWaitOutcome::Ready);
            }
            let now = Instant::now();
            if now >= deadline {
                return (guard, AbortWaitOutcome::TimedOut);
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(CONDVAR_ABORT_SLICE);
            let (next_guard, _) = condvar
                .wait_timeout(guard, slice)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next_guard;
        }
    }

    /// Registers an owned OS wake callback invoked outside lock on `abort()`, returning an RAII
    /// [`WakeRegistration`] that unregisters the callback on drop.
    #[allow(dead_code)]
    pub(crate) fn register_wake_callback(
        &self,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> WakeRegistration {
        let id = self.inner.next_target_id.fetch_add(1, Ordering::Relaxed);
        let already_aborted = {
            let mut targets = self
                .inner
                .wake_targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.inner.aborted.load(Ordering::Acquire) {
                true
            } else {
                targets.insert(id, WakeTarget::Callback(Arc::clone(&wake)));
                false
            }
        };
        if already_aborted {
            wake();
            WakeRegistration {
                inner: Weak::new(),
                target_id: 0,
            }
        } else {
            WakeRegistration {
                inner: Arc::downgrade(&self.inner),
                target_id: id,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    fn wait_until_wake_target_registered(abort: &LookupAbortHandle, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut spins = 0usize;
        loop {
            let registered = !abort
                .inner
                .wake_targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty();
            if registered {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for condvar wake target registration"
            );
            if spins < 16 {
                spins += 1;
                thread::yield_now();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn child_abort_isolates_parent_while_parent_abort_cascades() {
        let root = LookupAbortHandle::new();
        let attempt1 = root.child();
        let attempt2 = root.child();
        let grandchild = attempt2.child();

        // Tripping attempt1 does not trip root or sibling attempt2.
        attempt1.abort();
        assert!(attempt1.is_aborted());
        assert!(!root.is_aborted());
        assert!(!attempt2.is_aborted());
        assert!(!grandchild.is_aborted());

        // Tripping root cascades immediately to attempt2 and grandchild.
        root.abort();
        assert!(root.is_aborted());
        assert!(attempt2.is_aborted());
        assert!(grandchild.is_aborted());

        // A child minted after root abort starts already aborted.
        let late_child = root.child();
        assert!(late_child.is_aborted());
    }

    #[test]
    fn child_prunes_dropped_attempt_handles() {
        let root = LookupAbortHandle::new();
        for _ in 0..256 {
            let attempt = root.child();
            drop(attempt);
        }
        let live = root.child();
        let len = root.inner.children.lock().unwrap().len();
        assert_eq!(len, 1);
        drop(live);
    }

    #[test]
    fn sleep_until_wakes_on_abort_and_reports_timeout() {
        let root = LookupAbortHandle::new();
        let child = root.child();

        // Short timeout without abort returns false.
        assert!(!child.sleep_until(Instant::now() + Duration::from_millis(5)));

        // Aborted parent wakes a sleeping child well before the 10 s deadline.
        let worker_child = child.clone();
        let handle = thread::spawn(move || {
            worker_child.sleep_until(Instant::now() + Duration::from_secs(10))
        });

        child.wait_until_sleeping(Duration::from_secs(2));
        let abort_start = Instant::now();
        root.abort();
        let aborted = handle.join().unwrap();
        assert!(aborted);
        assert!(
            abort_start.elapsed() < Duration::from_secs(1),
            "expected prompt wakeup after abort, got {:?}",
            abort_start.elapsed()
        );
    }

    #[test]
    fn wait_condvar_until_handles_ready_timeout_abort_and_poisoned_mutex() {
        let abort = LookupAbortHandle::new();
        let mutex = Arc::new(Mutex::new(false));
        let cv = Arc::new(Condvar::new());

        // Fast-path Ready when predicate is already false.
        {
            *mutex.lock().unwrap() = true;
            let (guard, outcome) = abort.wait_condvar_until(
                &mutex,
                &cv,
                Instant::now() + Duration::from_secs(5),
                |ready| !*ready,
            );
            assert_eq!(outcome, AbortWaitOutcome::Ready);
            assert!(*guard);
        }

        // TimedOut when predicate stays true past deadline.
        {
            *mutex.lock().unwrap() = false;
            let (guard, outcome) = abort.wait_condvar_until(
                &mutex,
                &cv,
                Instant::now() + Duration::from_millis(15),
                |ready| !*ready,
            );
            assert_eq!(outcome, AbortWaitOutcome::TimedOut);
            assert!(!*guard);
        }

        // Wakes promptly on signal -> Ready after entering condvar wait_timeout.
        {
            let m2 = Arc::clone(&mutex);
            let cv2 = Arc::clone(&cv);
            let a2 = abort.clone();
            let t = thread::spawn(move || {
                let (guard, outcome) = a2.wait_condvar_until(
                    &m2,
                    &cv2,
                    Instant::now() + Duration::from_secs(5),
                    |ready| !*ready,
                );
                (*guard, outcome)
            });
            wait_until_wake_target_registered(&abort, Duration::from_secs(2));
            let t0 = Instant::now();
            {
                // Acquiring mutex after wake_target registration confirms worker is in wait_timeout.
                let mut g = mutex.lock().unwrap();
                *g = true;
                cv.notify_all();
            }
            let (ready, outcome) = t.join().unwrap();
            assert!(ready);
            assert_eq!(outcome, AbortWaitOutcome::Ready);
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "expected prompt wakeup on signal, got {:?}",
                t0.elapsed()
            );
        }

        // Wakes promptly on abort -> Aborted after entering condvar wait_timeout.
        {
            *mutex.lock().unwrap() = false;
            let m2 = Arc::clone(&mutex);
            let cv2 = Arc::clone(&cv);
            let a2 = abort.clone();
            let t = thread::spawn(move || {
                let (_guard, outcome) = a2.wait_condvar_until(
                    &m2,
                    &cv2,
                    Instant::now() + Duration::from_secs(10),
                    |ready| !*ready,
                );
                outcome
            });
            wait_until_wake_target_registered(&abort, Duration::from_secs(2));
            // Acquiring and releasing mutex confirms worker has entered condvar.wait_timeout.
            drop(mutex.lock().unwrap());
            let t0 = Instant::now();
            abort.abort();
            let outcome = t.join().unwrap();
            assert_eq!(outcome, AbortWaitOutcome::Aborted);
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "expected prompt wakeup on abort, got {:?}",
                t0.elapsed()
            );
        }

        // Recovers cleanly from a poisoned mutex.
        let poisoned_mutex = Arc::new(Mutex::new(true));
        let pm2 = Arc::clone(&poisoned_mutex);
        let _ = thread::spawn(move || {
            let _g = pm2.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(poisoned_mutex.is_poisoned());
        let fresh_abort = LookupAbortHandle::new();
        let (guard, outcome) = fresh_abort.wait_condvar_until(
            &poisoned_mutex,
            &cv,
            Instant::now() + Duration::from_secs(1),
            |ready| !*ready,
        );
        assert_eq!(outcome, AbortWaitOutcome::Ready);
        assert!(*guard);
    }

    #[test]
    fn register_wake_callback_unregisters_on_drop_and_allows_reentrant_abort() {
        let abort = LookupAbortHandle::new();
        let calls_dropped = Arc::new(AtomicUsize::new(0));
        let calls_active = Arc::new(AtomicUsize::new(0));

        // Dropping registration prevents callback invocation on abort().
        let c1 = Arc::clone(&calls_dropped);
        let reg1 = abort.register_wake_callback(Arc::new(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        }));
        drop(reg1);

        // Active callback fires once and may re-enter abort() without deadlocking.
        let c2 = Arc::clone(&calls_active);
        let abort_clone = abort.clone();
        let _reg2 = abort.register_wake_callback(Arc::new(move || {
            c2.fetch_add(1, Ordering::SeqCst);
            abort_clone.abort();
        }));

        abort.abort();
        abort.abort();
        assert_eq!(calls_dropped.load(Ordering::SeqCst), 0);
        assert_eq!(calls_active.load(Ordering::SeqCst), 1);

        // Registering after abort invokes the callback immediately outside lock.
        let calls_late = Arc::new(AtomicUsize::new(0));
        let c3 = Arc::clone(&calls_late);
        let _reg3 = abort.register_wake_callback(Arc::new(move || {
            c3.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(calls_late.load(Ordering::SeqCst), 1);
    }
}
