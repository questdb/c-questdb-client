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

//! Zero-I/O write-connect fencer shared by standalone and pooled managed QWP writers.
//!
//! Write dials are authorized strictly from fresh linearizable coordinator lookups
//! returning an active primary binding. Watch updates advance the high-water cursor
//! and abort superseded, forked, or shut-down dials outside the fencer mutex, while
//! [`ConnectAttempt::commit_before_write`] closes the post-HTTP-101 race atomically
//! before the first QWP byte is transmitted.

use crate::discovery::{
    Binding, Cursor, CursorRelation, DiscoveryOutcome, DiscoverySnapshot, LookupAbortHandle,
    PrimaryProjection, ReasonCode, WatchListener, WatchNotification, WireErrorCode,
    validate_cursor_progression, validate_historical_prefix,
};
use crate::error::{Error, ErrorCode, Result};
use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex, MutexGuard};

// Used by `ManagedFencerWatchListener::on_notification` until managed watch wiring lands.
#[allow(dead_code)]
const MAX_LOG_DETAIL_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelReason {
    Superseded,
    RaftFork,
    Shutdown,
}

struct TrackedAttempt {
    cursor: Cursor,
    binding: Arc<Binding>,
    abort: LookupAbortHandle,
    cancelled_reason: Option<CancelReason>,
}

struct FencerState {
    high_water: Option<Cursor>,
    high_water_snapshot: Option<Arc<DiscoverySnapshot>>,
    latched_fork: Option<Error>,
    shutdown: bool,
    next_attempt_id: u64,
    in_flight: HashMap<u64, TrackedAttempt>,
}

enum SnapshotStep {
    Advanced,
    Duplicate,
    HistoricalPrefix,
}

impl FencerState {
    fn new() -> Self {
        Self {
            high_water: None,
            high_water_snapshot: None,
            latched_fork: None,
            shutdown: false,
            next_attempt_id: 1,
            in_flight: HashMap::new(),
        }
    }

    fn allocate_attempt_id(&mut self) -> u64 {
        loop {
            let id = self.next_attempt_id;
            self.next_attempt_id = self.next_attempt_id.wrapping_add(1);
            if !self.in_flight.contains_key(&id) {
                return id;
            }
        }
    }

    fn cancel_superseded_attempts(
        &mut self,
        new_primary: &PrimaryProjection,
        to_abort: &mut Vec<LookupAbortHandle>,
    ) {
        let new_binding = match new_primary {
            PrimaryProjection::Active { binding } => Some(binding.as_ref()),
            PrimaryProjection::NoActive { .. } | PrimaryProjection::BindingRefused { .. } => None,
        };

        for attempt in self.in_flight.values_mut() {
            let matches_new = new_binding.is_some_and(|b| attempt.binding.as_ref() == b);
            if !matches_new {
                // Never downgrade a higher-priority Shutdown or RaftFork reason.
                attempt
                    .cancelled_reason
                    .get_or_insert(CancelReason::Superseded);
                to_abort.push(attempt.abort.clone());
            }
        }
    }

    fn latch_fork_and_collect(
        &mut self,
        fork_err: Error,
        to_abort: &mut Vec<LookupAbortHandle>,
    ) -> Error {
        let normalized = normalize_raft_fork_error(fork_err);
        let latched = self
            .latched_fork
            .get_or_insert_with(|| normalized.clone())
            .clone();

        for attempt in self.in_flight.values_mut() {
            if attempt.cancelled_reason != Some(CancelReason::Shutdown) {
                attempt.cancelled_reason = Some(CancelReason::RaftFork);
            }
            to_abort.push(attempt.abort.clone());
        }

        latched
    }

    fn apply_snapshot(
        &mut self,
        snapshot: &Arc<DiscoverySnapshot>,
        to_abort: &mut Vec<LookupAbortHandle>,
    ) -> Result<SnapshotStep> {
        let Some(ref hw) = self.high_water else {
            self.high_water = Some(snapshot.cursor.clone());
            self.high_water_snapshot = Some(Arc::clone(snapshot));
            return Ok(SnapshotStep::Advanced);
        };

        match validate_cursor_progression(hw, &snapshot.cursor) {
            Ok(CursorRelation::Newer) => {
                self.high_water = Some(snapshot.cursor.clone());
                self.high_water_snapshot = Some(Arc::clone(snapshot));
                self.cancel_superseded_attempts(&snapshot.primary, to_abort);
                Ok(SnapshotStep::Advanced)
            }
            Ok(CursorRelation::Duplicate) => {
                let matches = self
                    .high_water_snapshot
                    .as_ref()
                    .is_some_and(|hw_snap| hw_snap.canonically_equal(snapshot));
                if matches {
                    Ok(SnapshotStep::Duplicate)
                } else {
                    let fork = Error::new(
                        ErrorCode::ProtocolError,
                        format!(
                            "coordinator Raft history fork: conflicting snapshot at cursor index {}",
                            snapshot.cursor.index
                        ),
                    )
                    .with_raft_history_fork();
                    Err(self.latch_fork_and_collect(fork, to_abort))
                }
            }
            Err(progression_err) => {
                if snapshot.cursor.index < hw.index {
                    match validate_historical_prefix(&snapshot.cursor, hw) {
                        Ok(()) => Ok(SnapshotStep::HistoricalPrefix),
                        Err(prefix_fork) => Err(self.latch_fork_and_collect(prefix_fork, to_abort)),
                    }
                } else {
                    Err(self.latch_fork_and_collect(progression_err, to_abort))
                }
            }
        }
    }
}

struct FencerInner {
    state: Mutex<FencerState>,
}

impl FencerInner {
    fn lock_state(&self) -> MutexGuard<'_, FencerState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Coordinates write-dial authorization and cancellation across fresh lookups and watches.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct ManagedConnectFencer {
    inner: Arc<FencerInner>,
}

impl Debug for ManagedConnectFencer {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let state = self.inner.lock_state();
        f.debug_struct("ManagedConnectFencer")
            .field(
                "high_water_index",
                &state.high_water.as_ref().map(|c| c.index),
            )
            .field("latched_fork", &state.latched_fork.is_some())
            .field("shutdown", &state.shutdown)
            .field("in_flight_count", &state.in_flight.len())
            .finish()
    }
}

impl Default for ManagedConnectFencer {
    fn default() -> Self {
        Self::new()
    }
}

impl ManagedConnectFencer {
    /// Creates an empty fencer with no observed topology and no active attempts.
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(FencerInner {
                state: Mutex::new(FencerState::new()),
            }),
        }
    }

    /// Authorizes a write dial strictly from a fresh lookup outcome carrying an active primary.
    ///
    /// Non-`Ok` outcomes fail closed with zero cached fallback. Any superseded or forked
    /// in-flight attempts are aborted strictly outside the fencer mutex.
    #[allow(dead_code)]
    pub(crate) fn begin_connect(
        &self,
        outcome: DiscoveryOutcome,
        attempt_abort: LookupAbortHandle,
    ) -> Result<ConnectAttempt> {
        let mut to_abort = Vec::new();
        let result = {
            let mut state = self.inner.lock_state();
            if state.shutdown {
                Err(shutdown_error())
            } else if let Some(ref fork_err) = state.latched_fork {
                Err(fork_err.clone())
            } else {
                match outcome {
                    DiscoveryOutcome::Unavailable {
                        reason,
                        quorum_unavailable,
                        detail,
                    } => Err(unavailable_error(reason, quorum_unavailable, &detail)),
                    DiscoveryOutcome::Refused {
                        error_code,
                        reason,
                        http_status,
                        detail,
                    } => Err(refused_error(error_code, reason, http_status, &detail)),
                    DiscoveryOutcome::Tls(err) | DiscoveryOutcome::Cancelled(err) => Err(err),
                    DiscoveryOutcome::Protocol(err) => {
                        if err.is_raft_history_fork() {
                            let _ = state.latch_fork_and_collect(err.clone(), &mut to_abort);
                        }
                        Err(err)
                    }
                    DiscoveryOutcome::Ok(snapshot) => {
                        match state.apply_snapshot(&snapshot, &mut to_abort) {
                            Err(fork_err) => Err(fork_err),
                            Ok(step) => match &snapshot.primary {
                                PrimaryProjection::NoActive { reason } => Err(Error::new(
                                    ErrorCode::DiscoveryUnavailable,
                                    format!(
                                        "managed primary is not active (reason: {})",
                                        reason.as_str()
                                    ),
                                )),
                                PrimaryProjection::BindingRefused { reason } => Err(Error::new(
                                    ErrorCode::DiscoveryRefused,
                                    format!(
                                        "coordinator refused primary binding (reason: {})",
                                        reason.as_str()
                                    ),
                                )),
                                PrimaryProjection::Active { binding } => {
                                    let permitted = match step {
                                        SnapshotStep::Advanced | SnapshotStep::Duplicate => true,
                                        SnapshotStep::HistoricalPrefix => matches!(
                                            state
                                                .high_water_snapshot
                                                .as_deref()
                                                .map(|s| &s.primary),
                                            Some(PrimaryProjection::Active { binding: hw_b })
                                                if hw_b.as_ref() == binding.as_ref()
                                        ),
                                    };
                                    if !permitted {
                                        Err(Error::new(
                                            ErrorCode::DiscoveryUnavailable,
                                            format!(
                                                "managed write lookup at cursor index {} superseded by newer topology",
                                                snapshot.cursor.index
                                            ),
                                        ))
                                    } else {
                                        let attempt_id = state.allocate_attempt_id();
                                        let binding_arc = Arc::new((**binding).clone());
                                        state.in_flight.insert(
                                            attempt_id,
                                            TrackedAttempt {
                                                cursor: snapshot.cursor.clone(),
                                                binding: Arc::clone(&binding_arc),
                                                abort: attempt_abort.clone(),
                                                cancelled_reason: None,
                                            },
                                        );
                                        Ok(ConnectAttempt {
                                            fencer: Arc::clone(&self.inner),
                                            attempt_id,
                                            cursor: snapshot.cursor.clone(),
                                            binding: binding_arc,
                                            abort: attempt_abort,
                                            committed: false,
                                        })
                                    }
                                }
                            },
                        }
                    }
                }
            }
        };
        abort_handles(to_abort);
        result
    }

    /// Processes an asynchronous watch snapshot without authorizing any write dial.
    ///
    /// Returns `Ok(true)` when `high_water` advances, `Ok(false)` for a duplicate, consistent
    /// historical prefix, or post-shutdown snapshot, and `Err` on a Raft history fork.
    /// Superseded or forked attempts are aborted strictly outside the fencer mutex.
    #[allow(dead_code)]
    pub(crate) fn observe_watch_snapshot(&self, snapshot: Arc<DiscoverySnapshot>) -> Result<bool> {
        let mut to_abort = Vec::new();
        let result = {
            let mut state = self.inner.lock_state();
            if state.shutdown {
                Ok(false)
            } else if let Some(ref fork_err) = state.latched_fork {
                Err(fork_err.clone())
            } else {
                match state.apply_snapshot(&snapshot, &mut to_abort) {
                    Ok(SnapshotStep::Advanced) => Ok(true),
                    Ok(SnapshotStep::Duplicate | SnapshotStep::HistoricalPrefix) => Ok(false),
                    Err(fork_err) => Err(fork_err),
                }
            }
        };
        abort_handles(to_abort);
        result
    }

    /// Latches a permanent Raft history fork and aborts all in-flight attempts outside lock.
    #[allow(dead_code)]
    pub(crate) fn observe_raft_fork(&self, fork_err: Error) {
        let mut to_abort = Vec::new();
        {
            let mut state = self.inner.lock_state();
            let _ = state.latch_fork_and_collect(fork_err, &mut to_abort);
        }
        abort_handles(to_abort);
    }

    /// Marks the fencer permanently shut down and aborts all in-flight attempts outside lock.
    #[allow(dead_code)]
    pub(crate) fn shutdown(&self) {
        let mut to_abort = Vec::new();
        {
            let mut state = self.inner.lock_state();
            state.shutdown = true;
            for attempt in state.in_flight.values_mut() {
                attempt.cancelled_reason = Some(CancelReason::Shutdown);
                to_abort.push(attempt.abort.clone());
            }
        }
        abort_handles(to_abort);
    }

    /// Returns the highest committed coordinator cursor observed so far, if any.
    #[allow(dead_code)]
    pub(crate) fn high_water_cursor(&self) -> Option<Cursor> {
        self.inner.lock_state().high_water.clone()
    }
}

/// RAII guard for a single authorized write dial.
///
/// Dropping an uncommitted attempt removes its tracking entry so failed dials never leak.
#[allow(dead_code)]
pub(crate) struct ConnectAttempt {
    fencer: Arc<FencerInner>,
    attempt_id: u64,
    cursor: Cursor,
    binding: Arc<Binding>,
    abort: LookupAbortHandle,
    committed: bool,
}

impl Debug for ConnectAttempt {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectAttempt")
            .field("attempt_id", &self.attempt_id)
            .field("cursor_index", &self.cursor.index)
            .field("committed", &self.committed)
            .finish()
    }
}

impl ConnectAttempt {
    #[allow(dead_code)]
    pub(crate) fn binding(&self) -> &Arc<Binding> {
        &self.binding
    }

    #[allow(dead_code)]
    pub(crate) fn cursor(&self) -> &Cursor {
        &self.cursor
    }

    #[allow(dead_code)]
    pub(crate) fn abort_handle(&self) -> &LookupAbortHandle {
        &self.abort
    }

    /// Atomically verifies right after HTTP `101` validation and before the first QWP byte
    /// that this attempt was not shut down, forked, or superseded.
    #[allow(dead_code)]
    pub(crate) fn commit_before_write(mut self) -> Result<()> {
        let mut state = self.fencer.lock_state();
        let entry = state.in_flight.remove(&self.attempt_id);
        self.committed = true;

        if state.shutdown
            || entry
                .as_ref()
                .is_some_and(|e| e.cancelled_reason == Some(CancelReason::Shutdown))
        {
            return Err(shutdown_error());
        }

        if let Some(ref fork_err) = state.latched_fork {
            return Err(fork_err.clone());
        }
        if entry
            .as_ref()
            .is_some_and(|e| e.cancelled_reason == Some(CancelReason::RaftFork))
        {
            return Err(Error::new(
                ErrorCode::ProtocolError,
                "managed write connect aborted due to coordinator Raft history fork",
            )
            .with_raft_history_fork());
        }

        let current_matches_binding = matches!(
            state.high_water_snapshot.as_deref().map(|s| &s.primary),
            Some(PrimaryProjection::Active { binding }) if binding.as_ref() == self.binding.as_ref()
        );
        let entry_superseded = entry
            .as_ref()
            .is_none_or(|e| e.cancelled_reason == Some(CancelReason::Superseded));

        if entry_superseded || self.abort.is_aborted() || !current_matches_binding {
            let cursor_index = entry.as_ref().map_or(self.cursor.index, |e| e.cursor.index);
            return Err(Error::new(
                ErrorCode::DiscoveryUnavailable,
                format!(
                    "managed write connect at cursor index {} superseded before first write",
                    cursor_index
                ),
            ));
        }

        Ok(())
    }
}

impl Drop for ConnectAttempt {
    fn drop(&mut self) {
        if !self.committed {
            let mut state = self.fencer.lock_state();
            state.in_flight.remove(&self.attempt_id);
        }
    }
}

/// Watch listener bridging standalone watches and shared-hub fan-out notifications into
/// a [`ManagedConnectFencer`].
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct ManagedFencerWatchListener {
    fencer: ManagedConnectFencer,
}

impl ManagedFencerWatchListener {
    #[allow(dead_code)]
    pub(crate) fn new(fencer: ManagedConnectFencer) -> Self {
        Self { fencer }
    }
}

impl WatchListener for ManagedFencerWatchListener {
    fn on_notification(&self, event: WatchNotification) {
        match event {
            WatchNotification::Snapshot(snapshot) => {
                // Raft forks detected by apply_snapshot are already latched and all
                // active attempts aborted before observe_watch_snapshot returns Err.
                let _ = self.fencer.observe_watch_snapshot(snapshot);
            }
            WatchNotification::RaftFork(err) => {
                self.fencer.observe_raft_fork(err);
            }
            WatchNotification::Shutdown => {
                self.fencer.shutdown();
            }
            WatchNotification::NonForkProtocolError(err) => {
                let sanitized = sanitize_ascii_log(err.msg());
                log::warn!(
                    "questdb: discovery: watch non-fork protocol error: {}",
                    sanitized
                );
            }
            WatchNotification::ConnectivityChanged {
                connected,
                resnapshotting,
            } => {
                if !connected {
                    log::warn!(
                        "questdb: discovery: watch connectivity lost (resnapshotting={})",
                        resnapshotting
                    );
                } else {
                    log::debug!(
                        "questdb: discovery: watch connectivity restored (resnapshotting={})",
                        resnapshotting
                    );
                }
            }
        }
    }
}

fn abort_handles(handles: Vec<LookupAbortHandle>) {
    for handle in handles {
        handle.abort();
    }
}

fn normalize_raft_fork_error(err: Error) -> Error {
    let err = if err.code() == ErrorCode::ProtocolError {
        err
    } else {
        let msg = err.msg().to_owned();
        err.reclassified(ErrorCode::ProtocolError, msg)
    };
    if err.is_raft_history_fork() {
        err
    } else {
        err.with_raft_history_fork()
    }
}

fn shutdown_error() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        "managed write connect cancelled because fencer shut down",
    )
}

fn unavailable_error(reason: ReasonCode, quorum_unavailable: bool, detail: &str) -> Error {
    let mut msg = format!(
        "coordinator discovery unavailable (reason: {}, quorum_unavailable: {})",
        reason.as_str(),
        quorum_unavailable
    );
    if !detail.is_empty() {
        msg.push_str(": ");
        msg.push_str(detail);
    }
    Error::new(ErrorCode::DiscoveryUnavailable, msg)
}

fn refused_error(
    error_code: Option<WireErrorCode>,
    reason: ReasonCode,
    http_status: Option<u16>,
    detail: &str,
) -> Error {
    let mut msg = format!("coordinator discovery refused (reason: {}", reason.as_str());
    if let Some(code) = error_code {
        msg.push_str(", error_code: ");
        msg.push_str(code.as_str());
    }
    if let Some(status) = http_status {
        msg.push_str(&format!(", http_status: {status}"));
    }
    msg.push(')');
    if !detail.is_empty() {
        msg.push_str(": ");
        msg.push_str(detail);
    }
    Error::new(ErrorCode::DiscoveryRefused, msg)
}

// Used by `ManagedFencerWatchListener::on_notification` until managed watch wiring lands.
#[allow(dead_code)]
fn sanitize_ascii_log(detail: &str) -> String {
    let mut out = String::with_capacity(detail.len().min(MAX_LOG_DETAIL_BYTES));
    for ch in detail.chars() {
        if out.len() >= MAX_LOG_DETAIL_BYTES {
            break;
        }
        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{
        DiscoveryServer, DiscoveryServerRole, GrantRef, Incarnation, IntentRef, ParsedQwpOrigin,
        Scope, TlsPeerName,
    };
    use std::num::NonZeroU64;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    const AUTH_1: &str = "11111111-2222-4333-8444-555555555555";
    const AUTH_2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DB_1: &str = "22222222-3333-4444-8555-666666666666";
    const DB_2: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const NODE_1: &str = "33333333-4444-4555-8666-777777777777";
    const NODE_2: &str = "44444444-5555-4666-8777-888888888888";
    const NODE_3: &str = "55555555-6666-4777-8888-999999999999";
    const DIGEST_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const STORAGE_NS: &str =
        "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn make_cursor(
        authority_id: &str,
        database_id: Option<&str>,
        term: u64,
        leader_id: u64,
        index: u64,
    ) -> Cursor {
        Cursor {
            authority_id: authority_id.to_owned(),
            database_id: database_id.map(str::to_owned),
            term: nz(term),
            leader_id,
            index: nz(index),
        }
    }

    fn binding_primary_1() -> Binding {
        Binding {
            scope: Scope {
                authority_id: AUTH_1.to_owned(),
                cluster: "prod-eu".to_owned(),
                storage_namespace: STORAGE_NS.to_owned(),
            },
            database_id: DB_1.to_owned(),
            active_intent: IntentRef {
                operation_id: "op-intent-1".to_owned(),
                intent_digest: DIGEST_1.to_owned(),
            },
            epoch: nz(1),
            grant: GrantRef {
                operation_id: "op-grant-1".to_owned(),
                order: nz(1),
                owner: Incarnation {
                    node_id: NODE_1.to_owned(),
                    generation: nz(1),
                },
            },
            endpoint_revision: nz(1),
            qwp_origin: ParsedQwpOrigin::parse("wss://primary-1.example.com:9000/qwp").unwrap(),
            tls_identity: TlsPeerName::parse("primary-1.example.com").unwrap(),
        }
    }

    fn binding_primary_2() -> Binding {
        let mut b = binding_primary_1();
        b.epoch = nz(2);
        b.grant.operation_id = "op-grant-2".to_owned();
        b.grant.order = nz(2);
        b.grant.owner.node_id = NODE_2.to_owned();
        b.qwp_origin = ParsedQwpOrigin::parse("wss://primary-2.example.com:9000/qwp").unwrap();
        b.tls_identity = TlsPeerName::parse("primary-2.example.com").unwrap();
        b
    }

    fn make_server(node_id: &str, role: DiscoveryServerRole, read_ready: bool) -> DiscoveryServer {
        DiscoveryServer {
            node_id: node_id.to_owned(),
            generation: nz(1),
            endpoint_revision: nz(1),
            role,
            qwp_origin: ParsedQwpOrigin::parse("wss://node.example.com:9000").unwrap(),
            tls_identity: TlsPeerName::parse("node.example.com").unwrap(),
            zone: Some("eu-west-1a".to_owned()),
            read_ready,
        }
    }

    fn active_snapshot(cursor: Cursor, binding: Binding) -> Arc<DiscoverySnapshot> {
        Arc::new(DiscoverySnapshot {
            cursor,
            primary: PrimaryProjection::Active {
                binding: Box::new(binding),
            },
            servers: vec![make_server(NODE_1, DiscoveryServerRole::Primary, true)],
        })
    }

    fn no_active_snapshot(cursor: Cursor, reason: ReasonCode) -> Arc<DiscoverySnapshot> {
        Arc::new(DiscoverySnapshot {
            cursor,
            primary: PrimaryProjection::NoActive { reason },
            servers: Vec::new(),
        })
    }

    fn binding_refused_snapshot(cursor: Cursor, reason: ReasonCode) -> Arc<DiscoverySnapshot> {
        Arc::new(DiscoverySnapshot {
            cursor,
            primary: PrimaryProjection::BindingRefused { reason },
            servers: Vec::new(),
        })
    }

    fn in_flight_len(fencer: &ManagedConnectFencer) -> usize {
        fencer.inner.lock_state().in_flight.len()
    }

    fn assert_raft_fork(err: &Error) {
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_raft_history_fork());
        assert!(err.is_discovery_protocol_error());
    }

    #[test]
    fn types_satisfy_send_sync_and_debug_contracts() {
        fn assert_send_sync<T: Send + Sync + Debug>() {}
        fn assert_send<T: Send + Debug>() {}

        assert_send_sync::<ManagedConnectFencer>();
        assert_send_sync::<ManagedFencerWatchListener>();
        assert_send::<ConnectAttempt>();

        let fencer = ManagedConnectFencer::default();
        assert!(fencer.high_water_cursor().is_none());
        assert!(format!("{fencer:?}").contains("ManagedConnectFencer"));
    }

    #[test]
    fn lookup_only_dial_authorization_and_zero_cached_fallback() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let b1 = binding_primary_1();
        let snap = active_snapshot(c10.clone(), b1.clone());

        // Watch snapshot advances high_water but never authorizes dialing.
        assert!(fencer.observe_watch_snapshot(Arc::clone(&snap)).unwrap());
        assert_eq!(fencer.high_water_cursor(), Some(c10.clone()));
        assert_eq!(in_flight_len(&fencer), 0);

        // Fresh lookup returning Unavailable must NOT fall back to cached high_water.
        let abort_unavail = LookupAbortHandle::new();
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "no quorum".to_owned(),
                },
                abort_unavail.clone(),
            )
            .expect_err("Unavailable must fail closed without cached fallback");
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("authority_unavailable"));
        assert!(err.msg().contains("no quorum"));
        assert!(!abort_unavail.is_aborted());
        assert_eq!(in_flight_len(&fencer), 0);

        // Fresh lookup returning the same active snapshot authorizes a tracked attempt.
        let abort_ok = LookupAbortHandle::new();
        let attempt = fencer
            .begin_connect(DiscoveryOutcome::Ok(snap), abort_ok.clone())
            .expect("fresh lookup active snapshot must authorize dial");
        assert_eq!(attempt.cursor(), &c10);
        assert_eq!(attempt.binding().as_ref(), &b1);
        assert!(!attempt.abort_handle().is_aborted());
        assert_eq!(in_flight_len(&fencer), 1);

        attempt
            .commit_before_write()
            .expect("uncontested commit must succeed");
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn non_ok_outcomes_map_exactly_and_preserve_in_flight_unless_raft_fork() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let snap = active_snapshot(c10.clone(), binding_primary_1());

        let live_abort = LookupAbortHandle::new();
        let live_attempt = fencer
            .begin_connect(DiscoveryOutcome::Ok(snap), live_abort.clone())
            .unwrap();
        assert_eq!(in_flight_len(&fencer), 1);

        // Unavailable -> DiscoveryUnavailable, live attempt untouched.
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::RequestTimeout,
                    quorum_unavailable: false,
                    detail: String::new(),
                },
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(!live_abort.is_aborted());

        // Refused -> DiscoveryRefused, live attempt untouched.
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Refused {
                    error_code: Some(WireErrorCode::NotAuthorized),
                    reason: ReasonCode::IdentityConflict,
                    http_status: Some(403),
                    detail: "acl denied".to_owned(),
                },
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryRefused);
        assert!(err.msg().contains("not_authorized"));
        assert!(err.msg().contains("403"));
        assert!(!live_abort.is_aborted());

        // Tls propagates verbatim including coordinator_tls_error provenance.
        let tls_in =
            Error::new(ErrorCode::TlsError, "coord cert rejected").with_coordinator_tls_error();
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Tls(tls_in.clone()),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err, tls_in);
        assert!(err.is_coordinator_tls_error());
        assert!(!live_abort.is_aborted());

        // Cancelled propagates verbatim.
        let cancel_in = Error::new(ErrorCode::Cancelled, "lookup aborted");
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Cancelled(cancel_in.clone()),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err, cancel_in);
        assert!(!live_abort.is_aborted());

        // Non-fork Protocol propagates verbatim without latching fork or aborting live attempt.
        let proto_in = Error::new(ErrorCode::ProtocolError, "malformed mc/1 frame")
            .with_discovery_protocol_error();
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Protocol(proto_in.clone()),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err, proto_in);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
        assert!(!live_abort.is_aborted());
        assert_eq!(in_flight_len(&fencer), 1);

        // Raft-fork Protocol latches fork and aborts all live attempts.
        let fork_in =
            Error::new(ErrorCode::ProtocolError, "fork from lookup").with_raft_history_fork();
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Protocol(fork_in.clone()),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err, fork_in);
        assert_raft_fork(&err);
        assert!(live_abort.is_aborted());

        // Live attempt commit sees latched fork and cleans up tracking.
        let commit_err = live_attempt.commit_before_write().unwrap_err();
        assert_eq!(commit_err, fork_in);
        assert_raft_fork(&commit_err);
        assert_eq!(in_flight_len(&fencer), 0);

        // Subsequent begin_connect fails closed with the latched fork even on Unavailable.
        let after_err = fencer
            .begin_connect(
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "quorum lost".to_owned(),
                },
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(after_err, fork_in);
    }

    #[test]
    fn supersede_aborts_only_stale_attempt_so_retry_two_succeeds() {
        let fencer = ManagedConnectFencer::new();
        let root = LookupAbortHandle::new();
        let connect_abort = root.child();
        let attempt1_abort = connect_abort.child();

        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let b1 = binding_primary_1();
        let attempt1 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10, b1.clone())),
                attempt1_abort.clone(),
            )
            .unwrap();

        // Newer cursor naming the exact same binding advances high_water without cancelling attempt1.
        let c11 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 11);
        assert!(
            fencer
                .observe_watch_snapshot(active_snapshot(c11.clone(), b1))
                .unwrap()
        );
        assert_eq!(fencer.high_water_cursor(), Some(c11));
        assert!(!attempt1_abort.is_aborted());

        // Newer cursor switching to primary 2 cancels ONLY attempt1, keeping connect_abort & root live.
        let c12 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 12);
        let b2 = binding_primary_2();
        let snap_b2 = active_snapshot(c12.clone(), b2.clone());
        assert!(fencer.observe_watch_snapshot(Arc::clone(&snap_b2)).unwrap());
        assert!(attempt1_abort.is_aborted());
        assert!(!connect_abort.is_aborted());
        assert!(!root.is_aborted());

        // Attempt 1 paused after HTTP 101 fails commit_before_write with DiscoveryUnavailable ("superseded").
        let err = attempt1.commit_before_write().unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("superseded"));
        assert_eq!(in_flight_len(&fencer), 0);

        // Retry attempt 2 mints a fresh child handle and succeeds cleanly.
        let attempt2_abort = connect_abort.child();
        assert!(!attempt2_abort.is_aborted());
        let attempt2 = fencer
            .begin_connect(DiscoveryOutcome::Ok(snap_b2), attempt2_abort.clone())
            .unwrap();
        assert_eq!(attempt2.binding().as_ref(), &b2);
        attempt2.commit_before_write().unwrap();
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn newer_no_active_and_binding_refused_supersede_all_in_flight_attempts() {
        // Case 1: Newer NoActive via watch cancels in-flight dial.
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let a1_abort = LookupAbortHandle::new();
        let a1 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10, binding_primary_1())),
                a1_abort.clone(),
            )
            .unwrap();

        let c11 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 11);
        assert!(
            fencer
                .observe_watch_snapshot(no_active_snapshot(c11, ReasonCode::CatchupPending))
                .unwrap()
        );
        assert!(a1_abort.is_aborted());
        let err = a1.commit_before_write().unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("superseded"));
        assert_eq!(in_flight_len(&fencer), 0);

        // Case 2: Newer BindingRefused via begin_connect returns DiscoveryRefused and aborts prior dial.
        let fencer2 = ManagedConnectFencer::new();
        let c20 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 20);
        let a2_abort = LookupAbortHandle::new();
        let a2 = fencer2
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c20, binding_primary_1())),
                a2_abort.clone(),
            )
            .unwrap();

        let c21 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 21);
        let refused_err = fencer2
            .begin_connect(
                DiscoveryOutcome::Ok(binding_refused_snapshot(
                    c21.clone(),
                    ReasonCode::StorageConflict,
                )),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(refused_err.code(), ErrorCode::DiscoveryRefused);
        assert!(refused_err.msg().contains("storage_conflict"));
        assert_eq!(fencer2.high_water_cursor(), Some(c21));
        assert!(a2_abort.is_aborted());
        let a2_err = a2.commit_before_write().unwrap_err();
        assert_eq!(a2_err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(a2_err.msg().contains("superseded"));
        assert_eq!(in_flight_len(&fencer2), 0);
    }

    #[test]
    fn newer_active_in_begin_connect_supersedes_prior_attempt_and_authorizes_new() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let a1_abort = LookupAbortHandle::new();
        let a1 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10, binding_primary_1())),
                a1_abort.clone(),
            )
            .unwrap();

        let c11 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 11);
        let a2_abort = LookupAbortHandle::new();
        let a2 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c11.clone(), binding_primary_2())),
                a2_abort.clone(),
            )
            .unwrap();

        assert!(a1_abort.is_aborted());
        assert!(!a2_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c11));
        assert_eq!(in_flight_len(&fencer), 2);

        let err = a1.commit_before_write().unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("superseded"));

        a2.commit_before_write().unwrap();
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn reverse_historical_prefix_allows_pre_bind_no_active_and_matching_active() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 10);
        let b1 = binding_primary_1();
        let live_abort = LookupAbortHandle::new();
        let live_attempt = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10.clone(), b1.clone())),
                live_abort.clone(),
            )
            .unwrap();

        // Out-of-order pre-bind NoActive (index=5, database_id=None, term=1) is a valid historical
        // prefix: returns DiscoveryUnavailable without latching a fork or cancelling live_attempt.
        let c5_prebind = make_cursor(AUTH_1, None, 1, 1, 5);
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(no_active_snapshot(
                    c5_prebind.clone(),
                    ReasonCode::BootPending,
                )),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("boot_pending"));
        assert!(!err.is_raft_history_fork());
        assert!(!live_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c10.clone()));

        // Same pre-bind NoActive via watch returns Ok(false) without cancelling or regressing.
        assert!(
            !fencer
                .observe_watch_snapshot(no_active_snapshot(c5_prebind, ReasonCode::BootPending))
                .unwrap()
        );
        assert!(!live_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c10.clone()));

        // Out-of-order historical BindingRefused returns DiscoveryRefused without cancelling live_attempt.
        let c6_refused = make_cursor(AUTH_1, Some(DB_1), 1, 1, 6);
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(binding_refused_snapshot(
                    c6_refused,
                    ReasonCode::IdentityConflict,
                )),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryRefused);
        assert!(!live_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c10.clone()));

        // Out-of-order historical Active naming the SAME binding B1 is permitted without regressing high_water.
        let c8_same = make_cursor(AUTH_1, Some(DB_1), 2, 2, 8);
        let older_same_abort = LookupAbortHandle::new();
        let older_same = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c8_same.clone(), b1)),
                older_same_abort.clone(),
            )
            .expect("historical prefix matching active binding must be allowed");
        assert_eq!(older_same.cursor(), &c8_same);
        assert_eq!(fencer.high_water_cursor(), Some(c10.clone()));
        assert!(!live_abort.is_aborted());

        // Out-of-order historical Active naming a DIFFERENT binding B2 fails with DiscoveryUnavailable ("superseded")
        // without cancelling live_attempt or latching a fork.
        let c7_other = make_cursor(AUTH_1, Some(DB_1), 1, 1, 7);
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c7_other, binding_primary_2())),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(err.msg().contains("superseded"));
        assert!(!err.is_raft_history_fork());
        assert!(!live_abort.is_aborted());
        assert!(!older_same_abort.is_aborted());

        live_attempt.commit_before_write().unwrap();
        older_same.commit_before_write().unwrap();
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn historical_prefix_active_rejected_when_high_water_withdrew_primary() {
        for snap_hw in [
            no_active_snapshot(
                make_cursor(AUTH_1, Some(DB_1), 2, 2, 10),
                ReasonCode::Shutdown,
            ),
            binding_refused_snapshot(
                make_cursor(AUTH_1, Some(DB_1), 2, 2, 10),
                ReasonCode::StorageConflict,
            ),
        ] {
            let fencer = ManagedConnectFencer::new();
            let c10 = snap_hw.cursor.clone();
            assert!(fencer.observe_watch_snapshot(snap_hw).unwrap());

            let c8 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 8);
            let err = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c8, binding_primary_1())),
                    LookupAbortHandle::new(),
                )
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
            assert!(err.msg().contains("superseded"));
            assert!(!err.is_raft_history_fork());
            assert_eq!(fencer.high_water_cursor(), Some(c10));
        }
    }

    #[test]
    fn boot_bind_lifecycle_transitions_from_pre_bind_no_active_to_active() {
        let fencer = ManagedConnectFencer::new();
        let c1_prebind = make_cursor(AUTH_1, None, 1, 1, 1);

        // First lookup sees pre-bind NoActive (database_id == None).
        let err = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(no_active_snapshot(
                    c1_prebind.clone(),
                    ReasonCode::BootPending,
                )),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert_eq!(fencer.high_water_cursor(), Some(c1_prebind.clone()));

        // Next lookup binds database_id and activates primary 1.
        let c2_active = make_cursor(AUTH_1, Some(DB_1), 1, 1, 2);
        let attempt_abort = LookupAbortHandle::new();
        let attempt = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c2_active.clone(), binding_primary_1())),
                attempt_abort.clone(),
            )
            .unwrap();
        assert_eq!(fencer.high_water_cursor(), Some(c2_active.clone()));

        // Delayed pre-bind NoActive arrives after bind and leaves active dial untouched.
        let delayed_err = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(no_active_snapshot(c1_prebind, ReasonCode::BootPending)),
                LookupAbortHandle::new(),
            )
            .unwrap_err();
        assert_eq!(delayed_err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(!delayed_err.is_raft_history_fork());
        assert!(!attempt_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c2_active));

        attempt.commit_before_write().unwrap();
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn single_field_binding_changes_supersede_in_flight_attempt() {
        let mut diff_endpoint_rev = binding_primary_1();
        diff_endpoint_rev.endpoint_revision = nz(2);

        let mut diff_generation = binding_primary_1();
        diff_generation.grant.owner.generation = nz(2);

        let mut diff_tls_identity = binding_primary_1();
        diff_tls_identity.tls_identity = TlsPeerName::parse("primary-1-alt.example.com").unwrap();

        let mut diff_origin = binding_primary_1();
        diff_origin.qwp_origin =
            ParsedQwpOrigin::parse("wss://primary-1.example.com:9443/qwp").unwrap();

        for (label, changed_binding) in [
            ("endpoint_revision", diff_endpoint_rev),
            ("grant.owner.generation", diff_generation),
            ("tls_identity", diff_tls_identity),
            ("qwp_origin", diff_origin),
        ] {
            let fencer = ManagedConnectFencer::new();
            let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
            let a_abort = LookupAbortHandle::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c10, binding_primary_1())),
                    a_abort.clone(),
                )
                .unwrap();

            let c11 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 11);
            assert!(
                fencer
                    .observe_watch_snapshot(active_snapshot(c11, changed_binding))
                    .unwrap()
            );
            assert!(
                a_abort.is_aborted(),
                "changing {label} must abort superseded attempt"
            );
            let err = attempt.commit_before_write().unwrap_err();
            assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
            assert!(err.msg().contains("superseded"));
        }
    }

    #[test]
    fn duplicate_cursor_accepts_shuffled_replicas_and_rejects_content_mismatch_as_fork() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let b1 = binding_primary_1();
        let s1 = make_server(NODE_1, DiscoveryServerRole::Primary, true);
        let s2 = make_server(NODE_2, DiscoveryServerRole::Replica, true);
        let s3 = make_server(NODE_3, DiscoveryServerRole::Replica, true);

        let snap1 = Arc::new(DiscoverySnapshot {
            cursor: c10.clone(),
            primary: PrimaryProjection::Active {
                binding: Box::new(b1.clone()),
            },
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
        });
        let snap1_shuffled = Arc::new(DiscoverySnapshot {
            cursor: c10.clone(),
            primary: PrimaryProjection::Active {
                binding: Box::new(b1.clone()),
            },
            servers: vec![s3.clone(), s1.clone(), s2.clone()],
        });

        let a_abort = LookupAbortHandle::new();
        let attempt = fencer
            .begin_connect(DiscoveryOutcome::Ok(snap1), a_abort.clone())
            .unwrap();

        // Shuffled server list at identical cursor is canonically equal -> Ok(false), no fork.
        assert!(!fencer.observe_watch_snapshot(snap1_shuffled).unwrap());
        assert!(!a_abort.is_aborted());

        // Same cursor with modified server readiness is a Raft history fork.
        let mut s2_changed = s2;
        s2_changed.read_ready = false;
        let snap1_conflict = Arc::new(DiscoverySnapshot {
            cursor: c10,
            primary: PrimaryProjection::Active {
                binding: Box::new(b1),
            },
            servers: vec![s1, s2_changed, s3],
        });
        let fork_err = fencer.observe_watch_snapshot(snap1_conflict).unwrap_err();
        assert_raft_fork(&fork_err);
        assert!(a_abort.is_aborted());

        let commit_err = attempt.commit_before_write().unwrap_err();
        assert_raft_fork(&commit_err);
        assert_eq!(in_flight_len(&fencer), 0);
    }

    #[test]
    fn genuine_cursor_and_historical_prefix_forks_latch_and_abort_all_attempts() {
        let base_cursor = make_cursor(AUTH_1, Some(DB_1), 2, 2, 10);

        // Each tuple: (label, conflicting_cursor)
        let fork_cases = [
            (
                "authority_id changed on newer index",
                make_cursor(AUTH_2, Some(DB_1), 2, 2, 11),
            ),
            (
                "authority_id changed on older index",
                make_cursor(AUTH_2, Some(DB_1), 1, 1, 5),
            ),
            (
                "bound database_id changed on newer index",
                make_cursor(AUTH_1, Some(DB_2), 2, 2, 11),
            ),
            (
                "bound database_id cleared to None on newer index",
                make_cursor(AUTH_1, None, 2, 2, 11),
            ),
            (
                "bound database_id mismatched on older index",
                make_cursor(AUTH_1, Some(DB_2), 1, 1, 5),
            ),
            (
                "term regressed on newer index",
                make_cursor(AUTH_1, Some(DB_1), 1, 1, 11),
            ),
            (
                "older index had higher term than high_water",
                make_cursor(AUTH_1, Some(DB_1), 3, 3, 5),
            ),
            (
                "leader changed within same term on newer index",
                make_cursor(AUTH_1, Some(DB_1), 2, 9, 11),
            ),
            (
                "leader changed within same term on older index",
                make_cursor(AUTH_1, Some(DB_1), 2, 9, 5),
            ),
            (
                "same index with different term",
                make_cursor(AUTH_1, Some(DB_1), 3, 2, 10),
            ),
        ];

        for (label, bad_cursor) in fork_cases {
            let fencer = ManagedConnectFencer::new();
            let a_abort = LookupAbortHandle::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(base_cursor.clone(), binding_primary_1())),
                    a_abort.clone(),
                )
                .unwrap();

            let err = fencer
                .observe_watch_snapshot(no_active_snapshot(bad_cursor, ReasonCode::None))
                .expect_err(&format!("case '{label}' must fail as Raft fork"));
            assert_raft_fork(&err);
            assert!(a_abort.is_aborted(), "case '{label}' must abort attempt");

            let commit_err = attempt.commit_before_write().unwrap_err();
            assert_raft_fork(&commit_err);
            assert_eq!(in_flight_len(&fencer), 0);
        }
    }

    #[test]
    fn commit_before_write_checks_priority_order_and_external_abort() {
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let c11 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 11);

        // Priority: RaftFork overrides earlier Superseded.
        {
            let fencer = ManagedConnectFencer::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c10.clone(), binding_primary_1())),
                    LookupAbortHandle::new(),
                )
                .unwrap();
            assert!(
                fencer
                    .observe_watch_snapshot(no_active_snapshot(c11.clone(), ReasonCode::Shutdown))
                    .unwrap()
            );
            let fork = Error::new(ErrorCode::ProtocolError, "fork after supersede")
                .with_raft_history_fork();
            fencer.observe_raft_fork(fork.clone());
            let err = attempt.commit_before_write().unwrap_err();
            assert_eq!(err, fork);
        }

        // Priority: Shutdown overrides earlier Superseded and RaftFork.
        {
            let fencer = ManagedConnectFencer::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c10.clone(), binding_primary_1())),
                    LookupAbortHandle::new(),
                )
                .unwrap();
            assert!(
                fencer
                    .observe_watch_snapshot(no_active_snapshot(c11, ReasonCode::Shutdown))
                    .unwrap()
            );
            fencer.observe_raft_fork(
                Error::new(ErrorCode::ProtocolError, "fork before shutdown")
                    .with_raft_history_fork(),
            );
            fencer.shutdown();
            let err = attempt.commit_before_write().unwrap_err();
            assert_eq!(err.code(), ErrorCode::Cancelled);
        }

        // External attempt_abort.abort() without topology change fails commit_before_write as superseded.
        {
            let fencer = ManagedConnectFencer::new();
            let abort = LookupAbortHandle::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c10, binding_primary_1())),
                    abort.clone(),
                )
                .unwrap();
            abort.abort();
            let err = attempt.commit_before_write().unwrap_err();
            assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
            assert!(err.msg().contains("superseded"));
            assert_eq!(in_flight_len(&fencer), 0);
        }
    }

    #[test]
    fn dropping_uncommitted_attempts_never_leaks_in_flight_entries() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let snap = active_snapshot(c10, binding_primary_1());

        for _ in 0..256 {
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(Arc::clone(&snap)),
                    LookupAbortHandle::new(),
                )
                .unwrap();
            assert_eq!(in_flight_len(&fencer), 1);
            drop(attempt);
            assert_eq!(in_flight_len(&fencer), 0);
        }
    }

    #[test]
    fn aborts_fire_strictly_outside_fencer_mutex() {
        // Every aborting path must allow a wake callback to re-enter the fencer without deadlocking.
        let cases = [
            "watch_supersede",
            "begin_connect_supersede",
            "begin_connect_raft_fork",
            "observe_raft_fork",
            "shutdown",
        ];
        for case in cases {
            let fencer = ManagedConnectFencer::new();
            let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
            let abort = LookupAbortHandle::new();
            let attempt = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(c10, binding_primary_1())),
                    abort.clone(),
                )
                .unwrap();

            let reentered = Arc::new(AtomicBool::new(false));
            let reentered_cb = Arc::clone(&reentered);
            let fencer_cb = fencer.clone();
            let trigger_shutdown_on_cb = case == "begin_connect_supersede";
            let _reg = abort.register_wake_callback(Arc::new(move || {
                // Re-acquiring the fencer mutex inside abort() would deadlock if held.
                let _ = fencer_cb.high_water_cursor();
                if trigger_shutdown_on_cb {
                    fencer_cb.shutdown();
                }
                reentered_cb.store(true, Ordering::SeqCst);
            }));

            match case {
                "watch_supersede" => {
                    let c11 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 11);
                    fencer
                        .observe_watch_snapshot(no_active_snapshot(c11, ReasonCode::Shutdown))
                        .unwrap();
                }
                "begin_connect_supersede" => {
                    let c11 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 11);
                    let a2_abort = LookupAbortHandle::new();
                    let a2 = fencer
                        .begin_connect(
                            DiscoveryOutcome::Ok(active_snapshot(c11, binding_primary_2())),
                            a2_abort.clone(),
                        )
                        .unwrap();
                    // Re-entrant shutdown inside the superseded callback must also abort a2.
                    assert!(a2_abort.is_aborted());
                    assert_eq!(
                        a2.commit_before_write().unwrap_err().code(),
                        ErrorCode::Cancelled
                    );
                }
                "begin_connect_raft_fork" => {
                    let fork = Error::new(ErrorCode::ProtocolError, "lookup fork")
                        .with_raft_history_fork();
                    let err = fencer
                        .begin_connect(DiscoveryOutcome::Protocol(fork), LookupAbortHandle::new())
                        .unwrap_err();
                    assert_raft_fork(&err);
                }
                "observe_raft_fork" => {
                    fencer.observe_raft_fork(
                        Error::new(ErrorCode::ProtocolError, "fork").with_raft_history_fork(),
                    );
                }
                "shutdown" => {
                    fencer.shutdown();
                }
                _ => unreachable!(),
            }

            assert!(
                reentered.load(Ordering::SeqCst),
                "wake callback must execute during {case}"
            );
            drop(attempt);
            assert_eq!(in_flight_len(&fencer), 0);
        }
    }

    #[test]
    fn observe_raft_fork_preserves_first_latch_normalizes_and_respects_shutdown() {
        // First-latch wins and normalizes unflagged errors to Raft-fork ProtocolError.
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let a_abort = LookupAbortHandle::new();
        let attempt = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10.clone(), binding_primary_1())),
                a_abort.clone(),
            )
            .unwrap();

        fencer.observe_raft_fork(Error::new(ErrorCode::SocketError, "first fork cause"));
        fencer.observe_raft_fork(
            Error::new(ErrorCode::ProtocolError, "second fork cause").with_raft_history_fork(),
        );
        assert!(a_abort.is_aborted());

        let commit_err = attempt.commit_before_write().unwrap_err();
        assert_raft_fork(&commit_err);
        assert_eq!(commit_err.msg(), "first fork cause");

        // Subsequent watch snapshots return the first latched fork and never advance high_water.
        let c11 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 11);
        let watch_err = fencer
            .observe_watch_snapshot(active_snapshot(c11, binding_primary_2()))
            .unwrap_err();
        assert_eq!(watch_err, commit_err);
        assert_eq!(fencer.high_water_cursor(), Some(c10));

        // Post-shutdown observe_raft_fork must not downgrade CancelReason::Shutdown.
        let fencer2 = ManagedConnectFencer::new();
        let a2 = fencer2
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(
                    make_cursor(AUTH_1, Some(DB_1), 1, 1, 1),
                    binding_primary_1(),
                )),
                LookupAbortHandle::new(),
            )
            .unwrap();
        fencer2.shutdown();
        fencer2.observe_raft_fork(
            Error::new(ErrorCode::ProtocolError, "late fork").with_raft_history_fork(),
        );
        assert_eq!(
            a2.commit_before_write().unwrap_err().code(),
            ErrorCode::Cancelled
        );
    }

    #[test]
    fn sanitize_ascii_log_replaces_control_and_non_ascii_and_bounds_length() {
        let hostile = format!("bad\r\n\x00\x1b\x7f\u{00E9}ok{}", "x".repeat(400));
        let clean = sanitize_ascii_log(&hostile);
        assert_eq!(clean.len(), MAX_LOG_DETAIL_BYTES);
        assert!(clean.starts_with("bad??????okxxx"));
        assert!(clean.bytes().all(|b| (0x20..=0x7E).contains(&b)));
    }

    #[test]
    fn watch_listener_handles_every_notification_variant() {
        let fencer = ManagedConnectFencer::new();
        let listener = ManagedFencerWatchListener::new(fencer.clone());

        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let b1 = binding_primary_1();
        let a_abort = LookupAbortHandle::new();
        let attempt = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(c10.clone(), b1)),
                a_abort.clone(),
            )
            .unwrap();

        // NonForkProtocolError and ConnectivityChanged must not cancel active attempts or latch fork.
        listener.on_notification(WatchNotification::NonForkProtocolError(
            Error::new(ErrorCode::ProtocolError, "bad frame\r\n\x1b\u{00E9}")
                .with_discovery_protocol_error(),
        ));
        listener.on_notification(WatchNotification::ConnectivityChanged {
            connected: false,
            resnapshotting: true,
        });
        listener.on_notification(WatchNotification::ConnectivityChanged {
            connected: true,
            resnapshotting: false,
        });
        assert!(!a_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c10));
        attempt.commit_before_write().unwrap();

        // Snapshot notification cancels superseded attempt.
        let a2_abort = LookupAbortHandle::new();
        let a2 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(
                    make_cursor(AUTH_1, Some(DB_1), 1, 1, 10),
                    binding_primary_1(),
                )),
                a2_abort.clone(),
            )
            .unwrap();
        let c11 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 11);
        listener.on_notification(WatchNotification::Snapshot(active_snapshot(
            c11.clone(),
            binding_primary_2(),
        )));
        assert!(a2_abort.is_aborted());
        assert_eq!(fencer.high_water_cursor(), Some(c11));
        assert_eq!(
            a2.commit_before_write().unwrap_err().code(),
            ErrorCode::DiscoveryUnavailable
        );

        // RaftFork notification latches fork and aborts active attempt.
        let a3_abort = LookupAbortHandle::new();
        let a3 = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(
                    make_cursor(AUTH_1, Some(DB_1), 2, 2, 11),
                    binding_primary_2(),
                )),
                a3_abort.clone(),
            )
            .unwrap();
        listener.on_notification(WatchNotification::RaftFork(
            Error::new(ErrorCode::ProtocolError, "watch fork").with_raft_history_fork(),
        ));
        assert!(a3_abort.is_aborted());
        assert_raft_fork(&a3.commit_before_write().unwrap_err());

        // Shutdown notification on a fresh fencer aborts active attempt and returns Cancelled.
        let fencer_sd = ManagedConnectFencer::new();
        let listener_sd = ManagedFencerWatchListener::new(fencer_sd.clone());
        let sd_abort = LookupAbortHandle::new();
        let sd_attempt = fencer_sd
            .begin_connect(
                DiscoveryOutcome::Ok(active_snapshot(
                    make_cursor(AUTH_1, Some(DB_1), 1, 1, 1),
                    binding_primary_1(),
                )),
                sd_abort.clone(),
            )
            .unwrap();
        listener_sd.on_notification(WatchNotification::Shutdown);
        assert!(sd_abort.is_aborted());
        assert_eq!(
            sd_attempt.commit_before_write().unwrap_err().code(),
            ErrorCode::Cancelled
        );
        assert_eq!(
            fencer_sd
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot(
                        make_cursor(AUTH_1, Some(DB_1), 1, 1, 2),
                        binding_primary_1(),
                    )),
                    LookupAbortHandle::new(),
                )
                .unwrap_err()
                .code(),
            ErrorCode::Cancelled
        );
        // Post-shutdown watch snapshots are clean no-ops.
        assert!(
            !fencer_sd
                .observe_watch_snapshot(active_snapshot(
                    make_cursor(AUTH_1, Some(DB_1), 1, 1, 3),
                    binding_primary_2(),
                ))
                .unwrap()
        );
    }

    #[test]
    fn concurrent_barrier_races_commit_before_write_vs_supersede_fork_and_shutdown() {
        const ROUNDS: usize = 64;

        for mode in ["supersede", "raft_fork", "shutdown"] {
            let committed_count = AtomicUsize::new(0);
            let rejected_count = AtomicUsize::new(0);

            for round in 0..ROUNDS {
                let fencer = ManagedConnectFencer::new();
                let c1 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
                let abort = LookupAbortHandle::new();
                let attempt = fencer
                    .begin_connect(
                        DiscoveryOutcome::Ok(active_snapshot(c1, binding_primary_1())),
                        abort.clone(),
                    )
                    .unwrap();

                let barrier = Arc::new(Barrier::new(2));
                let b_worker = Arc::clone(&barrier);
                let f_worker = fencer.clone();
                let worker = thread::spawn(move || {
                    b_worker.wait();
                    match mode {
                        "supersede" => {
                            let c2 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 11);
                            let advanced = f_worker
                                .observe_watch_snapshot(no_active_snapshot(
                                    c2,
                                    ReasonCode::Shutdown,
                                ))
                                .unwrap();
                            assert!(advanced);
                        }
                        "raft_fork" => {
                            f_worker.observe_raft_fork(
                                Error::new(ErrorCode::ProtocolError, "concurrent fork")
                                    .with_raft_history_fork(),
                            );
                        }
                        "shutdown" => {
                            f_worker.shutdown();
                        }
                        _ => unreachable!(),
                    }
                });

                barrier.wait();
                let commit_res = attempt.commit_before_write();
                worker.join().unwrap();

                // Regardless of race winner, tracking table must be empty after both threads finish.
                assert_eq!(in_flight_len(&fencer), 0, "round {round} mode {mode}");

                match commit_res {
                    Ok(()) => {
                        committed_count.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        rejected_count.fetch_add(1, Ordering::Relaxed);
                        assert!(
                            abort.is_aborted(),
                            "rejected round {round} mode {mode} must abort handle"
                        );
                        match mode {
                            "supersede" => {
                                assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
                                assert!(err.msg().contains("superseded"));
                            }
                            "raft_fork" => assert_raft_fork(&err),
                            "shutdown" => assert_eq!(err.code(), ErrorCode::Cancelled),
                            _ => unreachable!(),
                        }
                    }
                }
            }

            assert_eq!(
                committed_count.load(Ordering::Relaxed) + rejected_count.load(Ordering::Relaxed),
                ROUNDS
            );
        }
    }

    #[test]
    fn poisoned_mutex_recovers_without_panicking() {
        let fencer = ManagedConnectFencer::new();
        let c10 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 10);
        let snap = active_snapshot(c10.clone(), binding_primary_1());

        let attempt = fencer
            .begin_connect(
                DiscoveryOutcome::Ok(Arc::clone(&snap)),
                LookupAbortHandle::new(),
            )
            .unwrap();

        let inner = Arc::clone(&fencer.inner);
        let _ = thread::spawn(move || {
            let _guard = inner.state.lock().unwrap();
            panic!("intentional mutex poison");
        })
        .join();
        assert!(fencer.inner.state.is_poisoned());

        assert_eq!(fencer.high_water_cursor(), Some(c10));
        attempt.commit_before_write().unwrap();
        assert_eq!(in_flight_len(&fencer), 0);

        let a2 = fencer
            .begin_connect(DiscoveryOutcome::Ok(snap), LookupAbortHandle::new())
            .unwrap();
        drop(a2);
        assert_eq!(in_flight_len(&fencer), 0);
    }
}
