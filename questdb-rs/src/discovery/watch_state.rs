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

//! Pure deterministic `D-34` coordinator watch state machine and reconnect backoff planner.

use crate::discovery::cursor::{ClusterPinState, HighWaterDisposition, ensure_restart_advice};
use crate::discovery::types::{
    Cursor, DiscoverySnapshot, ReasonCode, WireErrorCode, validate_cursor_progression,
    validate_historical_prefix,
};
use crate::discovery::wire::{WatchAttachLookupOutcome, WatchAttachResponse, WatchEvent};
use crate::error::{Error, ErrorCode};
use std::cmp::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Minimum jittered delay on first graceful close or `resnapshot_required` (`50 ms`).
pub(crate) const WATCH_GRACEFUL_JITTER_MIN_MS: u64 = 50;
/// Maximum jittered delay on first graceful close or `resnapshot_required` (`250 ms`).
pub(crate) const WATCH_GRACEFUL_JITTER_MAX_MS: u64 = 250;
/// Base floor for watch exponential backoff (`50 ms`).
pub(crate) const WATCH_BACKOFF_MIN_MS: u64 = 50;
/// Maximum ceiling for watch exponential backoff and clamped `retry_after_ms` (`5,000 ms`).
pub(crate) const WATCH_BACKOFF_MAX_MS: u64 = 5_000;
/// Additional positive jitter spread applied on top of clamped `retry_after_ms` (`0..=200 ms`).
pub(crate) const WATCH_RETRY_AFTER_JITTER_MS: u64 = 200;

const MAX_CONSECUTIVE_PRE_SNAPSHOT_EVENTS: u8 = 2;

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

/// Watch attach mode for the active connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum AttachMode {
    Fresh,
    Resumed { after: Cursor },
}

/// Pure output action returned by [`WatchStateMachine`] transitions.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) enum WatchAction {
    /// Deliver verified snapshot; `advanced_high_water` is `true` iff `high_water` strictly
    /// advanced (so quorum-confirmed freshness should advance).
    EmitSnapshot {
        snapshot: Arc<DiscoverySnapshot>,
        advanced_high_water: bool,
    },
    /// Re-delivered duplicate watch event (`cursor == stream_cursor`); ignore idempotently without
    /// advancing freshness or triggering resnapshot.
    IgnoreDuplicate,
    /// Close current stream, reset `stream_cursor`/`stream_id` (preserving `high_water`), and
    /// reconnect with `resume_after = None`.
    Resnapshot { reason: ReasonCode },
    /// Retryable coordinator unavailability returned on watch attach.
    AttachUnavailable {
        reason: ReasonCode,
        error_code: Option<WireErrorCode>,
        retry_after_ms: Option<u32>,
    },
    /// Per-endpoint coordinator refusal returned on watch attach.
    AttachRefused {
        reason: ReasonCode,
        error_code: Option<WireErrorCode>,
        retry_after_ms: Option<u32>,
    },
    /// Non-fork discovery `ProtocolError` (close offending stream, surface without latching Raft
    /// fork, reset `stream_cursor`/`stream_id`, rotate voter with backoff and `resume_after = None`).
    NonForkProtocolError(Error),
    /// Permanent Raft history fork (latch on hub and stop watch).
    FatalRaftFork(Error),
}

/// Classification of why a watch connection closed or failed to attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WatchCloseReason {
    /// WS Close `1001`, `1012`, `1013`, or bare Close / clean peer EOF.
    GracefulClose,
    /// `resnapshot_required` frame (on attach or mid-stream) or local resnapshot trigger.
    ResnapshotRequired,
    /// Idle Ping write failure or missing matching Pong within `watch_pong_timeout`.
    PingTimeout,
    /// Non-fork discovery `ProtocolError` on attach or stream.
    NonForkProtocolError,
    /// Transient transport/server error, watch-attach refusal, or coordinator TLS error.
    Error { retry_after_ms: Option<u32> },
}

/// Reconnect cursor and sleep duration computed by [`WatchStateMachine::on_close`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct WatchReconnectPlan {
    pub resume_after: Option<Cursor>,
    pub delay: Duration,
}

/// Pure deterministic watch stream state machine (`D-34` + Java `#140` reconnect backoff).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct WatchStateMachine {
    attach_mode: AttachMode,
    initial_snapshot_seen: bool,
    consecutive_pre_snapshot_events: u8,
    stream_cursor: Option<Cursor>,
    stream_id: Option<String>,
    echoed_101_authority: Option<String>,
    advanced_this_connection: bool,
    backoff_attempt: u32,
}

impl Default for WatchStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchStateMachine {
    /// Creates a new watch state machine initialized in fresh attach mode.
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self {
            attach_mode: AttachMode::Fresh,
            initial_snapshot_seen: false,
            consecutive_pre_snapshot_events: 0,
            stream_cursor: None,
            stream_id: None,
            echoed_101_authority: None,
            advanced_this_connection: false,
            backoff_attempt: 0,
        }
    }

    /// Sanitizes an initial or reconnect `resume_after` cursor against pinned `database_id`.
    ///
    /// Clears a pre-bind cursor (`database_id == None`) to `None` so reconnects resume only with
    /// a bound database cursor.
    #[allow(dead_code)]
    pub(crate) fn sanitize_resume_after(
        resume_after: Option<Cursor>,
        _pin_state: &ClusterPinState,
    ) -> Option<Cursor> {
        resume_after.filter(|c| c.database_id.is_some())
    }

    #[allow(dead_code)]
    pub(crate) fn attach_mode(&self) -> &AttachMode {
        &self.attach_mode
    }

    #[allow(dead_code)]
    pub(crate) fn initial_snapshot_seen(&self) -> bool {
        self.initial_snapshot_seen
    }

    #[allow(dead_code)]
    pub(crate) fn consecutive_pre_snapshot_events(&self) -> u8 {
        self.consecutive_pre_snapshot_events
    }

    #[allow(dead_code)]
    pub(crate) fn stream_cursor(&self) -> Option<&Cursor> {
        self.stream_cursor.as_ref()
    }

    #[allow(dead_code)]
    pub(crate) fn stream_id(&self) -> Option<&str> {
        self.stream_id.as_deref()
    }

    #[allow(dead_code)]
    pub(crate) fn advanced_this_connection(&self) -> bool {
        self.advanced_this_connection
    }

    #[allow(dead_code)]
    pub(crate) fn backoff_attempt(&self) -> u32 {
        self.backoff_attempt
    }

    /// Resets per-connection stream tracking when opening or reconnecting a watch stream.
    ///
    /// Preserves `consecutive_pre_snapshot_events` and `backoff_attempt` across reconnects until
    /// an initial snapshot arrives or `high_water` advances.
    #[allow(dead_code)]
    pub(crate) fn on_open(
        &mut self,
        resume_after: Option<Cursor>,
        echoed_101_authority: Option<String>,
    ) {
        self.stream_id = None;
        self.initial_snapshot_seen = false;
        self.advanced_this_connection = false;
        self.echoed_101_authority = echoed_101_authority;
        match resume_after {
            Some(after) => {
                self.attach_mode = AttachMode::Resumed {
                    after: after.clone(),
                };
                self.stream_cursor = Some(after);
            }
            None => {
                self.attach_mode = AttachMode::Fresh;
                self.stream_cursor = None;
            }
        }
    }

    /// Processes any of the 4 valid [`WatchAttachResponse`] frames.
    #[allow(dead_code)]
    pub(crate) fn on_attach_response(
        &mut self,
        resp: WatchAttachResponse,
        pin_state: &ClusterPinState,
    ) -> WatchAction {
        match resp {
            WatchAttachResponse::Snapshot(snapshot) => self.on_snapshot(snapshot, pin_state),
            WatchAttachResponse::ResnapshotRequired { reason } => {
                WatchAction::Resnapshot { reason }
            }
            WatchAttachResponse::ErrorReply(reply) => {
                let code = reply.error.code;
                let reason = reason_from_wire_error(code);
                if code.is_retryable_ws() {
                    WatchAction::AttachUnavailable {
                        reason,
                        error_code: Some(code),
                        retry_after_ms: reply.error.retry_after_ms,
                    }
                } else {
                    WatchAction::AttachRefused {
                        reason,
                        error_code: Some(code),
                        retry_after_ms: reply.error.retry_after_ms,
                    }
                }
            }
            WatchAttachResponse::LookupStatus { outcome, reason } => match outcome {
                WatchAttachLookupOutcome::Unavailable => WatchAction::AttachUnavailable {
                    reason,
                    error_code: None,
                    retry_after_ms: None,
                },
                WatchAttachLookupOutcome::Refused => WatchAction::AttachRefused {
                    reason,
                    error_code: None,
                    retry_after_ms: None,
                },
            },
        }
    }

    /// Validates and applies an initial watch `Snapshot` frame.
    ///
    /// On a resumed attach (`Resumed { after }`), validates forward-or-equal progression from
    /// `after` without advancing `stream_cursor` ahead of `after`, so replayed events advance
    /// `stream_cursor` sequentially from `after` up to `C_now`.
    #[allow(dead_code)]
    pub(crate) fn on_snapshot(
        &mut self,
        snapshot: DiscoverySnapshot,
        pin_state: &ClusterPinState,
    ) -> WatchAction {
        if self.initial_snapshot_seen {
            return WatchAction::NonForkProtocolError(protocol_err(
                "received unexpected second initial snapshot on active watch stream",
            ));
        }

        let resumed_after = match &self.attach_mode {
            AttachMode::Resumed { after } => Some(after),
            AttachMode::Fresh => None,
        };

        match pin_state.validate_and_commit_watch_snapshot(
            resumed_after,
            snapshot,
            self.echoed_101_authority.as_deref(),
        ) {
            Ok(commit) => {
                self.initial_snapshot_seen = true;
                self.consecutive_pre_snapshot_events = 0;
                if matches!(self.attach_mode, AttachMode::Fresh) {
                    self.stream_cursor = Some(commit.snapshot.cursor.clone());
                }
                let advanced_high_water = commit.disposition == HighWaterDisposition::Advanced;
                if advanced_high_water {
                    self.advanced_this_connection = true;
                    self.backoff_attempt = 0;
                }
                WatchAction::EmitSnapshot {
                    snapshot: commit.snapshot,
                    advanced_high_water,
                }
            }
            Err(err) if err.is_raft_history_fork() => WatchAction::FatalRaftFork(err),
            Err(err) => WatchAction::NonForkProtocolError(err),
        }
    }

    /// Validates and applies a watch `Event` frame using the mandatory two-step `D-34` sequence:
    ///
    /// 1. Step 1 (unconditional, even before initial snapshot): checks pins, strict
    ///    `previous_cursor -> cursor`, `previous_cursor` and `cursor` against `high_water`,
    ///    `stream_cursor -> cursor`, and index-ordered `stream_cursor` vs `previous_cursor`
    ///    consistency. Any violation returns [`WatchAction::FatalRaftFork`].
    /// 2. Step 2 (strictly after Step 1 passes): handles pre-snapshot event escalation,
    ///    `stream_id` changes, idempotent duplicates, gaps / pre-bind-to-bound transitions,
    ///    and sequential catch-up / live advancement.
    #[allow(dead_code)]
    pub(crate) fn on_event(
        &mut self,
        event: WatchEvent,
        pin_state: &ClusterPinState,
    ) -> WatchAction {
        // Step 1: mandatory Raft fork & pin validation BEFORE any Step 2 resnapshot check.
        if let Err(err) = pin_state.validate_watch_event_step1(
            &event.previous_cursor,
            &event.snapshot,
            self.echoed_101_authority.as_deref(),
        ) {
            return if err.is_raft_history_fork() {
                WatchAction::FatalRaftFork(err)
            } else {
                WatchAction::NonForkProtocolError(err)
            };
        }

        if let Some(ref sc) = self.stream_cursor {
            if let Err(fork_err) = validate_cursor_progression(sc, &event.snapshot.cursor)
                .map_err(ensure_restart_advice)
            {
                return WatchAction::FatalRaftFork(fork_err);
            }
            let prev_check = match event.previous_cursor.index.cmp(&sc.index) {
                Ordering::Greater | Ordering::Equal => {
                    validate_cursor_progression(sc, &event.previous_cursor).map(|_| ())
                }
                Ordering::Less => validate_historical_prefix(&event.previous_cursor, sc),
            };
            if let Err(fork_err) = prev_check.map_err(ensure_restart_advice) {
                return WatchAction::FatalRaftFork(fork_err);
            }
        }

        // Step 2(a): Event before initial snapshot -> resnapshot once, escalate on consecutive hit.
        if !self.initial_snapshot_seen {
            self.consecutive_pre_snapshot_events =
                self.consecutive_pre_snapshot_events.saturating_add(1);
            if self.consecutive_pre_snapshot_events >= MAX_CONSECUTIVE_PRE_SNAPSHOT_EVENTS {
                self.consecutive_pre_snapshot_events = 0;
                return WatchAction::NonForkProtocolError(protocol_err(
                    "coordinator sent consecutive watch events before initial snapshot",
                ));
            }
            return WatchAction::Resnapshot {
                reason: ReasonCode::None,
            };
        }

        // Step 2(b): Stream ID changed mid-stream -> resnapshot.
        if let Some(ref active_sid) = self.stream_id
            && active_sid != &event.stream_id
        {
            return WatchAction::Resnapshot {
                reason: ReasonCode::None,
            };
        }

        // Step 2(c): Re-delivered duplicate at stream_cursor -> ignore idempotently.
        if self.stream_cursor.as_ref() == Some(&event.snapshot.cursor) {
            if self.stream_id.is_none() {
                self.stream_id = Some(event.stream_id);
            }
            return WatchAction::IgnoreDuplicate;
        }

        // Step 2(d): Cursor gap or null -> Some(db) bind transition -> resnapshot.
        let is_bind_transition = self
            .stream_cursor
            .as_ref()
            .is_some_and(|sc| sc.database_id.is_none())
            && event.snapshot.cursor.database_id.is_some();
        if self.stream_cursor.as_ref() != Some(&event.previous_cursor) || is_bind_transition {
            return WatchAction::Resnapshot {
                reason: ReasonCode::None,
            };
        }

        // Step 2(e): Sequential catch-up or live advance.
        match pin_state.validate_and_commit_watch_event(
            &event.previous_cursor,
            event.snapshot,
            self.echoed_101_authority.as_deref(),
        ) {
            Ok(commit) => {
                self.stream_cursor = Some(commit.snapshot.cursor.clone());
                if self.stream_id.is_none() {
                    self.stream_id = Some(event.stream_id);
                }
                let advanced_high_water = commit.disposition == HighWaterDisposition::Advanced;
                if advanced_high_water {
                    self.advanced_this_connection = true;
                    self.backoff_attempt = 0;
                }
                WatchAction::EmitSnapshot {
                    snapshot: commit.snapshot,
                    advanced_high_water,
                }
            }
            Err(err) if err.is_raft_history_fork() => WatchAction::FatalRaftFork(err),
            Err(err) => WatchAction::NonForkProtocolError(err),
        }
    }

    /// Computes the reconnect cursor and Java `#140` backoff/jitter delay using OS CSPRNG.
    #[allow(dead_code)]
    pub(crate) fn on_close(
        &mut self,
        reason: WatchCloseReason,
        pin_state: &ClusterPinState,
    ) -> WatchReconnectPlan {
        let mut bytes = [0u8; 8];
        let rand_u64 = if getrandom::fill(&mut bytes).is_ok() {
            u64::from_le_bytes(bytes)
        } else {
            // Deterministic non-panicking fallback if OS RNG is unavailable during shutdown.
            u64::from(self.backoff_attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        };
        self.on_close_with_random(reason, pin_state, rand_u64)
    }

    /// Deterministic version of [`Self::on_close`] accepting an explicit random `u64` for unit
    /// tests and independent-oracle verification.
    #[allow(dead_code)]
    pub(crate) fn on_close_with_random(
        &mut self,
        reason: WatchCloseReason,
        pin_state: &ClusterPinState,
        rand_u64: u64,
    ) -> WatchReconnectPlan {
        self.stream_id = None;
        self.initial_snapshot_seen = false;
        self.echoed_101_authority = None;

        let resume_after = match reason {
            WatchCloseReason::ResnapshotRequired => {
                self.stream_cursor = None;
                None
            }
            WatchCloseReason::NonForkProtocolError => {
                self.stream_cursor = None;
                self.consecutive_pre_snapshot_events = 0;
                None
            }
            WatchCloseReason::GracefulClose
            | WatchCloseReason::PingTimeout
            | WatchCloseReason::Error { .. } => {
                let sanitized = Self::sanitize_resume_after(self.stream_cursor.clone(), pin_state);
                if sanitized.is_none() {
                    self.stream_cursor = None;
                }
                sanitized
            }
        };

        let delay_ms = match reason {
            WatchCloseReason::GracefulClose | WatchCloseReason::ResnapshotRequired => {
                if self.backoff_attempt == 0 {
                    self.backoff_attempt = 1;
                    graceful_jitter_ms(rand_u64)
                } else {
                    let ms = exponential_backoff_ms(self.backoff_attempt, rand_u64);
                    self.backoff_attempt = self.backoff_attempt.saturating_add(1);
                    ms
                }
            }
            WatchCloseReason::PingTimeout | WatchCloseReason::NonForkProtocolError => {
                let ms = exponential_backoff_ms(self.backoff_attempt, rand_u64);
                self.backoff_attempt = self.backoff_attempt.saturating_add(1);
                ms
            }
            WatchCloseReason::Error { retry_after_ms } => {
                let ms = match retry_after_ms {
                    Some(hint_ms) => retry_after_backoff_ms(hint_ms, rand_u64),
                    None => exponential_backoff_ms(self.backoff_attempt, rand_u64),
                };
                self.backoff_attempt = self.backoff_attempt.saturating_add(1);
                ms
            }
        };

        WatchReconnectPlan {
            resume_after,
            delay: Duration::from_millis(delay_ms),
        }
    }
}

fn graceful_jitter_ms(rand_u64: u64) -> u64 {
    let span = WATCH_GRACEFUL_JITTER_MAX_MS - WATCH_GRACEFUL_JITTER_MIN_MS + 1;
    WATCH_GRACEFUL_JITTER_MIN_MS.saturating_add(rand_u64 % span)
}

fn exponential_backoff_ms(attempt: u32, rand_u64: u64) -> u64 {
    // Equal jitter in [ceil/2, ceil] where ceil = min(50 * 2^(attempt + 1), 5,000),
    // staying strictly within [50 ms, 5,000 ms] with overflow-safe shift clamping.
    let shift = attempt.saturating_add(1).min(16);
    let ceil_ms = WATCH_BACKOFF_MIN_MS
        .saturating_mul(1u64 << shift)
        .min(WATCH_BACKOFF_MAX_MS);
    let floor_ms = (ceil_ms / 2).max(WATCH_BACKOFF_MIN_MS);
    let span = ceil_ms.saturating_sub(floor_ms).saturating_add(1);
    floor_ms.saturating_add(rand_u64 % span)
}

fn retry_after_backoff_ms(hint_ms: u32, rand_u64: u64) -> u64 {
    let clamped = u64::from(hint_ms).clamp(WATCH_BACKOFF_MIN_MS, WATCH_BACKOFF_MAX_MS);
    let jitter = rand_u64 % (WATCH_RETRY_AFTER_JITTER_MS + 1);
    clamped.saturating_add(jitter)
}

fn reason_from_wire_error(code: WireErrorCode) -> ReasonCode {
    match code {
        WireErrorCode::AuthorityUnavailable => ReasonCode::AuthorityUnavailable,
        WireErrorCode::CapacityExhausted => ReasonCode::CapacityExhausted,
        WireErrorCode::PersistenceUncertain => ReasonCode::PersistenceUncertain,
        WireErrorCode::PersistenceFailed => ReasonCode::PersistenceFailed,
        WireErrorCode::StaleIncarnation => ReasonCode::StaleIncarnation,
        WireErrorCode::Superseded => ReasonCode::Superseded,
        WireErrorCode::StorageConflict => ReasonCode::StorageConflict,
        WireErrorCode::IdentityConflict => ReasonCode::IdentityConflict,
        WireErrorCode::HistoryMissing => ReasonCode::HistoryMissing,
        WireErrorCode::UnsupportedConfiguration => ReasonCode::UnsupportedConfiguration,
        _ => ReasonCode::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::types::{
        Binding, DiscoveryServer, DiscoveryServerRole, GrantRef, Incarnation, IntentRef,
        ParsedQwpOrigin, PrimaryProjection, Scope, ScopePins, TlsPeerName,
    };
    use crate::discovery::wire::{WireErrorDetail, WireErrorReply};
    use std::num::NonZeroU64;

    const AUTH_1: &str = "11111111-2222-4333-8444-555555555555";
    const AUTH_2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DB_1: &str = "22222222-3333-4444-8555-666666666666";
    const DB_2: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const NODE_1: &str = "33333333-4444-4555-8666-777777777777";
    const DIGEST_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NS_1: &str = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn make_cursor(auth: &str, db: Option<&str>, term: u64, leader: u64, index: u64) -> Cursor {
        Cursor {
            authority_id: auth.to_string(),
            database_id: db.map(str::to_string),
            term: nz(term),
            leader_id: leader,
            index: nz(index),
        }
    }

    fn make_active_snapshot(
        auth: &str,
        db: &str,
        term: u64,
        leader: u64,
        index: u64,
    ) -> DiscoverySnapshot {
        let origin = ParsedQwpOrigin::parse("wss://primary.example.com:9000/").unwrap();
        let tls_id = TlsPeerName::parse("primary.example.com").unwrap();
        let binding = Binding {
            scope: Scope {
                authority_id: auth.to_string(),
                cluster: "prod-eu".to_string(),
                storage_namespace: NS_1.to_string(),
            },
            database_id: db.to_string(),
            active_intent: IntentRef {
                operation_id: "op-1".to_string(),
                intent_digest: DIGEST_64.to_string(),
            },
            epoch: nz(1),
            grant: GrantRef {
                operation_id: "grant-1".to_string(),
                order: nz(1),
                owner: Incarnation {
                    node_id: NODE_1.to_string(),
                    generation: nz(1),
                },
            },
            endpoint_revision: nz(1),
            qwp_origin: origin.clone(),
            tls_identity: tls_id.clone(),
        };
        let primary_srv = DiscoveryServer {
            node_id: NODE_1.to_string(),
            generation: nz(1),
            endpoint_revision: nz(1),
            role: DiscoveryServerRole::Primary,
            qwp_origin: origin,
            tls_identity: tls_id,
            zone: Some("eu-west-1a".to_string()),
            read_ready: true,
        };
        DiscoverySnapshot {
            cursor: make_cursor(auth, Some(db), term, leader, index),
            primary: PrimaryProjection::Active {
                binding: Box::new(binding),
            },
            servers: vec![primary_srv],
        }
    }

    fn make_pre_bind_snapshot(auth: &str, term: u64, leader: u64, index: u64) -> DiscoverySnapshot {
        DiscoverySnapshot {
            cursor: make_cursor(auth, None, term, leader, index),
            primary: PrimaryProjection::NoActive {
                reason: ReasonCode::BootPending,
            },
            servers: vec![],
        }
    }

    fn assert_fatal_raft_fork(action: WatchAction, expected_substrings: &[&str]) {
        let WatchAction::FatalRaftFork(err) = action else {
            panic!("expected WatchAction::FatalRaftFork, got {action:?}");
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(err.is_raft_history_fork());
        assert!(
            err.msg().contains("restart client"),
            "expected 'restart client' advice in error message, got: {}",
            err.msg()
        );
        for sub in expected_substrings {
            assert!(
                err.msg().contains(sub),
                "expected '{sub}' in error message, got: {}",
                err.msg()
            );
        }
    }

    fn assert_non_fork_protocol_error(action: WatchAction) {
        let WatchAction::NonForkProtocolError(err) = action else {
            panic!("expected WatchAction::NonForkProtocolError, got {action:?}");
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
    }

    #[test]
    fn resumed_attach_with_c_now_gt_after_replays_events_without_false_forks() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let snap10 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 10);
        pins.validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        let mut sm = WatchStateMachine::new();
        sm.on_open(Some(snap10.cursor.clone()), Some(AUTH_1.to_string()));
        assert_eq!(sm.stream_cursor(), Some(&snap10.cursor));
        assert_eq!(sm.stream_id(), None);
        assert!(!sm.initial_snapshot_seen());

        // Coordinator sends initial attach snapshot at C_now = 12 (> after = 10).
        let snap12 = make_active_snapshot(AUTH_1, DB_1, 2, 2, 12);
        let action = sm.on_attach_response(WatchAttachResponse::Snapshot(snap12.clone()), &pins);
        let WatchAction::EmitSnapshot {
            snapshot,
            advanced_high_water,
        } = action
        else {
            panic!("expected EmitSnapshot on resumed attach, got {action:?}");
        };
        assert_eq!(snapshot.cursor.index, nz(12));
        assert!(advanced_high_water);
        assert!(sm.initial_snapshot_seen());
        assert!(sm.advanced_this_connection());
        assert_eq!(sm.backoff_attempt(), 0);
        // Critical invariant: stream_cursor stays at `after` (10) so replayed events chain cleanly.
        assert_eq!(sm.stream_cursor(), Some(&snap10.cursor));
        assert_eq!(sm.stream_id(), None);

        // Replayed Event 10 -> 11 (historical prefix < high_water 12).
        let snap11 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 11);
        let ev1 = sm.on_event(
            WatchEvent {
                stream_id: "stream-A".to_string(),
                previous_cursor: snap10.cursor.clone(),
                snapshot: snap11.clone(),
            },
            &pins,
        );
        assert!(matches!(
            ev1,
            WatchAction::EmitSnapshot {
                advanced_high_water: false,
                ..
            }
        ));
        assert_eq!(sm.stream_cursor(), Some(&snap11.cursor));
        assert_eq!(sm.stream_id(), Some("stream-A"));
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(12));

        // Replayed Event 11 -> 12 (catches up to high_water 12 without advancing freshness).
        let ev2 = sm.on_event(
            WatchEvent {
                stream_id: "stream-A".to_string(),
                previous_cursor: snap11.cursor.clone(),
                snapshot: snap12.clone(),
            },
            &pins,
        );
        assert!(matches!(
            ev2,
            WatchAction::EmitSnapshot {
                advanced_high_water: false,
                ..
            }
        ));
        assert_eq!(sm.stream_cursor(), Some(&snap12.cursor));

        // Re-delivered duplicate at stream_cursor (12) is ignored idempotently.
        let dup = sm.on_event(
            WatchEvent {
                stream_id: "stream-A".to_string(),
                previous_cursor: snap11.cursor.clone(),
                snapshot: snap12.clone(),
            },
            &pins,
        );
        assert!(matches!(dup, WatchAction::IgnoreDuplicate));

        // Live Event 12 -> 13 advances stream_cursor and high_water.
        let snap13 = make_active_snapshot(AUTH_1, DB_1, 2, 2, 13);
        let ev3 = sm.on_event(
            WatchEvent {
                stream_id: "stream-A".to_string(),
                previous_cursor: snap12.cursor.clone(),
                snapshot: snap13.clone(),
            },
            &pins,
        );
        assert!(matches!(
            ev3,
            WatchAction::EmitSnapshot {
                advanced_high_water: true,
                ..
            }
        ));
        assert_eq!(sm.stream_cursor(), Some(&snap13.cursor));
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(13));
    }

    #[test]
    fn step1_catches_forks_before_step2_including_pre_snapshot_and_stream_cursor_index_forks() {
        let pins = ClusterPinState::new(
            Some(AUTH_1.to_string()),
            None,
            &ScopePins {
                managed_database_id: Some(DB_1.to_string()),
                managed_storage_namespace: None,
            },
        );
        let snap10 = make_active_snapshot(AUTH_1, DB_1, 2, 2, 10);
        pins.validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        // 1. Pre-snapshot fork Event must return FatalRaftFork (NEVER Resnapshot).
        let mut sm = WatchStateMachine::new();
        sm.on_open(None, None);
        let pre_snap_fork = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_2, Some(DB_1), 2, 2, 10),
                snapshot: make_active_snapshot(AUTH_2, DB_1, 2, 2, 11),
            },
            &pins,
        );
        assert_fatal_raft_fork(pre_snap_fork, &[AUTH_1, AUTH_2]);

        // 2. Fork at stream_cursor.index below high_water (previous_cursor shares index 5 with
        // stream_cursor but has different leader_id) must fail Step 1 as FatalRaftFork even though
        // previous_cursor (term 1) is a valid reverse prefix of high_water (term 2).
        let after5 = make_cursor(AUTH_1, Some(DB_1), 1, 1, 5);
        sm.on_open(Some(after5.clone()), None);
        let _ = sm.on_snapshot(snap10.clone(), &pins);
        let stream_index_fork = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 1, 99, 5),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 2, 2, 6),
            },
            &pins,
        );
        assert_fatal_raft_fork(stream_index_fork, &["index 5"]);

        // 3. Resumed snapshot regressing below `after` returns FatalRaftFork with restart advice.
        sm.on_open(Some(snap10.cursor.clone()), None);
        let regressed_snap = sm.on_snapshot(make_active_snapshot(AUTH_1, DB_1, 2, 2, 9), &pins);
        assert_fatal_raft_fork(regressed_snap, &["regressed"]);

        // 3b. Resumed snapshot with mismatched database_id at <, ==, and > after.index checks
        // immutable pins BEFORE cursor progression so diagnostics name both pinned and observed
        // database_id UUIDs plus restart advice.
        for idx in [9, 10, 11] {
            sm.on_open(Some(snap10.cursor.clone()), None);
            let wrong_db_snap =
                sm.on_snapshot(make_active_snapshot(AUTH_1, DB_2, 2, 2, idx), &pins);
            assert_fatal_raft_fork(wrong_db_snap, &[DB_1, DB_2]);
        }

        // 4. Pre-bind -> bound event with wrong database_id against upfront ScopePins fails Step 1
        // as FatalRaftFork (does not resnapshot).
        let pinned_pre_bind = ClusterPinState::new(
            Some(AUTH_1.to_string()),
            None,
            &ScopePins {
                managed_database_id: Some(DB_1.to_string()),
                managed_storage_namespace: None,
            },
        );
        let mut sm_bind = WatchStateMachine::new();
        sm_bind.on_open(None, None);
        let pre1 = make_pre_bind_snapshot(AUTH_1, 1, 1, 1);
        let _ = sm_bind.on_snapshot(pre1.clone(), &pinned_pre_bind);
        let wrong_db_bind = sm_bind.on_event(
            WatchEvent {
                stream_id: "s-bind".to_string(),
                previous_cursor: pre1.cursor.clone(),
                snapshot: make_active_snapshot(AUTH_1, DB_2, 1, 1, 2),
            },
            &pinned_pre_bind,
        );
        assert_fatal_raft_fork(wrong_db_bind, &[DB_1, DB_2]);

        // 5. Valid pre-bind -> bound event matching upfront ScopePins passes Step 1 and triggers
        // Step 2(d) Resnapshot without mutating high_water.
        let valid_db_bind = sm_bind.on_event(
            WatchEvent {
                stream_id: "s-bind".to_string(),
                previous_cursor: pre1.cursor.clone(),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 1, 1, 2),
            },
            &pinned_pre_bind,
        );
        assert!(matches!(valid_db_bind, WatchAction::Resnapshot { .. }));
        assert_eq!(pinned_pre_bind.high_water_cursor().unwrap().index, nz(1));
    }

    #[test]
    fn step1_catches_sub_high_water_stream_cursor_and_previous_cursor_forks() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let snap10 = make_active_snapshot(AUTH_1, DB_1, 5, 5, 10);
        pins.validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        let after5 = make_cursor(AUTH_1, Some(DB_1), 2, 2, 5);
        let mut sm = WatchStateMachine::new();
        sm.on_open(Some(after5.clone()), None);

        // Pre-snapshot sub-high_water fork at prev.index != sc.index must return FatalRaftFork
        // (never Resnapshot) and leave consecutive_pre_snapshot_events untouched.
        let pre_snap_prev_fork = sm.on_event(
            WatchEvent {
                stream_id: "s-pre".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 1, 1, 6),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 7),
            },
            &pins,
        );
        assert_fatal_raft_fork(pre_snap_prev_fork, &["term regressed"]);
        assert_eq!(sm.consecutive_pre_snapshot_events(), 0);

        // Now deliver initial snapshot snap10 so stream_cursor = after5 (< high_water = snap10).
        assert!(matches!(
            sm.on_snapshot(snap10.clone(), &pins),
            WatchAction::EmitSnapshot {
                advanced_high_water: false,
                ..
            }
        ));
        assert_eq!(sm.stream_cursor(), Some(&after5));

        // (a) stream_cursor -> event.snapshot.cursor regression below high_water.
        let cur_regressed = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 1, 1, 3),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 1, 1, 4),
            },
            &pins,
        );
        assert_fatal_raft_fork(cur_regressed, &["regressed"]);

        // (b) stream_cursor -> event.snapshot.cursor metadata conflict at stream_cursor.index.
        let cur_conflict = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 1, 1, 4),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 2, 99, 5),
            },
            &pins,
        );
        assert_fatal_raft_fork(cur_conflict, &["index 5"]);

        // (c1) prev.index > sc.index with term regression below high_water.
        let prev_gt_term_reg = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 1, 1, 6),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 7),
            },
            &pins,
        );
        assert_fatal_raft_fork(prev_gt_term_reg, &["term regressed"]);

        // (c2) prev.index > sc.index with same-term leader conflict below high_water.
        let prev_gt_leader = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 2, 99, 6),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 7),
            },
            &pins,
        );
        assert_fatal_raft_fork(prev_gt_leader, &["leader_id changed"]);

        // (c3) prev.index > sc.index with bound database_id cleared to None below high_water.
        let prev_gt_cleared_db = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, None, 2, 2, 6),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 7),
            },
            &pins,
        );
        assert_fatal_raft_fork(prev_gt_cleared_db, &["database_id"]);

        // (c4a) prev.index < sc.index failing reverse historical-prefix leader consistency.
        let prev_lt_leader = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 2, 99, 4),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 6),
            },
            &pins,
        );
        assert_fatal_raft_fork(prev_lt_leader, &["leader_id changed"]);

        // (c4b) prev.index < sc.index failing reverse historical-prefix term monotonicity.
        let prev_lt_term = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: make_cursor(AUTH_1, Some(DB_1), 3, 3, 4),
                snapshot: make_active_snapshot(AUTH_1, DB_1, 3, 3, 6),
            },
            &pins,
        );
        assert_fatal_raft_fork(prev_lt_term, &["term regressed"]);

        // None of the rejected forks mutated stream_cursor or high_water.
        assert_eq!(sm.stream_cursor(), Some(&after5));
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(10));
    }

    #[test]
    fn rejects_duplicate_initial_snapshot_as_non_fork_protocol_error() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let mut sm = WatchStateMachine::new();
        sm.on_open(None, None);

        let snap10 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 10);
        assert!(matches!(
            sm.on_snapshot(snap10.clone(), &pins),
            WatchAction::EmitSnapshot {
                advanced_high_water: true,
                ..
            }
        ));

        let snap11 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 11);
        assert_non_fork_protocol_error(sm.on_snapshot(snap11, &pins));
        assert_eq!(sm.stream_cursor(), Some(&snap10.cursor));
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(10));
    }

    #[test]
    fn escalates_consecutive_pre_snapshot_events_and_handles_stream_id_change_and_gap() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let snap10 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 10);
        pins.validate_and_commit_snapshot(snap10.clone(), None)
            .unwrap();

        let mut sm = WatchStateMachine::new();
        sm.on_open(None, None);

        // 1st non-fork pre-snapshot event -> Resnapshot (counter = 1).
        let snap11 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 11);
        let first = sm.on_event(
            WatchEvent {
                stream_id: "s-1".to_string(),
                previous_cursor: snap10.cursor.clone(),
                snapshot: snap11.clone(),
            },
            &pins,
        );
        assert!(matches!(first, WatchAction::Resnapshot { .. }));
        assert_eq!(sm.consecutive_pre_snapshot_events(), 1);
        // Must not commit high_water from rejected pre-snapshot event.
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(10));

        // Reconnect and receive a 2nd consecutive non-fork pre-snapshot event -> NonForkProtocolError.
        let plan = sm.on_close_with_random(WatchCloseReason::ResnapshotRequired, &pins, 0);
        assert_eq!(plan.resume_after, None);
        sm.on_open(plan.resume_after, None);

        let second = sm.on_event(
            WatchEvent {
                stream_id: "s-2".to_string(),
                previous_cursor: snap10.cursor.clone(),
                snapshot: snap11.clone(),
            },
            &pins,
        );
        let WatchAction::NonForkProtocolError(err) = second else {
            panic!(
                "expected NonForkProtocolError on 2nd consecutive pre-snapshot event, got {second:?}"
            );
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
        assert_eq!(sm.consecutive_pre_snapshot_events(), 0);

        // Fresh snapshot resets consecutive_pre_snapshot_events and establishes stream_cursor.
        sm.on_open(None, None);
        let _ = sm.on_snapshot(snap10.clone(), &pins);
        let _ = sm.on_event(
            WatchEvent {
                stream_id: "s-live".to_string(),
                previous_cursor: snap10.cursor.clone(),
                snapshot: snap11.clone(),
            },
            &pins,
        );
        assert_eq!(sm.stream_id(), Some("s-live"));

        // Stream ID change mid-stream -> Resnapshot.
        let snap12 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 12);
        let sid_change = sm.on_event(
            WatchEvent {
                stream_id: "s-other".to_string(),
                previous_cursor: snap11.cursor.clone(),
                snapshot: snap12.clone(),
            },
            &pins,
        );
        assert!(matches!(sid_change, WatchAction::Resnapshot { .. }));

        // Gap (`previous_cursor != stream_cursor`) -> Resnapshot.
        let snap13 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 13);
        let gap = sm.on_event(
            WatchEvent {
                stream_id: "s-live".to_string(),
                previous_cursor: snap12.cursor.clone(),
                snapshot: snap13,
            },
            &pins,
        );
        assert!(matches!(gap, WatchAction::Resnapshot { .. }));
    }

    #[test]
    fn classifies_all_4_watch_attach_response_variants() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let mut sm = WatchStateMachine::new();
        sm.on_open(None, None);

        // ResnapshotRequired on attach.
        assert!(matches!(
            sm.on_attach_response(
                WatchAttachResponse::ResnapshotRequired {
                    reason: ReasonCode::HistoryMissing
                },
                &pins
            ),
            WatchAction::Resnapshot {
                reason: ReasonCode::HistoryMissing
            }
        ));

        // Retryable WireErrorReply -> AttachUnavailable.
        assert!(matches!(
            sm.on_attach_response(
                WatchAttachResponse::ErrorReply(WireErrorReply {
                    request_id: None,
                    error: WireErrorDetail {
                        code: WireErrorCode::AuthorityUnavailable,
                        operation_id: None,
                        retry_after_ms: Some(1_500),
                    },
                }),
                &pins
            ),
            WatchAction::AttachUnavailable {
                reason: ReasonCode::AuthorityUnavailable,
                error_code: Some(WireErrorCode::AuthorityUnavailable),
                retry_after_ms: Some(1_500),
            }
        ));

        // Non-retryable WireErrorReply -> AttachRefused.
        assert!(matches!(
            sm.on_attach_response(
                WatchAttachResponse::ErrorReply(WireErrorReply {
                    request_id: None,
                    error: WireErrorDetail {
                        code: WireErrorCode::AuthorityMismatch,
                        operation_id: None,
                        retry_after_ms: None,
                    },
                }),
                &pins
            ),
            WatchAction::AttachRefused {
                error_code: Some(WireErrorCode::AuthorityMismatch),
                ..
            }
        ));

        // LookupStatus unavailable and refused.
        assert!(matches!(
            sm.on_attach_response(
                WatchAttachResponse::LookupStatus {
                    outcome: WatchAttachLookupOutcome::Unavailable,
                    reason: ReasonCode::BootPending,
                },
                &pins
            ),
            WatchAction::AttachUnavailable {
                reason: ReasonCode::BootPending,
                error_code: None,
                retry_after_ms: None,
            }
        ));
        assert!(matches!(
            sm.on_attach_response(
                WatchAttachResponse::LookupStatus {
                    outcome: WatchAttachLookupOutcome::Refused,
                    reason: ReasonCode::IdentityConflict,
                },
                &pins
            ),
            WatchAction::AttachRefused {
                reason: ReasonCode::IdentityConflict,
                error_code: None,
                retry_after_ms: None,
            }
        ));
    }

    #[test]
    fn computes_exact_java_140_reconnect_backoff_and_cursor_selection() {
        let pins = ClusterPinState::new(None, None, &ScopePins::default());
        let mut sm = WatchStateMachine::new();
        sm.on_open(None, None);

        // Pre-bind snapshot: graceful close clears pre-bind resume_after to None and uses 50..=250 ms.
        let pre1 = make_pre_bind_snapshot(AUTH_1, 1, 1, 1);
        let _ = sm.on_snapshot(pre1, &pins);
        let plan_pre_min = sm.on_close_with_random(WatchCloseReason::GracefulClose, &pins, 0);
        assert_eq!(plan_pre_min.resume_after, None);
        assert_eq!(plan_pre_min.delay, Duration::from_millis(50));
        assert_eq!(sm.backoff_attempt(), 1);

        // Reconnect, receive bound snapshot advancing high_water -> resets backoff_attempt to 0.
        sm.on_open(None, None);
        let snap10 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 10);
        let _ = sm.on_snapshot(snap10.clone(), &pins);
        assert_eq!(sm.backoff_attempt(), 0);

        // First graceful close with bound database_id preserves resume_after and uses 50..=250 ms.
        let plan_max = sm.on_close_with_random(WatchCloseReason::GracefulClose, &pins, 200);
        assert_eq!(plan_max.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(plan_max.delay, Duration::from_millis(250));
        assert_eq!(sm.backoff_attempt(), 1);
        assert_eq!(sm.stream_id(), None);

        // Non-advancing reconnect closing gracefully again switches to exponential backoff
        // (attempt 1: exact equal-jitter endpoints 100 ms at rand=0 and 200 ms at rand=100).
        sm.on_open(plan_max.resume_after.clone(), None);
        let _ = sm.on_snapshot(snap10.clone(), &pins);
        assert!(!sm.advanced_this_connection());
        assert_eq!(sm.backoff_attempt(), 1);
        let mut sm_a1_min = sm.clone();
        let non_adv_min = sm_a1_min.on_close_with_random(WatchCloseReason::GracefulClose, &pins, 0);
        assert_eq!(non_adv_min.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(non_adv_min.delay, Duration::from_millis(100));
        let non_adv_max = sm.on_close_with_random(WatchCloseReason::GracefulClose, &pins, 100);
        assert_eq!(non_adv_max.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(non_adv_max.delay, Duration::from_millis(200));

        // PingTimeout preserves resume_after (when bound) and applies exponential backoff
        // (attempt 2: exact equal-jitter endpoints 200 ms at rand=0 and 400 ms at rand=200).
        let mut sm_a2_max = sm.clone();
        let ping_max = sm_a2_max.on_close_with_random(WatchCloseReason::PingTimeout, &pins, 200);
        assert_eq!(ping_max.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(ping_max.delay, Duration::from_millis(400));
        let ping_min = sm.on_close_with_random(WatchCloseReason::PingTimeout, &pins, 0);
        assert_eq!(ping_min.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(ping_min.delay, Duration::from_millis(200));

        // Error with extreme retry_after_ms clamps to 5,000 ms + exact 0..=200 ms jitter.
        let mut sm_retry_min = sm.clone();
        let huge_retry_min = sm_retry_min.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: Some(u32::MAX),
            },
            &pins,
            0,
        );
        assert_eq!(huge_retry_min.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(huge_retry_min.delay, Duration::from_millis(5_000));
        let huge_retry_max = sm.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: Some(u32::MAX),
            },
            &pins,
            200,
        );
        assert_eq!(huge_retry_max.resume_after, Some(snap10.cursor.clone()));
        assert_eq!(huge_retry_max.delay, Duration::from_millis(5_200));

        // Error with retry_after_ms = 0 clamps to 50 ms floor + exact 0..=200 ms jitter.
        let mut sm_zero_max = sm.clone();
        let zero_retry_max = sm_zero_max.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: Some(0),
            },
            &pins,
            200,
        );
        assert_eq!(zero_retry_max.delay, Duration::from_millis(250));
        let zero_retry_min = sm.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: Some(0),
            },
            &pins,
            0,
        );
        assert_eq!(zero_retry_min.delay, Duration::from_millis(50));

        // High attempt counts hit the exact ceiling equal-jitter endpoints (2,500 ms vs 5,000 ms)
        // with zero shift overflow.
        for _ in 0..8 {
            let p = sm.on_close_with_random(
                WatchCloseReason::Error {
                    retry_after_ms: None,
                },
                &pins,
                u64::MAX,
            );
            assert!(
                p.delay >= Duration::from_millis(50) && p.delay <= Duration::from_millis(5_000),
                "backoff out of [50 ms, 5,000 ms]: {:?}",
                p.delay
            );
        }
        let mut sm_ceil_min = sm.clone();
        let ceil_min = sm_ceil_min.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: None,
            },
            &pins,
            0,
        );
        assert_eq!(ceil_min.delay, Duration::from_millis(2_500));
        let ceil_max = sm.on_close_with_random(
            WatchCloseReason::Error {
                retry_after_ms: None,
            },
            &pins,
            2_500,
        );
        assert_eq!(ceil_max.delay, Duration::from_millis(5_000));

        // NonForkProtocolError resets stream_cursor & resume_after to None while preserving high_water.
        let proto_plan = sm.on_close_with_random(WatchCloseReason::NonForkProtocolError, &pins, 0);
        assert_eq!(proto_plan.resume_after, None);
        assert_eq!(sm.stream_cursor(), None);
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(10));

        // Advancing cursor resets backoff_attempt to 0 so first ResnapshotRequired gets 50..=250 ms.
        sm.on_open(None, None);
        let snap11 = make_active_snapshot(AUTH_1, DB_1, 1, 1, 11);
        let _ = sm.on_snapshot(snap11, &pins);
        assert_eq!(sm.backoff_attempt(), 0);
        let resnap_plan = sm.on_close_with_random(WatchCloseReason::ResnapshotRequired, &pins, 100);
        assert_eq!(resnap_plan.resume_after, None);
        assert_eq!(resnap_plan.delay, Duration::from_millis(150));
        assert_eq!(pins.high_water_cursor().unwrap().index, nz(11));
    }
}
