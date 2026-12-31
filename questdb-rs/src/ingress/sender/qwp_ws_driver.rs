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

#![allow(dead_code)]

//! QWP/WebSocket send-core mechanics over an explicit transport abstraction.
//!
//! The publication store owns queue and receipt state. `QwpWsSendCore` owns
//! transport plus connection-local progress state and exposes the progress
//! primitives used by both manual and background schedulers.

use std::collections::{HashMap, VecDeque};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::fmt::{Debug, Formatter};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::io::Write;
use std::sync::Arc;
#[cfg(feature = "sync-sender-qwp-ws")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "sync-sender-qwp-ws")]
use rand::Rng;

#[cfg(feature = "sync-sender-qwp-ws")]
use crate::discovery::tls::TlsRootsReloader;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::discovery::{DiscoveryClient, LookupAbortHandle};
use crate::error;
use crate::ingress::conf::DurableAckTiers;
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::conf::{QwpWsConfig, QwpWsEndpoint};
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::tls::TlsSettings;
use crate::{Error, ErrorCode};

#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws::{
    ManagedWriteConnectSuccess, QwpWsConnectKind, QwpWsConnectRoundSuccess, QwpWsHostHealthTracker,
    TrafficGate, WsFrameRead, WsFrameReader, WsStream, connect_managed_write_round,
    connect_qwp_ws_endpoint_round, qwp_ws_configured_endpoints, write_binary_frame,
    write_ping_frame,
};
use super::qwp_ws_auth_rejection::{
    AuthRejectionPolicy, OrphanAuthRideOut, is_upgrade_auth_rejection,
};
use super::qwp_ws_codec::{self as codec, PipelinedResponse};
#[cfg(feature = "sync-sender-qwp-ws")]
use super::qwp_ws_managed_fencer::ManagedConnectFencer;
use super::qwp_ws_ownership::{
    QwpWsErrorCategory, QwpWsErrorPolicy, QwpWsProgress, QwpWsSenderError,
};
use super::qwp_ws_queue::{
    OutboundFrame, OutboundFrameView, QueueError, QwpReceipt, QwpReceiptStatus, SentFrame,
};
use super::qwp_ws_sfa_catchup::{
    CatchUpEntryTooLarge, CatchUpFrameBuildError, CatchUpStreamError, SentDictMirror,
    frame_delta_start,
};
#[cfg(test)]
use super::qwp_ws_sfa_queue::SfaMemoryQueueOptions;
use super::qwp_ws_sfa_queue::{
    SfaCleanupFailure, SfaFrameQueue, SfaProducer, SfaProgressView, SfaSendCursor,
    SfaStorageFinish, SfaStorageResult, SfaStorageStep,
};
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ws::frame::OPCODE_BINARY;

pub(crate) const DEFAULT_EVENT_CAPACITY: usize = 1024;
pub(crate) const DEFAULT_MAX_FRAME_REJECTIONS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReconnectPolicy {
    max_duration: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl ReconnectPolicy {
    pub(crate) fn bounded(
        max_duration: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        Self {
            max_duration,
            initial_backoff,
            max_backoff,
        }
    }

    fn no_backoff(max_duration: Duration) -> Self {
        Self {
            max_duration,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        }
    }

    pub(crate) fn max_duration(&self) -> Duration {
        self.max_duration
    }

    pub(crate) fn initial_backoff(&self) -> Duration {
        self.initial_backoff
    }

    pub(crate) fn max_backoff(&self) -> Duration {
        self.max_backoff
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct PoisonFrameTracker {
    fsn: Option<u64>,
    completed_fsn: Option<u64>,
    rejection_count: usize,
    first_strike_at: Option<Instant>,
}

impl PoisonFrameTracker {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn record_failure(
        &mut self,
        fsn: u64,
        completed_fsn: Option<u64>,
        limit: usize,
        min_escalation_window: Duration,
        now: Instant,
    ) -> bool {
        // Keyed on the completed watermark alone: a strike is "the server
        // refused progress again", whichever frame it named this time. Inside
        // a deferred group the head is unackable until the committing frame
        // lands, so successive rejects may land on different frames of the
        // same stalled group; keying on the frame would restart the count on
        // every such change and never escalate.
        if self.fsn.is_some() && self.completed_fsn == completed_fsn {
            self.rejection_count = self.rejection_count.saturating_add(1);
        } else {
            self.completed_fsn = completed_fsn;
            self.rejection_count = 1;
            self.first_strike_at = Some(now);
        }
        self.fsn = Some(fsn);
        if self.rejection_count < limit {
            return false;
        }
        min_escalation_window.is_zero()
            || self.first_strike_at.is_some_and(|first_strike_at| {
                now.saturating_duration_since(first_strike_at) >= min_escalation_window
            })
    }

    fn strikes(&self) -> usize {
        self.rejection_count
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct QwpWsCoreTestHarness<Q, T> {
    store: QwpWsPublicationStore<Q>,
    send_core: QwpWsSendCore<T>,
}

// Connection-local send-loop state shared by the manual and background
// schedulers. It owns transport and cursor state, but never owns publication
// state.
#[derive(Debug)]
pub(crate) struct QwpWsSendCore<T> {
    transport: T,
    send_cursor: SendCursor,
    /// I/O-thread-local mirror of every symbol dictionary entry sent on this
    /// connection, used to re-register the whole dictionary via catch-up frame(s)
    /// on reconnect. Inert (disabled) unless the store enables delta mode via
    /// [`Self::enable_delta_dict`]; disabled keeps every frame self-sufficient.
    dict_mirror: SentDictMirror,
    /// Set on a successful reconnect when delta mode is active: the next send
    /// iteration emits the full-dictionary catch-up frame(s) before replaying the
    /// queued delta frames, so the fresh server can resolve them. Cleared once
    /// emitted.
    catch_up_pending: bool,
    /// Consecutive local catch-up failures. Used to pace reconnects when memory
    /// pressure or an endpoint-specific batch cap prevents frame construction.
    catch_up_retry_strikes: usize,
    durable_ack: Option<DurableAckTracker>,
    reconnect_policy: ReconnectPolicy,
    pending_reconnect: Option<QwpWsReconnectState>,
    poison_tracker: PoisonFrameTracker,
    max_frame_rejections: usize,
    poison_min_escalation_window: Duration,
    /// Consecutive role/writability (`RetriableOther`) recycles with no
    /// completed-watermark progress in between, paired with the watermark
    /// observed at the last such recycle. Role rejects are strike-exempt and
    /// never terminal (a node-state verdict says nothing about the bytes), so
    /// this counter is the only thing bounding an all-replica window: the
    /// first zero-progress recycle stays immediate (a genuine failover must
    /// rotate endpoints without delay), consecutive ones pace with the capped
    /// doubling dose. Mirrors the Java client's `failExemptPaced`.
    zero_progress_role_recycles: usize,
    completed_at_last_role_recycle: Option<u64>,
    sends_on_connection: u64,
    /// What a server's 401 or 403 on a reconnect upgrade does: retried
    /// indefinitely by a sender (D1), ridden out and then given up by an
    /// orphan drainer (design/qwp-token-provider-spec.md §8.3).
    auth_rejections: AuthRejectionPolicy,
}

#[derive(Debug)]
pub(crate) enum QwpWsSendProgress {
    Outcome(DriveOutcome),
    TransportFailure(TransportFailure),
}

#[derive(Debug)]
pub(crate) enum QwpWsHotSendProgress {
    NoResponse {
        frame: SentFrame,
        replayed: bool,
    },
    Response {
        frame: SentFrame,
        replayed: bool,
        response: TransportResponse,
    },
    TransportFailure {
        frame: SentFrame,
        replayed: bool,
        failure: TransportFailure,
    },
}

#[derive(Debug)]
pub(crate) struct QwpWsHotResponseProgress {
    pub(crate) outcome: DriveOutcome,
    pub(crate) events: Vec<DriverEvent>,
    pub(crate) ok_fsn: Option<u64>,
}

impl QwpWsHotResponseProgress {
    fn idle() -> Self {
        Self {
            outcome: DriveOutcome::Idle,
            events: Vec::new(),
            ok_fsn: None,
        }
    }

    fn from_optional_event(outcome: DriveOutcome, event: Option<DriverEvent>) -> Self {
        let events = event.into_iter().collect();
        Self {
            outcome,
            events,
            ok_fsn: None,
        }
    }

    fn with_ok_fsn(mut self, fsn: u64) -> Self {
        self.ok_fsn = Some(fsn);
        self
    }
}

#[derive(Debug)]
pub(crate) enum QwpWsTransportFailureAction {
    Reconnect {
        reason: ReconnectReason,
        initial_error: Error,
        pace: Duration,
    },
    Terminal(Error),
}

#[derive(Debug)]
pub(crate) enum QwpWsReconnectStep {
    Reconnected {
        reason: ReconnectReason,
    },
    RetryAfter {
        sleep_for: Duration,
    },
    /// The reconnect budget ran out before this attempt. The caller starts a
    /// fresh budget unless the latest failure is terminal for an established
    /// connection.
    BudgetExhausted(Error),
    /// The reconnect can never succeed: stop.
    Terminal(Error),
}

#[derive(Debug)]
pub(crate) struct QwpWsReconnectState {
    policy: ReconnectPolicy,
    context: &'static str,
    reason: ReconnectReason,
    started: Instant,
    deadline: Option<Instant>,
    backoff: Duration,
    pace_first_attempt: Option<Duration>,
    last_error: Error,
    attempts: usize,
}

impl QwpWsReconnectState {
    fn new(
        policy: ReconnectPolicy,
        context: &'static str,
        reason: ReconnectReason,
        initial_error: Error,
    ) -> Self {
        let started = Instant::now();
        let deadline = (!policy.max_duration.is_zero())
            .then(|| started.checked_add(policy.max_duration))
            .flatten();
        Self {
            policy,
            context,
            reason,
            started,
            deadline,
            backoff: policy.initial_backoff,
            pace_first_attempt: None,
            last_error: initial_error,
            attempts: 0,
        }
    }

    pub(crate) fn with_pace(mut self, pace: Duration) -> Self {
        if !pace.is_zero() {
            self.deadline = self
                .deadline
                .and_then(|deadline| deadline.checked_add(pace));
            self.pace_first_attempt = Some(pace);
        }
        self
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(crate) fn initial_backoff(&self) -> Duration {
        self.policy.initial_backoff
    }

    /// How many reconnect attempts this budget has made.
    pub(crate) fn attempts(&self) -> usize {
        self.attempts
    }

    /// Computes the remaining outer reconnect budget from a single monotonic
    /// clock read, returning `Err(())` once `self.deadline` has expired (or
    /// after the single attempt allowed when `max_duration` is zero).
    fn remaining_budget(&self) -> Result<Option<Duration>, ()> {
        if self.policy.max_duration.is_zero() {
            return if self.attempts == 0 {
                Ok(None)
            } else {
                Err(())
            };
        }
        match self.deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    Err(())
                } else {
                    Ok(Some(remaining))
                }
            }
            None => Ok(None),
        }
    }

    pub(crate) fn retry_budget_exhausted_error(&self) -> Error {
        retry_budget_exhausted_error(
            self.context,
            self.attempts,
            self.started,
            Some(self.last_error.clone()),
        )
    }

    pub(crate) fn next_after_retryable_terminal(&self, err: Error) -> Self {
        Self::new(self.policy, self.context, self.reason, err)
    }

    /// The latest attempt's failure, or what started the reconnect.
    pub(crate) fn last_error(&self) -> &Error {
        &self.last_error
    }

    pub(crate) fn take_first_attempt_pace(&mut self) -> Option<Duration> {
        self.pace_first_attempt.take()
    }

    fn record_retryable_error(&mut self, err: Error) -> (Duration, bool) {
        let role_reject = is_qwp_ws_role_reject_error(&err);
        let sleep_for =
            reconnect_sleep_duration(role_reject, self.policy.initial_backoff, self.backoff);
        let budget_expired = self.policy.max_duration.is_zero()
            || self
                .deadline
                .is_some_and(|dl| dl.saturating_duration_since(Instant::now()) <= sleep_for);
        let prior = std::mem::replace(&mut self.last_error, Error::new(ErrorCode::SocketError, ""));
        // Only carry a prior attempt's refusal forward within the same reconnect
        // cycle; on Attempt 1, `self.last_error` holds the disconnect trigger or
        // previous cycle's exhausted error.
        let same_cycle_prior = (self.attempts > 1).then_some(prior);
        self.last_error = super::qwp_ws::select_managed_write_retryable_error(
            same_cycle_prior,
            err,
            budget_expired,
        );
        self.backoff = if role_reject {
            self.policy.initial_backoff
        } else {
            double_duration(self.backoff).min(self.policy.max_backoff)
        };
        (sleep_for, budget_expired)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicationState {
    Open,
    Closing,
    Terminal,
}

#[derive(Debug, Clone)]
pub(crate) struct PublicationLifecycle {
    state: Arc<AtomicU8>,
}

const PUBLICATION_OPEN: u8 = 0;
const PUBLICATION_CLOSING: u8 = 1;
const PUBLICATION_TERMINAL: u8 = 2;

impl PublicationState {
    fn from_raw(state: u8) -> Self {
        match state {
            PUBLICATION_OPEN => Self::Open,
            PUBLICATION_CLOSING => Self::Closing,
            PUBLICATION_TERMINAL => Self::Terminal,
            _ => Self::Terminal,
        }
    }
}

impl PublicationLifecycle {
    fn new() -> Self {
        Self {
            state: Arc::new(AtomicU8::new(PUBLICATION_OPEN)),
        }
    }

    pub(crate) fn load(&self) -> PublicationState {
        PublicationState::from_raw(self.state.load(Ordering::Acquire))
    }

    pub(crate) fn begin_close(&self) {
        let _ = self.state.compare_exchange(
            PUBLICATION_OPEN,
            PUBLICATION_CLOSING,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn terminalize(&self) -> PublicationState {
        PublicationState::from_raw(self.state.swap(PUBLICATION_TERMINAL, Ordering::AcqRel))
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.load() == PublicationState::Terminal
    }
}

/// Lifetime counters mirroring the Java QwpWebSocketSender's total-* getters.
/// Bumped at the same event sites the Java sidecar reports on so the QWP/WS
/// e2e harness (questdb-enterprise/questdb-ent/e2e) can observe identical
/// signals across language bindings.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct QwpWsCounters {
    pub total_frames_sent: u64,
    pub total_frames_replayed: u64,
    pub total_acks: u64,
    pub total_reconnect_attempts: u64,
    pub total_reconnects_succeeded: u64,
    pub total_server_errors: u64,
}

impl From<QwpWsCounters> for super::qwp_ws_ownership::QwpWsTotals {
    fn from(counters: QwpWsCounters) -> Self {
        Self {
            frames_sent: counters.total_frames_sent,
            frames_replayed: counters.total_frames_replayed,
            acks: counters.total_acks,
            reconnect_attempts: counters.total_reconnect_attempts,
            reconnects_succeeded: counters.total_reconnects_succeeded,
            server_errors: counters.total_server_errors,
        }
    }
}

#[derive(Debug)]
pub(crate) struct QwpWsPublicationStore<Q = SfaFrameQueue> {
    queue: Q,
    events: DriverEventRing,
    lifecycle: PublicationLifecycle,
    terminal_error: Option<Error>,
    terminal_sender_error: Option<QwpWsSenderError>,
    last_server_error: Option<QwpServerError>,
    rejected_frames: VecDeque<QwpRejectedFrame>,
    sender_errors: SenderErrorLog,
    rejection_sink: Option<Arc<crate::ingress::rejection_events::RejectionEventSource>>,
    counters: QwpWsCounters,
    /// Why the latest attempt to (re)connect failed, while the transport is
    /// down; `None` once a connection is established.
    reconnect_failure: Option<Error>,
}

impl<Q: PublicationLog> QwpWsPublicationStore<Q> {
    pub(crate) fn new(queue: Q, event_capacity: usize) -> Self {
        Self {
            queue,
            events: DriverEventRing::new(event_capacity),
            lifecycle: PublicationLifecycle::new(),
            terminal_error: None,
            terminal_sender_error: None,
            last_server_error: None,
            rejected_frames: VecDeque::new(),
            sender_errors: SenderErrorLog::new(event_capacity),
            rejection_sink: None,
            counters: QwpWsCounters::default(),
            reconnect_failure: None,
        }
    }

    /// Record why the latest attempt to (re)connect failed. An ACK wait that
    /// times out while the transport is down reports it, rather than a server
    /// that stopped acknowledging (see [`ack_wait_timeout_error`]).
    pub(crate) fn record_reconnect_failure(&mut self, err: &Error) {
        self.reconnect_failure = Some(err.clone());
    }

    /// A connection is established: no reconnect is failing any more.
    pub(crate) fn clear_reconnect_failure(&mut self) {
        self.reconnect_failure = None;
    }

    pub(crate) fn reconnect_failure(&self) -> Option<&Error> {
        self.reconnect_failure.as_ref()
    }

    pub(crate) fn set_rejection_sink(
        &mut self,
        sink: Option<Arc<crate::ingress::rejection_events::RejectionEventSource>>,
    ) {
        self.rejection_sink = sink;
    }

    pub(crate) fn counters(&self) -> QwpWsCounters {
        self.counters
    }

    pub(crate) fn record_reconnect_attempt(&mut self) {
        self.counters.total_reconnect_attempts += 1;
    }

    pub(crate) fn lifecycle(&self) -> PublicationLifecycle {
        self.lifecycle.clone()
    }

    pub(crate) fn check_durability(&self) -> Result<(), DriverError> {
        self.queue.check_durability()
    }

    pub(crate) fn storage_maintenance_in_flight(&self) -> Result<bool, DriverError> {
        self.queue.storage_maintenance_in_flight()
    }

    pub(crate) fn try_submit(&mut self, payload: &[u8]) -> Result<QwpReceipt, DriverError> {
        match self.lifecycle.load() {
            PublicationState::Open => {}
            PublicationState::Closing => return Err(DriverError::Closing),
            PublicationState::Terminal => return Err(DriverError::Terminal),
        }
        let receipt = self.queue.try_publish(payload)?;
        self.push_event(DriverEvent::Published { fsn: receipt.fsn });
        Ok(receipt)
    }

    pub(crate) fn take_producer(&mut self) -> Option<SfaProducer> {
        self.queue.take_producer()
    }

    /// See [`PublicationLog::producer`].
    pub(crate) fn producer(&self) -> Option<&SfaProducer> {
        self.queue.producer()
    }

    pub(crate) fn progress_view(&self) -> SfaProgressView {
        self.queue.progress_view()
    }

    pub(crate) fn record_sent_frame(
        &mut self,
        send_cursor: &mut SendCursor,
        frame: SentFrame,
    ) -> Result<(), DriverError> {
        let replayed = send_cursor.commit_sent(frame)?;
        self.record_sent_event(frame, replayed);
        Ok(())
    }

    pub(crate) fn record_sent_event(&mut self, frame: SentFrame, replayed: bool) {
        self.counters.total_frames_sent += 1;
        if replayed {
            self.counters.total_frames_replayed += 1;
        }
        self.push_event(DriverEvent::Sent {
            fsn: frame.fsn,
            wire_seq: frame.wire_seq,
        });
    }

    pub(crate) fn record_completed_through_event(&mut self, fsn: u64, wire_seq: u64) {
        self.queue.persist_completed_fsn(fsn);
        self.push_event(DriverEvent::CompletedThrough { fsn, wire_seq });
    }

    pub(crate) fn record_driver_event(&mut self, event: DriverEvent) {
        self.push_event(event);
    }

    pub(crate) fn mark_terminal(&mut self, error: Option<Error>) {
        self.try_mark_terminal(error);
    }

    fn try_mark_terminal(&mut self, error: Option<Error>) -> bool {
        if self.lifecycle.load() == PublicationState::Terminal {
            return false;
        }
        // Publish all terminal diagnostics before releasing the terminal
        // lifecycle state. An observer that acquires Terminal can therefore
        // immediately consume the matching diagnostic.
        self.terminal_error = error;
        let previous = self.lifecycle.terminalize();
        debug_assert_ne!(previous, PublicationState::Terminal);
        self.push_event(DriverEvent::Terminal);
        true
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.lifecycle.is_terminal()
    }

    fn receipt_status(
        &self,
        send_cursor: &SendCursor,
        durable_ack: Option<&DurableAckTracker>,
        receipt: QwpReceipt,
    ) -> QwpReceiptStatus {
        let status = self.queue.receipt_status(receipt);
        if self.is_terminal() && status.is_pending() {
            return QwpReceiptStatus::Terminal { fsn: receipt.fsn };
        }
        if matches!(status, QwpReceiptStatus::Published { .. })
            && let Some(wire_seq) = send_cursor.wire_seq_for_fsn(receipt.fsn)
        {
            return QwpReceiptStatus::Sent {
                fsn: receipt.fsn,
                wire_seq,
            };
        }
        if matches!(status, QwpReceiptStatus::Published { .. })
            && let Some(wire_seq) =
                durable_ack.and_then(|tracker| tracker.pending_wire_seq_for_fsn(receipt.fsn))
        {
            return QwpReceiptStatus::Sent {
                fsn: receipt.fsn,
                wire_seq,
            };
        }
        status
    }

    pub(crate) fn take_storage_maintenance_step(
        &mut self,
    ) -> Result<Option<SfaStorageStep>, DriverError> {
        self.queue
            .take_storage_maintenance_step(self.lifecycle.load() == PublicationState::Open)
    }

    pub(crate) fn finish_storage_maintenance(
        &mut self,
        result: SfaStorageResult,
    ) -> Result<SfaStorageFinish, DriverError> {
        self.queue
            .finish_storage_maintenance(result, self.lifecycle.load() == PublicationState::Open)
    }

    pub(crate) fn complete_storage_maintenance(&mut self) -> Result<(), DriverError> {
        self.queue.complete_storage_maintenance()
    }

    pub(crate) fn record_storage_cleanup_failure(
        &mut self,
        failure: SfaCleanupFailure,
    ) -> Result<(), DriverError> {
        self.queue.record_storage_cleanup_failure(failure)
    }

    fn clear_unresolved_rejected_frames(&mut self) {
        let completed_fsn = self.queue.completed_fsn();
        self.rejected_frames.retain(|rejected| {
            completed_fsn.is_some_and(|completed_fsn| rejected.fsn <= completed_fsn)
        });
    }

    fn record_rejected_frame(
        &mut self,
        fsn: u64,
        wire_seq: u64,
        error: QwpServerError,
        policy: QwpWsErrorPolicy,
    ) -> QwpWsSenderError {
        self.last_server_error = Some(error.clone());
        let sender_error = sender_error_for_qwp_error(&error, wire_seq, fsn, policy);
        if self.sender_errors.capacity() != 0 {
            if self.rejected_frames.len() == self.sender_errors.capacity() {
                self.rejected_frames.pop_front();
            }
            self.rejected_frames.push_back(QwpRejectedFrame {
                fsn,
                wire_seq,
                error,
            });
        }
        self.push_sender_error(sender_error.clone());
        sender_error
    }

    fn record_reject_error(
        &mut self,
        fsn: u64,
        wire_seq: u64,
        error: QwpServerError,
        policy: QwpWsErrorPolicy,
    ) -> QwpWsSenderError {
        let sender_error = sender_error_for_qwp_error(&error, wire_seq, fsn, policy);
        self.last_server_error = Some(error);
        self.push_sender_error(sender_error.clone());
        sender_error
    }

    fn record_terminal_sender_error(
        &mut self,
        sender_error: QwpWsSenderError,
        terminal_error: Error,
        last_server_error: Option<QwpServerError>,
    ) -> Error {
        if self.lifecycle.load() == PublicationState::Terminal {
            return self.terminal_error.clone().unwrap_or(terminal_error);
        }
        if let Some(last_server_error) = last_server_error {
            self.last_server_error = Some(last_server_error);
        }
        self.terminal_sender_error = Some(sender_error.clone());
        self.sender_errors.push(sender_error.clone());
        let committed = self.try_mark_terminal(Some(terminal_error.clone()));
        debug_assert!(committed);
        // User code is the final observer: the local diagnostic rings,
        // terminal error, lifecycle latch, and driver event all precede it.
        if let Some(sink) = &self.rejection_sink {
            sink.publish(sender_error);
        }
        terminal_error
    }

    fn delivery_status(
        &self,
        send_cursor: &SendCursor,
        durable_ack: Option<&DurableAckTracker>,
        receipt: QwpReceipt,
    ) -> Result<Option<DeliveryOutcome>, DriverError> {
        match self.receipt_status(send_cursor, durable_ack, receipt) {
            QwpReceiptStatus::Completed { .. } => Ok(Some(DeliveryOutcome::Completed)),
            QwpReceiptStatus::Terminal { .. } => Ok(Some(DeliveryOutcome::Terminal)),
            QwpReceiptStatus::Published { .. } | QwpReceiptStatus::Sent { .. } => Ok(None),
            QwpReceiptStatus::Unknown { fsn } => Err(DriverError::UnknownReceipt { fsn }),
        }
    }

    pub(crate) fn set_closing(&mut self) {
        self.lifecycle.begin_close();
    }

    pub(crate) fn all_published_receipts_resolved(&self) -> bool {
        match self.queue.published_fsn() {
            None => true,
            Some(published_fsn) => self
                .queue
                .completed_fsn()
                .is_some_and(|completed_fsn| completed_fsn >= published_fsn),
        }
    }

    pub(crate) fn published_fsn(&self) -> Option<u64> {
        self.queue.published_fsn()
    }

    pub(crate) fn completed_fsn(&self) -> Option<u64> {
        self.queue.completed_fsn()
    }

    /// How many of the frames up to `last` the server has not confirmed.
    pub(crate) fn unconfirmed_through(&self, last: Option<u64>) -> u64 {
        match (self.queue.oldest_unresolved_fsn(), last) {
            (Some(oldest), Some(last)) if oldest <= last => last - oldest + 1,
            _ => 0,
        }
    }

    pub(crate) fn close_queue(&mut self) -> Result<(), DriverError> {
        self.queue.close()
    }

    /// See [`PublicationLog::close_abandoning_unresolved`].
    pub(crate) fn close_queue_abandoning_unresolved(&mut self) -> Result<(), DriverError> {
        self.queue.close_abandoning_unresolved()
    }

    pub(crate) fn record_protocol_violation(
        &mut self,
        close_code: Option<u16>,
        reason: String,
    ) -> Error {
        let from_fsn = self
            .queue
            .completed_fsn()
            .map_or(0, |fsn| fsn.saturating_add(1));
        let to_fsn = self.queue.published_fsn().unwrap_or(from_fsn).max(from_fsn);
        let message = match (close_code, reason.is_empty()) {
            (Some(close_code), true) => format!("ws-close[{close_code}]"),
            (Some(close_code), false) => format!("ws-close[{close_code}]: {reason}"),
            (None, true) => "WebSocket protocol violation".to_string(),
            (None, false) => reason,
        };
        let sender_error = QwpWsSenderError {
            category: QwpWsErrorCategory::ProtocolViolation,
            applied_policy: QwpWsErrorPolicy::Terminal,
            status: None,
            message: Some(message.clone()),
            message_sequence: None,
            from_fsn,
            to_fsn,
        };
        let terminal_error = error::fmt!(
            ServerRejection,
            "QWP/WebSocket protocol violation: {message}"
        )
        .with_qwp_ws_rejection(sender_error.clone());
        self.record_terminal_sender_error(sender_error, terminal_error, None)
    }

    pub(crate) fn poll_sender_error(&mut self) -> Option<QwpWsSenderError> {
        self.sender_errors.poll()
    }

    pub(crate) fn sender_errors_pending(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.sender_errors.pending)
    }

    pub(crate) fn poll_sender_error_notification(&mut self) -> Option<QwpWsSenderError> {
        self.sender_errors.poll_notification()
    }

    pub(crate) fn sender_errors_dropped_total(&self) -> u64 {
        self.sender_errors.dropped_total()
    }

    pub(crate) fn poll_event(&mut self) -> Option<DriverEvent> {
        self.events.pop()
    }

    pub(crate) fn events_dropped_total(&self) -> u64 {
        self.events.dropped_total()
    }

    pub(crate) fn terminal_error(&self) -> Option<&Error> {
        self.terminal_error.as_ref()
    }

    pub(crate) fn terminal_sender_error(&self) -> Option<&QwpWsSenderError> {
        self.terminal_sender_error.as_ref()
    }

    pub(crate) fn last_server_error(&self) -> Option<&QwpServerError> {
        self.last_server_error.as_ref()
    }

    pub(crate) fn rejected_frame(&self, receipt: QwpReceipt) -> Option<&QwpRejectedFrame> {
        self.rejected_frames
            .iter()
            .find(|rejected| rejected.fsn == receipt.fsn)
    }

    fn push_event(&mut self, event: DriverEvent) {
        self.events.push(event);
    }

    fn push_sender_error(&mut self, error: QwpWsSenderError) {
        self.sender_errors.push(error.clone());
        if let Some(sink) = &self.rejection_sink {
            sink.publish(error);
        }
    }
}

impl<T: QwpWsCoreTransport> QwpWsSendCore<T> {
    pub(crate) fn new(transport: T, reconnect_policy: ReconnectPolicy) -> Self {
        Self::new_with_durable_ack(transport, reconnect_policy, DurableAckTiers::Off)
    }

    pub(crate) fn new_with_durable_ack(
        transport: T,
        reconnect_policy: ReconnectPolicy,
        durable_ack: DurableAckTiers,
    ) -> Self {
        Self::new_with_durable_ack_and_rejection_limit(
            transport,
            reconnect_policy,
            durable_ack,
            DEFAULT_MAX_FRAME_REJECTIONS,
            Duration::ZERO,
        )
    }

    pub(crate) fn new_with_durable_ack_and_rejection_limit(
        transport: T,
        reconnect_policy: ReconnectPolicy,
        durable_ack: DurableAckTiers,
        max_frame_rejections: usize,
        poison_min_escalation_window: Duration,
    ) -> Self {
        Self {
            transport,
            send_cursor: SendCursor::new(),
            dict_mirror: SentDictMirror::new(false),
            catch_up_pending: false,
            catch_up_retry_strikes: 0,
            durable_ack: durable_ack
                .is_enabled()
                .then(|| DurableAckTracker::new(durable_ack.trims_on_local())),
            reconnect_policy,
            pending_reconnect: None,
            poison_tracker: PoisonFrameTracker::default(),
            max_frame_rejections,
            poison_min_escalation_window,
            zero_progress_role_recycles: 0,
            completed_at_last_role_recycle: None,
            sends_on_connection: 0,
            auth_rejections: AuthRejectionPolicy::default(),
        }
    }

    /// Make this an orphan drainer's send core: credential rejections on a
    /// reconnect are ridden out by `ride_out`, which carries the rejections
    /// the drainer met while adopting the slot, and then end the drain.
    pub(crate) fn set_orphan_auth_ride_out(&mut self, ride_out: OrphanAuthRideOut) {
        self.auth_rejections = AuthRejectionPolicy::Orphan(ride_out);
    }

    /// The server acknowledged data it had not acknowledged before.
    fn note_ack_progress(&mut self) {
        self.poison_tracker.clear();
        self.auth_rejections.on_ack_progress();
    }

    fn apply_response<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        response: TransportResponse,
        defer_reconnect: bool,
    ) -> Result<DriveOutcome, DriverError> {
        match response {
            TransportResponse::Ack { wire_seq } => {
                store.counters.total_acks += 1;
                self.complete_ack_through(store, wire_seq)
            }
            TransportResponse::DurableOk {
                wire_seq,
                table_seq_txns,
            } => {
                store.counters.total_acks += 1;
                if self.durable_ack.is_some() {
                    self.apply_durable_ok(store, wire_seq, table_seq_txns)
                } else {
                    self.complete_ack_through(store, wire_seq)
                }
            }
            TransportResponse::DurableAck {
                table_seq_txns,
                local,
            } => {
                store.counters.total_acks += 1;
                let Some(tracker) = self.durable_ack.as_mut() else {
                    return Ok(DriveOutcome::Idle);
                };
                tracker.apply_ack(table_seq_txns, local);
                self.complete_ready_durable(store)
            }
            TransportResponse::Reject { wire_seq, error } => {
                store.counters.total_server_errors += 1;
                let policy = server_error_policy(error.status);
                let Some((fsn, _effect_wire_seq)) =
                    self.send_cursor.reject_fsn_for_wire_seq(wire_seq)?
                else {
                    return self.record_presend_reject(
                        store,
                        wire_seq,
                        error,
                        policy,
                        defer_reconnect,
                    );
                };
                // A frame of a flush that stopped part way: the sender sends
                // nothing of that flush any more, so the server's verdict on
                // it is only reported, whatever its policy.
                if is_abandoned(store, fsn) {
                    store.record_reject_error(fsn, wire_seq, error, policy);
                    return Ok(DriveOutcome::Idle);
                }
                if self.reject_target_already_accounted(store, fsn) {
                    store.record_reject_error(fsn, wire_seq, error, policy);
                    return Ok(DriveOutcome::Idle);
                }
                // A reject names a frame this connection sent and the server
                // has not acked, so it is never a protocol gap: whatever sits
                // below it unanswered -- a deferred group's prefix by design,
                // or a skipped response -- stays queued and replays from
                // `oldest_unresolved_fsn` on the reconnect, exactly as after a
                // socket drop.
                //
                // A frame that is neither the oldest unresolved nor still in
                // the in-flight run was already answered on this connection: a
                // cumulative durable OK emptied the run past it, and the
                // server then rejected a lower wire_seq. That is the server's
                // violation, not a frame verdict; keep the diagnostic and let
                // the durable ack path finish resolving it.
                if store.queue.oldest_unresolved_fsn() != Some(fsn)
                    && self.send_cursor.wire_seq_for_fsn(fsn).is_none()
                {
                    store.record_reject_error(fsn, wire_seq, error, policy);
                    return Ok(DriveOutcome::Idle);
                }

                if policy == QwpWsErrorPolicy::Terminal {
                    let sender_error = sender_error_for_qwp_error(&error, wire_seq, fsn, policy);
                    let terminal_error =
                        server_rejection_error(error.error.clone(), sender_error.clone());
                    self.disconnect();
                    store.record_terminal_sender_error(sender_error, terminal_error, Some(error));
                    return Ok(DriveOutcome::Terminal);
                }

                // A read-only/role reject (RetriableOther, e.g. a replica
                // after an in-place role switch) is a node-state verdict, not
                // a frame verdict: the frame is well-formed, the node just
                // cannot serve writes right now. It never counts a poison
                // strike and never terminalizes -- a transient all-replica
                // window must not escalate to a producer-fatal terminal. It
                // recycles below instead, bounded in rate by the zero-progress
                // pace so a persistent window churns at the backoff cap
                // rather than at handshake RTT rate.
                if policy != QwpWsErrorPolicy::RetriableOther
                    && self.rejected_frame_is_poison(store, fsn)
                {
                    let strikes = self.poison_tracker.strikes();
                    let reason = if error.message.is_empty() {
                        format!(
                            "QWP/WebSocket: {strikes} frame rejections without ACK progress \
                             (latest: fsn {fsn})"
                        )
                    } else {
                        format!(
                            "QWP/WebSocket: {strikes} frame rejections without ACK progress \
                             (latest: fsn {fsn}); last server error: {}",
                            error.message
                        )
                    };
                    self.disconnect();
                    store.last_server_error = Some(error);
                    store.record_protocol_violation(None, reason);
                    return Ok(DriveOutcome::Terminal);
                }

                let error_for_reconnect = error.error.clone();
                let reconnect_reason = reconnect_reason_for_policy(policy);
                let pace = self.reconnect_pace_for_reject_policy(store, policy);
                let sender_error = store.record_rejected_frame(fsn, wire_seq, error, policy);
                store.push_event(DriverEvent::Rejected { fsn, wire_seq });
                let initial_error = server_rejection_error(error_for_reconnect, sender_error);
                self.pending_reconnect = Some(
                    self.begin_reconnect(
                        "QWP/WebSocket reconnect after server rejection",
                        reconnect_reason,
                        initial_error,
                    )
                    .with_pace(pace),
                );
                self.continue_or_defer_reconnect(store, defer_reconnect)
            }
        }
    }

    fn reject_target_already_accounted<Q: PublicationLog>(
        &self,
        store: &QwpWsPublicationStore<Q>,
        fsn: u64,
    ) -> bool {
        self.durable_ack
            .as_ref()
            .is_some_and(|tracker| tracker.pending_wire_seq_for_fsn(fsn).is_some())
            || store
                .queue
                .completed_fsn()
                .is_some_and(|completed_fsn| fsn <= completed_fsn)
    }

    /// Whether this reject of `fsn` brings the rejects seen without ACK
    /// progress -- of any in-flight frame -- to the poison limit.
    ///
    /// The tracker keys on `completed_fsn` alone, so rejects that move
    /// between frames of the same stalled group still add up.
    fn rejected_frame_is_poison<Q: PublicationLog>(
        &mut self,
        store: &QwpWsPublicationStore<Q>,
        fsn: u64,
    ) -> bool {
        let now = Instant::now();
        self.poison_tracker.record_failure(
            fsn,
            store.queue.completed_fsn(),
            self.max_frame_rejections,
            self.poison_min_escalation_window,
            now,
        )
    }

    fn record_presend_reject<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        wire_seq: u64,
        error: QwpServerError,
        policy: QwpWsErrorPolicy,
        defer_reconnect: bool,
    ) -> Result<DriveOutcome, DriverError> {
        let from_fsn = store
            .queue
            .completed_fsn()
            .map_or(0, |fsn| fsn.saturating_add(1));
        let to_fsn = store
            .queue
            .published_fsn()
            .unwrap_or(from_fsn)
            .max(from_fsn);
        let sender_error =
            sender_error_for_qwp_error_span(&error, wire_seq, from_fsn, to_fsn, policy);
        // Every frame it may be about is of a flush that stopped part way:
        // reported only, as a reject of such a frame in `apply_response`.
        if is_abandoned(store, from_fsn) {
            store.last_server_error = Some(error);
            store.push_sender_error(sender_error);
            return Ok(DriveOutcome::Idle);
        }
        if policy == QwpWsErrorPolicy::Terminal {
            let terminal_error = server_rejection_error(error.error.clone(), sender_error.clone());
            self.disconnect();
            store.record_terminal_sender_error(sender_error, terminal_error, Some(error));
            Ok(DriveOutcome::Terminal)
        } else {
            // A Retriable presend reject carries no FSN -- most commonly the server
            // rejecting the table-less symbol-dictionary catch-up frame a reconnect
            // emits before replaying the queued frames. It still has to be bounded:
            // the transport reconnect itself succeeds (the server accepts the
            // connection, it just rejects the catch-up), so the reconnect retry
            // budget -- which only counts failed dials -- never trips, and without
            // escalation a server that persistently rejects the catch-up would
            // reconnect-loop forever, masking a permanent failure as a hang until
            // the caller's own deadline. Attribute it to the oldest unresolved
            // frame (the one the catch-up exists to unblock) and run it through the
            // same poison tracker as a real-frame reject, so repeated no-progress
            // rejects escalate to a loud terminal after max_frame_rejections.
            // A RetriableOther (role/read-only) presend reject is exempt, exactly
            // like the post-send path above: a node-state verdict says nothing
            // about the queued bytes, so it never strikes and never terminalizes
            // -- the zero-progress pace below bounds its recycle rate instead.
            if policy != QwpWsErrorPolicy::RetriableOther
                && let Some(oldest) = store.queue.oldest_unresolved_fsn()
                && self.rejected_frame_is_poison(store, oldest)
            {
                let strikes = self.poison_tracker.strikes();
                let reason = if error.message.is_empty() {
                    format!(
                        "QWP/WebSocket symbol-dictionary catch-up before fsn {oldest} was \
                         rejected {strikes} times without progress"
                    )
                } else {
                    format!(
                        "QWP/WebSocket symbol-dictionary catch-up before fsn {oldest} was \
                         rejected {} times without progress; last server error: {}",
                        strikes, error.message
                    )
                };
                self.disconnect();
                store.last_server_error = Some(error);
                store.push_sender_error(sender_error);
                store.record_protocol_violation(None, reason);
                return Ok(DriveOutcome::Terminal);
            }
            let initial_error = server_rejection_error(error.error.clone(), sender_error.clone());
            store.last_server_error = Some(error);
            store.push_sender_error(sender_error);
            let pace = self.reconnect_pace_for_reject_policy(store, policy);
            self.pending_reconnect = Some(
                self.begin_reconnect(
                    "QWP/WebSocket reconnect after server rejection",
                    reconnect_reason_for_policy(policy),
                    initial_error,
                )
                .with_pace(pace),
            );
            self.continue_or_defer_reconnect(store, defer_reconnect)
        }
    }

    fn reconnect_pace_for_reject_policy<Q: PublicationLog>(
        &mut self,
        store: &QwpWsPublicationStore<Q>,
        policy: QwpWsErrorPolicy,
    ) -> Duration {
        match policy {
            QwpWsErrorPolicy::Retriable => {
                self.reconnect_pace_for_strikes(self.poison_tracker.strikes().max(1))
            }
            QwpWsErrorPolicy::RetriableOther => self.role_recycle_pace(store),
            QwpWsErrorPolicy::Terminal => Duration::ZERO,
        }
    }

    /// Pace for a strike-exempt role/writability recycle (`RetriableOther`,
    /// i.e. NOT_WRITABLE). The first recycle after any completed-watermark
    /// progress is immediate so a genuine failover rotates endpoints without
    /// delay; consecutive recycles with no progress in between escalate
    /// through the same capped doubling dose as poison pacing, so an
    /// all-replica window churns at the backoff cap instead of wire speed.
    /// The reset signal is the completed watermark alone -- "connected" or
    /// "frames sent" is not progress, only an acknowledged frame is.
    fn role_recycle_pace<Q: PublicationLog>(
        &mut self,
        store: &QwpWsPublicationStore<Q>,
    ) -> Duration {
        let completed = store.queue.completed_fsn();
        if completed != self.completed_at_last_role_recycle {
            self.zero_progress_role_recycles = 0;
            self.completed_at_last_role_recycle = completed;
        }
        let level = self.zero_progress_role_recycles;
        self.zero_progress_role_recycles = level.saturating_add(1);
        if level == 0 {
            Duration::ZERO
        } else {
            self.reconnect_pace_for_strikes(level)
        }
    }

    fn reconnect_pace_for_strikes(&self, strikes: usize) -> Duration {
        let dose = pace_dose(
            self.reconnect_policy.initial_backoff,
            self.reconnect_policy.max_backoff,
            strikes,
        );
        pace_jitter_duration(dose)
    }

    fn complete_ack_through<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        wire_seq: u64,
    ) -> Result<DriveOutcome, DriverError> {
        let Some((fsn, ack_wire_seq)) = self.send_cursor.ack_fsn_for_wire_seq(wire_seq)? else {
            return Ok(DriveOutcome::Idle);
        };
        self.complete_through(store, fsn, ack_wire_seq)
    }

    fn apply_durable_ok<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        wire_seq: u64,
        table_seq_txns: Vec<TableSeqTxn>,
    ) -> Result<DriveOutcome, DriverError> {
        let Some((fsn, ack_wire_seq)) = self.send_cursor.ack_fsn_for_wire_seq(wire_seq)? else {
            return Ok(DriveOutcome::Idle);
        };
        if self
            .durable_ack
            .as_ref()
            .is_some_and(|tracker| tracker.pending_wire_seq_for_fsn(fsn).is_some())
        {
            self.send_cursor.ack_through(fsn);
            return Ok(DriveOutcome::Idle);
        }
        if store
            .queue
            .completed_fsn()
            .is_some_and(|completed_fsn| fsn <= completed_fsn)
        {
            self.send_cursor.ack_through(fsn);
            return Ok(DriveOutcome::Acked {
                wire_seq: ack_wire_seq,
            });
        }
        self.send_cursor.ack_through(fsn);
        let tracker = self.durable_ack.as_mut().expect("durable ACK mode");
        tracker.enqueue_ok(ack_wire_seq, fsn, table_seq_txns);
        self.complete_ready_durable(store)
    }

    fn complete_ready_durable<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        // Completion is cumulative, so drain the whole ready run first and
        // complete through its highest frame in one step: one watermark
        // advance, one persisted-watermark write, and one CompletedThrough
        // event however deep the run. A single cumulative durable ACK can
        // cover the byte ring's entire backlog.
        let mut last_resolved = None;
        while let Some(resolved) = self
            .durable_ack
            .as_mut()
            .and_then(DurableAckTracker::pop_ready)
        {
            last_resolved = Some(resolved);
        }
        match last_resolved {
            Some(resolved) => self.complete_through(store, resolved.fsn, resolved.wire_seq),
            None => Ok(DriveOutcome::Idle),
        }
    }

    fn complete_through<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        fsn: u64,
        wire_seq: u64,
    ) -> Result<DriveOutcome, DriverError> {
        let progress = store.progress_view();
        if progress.completion_reaches_published(fsn) {
            // Publish final completion only after releasing the cursor's
            // segment owner. A close thread observes completion with Acquire
            // and may immediately begin the ordered unlink protocol.
            self.send_cursor.release_sfa_cursor();
        }
        let advanced = progress
            .complete_through_fsn(fsn)
            .map_err(DriverError::from)?;
        self.send_cursor.ack_through(fsn);
        if advanced {
            self.note_ack_progress();
            store.record_completed_through_event(fsn, wire_seq);
        }
        Ok(DriveOutcome::Acked { wire_seq })
    }

    pub(crate) fn close_publication_queue<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<(), DriverError> {
        // The queue drops its own segment owners before close-time unlink.
        // Release the send cursor's independent owner first as well; otherwise
        // Windows keeps the active segment undeletable even after a complete
        // drain.
        self.send_cursor.release_sfa_cursor();
        store.close_queue()
    }

    /// As [`Self::close_publication_queue`], giving up the frames that the
    /// server has not confirmed: see
    /// [`PublicationLog::close_abandoning_unresolved`].
    pub(crate) fn close_publication_queue_abandoning_unresolved<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<(), DriverError> {
        self.send_cursor.release_sfa_cursor();
        store.close_queue_abandoning_unresolved()
    }

    pub(crate) fn next_outbound_sfa_frame(
        &mut self,
        progress: &SfaProgressView,
    ) -> Result<Option<OutboundFrame>, DriverError> {
        progress.next_outbound_frame(&mut self.send_cursor)
    }

    /// Opens one bounded send burst; returns its byte budget.
    pub(crate) fn begin_send_batch(&mut self) -> usize {
        self.transport.begin_send_batch()
    }

    /// True once a send inside the burst replaced or lost the connection, so
    /// the burst must stop before it mixes frames across connections.
    pub(crate) fn send_batch_interrupted(&self) -> bool {
        self.has_pending_reconnect() || self.catch_up_pending || self.sends_on_connection == 0
    }

    /// Closes the burst: everything the transport still holds goes to the socket.
    pub(crate) fn finish_send_batch(&mut self) -> Result<(), TransportFailure> {
        self.transport.finish_send_batch()
    }

    pub(crate) fn send_frame(
        &mut self,
        outbound: OutboundFrame,
    ) -> (SentFrame, Result<TransportSendResult, TransportFailure>) {
        let frame = outbound.sent_frame();
        self.sends_on_connection = self.sends_on_connection.saturating_add(1);
        // Split borrows so the mirror can capture the payload alongside the
        // transport. `accumulate` is a no-op in full-dict mode.
        let transport = &mut self.transport;
        let dict_mirror = &mut self.dict_mirror;
        let result = outbound.with_view(|view| {
            let payload = view.payload;
            let sent = transport.send_frame(view);
            if sent.is_ok() {
                // The frame's delta is on the wire; mirror the symbols it
                // introduced so a later reconnect can re-register them.
                //
                // Deliberately ignored, exactly as in `enable_delta_dict`: this is
                // the mirror the DEGRADE was written for. `false` means the suffix
                // could not be allocated, which leaves the mirror disabled, and a
                // disabled mirror makes `guard_dict_not_torn` reject the dependent
                // frames as resend-required instead of shipping them against a
                // dictionary the reconnect catch-up can no longer rebuild. (The
                // recovery-side fold in
                // `SfaFrameQueue::rebuild_recovered_dict_from_frames` is the caller
                // that must NOT ignore it.)
                let _mirrored = dict_mirror.accumulate(payload);
            }
            sent
        });
        (frame, result)
    }

    /// Torn-dictionary guard, checked just before a store-and-forward frame is
    /// sent. A replayed delta frame whose base (`delta_start`) exceeds the symbols
    /// the mirror has re-registered on this connection references dictionary
    /// entries a host/power crash tore away from the side-file (and that no
    /// surviving earlier frame carries): the frame is unrecoverable, so fail
    /// loudly rather than send the server a frame it cannot decode. `Ok(())` for
    /// non-dict frames and self-sufficient (base-0) frames.
    pub(crate) fn guard_dict_not_torn(&self, payload: &[u8]) -> Result<(), Error> {
        let Some(delta_start) = frame_delta_start(payload) else {
            return Ok(()); // not a delta-dict frame -> nothing to re-register
        };
        if !self.dict_mirror.is_enabled() {
            // Full-dict (dense) mode: every legitimate frame re-ships its whole
            // dictionary from id 0 and is self-sufficient (`delta_start == 0`). A
            // base above 0 with the mirror disabled means either the foreground
            // encoder emitted delta while the driver mirror stayed dense (a lockstep
            // wiring bug) or a delta-encoded slot was reopened with delta disabled
            // (e.g. its side-file could not be opened) -- in both cases no catch-up
            // will re-register ids [0, delta_start), so replaying the frame would
            // corrupt the server dictionary. Fail loud rather than send it.
            if delta_start > 0 {
                return Err(error::fmt!(
                    StoreResendRequired,
                    "QWP/WebSocket store-and-forward: a stored frame bases at symbol \
                     id {} but delta symbol-dictionary mode is disabled on this \
                     connection, so the dictionary it depends on cannot be \
                     re-registered; the affected data must be resent",
                    delta_start
                ));
            }
            return Ok(());
        }
        // Mirror enabled. Two legitimate sources emit a frame whose `delta_start` is
        // `<= registered` -- an overlap the server tolerates idempotently, exactly as
        // the reconnect catch-up + replay of already-registered ids relies on: a
        // replayed already-sent frame, and a mid-connection DENSE fallback
        // (`delta_start = 0`, self-sufficient) produced after a failed side-file
        // rollback dropped delta encoding on the foreground while this mirror -- which
        // the foreground cannot reach across the I/O-thread boundary -- stayed enabled
        // (see `SfaColumnBackend::rollback_frame` / `QwpWsReplayEncoder::rollback_frame`).
        // Both are safe *iff* the overlapping bytes match the mirror; a *differing*
        // redefinition of a held id is the torn case rejected by `conflicts_with`
        // below, and `accumulate` folds only the non-overlapping suffix so the mirror
        // stays in lockstep. A `delta_start` ABOVE the mirror is an unrecoverable gap.
        let registered = u64::from(self.dict_mirror.count());
        if delta_start > registered {
            return Err(error::fmt!(
                StoreResendRequired,
                "QWP/WebSocket store-and-forward symbol dictionary is torn: a stored \
                 frame references symbol id {} but only {} dictionary entries were \
                 recovered (a host crash lost entries the frame depends on); the \
                 affected data must be resent",
                delta_start,
                registered
            ));
        }
        // Overlap without a gap: the frame re-registers ids the mirror already
        // holds. That is a benign replay only if the symbols MATCH. The foreground
        // dict is append-only, so a *differing* redefinition of an already-mirrored
        // id can only mean the recovered history and the queued frames disagree (a
        // host crash that tore the side-file so its recovered entries desynced from
        // a later frame that reused those ids). `accumulate` would keep the stale
        // mapping (it drops fully-overlapping regions), so the reconnect catch-up
        // would re-register the wrong symbol and mis-decode later delta-less
        // references -- silent corruption. Reject it as torn instead.
        if self.dict_mirror.conflicts_with(payload) {
            return Err(error::fmt!(
                StoreResendRequired,
                "QWP/WebSocket store-and-forward symbol dictionary is torn: a stored \
                 frame redefines an already-registered symbol id to a different \
                 symbol (the recovered dictionary disagrees with the queued frames, \
                 most often a host crash that tore the side-file); the affected data \
                 must be resent"
            ));
        }
        Ok(())
    }

    /// Enables delta symbol-dict mode on this connection's send loop and seeds
    /// the catch-up mirror from a recovered persisted dictionary (`seed_entries`
    /// = the concatenated `[len][utf8]` region in id order, `seed_count`
    /// entries). Called once at construction by the store when the slot's mode
    /// supports delta (memory always; file iff the persisted dict opened). Pass
    /// `(&[], 0)` to enable without a recovered dictionary (fresh memory-mode).
    ///
    /// A non-empty seed means this is a file-mode recovery / orphan-drain: the
    /// queued frames are mid-stream deltas that reference a dictionary the fresh
    /// server has never seen, so arm the catch-up to re-register it before the
    /// first replay — exactly as [`Self::finish_reconnect_success`] does on a
    /// reconnect. Without this, the initial connect replays a `delta_start > 0`
    /// frame against an empty server dictionary (undecodable / silent
    /// corruption). Redundant-but-safe when nothing was acked (seed count 0
    /// stays disarmed; a seed covering already-registered ids reproduces the
    /// tested reconnect-with-nothing-acked overlap case).
    pub(crate) fn enable_delta_dict(&mut self, seed_entries: &[u8], seed_count: u32) {
        self.dict_mirror = SentDictMirror::new(true);
        // Deliberately ignored: this is the mirror the DEGRADE was written for. If
        // the region cannot be allocated, `seed` leaves the mirror disabled, and a
        // disabled mirror makes `guard_dict_not_torn` reject the recovered delta
        // frames as resend-required instead of shipping them against a dictionary
        // that was never registered. That is the graceful outcome here. (The
        // recovery-side fold in `SfaFrameQueue::rebuild_recovered_dict_from_frames`
        // is the caller that must NOT ignore it.)
        let _seeded = self.dict_mirror.seed(seed_entries, seed_count);
        self.catch_up_pending = !self.dict_mirror.is_empty();
    }

    /// Owned variant for recovery paths: moves the fallibly-copied dictionary into
    /// the mirror so adoption cannot fail on a second full-size allocation.
    pub(crate) fn enable_delta_dict_owned(&mut self, seed_entries: Vec<u8>, seed_count: u32) {
        self.dict_mirror = SentDictMirror::new(true);
        self.dict_mirror.seed_owned(seed_entries, seed_count);
        self.catch_up_pending = !self.dict_mirror.is_empty();
    }

    /// Sends the full-dictionary catch-up frame(s) on the freshly reconnected
    /// transport — split so none exceeds the server's batch cap — and returns how
    /// many were sent (they consume wire seqs `[0, n)`). The caller then calls
    /// [`SendCursor::begin_catch_up`] so the queued replay frames map onto
    /// `fsn_at_zero`. Only invoked when the mirror is enabled and non-empty.
    fn emit_dict_catch_up(&mut self) -> Result<u64, DictCatchUpError> {
        let cap = self.transport.server_max_batch_size();
        let version = self.transport.negotiated_qwp_version();
        // Stream the catch-up frame(s): build, send, drop each before the next, so
        // only one frame is resident rather than a second copy of the whole
        // dictionary -- even on a flapping connection that repeats the catch-up on
        // every reconnect.
        let transport = &mut self.transport;
        let mut wire_seq = 0u64;
        self.dict_mirror
            .for_each_catch_up_frame(cap, version, |frame_bytes| {
                // A catch-up frame carries no FSN; the transport only reads
                // `payload` and correlates acks by `wire_seq`, so seqs [0, n) keep
                // the FIFO ack stream aligned (their acks resolve to no real FSN --
                // see `SendCursor::ack_fsn_for_wire_seq`).
                let view = OutboundFrameView {
                    fsn: 0,
                    wire_seq,
                    payload: frame_bytes,
                };
                wire_seq += 1;
                transport.send_frame(view).map(|_| ())
            })
            .map_err(|e| match e {
                CatchUpStreamError::EntryTooLarge(e) => DictCatchUpError::EntryTooLarge(e),
                CatchUpStreamError::FrameBuild(e) => DictCatchUpError::FrameBuild(e),
                CatchUpStreamError::Emit(failure) => DictCatchUpError::Transport(failure),
            })
    }

    /// If a reconnect armed the symbol-dict catch-up, emit the catch-up frame(s)
    /// and set up the cursor; otherwise a no-op. Shared by the manual send path
    /// ([`Self::drive_send_available`]) and the background runner's send loop, so
    /// both re-register the whole dictionary before replaying delta frames. A
    /// transport drop or retryable local build failure means reconnect again;
    /// only data that exceeds the protocol's own payload limit is terminal.
    pub(crate) fn drive_catch_up(&mut self) -> Result<(), CatchUpDriveError> {
        if !self.catch_up_pending {
            return Ok(());
        }
        self.catch_up_pending = false;
        match self.emit_dict_catch_up() {
            Ok(catch_up_frames) => {
                self.send_cursor.begin_catch_up(catch_up_frames);
                self.catch_up_retry_strikes = 0;
                Ok(())
            }
            Err(DictCatchUpError::Transport(failure)) => Err(CatchUpDriveError::Transport(failure)),
            Err(DictCatchUpError::EntryTooLarge(e)) => {
                // Decided entirely client-side from the server's advertised batch
                // cap -- nothing was sent back -- so this is `BatchTooLarge` (the
                // same code the foreground uses for a frame that overflows the cap
                // in publish_chunk_sfa / publish_arrow_sfa), not `ServerFlushError`
                // ("error sent back from the server").
                //
                // The cap belongs to the current endpoint. Reconnect through the
                // existing endpoint tracker so failover can select a peer with a
                // larger cap; keep the durable queue intact meanwhile.
                let pace = self.next_catch_up_retry_pace();
                Err(CatchUpDriveError::RetryConnection {
                    error: error::fmt!(
                        BatchTooLarge,
                        "QWP/WebSocket symbol dictionary entry ({} bytes) exceeds the server \
                         batch cap ({} bytes) during reconnect catch-up; queued data is \
                         preserved while another connection is tried",
                        e.entry_bytes,
                        e.budget
                    ),
                    pace,
                })
            }
            Err(DictCatchUpError::FrameBuild(CatchUpFrameBuildError::AllocationFailed)) => {
                let pace = self.next_catch_up_retry_pace();
                Err(CatchUpDriveError::RetryConnection {
                    error: error::fmt!(
                        SocketError,
                        "QWP/WebSocket reconnect catch-up could not allocate a \
                         symbol-dictionary frame; queued data is preserved while a \
                         fresh connection is tried"
                    ),
                    pace,
                })
            }
            Err(DictCatchUpError::FrameBuild(CatchUpFrameBuildError::PayloadTooLarge)) => {
                // This dictionary cannot fit the protocol's u32 payload-length
                // field. Reopening the same durable state cannot change that.
                Err(CatchUpDriveError::Terminal(error::fmt!(
                    BatchTooLarge,
                    "QWP/WebSocket reconnect catch-up could not build a symbol-dictionary \
                     frame because its payload exceeds the protocol limit; queued data \
                     is preserved but requires resend"
                )))
            }
        }
    }

    fn next_catch_up_retry_pace(&mut self) -> Duration {
        self.catch_up_retry_strikes = self.catch_up_retry_strikes.saturating_add(1);
        self.reconnect_pace_for_strikes(self.catch_up_retry_strikes)
    }

    pub(crate) fn finish_send_result<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        frame: SentFrame,
        send_result: TransportSendResult,
    ) -> Result<QwpWsSendProgress, DriverError> {
        match self.finish_send_result_hot(frame, send_result)? {
            QwpWsHotSendProgress::NoResponse { frame, replayed } => {
                store.record_sent_event(frame, replayed);
                Ok(QwpWsSendProgress::Outcome(DriveOutcome::Sent(frame)))
            }
            QwpWsHotSendProgress::Response {
                frame,
                replayed,
                response,
            } => {
                store.record_sent_event(frame, replayed);
                self.apply_response(store, response, false)
                    .map(QwpWsSendProgress::Outcome)
            }
            QwpWsHotSendProgress::TransportFailure {
                frame,
                replayed,
                failure,
            } => {
                store.record_sent_event(frame, replayed);
                Ok(QwpWsSendProgress::TransportFailure(failure))
            }
        }
    }

    pub(crate) fn finish_send_result_hot(
        &mut self,
        frame: SentFrame,
        send_result: TransportSendResult,
    ) -> Result<QwpWsHotSendProgress, DriverError> {
        let replayed = self.send_cursor.commit_sent(frame)?;
        match send_result {
            TransportSendResult::NoResponse => {
                Ok(QwpWsHotSendProgress::NoResponse { frame, replayed })
            }
            TransportSendResult::Response(response) => Ok(QwpWsHotSendProgress::Response {
                frame,
                replayed,
                response,
            }),
            TransportSendResult::Failure(failure) => Ok(QwpWsHotSendProgress::TransportFailure {
                frame,
                replayed,
                failure,
            }),
        }
    }

    pub(crate) fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
        self.transport.try_poll_response()
    }

    pub(crate) fn send_durable_ack_keepalive_if_due(
        &mut self,
        durable_ack_pending: bool,
    ) -> Result<bool, TransportFailure> {
        self.transport
            .send_durable_ack_keepalive_if_due(durable_ack_pending)
    }

    pub(crate) fn finish_response<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        response: TransportResponse,
    ) -> Result<DriveOutcome, DriverError> {
        self.apply_response(store, response, false)
    }

    pub(crate) fn finish_response_defer_reconnect<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        response: TransportResponse,
    ) -> Result<DriveOutcome, DriverError> {
        self.apply_response(store, response, true)
    }

    pub(crate) fn finish_ack_response_sfa(
        &mut self,
        progress: &SfaProgressView,
        wire_seq: u64,
    ) -> Result<QwpWsHotResponseProgress, DriverError> {
        let Some((fsn, ack_wire_seq)) = self.send_cursor.ack_fsn_for_wire_seq(wire_seq)? else {
            return Ok(QwpWsHotResponseProgress::idle());
        };
        if progress.completion_reaches_published(fsn) {
            self.send_cursor.release_sfa_cursor();
        }
        let advanced = progress
            .complete_through_fsn(fsn)
            .map_err(DriverError::from)?;
        self.send_cursor.ack_through(fsn);
        if advanced {
            self.note_ack_progress();
        }
        let event = advanced.then_some(DriverEvent::CompletedThrough {
            fsn,
            wire_seq: ack_wire_seq,
        });
        Ok(QwpWsHotResponseProgress::from_optional_event(
            DriveOutcome::Acked {
                wire_seq: ack_wire_seq,
            },
            event,
        )
        .with_ok_fsn(fsn))
    }

    pub(crate) fn finish_durable_ok_response_sfa(
        &mut self,
        progress: &SfaProgressView,
        wire_seq: u64,
        table_seq_txns: Vec<TableSeqTxn>,
    ) -> Result<QwpWsHotResponseProgress, DriverError> {
        if self.durable_ack.is_none() {
            return self.finish_ack_response_sfa(progress, wire_seq);
        }

        let Some((fsn, ack_wire_seq)) = self.send_cursor.ack_fsn_for_wire_seq(wire_seq)? else {
            return Ok(QwpWsHotResponseProgress::idle());
        };
        if self
            .durable_ack
            .as_ref()
            .is_some_and(|tracker| tracker.pending_wire_seq_for_fsn(fsn).is_some())
        {
            self.send_cursor.ack_through(fsn);
            return Ok(QwpWsHotResponseProgress::idle().with_ok_fsn(fsn));
        }
        if progress
            .completed_fsn()
            .is_some_and(|completed_fsn| fsn <= completed_fsn)
        {
            self.send_cursor.ack_through(fsn);
            return Ok(QwpWsHotResponseProgress {
                outcome: DriveOutcome::Acked {
                    wire_seq: ack_wire_seq,
                },
                events: Vec::new(),
                ok_fsn: Some(fsn),
            });
        }

        self.send_cursor.ack_through(fsn);
        let tracker = self.durable_ack.as_mut().expect("durable ACK mode");
        tracker.enqueue_ok(ack_wire_seq, fsn, table_seq_txns);
        Ok(self.complete_ready_durable_sfa(progress)?.with_ok_fsn(fsn))
    }

    pub(crate) fn finish_durable_ack_response_sfa(
        &mut self,
        progress: &SfaProgressView,
        table_seq_txns: Vec<TableSeqTxn>,
        local: bool,
    ) -> Result<QwpWsHotResponseProgress, DriverError> {
        let Some(tracker) = self.durable_ack.as_mut() else {
            return Ok(QwpWsHotResponseProgress::idle());
        };
        tracker.apply_ack(table_seq_txns, local);
        self.complete_ready_durable_sfa(progress)
    }

    fn complete_ready_durable_sfa(
        &mut self,
        progress: &SfaProgressView,
    ) -> Result<QwpWsHotResponseProgress, DriverError> {
        // Completion is cumulative, so drain the whole ready run first and
        // complete through its highest frame in one step: one watermark
        // advance, one persisted-watermark write, and one CompletedThrough
        // event however deep the run. A single cumulative durable ACK can
        // cover the byte ring's entire backlog.
        let mut last_resolved = None;
        while let Some(resolved) = self
            .durable_ack
            .as_mut()
            .and_then(DurableAckTracker::pop_ready)
        {
            last_resolved = Some(resolved);
        }
        let Some(resolved) = last_resolved else {
            return Ok(QwpWsHotResponseProgress::idle());
        };
        if progress.completion_reaches_published(resolved.fsn) {
            self.send_cursor.release_sfa_cursor();
        }
        let advanced = progress
            .complete_through_fsn(resolved.fsn)
            .map_err(DriverError::from)?;
        self.send_cursor.ack_through(resolved.fsn);
        if advanced {
            self.note_ack_progress();
        }
        let event = advanced.then_some(DriverEvent::CompletedThrough {
            fsn: resolved.fsn,
            wire_seq: resolved.wire_seq,
        });
        Ok(QwpWsHotResponseProgress::from_optional_event(
            DriveOutcome::Acked {
                wire_seq: resolved.wire_seq,
            },
            event,
        ))
    }

    pub(crate) fn receipt_status<Q: PublicationLog>(
        &self,
        store: &QwpWsPublicationStore<Q>,
        receipt: QwpReceipt,
    ) -> QwpReceiptStatus {
        store.receipt_status(&self.send_cursor, self.durable_ack.as_ref(), receipt)
    }

    pub(crate) fn delivery_status<Q: PublicationLog>(
        &self,
        store: &QwpWsPublicationStore<Q>,
        receipt: QwpReceipt,
    ) -> Result<Option<DeliveryOutcome>, DriverError> {
        store.delivery_status(&self.send_cursor, self.durable_ack.as_ref(), receipt)
    }

    pub(crate) fn has_pending_durable_ack(&self) -> bool {
        self.durable_ack
            .as_ref()
            .is_some_and(DurableAckTracker::has_pending)
    }

    #[cfg(test)]
    pub(crate) fn durable_ack_replicated_only(&self) -> bool {
        self.durable_ack
            .as_ref()
            .is_some_and(|tracker| !tracker.trim_on_local)
    }

    pub(crate) fn transport_failure_action<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        failure: TransportFailure,
    ) -> QwpWsTransportFailureAction {
        match failure {
            TransportFailure::Disconnect(initial_error) => QwpWsTransportFailureAction::Reconnect {
                reason: ReconnectReason::Disconnect,
                initial_error,
                pace: Duration::ZERO,
            },
            TransportFailure::ServerClose(initial_error) => {
                if self.sends_on_connection == 0 {
                    return QwpWsTransportFailureAction::Reconnect {
                        reason: ReconnectReason::Disconnect,
                        initial_error,
                        pace: Duration::ZERO,
                    };
                }
                if let Some(error) = self.server_close_poison_error(store) {
                    QwpWsTransportFailureAction::Terminal(error)
                } else {
                    let pace = self.reconnect_pace_for_strikes(self.poison_tracker.strikes());
                    QwpWsTransportFailureAction::Reconnect {
                        reason: ReconnectReason::Disconnect,
                        initial_error,
                        pace,
                    }
                }
            }
            TransportFailure::Retryable(initial_error) => QwpWsTransportFailureAction::Reconnect {
                reason: ReconnectReason::RetryableFailure,
                initial_error,
                pace: Duration::ZERO,
            },
            TransportFailure::Terminal(error) => {
                store.mark_terminal(Some(error.clone()));
                QwpWsTransportFailureAction::Terminal(error)
            }
            TransportFailure::ProtocolViolation { close_code, reason } => {
                let error = store.record_protocol_violation(close_code, reason);
                QwpWsTransportFailureAction::Terminal(error)
            }
        }
    }

    fn server_close_poison_error<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Option<Error> {
        let fsn = store.queue.oldest_unresolved_fsn()?;
        let now = Instant::now();
        if self.poison_tracker.record_failure(
            fsn,
            store.queue.completed_fsn(),
            self.max_frame_rejections,
            self.poison_min_escalation_window,
            now,
        ) {
            let strikes = self.poison_tracker.strikes();
            return Some(store.record_protocol_violation(
                None,
                format!(
                    "QWP/WebSocket frame fsn {fsn} was closed {strikes} times without ACK progress"
                ),
            ));
        }
        None
    }

    pub(crate) fn disconnect(&mut self) {
        self.transport.disconnect();
    }

    pub(crate) fn restart_connection(
        &mut self,
        reason: ReconnectReason,
    ) -> Result<(), DriverError> {
        self.transport.restart_connection(reason)
    }

    pub(crate) fn begin_reconnect(
        &mut self,
        context: &'static str,
        reason: ReconnectReason,
        initial_error: Error,
    ) -> QwpWsReconnectState {
        // Drop the demoted or failed wire socket immediately before any backoff sleep.
        self.transport.disconnect();
        QwpWsReconnectState::new(self.reconnect_policy, context, reason, initial_error)
    }

    pub(crate) fn has_pending_reconnect(&self) -> bool {
        self.pending_reconnect.is_some()
    }

    pub(crate) fn take_pending_reconnect(&mut self) -> Option<QwpWsReconnectState> {
        self.pending_reconnect.take()
    }

    /// One reconnect attempt of a connection that was established: a send
    /// core reconnects only after its first connection, so a server's 401 or
    /// 403 is retried here (D1) unless an orphan drainer's ride-out gives up.
    pub(crate) fn reconnect_once(
        &mut self,
        reconnect: &mut QwpWsReconnectState,
    ) -> Result<QwpWsReconnectStep, DriverError> {
        let Ok(max_budget) = reconnect.remaining_budget() else {
            return Ok(QwpWsReconnectStep::BudgetExhausted(
                reconnect.retry_budget_exhausted_error(),
            ));
        };

        reconnect.attempts += 1;
        match self
            .transport
            .restart_connection_bounded(reconnect.reason, max_budget)
        {
            Ok(()) => Ok(QwpWsReconnectStep::Reconnected {
                reason: reconnect.reason,
            }),
            Err(err) => match reconnect_attempt_error(err) {
                Ok(err) if reconnect_error_is_terminal_when_established(&err) => {
                    Ok(QwpWsReconnectStep::Terminal(err))
                }
                Ok(err) => {
                    if let Some(give_up) =
                        self.auth_rejections.on_failed_attempt(&err, Instant::now())
                    {
                        return Ok(QwpWsReconnectStep::Terminal(give_up));
                    }
                    let (sleep_for, budget_expired) = reconnect.record_retryable_error(err);
                    if budget_expired {
                        return Ok(QwpWsReconnectStep::BudgetExhausted(
                            reconnect.retry_budget_exhausted_error(),
                        ));
                    }
                    Ok(QwpWsReconnectStep::RetryAfter { sleep_for })
                }
                Err(err) => Err(err),
            },
        }
    }

    pub(crate) fn finish_reconnect_success<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        reason: ReconnectReason,
    ) -> DriveOutcome {
        self.pending_reconnect = None;
        self.sends_on_connection = 0;
        self.send_cursor.restart(&store.queue);
        if self.durable_ack.is_some() {
            store.clear_unresolved_rejected_frames();
        }
        if let Some(tracker) = self.durable_ack.as_mut() {
            tracker.reset();
        }
        // Delta mode: the fresh server's dictionary is empty. Arm the catch-up so
        // the next send iteration re-registers the whole dictionary before the
        // queued delta frames (which reference ids above 0) replay.
        self.catch_up_pending = self.dict_mirror.is_enabled() && !self.dict_mirror.is_empty();
        store.counters.total_reconnects_succeeded += 1;
        store.clear_reconnect_failure();
        store.push_event(DriverEvent::Reconnected { reason });
        DriveOutcome::Reconnected { reason }
    }

    fn continue_or_defer_reconnect<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        defer_reconnect: bool,
    ) -> Result<DriveOutcome, DriverError> {
        if defer_reconnect {
            let deadline = self
                .pending_reconnect
                .as_ref()
                .and_then(QwpWsReconnectState::deadline);
            Ok(DriveOutcome::ReconnectDelay {
                sleep_for: Duration::ZERO,
                deadline,
            })
        } else {
            self.continue_reconnect(store)
        }
    }

    fn continue_reconnect<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        let Some(mut reconnect) = self.pending_reconnect.take() else {
            return Ok(DriveOutcome::Idle);
        };
        if let Some(sleep_for) = reconnect.take_first_attempt_pace() {
            let deadline = reconnect.deadline();
            self.pending_reconnect = Some(reconnect);
            return Ok(DriveOutcome::ReconnectDelay {
                sleep_for,
                deadline,
            });
        }
        // Mirrors the background runner's pre-attempt bump in
        // reconnect_with_policy so manual-mode drivers expose the same
        // cumulative counter.
        store.record_reconnect_attempt();
        match self.reconnect_once(&mut reconnect)? {
            QwpWsReconnectStep::Reconnected { reason } => {
                Ok(self.finish_reconnect_success(store, reason))
            }
            QwpWsReconnectStep::RetryAfter { sleep_for } => {
                store.record_reconnect_failure(reconnect.last_error());
                let deadline = reconnect.deadline();
                self.pending_reconnect = Some(reconnect);
                Ok(DriveOutcome::ReconnectDelay {
                    sleep_for,
                    deadline,
                })
            }
            QwpWsReconnectStep::Terminal(error) => {
                self.disconnect();
                store.mark_terminal(Some(error));
                Ok(DriveOutcome::Terminal)
            }
            QwpWsReconnectStep::BudgetExhausted(error) => {
                if reconnect_error_is_terminal_when_established(&error) {
                    self.disconnect();
                    store.mark_terminal(Some(error));
                    Ok(DriveOutcome::Terminal)
                } else {
                    // A budget spent before its first attempt -- a manual
                    // caller that did not drive progress for longer than
                    // `reconnect_max_duration` -- has no reconnect failure to
                    // report. Its error wraps what started the reconnect, a
                    // server rejection among them, which an ACK wait would
                    // otherwise name as the reason reconnecting keeps failing.
                    if reconnect.attempts() > 0 {
                        store.record_reconnect_failure(&error);
                    }
                    let sleep_for = reconnect.policy.initial_backoff();
                    let next = QwpWsReconnectState::new(
                        reconnect.policy,
                        reconnect.context,
                        reconnect.reason,
                        error,
                    );
                    let deadline = next.deadline();
                    self.pending_reconnect = Some(next);
                    Ok(DriveOutcome::ReconnectDelay {
                        sleep_for,
                        deadline,
                    })
                }
            }
        }
    }

    pub(crate) fn drive_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        if store.is_terminal() {
            return Ok(DriveOutcome::Terminal);
        }
        if self.pending_reconnect.is_some() {
            return self.continue_reconnect(store);
        }

        let mut outcome = DriveOutcome::Idle;
        if let Some(send_outcome) = self.drive_send_available(store)? {
            if drive_outcome_stops_tick(send_outcome) {
                return Ok(send_outcome);
            }
            if send_outcome != DriveOutcome::Idle {
                outcome = send_outcome;
            }
        }

        let receive = self.drive_receive_ready_until_idle(store)?;
        if drive_outcome_stops_tick(receive) {
            return Ok(receive);
        }
        if receive != DriveOutcome::Idle
            && (outcome == DriveOutcome::Idle || receive != DriveOutcome::Progress)
        {
            outcome = receive;
        }

        if self.drive_storage_once(store)? && outcome == DriveOutcome::Idle {
            outcome = DriveOutcome::Progress;
        }

        if outcome == DriveOutcome::Idle {
            outcome = self.drive_durable_ack_keepalive_once(store)?;
        }
        Ok(outcome)
    }

    pub(crate) fn close_drain_ready_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<CloseOutcome, DriverError> {
        store.set_closing();

        if store.is_terminal() {
            return Ok(CloseOutcome::Terminal);
        }
        if store.all_published_receipts_resolved() {
            self.close_publication_queue(store)?;
            return Ok(CloseOutcome::Drained);
        }
        match self.drive_once(store)? {
            DriveOutcome::Terminal => return Ok(CloseOutcome::Terminal),
            DriveOutcome::ReconnectDelay {
                sleep_for,
                deadline,
            } => {
                return Ok(CloseOutcome::Waiting {
                    sleep_for,
                    deadline,
                });
            }
            _ => {}
        }

        if store.is_terminal() {
            Ok(CloseOutcome::Terminal)
        } else if store.all_published_receipts_resolved() {
            self.close_publication_queue(store)?;
            Ok(CloseOutcome::Drained)
        } else {
            Ok(CloseOutcome::Timeout)
        }
    }

    pub(crate) fn close_drain_ready_step<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<CloseStepOutcome, DriverError> {
        store.set_closing();

        if store.is_terminal() {
            return Ok(CloseStepOutcome::Terminal);
        }
        if store.all_published_receipts_resolved() {
            self.close_publication_queue(store)?;
            return Ok(CloseStepOutcome::Drained);
        }

        let outcome = self.drive_once(store)?;
        match outcome {
            DriveOutcome::Terminal => return Ok(CloseStepOutcome::Terminal),
            DriveOutcome::ReconnectDelay {
                sleep_for,
                deadline,
            } => {
                return Ok(CloseStepOutcome::Waiting {
                    sleep_for,
                    deadline,
                });
            }
            _ => {}
        }
        if store.is_terminal() {
            return Ok(CloseStepOutcome::Terminal);
        }
        if store.all_published_receipts_resolved() {
            self.close_publication_queue(store)?;
            return Ok(CloseStepOutcome::Drained);
        }
        if outcome == DriveOutcome::Idle {
            Ok(CloseStepOutcome::Idle)
        } else {
            Ok(CloseStepOutcome::Progress)
        }
    }

    pub(crate) fn drive_storage_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<bool, DriverError> {
        let Some(step) = store.take_storage_maintenance_step()? else {
            return Ok(false);
        };
        let changed_before_io = step.changes_queue_before_io();
        let result = match step.perform() {
            Ok(result) => result,
            Err(err) => {
                store.complete_storage_maintenance()?;
                return Err(err.into());
            }
        };
        let finish = match store.finish_storage_maintenance(result) {
            Ok(finish) => finish,
            Err(err) => {
                store.complete_storage_maintenance()?;
                return Err(err);
            }
        };
        let changed = changed_before_io || finish.did_change();
        if let Some(cleanup) = finish.into_cleanup()
            && let Some(failure) = cleanup.perform()
            && let Err(err) = store.record_storage_cleanup_failure(failure)
        {
            store.complete_storage_maintenance()?;
            return Err(err);
        }
        store.complete_storage_maintenance()?;
        Ok(changed)
    }

    pub(crate) fn drive_send_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        if store.is_terminal() {
            return Ok(DriveOutcome::Terminal);
        }
        if self.pending_reconnect.is_some() {
            return self.continue_reconnect(store);
        }

        Ok(self
            .drive_send_available(store)?
            .unwrap_or(DriveOutcome::Idle))
    }

    pub(crate) fn drive_receive_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        if store.is_terminal() {
            return Ok(DriveOutcome::Terminal);
        }
        if self.pending_reconnect.is_some() {
            return self.continue_reconnect(store);
        }

        let response = self.try_poll_response();
        match response {
            Ok(TransportPoll::Response(response)) => self.finish_polled_response(store, response),
            Ok(TransportPoll::Progress) => Ok(DriveOutcome::Progress),
            Ok(TransportPoll::Idle) => Ok(DriveOutcome::Idle),
            Err(failure) => self.apply_transport_failure(store, failure),
        }
    }

    fn drive_receive_ready_until_idle<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        if store.is_terminal() {
            return Ok(DriveOutcome::Terminal);
        }
        if self.pending_reconnect.is_some() {
            return self.continue_reconnect(store);
        }

        let mut outcome = DriveOutcome::Idle;
        loop {
            match self.try_poll_response() {
                Ok(TransportPoll::Response(response)) => {
                    let response_outcome = self.finish_polled_response(store, response)?;
                    // ReconnectDelay must stop the drain: a paced reject leaves
                    // the doomed socket open, and applying a buffered ack from
                    // it would advance the completed watermark past the
                    // rejected (still unreplayed) frame.
                    if drive_outcome_stops_tick(response_outcome) {
                        return Ok(response_outcome);
                    }
                    if response_outcome != DriveOutcome::Idle {
                        outcome = response_outcome;
                    }
                }
                Ok(TransportPoll::Progress) => {
                    if outcome == DriveOutcome::Idle {
                        outcome = DriveOutcome::Progress;
                    }
                }
                Ok(TransportPoll::Idle) => return Ok(outcome),
                Err(failure) => return self.apply_transport_failure(store, failure),
            }
        }
    }

    fn finish_polled_response<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        response: TransportResponse,
    ) -> Result<DriveOutcome, DriverError> {
        let outcome = self.finish_response(store, response)?;
        Ok(if outcome == DriveOutcome::Idle {
            DriveOutcome::Progress
        } else {
            outcome
        })
    }

    fn drive_durable_ack_keepalive_once<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<DriveOutcome, DriverError> {
        let durable_ack_pending = self.has_pending_durable_ack();
        match self.send_durable_ack_keepalive_if_due(durable_ack_pending) {
            Ok(true) | Ok(false) => Ok(DriveOutcome::Idle),
            Err(failure) => self.apply_transport_failure(store, failure),
        }
    }

    fn drive_send_available<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
    ) -> Result<Option<DriveOutcome>, DriverError> {
        match self.drive_catch_up() {
            Ok(()) => {}
            Err(CatchUpDriveError::Transport(failure)) => {
                return Ok(Some(self.apply_transport_failure(store, failure)?));
            }
            Err(CatchUpDriveError::Terminal(err)) => {
                self.disconnect();
                store.mark_terminal(Some(err));
                return Ok(Some(DriveOutcome::Terminal));
            }
            Err(CatchUpDriveError::RetryConnection { error, pace }) => {
                self.pending_reconnect = Some(
                    self.begin_reconnect(
                        "QWP/WebSocket reconnect after catch-up build failure",
                        ReconnectReason::RetryableFailure,
                        error,
                    )
                    .with_pace(pace),
                );
                return Ok(Some(self.continue_reconnect(store)?));
            }
        }
        let progress = store.progress_view();
        let Some(outbound) = self.next_outbound_sfa_frame(&progress)? else {
            return Ok(None);
        };
        if let Err(err) = outbound.with_view(|view| self.guard_dict_not_torn(view.payload)) {
            self.disconnect();
            store.mark_terminal(Some(err));
            return Ok(Some(DriveOutcome::Terminal));
        }

        let (frame, send_result) = self.send_frame(outbound);
        let send_result = match send_result {
            Ok(result) => result,
            Err(failure) => {
                return Ok(Some(self.apply_transport_failure(store, failure)?));
            }
        };
        match self.finish_send_result(store, frame, send_result)? {
            QwpWsSendProgress::Outcome(outcome) => Ok(Some(outcome)),
            QwpWsSendProgress::TransportFailure(failure) => {
                Ok(Some(self.apply_transport_failure(store, failure)?))
            }
        }
    }

    fn apply_transport_failure<Q: PublicationLog>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        failure: TransportFailure,
    ) -> Result<DriveOutcome, DriverError> {
        match self.transport_failure_action(store, failure) {
            QwpWsTransportFailureAction::Reconnect {
                reason,
                initial_error,
                pace,
            } => {
                self.pending_reconnect = Some(
                    self.begin_reconnect("QWP/WebSocket reconnect", reason, initial_error)
                        .with_pace(pace),
                );
                self.continue_reconnect(store)
            }
            QwpWsTransportFailureAction::Terminal(error) => {
                self.pending_reconnect = None;
                self.disconnect();
                store.mark_terminal(Some(error));
                Ok(DriveOutcome::Terminal)
            }
        }
    }
}

#[cfg(test)]
impl QwpWsCoreTestHarness<SfaFrameQueue, FakeOrderedServer> {
    pub(crate) fn new(
        options: SfaMemoryQueueOptions,
        server: FakeOrderedServer,
    ) -> Result<Self, DriverError> {
        let queue = SfaFrameQueue::open_memory(options)?;
        Ok(Self {
            store: QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY),
            send_core: QwpWsSendCore::new(server, ReconnectPolicy::no_backoff(Duration::MAX)),
        })
    }
}

#[cfg(test)]
impl<Q: PublicationLog, T: QwpWsCoreTransport> QwpWsCoreTestHarness<Q, T> {
    pub(crate) fn from_queue(queue: Q, transport: T) -> Self {
        Self {
            store: QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY),
            send_core: QwpWsSendCore::new(transport, ReconnectPolicy::no_backoff(Duration::MAX)),
        }
    }

    pub(crate) fn from_queue_with_reconnect_policy(
        queue: Q,
        transport: T,
        reconnect_policy: ReconnectPolicy,
        durable_ack: DurableAckTiers,
    ) -> Self {
        Self {
            store: QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY),
            send_core: QwpWsSendCore::new_with_durable_ack(
                transport,
                reconnect_policy,
                durable_ack,
            ),
        }
    }

    pub(crate) fn from_queue_with_rejection_limit_and_window(
        queue: Q,
        transport: T,
        max_frame_rejections: usize,
        poison_min_escalation_window: Duration,
    ) -> Self {
        Self {
            store: QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY),
            send_core: QwpWsSendCore::new_with_durable_ack_and_rejection_limit(
                transport,
                ReconnectPolicy::no_backoff(Duration::MAX),
                DurableAckTiers::Off,
                max_frame_rejections,
                poison_min_escalation_window,
            ),
        }
    }

    pub(crate) fn from_queue_with_event_capacity(
        queue: Q,
        transport: T,
        event_capacity: usize,
    ) -> Self {
        Self {
            store: QwpWsPublicationStore::new(queue, event_capacity),
            send_core: QwpWsSendCore::new(transport, ReconnectPolicy::no_backoff(Duration::MAX)),
        }
    }

    fn from_queue_with_durable_ack(queue: Q, transport: T) -> Self {
        Self {
            store: QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY),
            send_core: QwpWsSendCore::new_with_durable_ack(
                transport,
                ReconnectPolicy::no_backoff(Duration::MAX),
                DurableAckTiers::LegacyReplicated,
            ),
        }
    }

    pub(crate) fn try_submit(&mut self, payload: &[u8]) -> Result<QwpReceipt, DriverError> {
        self.store.try_submit(payload)
    }

    pub(crate) fn set_closing(&mut self) {
        self.store.set_closing();
    }

    pub(crate) fn submit_with_drive_limit(
        &mut self,
        payload: &[u8],
        max_drive_steps: usize,
    ) -> Result<QwpReceipt, DriverError> {
        let mut drive_steps = 0;
        loop {
            if self.store.is_terminal() {
                return Err(DriverError::Terminal);
            }
            match self.store.try_submit(payload) {
                Ok(receipt) => return Ok(receipt),
                Err(DriverError::Queue(
                    QueueError::FrameCapacityFull { .. }
                    | QueueError::ByteCapacityFull { .. }
                    | QueueError::StorageSpareNotReady { .. }
                    | QueueError::StorageSegmentCapFull { .. },
                )) if drive_steps < max_drive_steps => {
                    self.drive_once()?;
                    drive_steps += 1;
                }
                Err(DriverError::Queue(
                    err @ (QueueError::FrameCapacityFull { .. }
                    | QueueError::ByteCapacityFull { .. }
                    | QueueError::StorageSpareNotReady { .. }
                    | QueueError::StorageSegmentCapFull { .. }),
                )) => {
                    return Err(DriverError::SubmitTimedOut {
                        backpressure: Some(err),
                    });
                }
                Err(
                    err @ (DriverError::Queue(
                        QueueError::InvalidCapacity
                        | QueueError::EmptyPayload
                        | QueueError::PayloadExceedsByteCapacity { .. }
                        | QueueError::NoUnsentFrame
                        | QueueError::ProtocolAckWithoutConnection
                        | QueueError::ProtocolAckBeyondSent { .. }
                        | QueueError::ProtocolAckedUnsentFrame { .. }
                        | QueueError::ProtocolRejectWithoutConnection
                        | QueueError::ProtocolRejectBeyondSent { .. }
                        | QueueError::ProtocolRejectedUnsentFrame { .. }
                        | QueueError::OutboundFrameUnavailable { .. }
                        | QueueError::SequenceOverflow,
                    )
                    | DriverError::Transport(_)
                    | DriverError::Storage(_)
                    | DriverError::SubmitTimedOut { .. }
                    | DriverError::Terminal
                    | DriverError::Closing
                    | DriverError::UnknownReceipt { .. }),
                ) => return Err(err),
            }
        }
    }

    pub(crate) fn submit_with_drive_deadline(
        &mut self,
        payload: &[u8],
        append_deadline: Duration,
    ) -> Result<QwpReceipt, DriverError> {
        let deadline = Instant::now().checked_add(append_deadline);
        loop {
            if self.store.is_terminal() {
                return Err(DriverError::Terminal);
            }
            match self.store.try_submit(payload) {
                Ok(receipt) => return Ok(receipt),
                Err(err) => {
                    let Some(backpressure) = driver_backpressure_queue(&err) else {
                        return Err(err);
                    };
                    if drive_deadline_expired(deadline) {
                        return Err(DriverError::SubmitTimedOut {
                            backpressure: Some(backpressure),
                        });
                    }
                    if self.drive_once()? == DriveOutcome::Idle {
                        sleep_until_drive_deadline(deadline);
                    }
                }
            }
        }
    }

    pub(crate) fn drive_once(&mut self) -> Result<DriveOutcome, DriverError> {
        self.send_core.drive_once(&mut self.store)
    }

    pub(crate) fn drive_send_once(&mut self) -> Result<DriveOutcome, DriverError> {
        self.send_core.drive_send_once(&mut self.store)
    }

    pub(crate) fn drive_receive_once(&mut self) -> Result<DriveOutcome, DriverError> {
        self.send_core.drive_receive_once(&mut self.store)
    }

    /// Reads the receipt's current delivery state without driving the transport.
    pub(crate) fn delivery_status(
        &self,
        receipt: QwpReceipt,
    ) -> Result<Option<DeliveryOutcome>, DriverError> {
        self.send_core.delivery_status(&self.store, receipt)
    }

    pub(crate) fn close_drain_steps(
        &mut self,
        max_drive_steps: usize,
    ) -> Result<CloseOutcome, DriverError> {
        self.store.set_closing();

        for _ in 0..max_drive_steps {
            if self.store.is_terminal() {
                return Ok(CloseOutcome::Terminal);
            }
            if self.store.all_published_receipts_resolved() {
                self.send_core.close_publication_queue(&mut self.store)?;
                return Ok(CloseOutcome::Drained);
            }
            if self.drive_once()? == DriveOutcome::Terminal {
                return Ok(CloseOutcome::Terminal);
            }
        }

        if self.store.is_terminal() {
            Ok(CloseOutcome::Terminal)
        } else if self.store.all_published_receipts_resolved() {
            self.send_core.close_publication_queue(&mut self.store)?;
            Ok(CloseOutcome::Drained)
        } else {
            Ok(CloseOutcome::Timeout)
        }
    }

    pub(crate) fn close_drain_ready_once(&mut self) -> Result<CloseOutcome, DriverError> {
        self.send_core.close_drain_ready_once(&mut self.store)
    }

    pub(crate) fn close_drain_ready_step(&mut self) -> Result<CloseStepOutcome, DriverError> {
        self.send_core.close_drain_ready_step(&mut self.store)
    }

    pub(crate) fn receipt_status(&self, receipt: QwpReceipt) -> QwpReceiptStatus {
        self.send_core.receipt_status(&self.store, receipt)
    }

    pub(crate) fn poll_event(&mut self) -> Option<DriverEvent> {
        self.store.poll_event()
    }

    pub(crate) fn events_dropped_total(&self) -> u64 {
        self.store.events_dropped_total()
    }

    pub(crate) fn terminal_error(&self) -> Option<&Error> {
        self.store.terminal_error()
    }

    pub(crate) fn terminal_sender_error(&self) -> Option<&QwpWsSenderError> {
        self.store.terminal_sender_error()
    }

    pub(crate) fn published_fsn(&self) -> Option<u64> {
        self.store.queue.published_fsn()
    }

    pub(crate) fn acked_fsn(&self) -> Option<u64> {
        self.store.queue.completed_fsn()
    }

    pub(crate) fn poll_sender_error(&mut self) -> Option<QwpWsSenderError> {
        self.store.poll_sender_error()
    }

    pub(crate) fn poll_sender_error_notification(&mut self) -> Option<QwpWsSenderError> {
        self.store.poll_sender_error_notification()
    }

    pub(crate) fn sender_errors_dropped_total(&self) -> u64 {
        self.store.sender_errors_dropped_total()
    }

    pub(crate) fn counters(&self) -> QwpWsCounters {
        self.store.counters()
    }

    pub(crate) fn last_server_error(&self) -> Option<&QwpServerError> {
        self.store.last_server_error()
    }

    pub(crate) fn rejected_frame(&self, receipt: QwpReceipt) -> Option<&QwpRejectedFrame> {
        self.store.rejected_frame(receipt)
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.store.is_terminal()
    }

    pub(crate) fn into_parts(self) -> (QwpWsPublicationStore<Q>, QwpWsSendCore<T>) {
        (self.store, self.send_core)
    }
}

pub(super) fn reconnect_attempt_error(err: DriverError) -> Result<Error, DriverError> {
    match err {
        DriverError::Transport(err) | DriverError::Storage(err) => Ok(err),
        err => Err(err),
    }
}

/// Terminal while a sender initializes: its first connect, in any
/// `initial_connect_retry` mode. A server's 401 or 403 is terminal here, so a
/// wrong credential reaches the caller (design/qwp-token-provider-spec.md
/// §8.3). Once a connection has been established, reconnects use
/// [`reconnect_error_is_terminal_when_established`] instead.
pub(crate) fn reconnect_error_is_terminal(err: &Error) -> bool {
    if is_qwp_ws_role_reject_error(err) {
        return false;
    }
    if err.code() == ErrorCode::ManagedHandshakeRefused {
        return !err
            .managed_handshake_refusal()
            .is_some_and(|refusal| refusal.is_retriable());
    }
    if err.code() == ErrorCode::ProtocolError
        && (err.is_discovery_protocol_error() || err.is_raft_history_fork())
    {
        return true;
    }
    matches!(
        err.code(),
        // NB: `InvalidApiCall` is deliberately NOT here. The connection pool
        // raises it for ordinary exhaustion, which is transient contention,
        // and `db.rs`'s borrow-retry loops key on this predicate -- listing it
        // would make them give up on the first `acquire_timeout` expiry instead
        // of retrying with backoff to the caller's budget. A provider contract
        // violation reaches this set as `ConfigError` instead; see
        // `classify_provider_error`.
        ErrorCode::AuthError
            | ErrorCode::ConfigError
            | ErrorCode::ProtocolVersionError
            | ErrorCode::StoreResendRequired
            // A full connection dictionary is a property of durable state, not of
            // the transport: `SymbolGlobalDict::seed` re-interns every recovered
            // entry, so a slot whose `.symbol-dict` holds more symbols than this
            // client's cap fails `PooledSenderCore::new_store_and_forward` the same
            // way on every attempt. Retrying re-opens the slot, re-runs the
            // frame-derived dictionary rebuild and re-connects, all to reach the
            // identical error, until the caller's whole retry budget is spent.
            // `StoreResendRequired` above is the sibling `seed` raises from the very
            // same call and is already terminal; this belongs beside it.
            | ErrorCode::SymbolDictFull
            | ErrorCode::DiscoveryRefused
            | ErrorCode::Cancelled
    )
}

/// Terminal for a reconnect of a connection that was established: every
/// [`reconnect_error_is_terminal`] error except a server's 401 or 403 on the
/// upgrade, which is retried indefinitely (design/qwp-token-provider-spec.md
/// §8.3, D1). An identity-provider or key-set outage makes a server
/// reject a valid credential for a while, and store-and-forward must not drop a
/// live producer over it. A closed or misconfigured token provider stays
/// terminal: it never supplies a credential again in this process. An orphan
/// drainer gives up on the rejections later, through its
/// [`OrphanAuthRideOut`].
pub(crate) fn reconnect_error_is_terminal_when_established(err: &Error) -> bool {
    reconnect_error_is_terminal(err) && !is_upgrade_auth_rejection(err)
}

/// Terminal for a connect the caller waits for: the synchronous initial connect
/// and pool borrows with retry. Besides every [`reconnect_error_is_terminal`]
/// error, this fails fast on a token-provider failure that the provider did
/// not classify retryable with
/// [`Error::token_unavailable`](crate::Error::token_unavailable) (spec D6, D8).
/// An `OidcDeviceAuth` classifies none of its failures, so every OIDC failure
/// ends such a connect -- a transient refresh failure (`Network`) as well as
/// an `InteractionRequired` -- except a busy acquisition on another thread,
/// which stays retryable. A non-busy `InteractionRequired` fails fast here
/// even when it is not marked a provider failure: both the caller's own
/// callback re-entry and "nobody has signed in" cannot resolve while this
/// caller waits, since a re-entrant caller cannot return from its callback
/// until the connect returns, and a sign-in is a separate, explicit call the
/// waiting thread would have to make. The background reconnect loop keeps
/// using [`reconnect_error_is_terminal`]. Do not classify any of these as a
/// terminal *driver* error: store-and-forward frames must remain replayable.
pub(crate) fn reconnect_error_is_foreground_terminal(err: &Error) -> bool {
    if reconnect_error_is_terminal(err) || err.code() == ErrorCode::TlsError {
        return true;
    }
    // A provider failure is retried only when the provider classified it
    // retryable (spec D6, D8), as the Java client's SYNC startup does: an
    // unclassified failure, an OIDC one included, ends the connect.
    if err.is_provider_failure()
        && !crate::token_provider::provider_failure_is_retryable_at_startup(err)
    {
        return true;
    }
    #[cfg(feature = "_oidc")]
    if err.oidc_error().is_some_and(|oidc| {
        oidc.kind() == crate::oidc::OidcErrorKind::InteractionRequired && !oidc.acquisition_busy()
    }) {
        return true;
    }
    false
}

pub(super) fn is_qwp_ws_role_reject_error(err: &Error) -> bool {
    err.qwp_ws_role_reject().is_some()
}

fn double_duration(duration: Duration) -> Duration {
    duration.checked_mul(2).unwrap_or(Duration::MAX)
}

fn pace_dose(initial_backoff: Duration, max_backoff: Duration, strikes: usize) -> Duration {
    if initial_backoff.is_zero() {
        return Duration::ZERO;
    }
    let shift = strikes.max(1).saturating_sub(1).min(6) as u32;
    initial_backoff
        .checked_mul(1u32 << shift)
        .unwrap_or(Duration::MAX)
        .min(max_backoff)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn pace_jitter_duration(dose: Duration) -> Duration {
    let dose_nanos = dose.as_nanos().min(u128::from(u64::MAX)) as u64;
    if dose_nanos == 0 {
        return dose;
    }
    let extra = rand::rng().random_range(0..dose_nanos);
    Duration::from_nanos(dose_nanos.saturating_add(extra))
}

#[cfg(not(feature = "sync-sender-qwp-ws"))]
fn pace_jitter_duration(dose: Duration) -> Duration {
    dose
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn centered_jitter_duration(base: Duration) -> Duration {
    let base_nanos = base.as_nanos().min(u128::from(u64::MAX)) as u64;
    if base_nanos == 0 {
        return base;
    }
    // Centered jitter: a half-backoff floor plus a uniform draw over a full
    // backoff -> sleep in [base/2, 3*base/2), centered on `base`. Scatters
    // retries around the target delay (sometimes sooner, sometimes later) and
    // decorrelates concurrent reconnects. Egress failover uses full jitter
    // (failover.md §3.1); the two schemes are intentionally separate.
    let extra = rand::rng().random_range(0..base_nanos);
    Duration::from_nanos((base_nanos / 2).saturating_add(extra))
}

#[cfg(not(feature = "sync-sender-qwp-ws"))]
fn centered_jitter_duration(base: Duration) -> Duration {
    base
}

pub(super) fn reconnect_sleep_duration(
    role_reject: bool,
    initial_backoff: Duration,
    backoff: Duration,
) -> Duration {
    if role_reject {
        initial_backoff
    } else {
        centered_jitter_duration(backoff)
    }
}

/// One reconnect backoff step for the column-sender re-borrow loop, matching the
/// row runner's discipline: returns the delay to sleep before the next attempt
/// (role-reject → fixed `initial_backoff`; else centered-jittered `backoff`) and
/// the updated `backoff` state (role-reject resets to `initial_backoff`; else
/// doubles, capped at `max_backoff`).
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) fn reconnect_backoff_step(
    err: &Error,
    initial_backoff: Duration,
    max_backoff: Duration,
    backoff: Duration,
) -> (Duration, Duration) {
    let role_reject = is_qwp_ws_role_reject_error(err);
    let sleep_for = reconnect_sleep_duration(role_reject, initial_backoff, backoff);
    let next_backoff = if role_reject {
        initial_backoff
    } else {
        double_duration(backoff).min(max_backoff)
    };
    (sleep_for, next_backoff)
}

/// The `failover_retry` an ACK wait returns when `timeout` passes with no ack
/// progress toward `boundary`. The frames stay queued, so the caller retries the
/// wait; re-flushing the data would deliver it twice. A sender in `mode`
/// [`QwpWsProgress::Background`] has a runner that keeps delivering them and
/// reconnecting. A [`QwpWsProgress::Manual`] one has none, and progresses only
/// while its caller drives it, so its message says so instead.
///
/// While the transport is down the stall is the reconnect's, not the
/// server's. The message then names why the latest attempt failed, and the
/// error preserves that failure's structured detail, including generic token
/// retryability and OIDC detail. A credential that needs a new sign-in reads
/// as `INTERACTION_REQUIRED` (`questdb_error_oidc_get_view`) --
/// as `line_sender_opts_oidc_auth` promises -- instead of as a live server
/// that stopped acknowledging. A server-rejection diagnostic is the exception:
/// it marks the error that halted a sender (`line_sender_error_qwpws_get_view`),
/// and this error is retryable, so it is not carried over.
pub(crate) fn ack_wait_timeout_error(
    operation: &str,
    timeout: Duration,
    boundary: u64,
    completed: Option<u64>,
    reconnect_failure: Option<&Error>,
    mode: QwpWsProgress,
) -> Error {
    let progress = match completed {
        Some(fsn) => format!("reached FSN {fsn}"),
        None => "reached no frame".to_string(),
    };
    let stall = match (reconnect_failure, mode) {
        (None, QwpWsProgress::Background) => {
            "the connection is alive but the server is not advancing the watermark. \
             The published frames remain queued and the background runner keeps \
             delivering them: retry wait() to keep awaiting the ack"
                .to_string()
        }
        (None, QwpWsProgress::Manual) => {
            "the connection is alive but the server is not advancing the watermark. \
             The published frames remain queued, and a manual-progress sender delivers \
             them only while it is driven: retry wait(), which drives it, to keep \
             awaiting the ack"
                .to_string()
        }
        (Some(cause), QwpWsProgress::Background) => format!(
            "the connection is down and reconnecting keeps failing: {}. The published \
             frames remain queued and the background runner keeps reconnecting: once \
             that is resolved, retry wait() to keep awaiting the ack",
            cause.msg()
        ),
        (Some(cause), QwpWsProgress::Manual) => format!(
            "the connection is down and reconnecting keeps failing: {}. The published \
             frames remain queued, and a manual-progress sender reconnects only while \
             it is driven (drive_once(), wait(), flush() or close_drain()): once that \
             is resolved, retry wait(), which drives it, to keep awaiting the ack",
            cause.msg()
        ),
    };
    let drain = match mode {
        QwpWsProgress::Background => "close the pool to drain",
        QwpWsProgress::Manual => "call close_drain() to drain",
    };
    let msg = format!(
        "{operation} timed out after {timeout:?} with no ack progress (target FSN \
         {boundary}, {progress}); {stall}, or {drain}. Do not re-flush the same \
         data, which is already accepted and would be delivered twice."
    );
    match reconnect_failure {
        Some(cause) => cause
            .clone()
            .without_qwp_ws_rejection()
            .reclassified(ErrorCode::FailoverRetry, msg),
        None => Error::new(ErrorCode::FailoverRetry, msg),
    }
}

pub(super) fn retry_budget_exhausted_error(
    context: &str,
    attempts: usize,
    started: Instant,
    last_error: Option<Error>,
) -> Error {
    let elapsed_ms = started.elapsed().as_millis();
    let last_error_msg = last_error
        .as_ref()
        .map_or_else(|| "none".to_string(), |err| err.msg().to_string());
    let msg = format!(
        "{context} retry budget exhausted [attempts={attempts}, elapsed_ms={elapsed_ms}, last_error={last_error_msg}]"
    );

    match last_error {
        Some(err) => {
            let code = err.code();
            err.reclassified(code, msg)
        }
        None => Error::new(ErrorCode::SocketError, msg),
    }
}

/// Whether frame `fsn` is of a flush that stopped part way, which the driver
/// sends no more: see [`SfaProgressView::abandon_from`].
fn is_abandoned<Q: PublicationLog>(store: &QwpWsPublicationStore<Q>, fsn: u64) -> bool {
    store
        .progress_view()
        .abandoned_from()
        .is_some_and(|abandoned_from| fsn >= abandoned_from)
}

pub(crate) trait PublicationLog {
    fn try_publish(&mut self, payload: &[u8]) -> Result<QwpReceipt, DriverError>;
    fn take_producer(&mut self) -> Option<SfaProducer> {
        None
    }
    /// The producer, while the log holds it: until [`Self::take_producer`]
    /// or the close of the log.
    fn producer(&self) -> Option<&SfaProducer> {
        None
    }
    fn progress_view(&self) -> SfaProgressView;
    fn check_durability(&self) -> Result<(), DriverError> {
        Ok(())
    }
    // A task returned by take_storage_maintenance_step() holds this lease
    // until complete_storage_maintenance() is called after all deferred
    // cleanup. Close must not tear down the publication log in between.
    fn storage_maintenance_in_flight(&self) -> Result<bool, DriverError> {
        Ok(false)
    }
    fn take_storage_maintenance_step(
        &mut self,
        _allow_create: bool,
    ) -> Result<Option<SfaStorageStep>, DriverError> {
        Ok(None)
    }
    fn finish_storage_maintenance(
        &mut self,
        _result: SfaStorageResult,
        _allow_install: bool,
    ) -> Result<SfaStorageFinish, DriverError> {
        Ok(SfaStorageFinish::unchanged())
    }
    // Retire the task-wide lease acquired by take_storage_maintenance_step().
    fn complete_storage_maintenance(&mut self) -> Result<(), DriverError> {
        Ok(())
    }
    fn record_storage_cleanup_failure(
        &mut self,
        _failure: SfaCleanupFailure,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    fn oldest_unresolved_fsn(&self) -> Option<u64>;
    fn persist_completed_fsn(&mut self, _fsn: u64) {}
    fn close(&mut self) -> Result<(), DriverError> {
        Ok(())
    }
    /// Closes the log as fully drained, giving up the frames that the server
    /// has not confirmed: the frames of a flush that stopped part way, once
    /// the frames before them are confirmed and nothing can send them any
    /// more.
    fn close_abandoning_unresolved(&mut self) -> Result<(), DriverError>;
    fn receipt_status(&self, receipt: QwpReceipt) -> QwpReceiptStatus;
    fn published_fsn(&self) -> Option<u64>;
    fn completed_fsn(&self) -> Option<u64>;
}

#[derive(Debug)]
pub(crate) struct SendCursor {
    fsn_at_zero: Option<u64>,
    next_fsn: Option<u64>,
    /// Inclusive publication boundary captured at the last successful
    /// reconnect. Frames through this FSN are replayed; frames published after
    /// the reconnect are ordinary sends. `None` on the initial connection.
    replay_target_fsn: Option<u64>,
    next_wire_seq: u64,
    /// Number of out-of-band symbol-dict catch-up frames prepended on the
    /// current connection. They occupy wire seqs `[0, catch_up_offset)`; real
    /// replay frames start at `catch_up_offset` and map to `fsn_at_zero` onward.
    /// 0 whenever no catch-up was sent (always, in full-dict mode), so the
    /// mapping is unchanged there. Reset by [`Self::restart`].
    catch_up_offset: u64,
    last_sent_wire_seq: Option<u64>,
    /// The sent-but-unacked frames, as an anchor plus a count rather than one
    /// entry per frame.
    ///
    /// [`Self::commit_sent`] only accepts the frame matching `next_fsn` /
    /// `next_wire_seq` and advances both by one, so the run is always
    /// contiguous in both sequences and the anchor describes it completely.
    /// The run is bounded only by the segment ring's byte budget, so a
    /// per-frame `VecDeque` would reach millions of entries of derivable state
    /// that `sf_max_total_bytes` does not account for. The anchor-plus-count
    /// form is O(1) regardless. This matches the Java client, whose send loop
    /// also tracks acked frames by FSN arithmetic and keeps no per-frame heap.
    in_flight: InFlightRun,
    sfa_cursor: Option<SfaSendCursor>,
}

/// A contiguous run of sent-but-unacked frames. `len == 0` means empty and
/// leaves the anchor fields meaningless.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct InFlightRun {
    front_fsn: u64,
    front_wire_seq: u64,
    len: usize,
}

impl InFlightRun {
    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    /// Append the frame that [`SendCursor::commit_sent`] has just validated as
    /// the next in both sequences.
    fn push(&mut self, frame: &SentFrame) {
        if self.len == 0 {
            self.front_fsn = frame.fsn;
            self.front_wire_seq = frame.wire_seq;
        }
        self.len += 1;
    }

    /// Drop every frame through `acked_fsn`, advancing the anchor by as many
    /// places as were dropped. The FSN run is contiguous, so the count is
    /// arithmetic rather than a walk.
    fn ack_through(&mut self, acked_fsn: u64) {
        if self.len == 0 || acked_fsn < self.front_fsn {
            return;
        }
        let dropped = (acked_fsn - self.front_fsn + 1).min(self.len as u64);
        self.front_fsn += dropped;
        self.front_wire_seq += dropped;
        self.len -= dropped as usize;
    }

    /// The wire sequence carrying `fsn`, or `None` when that FSN is not in the
    /// run.
    fn wire_seq_for_fsn(&self, fsn: u64) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let offset = fsn.checked_sub(self.front_fsn)?;
        if offset >= self.len as u64 {
            return None;
        }
        Some(self.front_wire_seq + offset)
    }
}

impl SendCursor {
    fn new() -> Self {
        Self {
            fsn_at_zero: None,
            next_fsn: None,
            replay_target_fsn: None,
            next_wire_seq: 0,
            catch_up_offset: 0,
            last_sent_wire_seq: None,
            in_flight: InFlightRun::default(),
            sfa_cursor: None,
        }
    }

    pub(crate) fn sfa_cursor_mut(&mut self) -> &mut Option<SfaSendCursor> {
        &mut self.sfa_cursor
    }

    fn release_sfa_cursor(&mut self) {
        if let Some(cursor) = &mut self.sfa_cursor {
            cursor.release_segment();
        }
    }

    pub(crate) fn peek_next_frame_from_oldest(
        &mut self,
        oldest_unresolved_fsn: Option<u64>,
    ) -> Result<Option<(u64, u64)>, DriverError> {
        let fsn = match self.next_fsn {
            Some(fsn) => fsn,
            None => {
                let Some(fsn) = oldest_unresolved_fsn else {
                    return Ok(None);
                };
                self.fsn_at_zero = Some(fsn);
                self.next_fsn = Some(fsn);
                fsn
            }
        };

        Ok(Some((fsn, self.next_wire_seq)))
    }

    /// Commits a successfully handed-off frame and reports whether it belongs
    /// to the replay window armed by [`Self::restart`].
    fn commit_sent(&mut self, frame: SentFrame) -> Result<bool, DriverError> {
        if self.next_fsn != Some(frame.fsn) || self.next_wire_seq != frame.wire_seq {
            return Err(DriverError::Queue(QueueError::OutboundFrameUnavailable {
                fsn: frame.fsn,
                wire_seq: frame.wire_seq,
            }));
        }
        let replayed = self
            .replay_target_fsn
            .is_some_and(|target_fsn| frame.fsn <= target_fsn);

        self.next_fsn = Some(
            frame
                .fsn
                .checked_add(1)
                .ok_or(DriverError::Queue(QueueError::SequenceOverflow))?,
        );
        self.next_wire_seq = self
            .next_wire_seq
            .checked_add(1)
            .ok_or(DriverError::Queue(QueueError::SequenceOverflow))?;
        self.last_sent_wire_seq = Some(frame.wire_seq);
        self.in_flight.push(&frame);
        if self
            .replay_target_fsn
            .is_some_and(|target_fsn| frame.fsn >= target_fsn)
        {
            self.replay_target_fsn = None;
        }
        Ok(replayed)
    }

    fn reject_fsn_for_wire_seq(&self, wire_seq: u64) -> Result<Option<(u64, u64)>, DriverError> {
        let Some(fsn_at_zero) = self.fsn_at_zero else {
            return Ok(None);
        };
        let Some(last_sent_wire_seq) = self.last_sent_wire_seq else {
            return Ok(None);
        };
        let effect_wire_seq = wire_seq.min(last_sent_wire_seq);
        let Some(real_delta) = effect_wire_seq.checked_sub(self.catch_up_offset) else {
            return Ok(None); // a catch-up frame; no real FSN to resolve
        };
        let fsn = fsn_at_zero
            .checked_add(real_delta)
            .ok_or(DriverError::Queue(QueueError::SequenceOverflow))?;
        Ok(Some((fsn, effect_wire_seq)))
    }

    fn ack_fsn_for_wire_seq(&self, wire_seq: u64) -> Result<Option<(u64, u64)>, DriverError> {
        let Some(fsn_at_zero) = self.fsn_at_zero else {
            return Ok(None);
        };
        let Some(last_sent_wire_seq) = self.last_sent_wire_seq else {
            return Ok(None);
        };
        let ack_wire_seq = wire_seq.min(last_sent_wire_seq);
        // Catch-up frames occupy wire seqs [0, catch_up_offset); their acks map to
        // no real FSN (a harmless no-op — nothing to complete). Real replay frames
        // start at catch_up_offset and map onto fsn_at_zero.
        let Some(real_delta) = ack_wire_seq.checked_sub(self.catch_up_offset) else {
            return Ok(None);
        };
        let fsn = fsn_at_zero
            .checked_add(real_delta)
            .ok_or(DriverError::Queue(QueueError::SequenceOverflow))?;
        Ok(Some((fsn, ack_wire_seq)))
    }

    fn ack_through(&mut self, acked_fsn: u64) {
        self.in_flight.ack_through(acked_fsn);
    }

    fn restart<Q: PublicationLog>(&mut self, log: &Q) {
        self.in_flight.clear();
        self.fsn_at_zero = log.oldest_unresolved_fsn();
        self.next_fsn = self.fsn_at_zero;
        self.replay_target_fsn = match (self.fsn_at_zero, log.published_fsn()) {
            (Some(oldest_unresolved), Some(published)) if oldest_unresolved <= published => {
                Some(published)
            }
            _ => None,
        };
        self.next_wire_seq = 0;
        self.catch_up_offset = 0;
        self.last_sent_wire_seq = None;
        self.sfa_cursor = None;
    }

    /// Records that `catch_up_frames` out-of-band symbol-dict catch-up frames
    /// were sent on the fresh connection ahead of the queued replay frames. The
    /// wire seqs they occupy (`[0, catch_up_frames)`) map to no real FSN, and the
    /// first replay frame lands at `fsn_at_zero`. Must be called immediately
    /// after [`Self::restart`], before any real frame is sent.
    fn begin_catch_up(&mut self, catch_up_frames: u64) {
        self.catch_up_offset = catch_up_frames;
        self.next_wire_seq = catch_up_frames;
    }

    fn wire_seq_for_fsn(&self, fsn: u64) -> Option<u64> {
        self.in_flight.wire_seq_for_fsn(fsn)
    }
}

pub(crate) trait QwpWsCoreTransport {
    /// Byte budget for one bounded background send burst. Manual drivers keep
    /// their immediate-write behavior; test transports default to one frame.
    fn begin_send_batch(&mut self) -> usize {
        1
    }

    /// Writes whatever the burst left grouped in the transport.
    fn finish_send_batch(&mut self) -> Result<(), TransportFailure> {
        Ok(())
    }

    fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure>;

    fn send_durable_ack_keepalive_if_due(
        &mut self,
        _durable_ack_pending: bool,
    ) -> Result<bool, TransportFailure> {
        Ok(false)
    }

    // The outbound payload may borrow queue-owned storage and is valid only for
    // this call. Transports must write it or copy it synchronously.
    fn send_frame(
        &mut self,
        frame: OutboundFrameView<'_>,
    ) -> Result<TransportSendResult, TransportFailure>;

    /// Drops the active wire socket immediately before any reconnect backoff
    /// sleep or terminal exit. Idempotent when already disconnected.
    fn disconnect(&mut self) {}

    fn restart_connection(&mut self, _reason: ReconnectReason) -> Result<(), DriverError> {
        Ok(())
    }

    /// Reconnects with an optional outer remaining budget so managed reconnect
    /// rounds stay clamped to `min(connect_timeout, outer_remaining_budget)`.
    fn restart_connection_bounded(
        &mut self,
        reason: ReconnectReason,
        _max_budget: Option<Duration>,
    ) -> Result<(), DriverError> {
        self.restart_connection(reason)
    }

    /// The server's advertised max batch size in bytes, or 0 when the server
    /// advertised no cap. Used to split symbol-dict catch-up frames on reconnect
    /// so no single frame exceeds it. Defaults to uncapped for test transports.
    fn server_max_batch_size(&self) -> usize {
        0
    }

    /// The negotiated QWP protocol version, written into catch-up frame headers.
    /// Defaults to v1 (the only version) for test transports.
    fn negotiated_qwp_version(&self) -> u8 {
        1
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
/// Contiguous sent-but-unacknowledged wire sequences without per-frame heap.
#[derive(Debug, Default)]
struct PendingWireSequenceRun {
    front: u64,
    len: u64,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl PendingWireSequenceRun {
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn push(&mut self, wire_seq: u64) {
        if self.len == 0 {
            self.front = wire_seq;
        } else {
            debug_assert_eq!(self.front.checked_add(self.len), Some(wire_seq));
        }
        self.len = self
            .len
            .checked_add(1)
            .expect("pending wire-sequence count overflow");
    }

    fn complete_through(&mut self, wire_seq: u64) {
        if self.len == 0 || wire_seq < self.front {
            return;
        }
        let dropped = wire_seq
            .saturating_sub(self.front)
            .saturating_add(1)
            .min(self.len);
        self.len -= dropped;
        if self.len == 0 {
            self.front = 0;
        } else {
            self.front += dropped;
        }
    }
}

/// Coordinator-managed transport context shared across reconnects of a
/// [`BlockingQwpWsTransport`].
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct ManagedTransportContext {
    pub(crate) client: Arc<dyn DiscoveryClient>,
    pub(crate) fencer: ManagedConnectFencer,
    pub(crate) roots: Arc<TlsRootsReloader>,
    pub(crate) attach_delay: Duration,
    pub(crate) attempt_abort_slot: Arc<Mutex<Option<LookupAbortHandle>>>,
    pub(crate) root_abort: LookupAbortHandle,
    pub(crate) addr_offset: usize,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl Debug for ManagedTransportContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let has_attempt_abort = self
            .attempt_abort_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        f.debug_struct("ManagedTransportContext")
            .field("fencer", &self.fencer)
            .field("roots", &self.roots)
            .field("attach_delay", &self.attach_delay)
            .field("has_attempt_abort", &has_attempt_abort)
            .field("root_aborted", &self.root_abort.is_aborted())
            .field("addr_offset", &self.addr_offset)
            .finish()
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct BlockingQwpWsTransport {
    endpoints: Arc<[QwpWsEndpoint]>,
    previous_idx: Option<usize>,
    tracker: Option<QwpWsHostHealthTracker>,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    connect_kind: QwpWsConnectKind,
    qwp_ws: QwpWsConfig,
    auth_header: Option<zeroize::Zeroizing<String>>,
    negotiated_version: u8,
    server_max_batch_size: Arc<AtomicUsize>,
    traffic_gate: Option<Arc<TrafficGate>>,
    stream: Option<WsStream>,
    active_endpoint: Option<(String, String)>,
    disconnect_emitted: bool,
    managed: Option<ManagedTransportContext>,
    reader: WsFrameReader,
    send_buf: Vec<u8>,
    /// Frames grouped for one socket write while a background burst is open.
    batch: super::qwp_ws_batch::QwpWsBatch,
    batching: bool,
    pending_wire_sequences: PendingWireSequenceRun,
    last_durable_keepalive_ping: Option<Instant>,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl BlockingQwpWsTransport {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect(
        host: impl Into<String>,
        port: impl Into<String>,
        use_tls: bool,
        tls_settings: Option<TlsSettings>,
        connect_kind: QwpWsConnectKind,
        qwp_ws: QwpWsConfig,
        auth_header: Option<zeroize::Zeroizing<String>>,
        server_max_batch_size: Arc<AtomicUsize>,
        traffic_gate: Option<Arc<TrafficGate>>,
    ) -> crate::Result<Self> {
        let host = host.into();
        let port = port.into();
        let endpoints = qwp_ws_configured_endpoints(&host, &port, &qwp_ws);
        let mut tracker = QwpWsHostHealthTracker::new(endpoints.len());
        let mut previous_idx = None;
        let connected = connect_qwp_ws_endpoint_round(
            &endpoints,
            &mut tracker,
            &mut previous_idx,
            None,
            use_tls,
            tls_settings.clone(),
            connect_kind,
            &qwp_ws,
            auth_header.as_deref().map(String::as_str),
            qwp_ws.conn_events.as_deref(),
            traffic_gate.as_deref(),
        )?;
        Ok(Self::from_connected(
            endpoints,
            tracker,
            use_tls,
            tls_settings,
            connect_kind,
            qwp_ws,
            auth_header,
            server_max_batch_size,
            traffic_gate,
            connected,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_connected(
        endpoints: Arc<[QwpWsEndpoint]>,
        tracker: QwpWsHostHealthTracker,
        use_tls: bool,
        tls_settings: Option<TlsSettings>,
        connect_kind: QwpWsConnectKind,
        qwp_ws: QwpWsConfig,
        auth_header: Option<zeroize::Zeroizing<String>>,
        server_max_batch_size: Arc<AtomicUsize>,
        traffic_gate: Option<Arc<TrafficGate>>,
        connected: QwpWsConnectRoundSuccess,
    ) -> Self {
        server_max_batch_size.store(connected.server_max_batch_size, Ordering::Release);
        let active_endpoint = endpoints
            .get(connected.endpoint_idx)
            .map(|ep| (ep.host.clone(), ep.port.clone()));
        let transport = Self {
            endpoints,
            previous_idx: Some(connected.endpoint_idx),
            tracker: Some(tracker),
            use_tls,
            tls_settings,
            connect_kind,
            qwp_ws,
            auth_header,
            negotiated_version: connected.negotiated_version,
            server_max_batch_size,
            traffic_gate,
            stream: Some(connected.stream),
            active_endpoint,
            disconnect_emitted: false,
            managed: None,
            reader: WsFrameReader::with_initial_input(connected.leftover),
            send_buf: Vec::with_capacity(16 * 1024),
            batch: super::qwp_ws_batch::QwpWsBatch::new(),
            batching: false,
            pending_wire_sequences: PendingWireSequenceRun::default(),
            last_durable_keepalive_ping: None,
        };
        transport.emit_connect_succeeded();
        transport
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_connected_managed(
        managed: ManagedTransportContext,
        connect_kind: QwpWsConnectKind,
        qwp_ws: QwpWsConfig,
        auth_header: Option<zeroize::Zeroizing<String>>,
        server_max_batch_size: Arc<AtomicUsize>,
        traffic_gate: Option<Arc<TrafficGate>>,
        connected: ManagedWriteConnectSuccess,
    ) -> Self {
        server_max_batch_size.store(connected.server_max_batch_size, Ordering::Release);
        let transport = Self {
            endpoints: Arc::from(Vec::new()),
            previous_idx: None,
            tracker: None,
            use_tls: true,
            tls_settings: None,
            connect_kind,
            qwp_ws,
            auth_header,
            negotiated_version: connected.negotiated_version,
            server_max_batch_size,
            traffic_gate,
            stream: Some(connected.stream),
            active_endpoint: Some((connected.endpoint_host, connected.endpoint_port)),
            disconnect_emitted: false,
            managed: Some(managed),
            reader: WsFrameReader::with_initial_input(connected.leftover),
            send_buf: Vec::with_capacity(16 * 1024),
            batch: super::qwp_ws_batch::QwpWsBatch::new(),
            batching: false,
            pending_wire_sequences: PendingWireSequenceRun::default(),
            last_durable_keepalive_ping: None,
        };
        transport.emit_connect_succeeded();
        transport
    }

    pub(crate) fn negotiated_version(&self) -> u8 {
        self.negotiated_version
    }

    fn disconnect_stream(&mut self) {
        // Unwritten frames die with the connection; the SF log replays them.
        self.batch.clear();
        self.batching = false;
        self.send_buf.clear();
        self.pending_wire_sequences.clear();
        self.last_durable_keepalive_ping = None;
        self.reader = WsFrameReader::with_initial_input(Vec::new());
        if let Some(gate) = self.traffic_gate.as_deref() {
            gate.clear();
        }
        let had_stream = self.stream.take().is_some();
        if had_stream && !self.disconnect_emitted {
            self.disconnect_emitted = true;
            if matches!(self.connect_kind, QwpWsConnectKind::Foreground)
                && let Some(events) = self.qwp_ws.conn_events.as_deref()
                && let Some((host, port)) = self.active_endpoint.as_ref()
            {
                events.disconnected(host, port);
            }
        }
    }

    fn reconnect(
        &mut self,
        reason: ReconnectReason,
        max_budget: Option<Duration>,
    ) -> Result<(), DriverError> {
        self.disconnect_stream();
        if let Some(managed) = self.managed.as_mut() {
            let connected = connect_managed_write_round(
                &managed.client,
                &managed.fencer,
                &managed.roots,
                managed.attach_delay,
                &managed.attempt_abort_slot,
                &mut managed.addr_offset,
                self.connect_kind.for_reconnect(),
                &self.qwp_ws,
                self.auth_header.as_deref().map(String::as_str),
                self.qwp_ws.conn_events.as_deref(),
                self.traffic_gate.as_deref(),
                &managed.root_abort,
                max_budget,
            )
            .map_err(DriverError::Transport)?;
            self.stream = Some(connected.stream);
            self.active_endpoint = Some((connected.endpoint_host, connected.endpoint_port));
            self.disconnect_emitted = false;
            self.negotiated_version = connected.negotiated_version;
            self.server_max_batch_size
                .store(connected.server_max_batch_size, Ordering::Release);
            self.reader = WsFrameReader::with_initial_input(connected.leftover);
            self.send_buf.clear();
            self.pending_wire_sequences.clear();
            self.last_durable_keepalive_ping = None;
            self.emit_connect_succeeded();
            return Ok(());
        }

        let Some(tracker) = self.tracker.as_mut() else {
            return Err(DriverError::Transport(error::fmt!(
                ConfigError,
                "static endpoint health tracker missing during reconnect"
            )));
        };
        let connected = connect_qwp_ws_endpoint_round(
            &self.endpoints,
            tracker,
            &mut self.previous_idx,
            Some(reason),
            self.use_tls,
            self.tls_settings.clone(),
            // A reconnect dial is raced by a bounded wait (runner shutdown,
            // manual drive_once), so an unset connect_timeout gets the finite
            // fallback instead of the OS-default dial.
            self.connect_kind.for_reconnect(),
            &self.qwp_ws,
            self.auth_header.as_deref().map(String::as_str),
            self.qwp_ws.conn_events.as_deref(),
            self.traffic_gate.as_deref(),
        )
        .map_err(DriverError::Transport)?;
        self.previous_idx = Some(connected.endpoint_idx);
        self.active_endpoint = self
            .endpoints
            .get(connected.endpoint_idx)
            .map(|ep| (ep.host.clone(), ep.port.clone()));
        self.stream = Some(connected.stream);
        self.disconnect_emitted = false;
        self.negotiated_version = connected.negotiated_version;
        self.server_max_batch_size
            .store(connected.server_max_batch_size, Ordering::Release);
        self.reader = WsFrameReader::with_initial_input(connected.leftover);
        self.send_buf.clear();
        self.pending_wire_sequences.clear();
        self.last_durable_keepalive_ping = None;
        self.emit_connect_succeeded();
        Ok(())
    }

    fn emit_connect_succeeded(&self) {
        if matches!(self.connect_kind, QwpWsConnectKind::Foreground)
            && let Some(events) = self.qwp_ws.conn_events.as_deref()
            && let Some((host, port)) = self.active_endpoint.as_ref()
        {
            events.connect_succeeded(host, port);
        }
    }

    fn complete_pending_through(&mut self, sequence: u64) {
        self.pending_wire_sequences.complete_through(sequence);
    }

    #[cfg(test)]
    pub(crate) fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    #[cfg(test)]
    pub(crate) fn active_endpoint(&self) -> Option<(&str, &str)> {
        self.active_endpoint
            .as_ref()
            .map(|(host, port)| (host.as_str(), port.as_str()))
    }

    #[cfg(test)]
    pub(crate) fn disconnect_emitted(&self) -> bool {
        self.disconnect_emitted
    }

    #[cfg(test)]
    pub(crate) fn managed_context(&self) -> Option<&ManagedTransportContext> {
        self.managed.as_ref()
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl Drop for BlockingQwpWsTransport {
    fn drop(&mut self) {
        if let Some(gate) = self.traffic_gate.as_deref() {
            gate.clear();
        }
    }
}

fn decode_transport_response(
    payload: &[u8],
) -> Result<Option<TransportResponse>, TransportFailure> {
    match codec::parse_pipelined_response(payload) {
        Ok(PipelinedResponse::Ok { sequence }) => {
            Ok(Some(TransportResponse::Ack { wire_seq: sequence }))
        }
        Ok(PipelinedResponse::DurableAck { .. }) => Ok(None),
        Ok(PipelinedResponse::Error(error)) => {
            let wire_seq = error.sequence;
            let server_error = QwpServerError::from(error);
            Ok(Some(TransportResponse::Reject {
                wire_seq,
                error: server_error,
            }))
        }
        Err(err) => Err(TransportFailure::Retryable(err)),
    }
}

fn decode_durable_transport_response(
    payload: &[u8],
) -> Result<Option<TransportResponse>, TransportFailure> {
    let mut table_seq_txns = Vec::new();
    let mut handler = |_, table: &str, seq_txn| {
        table_seq_txns.push(TableSeqTxn {
            table: table.to_string(),
            seq_txn,
        });
        Ok(())
    };
    match codec::parse_pipelined_response_with_table_handler(payload, Some(&mut handler)) {
        Ok(PipelinedResponse::Ok { sequence }) => Ok(Some(TransportResponse::DurableOk {
            wire_seq: sequence,
            table_seq_txns,
        })),
        Ok(PipelinedResponse::DurableAck { local }) => Ok(Some(TransportResponse::DurableAck {
            table_seq_txns,
            local,
        })),
        Ok(PipelinedResponse::Error(error)) => {
            let wire_seq = error.sequence;
            let server_error = QwpServerError::from(error);
            Ok(Some(TransportResponse::Reject {
                wire_seq,
                error: server_error,
            }))
        }
        Err(err) => Err(TransportFailure::Retryable(err)),
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl QwpWsCoreTransport for BlockingQwpWsTransport {
    fn begin_send_batch(&mut self) -> usize {
        self.batching = true;
        super::qwp_ws_batch::NETWORK_BYTES
    }

    fn finish_send_batch(&mut self) -> Result<(), TransportFailure> {
        self.batching = false;
        let Some(stream) = self.stream.as_mut() else {
            self.batch.clear();
            return Err(TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not flush WebSocket batch: transport is disconnected"
            )));
        };
        self.batch.flush(stream).map_err(|io| {
            TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not flush WebSocket batch: {}",
                io
            ))
        })
    }

    fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
        if self.pending_wire_sequences.is_empty() && !self.qwp_ws.request_durable_ack.is_enabled() {
            return Ok(TransportPoll::Idle);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not poll WebSocket response: transport is disconnected"
            )));
        };
        let read = self
            .reader
            .try_read_one(stream, &mut self.send_buf)
            .map_err(|err| match err {
                super::qwp_ws::WsMessageError::Close(close) if close.is_orderly() => {
                    TransportFailure::Disconnect(close.into_error())
                }
                super::qwp_ws::WsMessageError::Close(close) => {
                    TransportFailure::ServerClose(close.into_error())
                }
                super::qwp_ws::WsMessageError::ProtocolViolation(reason) => {
                    TransportFailure::ProtocolViolation {
                        close_code: None,
                        reason,
                    }
                }
                super::qwp_ws::WsMessageError::Error(err) => match err.code() {
                    ErrorCode::SocketError => TransportFailure::Disconnect(err),
                    ErrorCode::AuthError | ErrorCode::ProtocolVersionError => {
                        TransportFailure::Terminal(err)
                    }
                    _ => TransportFailure::Terminal(err),
                },
            })?;
        let WsFrameRead::Message { opcode } = read else {
            return Ok(match read {
                WsFrameRead::Progress => TransportPoll::Progress,
                WsFrameRead::Idle => TransportPoll::Idle,
                WsFrameRead::Message { .. } => unreachable!(),
            });
        };
        if opcode != OPCODE_BINARY {
            self.reader.clear_message();
            return Err(TransportFailure::ProtocolViolation {
                close_code: None,
                reason: "QWP/WebSocket server response was not a binary frame".to_string(),
            });
        }

        let response = if self.qwp_ws.request_durable_ack.is_enabled() {
            decode_durable_transport_response(self.reader.message())
        } else {
            decode_transport_response(self.reader.message())
        };
        self.reader.clear_message();
        let response = response?;
        if let Some(
            TransportResponse::Ack { wire_seq }
            | TransportResponse::DurableOk { wire_seq, .. }
            | TransportResponse::Reject { wire_seq, .. },
        ) = &response
        {
            self.complete_pending_through(*wire_seq);
        }
        Ok(match response {
            Some(response) => TransportPoll::Response(response),
            None => TransportPoll::Progress,
        })
    }

    fn send_durable_ack_keepalive_if_due(
        &mut self,
        durable_ack_pending: bool,
    ) -> Result<bool, TransportFailure> {
        if !durable_ack_pending || !self.qwp_ws.request_durable_ack.is_enabled() {
            return Ok(false);
        }
        let interval = *self.qwp_ws.durable_ack_keepalive_interval;
        if interval.is_zero() {
            return Ok(false);
        }
        if self
            .last_durable_keepalive_ping
            .is_some_and(|sent_at| sent_at.elapsed() < interval)
        {
            return Ok(false);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not send WebSocket durable ACK keepalive PING: transport is disconnected"
            )));
        };
        write_ping_frame(stream, &mut self.send_buf, b"").map_err(|io| {
            TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not send WebSocket durable ACK keepalive PING: {}",
                io
            ))
        })?;
        stream.flush().map_err(|io| {
            TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not flush WebSocket durable ACK keepalive PING: {}",
                io
            ))
        })?;
        self.last_durable_keepalive_ping = Some(Instant::now());
        Ok(true)
    }

    fn send_frame(
        &mut self,
        frame: OutboundFrameView<'_>,
    ) -> Result<TransportSendResult, TransportFailure> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not send WebSocket frame: transport is disconnected"
            )));
        };
        if self.batching {
            let grouped = (|| {
                if self.batch.full_before(frame.payload.len()) {
                    self.batch.flush(stream)?;
                }
                if self.batch.append(frame.payload, rand::random())? {
                    self.batch.flush(stream)?;
                }
                std::io::Result::Ok(())
            })();
            grouped.map_err(|io| {
                TransportFailure::Disconnect(error::fmt!(
                    SocketError,
                    "Could not send WebSocket batch: {}",
                    io
                ))
            })?;
            self.pending_wire_sequences.push(frame.wire_seq);
            return Ok(TransportSendResult::NoResponse);
        }
        write_binary_frame(stream, &mut self.send_buf, frame.payload).map_err(|io| {
            TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not send WebSocket frame: {}",
                io
            ))
        })?;
        stream.flush().map_err(|io| {
            TransportFailure::Disconnect(error::fmt!(
                SocketError,
                "Could not flush WebSocket frame: {}",
                io
            ))
        })?;
        self.pending_wire_sequences.push(frame.wire_seq);
        Ok(TransportSendResult::NoResponse)
    }

    fn disconnect(&mut self) {
        self.disconnect_stream();
    }

    fn restart_connection(&mut self, reason: ReconnectReason) -> Result<(), DriverError> {
        self.reconnect(reason, None)
    }

    fn restart_connection_bounded(
        &mut self,
        reason: ReconnectReason,
        max_budget: Option<Duration>,
    ) -> Result<(), DriverError> {
        self.reconnect(reason, max_budget)
    }

    fn server_max_batch_size(&self) -> usize {
        self.server_max_batch_size.load(Ordering::Acquire)
    }

    fn negotiated_qwp_version(&self) -> u8 {
        self.negotiated_version
    }
}

/// Failure emitting the reconnect symbol-dict catch-up (see
/// [`QwpWsSendCore::emit_dict_catch_up`]).
enum DictCatchUpError {
    /// The transport dropped while sending a catch-up frame; recover by
    /// reconnecting again.
    Transport(TransportFailure),
    /// A single dictionary entry does not fit this server's batch cap, so the
    /// dictionary cannot be re-registered until reconnect/failover.
    EntryTooLarge(CatchUpEntryTooLarge),
    /// A catch-up frame could not be built. Nothing was sent and the queued data
    /// stays persisted.
    FrameBuild(CatchUpFrameBuildError),
}

/// Outcome of [`QwpWsSendCore::drive_catch_up`] that the caller must act on: a
/// transport drop, a paced reconnect for a local retryable failure, or a
/// terminal error.
pub(crate) enum CatchUpDriveError {
    Transport(TransportFailure),
    RetryConnection { error: Error, pace: Duration },
    Terminal(Error),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum DriverError {
    Queue(QueueError),
    Transport(Error),
    Storage(Error),
    SubmitTimedOut { backpressure: Option<QueueError> },
    Terminal,
    Closing,
    UnknownReceipt { fsn: u64 },
}

impl From<QueueError> for DriverError {
    fn from(value: QueueError) -> Self {
        Self::Queue(value)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct QwpServerError {
    pub(crate) status: u8,
    pub(crate) message: String,
    pub(crate) error: Error,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct QwpRejectedFrame {
    pub(crate) fsn: u64,
    pub(crate) wire_seq: u64,
    pub(crate) error: QwpServerError,
}

impl From<codec::PipelinedError> for QwpServerError {
    fn from(value: codec::PipelinedError) -> Self {
        Self {
            status: value.status,
            message: value.message,
            error: value.err,
        }
    }
}

fn server_error_category(status: u8) -> QwpWsErrorCategory {
    match status {
        codec::WS_STATUS_SCHEMA_MISMATCH => QwpWsErrorCategory::SchemaMismatch,
        codec::WS_STATUS_PARSE_ERROR => QwpWsErrorCategory::ParseError,
        codec::WS_STATUS_INTERNAL_ERROR => QwpWsErrorCategory::InternalError,
        codec::WS_STATUS_SECURITY_ERROR => QwpWsErrorCategory::SecurityError,
        codec::WS_STATUS_WRITE_ERROR => QwpWsErrorCategory::WriteError,
        codec::WS_STATUS_NOT_WRITABLE => QwpWsErrorCategory::NotWritable,
        _ => QwpWsErrorCategory::Unknown,
    }
}

fn server_error_policy(status: u8) -> QwpWsErrorPolicy {
    match status {
        codec::WS_STATUS_WRITE_ERROR | codec::WS_STATUS_INTERNAL_ERROR => {
            QwpWsErrorPolicy::Retriable
        }
        codec::WS_STATUS_NOT_WRITABLE => QwpWsErrorPolicy::RetriableOther,
        codec::WS_STATUS_SCHEMA_MISMATCH
        | codec::WS_STATUS_PARSE_ERROR
        | codec::WS_STATUS_SECURITY_ERROR => QwpWsErrorPolicy::Terminal,
        _ => QwpWsErrorPolicy::Retriable,
    }
}

fn reconnect_reason_for_policy(policy: QwpWsErrorPolicy) -> ReconnectReason {
    match policy {
        QwpWsErrorPolicy::Retriable => ReconnectReason::RetryableFailure,
        QwpWsErrorPolicy::RetriableOther => ReconnectReason::NotWritable,
        QwpWsErrorPolicy::Terminal => ReconnectReason::RetryableFailure,
    }
}

fn sender_error_for_qwp_error(
    error: &QwpServerError,
    wire_seq: u64,
    fsn: u64,
    applied_policy: QwpWsErrorPolicy,
) -> QwpWsSenderError {
    sender_error_for_qwp_error_span(error, wire_seq, fsn, fsn, applied_policy)
}

fn sender_error_for_qwp_error_span(
    error: &QwpServerError,
    wire_seq: u64,
    from_fsn: u64,
    to_fsn: u64,
    applied_policy: QwpWsErrorPolicy,
) -> QwpWsSenderError {
    QwpWsSenderError {
        category: server_error_category(error.status),
        applied_policy,
        status: Some(error.status),
        message: (!error.message.is_empty()).then(|| error.message.clone()),
        message_sequence: Some(wire_seq),
        from_fsn,
        to_fsn,
    }
}

fn server_rejection_error(error: Error, sender_error: QwpWsSenderError) -> Error {
    Error::new(ErrorCode::ServerRejection, error.msg().to_string())
        .with_qwp_ws_rejection(sender_error)
}

#[cfg(test)]
fn fake_transport_error(message: &'static str) -> Error {
    Error::new(ErrorCode::SocketError, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DriveOutcome {
    Idle,
    Sent(SentFrame),
    Acked {
        wire_seq: u64,
    },
    Rejected {
        fsn: u64,
        wire_seq: u64,
    },
    Reconnected {
        reason: ReconnectReason,
    },
    ReconnectDelay {
        sleep_for: Duration,
        deadline: Option<Instant>,
    },
    Progress,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DriverEvent {
    Published { fsn: u64 },
    Sent { fsn: u64, wire_seq: u64 },
    CompletedThrough { fsn: u64, wire_seq: u64 },
    Rejected { fsn: u64, wire_seq: u64 },
    Reconnected { reason: ReconnectReason },
    Terminal,
}

fn drive_outcome_stops_tick(outcome: DriveOutcome) -> bool {
    matches!(
        outcome,
        DriveOutcome::Terminal | DriveOutcome::ReconnectDelay { .. }
    )
}

fn driver_backpressure_queue(err: &DriverError) -> Option<QueueError> {
    match err {
        DriverError::Queue(
            err @ (QueueError::FrameCapacityFull { .. }
            | QueueError::ByteCapacityFull { .. }
            | QueueError::StorageSpareNotReady { .. }
            | QueueError::StorageSegmentCapFull { .. }),
        ) => Some(*err),
        _ => None,
    }
}

fn drive_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| deadline <= Instant::now())
}

fn sleep_until_drive_deadline(deadline: Option<Instant>) {
    let sleep_for = match deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            remaining.min(Duration::from_millis(10))
        }
        None => Duration::from_millis(10),
    };
    std::thread::sleep(sleep_for);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconnectReason {
    Disconnect,
    RetryableFailure,
    NotWritable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryOutcome {
    Completed,
    Terminal,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseOutcome {
    Drained,
    Waiting {
        sleep_for: Duration,
        deadline: Option<Instant>,
    },
    Timeout,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseStepOutcome {
    Drained,
    Terminal,
    Waiting {
        sleep_for: Duration,
        deadline: Option<Instant>,
    },
    Progress,
    Idle,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportSendResult {
    NoResponse,
    Response(TransportResponse),
    Failure(TransportFailure),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportFailure {
    Disconnect(Error),
    ServerClose(Error),
    Retryable(Error),
    Terminal(Error),
    ProtocolViolation {
        close_code: Option<u16>,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportPoll {
    Response(TransportResponse),
    Progress,
    Idle,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportResponse {
    Ack {
        wire_seq: u64,
    },
    DurableOk {
        wire_seq: u64,
        table_seq_txns: Vec<TableSeqTxn>,
    },
    DurableAck {
        table_seq_txns: Vec<TableSeqTxn>,
        local: bool,
    },
    Reject {
        wire_seq: u64,
        error: QwpServerError,
    },
}

#[cfg(test)]
pub(crate) type FakeServerResponse = TransportResponse;

#[derive(Debug)]
struct DriverEventRing {
    events: VecDeque<DriverEvent>,
    capacity: usize,
    dropped_total: u64,
}

#[derive(Debug)]
struct SenderErrorLog {
    errors: VecDeque<QwpWsSenderError>,
    pending: Arc<AtomicBool>,
    capacity: usize,
    dropped_total: u64,
    first_seq: u64,
    next_seq: u64,
    poll_next_seq: u64,
    notification_next_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TableSeqTxn {
    pub(crate) table: String,
    pub(crate) seq_txn: i64,
}

#[derive(Debug)]
struct DurableAckTracker {
    table_watermarks: HashMap<String, i64>,
    pending: VecDeque<PendingDurableFrame>,
    trim_on_local: bool,
}

#[derive(Debug)]
enum PendingDurableFrame {
    Ok {
        wire_seq: u64,
        fsn: u64,
        table_seq_txns: Vec<TableSeqTxn>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DurableCompletion {
    wire_seq: u64,
    fsn: u64,
}

impl DurableAckTracker {
    fn new(trim_on_local: bool) -> Self {
        Self {
            table_watermarks: HashMap::new(),
            pending: VecDeque::new(),
            trim_on_local,
        }
    }

    fn reset(&mut self) {
        self.table_watermarks.clear();
        self.pending.clear();
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn enqueue_ok(&mut self, wire_seq: u64, fsn: u64, table_seq_txns: Vec<TableSeqTxn>) {
        self.pending.push_back(PendingDurableFrame::Ok {
            wire_seq,
            fsn,
            table_seq_txns,
        });
    }

    fn apply_ack(&mut self, table_seq_txns: Vec<TableSeqTxn>, local: bool) {
        if local != self.trim_on_local {
            return;
        }
        for entry in table_seq_txns {
            match self.table_watermarks.get_mut(&entry.table) {
                Some(current) if entry.seq_txn > *current => {
                    *current = entry.seq_txn;
                }
                Some(_) => {}
                None => {
                    self.table_watermarks.insert(entry.table, entry.seq_txn);
                }
            }
        }
    }

    fn pending_wire_seq_for_fsn(&self, fsn: u64) -> Option<u64> {
        let front = self.pending.front()?;
        let back = self.pending.back()?;
        if fsn < front.fsn() || fsn > back.fsn() {
            return None;
        }

        // Ordinary OKs arrive in wire order, so pending FSNs form an ordered
        // run. Most servers ACK each frame, making the run contiguous: index
        // that case arithmetically. Cumulative OKs may leave gaps, so fall back
        // to binary search rather than walking every durable-waiting frame.
        let offset = usize::try_from(fsn - front.fsn()).ok()?;
        if let Some(entry) = self.pending.get(offset)
            && entry.fsn() == fsn
        {
            return Some(entry.wire_seq());
        }
        self.pending
            .binary_search_by_key(&fsn, PendingDurableFrame::fsn)
            .ok()
            .and_then(|index| self.pending.get(index))
            .map(PendingDurableFrame::wire_seq)
    }

    fn pop_ready(&mut self) -> Option<DurableCompletion> {
        if !self
            .pending
            .front()
            .is_some_and(|entry| entry.is_covered_by(&self.table_watermarks))
        {
            return None;
        }
        match self.pending.pop_front().unwrap() {
            PendingDurableFrame::Ok { wire_seq, fsn, .. } => {
                Some(DurableCompletion { wire_seq, fsn })
            }
        }
    }
}

impl PendingDurableFrame {
    fn is_covered_by(&self, table_watermarks: &HashMap<String, i64>) -> bool {
        match self {
            PendingDurableFrame::Ok { table_seq_txns, .. } => table_seq_txns.iter().all(|entry| {
                table_watermarks
                    .get(&entry.table)
                    .is_some_and(|watermark| *watermark >= entry.seq_txn)
            }),
        }
    }

    fn fsn(&self) -> u64 {
        match self {
            PendingDurableFrame::Ok { fsn, .. } => *fsn,
        }
    }

    fn wire_seq(&self) -> u64 {
        match self {
            PendingDurableFrame::Ok { wire_seq, .. } => *wire_seq,
        }
    }
}

impl SenderErrorLog {
    fn new(capacity: usize) -> Self {
        Self {
            errors: VecDeque::with_capacity(capacity),
            pending: Arc::new(AtomicBool::new(false)),
            capacity,
            dropped_total: 0,
            first_seq: 0,
            next_seq: 0,
            poll_next_seq: 0,
            notification_next_seq: 0,
        }
    }

    fn push(&mut self, error: QwpWsSenderError) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.capacity == 0 {
            self.dropped_total += 1;
            self.first_seq = self.next_seq;
            self.poll_next_seq = self.poll_next_seq.max(self.first_seq);
            self.notification_next_seq = self.notification_next_seq.max(self.first_seq);
            return;
        }
        self.discard_consumed_prefix();
        if self.errors.len() == self.capacity {
            self.errors.pop_front();
            self.first_seq = self.first_seq.saturating_add(1);
            self.dropped_total += 1;
            self.poll_next_seq = self.poll_next_seq.max(self.first_seq);
            self.notification_next_seq = self.notification_next_seq.max(self.first_seq);
        }
        debug_assert_eq!(self.first_seq + self.errors.len() as u64, seq);
        self.errors.push_back(error);
        self.pending.store(true, Ordering::Release);
    }

    fn poll(&mut self) -> Option<QwpWsSenderError> {
        let (next_seq, error) = self.poll_at(self.poll_next_seq);
        self.poll_next_seq = next_seq;
        self.discard_consumed_prefix();
        error
    }

    fn poll_notification(&mut self) -> Option<QwpWsSenderError> {
        let (next_seq, error) = self.poll_at(self.notification_next_seq);
        self.notification_next_seq = next_seq;
        self.discard_consumed_prefix();
        error
    }

    fn poll_at(&self, mut next_seq: u64) -> (u64, Option<QwpWsSenderError>) {
        next_seq = next_seq.max(self.first_seq);
        if next_seq >= self.next_seq {
            return (next_seq, None);
        }
        let index = (next_seq - self.first_seq) as usize;
        match self.errors.get(index) {
            Some(error) => (next_seq.saturating_add(1), Some(error.clone())),
            None => (self.next_seq, None),
        }
    }

    fn discard_consumed_prefix(&mut self) {
        let keep_from = self.poll_next_seq.min(self.notification_next_seq);
        while self.first_seq < keep_from && !self.errors.is_empty() {
            self.errors.pop_front();
            self.first_seq = self.first_seq.saturating_add(1);
        }
        // Both cursors must consume a record before empty polls can skip the lock.
        self.pending
            .store(!self.errors.is_empty(), Ordering::Release);
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn dropped_total(&self) -> u64 {
        self.dropped_total
    }
}

fn sender_error_overlaps(error: &QwpWsSenderError, from_fsn: u64, to_fsn: u64) -> bool {
    error.from_fsn <= to_fsn && error.to_fsn >= from_fsn
}

impl DriverEventRing {
    fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity),
            capacity,
            dropped_total: 0,
        }
    }

    fn push(&mut self, event: DriverEvent) {
        if self.capacity == 0 {
            self.dropped_total += 1;
            return;
        }
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.dropped_total += 1;
        }
        self.events.push_back(event);
    }

    fn pop(&mut self) -> Option<DriverEvent> {
        self.events.pop_front()
    }

    fn dropped_total(&self) -> u64 {
        self.dropped_total
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FakeOrderedServer {
    send_results: VecDeque<FakeSendResult>,
    poll_responses: VecDeque<TransportResponse>,
    default_send_result: FakeSendResult,
    sent_frames: Vec<SentFrame>,
    sent_payloads: Vec<Vec<u8>>,
    /// Advertised max batch size in bytes (0 = uncapped), used to drive the
    /// reconnect symbol-dict catch-up frame splitting.
    server_max_batch_size: usize,
}

#[cfg(test)]
impl FakeOrderedServer {
    pub(crate) fn no_response() -> Self {
        Self::with_default(FakeSendResult::NoResponse)
    }

    pub(crate) fn ack_each_send() -> Self {
        Self::with_default(FakeSendResult::AckSent)
    }

    pub(crate) fn scripted(send_results: impl IntoIterator<Item = FakeSendResult>) -> Self {
        let mut server = Self::no_response();
        server.send_results.extend(send_results);
        server
    }

    pub(crate) fn push_response(&mut self, response: TransportResponse) {
        self.poll_responses.push_back(response);
    }

    pub(crate) fn sent_frames(&self) -> &[SentFrame] {
        &self.sent_frames
    }

    pub(crate) fn sent_payloads(&self) -> &[Vec<u8>] {
        &self.sent_payloads
    }

    /// Advertise a server batch cap (bytes) so the reconnect catch-up splits its
    /// symbol-dictionary re-registration across multiple frames (or fails when a
    /// single entry cannot fit).
    pub(crate) fn with_batch_cap(mut self, cap: usize) -> Self {
        self.server_max_batch_size = cap;
        self
    }

    fn with_default(default_send_result: FakeSendResult) -> Self {
        Self {
            send_results: VecDeque::new(),
            poll_responses: VecDeque::new(),
            default_send_result,
            sent_frames: Vec::new(),
            sent_payloads: Vec::new(),
            server_max_batch_size: 0,
        }
    }
}

#[cfg(test)]
impl QwpWsCoreTransport for FakeOrderedServer {
    fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
        Ok(self
            .poll_responses
            .pop_front()
            .map_or(TransportPoll::Idle, TransportPoll::Response))
    }

    fn send_frame(
        &mut self,
        frame: OutboundFrameView<'_>,
    ) -> Result<TransportSendResult, TransportFailure> {
        self.sent_payloads.push(frame.payload.to_vec());
        let frame = frame.sent_frame();
        let wire_seq = frame.wire_seq;
        self.sent_frames.push(frame);
        let result = self
            .send_results
            .pop_front()
            .unwrap_or(self.default_send_result);
        Ok(match result {
            FakeSendResult::NoResponse => TransportSendResult::NoResponse,
            FakeSendResult::AckSent => {
                TransportSendResult::Response(TransportResponse::Ack { wire_seq })
            }
            FakeSendResult::AckWire { wire_seq } => {
                TransportSendResult::Response(TransportResponse::Ack { wire_seq })
            }
            FakeSendResult::RejectWire { wire_seq } => {
                TransportSendResult::Response(TransportResponse::Reject {
                    wire_seq,
                    error: QwpServerError {
                        status: codec::WS_STATUS_WRITE_ERROR,
                        message: "fake write error".to_string(),
                        error: Error::new(ErrorCode::ServerFlushError, "fake write error"),
                    },
                })
            }
            FakeSendResult::RejectWireNotWritable { wire_seq } => {
                TransportSendResult::Response(TransportResponse::Reject {
                    wire_seq,
                    error: QwpServerError {
                        status: codec::WS_STATUS_NOT_WRITABLE,
                        message: "replica is read-only".to_string(),
                        error: Error::new(ErrorCode::ServerFlushError, "replica is read-only"),
                    },
                })
            }
            FakeSendResult::Disconnect => TransportSendResult::Failure(
                TransportFailure::Disconnect(fake_transport_error("fake disconnect")),
            ),
            FakeSendResult::RetryableFailure => TransportSendResult::Failure(
                TransportFailure::Retryable(fake_transport_error("fake retryable failure")),
            ),
            FakeSendResult::TerminalFailure => TransportSendResult::Failure(
                TransportFailure::Terminal(fake_transport_error("fake terminal failure")),
            ),
        })
    }

    fn server_max_batch_size(&self) -> usize {
        self.server_max_batch_size
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakeSendResult {
    NoResponse,
    AckSent,
    AckWire {
        wire_seq: u64,
    },
    RejectWire {
        wire_seq: u64,
    },
    /// A read-only / role reject (`WS_STATUS_NOT_WRITABLE`) — e.g. a replica
    /// after an in-place primary→replica switch.
    RejectWireNotWritable {
        wire_seq: u64,
    },
    Disconnect,
    RetryableFailure,
    TerminalFailure,
}

#[cfg(test)]
mod tests {
    use super::super::qwp_ws_publisher::QwpWsReplayEncoder;
    use super::*;
    use crate::ingress::buffer::{QwpWsColumnarBuffer, QwpWsEncodeScratch, SymbolGlobalDict};
    use crate::ingress::rejection_events::RejectionEventSource;
    use crate::ingress::{Buffer, QwpWsErrorCategory, QwpWsErrorPolicy, TimestampNanos};
    use std::sync::atomic::AtomicBool;

    fn terminal_latch_asserting_sink(
        lifecycle: PublicationLifecycle,
    ) -> (Arc<RejectionEventSource>, Arc<AtomicBool>) {
        let callback_ran = Arc::new(AtomicBool::new(false));
        let callback_ran_in_handler = Arc::clone(&callback_ran);
        let sink = RejectionEventSource::inline_for_test(crate::ingress::QwpWsErrorHandler::new(
            move |error| {
                if error.applied_policy == QwpWsErrorPolicy::Terminal {
                    assert_eq!(
                        lifecycle.load(),
                        PublicationState::Terminal,
                        "terminal rejection callback ran before the terminal latch"
                    );
                    callback_ran_in_handler.store(true, Ordering::Release);
                }
            },
        ));
        (Arc::new(sink), callback_ran)
    }

    #[test]
    fn ack_timeout_preserves_generic_provider_failure() {
        let cause = Error::token_unavailable(
            false,
            Some(Duration::from_millis(2500)),
            "identity not assigned",
        )
        .with_provider_failure()
        .reclassified(ErrorCode::SocketError, "reconnect: identity not assigned");
        let error = ack_wait_timeout_error(
            "wait",
            Duration::from_millis(50),
            3,
            Some(1),
            Some(&cause),
            QwpWsProgress::Background,
        );
        assert_eq!(error.code(), ErrorCode::FailoverRetry);
        assert!(error.msg().contains("identity not assigned"));
        assert!(error.msg().contains("Do not re-flush"));
        assert!(error.is_provider_failure());
        let unavailable = error.as_token_unavailable().unwrap();
        assert!(!unavailable.retryable());
        assert_eq!(unavailable.retry_after(), Some(Duration::from_millis(2500)));
        assert!(!unavailable.provider_closed());

        let closed = Error::token_provider_closed("provider closed");
        let error = ack_wait_timeout_error(
            "wait",
            Duration::ZERO,
            3,
            None,
            Some(&closed),
            QwpWsProgress::Background,
        );
        assert!(error.as_token_unavailable().unwrap().provider_closed());
    }

    #[test]
    fn catch_up_offset_maps_replay_acks_and_ignores_catch_up_acks() {
        let mut cursor = SendCursor::new();
        // Simulate a reconnect that rewound to oldest-unresolved FSN 5, then a
        // 3-frame dictionary catch-up sent ahead of the replay frames.
        cursor.fsn_at_zero = Some(5);
        cursor.next_fsn = Some(5);
        cursor.begin_catch_up(3);
        assert_eq!(
            cursor.next_wire_seq, 3,
            "replay resumes past the catch-up frames"
        );

        // Two replay frames follow the catch-up: fsn 5 @ wire 3, fsn 6 @ wire 4.
        cursor
            .commit_sent(SentFrame {
                fsn: 5,
                wire_seq: 3,
                payload_len: 0,
            })
            .unwrap();
        cursor
            .commit_sent(SentFrame {
                fsn: 6,
                wire_seq: 4,
                payload_len: 0,
            })
            .unwrap();

        // Acks for the catch-up frames (wire 0..3) resolve to no real FSN.
        assert_eq!(cursor.ack_fsn_for_wire_seq(0).unwrap(), None);
        assert_eq!(cursor.ack_fsn_for_wire_seq(2).unwrap(), None);
        // Acks for the replay frames map back onto their FSNs.
        assert_eq!(cursor.ack_fsn_for_wire_seq(3).unwrap(), Some((5, 3)));
        assert_eq!(cursor.ack_fsn_for_wire_seq(4).unwrap(), Some((6, 4)));
        // The reject path shares the mapping.
        assert_eq!(cursor.reject_fsn_for_wire_seq(1).unwrap(), None);
        assert_eq!(cursor.reject_fsn_for_wire_seq(4).unwrap(), Some((6, 4)));
    }

    #[test]
    fn no_catch_up_leaves_wire_mapping_unchanged() {
        // catch_up_offset stays 0 (full-dict mode / no reconnect catch-up), so the
        // mapping is the plain fsn_at_zero + wire_seq it always was.
        let mut cursor = SendCursor::new();
        cursor.fsn_at_zero = Some(10);
        cursor.next_fsn = Some(10);
        cursor
            .commit_sent(SentFrame {
                fsn: 10,
                wire_seq: 0,
                payload_len: 0,
            })
            .unwrap();
        cursor
            .commit_sent(SentFrame {
                fsn: 11,
                wire_seq: 1,
                payload_len: 0,
            })
            .unwrap();
        assert_eq!(cursor.ack_fsn_for_wire_seq(0).unwrap(), Some((10, 0)));
        assert_eq!(cursor.ack_fsn_for_wire_seq(1).unwrap(), Some((11, 1)));
    }

    #[test]
    fn hot_final_ack_releases_the_sfa_cursor() {
        let mut queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 128,
            max_bytes: 256,
        })
        .unwrap();
        queue.try_submit(b"frame").unwrap();
        let progress = queue.progress_view();
        let mut core = QwpWsSendCore::new(
            FakeOrderedServer::no_response(),
            ReconnectPolicy::no_backoff(Duration::MAX),
        );
        let outbound = core.next_outbound_sfa_frame(&progress).unwrap().unwrap();
        core.send_cursor.commit_sent(outbound.sent_frame()).unwrap();
        assert!(core.send_cursor.sfa_cursor.is_some());

        let completion = core.finish_ack_response_sfa(&progress, 0).unwrap();

        assert_eq!(completion.outcome, DriveOutcome::Acked { wire_seq: 0 });
        assert!(
            !core
                .send_cursor
                .sfa_cursor
                .as_ref()
                .is_some_and(SfaSendCursor::holds_segment)
        );
        assert_eq!(progress.completed_fsn(), Some(0));
    }

    fn write_frame_varint(out: &mut Vec<u8>, mut value: u64) {
        while value > 0x7F {
            out.push(((value & 0x7F) as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn read_frame_varint(buf: &[u8], mut pos: usize) -> (u64, usize) {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let b = buf[pos];
            pos += 1;
            value |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return (value, pos);
            }
            shift += 7;
        }
    }

    /// A valid QWP frame: 12-byte header (DELTA flag) + `[delta_start][count]` +
    /// `[len][utf8]` symbols + a filler byte standing in for the table block the
    /// dictionary mirror ignores.
    fn make_delta_frame(delta_start: u64, symbols: &[&[u8]]) -> Vec<u8> {
        let mut payload = Vec::new();
        write_frame_varint(&mut payload, delta_start);
        write_frame_varint(&mut payload, symbols.len() as u64);
        for s in symbols {
            write_frame_varint(&mut payload, s.len() as u64);
            payload.extend_from_slice(s);
        }
        payload.push(0xAB); // stand-in for the table block
        let mut frame = Vec::new();
        frame.extend_from_slice(b"QWP1");
        frame.push(1); // version
        frame.push(0x08); // FLAG_DELTA_SYMBOL_DICT
        frame.extend_from_slice(&1u16.to_le_bytes()); // table_count
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    /// Asserts `frame` is a table-less full-dictionary catch-up frame carrying
    /// exactly `expected` symbols starting at id 0.
    fn assert_catch_up_frame(frame: &[u8], expected: &[&[u8]]) {
        assert_eq!(&frame[0..4], b"QWP1", "catch-up frame magic");
        assert_eq!(
            frame[5] & 0x08,
            0x08,
            "catch-up frame carries the delta flag"
        );
        assert_eq!(
            u16::from_le_bytes([frame[6], frame[7]]),
            0,
            "catch-up frame is table-less"
        );
        let (delta_start, p) = read_frame_varint(frame, 12);
        assert_eq!(delta_start, 0, "catch-up re-registers from id 0");
        let (count, mut p) = read_frame_varint(frame, p);
        assert_eq!(count as usize, expected.len(), "catch-up entry count");
        for exp in expected {
            let (len, after) = read_frame_varint(frame, p);
            let end = after + len as usize;
            assert_eq!(&frame[after..end], *exp, "catch-up entry bytes");
            p = end;
        }
        assert_eq!(p, frame.len(), "no trailing bytes after the dictionary");
    }

    #[test]
    fn reconnect_emits_full_dict_catch_up_before_replay() {
        let frame = make_delta_frame(0, &[b"AAPL", b"GOOG"]);

        let mut driver = driver(FakeOrderedServer::no_response());
        driver.send_core.enable_delta_dict(&[], 0);

        // Send the frame: the I/O-thread mirror accumulates AAPL, GOOG.
        driver.try_submit(&frame).unwrap();
        driver.drive_send_once().unwrap();
        assert_eq!(driver.send_core.dict_mirror.count(), 2);
        assert_eq!(driver.send_core.transport.sent_payloads().len(), 1);

        // The frame is unacked (NoResponse), so it stays queued for replay.
        // Simulate a successful reconnect: restart the cursor and arm the catch-up.
        let outcome = driver
            .send_core
            .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect);
        assert!(matches!(outcome, DriveOutcome::Reconnected { .. }));
        assert!(driver.send_core.catch_up_pending);

        // The next send re-registers the whole dictionary, then replays the frame.
        driver.drive_send_once().unwrap();
        assert!(!driver.send_core.catch_up_pending, "catch-up consumed");

        let payloads = driver.send_core.transport.sent_payloads();
        // [0] = original send, [1] = catch-up (table-less full dict), [2] = replay.
        assert_eq!(payloads.len(), 3, "catch-up frame + replay emitted");
        assert_catch_up_frame(&payloads[1], &[b"AAPL", b"GOOG"]);
        assert_eq!(payloads[2], frame, "the original frame replays verbatim");
    }

    #[test]
    fn recovery_seed_emits_catch_up_on_first_connect_before_replay() {
        // Regression: a file-mode slot recovered / orphan-drained with a
        // non-empty persisted dictionary (ids 0,1 = a,b) seeds the mirror, and
        // its queued frames are mid-stream deltas (delta_start > 0). On the
        // FIRST connect to a fresh server -- with NO reconnect -- the whole
        // dictionary must be re-registered via a catch-up frame before the
        // mid-stream frame replays, or the server cannot resolve ids
        // [0, delta_start). The catch-up used to be armed only on reconnect, so
        // this path replayed a delta_start > 0 frame against an empty server
        // dictionary (undecodable / silent corruption).
        let mut driver = driver(FakeOrderedServer::no_response());
        driver.send_core.enable_delta_dict(&[1, b'a', 1, b'b'], 2);
        // Enabling with a non-empty (recovered) seed arms the catch-up up front,
        // without waiting for a reconnect.
        assert!(
            driver.send_core.catch_up_pending,
            "a recovered seed must arm the first-connect catch-up"
        );

        // A queued mid-stream frame: base id 2, introduces id 2 = "c".
        let frame = make_delta_frame(2, &[b"c"]);
        driver.try_submit(&frame).unwrap();
        driver.drive_send_once().unwrap();
        assert!(
            !driver.send_core.catch_up_pending,
            "catch-up consumed on the first send"
        );

        let payloads = driver.send_core.transport.sent_payloads();
        // [0] = catch-up (table-less, re-registers a,b from id 0), [1] = replay.
        assert_eq!(payloads.len(), 2, "catch-up frame precedes the replay");
        assert_catch_up_frame(&payloads[0], &[b"a", b"b"]);
        assert_eq!(payloads[1], frame, "the stored frame replays verbatim");

        let counters = driver.counters();
        assert_eq!(counters.total_frames_sent, 1);
        assert_eq!(
            counters.total_frames_replayed, 0,
            "initial recovery sends are not post-reconnect replays"
        );
    }

    #[test]
    fn replay_totals_use_the_reconnect_time_publication_boundary() {
        let mut driver = driver(FakeOrderedServer::no_response());

        // Frame 0 is sent on the initial connection. Frame 1 is published but
        // still unsent when the reconnect succeeds. Both are inside the
        // reconnect-time publication snapshot, but only their post-reconnect
        // sends count as replay.
        driver.try_submit(b"sent-before-reconnect").unwrap();
        driver.drive_send_once().unwrap();
        driver.try_submit(b"published-before-reconnect").unwrap();

        let counters = driver.counters();
        assert_eq!(counters.total_frames_sent, 1);
        assert_eq!(counters.total_frames_replayed, 0);

        assert_eq!(
            driver
                .send_core
                .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();

        // Frame 2 is published after the reconnect snapshot. Its first send is
        // not replay even though older frames on this connection were.
        driver.try_submit(b"published-after-reconnect").unwrap();
        driver.drive_send_once().unwrap();

        let counters = driver.counters();
        assert_eq!(counters.total_frames_sent, 4);
        assert_eq!(counters.total_frames_replayed, 2);

        // With no ACKs, the next reconnect snapshots all three frames. Sending
        // them again is three more actual replay attempts.
        assert_eq!(
            driver
                .send_core
                .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();

        let counters = driver.counters();
        assert_eq!(counters.total_frames_sent, 7);
        assert_eq!(counters.total_frames_replayed, 5);
    }

    #[test]
    fn torn_dict_guard_rejects_a_conflicting_symbol_redefinition() {
        let mut driver = driver(FakeOrderedServer::no_response());
        // Torn recovery: the side-file recovered only id0 = a, but an earlier queued
        // frame re-registers id1 = b, extending the mirror to [a, b].
        driver.send_core.enable_delta_dict(&[1, b'a'], 1);
        assert!(
            driver
                .send_core
                .dict_mirror
                .accumulate(&make_delta_frame(1, &[b"b"])),
            "folding a small frame cannot fail"
        );
        assert_eq!(driver.send_core.dict_mirror.count(), 2);

        // Re-registering id1 = b (the same symbol) is a benign replay -> allowed.
        let same = make_delta_frame(1, &[b"b"]);
        assert!(driver.send_core.guard_dict_not_torn(&same).is_ok());

        // But a fresh frame redefining id1 = c to a DIFFERENT symbol -- which the
        // append-only foreground only did because it was seeded with the short
        // recovered count -- means the recovered dictionary disagrees with the
        // queue. `accumulate` would drop it (fully overlapping) and keep the stale
        // b, so the reconnect catch-up would mis-register id1; reject it as torn.
        let conflicting = make_delta_frame(1, &[b"c"]);
        let err = driver
            .send_core
            .guard_dict_not_torn(&conflicting)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::StoreResendRequired);
    }

    #[test]
    fn torn_dict_guard_rejects_a_frame_referencing_lost_symbols() {
        let mut driver = driver(FakeOrderedServer::no_response());
        // A recovered dictionary of two symbols (ids 0, 1).
        driver.send_core.enable_delta_dict(&[1, b'a', 1, b'b'], 2);

        // A frame whose base is within the re-registered dictionary is fine...
        let ok = make_delta_frame(2, &[b"c"]);
        assert!(driver.send_core.guard_dict_not_torn(&ok).is_ok());
        // ...but a base beyond it references entries a host crash tore away (and
        // that no surviving earlier frame carries): unrecoverable, so fail loudly.
        let torn = make_delta_frame(5, &[b"z"]);
        let err = driver.send_core.guard_dict_not_torn(&torn).unwrap_err();
        assert_eq!(err.code(), ErrorCode::StoreResendRequired);
        assert!(
            err.msg().contains("dictionary is torn"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn torn_dict_guard_in_full_dict_mode_passes_dense_frames_but_rejects_stray_deltas() {
        // Full-dict (dense) mode: the driver mirror is disabled. A real dense frame
        // always bases at id 0 (it re-ships its whole dictionary), so it passes.
        let driver = driver(FakeOrderedServer::no_response());
        let dense = make_delta_frame(0, &[b"z"]);
        assert!(driver.send_core.guard_dict_not_torn(&dense).is_ok());
        // But a frame basing above 0 with the mirror disabled is a lockstep
        // violation (or a delta slot reopened with delta disabled): no catch-up will
        // register ids [0, base), so it is rejected loudly rather than replayed into
        // a corrupt server dictionary.
        let stray = make_delta_frame(9, &[b"z"]);
        let err = driver.send_core.guard_dict_not_torn(&stray).unwrap_err();
        assert_eq!(err.code(), ErrorCode::StoreResendRequired);
        assert!(
            err.msg()
                .contains("delta symbol-dictionary mode is disabled"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn torn_dict_guard_accepts_a_dense_frame_while_the_mirror_is_enabled() {
        // Mid-connection dense fallback: when a failed side-file rollback forces the
        // foreground to drop delta encoding (`SfaColumnBackend::rollback_frame` /
        // `QwpWsReplayEncoder::rollback_frame` set `delta_dict_enabled = false`), it
        // starts emitting DENSE frames (`delta_start = 0`, re-shipping the whole
        // dictionary from id 0). The driver mirror -- which the foreground cannot
        // reach across the I/O-thread boundary -- stays enabled with the count it
        // reached in delta mode. Such a dense frame re-registers ids [0, K) the mirror
        // already holds as [0, M<=K): the guard must ACCEPT it (the server tolerates
        // the idempotent overlap exactly as it does the reconnect catch-up + replay of
        // already-registered ids), and `accumulate` must fold only the [M, K) suffix
        // so the mirror stays in lockstep. A dense frame that DISAGREES on an
        // already-held id, however, is still the torn case and must be rejected.
        {
            let mut driver = driver(FakeOrderedServer::no_response());
            // The connection sent two symbols in delta mode: mirror = [a, b], count 2.
            driver.send_core.enable_delta_dict(&[1, b'a', 1, b'b'], 2);
            assert_eq!(driver.send_core.dict_mirror.count(), 2);

            // Post-fallback dense frame: re-ships [a, b] and adds c, based at id 0.
            let dense = make_delta_frame(0, &[b"a", b"b", b"c"]);
            assert!(
                driver.send_core.guard_dict_not_torn(&dense).is_ok(),
                "a self-sufficient dense frame re-shipping the mirrored prefix is safe"
            );
            // Accumulating it folds only the new suffix [c]; the mirror stays consistent.
            assert!(
                driver.send_core.dict_mirror.accumulate(&dense),
                "folding a small frame cannot fail"
            );
            assert_eq!(
                driver.send_core.dict_mirror.count(),
                3,
                "accumulate folds only the [M, K) suffix, keeping the mirror in lockstep"
            );
        }

        // A dense frame that redefines an already-held id (id1: b -> X) disagrees with
        // the mirror: the torn-dict guard must still reject it, even at delta_start 0.
        {
            let mut driver = driver(FakeOrderedServer::no_response());
            driver.send_core.enable_delta_dict(&[1, b'a', 1, b'b'], 2);
            let conflicting = make_delta_frame(0, &[b"a", b"X", b"c"]);
            let err = driver
                .send_core
                .guard_dict_not_torn(&conflicting)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::StoreResendRequired);
        }
    }

    #[test]
    fn reconnect_error_is_terminal_treats_store_resend_required_as_terminal() {
        // The torn-dict guard (above) and the corrupt-recovered-dict seed both
        // fail with ErrorCode::StoreResendRequired ("resend from source"). The
        // reconnect / failover classifier must treat that as TERMINAL so the
        // sender's own retry loops (e.g. `reconnect_pick`) stop instead of
        // re-reading the same unrecoverable on-disk state to their deadline --
        // while a transient SocketError stays retryable.
        assert!(
            reconnect_error_is_terminal(&Error::new(
                ErrorCode::StoreResendRequired,
                "the affected data must be resent"
            )),
            "StoreResendRequired must be terminal so the reconnect loop stops"
        );
        assert!(
            !reconnect_error_is_terminal(&Error::new(ErrorCode::SocketError, "connection reset")),
            "a transient SocketError must stay retryable"
        );
    }

    #[test]
    fn reconnect_error_is_terminal_treats_invalid_provider_call_as_terminal() {
        let provider = crate::token_provider::TokenProvider::new(|| {
            Err::<String, _>(Error::new(
                ErrorCode::InvalidApiCall,
                "provider callback contract violated",
            ))
        });
        let error = provider.bearer_header().unwrap_err();
        // Reclassified by `classify_provider_error` so it can be terminal
        // without dragging every other `InvalidApiCall` with it.
        assert_eq!(error.code(), ErrorCode::ConfigError);
        assert!(reconnect_error_is_terminal(&error));
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn foreground_reentry_fails_fast_without_terminalizing_replay() {
        let reentry = crate::oidc::OidcError::reentrant_interaction_required(
            "OIDC authentication cannot be re-entered",
        );
        assert!(reconnect_error_is_foreground_terminal(&reentry));
        assert!(!reconnect_error_is_terminal(&reentry));
        let busy = crate::oidc::OidcError::retryable_interaction_required(
            "another thread is rendering the prompt",
        );
        assert!(!reconnect_error_is_foreground_terminal(&busy));
    }

    #[test]
    fn ack_wait_timeout_names_a_failing_reconnect() {
        // Connected: the server is not advancing the watermark.
        let alive = ack_wait_timeout_error(
            "wait",
            Duration::from_millis(50),
            3,
            Some(1),
            None,
            QwpWsProgress::Background,
        );
        assert_eq!(alive.code(), ErrorCode::FailoverRetry);
        assert!(alive.msg().contains("the connection is alive"), "{alive}");
        assert!(alive.msg().contains("reached FSN 1"), "{alive}");
        assert!(alive.msg().contains("Do not re-flush"), "{alive}");

        // Disconnected: the stall is the reconnect's, and the error says why.
        let cause = Error::new(ErrorCode::SocketError, "could not connect: refused");
        let down = ack_wait_timeout_error(
            "wait",
            Duration::from_millis(50),
            3,
            None,
            Some(&cause),
            QwpWsProgress::Background,
        );
        assert_eq!(down.code(), ErrorCode::FailoverRetry);
        assert!(
            down.msg()
                .contains("reconnecting keeps failing: could not connect: refused"),
            "{down}"
        );
        assert!(down.msg().contains("reached no frame"), "{down}");
        assert!(down.msg().contains("Do not re-flush"), "{down}");
        assert!(!down.msg().contains("the connection is alive"), "{down}");
        assert!(!down.in_doubt());
    }

    #[test]
    fn a_manual_ack_wait_timeout_names_no_background_runner() {
        // A manual-progress sender has no runner: it delivers and reconnects
        // only while its caller drives it, which is what the hint must say.
        let cause = Error::new(ErrorCode::SocketError, "could not connect: refused");
        for reconnect_failure in [None, Some(&cause)] {
            let manual = ack_wait_timeout_error(
                "wait",
                Duration::from_millis(50),
                3,
                None,
                reconnect_failure,
                QwpWsProgress::Manual,
            );
            assert_eq!(manual.code(), ErrorCode::FailoverRetry);
            assert!(!manual.msg().contains("background runner"), "{manual}");
            assert!(!manual.msg().contains("close the pool"), "{manual}");
            assert!(manual.msg().contains("only while it is driven"), "{manual}");
            assert!(manual.msg().contains("close_drain()"), "{manual}");
            assert!(manual.msg().contains("Do not re-flush"), "{manual}");

            let background = ack_wait_timeout_error(
                "wait",
                Duration::from_millis(50),
                3,
                None,
                reconnect_failure,
                QwpWsProgress::Background,
            );
            assert!(
                background.msg().contains("background runner keeps"),
                "{background}"
            );
        }
    }

    #[test]
    fn ack_wait_timeout_carries_no_server_rejection_diagnostic() {
        // The structured rejection marks the error that halted a sender
        // (`line_sender_error_qwpws_get_view`); an ACK-wait timeout is
        // retryable, whatever its cause carried.
        let cause = server_rejection_error(
            Error::new(ErrorCode::ServerFlushError, "write failed"),
            sender_error(0),
        );
        assert!(cause.qwp_ws_rejection().is_some());
        let err = ack_wait_timeout_error(
            "wait",
            Duration::from_millis(50),
            0,
            None,
            Some(&cause),
            QwpWsProgress::Background,
        );
        assert_eq!(err.code(), ErrorCode::FailoverRetry);
        assert!(err.msg().contains("write failed"), "{err}");
        assert!(err.qwp_ws_rejection().is_none());
    }

    #[test]
    fn a_reconnect_budget_spent_before_any_attempt_latches_no_failure() {
        // A manual-progress caller that does not drive the sender for longer
        // than the reconnect budget after a retriable rejection: the budget
        // runs out before the first attempt. Nothing has failed to reconnect,
        // so an ACK wait must not name the rejection that started the
        // reconnect as the reason reconnecting keeps failing.
        let transport = TestTransport::scripted([Ok(TransportSendResult::Response(
            TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            },
        ))])
        .with_restart_results([Err(DriverError::Transport(fake_transport_error(
            "connection refused",
        )))]);
        // Long enough that the fresh budget below cannot lapse between two
        // back-to-back drives on a loaded machine.
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::bounded(
                Duration::from_millis(200),
                Duration::from_millis(1),
                Duration::from_millis(1),
            ),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();
        let deadline = match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { deadline, .. } => deadline.unwrap(),
            other => panic!("expected the paced first attempt, got {other:?}"),
        };
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(5),
        );
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));
        assert_eq!(driver.send_core.transport.restart_attempts, 0);
        assert!(
            driver.store.reconnect_failure().is_none(),
            "{:?}",
            driver.store.reconnect_failure()
        );

        // The fresh budget's first attempt fails, and that is latched.
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
        let failure = driver.store.reconnect_failure().expect("latched");
        assert!(failure.msg().contains("connection refused"), "{failure}");
        assert!(failure.qwp_ws_rejection().is_none());
    }

    #[test]
    fn reconnect_zero_max_duration_allows_one_unclamped_attempt_per_cycle_without_spinning() {
        let policy = ReconnectPolicy::bounded(
            Duration::ZERO,
            Duration::from_millis(25),
            Duration::from_millis(200),
        );
        let mut state = QwpWsReconnectState::new(
            policy,
            "QWP/WebSocket reconnect",
            ReconnectReason::Disconnect,
            fake_transport_error("initial disconnect"),
        );
        assert!(state.deadline().is_none());
        assert_eq!(state.remaining_budget(), Ok(None));

        let transport = TestTransport::scripted([]).with_restart_results([
            Err(DriverError::Transport(fake_transport_error(
                "primary unreachable",
            ))),
            Ok(()),
        ]);
        let mut core = QwpWsSendCore::new(transport, policy);

        // Attempt 1 runs unclamped (max_budget = None) and exhausts the single-attempt cycle.
        let step1 = core.reconnect_once(&mut state).unwrap();
        let err1 = match step1 {
            QwpWsReconnectStep::BudgetExhausted(err) => err,
            other => {
                panic!("expected BudgetExhausted after single zero-budget attempt, got {other:?}")
            }
        };
        assert_eq!(state.attempts(), 1);
        assert_eq!(core.transport.restart_attempts, 1);
        assert_eq!(core.transport.restart_budgets, vec![None]);
        assert!(err1.msg().contains("primary unreachable"), "{err1}");
        assert_eq!(state.remaining_budget(), Err(()));

        // Re-invoking reconnect_once on the already-exhausted state must not dial again.
        let step_repeat = core.reconnect_once(&mut state).unwrap();
        assert!(matches!(
            step_repeat,
            QwpWsReconnectStep::BudgetExhausted(_)
        ));
        assert_eq!(core.transport.restart_attempts, 1);

        // A fresh cycle gets deadline = None (preserving backoff sleeps) and one unclamped dial.
        let mut next = state.next_after_retryable_terminal(err1);
        assert!(next.deadline().is_none());
        assert_eq!(next.remaining_budget(), Ok(None));
        let step2 = core.reconnect_once(&mut next).unwrap();
        assert!(matches!(
            step2,
            QwpWsReconnectStep::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        ));
        assert_eq!(core.transport.restart_attempts, 2);
        assert_eq!(core.transport.restart_budgets, vec![None, None]);

        // Full driver drive_once loop under zero max_duration must sleep initial_backoff with
        // deadline = None between failed cycles instead of busy-spinning, then reconnect.
        let driver_transport = TestTransport::scripted([
            Err(TransportFailure::Retryable(fake_transport_error(
                "socket drop",
            ))),
            Ok(TransportSendResult::Response(TransportResponse::Ack {
                wire_seq: 0,
            })),
        ])
        .with_restart_results([
            Err(DriverError::Transport(fake_transport_error(
                "primary still down",
            ))),
            Ok(()),
        ]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            driver_transport,
            policy,
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay {
                sleep_for,
                deadline,
            } => {
                assert_eq!(sleep_for, Duration::from_millis(25));
                assert!(deadline.is_none());
            }
            other => panic!(
                "expected ReconnectDelay with positive backoff and no deadline, got {other:?}"
            ),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
        assert_eq!(driver.send_core.transport.restart_budgets, vec![None]);
        let failure = driver.store.reconnect_failure().expect("latched failure");
        assert!(failure.msg().contains("primary still down"), "{failure}");

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected { .. }
        ));
        assert_eq!(driver.send_core.transport.restart_attempts, 2);
        assert_eq!(driver.send_core.transport.restart_budgets, vec![None, None]);
    }

    #[test]
    fn reconnect_positive_expired_deadline_stops_before_dialing() {
        let policy = ReconnectPolicy::bounded(
            Duration::from_secs(5),
            Duration::from_millis(5),
            Duration::from_millis(50),
        );
        let mut state = QwpWsReconnectState::new(
            policy,
            "QWP/WebSocket reconnect",
            ReconnectReason::Disconnect,
            fake_transport_error("initial disconnect"),
        );
        assert!(
            state.deadline().is_some(),
            "positive max_duration sets deadline"
        );
        assert!(matches!(
            state.remaining_budget(),
            Ok(Some(rem)) if !rem.is_zero() && rem <= Duration::from_secs(5)
        ));

        // Expire the positive deadline directly without relying on wall-clock sleeps.
        state.deadline = Some(
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap_or_else(Instant::now),
        );
        assert_eq!(state.remaining_budget(), Err(()));

        let transport = TestTransport::scripted([]).with_restart_results([Ok(())]);
        let mut core = QwpWsSendCore::new(transport, policy);
        let step = core.reconnect_once(&mut state).unwrap();
        assert!(matches!(step, QwpWsReconnectStep::BudgetExhausted(_)));
        assert_eq!(state.attempts(), 0);
        assert_eq!(core.transport.restart_attempts, 0);
        assert!(core.transport.restart_budgets.is_empty());
    }

    #[test]
    fn reconnect_retries_provider_failures_but_terminalizes_server_auth_rejection() {
        let provider = crate::token_provider::TokenProvider::new(|| {
            Err::<String, _>(Error::new(ErrorCode::ConfigError, "refresh unavailable"))
        });
        let provider_error = provider.bearer_header().unwrap_err();
        assert_eq!(provider_error.code(), ErrorCode::SocketError);
        assert!(
            !reconnect_error_is_terminal(&provider_error),
            "a callback can recover on its next invocation, so its failure must not poison SFA data"
        );

        let server_rejection = Error::new(ErrorCode::AuthError, "server rejected Bearer token");
        assert!(
            reconnect_error_is_terminal(&server_rejection),
            "a completed handshake authentication rejection remains terminal"
        );
    }

    #[test]
    fn an_invalid_provider_token_ends_only_a_connect_the_caller_waits_for() {
        for token in ["", "   ", "tok\n", "t\u{e9}"] {
            let error = crate::token_provider::TokenProvider::new(move || {
                Ok::<_, Error>(token.to_string())
            })
            .bearer_header()
            .unwrap_err();
            // Unclassified, like a provider error: a waited-for connect ends (D8).
            assert!(reconnect_error_is_foreground_terminal(&error), "{token:?}");
            // Background reconnects keep retrying: queued SFA frames stay replayable.
            assert!(!reconnect_error_is_terminal(&error), "{token:?}");
            assert!(
                !reconnect_error_is_terminal_when_established(&error),
                "{token:?}"
            );
        }
    }

    #[test]
    fn an_upgrade_rejection_is_terminal_only_during_initialization() {
        for status in [401, 403] {
            let rejection = upgrade_rejection(status);
            assert!(reconnect_error_is_terminal(&rejection), "{status}");
            assert!(
                reconnect_error_is_foreground_terminal(&rejection),
                "{status}"
            );
            assert!(
                !reconnect_error_is_terminal_when_established(&rejection),
                "D1: an established connection retries a {status}"
            );
        }
        // A closed provider never supplies a token again: terminal in every
        // phase, although it also reports AuthError.
        let closed = Error::token_provider_closed("token provider p is closed");
        assert!(reconnect_error_is_terminal(&closed));
        assert!(reconnect_error_is_terminal_when_established(&closed));
        // Every other terminal error stays terminal once established.
        for code in [
            ErrorCode::ConfigError,
            ErrorCode::ProtocolVersionError,
            ErrorCode::StoreResendRequired,
            ErrorCode::SymbolDictFull,
        ] {
            let err = Error::new(code, "terminal");
            assert!(
                reconnect_error_is_terminal_when_established(&err),
                "{code:?}"
            );
        }
    }

    fn upgrade_rejection(status: u16) -> Error {
        Error::new(
            ErrorCode::AuthError,
            format!("WebSocket upgrade authentication failed: HTTP status {status}"),
        )
        .with_ws_http_status(status)
    }

    fn disconnect_then_restarts(
        restarts: impl IntoIterator<Item = Result<(), DriverError>>,
    ) -> QwpWsCoreTestHarness<SfaFrameQueue, TestTransport> {
        let transport = TestTransport::scripted([
            Ok(TransportSendResult::Failure(TransportFailure::Disconnect(
                fake_transport_error("disconnect"),
            ))),
            Ok(TransportSendResult::Response(TransportResponse::Ack {
                wire_seq: 0,
            })),
            Ok(TransportSendResult::Failure(TransportFailure::Disconnect(
                fake_transport_error("disconnect again"),
            ))),
        ])
        .with_restart_results(restarts);
        QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::no_backoff(Duration::from_secs(60)),
            DurableAckTiers::Off,
        )
    }

    fn rejected_restarts(count: usize, status: u16) -> Vec<Result<(), DriverError>> {
        (0..count)
            .map(|_| Err(DriverError::Transport(upgrade_rejection(status))))
            .collect()
    }

    #[test]
    fn an_established_connection_rides_out_upgrade_rejections() {
        // D1: a 401 or 403 on the reconnect of an established connection is
        // retried, and the queued frame replays once the server accepts the
        // credential again.
        let mut driver = disconnect_then_restarts([
            Err(DriverError::Transport(upgrade_rejection(401))),
            Err(DriverError::Transport(upgrade_rejection(403))),
            Err(DriverError::Transport(upgrade_rejection(401))),
            Ok(()),
        ]);
        let receipt = driver.try_submit(b"payload").unwrap();
        for _ in 0..3 {
            assert!(matches!(
                driver.drive_once().unwrap(),
                DriveOutcome::ReconnectDelay { .. }
            ));
            let failure = driver.store.reconnect_failure().expect("latched");
            assert_eq!(failure.code(), ErrorCode::AuthError);
        }
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect,
            }
        );
        assert!(driver.store.reconnect_failure().is_none());
        assert_eq!(driver.terminal_error(), None);
        assert_eq!(driver.send_core.transport.restart_attempts, 4);
        assert!(driver.receipt_status(receipt).is_pending());
    }

    #[test]
    fn an_established_connection_rides_out_rejections_past_its_reconnect_budget() {
        // D1 must outlast `reconnect_max_duration`, not just one budget: an
        // identity-provider outage can last longer. When the budget runs out,
        // its error keeps the rejection's HTTP status, which is what lets the
        // expiry start a fresh budget instead of ending the sender with an
        // AuthError.
        for status in [401, 403] {
            let budget_error = retry_budget_exhausted_error(
                "QWP/WebSocket reconnect",
                3,
                Instant::now(),
                Some(upgrade_rejection(status)),
            );
            assert_eq!(budget_error.code(), ErrorCode::AuthError);
            assert_eq!(budget_error.ws_http_status(), Some(status));
            assert!(
                !reconnect_error_is_terminal_when_established(&budget_error),
                "{status}: {budget_error}"
            );

            let transport = TestTransport::scripted([
                Ok(TransportSendResult::Failure(TransportFailure::Disconnect(
                    fake_transport_error("disconnect"),
                ))),
                Ok(TransportSendResult::Response(TransportResponse::Ack {
                    wire_seq: 0,
                })),
            ])
            .with_restart_results(rejected_restarts(1_000, status));
            let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
                memory_queue(options(8, 1024)),
                transport,
                ReconnectPolicy::bounded(
                    Duration::from_millis(10),
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                ),
                DurableAckTiers::Off,
            );
            let receipt = driver.try_submit(b"payload").unwrap();

            // Each budget reports its own deadline: ride out three expiries.
            let started = Instant::now();
            let mut budgets = 0;
            let mut current = None;
            while budgets < 4 {
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "{status}: stuck in reconnect budget {budgets}"
                );
                match driver.drive_once().unwrap() {
                    DriveOutcome::ReconnectDelay { deadline, .. } => {
                        if current != Some(deadline) {
                            current = Some(deadline);
                            budgets += 1;
                        }
                    }
                    other => panic!(
                        "{status}: {other:?} in reconnect budget {budgets}: {:?}",
                        driver.terminal_error()
                    ),
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(driver.terminal_error(), None, "{status}");
            assert!(driver.receipt_status(receipt).is_pending(), "{status}");

            // The server accepts the credential again: the frame replays.
            driver.send_core.transport.restart_results.clear();
            let mut drives = 0;
            while driver.receipt_status(receipt).is_pending() {
                assert!(drives < 16, "{status}: the frame was not replayed");
                driver.drive_once().unwrap();
                drives += 1;
            }
            assert_eq!(
                driver.receipt_status(receipt),
                QwpReceiptStatus::Completed { fsn: 0 },
                "{status}"
            );
            assert_eq!(driver.terminal_error(), None, "{status}");
        }
    }

    #[test]
    fn an_orphan_retires_a_rotating_credential_after_its_ride_out() {
        let mut driver = disconnect_then_restarts(rejected_restarts(6, 401));
        driver
            .send_core
            .set_orphan_auth_ride_out(OrphanAuthRideOut::new("slot", true, Duration::ZERO));
        let receipt = driver.try_submit(b"payload").unwrap();
        for _ in 0..5 {
            assert!(matches!(
                driver.drive_once().unwrap(),
                DriveOutcome::ReconnectDelay { .. }
            ));
        }
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        let err = driver.terminal_error().expect("terminal");
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert!(err.msg().contains("refused the upgrade 6 times"), "{err}");
        assert_eq!(driver.send_core.transport.restart_attempts, 6);
        // The frame is not acknowledged; the slot keeps it.
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
    }

    #[test]
    fn an_orphan_retires_a_static_credential_at_the_first_rejection() {
        let mut driver = disconnect_then_restarts(rejected_restarts(6, 403));
        driver
            .send_core
            .set_orphan_auth_ride_out(OrphanAuthRideOut::new(
                "slot",
                false,
                Duration::from_secs(60),
            ));
        driver.try_submit(b"payload").unwrap();
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        let err = driver.terminal_error().expect("terminal");
        assert!(err.msg().contains("HTTP status 403"), "{err}");
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
    }

    #[test]
    fn acknowledged_data_ends_an_orphan_rejection_episode() {
        // Five rejections, a reconnect that delivers the frame, then a new
        // outage: the count starts over, so it takes six fresh rejections
        // to retire the slot.
        let mut restarts = rejected_restarts(5, 401);
        restarts.push(Ok(()));
        restarts.extend(rejected_restarts(6, 401));
        let mut driver = disconnect_then_restarts(restarts);
        driver
            .send_core
            .set_orphan_auth_ride_out(OrphanAuthRideOut::new("slot", true, Duration::ZERO));
        let first = driver.try_submit(b"first").unwrap();
        for _ in 0..5 {
            assert!(matches!(
                driver.drive_once().unwrap(),
                DriveOutcome::ReconnectDelay { .. }
            ));
        }
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected { .. }
        ));
        let mut drives = 0;
        while driver.receipt_status(first).is_pending() {
            driver.drive_once().unwrap();
            drives += 1;
            assert!(drives < 8, "the replayed frame was not acknowledged");
        }
        driver.try_submit(b"second").unwrap();
        for _ in 0..5 {
            assert!(matches!(
                driver.drive_once().unwrap(),
                DriveOutcome::ReconnectDelay { .. }
            ));
        }
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(driver.send_core.transport.restart_attempts, 12);
    }

    #[test]
    fn reconnect_catch_up_splits_across_frames_when_server_caps_batch() {
        // Five recovered symbols and a server batch cap too small for a one-frame
        // re-registration: the driver must split the catch-up across multiple
        // table-less frames (each within the cap), contiguous and gap-free, before
        // the queued replay frame. Exercises emit -> multiple send_frame ->
        // begin_catch_up(n>1) end-to-end (the split is unit-tested in SentDictMirror;
        // this drives it through the send core).
        let syms: Vec<Vec<u8>> = (0..5).map(|i| format!("sy{i:02}").into_bytes()).collect();
        let mut seed = Vec::new();
        for s in &syms {
            write_frame_varint(&mut seed, s.len() as u64);
            seed.extend_from_slice(s);
        }
        // Each entry is 5 bytes ([len=4]+4); budget = cap-12-16 = 12 fits two per
        // frame, so 5 symbols span 3 frames.
        let cap = 12 + 16 + 12;
        let mut driver = driver(FakeOrderedServer::no_response().with_batch_cap(cap));
        driver.send_core.enable_delta_dict(&seed, syms.len() as u32);
        assert!(driver.send_core.catch_up_pending);

        let replay = make_delta_frame(5, &[b"new"]);
        driver.try_submit(&replay).unwrap();
        driver.drive_send_once().unwrap();
        assert!(!driver.send_core.catch_up_pending, "catch-up consumed");

        let payloads = driver.send_core.transport.sent_payloads();
        assert!(
            payloads.len() > 2,
            "expected a multi-frame catch-up split + replay, got {}",
            payloads.len()
        );
        let (catch_up, replay_sent) = payloads.split_at(payloads.len() - 1);
        assert!(catch_up.len() >= 2, "catch-up must span multiple frames");

        // Every catch-up frame is within the cap, table-less, delta-flagged, and
        // together they re-register all five symbols contiguously from id 0.
        let mut expected_start = 0u64;
        let mut reassembled: Vec<Vec<u8>> = Vec::new();
        for f in catch_up {
            assert!(
                f.len() <= cap,
                "catch-up frame ({}) exceeds cap {}",
                f.len(),
                cap
            );
            assert_eq!(&f[0..4], b"QWP1");
            assert_eq!(f[5] & 0x08, 0x08, "catch-up carries the delta flag");
            assert_eq!(
                u16::from_le_bytes([f[6], f[7]]),
                0,
                "catch-up is table-less"
            );
            let (start, p) = read_frame_varint(f, 12);
            assert_eq!(start, expected_start, "catch-up ranges are contiguous");
            let (count, mut p) = read_frame_varint(f, p);
            for _ in 0..count {
                let (len, after) = read_frame_varint(f, p);
                reassembled.push(f[after..after + len as usize].to_vec());
                p = after + len as usize;
            }
            expected_start += count;
        }
        assert_eq!(
            reassembled, syms,
            "catch-up re-registers every symbol gap-free"
        );
        assert_eq!(
            replay_sent[0], replay,
            "the queued frame replays verbatim after the catch-up"
        );
    }

    #[test]
    fn catch_up_entry_exceeding_batch_cap_reconnects_without_terminalizing() {
        // A single recovered symbol larger than this endpoint's batch cap cannot
        // be re-registered here. Preserve the queue and reconnect so endpoint
        // failover can select a peer with a larger cap.
        let big = vec![b'x'; 64];
        let mut seed = Vec::new();
        write_frame_varint(&mut seed, big.len() as u64);
        seed.extend_from_slice(&big);
        let mut driver = driver(FakeOrderedServer::no_response().with_batch_cap(20));
        driver.send_core.enable_delta_dict(&seed, 1);
        assert!(driver.send_core.catch_up_pending);

        let outcome = driver.drive_send_once().unwrap();
        assert!(matches!(
            outcome,
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        ));
        assert!(!driver.store.is_terminal());
        assert!(
            driver.send_core.catch_up_pending,
            "successful reconnect must re-arm catch-up"
        );
        assert!(
            driver.send_core.transport.sent_payloads().is_empty(),
            "oversized catch-up entry must not be sent"
        );
        assert_eq!(driver.send_core.catch_up_retry_strikes, 1);

        // Model failover to an uncapped endpoint. The same intact dictionary is
        // retried, emitted, and clears the retry streak.
        driver.send_core.transport.server_max_batch_size = 0;
        driver.drive_send_once().unwrap();
        assert_eq!(driver.send_core.transport.sent_payloads().len(), 1);
        assert_eq!(driver.send_core.catch_up_retry_strikes, 0);
    }

    #[test]
    fn drive_marks_terminal_when_a_stored_frame_outruns_the_recovered_dictionary() {
        // A recovered dictionary of two symbols, but a stored frame bases at id 5
        // (a host crash tore away ids [2, 5)). The guard, wired into the send loop,
        // must mark the sender terminal rather than replay an unresolvable frame --
        // covering the guard end-to-end, not just the predicate.
        let mut driver = driver(FakeOrderedServer::no_response());
        driver.send_core.enable_delta_dict(&[1, b'a', 1, b'b'], 2);
        let torn = make_delta_frame(5, &[b"z"]);
        driver.try_submit(&torn).unwrap();

        let outcome = driver.drive_send_once().unwrap();
        assert!(matches!(outcome, DriveOutcome::Terminal));
        let err = driver
            .store
            .terminal_error()
            .expect("terminal error recorded");
        assert!(
            err.msg().contains("dictionary is torn"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn presend_reject_of_the_catch_up_escalates_to_terminal_not_an_infinite_loop() {
        // A Retriable reject that maps to no FSN -- the table-less symbol-dictionary
        // catch-up frame a reconnect emits carries no FSN, so its reject lands in
        // `record_presend_reject`. That path must be bounded by the poison ceiling
        // like a real-frame reject: a server that accepts the connection but keeps
        // rejecting the catch-up would otherwise reconnect-loop forever, masking a
        // permanent failure as a hang. It must escalate to a loud terminal after
        // max_frame_rejections so the caller learns the queued data needs
        // resending. (Role/NOT_WRITABLE catch-up rejects are strike-exempt and
        // never terminal; only Retriable statuses walk this ceiling. The catch-up
        // wire-seq -> None mapping is covered by
        // `catch_up_offset_maps_replay_acks_and_ignores_catch_up_acks`.)
        let mut driver = driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"queued-frame").unwrap();
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 },
            "the queued frame the catch-up exists to unblock",
        );

        // The first rejections still failover (a transient / role reject may
        // resolve on another endpoint), so they do not terminate...
        for _ in 0..DEFAULT_MAX_FRAME_REJECTIONS - 1 {
            let outcome = driver
                .send_core
                .record_presend_reject(
                    &mut driver.store,
                    0,
                    write_error("replica rejects writes"),
                    QwpWsErrorPolicy::Retriable,
                    true,
                )
                .unwrap();
            assert_ne!(outcome, DriveOutcome::Terminal, "must not terminate early");
        }
        // ...but with no ACK progress in between, the next one escalates.
        let outcome = driver
            .send_core
            .record_presend_reject(
                &mut driver.store,
                0,
                write_error("replica rejects writes"),
                QwpWsErrorPolicy::Retriable,
                true,
            )
            .unwrap();
        assert_eq!(
            outcome,
            DriveOutcome::Terminal,
            "a persistently-rejected catch-up must escalate, not loop forever",
        );

        // The queued data is surfaced as terminal (resend required) -- recoverable
        // and reported, not silently retried into oblivion.
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        let terminal = driver
            .store
            .terminal_error()
            .expect("terminal error recorded");
        assert!(
            terminal.msg().contains("catch-up"),
            "terminal error names the catch-up cause: {}",
            terminal.msg(),
        );
    }
    use std::collections::VecDeque;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::fs::File;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::io::{Read, Write};
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::net::TcpListener;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::sync::mpsc;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::thread;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use std::time::Duration;

    #[cfg(feature = "sync-sender-qwp-ws")]
    use rustls::{ServerConfig, StreamOwned, server::ServerConnection};
    #[cfg(feature = "sync-sender-qwp-ws")]
    use rustls_pki_types::pem::PemObject;
    #[cfg(feature = "sync-sender-qwp-ws")]
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    #[derive(Debug)]
    struct DelayedPollAckServer {
        polls_before_ack: usize,
        ack_sent: bool,
        sent_frames: Vec<SentFrame>,
    }

    impl DelayedPollAckServer {
        fn new(polls_before_ack: usize) -> Self {
            Self {
                polls_before_ack,
                ack_sent: false,
                sent_frames: Vec::new(),
            }
        }
    }

    impl QwpWsCoreTransport for DelayedPollAckServer {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            if self.sent_frames.is_empty() || self.ack_sent {
                return Ok(TransportPoll::Idle);
            }
            if self.polls_before_ack > 0 {
                self.polls_before_ack -= 1;
                return Ok(TransportPoll::Idle);
            }
            self.ack_sent = true;
            Ok(TransportPoll::Response(TransportResponse::Ack {
                wire_seq: self.sent_frames[0].wire_seq,
            }))
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            self.sent_frames.push(frame.sent_frame());
            Ok(TransportSendResult::NoResponse)
        }
    }

    fn options(_max_frames: usize, max_bytes: usize) -> SfaMemoryQueueOptions {
        SfaMemoryQueueOptions {
            segment_size_bytes: 256,
            max_bytes,
        }
    }

    fn memory_queue(options: SfaMemoryQueueOptions) -> SfaFrameQueue {
        SfaFrameQueue::open_memory(options).unwrap()
    }

    type FakeDriver = QwpWsCoreTestHarness<SfaFrameQueue, FakeOrderedServer>;

    fn driver(server: FakeOrderedServer) -> FakeDriver {
        QwpWsCoreTestHarness::new(options(8, 1024), server).unwrap()
    }

    #[derive(Debug)]
    enum PublishTestError {
        Encode(crate::Error),
        Driver(DriverError),
    }

    impl From<DriverError> for PublishTestError {
        fn from(value: DriverError) -> Self {
            Self::Driver(value)
        }
    }

    fn publish_qwp<Q, T>(
        driver: &mut QwpWsCoreTestHarness<Q, T>,
        encoder: &mut QwpWsReplayEncoder,
        buffer: &QwpWsColumnarBuffer,
    ) -> Result<QwpReceipt, PublishTestError>
    where
        Q: PublicationLog,
        T: QwpWsCoreTransport,
    {
        let payload = encoder.encode(buffer).map_err(PublishTestError::Encode)?;
        Ok(driver.try_submit(payload)?)
    }

    fn wait_for_delivery<Q, T>(
        driver: &mut QwpWsCoreTestHarness<Q, T>,
        receipt: QwpReceipt,
        timeout: Duration,
    ) -> Result<DeliveryOutcome, DriverError>
    where
        Q: PublicationLog,
        T: QwpWsCoreTransport,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(outcome) = driver.delivery_status(receipt)? {
                return Ok(outcome);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(DeliveryOutcome::Timeout);
            }
            if driver.drive_once()? == DriveOutcome::Idle {
                std::thread::sleep(remaining.min(Duration::from_micros(100)));
            }
        }
    }

    fn durable_driver(server: FakeOrderedServer) -> FakeDriver {
        QwpWsCoreTestHarness::from_queue_with_durable_ack(memory_queue(options(8, 1024)), server)
    }

    fn durable_driver_with_options(
        options: SfaMemoryQueueOptions,
        server: FakeOrderedServer,
    ) -> FakeDriver {
        QwpWsCoreTestHarness::from_queue_with_durable_ack(memory_queue(options), server)
    }

    fn driver_with_event_capacity(server: FakeOrderedServer, event_capacity: usize) -> FakeDriver {
        QwpWsCoreTestHarness::from_queue_with_event_capacity(
            memory_queue(options(8, 1024)),
            server,
            event_capacity,
        )
    }

    fn sender_error(fsn: u64) -> QwpWsSenderError {
        QwpWsSenderError {
            category: QwpWsErrorCategory::WriteError,
            applied_policy: QwpWsErrorPolicy::Retriable,
            status: Some(codec::WS_STATUS_WRITE_ERROR),
            message: Some(format!("error {fsn}")),
            message_sequence: Some(fsn),
            from_fsn: fsn,
            to_fsn: fsn,
        }
    }

    const QWP_WS_COLUMNAR_BENCH_BATCH_SIZE: usize = 1000;

    fn qwp_ws_columnar_bench_rows() -> usize {
        std::env::var("QWP_WS_COLUMNAR_BENCH_ROWS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|rows| *rows > 0)
            .unwrap_or(20_000_000)
    }

    fn fill_qwp_ws_columnar_benchmark_batch(buffer: &mut Buffer, batch_idx: usize, rows: usize) {
        let symbols = [
            "SYM000", "SYM001", "SYM002", "SYM003", "SYM004", "SYM005", "SYM006", "SYM007",
        ];
        let venues = ["ldn", "nyc", "ams", "fra", "sin", "hkg", "tyo", "sfo"];
        for row_idx in 0..rows {
            let seq = (batch_idx * QWP_WS_COLUMNAR_BENCH_BATCH_SIZE + row_idx) as i64;
            buffer
                .table("trades")
                .unwrap()
                .symbol("sym", symbols[row_idx & 7])
                .unwrap()
                .column_i64("qty", seq)
                .unwrap()
                .column_f64("px", 100.0 + (seq & 1023) as f64)
                .unwrap()
                .column_str("venue", venues[row_idx & 7])
                .unwrap()
                .column_ts("event_ts", TimestampNanos::new(seq))
                .unwrap()
                .at(TimestampNanos::new(seq))
                .unwrap();
        }
    }

    fn qwp_buffer(sym: &str, qty: i64, ts: i64) -> Buffer {
        let mut buffer = Buffer::qwp_ws_with_max_name_len(127);
        buffer
            .table("trades")
            .unwrap()
            .symbol("sym", sym)
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .column_f64("px", 100.0 + qty as f64)
            .unwrap()
            .at(TimestampNanos::new(ts))
            .unwrap();
        buffer
    }

    fn replay_payload(buffer: &Buffer) -> Vec<u8> {
        let mut scratch = QwpWsEncodeScratch::new();
        let mut global_dict = SymbolGlobalDict::new();
        buffer
            .as_qwp_ws()
            .unwrap()
            .encode_ws_replay_message(&mut scratch, &mut global_dict, 1)
            .unwrap();
        scratch.message
    }

    fn qwp_error_payload(status: u8, sequence: u64, message: &str) -> Vec<u8> {
        let msg = message.as_bytes();
        let mut payload = Vec::with_capacity(11 + msg.len());
        payload.push(status);
        payload.extend_from_slice(&sequence.to_le_bytes());
        payload.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        payload.extend_from_slice(msg);
        payload
    }

    fn qwp_durable_ack_payload(entries: &[(&str, i64)]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(codec::WS_STATUS_DURABLE_ACK);
        append_table_seq_txns(&mut payload, entries);
        payload
    }

    fn qwp_ok_payload_with_table_entries(sequence: u64, entries: &[(&str, i64)]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(codec::WS_STATUS_OK);
        payload.extend_from_slice(&sequence.to_le_bytes());
        append_table_seq_txns(&mut payload, entries);
        payload
    }

    fn append_table_seq_txns(payload: &mut Vec<u8>, entries: &[(&str, i64)]) {
        payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (table, seq_txn) in entries {
            payload.extend_from_slice(&(table.len() as u16).to_le_bytes());
            payload.extend_from_slice(table.as_bytes());
            payload.extend_from_slice(&seq_txn.to_le_bytes());
        }
    }

    fn table_seq_txns(entries: &[(&str, i64)]) -> Vec<TableSeqTxn> {
        entries
            .iter()
            .map(|(table, seq_txn)| TableSeqTxn {
                table: (*table).to_string(),
                seq_txn: *seq_txn,
            })
            .collect()
    }

    fn schema_mismatch_error(message: &str) -> QwpServerError {
        QwpServerError {
            status: codec::WS_STATUS_SCHEMA_MISMATCH,
            message: message.to_string(),
            error: Error::new(ErrorCode::InvalidApiCall, message),
        }
    }

    fn write_error(message: &str) -> QwpServerError {
        QwpServerError {
            status: codec::WS_STATUS_WRITE_ERROR,
            message: message.to_string(),
            error: Error::new(ErrorCode::ServerFlushError, message),
        }
    }

    fn not_writable_error(message: &str) -> QwpServerError {
        QwpServerError {
            status: codec::WS_STATUS_NOT_WRITABLE,
            message: message.to_string(),
            error: Error::new(ErrorCode::ServerFlushError, message),
        }
    }

    fn drain_events<Q: PublicationLog, T: QwpWsCoreTransport>(
        driver: &mut QwpWsCoreTestHarness<Q, T>,
    ) -> Vec<DriverEvent> {
        let mut events = Vec::new();
        while let Some(event) = driver.poll_event() {
            events.push(event);
        }
        events
    }

    #[derive(Debug)]
    struct TestTransport {
        send_results: VecDeque<Result<TransportSendResult, TransportFailure>>,
        poll_results: VecDeque<Result<TransportPoll, TransportFailure>>,
        keepalive_results: VecDeque<Result<bool, TransportFailure>>,
        restart_results: VecDeque<Result<(), DriverError>>,
        keepalive_attempts: usize,
        keepalive_pending_args: Vec<bool>,
        restart_attempts: usize,
        restart_reasons: Vec<ReconnectReason>,
        restart_budgets: Vec<Option<Duration>>,
        sent_frames: Vec<SentFrame>,
        sent_payloads: Vec<Vec<u8>>,
    }

    impl TestTransport {
        fn scripted(
            send_results: impl IntoIterator<Item = Result<TransportSendResult, TransportFailure>>,
        ) -> Self {
            Self {
                send_results: send_results.into_iter().collect(),
                poll_results: VecDeque::new(),
                keepalive_results: VecDeque::new(),
                restart_results: VecDeque::new(),
                keepalive_attempts: 0,
                keepalive_pending_args: Vec::new(),
                restart_attempts: 0,
                restart_reasons: Vec::new(),
                restart_budgets: Vec::new(),
                sent_frames: Vec::new(),
                sent_payloads: Vec::new(),
            }
        }

        fn with_restart_results(
            mut self,
            restart_results: impl IntoIterator<Item = Result<(), DriverError>>,
        ) -> Self {
            self.restart_results = restart_results.into_iter().collect();
            self
        }

        fn with_poll_results(
            mut self,
            poll_results: impl IntoIterator<Item = Result<Option<TransportResponse>, TransportFailure>>,
        ) -> Self {
            self.poll_results = poll_results
                .into_iter()
                .map(|result| {
                    result.map(|response| {
                        response.map_or(TransportPoll::Idle, TransportPoll::Response)
                    })
                })
                .collect();
            self
        }

        fn with_poll_events(
            mut self,
            poll_results: impl IntoIterator<Item = Result<TransportPoll, TransportFailure>>,
        ) -> Self {
            self.poll_results = poll_results.into_iter().collect();
            self
        }

        fn with_keepalive_results(
            mut self,
            keepalive_results: impl IntoIterator<Item = Result<bool, TransportFailure>>,
        ) -> Self {
            self.keepalive_results = keepalive_results.into_iter().collect();
            self
        }
    }

    impl QwpWsCoreTransport for TestTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            self.poll_results
                .pop_front()
                .unwrap_or(Ok(TransportPoll::Idle))
        }

        fn send_durable_ack_keepalive_if_due(
            &mut self,
            durable_ack_pending: bool,
        ) -> Result<bool, TransportFailure> {
            self.keepalive_attempts += 1;
            self.keepalive_pending_args.push(durable_ack_pending);
            if !durable_ack_pending {
                return Ok(false);
            }
            self.keepalive_results.pop_front().unwrap_or(Ok(false))
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            self.sent_frames.push(frame.sent_frame());
            self.sent_payloads.push(frame.payload.to_vec());
            self.send_results
                .pop_front()
                .unwrap_or(Ok(TransportSendResult::NoResponse))
        }

        fn restart_connection(&mut self, reason: ReconnectReason) -> Result<(), DriverError> {
            self.restart_attempts += 1;
            self.restart_reasons.push(reason);
            self.restart_results.pop_front().unwrap_or(Ok(()))
        }

        fn restart_connection_bounded(
            &mut self,
            reason: ReconnectReason,
            max_budget: Option<Duration>,
        ) -> Result<(), DriverError> {
            self.restart_budgets.push(max_budget);
            self.restart_connection(reason)
        }
    }

    #[test]
    fn publisher_sends_replay_payload_to_driver_transport() {
        let buffer = qwp_buffer("SYM_001", 7, 1_000);
        let expected = replay_payload(&buffer);
        let driver = QwpWsCoreTestHarness::from_queue(
            memory_queue(options(8, 4096)),
            TestTransport::scripted([Ok(TransportSendResult::NoResponse)]),
        );
        let mut driver = driver;
        let mut encoder = QwpWsReplayEncoder::new(1);

        let receipt = publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap();
        let outcome = driver.drive_once().unwrap();

        assert_eq!(receipt, QwpReceipt { fsn: 0 });
        assert_eq!(
            outcome,
            DriveOutcome::Sent(SentFrame {
                fsn: 0,
                wire_seq: 0,
                payload_len: expected.len(),
            })
        );
        assert_eq!(driver.send_core.transport.sent_payloads, vec![expected]);
    }

    #[test]
    fn publisher_rejects_empty_buffer_without_publication() {
        let buffer = Buffer::qwp_ws_with_max_name_len(127);
        let driver = QwpWsCoreTestHarness::from_queue(
            memory_queue(options(8, 4096)),
            TestTransport::scripted([]),
        );
        let mut driver = driver;
        let mut encoder = QwpWsReplayEncoder::new(1);

        let err = publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap_err();

        match err {
            PublishTestError::Encode(err) => {
                assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
                assert_eq!(err.msg(), "Cannot submit an empty QWP/WebSocket buffer.");
            }
            PublishTestError::Driver(err) => panic!("unexpected driver error: {err:?}"),
        }
        assert!(driver.send_core.transport.sent_payloads.is_empty());
    }

    /// Run with:
    /// `cargo test --features sync-sender-qwp-ws --lib publisher_memory_sfa_zero_alloc_after_warmup -- --ignored --test-threads=1`
    #[test]
    #[ignore]
    fn publisher_memory_sfa_zero_alloc_after_warmup() {
        use crate::alloc_counter;

        let buffer = qwp_buffer("SYM_001", 7, 1_000);
        let queue = memory_queue(options(8, 4096));
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::ack_each_send());
        let mut driver = driver;
        let mut encoder = QwpWsReplayEncoder::new(1);

        for _ in 0..4 {
            let receipt =
                publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap();
            assert_eq!(
                wait_for_delivery(&mut driver, receipt, Duration::from_secs(5)).unwrap(),
                DeliveryOutcome::Completed
            );
        }

        alloc_counter::start_counting();
        let receipt = publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap();
        let alloc_count = alloc_counter::stop_counting();

        assert_eq!(receipt, QwpReceipt { fsn: 4 });
        assert_eq!(
            alloc_count, 0,
            "Expected zero allocations for warmed QWP/WebSocket memory publication, got {alloc_count}"
        );
    }

    /// Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_columnar_memory_publication_benchmark --lib -- --ignored --nocapture --test-threads=1`
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_columnar_memory_publication_benchmark() {
        let rows = qwp_ws_columnar_bench_rows();
        let batches = rows.div_ceil(QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        let mut buffer = Buffer::qwp_ws_with_max_name_len(127);
        let queue = memory_queue(options(8, 1 << 20));
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::ack_each_send());
        let mut driver = driver;
        let mut encoder = QwpWsReplayEncoder::new(1);

        fill_qwp_ws_columnar_benchmark_batch(&mut buffer, 0, QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
        let receipt = publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap();
        assert_eq!(
            wait_for_delivery(&mut driver, receipt, Duration::from_secs(5)).unwrap(),
            DeliveryOutcome::Completed
        );
        buffer.clear();

        let started = std::time::Instant::now();
        let mut published_rows = 0usize;
        for batch_idx in 0..batches {
            let rows_in_batch = (rows - published_rows).min(QWP_WS_COLUMNAR_BENCH_BATCH_SIZE);
            fill_qwp_ws_columnar_benchmark_batch(&mut buffer, batch_idx, rows_in_batch);
            let receipt =
                publish_qwp(&mut driver, &mut encoder, buffer.as_qwp_ws().unwrap()).unwrap();
            assert_eq!(
                wait_for_delivery(&mut driver, receipt, Duration::from_secs(5)).unwrap(),
                DeliveryOutcome::Completed
            );
            buffer.clear();
            published_rows += rows_in_batch;
        }
        let elapsed = started.elapsed();
        eprintln!(
            "qwp_ws_columnar_memory_publication_benchmark rows={} batch_size={} end_to_end_ms={} rows_per_sec={:.2}",
            rows,
            QWP_WS_COLUMNAR_BENCH_BATCH_SIZE,
            elapsed.as_millis(),
            rows as f64 / elapsed.as_secs_f64()
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn tls_certs_dir() -> std::path::PathBuf {
        let mut certs_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        certs_dir.pop();
        certs_dir.push("tls_certs");
        certs_dir
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn tls_server_config() -> std::sync::Arc<ServerConfig> {
        let certs_dir = tls_certs_dir();
        let cert_file = File::open(certs_dir.join("server.crt")).unwrap();
        let private_key_file = File::open(certs_dir.join("server.key")).unwrap();
        let certs = CertificateDer::pem_reader_iter(cert_file)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let private_key = PrivateKeyDer::from_pem_reader(private_key_file).unwrap();
        std::sync::Arc::new(
            crate::tls_crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(certs, private_key)
                .unwrap(),
        )
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn tls_client_settings() -> TlsSettings {
        let cert_file = File::open(tls_certs_dir().join("server_rootCA.pem")).unwrap();
        let certs = CertificateDer::pem_reader_iter(cert_file)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        TlsSettings::PemFile(certs)
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn read_request_until_blank<S: Read>(stream: &mut S) -> std::io::Result<String> {
        let mut bytes = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            let n = stream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&tmp[..n]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn header_value(request: &str, name: &str) -> String {
        request
            .split("\r\n")
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_string())
            })
            .unwrap()
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn read_client_frame<S: Read>(stream: &mut S) -> std::io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr)?;
        let opcode = hdr[0] & 0x0f;
        assert_ne!(hdr[1] & 0x80, 0, "client WebSocket frame must be masked");
        let len_short = hdr[1] & 0x7f;
        let payload_len = match len_short {
            126 => {
                let mut bytes = [0u8; 2];
                stream.read_exact(&mut bytes)?;
                u16::from_be_bytes(bytes) as usize
            }
            127 => {
                let mut bytes = [0u8; 8];
                stream.read_exact(&mut bytes)?;
                u64::from_be_bytes(bytes) as usize
            }
            len => len as usize,
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask)?;
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload)?;
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index & 3];
        }
        Ok((opcode, payload))
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn write_server_binary_frame<S: Write>(stream: &mut S, payload: &[u8]) -> std::io::Result<()> {
        let mut frame = vec![0x82];
        match payload.len() {
            len @ 0..=125 => frame.push(len as u8),
            len @ 126..=0xffff => {
                frame.push(126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        stream.write_all(&frame)
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn write_ok_response<S: Write>(stream: &mut S, wire_seq: u64) -> std::io::Result<()> {
        let mut ok = vec![0u8];
        ok.extend_from_slice(&wire_seq.to_le_bytes());
        ok.extend_from_slice(&0u16.to_le_bytes());
        write_server_binary_frame(stream, &ok)
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn upgrade_qwp_ws_test_connection<S: Read + Write>(stream: &mut S, durable_ack: bool) {
        let request = read_request_until_blank(stream).unwrap();
        let accept =
            crate::ws::crypto::compute_accept(&header_value(&request, "Sec-WebSocket-Key"));
        if durable_ack {
            assert_eq!(header_value(&request, "X-QWP-Request-Durable-Ack"), "true");
        }
        let durable_ack_header = if durable_ack {
            "X-QWP-Durable-Ack: enabled\r\n"
        } else {
            ""
        };
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             {durable_ack_header}\
             \r\n"
        );
        stream.write_all(response.as_bytes()).unwrap();
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn connect_blocking_test_transport(
        port: u16,
        durable_ack: bool,
        traffic_gate: Option<Arc<TrafficGate>>,
    ) -> BlockingQwpWsTransport {
        let durable_ack_conf = if durable_ack {
            "request_durable_ack=on;durable_ack_keepalive_interval_millis=60000;"
        } else {
            ""
        };
        let builder = crate::ingress::SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:{port};{durable_ack_conf}"
        ))
        .unwrap();
        let qwp_ws = builder.qwp_ws.unwrap();
        BlockingQwpWsTransport::connect(
            "127.0.0.1",
            port.to_string(),
            false,
            None,
            QwpWsConnectKind::Foreground,
            qwp_ws,
            None,
            Arc::new(AtomicUsize::new(0)),
            traffic_gate,
        )
        .unwrap()
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn serve_qwp_ws_connection<S: Read + Write>(
        stream: &mut S,
        frames: usize,
        payload_tx: mpsc::Sender<Vec<u8>>,
    ) {
        upgrade_qwp_ws_test_connection(stream, false);

        for wire_seq in 0..frames {
            let (opcode, payload) = read_client_frame(stream).unwrap();
            assert_eq!(opcode, OPCODE_BINARY);
            payload_tx.send(payload).unwrap();
            write_ok_response(stream, wire_seq as u64).unwrap();
        }

        // Stay alive until the client closes the connection so close_drain on
        // the client side never races a server-side EOF.
        let mut sink = [0u8; 1024];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn spawn_real_qwp_ws_server(
        use_tls: bool,
        frames: usize,
    ) -> (String, u16, mpsc::Receiver<Vec<u8>>) {
        let host = if use_tls { "localhost" } else { "127.0.0.1" };
        let listener = TcpListener::bind((host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (payload_tx, payload_rx) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            if use_tls {
                let server = ServerConnection::new(tls_server_config()).unwrap();
                let mut stream = StreamOwned::new(server, stream);
                serve_qwp_ws_connection(&mut stream, frames, payload_tx);
            } else {
                let mut stream = stream;
                serve_qwp_ws_connection(&mut stream, frames, payload_tx);
            }
        });
        (host.to_string(), port, payload_rx)
    }

    #[test]
    fn submit_returns_before_ack() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());

        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            drain_events(&mut driver),
            vec![DriverEvent::Published { fsn: 0 }]
        );
    }

    #[test]
    fn drive_send_once_sends_without_polling_for_ack() {
        let transport = TestTransport::scripted([
            Ok(TransportSendResult::NoResponse),
            Ok(TransportSendResult::NoResponse),
        ])
        .with_poll_results([Err(TransportFailure::Terminal(fake_transport_error(
            "should not poll",
        )))]);
        let mut driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(options(8, 1024)), transport);
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: first.fsn,
                wire_seq: 0,
                payload_len: b"first".len(),
            })
        );
        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: second.fsn,
                wire_seq: 1,
                payload_len: b"second".len(),
            })
        );
        assert_eq!(driver.drive_send_once().unwrap(), DriveOutcome::Idle);
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Sent {
                fsn: first.fsn,
                wire_seq: 0,
            }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Sent {
                fsn: second.fsn,
                wire_seq: 1,
            }
        );
        assert_eq!(
            driver.send_core.transport.sent_frames.as_slice(),
            &[
                SentFrame {
                    fsn: first.fsn,
                    wire_seq: 0,
                    payload_len: b"first".len(),
                },
                SentFrame {
                    fsn: second.fsn,
                    wire_seq: 1,
                    payload_len: b"second".len(),
                },
            ]
        );
    }

    #[test]
    fn drive_send_once_applies_immediate_transport_response() {
        let transport =
            TestTransport::scripted([Ok(TransportSendResult::Response(TransportResponse::Ack {
                wire_seq: 0,
            }))]);
        let mut driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(options(8, 1024)), transport);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: receipt.fsn }
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn sender_qwp_ws_round_trip_delivers_replay_payload() {
        let (host, port, payload_rx) = spawn_real_qwp_ws_server(false, 1);
        let mut buffer = qwp_buffer("SYM_REAL", 42, 42_000);
        let expected = replay_payload(&buffer);

        let conf = format!("ws::addr={host}:{port};");
        let mut sender = crate::ingress::Sender::from_conf(&conf).unwrap();
        sender.flush(&mut buffer).unwrap();
        sender.close_drain().unwrap();

        assert_eq!(
            payload_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            expected
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn sender_qwp_wss_round_trip_delivers_replay_payload() {
        let (host, port, payload_rx) = spawn_real_qwp_ws_server(true, 1);
        let mut buffer = qwp_buffer("SYM_SECURE", 7, 7_000);
        let expected = replay_payload(&buffer);

        let ca_path = tls_certs_dir().join("server_rootCA.pem");
        let conf = format!("wss::addr={host}:{port};tls_roots={};", ca_path.display());
        let mut sender = crate::ingress::Sender::from_conf(&conf).unwrap();
        sender.flush(&mut buffer).unwrap();
        sender.close_drain().unwrap();

        assert_eq!(
            payload_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            expected
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn blocking_transport_emits_durable_keepalive_ping() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_qwp_ws_test_connection(&mut stream, true);
            read_client_frame(&mut stream).unwrap()
        });

        let mut transport = connect_blocking_test_transport(port, true, None);
        assert!(transport.send_durable_ack_keepalive_if_due(true).unwrap());
        assert!(!transport.send_durable_ack_keepalive_if_due(true).unwrap());

        let (opcode, payload) = server.join().unwrap();
        assert_eq!(opcode, crate::ws::frame::OPCODE_PING);
        assert!(payload.is_empty());
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn blocking_transport_reconnect_registers_replacement_with_traffic_gate() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut streams = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                upgrade_qwp_ws_test_connection(&mut stream, false);
                streams.push(stream);
            }
            streams
        });

        let traffic_gate = Arc::new(TrafficGate::default());
        let mut transport =
            connect_blocking_test_transport(port, false, Some(Arc::clone(&traffic_gate)));
        transport
            .restart_connection(ReconnectReason::Disconnect)
            .unwrap();
        let _server_streams = server.join().unwrap();

        // The gate shuts the socket down before the read, on this same thread,
        // so the read returns EOF at once (std maps Winsock WSAESHUTDOWN to
        // Ok(0)). Without the reconnect's registration the socket stays open
        // and the read times out.
        transport
            .stream
            .as_ref()
            .expect("replacement stream connected")
            .set_timeouts(Some(Duration::from_secs(5)), None)
            .unwrap();
        traffic_gate.shutdown().unwrap();

        let mut byte = [0u8; 1];
        match transport
            .stream
            .as_mut()
            .expect("replacement stream connected")
            .read(&mut byte)
        {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::BrokenPipe
                ) => {}
            result => panic!("traffic gate did not shut down the replacement socket: {result:?}"),
        }
    }

    #[test]
    fn submit_success_queues_published_event_but_failed_submit_queues_nothing() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());

        assert_eq!(
            driver.try_submit(b""),
            Err(DriverError::Queue(QueueError::EmptyPayload))
        );
        assert_eq!(driver.poll_event(), None);

        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.poll_event(),
            Some(DriverEvent::Published { fsn: receipt.fsn })
        );
        assert_eq!(driver.poll_event(), None);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
    }

    #[test]
    fn empty_submit_returns_api_error_without_receipt() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());

        assert_eq!(
            driver.try_submit(b""),
            Err(DriverError::Queue(QueueError::EmptyPayload))
        );
        assert_eq!(driver.poll_event(), None);

        let receipt = driver.try_submit(b"payload").unwrap();
        assert_eq!(receipt, QwpReceipt { fsn: 0 });
    }

    #[test]
    fn blocking_submit_drives_until_local_capacity_frees() {
        // Byte-budget backpressure that frees on ACK: two 10-byte frames fill
        // the two-segment budget, and the acking server lets driving complete
        // and trim an earlier frame's segment, so the blocked third submit
        // proceeds and reuses the next sequential FSN.
        let mut driver = QwpWsCoreTestHarness::new(
            SfaMemoryQueueOptions {
                segment_size_bytes: 48,
                max_bytes: 96,
            },
            FakeOrderedServer::ack_each_send(),
        )
        .unwrap();
        let first = driver.try_submit(b"aaaaaaaaaa").unwrap();
        driver.try_submit(b"bbbbbbbbbb").unwrap();

        let third = driver.submit_with_drive_limit(b"cccccccccc", 16).unwrap();

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(third, QwpReceipt { fsn: 2 });
    }

    #[test]
    fn blocking_submit_times_out_when_capacity_does_not_free() {
        // Byte-budget backpressure: two 10-byte frames fill the two-segment
        // budget, and the never-responding server never completes them, so a
        // third blocking submit exhausts its drive budget and times out.
        let mut driver = QwpWsCoreTestHarness::new(
            SfaMemoryQueueOptions {
                segment_size_bytes: 48,
                max_bytes: 96,
            },
            FakeOrderedServer::no_response(),
        )
        .unwrap();
        driver.try_submit(b"aaaaaaaaaa").unwrap();
        driver.try_submit(b"bbbbbbbbbb").unwrap();

        assert!(matches!(
            driver.submit_with_drive_limit(b"cccccccccc", 1),
            Err(DriverError::SubmitTimedOut {
                backpressure: Some(QueueError::StorageSegmentCapFull { .. })
            })
        ));
    }

    #[test]
    fn blocking_submit_deadline_continues_past_fixed_step_budget() {
        // The deadline-based blocking submit keeps driving past the fixed
        // per-call step budget until a delayed ACK completes an earlier frame,
        // trims its segment, and frees byte capacity for the blocked submit.
        let queue = memory_queue(SfaMemoryQueueOptions {
            segment_size_bytes: 48,
            max_bytes: 96,
        });
        let mut driver = QwpWsCoreTestHarness::from_queue(queue, DelayedPollAckServer::new(20));
        let first = driver.try_submit(b"aaaaaaaaaa").unwrap();
        driver.try_submit(b"bbbbbbbbbb").unwrap();

        let third = driver
            .submit_with_drive_deadline(b"cccccccccc", Duration::from_secs(2))
            .unwrap();

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(third, QwpReceipt { fsn: 2 });
    }

    #[test]
    fn blocking_submit_deadline_can_expire_before_driving() {
        let mut driver = QwpWsCoreTestHarness::new(
            SfaMemoryQueueOptions {
                segment_size_bytes: 48,
                max_bytes: 96,
            },
            FakeOrderedServer::no_response(),
        )
        .unwrap();
        driver.try_submit(b"aaaaaaaaaa").unwrap();
        driver.try_submit(b"bbbbbbbbbb").unwrap();

        assert!(matches!(
            driver.submit_with_drive_deadline(b"cccccccccc", Duration::ZERO),
            Err(DriverError::SubmitTimedOut {
                backpressure: Some(QueueError::StorageSegmentCapFull { .. })
            })
        ));
        assert!(driver.send_core.transport.sent_frames().is_empty());
    }

    #[test]
    fn blocking_submit_propagates_non_backpressure_errors() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());

        assert_eq!(
            driver.submit_with_drive_limit(b"", 1),
            Err(DriverError::Queue(QueueError::EmptyPayload))
        );
    }

    fn sent(fsn: u64, wire_seq: u64) -> SentFrame {
        SentFrame {
            fsn,
            wire_seq,
            payload_len: 1,
        }
    }

    /// The anchor-plus-count run must behave exactly like the per-frame deque
    /// it replaced: same membership, same wire-seq mapping, same drop
    /// semantics -- including the acks that land outside the run entirely.
    #[test]
    fn in_flight_run_tracks_a_contiguous_window_without_per_frame_state() {
        let mut run = InFlightRun::default();
        assert_eq!(run.len(), 0);
        assert_eq!(run.wire_seq_for_fsn(0), None);

        // A run anchored away from zero: fsn 10..=12 on wire seqs 4..=6.
        for (fsn, wire_seq) in [(10, 4), (11, 5), (12, 6)] {
            run.push(&sent(fsn, wire_seq));
        }
        assert_eq!(run.len(), 3);
        assert_eq!(run.wire_seq_for_fsn(10), Some(4));
        assert_eq!(run.wire_seq_for_fsn(12), Some(6));
        assert_eq!(run.wire_seq_for_fsn(9), None, "below the run");
        assert_eq!(run.wire_seq_for_fsn(13), None, "past the run");

        // An ack below the front frees nothing.
        run.ack_through(9);
        assert_eq!(run.len(), 3);
        assert_eq!(run.wire_seq_for_fsn(10), Some(4));

        // A partial ack advances the anchor in both sequences.
        run.ack_through(11);
        assert_eq!(run.len(), 1);
        assert_eq!(run.wire_seq_for_fsn(11), None, "acked frames leave the run");
        assert_eq!(run.wire_seq_for_fsn(12), Some(6));

        // An ack past the tail drains it without underflowing the count.
        run.ack_through(99);
        assert_eq!(run.len(), 0);
        assert_eq!(run.wire_seq_for_fsn(12), None);

        // Draining fully then re-pushing re-anchors rather than resuming.
        run.push(&sent(40, 7));
        assert_eq!(run.len(), 1);
        assert_eq!(run.wire_seq_for_fsn(40), Some(7));
        assert_eq!(run.wire_seq_for_fsn(13), None);

        // `clear` (reconnect) drops the run whatever the anchor was.
        run.clear();
        assert_eq!(run.len(), 0);
        assert_eq!(run.wire_seq_for_fsn(40), None);
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn pending_wire_sequence_run_tracks_cumulative_acks() {
        let mut run = PendingWireSequenceRun::default();
        assert!(run.is_empty());

        for wire_seq in 4..=6 {
            run.push(wire_seq);
        }
        assert_eq!((run.front, run.len), (4, 3));

        run.complete_through(3);
        assert_eq!((run.front, run.len), (4, 3));

        run.complete_through(5);
        assert_eq!((run.front, run.len), (6, 1));

        run.complete_through(99);
        assert!(run.is_empty());

        run.push(u64::MAX);
        run.complete_through(u64::MAX);
        assert!(run.is_empty());

        run.push(0);
        run.clear();
        assert!(run.is_empty());
    }

    #[test]
    fn durable_pending_lookup_handles_contiguous_and_cumulative_gaps() {
        let mut tracker = DurableAckTracker::new(false);
        tracker.enqueue_ok(40, 100, Vec::new());
        tracker.enqueue_ok(41, 101, Vec::new());
        tracker.enqueue_ok(43, 103, Vec::new());

        assert_eq!(tracker.pending_wire_seq_for_fsn(100), Some(40));
        assert_eq!(tracker.pending_wire_seq_for_fsn(101), Some(41));
        assert_eq!(tracker.pending_wire_seq_for_fsn(102), None);
        assert_eq!(tracker.pending_wire_seq_for_fsn(103), Some(43));
        assert_eq!(tracker.pending_wire_seq_for_fsn(99), None);
        assert_eq!(tracker.pending_wire_seq_for_fsn(104), None);
    }

    #[test]
    fn durable_tracker_trims_only_on_selected_tier() {
        let targets = table_seq_txns(&[("trades", 7)]);

        let mut local = DurableAckTracker::new(true);
        local.enqueue_ok(1, 1, targets.clone());
        local.apply_ack(targets.clone(), false);
        assert_eq!(local.pop_ready(), None);
        local.apply_ack(targets.clone(), true);
        assert_eq!(local.pop_ready().map(|c| c.fsn), Some(1));
        local.enqueue_ok(3, 3, targets.clone());
        local.apply_ack(targets.clone(), true);
        local.reset();
        assert!(!local.has_pending());
        assert!(local.table_watermarks.is_empty());
        assert!(
            local.trim_on_local,
            "reconnect reset must preserve tier policy"
        );

        let mut replicated = DurableAckTracker::new(false);
        replicated.enqueue_ok(2, 2, targets.clone());
        replicated.apply_ack(targets.clone(), true);
        assert_eq!(replicated.pop_ready(), None);
        replicated.apply_ack(targets, false);
        assert_eq!(replicated.pop_ready().map(|c| c.fsn), Some(2));
    }

    /// The wire cursor streams every buffered frame without an in-flight cap:
    /// three publications all reach the transport before the queue idles.
    #[test]
    fn drive_once_streams_without_in_flight_cap() {
        let mut driver =
            QwpWsCoreTestHarness::new(options(8, 4096), FakeOrderedServer::no_response()).unwrap();
        driver.try_submit(b"a").unwrap();
        driver.try_submit(b"b").unwrap();
        driver.try_submit(b"c").unwrap();

        for _ in 0..3 {
            assert!(matches!(
                driver.drive_once().unwrap(),
                DriveOutcome::Sent(_)
            ));
        }
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Idle);
        assert_eq!(driver.send_core.transport.sent_frames().len(), 3);
    }

    #[test]
    fn send_event_agrees_with_sent_receipt_status() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0,
            }
        );
    }

    #[test]
    fn reconnect_policy_retries_failed_reconnect_until_success() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::Failure(
            TransportFailure::Disconnect(fake_transport_error("disconnect before reconnect")),
        ))])
        .with_restart_results([
            Err(DriverError::Transport(fake_transport_error(
                "reconnect failed once",
            ))),
            Ok(()),
        ]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::no_backoff(Duration::from_secs(1)),
            DurableAckTiers::Off,
        );
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay {
                sleep_for: Duration::ZERO,
                ..
            }
        ));
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect,
            }
        );
        assert_eq!(driver.send_core.transport.restart_attempts, 2);
        assert_eq!(
            driver.send_core.transport.sent_payloads,
            vec![b"payload".to_vec()]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::Disconnect,
                },
            ]
        );
    }

    fn paced_policy() -> ReconnectPolicy {
        ReconnectPolicy::bounded(
            Duration::from_secs(10),
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
    }

    fn assert_pace_range(actual: Duration, min: Duration, max: Duration) {
        assert!(
            actual >= min && actual < max,
            "pace {actual:?} outside [{min:?}, {max:?})"
        );
    }

    #[test]
    fn retriable_nack_below_threshold_paces_before_first_reconnect_attempt() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::Response(
            TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            },
        ))])
        .with_restart_results([Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected paced reconnect delay, got {other:?}"),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 0);

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
    }

    #[test]
    fn second_same_frame_strike_doubles_pace_dose() {
        let transport = TestTransport::scripted([
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed once"),
            })),
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed twice"),
            })),
        ])
        .with_restart_results([Ok(()), Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected first paced reconnect delay, got {other:?}"),
        }
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(200),
                    Duration::from_millis(400),
                );
            }
            other => panic!("expected second paced reconnect delay, got {other:?}"),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
    }

    #[test]
    fn paced_reject_stops_receive_drain_before_buffered_ack() {
        // A paced retriable reject arms the reconnect but leaves the doomed
        // socket open. The receive drain must stop at the ReconnectDelay: a
        // buffered ack for the next frame polled off the same socket would
        // advance the completed watermark past the rejected (still
        // unreplayed) frame and trim it -- crash-durable data loss.
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            FakeOrderedServer::no_response(),
            paced_policy(),
            DurableAckTiers::Off,
        );
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));

        // Both responses sit buffered on the same socket: the reject for the
        // first frame, then an ack for the second.
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Ack { wire_seq: 1 });

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected paced reconnect delay, got {other:?}"),
        }
        // The drain stopped at the reject: the buffered ack is unread and
        // nothing is completed.
        assert_eq!(driver.send_core.transport.poll_responses.len(), 1);
        assert_eq!(driver.store.completed_fsn(), None);
        // The reconnect replaces the socket; its unread buffer dies with it.
        driver.send_core.transport.poll_responses.clear();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        // The replay rebases at the rejected frame and re-sends both.
        for expected_fsn in [0, 1] {
            match driver.drive_once().unwrap() {
                DriveOutcome::Sent(frame) => assert_eq!(frame.fsn, expected_fsn),
                other => panic!("expected replay of fsn {expected_fsn}, got {other:?}"),
            }
        }
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Ack { wire_seq: 1 });
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn not_writable_first_recycle_immediate_then_zero_progress_recycles_escalate() {
        // The first role recycle is immediate: a genuine failover must rotate
        // endpoints without delay. Consecutive recycles with no completed-
        // watermark progress in between pace with the doubling, capped dose so
        // an all-replica window cannot churn reconnects at wire speed.
        let not_writable_reject = || {
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: not_writable_error("replica access is read-only"),
            }))
        };
        let transport = TestTransport::scripted([
            not_writable_reject(),
            not_writable_reject(),
            not_writable_reject(),
        ])
        .with_restart_results([Ok(()), Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::NotWritable
            }
        );
        assert_eq!(driver.send_core.transport.restart_attempts, 1);

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected first zero-progress pace, got {other:?}"),
        }
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::NotWritable
            }
        );
        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(200),
                    Duration::from_millis(400),
                );
            }
            other => panic!("expected doubled zero-progress pace, got {other:?}"),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 2);
    }

    #[test]
    fn ack_progress_resets_not_writable_recycle_pace() {
        // Only completed-watermark progress resets the zero-progress ladder --
        // reconnecting or resending is not progress. After a genuine ACK the
        // next role recycle is immediate again.
        let transport = TestTransport::scripted([
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: not_writable_error("replica access is read-only"),
            })),
            Ok(TransportSendResult::Response(TransportResponse::Ack {
                wire_seq: 0,
            })),
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 1,
                error: not_writable_error("replica access is read-only"),
            })),
            Ok(TransportSendResult::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: not_writable_error("replica access is read-only"),
            })),
        ])
        .with_restart_results([Ok(()), Ok(()), Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"first").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::NotWritable
            }
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(driver.acked_fsn(), Some(0));

        driver.try_submit(b"second").unwrap();
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::NotWritable
            },
            "the first recycle after ACK progress must be immediate again"
        );
        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => {
                panic!("expected zero-progress pace to restart at the initial dose, got {other:?}")
            }
        }
    }

    #[test]
    fn presend_reject_paces_with_min_one_strike() {
        let transport = TestTransport::scripted([]).with_restart_results([Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        match driver
            .send_core
            .finish_response(
                &mut driver.store,
                TransportResponse::Reject {
                    wire_seq: 0,
                    error: write_error("pre-send reject"),
                },
            )
            .unwrap()
        {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected paced reconnect delay, got {other:?}"),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 0);
    }

    #[test]
    fn zero_initial_backoff_keeps_legacy_immediate_reconnect() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::Response(
            TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            },
        ))])
        .with_restart_results([Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::no_backoff(Duration::MAX),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
    }

    #[test]
    fn server_close_below_threshold_paces_reconnect() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_events([Err(TransportFailure::ServerClose(fake_transport_error(
                "server close",
            )))])
            .with_restart_results([Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            paced_policy(),
            DurableAckTiers::Off,
        );
        driver.try_submit(b"payload").unwrap();

        match driver.drive_once().unwrap() {
            DriveOutcome::ReconnectDelay { sleep_for, .. } => {
                assert_pace_range(
                    sleep_for,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                );
            }
            other => panic!("expected paced reconnect delay, got {other:?}"),
        }
        assert_eq!(driver.send_core.transport.restart_attempts, 0);
    }

    #[test]
    fn role_reject_reconnect_sleep_uses_fixed_initial_backoff() {
        let initial = Duration::from_millis(100);
        let current = Duration::from_millis(400);

        assert_eq!(reconnect_sleep_duration(true, initial, current), initial);
        assert_eq!(
            reconnect_sleep_duration(false, initial, Duration::ZERO),
            Duration::ZERO
        );
    }

    #[test]
    fn centered_jitter_reconnect_sleep_scatters_around_backoff() {
        // Non-role-reject reconnects use centered jitter: sleep in
        // [base/2, 3*base/2), centered on the backoff.
        let unused_initial = Duration::from_millis(100);
        for base_ms in [2u64, 80, 100, 1_000, 5_000] {
            let base = Duration::from_millis(base_ms);
            for _ in 0..10_000 {
                let d = reconnect_sleep_duration(false, unused_initial, base);
                assert!(
                    d >= base / 2 && d < base + base / 2,
                    "centered-jitter sleep {d:?} outside [base/2, 3*base/2) for base={base:?}"
                );
            }
        }
    }

    #[test]
    fn pace_dose_doubles_per_strike_and_caps_at_max_backoff() {
        let initial = Duration::from_millis(100);
        let max = Duration::from_millis(1000);

        assert_eq!(pace_dose(initial, max, 0), Duration::from_millis(100));
        assert_eq!(pace_dose(initial, max, 1), Duration::from_millis(100));
        assert_eq!(pace_dose(initial, max, 2), Duration::from_millis(200));
        assert_eq!(pace_dose(initial, max, 3), Duration::from_millis(400));
        assert_eq!(pace_dose(initial, max, 4), Duration::from_millis(800));
        assert_eq!(pace_dose(initial, max, 5), Duration::from_millis(1000));
        assert_eq!(pace_dose(initial, max, 99), Duration::from_millis(1000));
        assert_eq!(
            pace_dose(Duration::ZERO, max, 4),
            Duration::ZERO,
            "zero initial backoff preserves legacy immediate reconnects"
        );
    }

    #[test]
    fn pace_jitter_stays_within_one_to_two_dose() {
        for dose_ms in [1u64, 80, 100, 1_000] {
            let dose = Duration::from_millis(dose_ms);
            for _ in 0..10_000 {
                let d = pace_jitter_duration(dose);
                assert!(
                    d >= dose && d < dose + dose,
                    "paced jitter {d:?} outside [dose, 2*dose) for dose={dose:?}"
                );
            }
        }
    }

    #[test]
    fn poison_tracker_dwell_holds_escalation_until_window_elapses() {
        let mut tracker = PoisonFrameTracker::default();
        let started = Instant::now();
        let window = Duration::from_secs(5);

        assert!(!tracker.record_failure(7, None, 2, window, started));
        assert!(!tracker.record_failure(7, None, 2, window, started + Duration::from_secs(1)));
        assert_eq!(tracker.strikes(), 2);
        assert!(tracker.record_failure(7, None, 2, window, started + window));
        assert_eq!(tracker.strikes(), 3);
    }

    #[test]
    fn poison_tracker_dwell_restamps_when_completed_watermark_moves() {
        let mut tracker = PoisonFrameTracker::default();
        let started = Instant::now();
        let window = Duration::from_secs(5);

        assert!(!tracker.record_failure(7, None, 2, window, started));
        assert!(!tracker.record_failure(8, Some(3), 2, window, started + Duration::from_secs(10)));
        assert_eq!(tracker.strikes(), 1);
        assert!(!tracker.record_failure(8, Some(3), 2, window, started + Duration::from_secs(11)));
        assert!(tracker.record_failure(8, Some(3), 2, window, started + Duration::from_secs(15)));
    }

    #[test]
    fn poison_tracker_counts_rejects_of_different_frames_without_progress() {
        // A deferred group's head is unackable until its committing frame
        // lands, so the server may name a different frame of the same stalled
        // group on each replay. With no ACK progress those are the same
        // suspect and must add up rather than restart the count.
        let mut tracker = PoisonFrameTracker::default();
        let started = Instant::now();
        let window = Duration::from_secs(5);

        assert!(!tracker.record_failure(2, None, 3, window, started));
        assert!(!tracker.record_failure(1, None, 3, window, started + Duration::from_secs(1)));
        assert_eq!(tracker.strikes(), 2);
        assert!(tracker.record_failure(2, None, 3, window, started + window));
        assert_eq!(tracker.strikes(), 3);
    }

    #[test]
    fn poison_tracker_window_zero_escalates_exactly_at_threshold() {
        let mut tracker = PoisonFrameTracker::default();
        let started = Instant::now();

        assert!(!tracker.record_failure(7, None, 2, Duration::ZERO, started));
        assert!(tracker.record_failure(7, None, 2, Duration::ZERO, started));
    }

    #[test]
    fn poison_tracker_clear_resets_first_strike_timestamp() {
        let mut tracker = PoisonFrameTracker::default();
        let started = Instant::now();
        let window = Duration::from_secs(5);

        assert!(!tracker.record_failure(7, None, 2, window, started));
        tracker.clear();
        assert_eq!(tracker.strikes(), 0);
        assert!(!tracker.record_failure(7, None, 1, window, started + Duration::from_secs(10)));
    }

    #[test]
    fn reconnect_terminal_classification_keeps_protocol_version_errors_terminal() {
        let durable_ack_mismatch = Error::new(
            ErrorCode::ProtocolVersionError,
            "server did not enable durable ACK",
        );
        assert!(reconnect_error_is_terminal(&durable_ack_mismatch));

        let retryable_upgrade_version_error =
            Error::new(ErrorCode::SocketError, "unsupported X-QWP-Version");
        assert!(!reconnect_error_is_terminal(
            &retryable_upgrade_version_error
        ));
    }

    #[test]
    fn reconnect_terminal_classification_stops_on_a_full_symbol_dictionary() {
        // Regression (retry storm on a deterministic failure). `SymbolGlobalDict::
        // seed` re-interns every recovered entry, so a slot whose side-file holds
        // more symbols than this client's cap fails `new_store_and_forward` --
        // and fails it identically on every attempt, because nothing about the
        // slot or the cap changes in between. Classified retryable, `reconnect_pick`
        // / `reborrow_with_retry` re-open the slot, re-run the frame-derived
        // rebuild and re-connect on every backoff step until the budget expires,
        // then return the same error.
        //
        // `StoreResendRequired` is the sibling the SAME `seed` call raises and has
        // always been terminal; the asymmetry was the bug.
        let dict_full = Error::new(
            ErrorCode::SymbolDictFull,
            "QWP/WS connection-scoped symbol dictionary reached its 2000000-entry cap",
        );
        assert!(reconnect_error_is_terminal(&dict_full));

        let torn_dict = Error::new(
            ErrorCode::StoreResendRequired,
            "corrupt persisted symbol dictionary: duplicate entry at index 1",
        );
        assert!(reconnect_error_is_terminal(&torn_dict));
    }

    #[test]
    fn reconnect_terminal_classification_retries_structured_role_rejects() {
        let all_role_rejected = Error::new(
            ErrorCode::ProtocolVersionError,
            "server did not enable durable ACK; all endpoints rejected by role",
        )
        .with_qwp_ws_role_reject(crate::ingress::QwpWsRoleReject::new("REPLICA", None));

        assert!(!reconnect_error_is_terminal(&all_role_rejected));
    }

    #[test]
    fn transport_write_failure_does_not_commit_sent_receipt() {
        let transport = TestTransport::scripted([Err(TransportFailure::Disconnect(
            fake_transport_error("write failed"),
        ))]);
        let mut driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(options(8, 1024)), transport);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect,
            }
        );
        assert_eq!(
            driver.send_core.transport.sent_payloads,
            vec![b"payload".to_vec()]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::Disconnect,
                },
            ]
        );
    }

    #[test]
    fn transport_poll_failure_enters_reconnect_policy() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_results([Err(TransportFailure::Disconnect(fake_transport_error(
                "poll failed",
            )))]);
        let mut driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(options(8, 1024)), transport);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect,
            }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::Disconnect,
                },
            ]
        );
    }

    #[test]
    fn raw_qwp_schema_and_write_errors_decode_as_rejections() {
        for (status, expected_code) in [
            (codec::WS_STATUS_SCHEMA_MISMATCH, ErrorCode::InvalidApiCall),
            (codec::WS_STATUS_WRITE_ERROR, ErrorCode::ServerFlushError),
        ] {
            let payload = qwp_error_payload(status, 42, "server says no");

            let response = decode_transport_response(&payload).unwrap().unwrap();

            match response {
                TransportResponse::Reject { wire_seq, error } => {
                    assert_eq!(wire_seq, 42);
                    assert_eq!(error.status, status);
                    assert_eq!(error.message, "server says no");
                    assert_eq!(error.error.code(), expected_code);
                    assert!(error.error.msg().contains("server says no"));
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
    }

    /// `cargo test --features sync-sender-qwp-ws --lib non_durable_ok_decode_with_table_entries_zero_alloc_after_warmup -- --ignored --test-threads=1`
    #[test]
    #[ignore = "uses the process-global allocation counter"]
    fn non_durable_ok_decode_with_table_entries_zero_alloc_after_warmup() {
        use crate::alloc_counter;

        let payload = qwp_ok_payload_with_table_entries(7, &[("table_a", 42), ("table_b", -7)]);
        assert!(matches!(
            decode_transport_response(&payload).unwrap(),
            Some(TransportResponse::Ack { wire_seq: 7 })
        ));

        alloc_counter::start_counting();
        let response = decode_transport_response(&payload).unwrap();
        let alloc_count = alloc_counter::stop_counting();

        assert!(matches!(
            response,
            Some(TransportResponse::Ack { wire_seq: 7 })
        ));
        assert_eq!(
            alloc_count, 0,
            "Expected zero allocations for non-durable OK decode, got {alloc_count}"
        );
    }

    #[test]
    fn durable_decode_preserves_ok_and_durable_ack_table_entries() {
        let ok_payload = qwp_ok_payload_with_table_entries(7, &[("table_a", 42)]);
        assert_eq!(
            decode_durable_transport_response(&ok_payload).unwrap(),
            Some(TransportResponse::DurableOk {
                wire_seq: 7,
                table_seq_txns: table_seq_txns(&[("table_a", 42)])
            })
        );

        let durable_ack_payload = qwp_durable_ack_payload(&[("table_a", 42), ("table_b", 99)]);
        assert_eq!(
            decode_durable_transport_response(&durable_ack_payload).unwrap(),
            Some(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("table_a", 42), ("table_b", 99)]),
                local: false,
            })
        );

        let mut local_ack_payload = vec![codec::WS_STATUS_LOCAL_DURABLE_ACK];
        append_table_seq_txns(&mut local_ack_payload, &[("table_a", 43)]);
        assert_eq!(
            decode_durable_transport_response(&local_ack_payload).unwrap(),
            Some(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("table_a", 43)]),
                local: true,
            })
        );
    }

    #[test]
    fn malformed_qwp_response_frames_are_retryable_failures() {
        let failure = decode_transport_response(&[codec::WS_STATUS_OK]).unwrap_err();
        assert_retryable_transport_failure(failure, "QWP OK response truncated");

        let failure =
            decode_durable_transport_response(&[codec::WS_STATUS_DURABLE_ACK]).unwrap_err();
        assert_retryable_transport_failure(failure, "QWP durable ACK response truncated");

        let failure =
            decode_durable_transport_response(&[codec::WS_STATUS_LOCAL_DURABLE_ACK]).unwrap_err();
        assert_retryable_transport_failure(failure, "QWP local durable ACK response truncated");
    }

    fn assert_retryable_transport_failure(failure: TransportFailure, expected_message: &str) {
        match failure {
            TransportFailure::Retryable(error) => assert!(
                error.msg().contains(expected_message),
                "expected error message containing {expected_message:?}, got {:?}",
                error.msg()
            ),
            other => panic!("expected retryable transport failure, got {other:?}"),
        }
    }

    #[test]
    fn durable_pending_ok_triggers_ready_keepalive() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_results([
                Ok(Some(TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                })),
                Ok(None),
            ])
            .with_keepalive_results([Ok(false), Ok(true)]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_durable_ack(
            memory_queue(options(8, 1024)),
            transport,
        );
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Idle);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0,
            }
        );

        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Idle);
        assert_eq!(driver.send_core.transport.keepalive_attempts, 2);
        assert_eq!(
            driver.send_core.transport.keepalive_pending_args,
            vec![true, true]
        );
    }

    #[test]
    fn durable_keepalive_disconnect_reports_reconnect() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_results([
                Ok(Some(TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                })),
                Ok(None),
            ])
            .with_keepalive_results([Err(TransportFailure::Disconnect(fake_transport_error(
                "keepalive disconnect",
            )))])
            .with_restart_results([Ok(())]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_durable_ack(
            memory_queue(options(8, 1024)),
            transport,
        );
        driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        assert_eq!(driver.send_core.transport.keepalive_attempts, 1);
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
    }

    #[test]
    fn durable_keepalive_terminal_failure_reports_terminal() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_results([
                Ok(Some(TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                })),
                Ok(None),
            ])
            .with_keepalive_results([Err(TransportFailure::Terminal(fake_transport_error(
                "terminal keepalive failure",
            )))]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_durable_ack(
            memory_queue(options(8, 1024)),
            transport,
        );
        driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert!(driver.is_terminal());
        assert_eq!(driver.send_core.transport.keepalive_attempts, 1);
    }

    #[test]
    fn consumed_durable_ok_is_progress_and_does_not_send_keepalive() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_results([
                Ok(Some(TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                })),
                Ok(None),
            ])
            .with_keepalive_results([Ok(true)]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_durable_ack(
            memory_queue(options(8, 1024)),
            transport,
        );
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0,
            }
        );
        assert_eq!(driver.send_core.transport.keepalive_attempts, 0);
    }

    #[test]
    fn drive_ready_drains_control_progress_and_durable_ack_until_idle() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::NoResponse)])
            .with_poll_events([
                Ok(TransportPoll::Response(TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                })),
                Ok(TransportPoll::Progress),
                Ok(TransportPoll::Response(TransportResponse::DurableAck {
                    table_seq_txns: table_seq_txns(&[("trades", 10)]),
                    local: false,
                })),
                Ok(TransportPoll::Idle),
            ])
            .with_keepalive_results([Ok(true)]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_durable_ack(
            memory_queue(options(8, 1024)),
            transport,
        );
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert!(matches!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        ));
        assert_eq!(driver.send_core.transport.keepalive_attempts, 0);
    }

    #[test]
    fn durable_ok_releases_send_window_without_completing_receipt() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(TransportResponse::DurableOk {
            wire_seq: 0,
            table_seq_txns: table_seq_txns(&[("trades", 10)]),
        });
        let mut driver = durable_driver_with_options(options(4, 1024), server);
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        assert_eq!(driver.acked_fsn(), None);
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );
        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: 1,
                wire_seq: 1,
                payload_len: 6,
            })
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Sent {
                fsn: 1,
                wire_seq: 1
            }
        );
    }

    #[test]
    fn durable_ack_covering_pending_ok_advances_acked_fsn() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );

        assert_eq!(driver.acked_fsn(), Some(0));
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn future_durable_ok_wire_sequence_clamps_to_highest_sent_like_java() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { wire_seq: 0, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 99,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn future_durable_reject_wire_sequence_reconnects_from_highest_sent_like_java_v2() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 99,
                error: write_error("write failed"),
            });

        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.message_sequence, Some(99));
        assert_eq!(error.from_fsn, 1);
        assert_eq!(error.to_fsn, 1);
    }

    #[test]
    fn late_future_durable_reject_for_acked_frame_reports_error_without_reblocking_tracker() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(driver.poll_sender_error(), None);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 99,
                error: write_error("late write failure"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.message_sequence, Some(99));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
    }

    #[test]
    fn future_durable_reject_for_pending_ok_reports_error_without_duplicate_tracker_entry() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 99,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 99,
                error: write_error("late write failure"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.message_sequence, Some(99));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(driver.poll_sender_error(), None);
    }

    #[test]
    fn durable_ack_does_not_skip_earlier_pending_ok_gap() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { wire_seq: 0, .. })
        ));
        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { wire_seq: 1, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("a", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("b", 20)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("b", 20)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(driver.acked_fsn(), None);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("a", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn durable_empty_ok_waits_behind_prior_non_empty_ok() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: Vec::new(),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(driver.acked_fsn(), None);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn stale_durable_ack_watermark_does_not_move_tracker_backwards() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("trades", 12)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 9)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Sent {
                fsn: 1,
                wire_seq: 1
            }
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 12)]),
                local: false,
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn durable_ack_before_ok_drains_when_ok_later_arrives() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn stale_durable_ok_after_completion_does_not_reblock_tracker() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 99)]),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("trades", 12)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 12)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn durable_reconnect_clears_pending_ok_tracking_for_replay() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: 0,
                wire_seq: 0,
                payload_len: 7,
            })
        );
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );

        assert_eq!(
            driver
                .send_core
                .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: 0,
                wire_seq: 0,
                payload_len: 7,
            })
        );
    }

    #[test]
    fn durable_reconnect_clears_unresolved_reject_so_replayed_ok_can_complete() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 1,
                error: write_error("write failed"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );

        assert_eq!(
            driver
                .send_core
                .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 1, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
                local: false,
            });

        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
        assert_eq!(driver.acked_fsn(), Some(1));
    }

    #[test]
    fn durable_reconnect_clears_unresolved_reject_so_replayed_reject_retries_again() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 1,
                error: write_error("write failed"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );

        assert_eq!(
            driver
                .send_core
                .finish_reconnect_success(&mut driver.store, ReconnectReason::Disconnect),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 1, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 1,
                error: write_error("write failed again"),
            });

        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );
        assert_eq!(driver.acked_fsn(), Some(0));
    }

    #[test]
    fn durable_retryable_reject_preserves_prior_pending_ok_for_replay() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 1,
                error: write_error("write failed"),
            });

        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        assert!(driver.receipt_status(third).is_pending());
        assert_eq!(driver.acked_fsn(), None);
        assert_eq!(
            driver
                .last_server_error()
                .map(|err| (err.status, err.message.as_str())),
            Some((codec::WS_STATUS_WRITE_ERROR, "write failed"))
        );
        assert_eq!(
            driver.poll_sender_error().map(|err| err.applied_policy),
            Some(QwpWsErrorPolicy::Retriable)
        );
    }

    #[test]
    fn durable_reject_after_cumulative_pending_ok_reconnects_without_gap_violation() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 2,
                error: write_error("write failed"),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert!(!driver.is_terminal());
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        assert!(driver.receipt_status(third).is_pending());
        assert_eq!(
            driver.poll_sender_error().map(|err| err.applied_policy),
            Some(QwpWsErrorPolicy::Retriable)
        );
    }

    #[test]
    fn durable_consecutive_retryable_rejects_preserve_replay_tail() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();
        let fourth = driver.try_submit(b"fourth").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 1,
                error: write_error("write failed"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert!(matches!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        ));
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        assert!(driver.receipt_status(third).is_pending());
        assert!(driver.receipt_status(fourth).is_pending());
        assert_eq!(driver.acked_fsn(), None);
    }

    #[test]
    fn stale_durable_ok_after_retryable_reject_does_not_complete_before_replay() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        let first_error = driver.poll_sender_error().unwrap();
        assert_eq!(first_error.message_sequence, Some(0));
        assert_eq!(first_error.message.as_deref(), Some("write failed"));
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Published { fsn: 1 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Sent {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::Rejected {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::RetryableFailure,
                },
            ]
        );

        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 99)]),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 1, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn stale_durable_reject_before_replay_reconnects_without_completion() {
        let mut driver = durable_driver(FakeOrderedServer::no_response());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_send_once().unwrap();
        driver.drive_send_once().unwrap();
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed"),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        let first_error = driver.poll_sender_error().unwrap();
        assert_eq!(first_error.message_sequence, Some(0));
        assert_eq!(first_error.message.as_deref(), Some("write failed"));

        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 0,
                error: write_error("write failed again"),
            });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        let stale_error = driver.poll_sender_error().unwrap();
        assert_eq!(stale_error.message_sequence, Some(0));
        assert_eq!(stale_error.message.as_deref(), Some("write failed again"));

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 1, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 0,
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("trades", 10)]),
                local: false,
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableOk {
                wire_seq: 1,
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
            });
        driver
            .send_core
            .transport
            .push_response(TransportResponse::DurableAck {
                table_seq_txns: table_seq_txns(&[("quotes", 20)]),
                local: false,
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn server_error_policy_matches_java_v2_defaults() {
        for (status, category, policy) in [
            (
                codec::WS_STATUS_SCHEMA_MISMATCH,
                QwpWsErrorCategory::SchemaMismatch,
                QwpWsErrorPolicy::Terminal,
            ),
            (
                codec::WS_STATUS_PARSE_ERROR,
                QwpWsErrorCategory::ParseError,
                QwpWsErrorPolicy::Terminal,
            ),
            (
                codec::WS_STATUS_SECURITY_ERROR,
                QwpWsErrorCategory::SecurityError,
                QwpWsErrorPolicy::Terminal,
            ),
            (
                codec::WS_STATUS_WRITE_ERROR,
                QwpWsErrorCategory::WriteError,
                QwpWsErrorPolicy::Retriable,
            ),
            (
                codec::WS_STATUS_INTERNAL_ERROR,
                QwpWsErrorCategory::InternalError,
                QwpWsErrorPolicy::Retriable,
            ),
            (
                codec::WS_STATUS_NOT_WRITABLE,
                QwpWsErrorCategory::NotWritable,
                QwpWsErrorPolicy::RetriableOther,
            ),
            (
                0x7f,
                QwpWsErrorCategory::Unknown,
                QwpWsErrorPolicy::Retriable,
            ),
        ] {
            assert_eq!(server_error_category(status), category);
            assert_eq!(server_error_policy(status), policy);
        }
    }

    #[test]
    fn not_writable_reject_uses_role_reconnect_reason_and_preserves_receipt() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::Response(
            TransportResponse::Reject {
                wire_seq: 0,
                error: not_writable_error("replica access is read-only"),
            },
        ))]);
        let mut driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(options(8, 1024)), transport);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once(),
            Ok(DriveOutcome::Reconnected {
                reason: ReconnectReason::NotWritable
            })
        );
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
        assert_eq!(
            driver.send_core.transport.restart_reasons,
            [ReconnectReason::NotWritable]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::NotWritable);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::RetriableOther);
        assert_eq!(error.status, Some(codec::WS_STATUS_NOT_WRITABLE));
        assert_eq!(
            error.message.as_deref(),
            Some("replica access is read-only")
        );
    }

    #[test]
    fn raw_qwp_error_statuses_decode_with_expected_error_codes() {
        for (status, expected_code) in [
            (codec::WS_STATUS_PARSE_ERROR, ErrorCode::InvalidApiCall),
            (codec::WS_STATUS_INTERNAL_ERROR, ErrorCode::ServerFlushError),
            (codec::WS_STATUS_SECURITY_ERROR, ErrorCode::AuthError),
            (codec::WS_STATUS_NOT_WRITABLE, ErrorCode::ServerFlushError),
            (0x7f, ErrorCode::ServerFlushError),
        ] {
            let payload = qwp_error_payload(status, 7, "fatal server error");

            let response = decode_transport_response(&payload).unwrap().unwrap();

            match response {
                TransportResponse::Reject { wire_seq, error } => {
                    assert_eq!(wire_seq, 7);
                    assert_eq!(error.status, status);
                    assert_eq!(error.error.code(), expected_code);
                    assert!(error.error.msg().contains("fatal server error"));
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
    }

    #[test]
    fn future_ack_wire_sequence_clamps_to_highest_sent_like_java() {
        let mut driver = driver(FakeOrderedServer::scripted([FakeSendResult::AckWire {
            wire_seq: 99,
        }]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.drive_once(), Ok(DriveOutcome::Acked { wire_seq: 0 }));
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn future_reject_wire_sequence_reconnects_from_highest_sent_like_java_v2() {
        let mut driver = driver(FakeOrderedServer::scripted([FakeSendResult::RejectWire {
            wire_seq: 99,
        }]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once(),
            Ok(DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            })
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.message_sequence, Some(99));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
    }

    #[test]
    fn late_future_reject_for_acked_frame_reports_error_without_changing_receipt() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(SentFrame { fsn: 0, .. })
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Ack { wire_seq: 0 });
        assert_eq!(
            driver.drive_receive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(driver.poll_sender_error(), None);

        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 99,
                error: write_error("late write failure"),
            });
        assert_eq!(driver.drive_receive_once().unwrap(), DriveOutcome::Progress);

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), Some(0));

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.message_sequence, Some(99));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
    }

    #[test]
    fn wait_drives_until_receipt_acked() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());
        let receipt = driver.try_submit(b"payload").unwrap();

        driver.drive_once().unwrap();

        assert_eq!(
            driver.delivery_status(receipt).unwrap(),
            Some(DeliveryOutcome::Completed)
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn coalesced_ack_completes_multiple_receipts() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::AckWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"a").unwrap();
        let second = driver.try_submit(b"b").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn cumulative_ack_event_agrees_with_wait_and_receipt_status() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::AckWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"a").unwrap();
        let second = driver.try_submit(b"b").unwrap();

        driver.drive_once().unwrap();
        driver.drive_once().unwrap();
        assert_eq!(
            driver.delivery_status(second).unwrap(),
            Some(DeliveryOutcome::Completed)
        );

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Published { fsn: 1 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Sent {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::CompletedThrough {
                    fsn: 1,
                    wire_seq: 1,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn stale_completion_response_does_not_emit_duplicate_progress_event() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::AckWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"a").unwrap();
        let second = driver.try_submit(b"b").unwrap();

        driver.drive_once().unwrap();
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 1 }
        );
        driver
            .send_core
            .transport
            .push_response(FakeServerResponse::Ack { wire_seq: 0 });
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Published { fsn: 1 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Sent {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::CompletedThrough {
                    fsn: 1,
                    wire_seq: 1,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[test]
    fn disconnect_replays_from_oldest_unresolved_with_zero_based_wire_sequence() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::Disconnect,
            FakeSendResult::AckSent,
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(SentFrame {
                fsn: 0,
                wire_seq: 0,
                payload_len: 5
            })
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.send_core.transport.sent_frames(),
            &[
                SentFrame {
                    fsn: 0,
                    wire_seq: 0,
                    payload_len: 5,
                },
                SentFrame {
                    fsn: 1,
                    wire_seq: 1,
                    payload_len: 6,
                },
                SentFrame {
                    fsn: 0,
                    wire_seq: 0,
                    payload_len: 5,
                },
            ]
        );
    }

    #[test]
    fn retryable_failure_does_not_complete_receipt() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::RetryableFailure,
            FakeSendResult::AckSent,
        ]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[test]
    fn reconnect_event_agrees_with_republished_receipt_status() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::RetryableFailure,
        ]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure,
            }
        );

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::RetryableFailure,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
    }

    #[test]
    fn reconnect_policy_exhaustion_keeps_sf_receipts_replayable() {
        let transport = TestTransport::scripted([Ok(TransportSendResult::Failure(
            TransportFailure::Retryable(fake_transport_error("retryable outage")),
        ))])
        .with_restart_results([Err(DriverError::Transport(fake_transport_error(
            "reconnect failed once",
        )))]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::bounded(
                Duration::from_millis(1),
                Duration::from_millis(10),
                Duration::from_millis(10),
            ),
            DurableAckTiers::Off,
        );
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));
        std::thread::sleep(Duration::from_millis(20));
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
        assert_eq!(driver.terminal_error(), None);
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        assert!(driver.try_submit(b"third").is_ok());
    }

    #[test]
    fn reconnect_provider_failure_keeps_sf_frames_replayable() {
        // A token-provider failure on reconnect is not terminal (the callback can
        // recover next round), so queued SFA frames must stay persisted and
        // replayable — never terminalized or dropped. This drives the *actual*
        // error a provider failure yields (a reclassified SocketError carrying the
        // original diagnostic) through the reconnect path directly, closing the
        // gap between `reconnect_retries_provider_failures_...` (classification
        // only) and `reconnect_policy_exhaustion_keeps_sf_receipts_replayable`
        // (transport failure only).
        let provider_error = crate::token_provider::TokenProvider::new(|| {
            Err::<String, _>(Error::new(ErrorCode::AuthError, "token refresh failed"))
        })
        .bearer_header()
        .unwrap_err();
        // Sanity: an acquisition failure is retryable, never a terminal AuthError.
        assert_eq!(provider_error.code(), ErrorCode::SocketError);
        assert!(!reconnect_error_is_terminal(&provider_error));

        let transport = TestTransport::scripted([Ok(TransportSendResult::Failure(
            TransportFailure::Retryable(fake_transport_error("outage")),
        ))])
        .with_restart_results([Err(DriverError::Transport(provider_error))]);
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            memory_queue(options(8, 1024)),
            transport,
            ReconnectPolicy::bounded(
                Duration::from_millis(1),
                Duration::from_millis(10),
                Duration::from_millis(10),
            ),
            DurableAckTiers::Off,
        );
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));
        std::thread::sleep(Duration::from_millis(20));
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::ReconnectDelay { .. }
        ));

        // The provider failure did not terminalize the store or drop receipts, and
        // the queue still accepts frames.
        assert_eq!(driver.send_core.transport.restart_attempts, 1);
        assert_eq!(driver.terminal_error(), None);
        assert!(driver.receipt_status(first).is_pending());
        assert!(driver.receipt_status(second).is_pending());
        assert!(driver.try_submit(b"third").is_ok());
    }

    #[test]
    fn terminal_event_is_emitted_once_on_transition() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::TerminalFailure,
        ]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Terminal,
            ]
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        assert_eq!(
            driver.delivery_status(receipt).unwrap(),
            Some(DeliveryOutcome::Terminal)
        );
    }

    #[test]
    fn lifecycle_terminalizes_when_store_terminalizes() {
        let queue = memory_queue(options(4, 1024));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let lifecycle = store.lifecycle();

        store.mark_terminal(Some(Error::new(ErrorCode::SocketError, "terminal")));

        assert_eq!(lifecycle.load(), PublicationState::Terminal);
        assert!(store.is_terminal());
    }

    #[test]
    fn first_terminal_error_wins_over_late_structured_diagnostic() {
        let queue = memory_queue(options(4, 1024));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        store.mark_terminal(Some(Error::new(ErrorCode::SocketError, "first terminal")));

        let returned = store.record_protocol_violation(None, "late violation".to_string());

        assert_eq!(returned.msg(), "first terminal");
        assert_eq!(store.terminal_error().unwrap().msg(), "first terminal");
        assert_eq!(store.terminal_sender_error(), None);
        assert_eq!(store.poll_sender_error(), None);
    }

    #[test]
    fn close_drain_drives_until_all_published_receipts_resolve() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert_eq!(driver.close_drain_steps(2).unwrap(), CloseOutcome::Drained);

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
        assert_eq!(driver.try_submit(b"third"), Err(DriverError::Closing));
    }

    #[test]
    fn close_drain_timeout_keeps_existing_receipt_observable() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.close_drain_steps(1).unwrap(), CloseOutcome::Timeout);

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0,
            }
        );
        assert_eq!(driver.delivery_status(receipt).unwrap(), None);
        assert_eq!(driver.try_submit(b"next"), Err(DriverError::Closing));
    }

    #[test]
    fn close_drain_clamps_future_ack_and_drains() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(FakeServerResponse::Ack { wire_seq: 1 });
        let mut driver = driver(server);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.close_drain_steps(2).unwrap(), CloseOutcome::Drained);

        assert_eq!(driver.try_submit(b"next"), Err(DriverError::Closing));
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::CompletedThrough {
                    fsn: 0,
                    wire_seq: 0,
                }
            ]
        );
    }

    #[test]
    fn close_drain_reports_terminal_failure() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::TerminalFailure,
        ]));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.close_drain_steps(1).unwrap(), CloseOutcome::Terminal);

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(driver.try_submit(b"next"), Err(DriverError::Terminal));
    }

    #[test]
    fn terminal_failure_marks_unresolved_receipts_and_rejects_future_submit() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::TerminalFailure,
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(
            driver.terminal_error().map(Error::msg),
            Some("fake terminal failure")
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Terminal { fsn: 1 }
        );
        assert_eq!(
            driver.delivery_status(first).unwrap(),
            Some(DeliveryOutcome::Terminal)
        );
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(driver.try_submit(b"third"), Err(DriverError::Terminal));
    }

    #[test]
    fn retriable_reject_after_prior_ack_reconnects_and_preserves_replay_tail() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::AckWire { wire_seq: 0 },
            FakeSendResult::RejectWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );
        assert_eq!(
            driver
                .last_server_error()
                .map(|err| (err.status, err.message.as_str())),
            Some((codec::WS_STATUS_WRITE_ERROR, "fake write error"))
        );
        assert_eq!(
            driver.receipt_status(third),
            QwpReceiptStatus::Published { fsn: 2 }
        );
    }

    #[test]
    fn reject_of_a_later_in_flight_frame_neither_terminalizes_nor_completes_the_lower_frame() {
        // An unanswered lower frame is the normal shape of a deferred group:
        // the server withholds the ack for every FLAG_DEFER_COMMIT frame until
        // the committing frame lands, so `oldest_unresolved_fsn` stays pinned
        // at the group head. A reject for a later frame of that group is a
        // frame verdict, not a protocol gap, and must run through the policy.
        //
        // The invariant this has always pinned still holds: the rejected frame
        // says nothing good about the unanswered one below it, so fsn 0 must
        // NOT be completed. Both stay queued and replay on the reconnect.
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::RejectWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_ne!(driver.drive_once().unwrap(), DriveOutcome::Terminal);

        assert!(!driver.is_terminal());
        assert!(driver.terminal_sender_error().is_none());
        for (label, receipt) in [("first", first), ("second", second)] {
            let status = driver.receipt_status(receipt);
            assert!(
                matches!(
                    status,
                    QwpReceiptStatus::Published { .. } | QwpReceiptStatus::Sent { .. }
                ),
                "{label} must stay queued and replayable, got {status:?}"
            );
        }
        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.from_fsn, 1, "the reject is attributed to fsn 1 only");
    }

    #[test]
    fn role_reject_of_a_later_in_flight_frame_never_terminalizes() {
        // The sharp case for a deferred group: a primary that becomes a
        // read-only replica mid-split rejects the frame it is holding. That is
        // an expected role transition, and the RetriableOther carve-out exists
        // so it recycles rather than escalating to a producer-fatal terminal.
        // While the gap check ran ahead of the policy dispatch, a role reject
        // landing on any frame but the group head reported a WebSocket
        // protocol violation instead -- the same response that
        // `role_reject_never_terminalizes_and_never_strikes` pins as
        // never-terminal when it lands on the head.
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::NoResponse,
            FakeSendResult::RejectWireNotWritable { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        assert_ne!(driver.drive_once().unwrap(), DriveOutcome::Terminal);

        assert!(!driver.is_terminal());
        assert_eq!(
            driver.send_core.poison_tracker.strikes(),
            0,
            "role rejects are strike-exempt wherever they land"
        );
        for (label, receipt) in [("first", first), ("second", second)] {
            let status = driver.receipt_status(receipt);
            assert!(
                matches!(
                    status,
                    QwpReceiptStatus::Published { .. } | QwpReceiptStatus::Sent { .. }
                ),
                "{label} must stay queued and replayable, got {status:?}"
            );
        }
        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::NotWritable);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::RetriableOther);
    }

    #[test]
    fn rejects_that_move_between_frames_of_a_stalled_group_still_escalate() {
        // The server never acks and rejects fsn 2 on odd connections, fsn 1 on
        // even ones -- a stalled deferred group whose reject lands on a
        // different frame each replay. No ACK progress across four rejects
        // must escalate exactly as four rejects of one frame do; a tracker
        // keyed on the frame would restart its count on every alternation and
        // reconnect forever at the level-1 pace.
        let script: Vec<FakeSendResult> = (0..8)
            .flat_map(|_| {
                [
                    FakeSendResult::NoResponse,
                    FakeSendResult::NoResponse,
                    FakeSendResult::RejectWire { wire_seq: 2 },
                    FakeSendResult::NoResponse,
                    FakeSendResult::RejectWire { wire_seq: 1 },
                ]
            })
            .collect();
        let mut driver = driver(FakeOrderedServer::scripted(script));
        driver.try_submit(b"first").unwrap();
        driver.try_submit(b"second").unwrap();
        driver.try_submit(b"third").unwrap();

        let mut terminal = false;
        for _ in 0..64 {
            if driver.drive_once().unwrap() == DriveOutcome::Terminal {
                terminal = true;
                break;
            }
        }
        assert!(
            terminal,
            "rejects that name a different frame of the same stalled group must \
             still escalate; strikes={}",
            driver.send_core.poison_tracker.strikes()
        );
        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(
            terminal_error.category,
            QwpWsErrorCategory::ProtocolViolation
        );
        assert!(
            terminal_error
                .message
                .as_deref()
                .is_some_and(|message| message.contains("without ACK progress")),
            "got {:?}",
            terminal_error.message
        );
    }

    #[test]
    fn repeated_reject_of_a_later_in_flight_frame_still_escalates_to_poison() {
        // Poison escalation keys on the rejected frame, not the queue head.
        // Inside a deferred group the head is unackable until the committing
        // frame lands, so a head-only rule would let a permanently rejected
        // mid-group frame reconnect forever without ever escalating.
        // The script alternates so every reject lands on fsn 1 and never on
        // the head: on each connection frame 0 goes unanswered (a deferred
        // frame) and frame 1 is rejected. A reject scripted against the head's
        // own send would be clamped to fsn 0 and strike the head instead,
        // which is what a head-keyed tracker already counts.
        let script: Vec<FakeSendResult> = (0..12)
            .flat_map(|_| {
                [
                    FakeSendResult::NoResponse,
                    FakeSendResult::RejectWire { wire_seq: 1 },
                ]
            })
            .collect();
        let mut driver = driver(FakeOrderedServer::scripted(script));
        driver.try_submit(b"first").unwrap();
        driver.try_submit(b"second").unwrap();

        let mut terminal = false;
        for _ in 0..64 {
            if driver.drive_once().unwrap() == DriveOutcome::Terminal {
                terminal = true;
                break;
            }
        }
        assert!(
            terminal,
            "a permanently rejected non-head frame must escalate rather than \
             reconnect forever; strikes={}",
            driver.send_core.poison_tracker.strikes()
        );
        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(
            terminal_error.category,
            QwpWsErrorCategory::ProtocolViolation
        );
        assert!(
            terminal_error
                .message
                .as_deref()
                .is_some_and(|message| message.contains("latest: fsn 1")),
            "the escalation must name the rejected frame, got {:?}",
            terminal_error.message
        );
    }

    #[test]
    fn retriable_rejection_event_agrees_with_pending_replay_status() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::AckWire { wire_seq: 0 },
            FakeSendResult::RejectWire { wire_seq: 1 },
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        driver.drive_once().unwrap();
        assert_eq!(driver.delivery_status(second).unwrap(), None);

        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Published { fsn: 0 },
                DriverEvent::Published { fsn: 1 },
                DriverEvent::Published { fsn: 2 },
                DriverEvent::Sent {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::CompletedThrough {
                    fsn: 0,
                    wire_seq: 0,
                },
                DriverEvent::Sent {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::Rejected {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::Reconnected {
                    reason: ReconnectReason::RetryableFailure,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Published { fsn: 1 }
        );
        assert_eq!(
            driver.receipt_status(third),
            QwpReceiptStatus::Published { fsn: 2 }
        );
    }

    #[test]
    fn retriable_reject_replays_from_rejected_frame_before_later_receipt() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::AckWire { wire_seq: 0 },
            FakeSendResult::RejectWire { wire_seq: 1 },
            FakeSendResult::AckWire { wire_seq: 2 },
        ]));
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();
        let third = driver.try_submit(b"third").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );

        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
        assert_eq!(
            driver.receipt_status(third),
            QwpReceiptStatus::Published { fsn: 2 }
        );
    }

    #[test]
    fn wait_keeps_receipt_pending_after_retriable_reject_until_replay_ack() {
        let mut driver = driver(FakeOrderedServer::scripted([FakeSendResult::RejectWire {
            wire_seq: 0,
        }]));
        let receipt = driver.try_submit(b"payload").unwrap();

        driver.drive_once().unwrap();

        assert_eq!(driver.delivery_status(receipt).unwrap(), None);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
    }

    #[test]
    fn retriable_server_error_is_pollable() {
        let mut driver = driver(FakeOrderedServer::scripted([FakeSendResult::RejectWire {
            wire_seq: 0,
        }]));
        let receipt = driver.try_submit(b"payload").unwrap();

        driver.drive_once().unwrap();
        assert_eq!(driver.delivery_status(receipt).unwrap(), None);

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::WriteError);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.status, Some(codec::WS_STATUS_WRITE_ERROR));
        assert_eq!(error.message.as_deref(), Some("fake write error"));
        assert_eq!(error.message_sequence, Some(0));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
        assert_eq!(driver.terminal_sender_error(), None);
        assert_eq!(driver.poll_sender_error(), None);
    }

    #[test]
    fn retriable_reject_poison_terminal_carries_last_server_error() {
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::RejectWire { wire_seq: 0 },
            FakeSendResult::RejectWire { wire_seq: 1 },
            FakeSendResult::RejectWire { wire_seq: 2 },
            FakeSendResult::RejectWire { wire_seq: 3 },
        ]));
        let (sink, callback_ran) = terminal_latch_asserting_sink(driver.store.lifecycle());
        driver.store.set_rejection_sink(Some(sink));
        let receipt = driver.try_submit(b"payload").unwrap();

        let mut outcome = driver.drive_once().unwrap();
        for _ in 0..8 {
            if outcome == DriveOutcome::Terminal {
                break;
            }
            outcome = driver.drive_once().unwrap();
        }
        assert_eq!(outcome, DriveOutcome::Terminal);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );

        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(
            terminal_error.category,
            QwpWsErrorCategory::ProtocolViolation
        );
        assert!(
            terminal_error.message.as_deref().is_some_and(|message| {
                message.contains("4 frame rejections without ACK progress")
                    && message.contains("fake write error")
            }),
            "poison terminal must carry the last server error, got: {:?}",
            terminal_error.message
        );
        assert!(callback_ran.load(Ordering::Acquire));
    }

    #[test]
    fn role_reject_never_terminalizes_and_never_strikes() {
        // A read-only / role reject (NOT_WRITABLE, e.g. a replica after an
        // in-place role switch) is a node-state verdict, not a frame verdict:
        // no matter how often it repeats it must neither count poison strikes
        // nor latch the store terminal. A transient all-replica window heals
        // by promotion; the zero-progress pace bounds the recycle rate, so
        // repeated rejects far past max_frame_rejections keep the queued data
        // published and replayable.
        let mut driver = driver(FakeOrderedServer::scripted([
            FakeSendResult::RejectWireNotWritable { wire_seq: 0 },
            FakeSendResult::RejectWireNotWritable { wire_seq: 1 },
            FakeSendResult::RejectWireNotWritable { wire_seq: 2 },
            FakeSendResult::RejectWireNotWritable { wire_seq: 3 },
            FakeSendResult::RejectWireNotWritable { wire_seq: 4 },
            FakeSendResult::RejectWireNotWritable { wire_seq: 5 },
        ]));
        let receipt = driver.try_submit(b"payload").unwrap();

        for _ in 0..12 {
            let outcome = driver.drive_once().unwrap();
            assert_ne!(
                outcome,
                DriveOutcome::Terminal,
                "a role reject must never terminalize"
            );
        }
        assert!(!driver.is_terminal());
        assert_eq!(
            driver.send_core.poison_tracker.strikes(),
            0,
            "role rejects are strike-exempt"
        );
        let status = driver.receipt_status(receipt);
        assert!(
            matches!(
                status,
                QwpReceiptStatus::Published { fsn: 0 } | QwpReceiptStatus::Sent { fsn: 0, .. }
            ),
            "the queued frame must stay replayable, got {status:?}"
        );
        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::NotWritable);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::RetriableOther);
    }

    #[test]
    fn poison_dwell_driver_holds_terminal_until_window_elapses() {
        // The 2s window buys stall headroom: the pre-sleep asserts require
        // the window not to elapse before the second drive, and a scheduler
        // stall of that size between adjacent statements does not happen. A
        // shorter window flaked on loaded CI machines.
        let mut driver = QwpWsCoreTestHarness::from_queue_with_rejection_limit_and_window(
            memory_queue(options(8, 1024)),
            FakeOrderedServer::scripted([
                FakeSendResult::RejectWire { wire_seq: 0 },
                FakeSendResult::RejectWire { wire_seq: 1 },
                FakeSendResult::RejectWire { wire_seq: 2 },
            ]),
            2,
            Duration::from_secs(2),
        );
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        );
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );

        std::thread::sleep(Duration::from_millis(2300));
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );

        let terminal_error = driver.terminal_sender_error().unwrap();
        assert!(
            terminal_error.message.as_deref().is_some_and(|message| {
                message.contains("3 frame rejections without ACK progress")
                    && message.contains("fake write error")
            }),
            "poison terminal must report actual strike count, got: {:?}",
            terminal_error.message
        );
    }

    #[test]
    fn server_close_before_any_send_does_not_strike() {
        let mut driver = QwpWsCoreTestHarness::from_queue_with_rejection_limit_and_window(
            memory_queue(options(8, 1024)),
            FakeOrderedServer::no_response(),
            1,
            Duration::ZERO,
        );
        driver.try_submit(b"payload").unwrap();

        match driver.send_core.transport_failure_action(
            &mut driver.store,
            TransportFailure::ServerClose(fake_transport_error("server close")),
        ) {
            QwpWsTransportFailureAction::Reconnect { reason, .. } => {
                assert_eq!(reason, ReconnectReason::Disconnect);
            }
            other => panic!("expected reconnect, got {other:?}"),
        }
        assert_eq!(driver.send_core.poison_tracker.strikes(), 0);
        assert!(!driver.is_terminal());
    }

    #[test]
    fn server_close_after_send_still_strikes() {
        let mut driver = QwpWsCoreTestHarness::from_queue_with_rejection_limit_and_window(
            memory_queue(options(8, 1024)),
            FakeOrderedServer::no_response(),
            1,
            Duration::ZERO,
        );
        driver.try_submit(b"payload").unwrap();

        assert!(matches!(
            driver.drive_send_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        match driver.send_core.transport_failure_action(
            &mut driver.store,
            TransportFailure::ServerClose(fake_transport_error("server close")),
        ) {
            QwpWsTransportFailureAction::Terminal(err) => {
                assert!(
                    err.msg()
                        .contains("was closed 1 times without ACK progress"),
                    "unexpected terminal error: {}",
                    err.msg()
                );
            }
            other => panic!("expected terminal, got {other:?}"),
        }
        assert!(driver.is_terminal());
    }

    #[test]
    fn sender_error_log_cursors_are_independent() {
        let mut log = SenderErrorLog::new(2);
        let error = sender_error(0);
        let pending = Arc::clone(&log.pending);
        assert!(!pending.load(Ordering::Acquire));

        log.push(error.clone());
        assert!(pending.load(Ordering::Acquire));

        assert_eq!(log.poll_notification(), Some(error.clone()));
        assert!(pending.load(Ordering::Acquire));
        assert_eq!(log.poll(), Some(error));
        assert!(!pending.load(Ordering::Acquire));
        assert_eq!(log.poll_notification(), None);
        assert_eq!(log.poll(), None);
        assert_eq!(log.dropped_total(), 0);
    }

    #[test]
    fn sender_error_log_drop_count_is_unified_across_cursors() {
        let mut log = SenderErrorLog::new(1);
        let first = sender_error(0);
        let second = sender_error(1);

        log.push(first.clone());
        assert_eq!(log.poll(), Some(first));

        log.push(second.clone());

        assert_eq!(log.dropped_total(), 1);
        assert_eq!(log.poll_notification(), Some(second.clone()));
        assert!(log.pending.load(Ordering::Acquire));
        assert_eq!(log.poll(), Some(second));
        assert!(!log.pending.load(Ordering::Acquire));
        log.push(sender_error(2));
        assert!(log.pending.load(Ordering::Acquire));
    }

    #[test]
    fn disabled_sender_error_log_never_reports_pending_entries() {
        let mut log = SenderErrorLog::new(0);
        log.push(sender_error(0));
        assert!(!log.pending.load(Ordering::Acquire));
        assert_eq!(log.poll(), None);
        assert_eq!(log.poll_notification(), None);
        assert_eq!(log.dropped_total(), 1);
    }

    #[test]
    fn terminal_qwp_server_error_is_pollable_after_terminalization() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let (sink, callback_ran) = terminal_latch_asserting_sink(driver.store.lifecycle());
        driver.store.set_rejection_sink(Some(sink));
        let receipt = driver.try_submit(b"payload").unwrap();
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Sent(_)
        ));
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 0,
                error: QwpServerError {
                    status: codec::WS_STATUS_PARSE_ERROR,
                    message: "bad payload".to_string(),
                    error: error::fmt!(InvalidApiCall, "QWP parse error: bad payload"),
                },
            });

        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Terminal);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );

        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(terminal_error.category, QwpWsErrorCategory::ParseError);
        assert_eq!(terminal_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(terminal_error.status, Some(codec::WS_STATUS_PARSE_ERROR));
        assert_eq!(terminal_error.message.as_deref(), Some("bad payload"));
        assert_eq!(terminal_error.message_sequence, Some(0));
        assert_eq!(terminal_error.from_fsn, 0);
        assert_eq!(terminal_error.to_fsn, 0);

        let latched_error = driver.terminal_error().unwrap();
        assert_eq!(latched_error.code(), ErrorCode::ServerRejection);
        assert_eq!(latched_error.qwp_ws_rejection(), Some(terminal_error));

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::ParseError);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(error.status, Some(codec::WS_STATUS_PARSE_ERROR));
        assert_eq!(error.message.as_deref(), Some("bad payload"));
        assert_eq!(error.message_sequence, Some(0));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
        assert_eq!(driver.terminal_sender_error(), Some(&error));
        assert!(callback_ran.load(Ordering::Acquire));
    }

    #[test]
    fn protocol_violation_error_records_unresolved_fsn_span() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let (sink, callback_ran) = terminal_latch_asserting_sink(driver.store.lifecycle());
        driver.store.set_rejection_sink(Some(sink));
        driver.try_submit(b"first").unwrap();
        driver.try_submit(b"second").unwrap();

        assert_eq!(
            driver
                .send_core
                .apply_transport_failure(
                    &mut driver.store,
                    TransportFailure::ProtocolViolation {
                        close_code: Some(1002),
                        reason: "bad frame".to_string(),
                    },
                )
                .unwrap(),
            DriveOutcome::Terminal
        );

        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(
            terminal_error.category,
            QwpWsErrorCategory::ProtocolViolation
        );
        assert_eq!(terminal_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(terminal_error.status, None);
        assert_eq!(terminal_error.message_sequence, None);
        assert_eq!(terminal_error.from_fsn, 0);
        assert_eq!(terminal_error.to_fsn, 1);
        assert!(
            terminal_error
                .message
                .as_deref()
                .unwrap()
                .contains("bad frame")
        );
        assert!(callback_ran.load(Ordering::Acquire));

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::ProtocolViolation);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(error.status, None);
        assert_eq!(error.message_sequence, None);
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 1);
        assert!(error.message.unwrap().contains("bad frame"));
    }

    #[test]
    fn sender_error_overflow_drops_oldest_error() {
        let mut driver = driver_with_event_capacity(
            FakeOrderedServer::scripted([
                FakeSendResult::RejectWire { wire_seq: 0 },
                FakeSendResult::RejectWire { wire_seq: 1 },
            ]),
            1,
        );
        driver.try_submit(b"first").unwrap();
        driver.try_submit(b"second").unwrap();

        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        ));
        assert!(matches!(
            driver.drive_once().unwrap(),
            DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            }
        ));

        assert_eq!(driver.sender_errors_dropped_total(), 1);
        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.from_fsn, 0);
        assert_eq!(driver.poll_sender_error(), None);
    }

    #[test]
    fn delivery_status_returns_completed_for_completed_receipts() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());
        let receipt = driver.try_submit(b"payload").unwrap();
        driver.drive_once().unwrap();

        assert_eq!(
            driver.delivery_status(receipt).unwrap(),
            Some(DeliveryOutcome::Completed)
        );
    }

    #[test]
    fn completed_receipt_is_observable_without_redriving() {
        let mut driver = driver(FakeOrderedServer::ack_each_send());
        let receipt = driver.try_submit(b"payload").unwrap();
        driver.drive_once().unwrap();

        assert_eq!(
            driver.delivery_status(receipt).unwrap(),
            Some(DeliveryOutcome::Completed)
        );
        assert_eq!(driver.drive_once().unwrap(), DriveOutcome::Idle);
    }

    #[test]
    fn delivery_status_unknown_receipt_is_api_error() {
        let driver = driver(FakeOrderedServer::ack_each_send());

        assert_eq!(
            driver.delivery_status(QwpReceipt { fsn: 99 }),
            Err(DriverError::UnknownReceipt { fsn: 99 })
        );
    }

    #[test]
    fn pending_receipt_status_after_drive_without_ack() {
        let mut driver = driver(FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"payload").unwrap();

        driver.drive_once().unwrap();

        assert_eq!(driver.delivery_status(receipt).unwrap(), None);
        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        );
    }

    #[test]
    fn drive_receive_once_ignores_ack_before_send_like_java() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(FakeServerResponse::Ack { wire_seq: 0 });
        let mut driver = driver(server);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.drive_receive_once(), Ok(DriveOutcome::Progress));

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);
        assert_eq!(driver.poll_sender_error(), None);
    }

    #[test]
    fn drive_receive_once_terminalizes_presend_schema_reject_without_ack_advance() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(FakeServerResponse::Reject {
            wire_seq: 42,
            error: schema_mismatch_error("pre-send schema mismatch"),
        });
        let mut driver = driver(server);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.drive_receive_once(), Ok(DriveOutcome::Terminal));

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);
        assert!(driver.terminal_sender_error().is_some());

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::SchemaMismatch);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(error.status, Some(codec::WS_STATUS_SCHEMA_MISMATCH));
        assert_eq!(error.message.as_deref(), Some("pre-send schema mismatch"));
        assert_eq!(error.message_sequence, Some(42));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
    }

    #[test]
    fn drive_receive_once_reconnects_presend_retryable_reject_without_ack_advance() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(FakeServerResponse::Reject {
            wire_seq: 42,
            error: write_error("pre-send write failure"),
        });
        let mut driver = driver(server);
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(
            driver.drive_receive_once(),
            Ok(DriveOutcome::Reconnected {
                reason: ReconnectReason::RetryableFailure
            })
        );

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Published { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);
        assert_eq!(driver.terminal_sender_error(), None);

        let error = driver.poll_sender_error().unwrap();
        assert_eq!(error.category, QwpWsErrorCategory::WriteError);
        assert_eq!(error.applied_policy, QwpWsErrorPolicy::Retriable);
        assert_eq!(error.status, Some(codec::WS_STATUS_WRITE_ERROR));
        assert_eq!(error.message.as_deref(), Some("pre-send write failure"));
        assert_eq!(error.message_sequence, Some(42));
        assert_eq!(error.from_fsn, 0);
        assert_eq!(error.to_fsn, 0);
    }

    #[test]
    fn drive_receive_once_terminalizes_presend_terminal_reject_without_ack_advance_like_java() {
        let mut server = FakeOrderedServer::no_response();
        server.push_response(FakeServerResponse::Reject {
            wire_seq: 7,
            error: QwpServerError {
                status: codec::WS_STATUS_PARSE_ERROR,
                message: "bad pre-send payload".to_string(),
                error: error::fmt!(InvalidApiCall, "QWP parse error: bad pre-send payload"),
            },
        });
        let mut driver = driver(server);
        let (sink, callback_ran) = terminal_latch_asserting_sink(driver.store.lifecycle());
        driver.store.set_rejection_sink(Some(sink));
        let receipt = driver.try_submit(b"payload").unwrap();

        assert_eq!(driver.drive_receive_once(), Ok(DriveOutcome::Terminal));

        assert_eq!(
            driver.receipt_status(receipt),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        assert_eq!(driver.acked_fsn(), None);

        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(terminal_error.category, QwpWsErrorCategory::ParseError);
        assert_eq!(terminal_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(terminal_error.message_sequence, Some(7));
        assert_eq!(terminal_error.from_fsn, 0);
        assert_eq!(terminal_error.to_fsn, 0);
        assert!(callback_ran.load(Ordering::Acquire));
    }

    /// Brings a sender to a new connection after a flush stopped part way:
    /// frame 0 confirmed or not, frames 1 and 2 given up (`abandon_from(1)`),
    /// and nothing sent on the new connection, so a reject the server sends
    /// now (of a symbol-dictionary catch-up, say) names no frame of it.
    fn reconnected_after_an_abandoned_flush(
        confirm_frame_0: bool,
        max_frame_rejections: usize,
    ) -> FakeDriver {
        let mut driver = QwpWsCoreTestHarness::from_queue_with_rejection_limit_and_window(
            memory_queue(options(8, 1024)),
            FakeOrderedServer::scripted([if confirm_frame_0 {
                FakeSendResult::AckSent
            } else {
                FakeSendResult::NoResponse
            }]),
            max_frame_rejections,
            Duration::ZERO,
        );
        driver.try_submit(b"before").unwrap();
        driver.drive_once().unwrap();
        assert_eq!(driver.acked_fsn(), confirm_frame_0.then_some(0));
        driver.try_submit(b"abandoned-1").unwrap();
        driver.try_submit(b"abandoned-2").unwrap();
        assert!(!driver.store.progress_view().abandon_from(1));
        assert_eq!(
            driver.send_core.apply_transport_failure(
                &mut driver.store,
                TransportFailure::Disconnect(fake_transport_error("dropped after the abort")),
            ),
            Ok(DriveOutcome::Reconnected {
                reason: ReconnectReason::Disconnect
            })
        );
        assert_eq!(driver.send_core.transport.sent_frames().len(), 1);
        assert_eq!(driver.counters().total_reconnect_attempts, 1);
        driver
    }

    #[test]
    fn a_presend_reject_when_every_unconfirmed_frame_is_abandoned_is_only_reported() {
        for error in [
            schema_mismatch_error("pre-send schema mismatch"),
            write_error("pre-send write failure"),
            not_writable_error("pre-send not writable"),
        ] {
            let status = error.status;
            // A rejection limit of one: a single poison strike would stop the
            // sender for good.
            let mut driver = reconnected_after_an_abandoned_flush(true, 1);
            driver
                .send_core
                .transport
                .push_response(TransportResponse::Reject {
                    wire_seq: 42,
                    error,
                });

            // A response was read: the receive step reports progress, not a
            // reconnect or a stop.
            assert_eq!(
                driver.drive_receive_once(),
                Ok(DriveOutcome::Progress),
                "status {status}"
            );

            assert!(!driver.is_terminal(), "status {status}");
            assert_eq!(driver.terminal_sender_error(), None, "status {status}");
            assert!(
                driver.send_core.pending_reconnect.is_none(),
                "status {status}"
            );
            assert_eq!(
                driver.counters().total_reconnect_attempts,
                1,
                "status {status}"
            );
            assert_eq!(
                driver.send_core.poison_tracker.strikes(),
                0,
                "status {status}"
            );
            assert_eq!(
                driver.last_server_error().map(|error| error.status),
                Some(status)
            );
            let error = driver.poll_sender_error().unwrap();
            assert_eq!(error.status, Some(status));
            assert_eq!(error.message_sequence, Some(42));
            assert_eq!(error.from_fsn, 1);
            assert_eq!(error.to_fsn, 2);
            assert_eq!(driver.poll_sender_error(), None);
            assert_eq!(driver.acked_fsn(), Some(0));
            assert_eq!(driver.published_fsn(), Some(2));

            assert_eq!(driver.drive_once(), Ok(DriveOutcome::Idle));
            assert_eq!(driver.send_core.transport.sent_frames().len(), 1);
        }
    }

    #[test]
    fn a_presend_reject_with_an_unconfirmed_frame_before_the_abandoned_ones_stops_the_sender() {
        let mut driver = reconnected_after_an_abandoned_flush(false, 1);
        driver
            .send_core
            .transport
            .push_response(TransportResponse::Reject {
                wire_seq: 42,
                error: schema_mismatch_error("pre-send schema mismatch"),
            });

        assert_eq!(driver.drive_receive_once(), Ok(DriveOutcome::Terminal));

        assert_eq!(
            driver.receipt_status(QwpReceipt { fsn: 0 }),
            QwpReceiptStatus::Terminal { fsn: 0 }
        );
        let terminal_error = driver.terminal_sender_error().unwrap();
        assert_eq!(terminal_error.category, QwpWsErrorCategory::SchemaMismatch);
        assert_eq!(terminal_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(terminal_error.message_sequence, Some(42));
        assert_eq!(terminal_error.from_fsn, 0);
        assert_eq!(terminal_error.to_fsn, 2);
    }

    #[test]
    fn event_ring_overflow_drops_old_events_without_corrupting_receipt_status() {
        let mut driver = driver_with_event_capacity(FakeOrderedServer::ack_each_send(), 2);
        let first = driver.try_submit(b"first").unwrap();
        let second = driver.try_submit(b"second").unwrap();

        driver.drive_once().unwrap();
        driver.drive_once().unwrap();
        assert_eq!(
            driver.delivery_status(first).unwrap(),
            Some(DeliveryOutcome::Completed)
        );
        assert_eq!(
            driver.delivery_status(second).unwrap(),
            Some(DeliveryOutcome::Completed)
        );

        assert_eq!(driver.events_dropped_total(), 4);
        assert_eq!(
            drain_events(&mut driver),
            vec![
                DriverEvent::Sent {
                    fsn: 1,
                    wire_seq: 1,
                },
                DriverEvent::CompletedThrough {
                    fsn: 1,
                    wire_seq: 1,
                },
            ]
        );
        assert_eq!(
            driver.receipt_status(first),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
        assert_eq!(
            driver.receipt_status(second),
            QwpReceiptStatus::Completed { fsn: 1 }
        );
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DisconnectTraceOp {
        Disconnect,
        Restart(ReconnectReason),
    }

    struct DisconnectOrderTransport {
        ops: Vec<DisconnectTraceOp>,
        responses: VecDeque<Result<TransportPoll, TransportFailure>>,
        next_send_failure: Option<TransportFailure>,
        max_batch_size: usize,
        fail_restart: Option<Error>,
    }

    impl DisconnectOrderTransport {
        fn new() -> Self {
            Self {
                ops: Vec::new(),
                responses: VecDeque::new(),
                next_send_failure: None,
                max_batch_size: 0,
                fail_restart: None,
            }
        }
    }

    impl QwpWsCoreTransport for DisconnectOrderTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            self.responses
                .pop_front()
                .unwrap_or(Ok(TransportPoll::Idle))
        }

        fn send_frame(
            &mut self,
            _frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            if let Some(failure) = self.next_send_failure.take() {
                return Err(failure);
            }
            Ok(TransportSendResult::NoResponse)
        }

        fn disconnect(&mut self) {
            self.ops.push(DisconnectTraceOp::Disconnect);
        }

        fn restart_connection(&mut self, reason: ReconnectReason) -> Result<(), DriverError> {
            self.ops.push(DisconnectTraceOp::Restart(reason));
            if let Some(err) = self.fail_restart.clone() {
                return Err(DriverError::Transport(err));
            }
            Ok(())
        }

        fn server_max_batch_size(&self) -> usize {
            self.max_batch_size
        }
    }

    fn make_single_symbol_delta_frame(symbol: &str, delta_start: u32) -> Vec<u8> {
        // Minimal valid QWP v1 header with FLAG_DELTA_SYMBOL_DICT so
        // `frame_delta_start` and `SentDictMirror` recognize the frame.
        let mut out = Vec::new();
        out.extend_from_slice(b"QWP1");
        out.push(1); // version
        out.push(0x08); // FLAG_DELTA_SYMBOL_DICT
        out.extend_from_slice(&0u16.to_le_bytes()); // table_count = 0
        let payload_len_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let body_start = out.len();
        // LEB128 delta_start, count = 1, symbol len + bytes
        let mut v = u64::from(delta_start);
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out.push(1); // count = 1
        out.push(symbol.len() as u8);
        out.extend_from_slice(symbol.as_bytes());
        let payload_len = (out.len() - body_start) as u32;
        out[payload_len_pos..payload_len_pos + 4].copy_from_slice(&payload_len.to_le_bytes());
        out
    }

    #[test]
    fn begin_reconnect_and_terminal_exits_disconnect_immediately_before_backoff() {
        let policy = ReconnectPolicy::bounded(
            Duration::from_secs(30),
            Duration::from_millis(50),
            Duration::from_secs(1),
        );

        // Call site 1: `apply_response` -> Reject (`WS_STATUS_NOT_WRITABLE` 0x0C with defer_reconnect=true).
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport
            .responses
            .push_back(Ok(TransportPoll::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: QwpServerError {
                    status: codec::WS_STATUS_NOT_WRITABLE,
                    message: "not primary".into(),
                    error: Error::new(ErrorCode::ServerFlushError, "not primary"),
                },
            })));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = store.try_submit(b"row0").unwrap();
        assert!(matches!(
            send_core.drive_send_once(&mut store),
            Ok(DriveOutcome::Sent(_))
        ));
        let poll = send_core.try_poll_response().unwrap();
        let TransportPoll::Response(resp) = poll else {
            panic!("expected reject response");
        };
        let outcome = send_core
            .finish_response_defer_reconnect(&mut store, resp)
            .unwrap();
        assert!(matches!(outcome, DriveOutcome::ReconnectDelay { .. }));
        // Socket MUST be disconnected before any backoff sleep or restart_connection.
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Call site 2: `record_presend_reject` (catch-up reject with pace > 0).
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport
            .responses
            .push_back(Ok(TransportPoll::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: QwpServerError {
                    status: codec::WS_STATUS_WRITE_ERROR,
                    message: "presend busy".into(),
                    error: Error::new(ErrorCode::ServerFlushError, "presend busy"),
                },
            })));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = store.try_submit(b"row0").unwrap();
        let outcome = send_core.drive_receive_once(&mut store).unwrap();
        assert!(matches!(outcome, DriveOutcome::ReconnectDelay { .. }));
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Call site 3: `drive_send_available` -> `CatchUpDriveError::RetryConnection`
        // (catch-up entry exceeds server_max_batch_size).
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport.max_batch_size = 16; // Smaller than catch-up frame with a 20-byte symbol.
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let mut seed = Vec::new();
        seed.push(20u8);
        seed.extend_from_slice(&[b'a'; 20]);
        send_core.enable_delta_dict(&seed, 1);
        let _ = store.try_submit(b"row0").unwrap();
        let outcome = send_core.drive_send_once(&mut store).unwrap();
        assert!(matches!(outcome, DriveOutcome::ReconnectDelay { .. }));
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Call site 4: `apply_transport_failure` -> `TransportFailure::Disconnect` with
        // failing restart (so Disconnect runs BEFORE Restart).
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport.next_send_failure = Some(TransportFailure::Disconnect(Error::new(
            ErrorCode::SocketError,
            "peer reset",
        )));
        transport.fail_restart = Some(Error::new(ErrorCode::DiscoveryUnavailable, "no primary"));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = store.try_submit(b"row0").unwrap();
        let outcome = send_core.drive_send_once(&mut store).unwrap();
        assert!(matches!(outcome, DriveOutcome::ReconnectDelay { .. }));
        assert_eq!(
            send_core.transport.ops,
            vec![
                DisconnectTraceOp::Disconnect,
                DisconnectTraceOp::Restart(ReconnectReason::Disconnect),
            ]
        );

        // Call site 5: direct `QwpWsSendCore::begin_reconnect` (used by SyncQwpWsRunnerCore).
        let transport = DisconnectOrderTransport::new();
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = send_core.begin_reconnect(
            "QWP/WebSocket reconnect",
            ReconnectReason::NotWritable,
            Error::new(ErrorCode::SocketError, "demoted"),
        );
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Terminal exit paths also call `disconnect()` immediately.
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport.next_send_failure = Some(TransportFailure::Terminal(Error::new(
            ErrorCode::DiscoveryRefused,
            "binding refused",
        )));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = store.try_submit(b"row0").unwrap();
        assert_eq!(
            send_core.drive_send_once(&mut store).unwrap(),
            DriveOutcome::Terminal
        );
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Terminal server rejection (schema mismatch) disconnects immediately.
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let mut transport = DisconnectOrderTransport::new();
        transport
            .responses
            .push_back(Ok(TransportPoll::Response(TransportResponse::Reject {
                wire_seq: 0,
                error: schema_mismatch_error("bad schema"),
            })));
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let _ = store.try_submit(b"row0").unwrap();
        let _ = send_core.drive_send_once(&mut store).unwrap();
        assert_eq!(
            send_core.drive_receive_once(&mut store).unwrap(),
            DriveOutcome::Terminal
        );
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);

        // Torn dictionary terminal exit disconnects immediately.
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let transport = DisconnectOrderTransport::new();
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new(transport, policy);
        let torn = make_single_symbol_delta_frame("sym", 5);
        let _ = store.try_submit(&torn).unwrap();
        assert_eq!(
            send_core.drive_send_once(&mut store).unwrap(),
            DriveOutcome::Terminal
        );
        assert_eq!(send_core.transport.ops, vec![DisconnectTraceOp::Disconnect]);
    }

    #[test]
    fn feature_002_error_classification_table_invariants() {
        use crate::error::ManagedHandshakeRefusal;

        let unavailable = Error::new(ErrorCode::DiscoveryUnavailable, "no active primary");
        assert!(!reconnect_error_is_terminal(&unavailable));
        assert!(!reconnect_error_is_terminal_when_established(&unavailable));
        assert!(!reconnect_error_is_foreground_terminal(&unavailable));

        let refused = Error::new(ErrorCode::DiscoveryRefused, "binding refused");
        assert!(reconnect_error_is_terminal(&refused));
        assert!(reconnect_error_is_terminal_when_established(&refused));
        assert!(reconnect_error_is_foreground_terminal(&refused));

        let retriable_mhr = Error::new(ErrorCode::ManagedHandshakeRefused, "409 conflict")
            .with_managed_handshake_refusal(ManagedHandshakeRefusal::new(
                true,
                Some(409),
                Some("superseded".into()),
                None,
            ));
        assert!(!reconnect_error_is_terminal(&retriable_mhr));
        assert!(!reconnect_error_is_terminal_when_established(
            &retriable_mhr
        ));
        assert!(!reconnect_error_is_foreground_terminal(&retriable_mhr));

        let non_retriable_mhr = Error::new(
            ErrorCode::ManagedHandshakeRefused,
            "503 unsupported_configuration",
        )
        .with_managed_handshake_refusal(ManagedHandshakeRefusal::new(
            false,
            Some(503),
            Some("unsupported_configuration".into()),
            None,
        ));
        assert!(reconnect_error_is_terminal(&non_retriable_mhr));
        assert!(reconnect_error_is_terminal_when_established(
            &non_retriable_mhr
        ));
        assert!(reconnect_error_is_foreground_terminal(&non_retriable_mhr));

        // Fail closed if ManagedHandshakeRefused arrives without refusal payload.
        let bare_mhr = Error::new(ErrorCode::ManagedHandshakeRefused, "bare refusal");
        assert!(reconnect_error_is_terminal(&bare_mhr));
        assert!(reconnect_error_is_terminal_when_established(&bare_mhr));
        assert!(reconnect_error_is_foreground_terminal(&bare_mhr));

        // Discovery ProtocolError (fork and non-fork) is terminal; binary QWP decode is unchanged.
        let discovery_proto =
            Error::new(ErrorCode::ProtocolError, "bad mc/1").with_discovery_protocol_error();
        assert!(reconnect_error_is_terminal(&discovery_proto));
        assert!(reconnect_error_is_terminal_when_established(
            &discovery_proto
        ));
        assert!(reconnect_error_is_foreground_terminal(&discovery_proto));

        let raft_fork = Error::new(ErrorCode::ProtocolError, "raft fork").with_raft_history_fork();
        assert!(reconnect_error_is_terminal(&raft_fork));
        assert!(reconnect_error_is_terminal_when_established(&raft_fork));
        assert!(reconnect_error_is_foreground_terminal(&raft_fork));

        let qwp_binary_proto = Error::new(ErrorCode::ProtocolError, "truncated QWP frame");
        assert!(!reconnect_error_is_terminal(&qwp_binary_proto));
        assert!(!reconnect_error_is_terminal_when_established(
            &qwp_binary_proto
        ));
        assert!(!reconnect_error_is_foreground_terminal(&qwp_binary_proto));

        let cancelled = Error::new(ErrorCode::Cancelled, "shutdown");
        assert!(reconnect_error_is_terminal(&cancelled));
        assert!(reconnect_error_is_terminal_when_established(&cancelled));
        assert!(reconnect_error_is_foreground_terminal(&cancelled));

        // Coordinator and data-plane TlsError: fail fast in foreground/sync/borrow,
        // retry with cert/CA reload in async startup and established SF reconnects.
        let coord_tls =
            Error::new(ErrorCode::TlsError, "coord cert rejected").with_coordinator_tls_error();
        assert!(!reconnect_error_is_terminal(&coord_tls));
        assert!(!reconnect_error_is_terminal_when_established(&coord_tls));
        assert!(reconnect_error_is_foreground_terminal(&coord_tls));

        let data_tls = Error::new(ErrorCode::TlsError, "SAN mismatch");
        assert!(!reconnect_error_is_terminal(&data_tls));
        assert!(!reconnect_error_is_terminal_when_established(&data_tls));
        assert!(reconnect_error_is_foreground_terminal(&data_tls));

        // Data-plane SocketError / ConnectTimeout stay retryable everywhere.
        for transient in [
            Error::new(ErrorCode::SocketError, "connection reset"),
            Error::new(ErrorCode::ConnectTimeout, "dial timed out"),
        ] {
            assert!(!reconnect_error_is_terminal(&transient));
            assert!(!reconnect_error_is_terminal_when_established(&transient));
            assert!(!reconnect_error_is_foreground_terminal(&transient));
        }
    }

    #[test]
    fn durable_ack_replicated_prunes_only_on_0x02_never_on_0x00_or_0x0e() {
        let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 64 * 1024,
            max_bytes: 256 * 1024,
        })
        .unwrap();
        let transport = DisconnectOrderTransport::new();
        let mut store = QwpWsPublicationStore::new(queue, DEFAULT_EVENT_CAPACITY);
        let mut send_core = QwpWsSendCore::new_with_durable_ack(
            transport,
            ReconnectPolicy::no_backoff(Duration::from_secs(5)),
            DurableAckTiers::LegacyReplicated,
        );

        let receipt = store.try_submit(b"managed-batch-0").unwrap();
        assert!(matches!(
            send_core.drive_send_once(&mut store),
            Ok(DriveOutcome::Sent(_))
        ));

        // Encode WS_STATUS_OK (0x00) for seq=0 with table "trades" seq_txn=7.
        let ok_payload = qwp_ok_payload_with_table_entries(0, &[("trades", 7)]);
        let ok_resp = decode_durable_transport_response(&ok_payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            send_core.finish_response(&mut store, ok_resp).unwrap(),
            DriveOutcome::Idle
        );
        // 0x00 must NOT prune retained durable state.
        assert_eq!(store.completed_fsn(), None);
        assert!(send_core.has_pending_durable_ack());
        assert!(matches!(
            send_core.receipt_status(&store, receipt),
            QwpReceiptStatus::Sent {
                fsn: 0,
                wire_seq: 0
            }
        ));

        // Encode WS_STATUS_LOCAL_DURABLE_ACK (0x0E) for table "trades" seq_txn=7.
        let mut local_payload = vec![codec::WS_STATUS_LOCAL_DURABLE_ACK];
        append_table_seq_txns(&mut local_payload, &[("trades", 7)]);
        let local_resp = decode_durable_transport_response(&local_payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            send_core.finish_response(&mut store, local_resp).unwrap(),
            DriveOutcome::Idle
        );
        // 0x0E must NOT prune retained durable state in managed replicated mode.
        assert_eq!(store.completed_fsn(), None);
        assert!(send_core.has_pending_durable_ack());

        // Encode WS_STATUS_DURABLE_ACK (0x02) for table "trades" seq_txn=7.
        let durable_payload = qwp_durable_ack_payload(&[("trades", 7)]);
        let durable_resp = decode_durable_transport_response(&durable_payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            send_core.finish_response(&mut store, durable_resp).unwrap(),
            DriveOutcome::Acked { wire_seq: 0 }
        );
        // 0x02 advances the watermark and prunes retained durable state.
        assert_eq!(store.completed_fsn(), Some(0));
        assert!(!send_core.has_pending_durable_ack());
        assert_eq!(
            send_core.receipt_status(&store, receipt),
            QwpReceiptStatus::Completed { fsn: 0 }
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn blocking_transport_managed_context_disconnect_once_and_d40_quorum_loss_survival() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        use std::num::NonZeroU64;

        use crate::discovery::{
            Binding, DiscoveryOutcome, GrantRef, Incarnation, IntentRef, ObservedScopePins,
            ParsedQwpOrigin, ReasonCode, Scope, TlsPeerName, WatchHandle, WatchListener,
            WatchNotification,
        };
        use crate::ingress::CertificateAuthority;
        use crate::ingress::conf::ConfigSetting;
        use crate::ingress::conn_events::{
            ConnectionEvent, ConnectionEventKind, ConnectionEventSource,
        };
        use crate::ws::nosigpipe::NoSigpipeTcp;

        use super::super::qwp_ws_managed_fencer::ManagedFencerWatchListener;

        struct QuorumLossClient {
            lookups: AtomicUsize,
        }

        impl DiscoveryClient for QuorumLossClient {
            fn lookup_fresh(
                &self,
                _timeout: Duration,
                _abort: &LookupAbortHandle,
            ) -> DiscoveryOutcome {
                self.lookups.fetch_add(1, Ordering::Relaxed);
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "coordinator quorum lost".to_owned(),
                }
            }

            fn watch(
                &self,
                _after_cursor: Option<crate::discovery::Cursor>,
                _attach_delay: Duration,
                _listener: Arc<dyn WatchListener>,
                _parent_stop: Option<LookupAbortHandle>,
            ) -> crate::Result<WatchHandle> {
                Ok(WatchHandle::noop())
            }

            fn pinned_scope(&self) -> ObservedScopePins {
                ObservedScopePins::default()
            }

            fn close(&self) {}
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_tcp = TcpStream::connect(addr).unwrap();
        let (mut server_tcp, _) = listener.accept().unwrap();
        server_tcp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let recorded: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_cb = Arc::clone(&recorded);
        let events = Arc::new(ConnectionEventSource::new(
            Arc::new(move |ev: &ConnectionEvent| {
                recorded_cb.lock().unwrap().push(ev.clone());
            }),
            32,
        ));

        let qwp_ws = QwpWsConfig {
            connect_timeout: ConfigSetting::new_specified(Some(Duration::from_millis(120))),
            request_durable_ack: ConfigSetting::new_specified(DurableAckTiers::LegacyReplicated),
            conn_events: Some(Arc::clone(&events)),
            ..Default::default()
        };

        let client = Arc::new(QuorumLossClient {
            lookups: AtomicUsize::new(0),
        });
        let fencer = ManagedConnectFencer::new();
        #[cfg(feature = "tls-webpki-certs")]
        let ca = CertificateAuthority::WebpkiRoots;
        #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
        let ca = CertificateAuthority::OsRoots;
        let roots = Arc::new(TlsRootsReloader::new(None, None, ca).unwrap());
        let attempt_abort_slot = Arc::new(Mutex::new(None));
        let root_abort = LookupAbortHandle::new();

        let managed = ManagedTransportContext {
            client: client.clone(),
            fencer: fencer.clone(),
            roots,
            attach_delay: Duration::from_millis(1_000),
            attempt_abort_slot: Arc::clone(&attempt_abort_slot),
            root_abort: root_abort.clone(),
            addr_offset: 0,
        };
        let binding = Arc::new(Binding {
            scope: Scope {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                cluster: "prod".to_owned(),
                storage_namespace:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_owned(),
            },
            database_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            active_intent: IntentRef {
                operation_id: "op-1".to_owned(),
                intent_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            },
            epoch: NonZeroU64::new(1).unwrap(),
            grant: GrantRef {
                operation_id: "grant-1".to_owned(),
                order: NonZeroU64::new(1).unwrap(),
                owner: Incarnation {
                    node_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                    generation: NonZeroU64::new(1).unwrap(),
                },
            },
            endpoint_revision: NonZeroU64::new(1).unwrap(),
            qwp_origin: ParsedQwpOrigin::parse("wss://primary-1.example:9000").unwrap(),
            tls_identity: TlsPeerName::parse("primary-1.example").unwrap(),
        });
        let connected = ManagedWriteConnectSuccess {
            stream: WsStream::Plain(NoSigpipeTcp::new(client_tcp).unwrap()),
            negotiated_version: 1,
            server_max_batch_size: 4096,
            leftover: Vec::new(),
            binding,
            endpoint_host: "primary-1.example".to_owned(),
            endpoint_port: "9000".to_owned(),
        };

        let mut transport = BlockingQwpWsTransport::from_connected_managed(
            managed,
            QwpWsConnectKind::Foreground,
            qwp_ws,
            None,
            Arc::new(AtomicUsize::new(0)),
            None,
            connected,
        );
        assert!(transport.is_connected());
        assert_eq!(
            transport.active_endpoint(),
            Some(("primary-1.example", "9000"))
        );
        assert!(!transport.disconnect_emitted());
        assert_eq!(
            transport.managed_context().unwrap().attach_delay,
            Duration::from_millis(1_000)
        );

        // Coordinator quorum loss on watch must not drop the established live socket.
        let watch_listener = ManagedFencerWatchListener::new(fencer);
        watch_listener.on_notification(WatchNotification::ConnectivityChanged {
            connected: false,
            resnapshotting: true,
        });
        assert!(transport.is_connected());
        assert!(!transport.disconnect_emitted());

        // Immediate pre-backoff disconnect drops the socket (peer observes EOF immediately)
        // and emits Disconnected once; a second disconnect is idempotent.
        transport.disconnect();
        assert!(!transport.is_connected());
        assert!(transport.disconnect_emitted());
        let mut buf = [0u8; 8];
        assert_eq!(server_tcp.read(&mut buf).unwrap(), 0);
        transport.disconnect();

        // Reconnect during quorum loss fails closed with DiscoveryUnavailable (no cached fallback)
        // and clears attempt_abort_slot before returning.
        let err = transport
            .restart_connection_bounded(
                ReconnectReason::Disconnect,
                Some(Duration::from_millis(120)),
            )
            .unwrap_err();
        match err {
            DriverError::Transport(err) => {
                assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
            }
            other => panic!("expected DriverError::Transport(DiscoveryUnavailable), got {other:?}"),
        }
        assert!(client.lookups.load(Ordering::Relaxed) >= 1);
        assert!(!transport.is_connected());
        assert!(attempt_abort_slot.lock().unwrap().is_none());

        // Wait for the asynchronous event dispatcher thread to deliver Connected,
        // Disconnected, and at least one pre-dial EndpointAttemptFailed before close().
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while events.delivered() < 3 && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        events.close();
        let seen = recorded.lock().unwrap();
        assert!(
            seen.iter().any(|ev| {
                ev.kind == ConnectionEventKind::Connected
                    && ev.host.as_deref() == Some("primary-1.example")
                    && ev.port.as_deref() == Some("9000")
            }),
            "expected Connected event with discovered endpoint, got {seen:?}"
        );
        let disconnect_events: Vec<&ConnectionEvent> = seen
            .iter()
            .filter(|ev| ev.kind == ConnectionEventKind::Disconnected)
            .collect();
        assert_eq!(
            disconnect_events.len(),
            1,
            "Disconnected must fire exactly once, got {disconnect_events:?}"
        );
        assert_eq!(
            disconnect_events[0].host.as_deref(),
            Some("primary-1.example")
        );
        assert_eq!(disconnect_events[0].port.as_deref(), Some("9000"));
        assert!(
            seen.iter().any(|ev| {
                ev.kind == ConnectionEventKind::EndpointAttemptFailed
                    && ev.host.as_deref() == Some("")
                    && ev.port.as_deref() == Some("")
                    && ev.cause_code == Some(ErrorCode::DiscoveryUnavailable)
            }),
            "expected pre-dial EndpointAttemptFailed with empty host/port and DiscoveryUnavailable, got {seen:?}"
        );
    }

    #[test]
    fn reconnect_state_preserves_same_cycle_refusal_without_carrying_across_cycles() {
        use crate::error::ManagedHandshakeRefusal;

        let make_retriable_refusal = || {
            Error::new(
                ErrorCode::ManagedHandshakeRefused,
                "503 authority_unavailable",
            )
            .with_managed_handshake_refusal(ManagedHandshakeRefusal::new(
                true,
                Some(503),
                Some("authority_unavailable".into()),
                None,
            ))
        };

        // (a) Within the same reconnect cycle, Attempt 1 ManagedHandshakeRefused is
        // preserved when Attempt 2 expires with trailing DiscoveryUnavailable or
        // ConnectTimeout.
        for trailing_err in [
            Error::new(ErrorCode::DiscoveryUnavailable, "quorum unavailable"),
            Error::new(ErrorCode::ConnectTimeout, "dial timed out"),
        ] {
            let policy = ReconnectPolicy::bounded(
                Duration::from_secs(5),
                Duration::from_millis(50),
                Duration::from_millis(200),
            );
            let mut state = QwpWsReconnectState::new(
                policy,
                "managed write reconnect",
                ReconnectReason::Disconnect,
                Error::new(ErrorCode::SocketError, "initial disconnect"),
            );

            state.attempts += 1;
            let (_, expired1) = state.record_retryable_error(make_retriable_refusal());
            assert!(!expired1, "attempt 1 must still have budget remaining");
            assert_eq!(
                state.last_error().code(),
                ErrorCode::ManagedHandshakeRefused
            );

            // Force deadline expiry deterministically before Attempt 2.
            state.deadline = Some(Instant::now());
            state.attempts += 1;
            let (_, expired2) = state.record_retryable_error(trailing_err);
            assert!(expired2, "attempt 2 must observe budget expiry");
            assert_eq!(
                state.last_error().code(),
                ErrorCode::ManagedHandshakeRefused
            );
            assert_eq!(
                state
                    .last_error()
                    .managed_handshake_refusal()
                    .and_then(|r| r.error_code()),
                Some("authority_unavailable")
            );
        }

        // (b1) Across consecutive reconnect cycles under max_duration = 0, Cycle 2+
        // replaces Cycle 1's ManagedHandshakeRefused with the real ongoing error and
        // never re-wraps the budget-exhausted message.
        {
            let policy = ReconnectPolicy::bounded(
                Duration::ZERO,
                Duration::from_millis(50),
                Duration::from_millis(200),
            );
            let mut state = QwpWsReconnectState::new(
                policy,
                "managed write reconnect",
                ReconnectReason::Disconnect,
                Error::new(ErrorCode::SocketError, "initial disconnect"),
            );

            state.attempts += 1;
            let (_, expired) = state.record_retryable_error(make_retriable_refusal());
            assert!(expired);
            let mut exhausted = state.retry_budget_exhausted_error();
            assert_eq!(exhausted.code(), ErrorCode::ManagedHandshakeRefused);
            assert_eq!(
                exhausted
                    .msg()
                    .matches("reconnect retry budget exhausted")
                    .count(),
                1
            );

            let mut baseline_len = None;
            for cycle in 2..=8 {
                let ongoing = if cycle % 2 == 0 {
                    Error::new(ErrorCode::DiscoveryUnavailable, "quorum lost")
                } else {
                    Error::new(ErrorCode::ConnectTimeout, "connect timed out")
                };
                let expected_code = ongoing.code();

                state = state.next_after_retryable_terminal(exhausted);
                state.attempts += 1;
                let (_, expired) = state.record_retryable_error(ongoing);
                assert!(expired);
                assert_eq!(state.last_error().code(), expected_code);
                assert!(state.last_error().managed_handshake_refusal().is_none());

                exhausted = state.retry_budget_exhausted_error();
                assert_eq!(exhausted.code(), expected_code);
                assert!(exhausted.managed_handshake_refusal().is_none());
                assert_eq!(
                    exhausted
                        .msg()
                        .matches("reconnect retry budget exhausted")
                        .count(),
                    1,
                    "cycle {cycle} must not re-wrap previous cycle's exhausted error: {}",
                    exhausted.msg()
                );
                let len = exhausted.msg().len();
                if let Some(base) = baseline_len {
                    assert!(
                        len <= base + 16,
                        "cycle {cycle} error length grew unexpectedly: {len} vs baseline {base}"
                    );
                } else {
                    baseline_len = Some(len);
                }
            }
        }

        // (b2) Across consecutive reconnect cycles under finite max_duration where
        // Attempt 1 leaves rem <= sleep_for, Cycle 2+ replaces Cycle 1's refusal and
        // keeps msg() O(1) without re-wrapping.
        {
            let policy = ReconnectPolicy::bounded(
                Duration::from_millis(20),
                Duration::from_millis(50),
                Duration::from_millis(200),
            );
            let mut state = QwpWsReconnectState::new(
                policy,
                "managed write reconnect",
                ReconnectReason::Disconnect,
                Error::new(ErrorCode::SocketError, "initial disconnect"),
            );

            state.attempts += 1;
            let (_, expired) = state.record_retryable_error(make_retriable_refusal());
            assert!(expired);
            let mut exhausted = state.retry_budget_exhausted_error();
            assert_eq!(exhausted.code(), ErrorCode::ManagedHandshakeRefused);

            let mut baseline_len = None;
            for cycle in 2..=6 {
                let ongoing = if cycle % 2 == 0 {
                    Error::new(ErrorCode::DiscoveryUnavailable, "quorum lost")
                } else {
                    Error::new(ErrorCode::ConnectTimeout, "connect timed out")
                };
                let expected_code = ongoing.code();

                state = QwpWsReconnectState::new(
                    policy,
                    "managed write reconnect",
                    ReconnectReason::Disconnect,
                    exhausted,
                );
                state.attempts += 1;
                let (_, expired) = state.record_retryable_error(ongoing);
                assert!(expired);
                assert_eq!(state.last_error().code(), expected_code);
                assert!(state.last_error().managed_handshake_refusal().is_none());

                exhausted = state.retry_budget_exhausted_error();
                assert_eq!(exhausted.code(), expected_code);
                assert!(exhausted.managed_handshake_refusal().is_none());
                assert_eq!(
                    exhausted
                        .msg()
                        .matches("reconnect retry budget exhausted")
                        .count(),
                    1,
                    "finite-budget cycle {cycle} must not re-wrap previous cycle's error: {}",
                    exhausted.msg()
                );
                let len = exhausted.msg().len();
                if let Some(base) = baseline_len {
                    assert!(
                        len <= base + 16,
                        "finite-budget cycle {cycle} error length grew: {len} vs baseline {base}"
                    );
                } else {
                    baseline_len = Some(len);
                }
            }
        }
    }
}
