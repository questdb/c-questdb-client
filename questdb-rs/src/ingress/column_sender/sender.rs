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

//! Borrowed-handle types for the column-major sender.

use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::ErrorCode;
use crate::discovery::Binding;
use crate::ingress::AckLevel;
use crate::ingress::QwpWsSenderError;
use crate::ingress::buffer::{
    Buffer, QwpWsColumnarBuffer, QwpWsEncodeScratch, QwpWsFrameBlock, SymbolGlobalDict,
};
use crate::ingress::conf::DurableAckTiers;
use crate::ingress::sender::ack_wait_timeout_error;
use crate::ingress::sender::effective_hard_frame_cap;
use crate::ingress::sender::qwp_ws::{
    QwpWsFlushError, SyncQwpWsHandlerState, flush_qwp_ws_pooled, publish_qwp_ws_payload_background,
    qwp_ws_acked_fsn_background, qwp_ws_begin_close_background, qwp_ws_check_error_background,
    qwp_ws_drain_to_deadline_for_drop_background, qwp_ws_has_aborted_flush_background,
    qwp_ws_is_terminal_background, qwp_ws_not_in_frames_hint, qwp_ws_ok_fsn_background,
    qwp_ws_poll_sender_error_background, qwp_ws_poll_sender_error_notification_background,
    qwp_ws_progress_generation_background, qwp_ws_published_fsn_background,
    qwp_ws_reconnect_failure_background, qwp_ws_sender_errors_dropped_background,
    qwp_ws_wait_for_progress_background, sfa_has_deferred_commit_slot,
};
use crate::ingress::sender::qwp_ws_publisher::QwpWsFlushEncoder;
use crate::ingress::sender::qwp_ws_sfa_publisher::{SfaForegroundPublisher, SfaPublishOutcome};
#[cfg(feature = "arrow-ingress")]
use crate::ingress::{ColumnName, TableName};
use crate::{Result, error};

#[cfg(feature = "arrow-ingress")]
use super::arrow_batch::{self, ArrowColumnOverride, ArrowTsSource};
use super::chunk::Chunk;
use super::conn::{ColumnConn, PublishError};
use super::encoder;

#[cfg(feature = "arrow-ingress")]
use arrow::array::RecordBatch;

fn classify_flush_error(err: crate::Error) -> crate::Error {
    if err.code() == ErrorCode::SocketError {
        return crate::Error::new(ErrorCode::FailoverRetry, err.msg().to_owned());
    }
    err
}

/// Outcome of publishing a single frame on the direct backend.
enum FrameOutcome {
    Published,
    /// The encoded frame exceeded the negotiated cap before any byte reached
    /// the wire, so the caller may split the row range and retry. Carries the
    /// detailed size error so the split floor can surface exact byte counts.
    TooLarge(crate::Error),
    /// The deferred window is full before any byte reached the wire. The
    /// top-level flush surfaces this as the explicit "call sync()" contract;
    /// a split consumes it internally (commit the published prefix, drain,
    /// retry the range) since its extra frames are an implementation detail
    /// the caller cannot account for.
    NoSlot(crate::Error),
}

/// The immutable inputs to an Arrow-batch flush, bundled so the recursive split
/// helpers don't thread five arguments through every call. `batch.slice(...)`
/// (zero-copy) produces the sub-range views.
#[cfg(feature = "arrow-ingress")]
struct ArrowFrameSpec<'a> {
    table: TableName<'a>,
    batch: &'a RecordBatch,
    ts: ArrowTsSource,
    overrides: &'a [ArrowColumnOverride<'a>],
}

/// Keep multi-row slices byte-aligned for Boolean and validity bitmaps.
/// Above eight rows, halve at an aligned boundary. At eight or fewer, peel off the
/// last row: the prefix retains its aligned start and only singletons can
/// start unaligned. A single oversized row cannot be split further.
fn split_mid(row_count: usize) -> Option<usize> {
    match row_count {
        0 | 1 => None,
        2..=8 => Some(row_count - 1),
        _ => Some(((row_count / 2) & !7).max(8)),
    }
}

/// Per-frame payload caps for the store-and-forward publish path, derived once
/// per flush by [`SfaBackend::effective_frame_caps`].
#[derive(Clone, Copy)]
struct SfaFrameCaps {
    /// The binding single-frame limit: the negotiated `max_buf_size` clamped
    /// to the store-and-forward segment payload capacity. The queue rejects
    /// any larger frame outright, so the split valve must trip against this
    /// bound — comparing against `max_buf_size` alone (100 MiB default) left
    /// it dead below the segment cap, turning splittable flushes into hard
    /// `PayloadExceedsByteCapacity` failures.
    hard: usize,
    /// Split target: at most the two-frames-per-segment payload size, so
    /// split output amortizes segment rotation instead of emitting one
    /// near-cap frame per segment. Never exceeds `hard`.
    soft: usize,
}

impl SfaFrameCaps {
    /// Use the packing target above eight rows. Smaller ranges split only
    /// when the hard cap requires it, avoiding unnecessary singleton frames.
    fn for_range(self, row_count: usize) -> usize {
        if row_count > 8 { self.soft } else { self.hard }
    }
}

/// A store-and-forward frame exceeded `frame_cap` with no way left to split.
/// Names both contributing limits so the caller adjusts the knob that
/// actually binds (`sf_max_segment_bytes` when the segment cap is the smaller one).
fn sfa_frame_size_error(encoded_len: usize, frame_cap: usize) -> crate::Error {
    error::fmt!(
        BatchTooLarge,
        "QWP frame ({} bytes) exceeds the store-and-forward per-frame cap ({} bytes, \
         the smaller of max_buf_size and the sf_max_segment_bytes segment payload capacity)",
        encoded_len,
        frame_cap
    )
}

/// Whether a flush also waits for a server completion boundary at the
/// requested [`AckLevel`] before returning (an "ACKing flush"), or returns as
/// soon as the frame is published ("publish-only").
#[derive(Clone, Copy, Debug)]
pub(crate) enum WaitForAck {
    No,
    Yes(AckLevel),
}

/// Delivery certainty of the **current input** when an ACKing flush fails.
///
/// Drives the C FFI Arrow re-export decision: `NotDelivered` may re-export the
/// caller's batch for retry; `DeliveryUnknown` must not. The
/// distinction is delivery certainty of the current input, *not* the error
/// code — a direct-mode `write_all`/`flush` error or a post-publish ACK-wait
/// failure is `DeliveryUnknown` even though it reports `FailoverRetry`.
#[derive(Debug)]
#[doc(hidden)]
#[non_exhaustive]
pub enum FlushFailure {
    /// Provably not transmitted (ACK/durable validation, encode, size check,
    /// or a transport error before any byte was written). Manual chunks remain
    /// untouched; Arrow input may be re-exported for retry.
    NotDelivered(crate::Error),
    /// May have reached the server: the write succeeded, partially succeeded,
    /// or the post-write ACK wait failed. The current input must not be
    /// re-exported (Arrow) or blindly replayed (manual chunk).
    ///
    /// Manual-chunk state depends on the sub-case: the chunk is cleared once
    /// publication succeeds (so an ACKing flush whose
    /// later ACK wait fails leaves it cleared), but a *partial write*
    /// (`PublishError::DuringWrite`) returns before the chunk is cleared and so
    /// leaves it populated. Either way delivery is uncertain — chunk state is
    /// not a "safe to retry" signal here. [`FlushFailure::into_error`] tags the
    /// wrapped error [`in_doubt`](crate::Error::in_doubt) so publish-only
    /// callers can detect this without inspecting the error code.
    DeliveryUnknown(crate::Error),
}

impl FlushFailure {
    /// The underlying error, collapsing the delivery classification into a
    /// plain [`crate::Error`]. Used by the public `Result<()>`-returning API,
    /// which never re-exports. The `DeliveryUnknown` arm tags the error
    /// [`in_doubt`](crate::Error::in_doubt) so publish-only callers retain the
    /// delivery-unknown signal that the enum carried.
    #[doc(hidden)]
    pub fn into_error(self) -> crate::Error {
        match self {
            FlushFailure::NotDelivered(e) => e,
            FlushFailure::DeliveryUnknown(e) => e.with_in_doubt(true),
        }
    }

    /// `true` when the current input was provably not transmitted.
    #[doc(hidden)]
    #[must_use]
    pub fn is_not_delivered(&self) -> bool {
        matches!(self, FlushFailure::NotDelivered(_))
    }
}

/// Direct-backend `NotDelivered`: map a socket error to `FailoverRetry`, the
/// same way publish-only [`classify_flush_error`] does.
fn direct_not_delivered(e: crate::Error) -> FlushFailure {
    FlushFailure::NotDelivered(classify_flush_error(e))
}

/// Direct-backend `DeliveryUnknown`: same `FailoverRetry` mapping, but the
/// current input may already be on the wire.
fn direct_delivery_unknown(e: crate::Error) -> FlushFailure {
    FlushFailure::DeliveryUnknown(classify_flush_error(e))
}

/// Downgrade a split sub-range failure once an earlier sub-range has already
/// committed (direct) or been enqueued (store-and-forward): the chunk is now
/// partially on the server, so it is no longer safe to blind-retry the whole
/// chunk. `NotDelivered` (safe to re-export) becomes `DeliveryUnknown` (in
/// doubt, must not re-export); `DeliveryUnknown` is left unchanged so we never
/// mask an in-doubt failure as retryable.
fn deny_retry_after_partial(f: FlushFailure) -> FlushFailure {
    match f {
        FlushFailure::NotDelivered(e) => FlushFailure::DeliveryUnknown(e),
        other => other,
    }
}

pub struct PooledSenderCore {
    backend: Box<SfaBackend>,
}

/// Hidden direct sender used by whole-source DataFrame ingestion. It is a
/// distinct type from [`PooledSenderCore`] so store-and-forward-only methods
/// (Buffer publication, FSNs, and timed waits) cannot be called on it.
#[doc(hidden)]
pub struct DirectSenderCore {
    backend: Box<DirectColumnBackend>,
}

struct DirectColumnBackend {
    conn: ColumnConn,
    symbol_dict: SymbolGlobalDict,
    scratch: encoder::EncodeScratch,
    first_frame_sent: bool,
    /// A mid-split internal `sync` committed a prefix server-side since the
    /// last successful commit+ack boundary (a caller `sync` or a waited
    /// flush). While set, a failed `sync` classifies as delivery-unknown
    /// even at "provably not delivered" sites: a blind whole-operation
    /// resend would duplicate that prefix.
    commit_since_sync: bool,
}

struct SfaBackend {
    /// Owns the retained payload and the one in-memory/persisted symbol namespace
    /// shared by every pooled encoder. Declared before `state` so its side-file
    /// handle closes before the runner releases the slot lock.
    foreground: SfaForegroundPublisher,
    state: SyncQwpWsHandlerState,
    buffer_scratch: QwpWsEncodeScratch,
    scratch: encoder::EncodeScratch,
    /// True while the queue holds a deferred frame with no committing frame
    /// after it. Only a split can create that state, and it normally ends
    /// within the same flush -- the split's own last frame commits. It exists
    /// so a split that fails part-way knows whether there is a group to close:
    /// a split whose window valve was shut throughout published nothing
    /// deferred, and publishing a committing frame for it would be pure waste.
    /// It outlives the flush only when that close itself failed, so the next
    /// `wait`, `flush`, or pool return can retry it.
    sfa_deferred_group_open: bool,
    max_buf_size: usize,
    request_durable_ack: DurableAckTiers,
    /// No-progress deadline for the `sync` poll loop. Mirrors the direct
    /// backend's socket `request_timeout`: it bounds how long `sync` waits
    /// *without the ack/durable watermark advancing*, so a silent-but-alive
    /// peer (back-pressured WAL, stuck commit) cannot block the caller
    /// forever. A legitimately slow-but-progressing sync keeps resetting it.
    /// `Duration::ZERO` disables the deadline (unbounded, legacy behaviour).
    sync_timeout: Duration,
    last_ok_sync_boundary: Option<u64>,
    last_durable_sync_boundary: Option<u64>,
    drop_on_return: bool,
}

/// The encoder that the row and column flushes of a pooled sender share, as
/// what a flush of a row buffer encodes its frames with. Each frame is one
/// transaction of [`SfaForegroundPublisher::encode_persist_publish`].
struct SfaBufferEncoder<'a> {
    foreground: &'a mut SfaForegroundPublisher,
    scratch: &'a mut QwpWsEncodeScratch,
}

impl SfaBufferEncoder<'_> {
    fn publish_frame(
        &mut self,
        frame_cap: usize,
        encode: impl FnOnce(
            &mut Vec<u8>,
            &mut QwpWsEncodeScratch,
            &mut SymbolGlobalDict,
            bool,
        ) -> crate::Result<()>,
        publish: impl FnOnce(&[u8]) -> crate::Result<u64>,
    ) -> crate::Result<u64> {
        let scratch = &mut *self.scratch;
        let outcome = self.foreground.encode_persist_publish(
            frame_cap,
            |payload, symbol_dict, delta_enabled| {
                encode(payload, scratch, symbol_dict, delta_enabled)
            },
            publish,
        )?;
        match outcome {
            SfaPublishOutcome::Published(fsn) => Ok(fsn),
            SfaPublishOutcome::TooLarge {
                encoded_len,
                max_buf_size,
            } => Err(sfa_frame_size_error(encoded_len, max_buf_size)),
        }
    }
}

impl QwpWsFlushEncoder for SfaBufferEncoder<'_> {
    fn encode_and_publish(
        &mut self,
        buffer: &QwpWsColumnarBuffer,
        max_buf_size: usize,
        publish: impl FnOnce(&[u8]) -> crate::Result<u64>,
    ) -> crate::Result<u64> {
        self.publish_frame(
            max_buf_size,
            |payload, scratch, symbol_dict, delta_enabled| {
                buffer.encode_ws_replay_message_with_defer(
                    payload,
                    scratch,
                    symbol_dict,
                    super::wire::QWP_VERSION_1,
                    false,
                    delta_enabled,
                )
            },
            publish,
        )
    }

    /// Only while [`Self::delta_dict_enabled`] holds: the frame is encoded
    /// in delta mode whatever the publisher says.
    fn encode_and_publish_frame(
        &mut self,
        buffer: &QwpWsColumnarBuffer,
        blocks: &[QwpWsFrameBlock],
        defer_commit: bool,
        frame_cap: usize,
        publish: impl FnOnce(&[u8]) -> crate::Result<u64>,
    ) -> crate::Result<u64> {
        self.publish_frame(
            frame_cap,
            |payload, scratch, symbol_dict, _| {
                buffer.encode_ws_frame(
                    blocks,
                    payload,
                    scratch,
                    symbol_dict,
                    super::wire::QWP_VERSION_1,
                    defer_commit,
                )
            },
            publish,
        )
    }

    fn delta_dict_enabled(&self) -> bool {
        self.foreground.delta_enabled()
    }

    fn known_symbols_max_encoded_len(&self) -> usize {
        self.foreground.known_symbols_max_encoded_len()
    }
}

impl Debug for PooledSenderCore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledSenderCore")
            .field(
                "must_close",
                &(self.backend.drop_on_return
                    || qwp_ws_is_terminal_background(&self.backend.state)),
            )
            .finish()
    }
}

impl Debug for DirectSenderCore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectSenderCore")
            .field("must_close", &self.backend.conn.must_close())
            .field("in_flight", &self.backend.conn.in_flight())
            .finish()
    }
}

impl PooledSenderCore {
    pub(crate) fn new_store_and_forward(
        mut state: SyncQwpWsHandlerState,
        max_buf_size: usize,
        request_durable_ack: DurableAckTiers,
        sync_timeout: Duration,
    ) -> Result<Self> {
        // The background driver enables its catch-up mirror on exactly the same
        // condition as this foreground (memory mode always; file mode iff the
        // side-file opened), so the two stay in lockstep: both emit delta, or both
        // stay full-dict. In file mode, seed the dictionary from the recovered
        // entries (so new symbols continue above the recovered ids) and claim the
        // side-file for write-ahead -- the standalone replay encoder in this state
        // is dormant for the pooled core, so connect_sfa_background left the
        // side-file for us.
        let delta_dict_enabled = state.delta_dict_enabled;
        let persisted_symbol_dict = state.persisted_symbol_dict.take();
        let mut foreground = SfaForegroundPublisher::new(delta_dict_enabled, persisted_symbol_dict);
        if delta_dict_enabled {
            // Take the recovered entries so the (potentially large) buffer is freed
            // after seeding rather than living dead in `state` -- which the backend
            // holds for its whole life -- for the connection's duration.
            //
            // Propagate a seed failure rather than degrading to dense: this is a
            // producer, so a partially-seeded dictionary (which is what `seed`
            // leaves behind) would hand the next interned symbol an id the stored
            // frames already use. The orphan drainer deliberately does the
            // opposite on the same error; both sides are argued in
            // `SymbolGlobalDict::seed`'s docs. `SymbolDictFull` reaches the caller
            // intact here, so a slot recovered by an under-capped client fails
            // loudly and stays on disk.
            let recovered = std::mem::take(&mut state.recovered_dict_entries);
            foreground.seed(&recovered, state.recovered_dict_count)?;
        }
        // The standalone replay encoder in `state` is dormant for the pooled core
        // (the foreground above owns the live dictionary); release the recovered
        // dictionary seeded into it at connect so it is not carried dead for the
        // connection's life -- matching the `recovered_dict_entries` take above.
        state.release_dormant_encoder_dict();
        Ok(Self {
            backend: Box::new(SfaBackend {
                foreground,
                state,
                buffer_scratch: QwpWsEncodeScratch::new(),
                scratch: encoder::EncodeScratch::new(),
                sfa_deferred_group_open: false,
                max_buf_size,
                request_durable_ack,
                sync_timeout,
                last_ok_sync_boundary: None,
                last_durable_sync_boundary: None,
                drop_on_return: false,
            }),
        })
    }

    /// Scope the ack barrier and diagnostic polling to the borrowing
    /// lease: fast-forward the sync boundaries past everything already
    /// published so `wait` covers only the lease's own publications (and
    /// short-circuits when it published nothing), and discard ring entries
    /// recorded before the borrow — the pool's error handler already
    /// received them when they were recorded.
    pub(crate) fn rebase_lease_observation(&mut self) {
        let sfa = &mut self.backend;
        if let Ok(published) = qwp_ws_published_fsn_background(&sfa.state) {
            sfa.last_ok_sync_boundary = published;
            sfa.last_durable_sync_boundary = published;
        }
        while let Ok(Some(_)) = qwp_ws_poll_sender_error_background(&sfa.state) {}
        while let Ok(Some(_)) = qwp_ws_poll_sender_error_notification_background(&sfa.state) {}
    }

    /// Poll the next server-rejection diagnostic recorded on this
    /// connection since the lease was borrowed. The pool's error handler
    /// independently receives every rejection at record time.
    pub fn poll_error(&self) -> Result<Option<QwpWsSenderError>> {
        qwp_ws_poll_sender_error_background(&self.backend.state)
    }

    /// Diagnostics dropped from the connection's bounded ring.
    pub fn error_events_dropped(&self) -> Result<u64> {
        qwp_ws_sender_errors_dropped_background(&self.backend.state)
    }

    #[must_use]
    pub fn must_close(&self) -> bool {
        self.backend.drop_on_return || qwp_ws_is_terminal_background(&self.backend.state)
    }

    pub fn mark_must_close(&mut self) {
        self.backend.drop_on_return = true;
    }

    /// Return the current binding per-frame cap and whether the current
    /// connection advertised `X-QWP-Max-Batch-Size` (whether or not that value
    /// is the binding limit). The cap also includes the configured
    /// `max_buf_size` and store-and-forward segment capacity.
    pub fn effective_frame_cap(&self) -> (usize, bool) {
        self.backend.effective_hard_frame_cap()
    }

    /// Non-blocking: `true` once the store-and-forward backend has no
    /// undelivered frames — every published frame has reached the pool's ack
    /// watermark (durable when `durable`, otherwise the OK watermark) — so the
    /// connection can be retired without losing data. A terminal backend
    /// reports `true`: its queued frames are already unrecoverable.
    ///
    /// The pool reaper uses this to avoid evicting an idle connection whose
    /// background runner is still flushing.
    pub(crate) fn sfa_fully_delivered(&self, durable: bool) -> bool {
        let sfa = &self.backend;
        if qwp_ws_is_terminal_background(&sfa.state) {
            return true;
        }
        let Ok(Some(published)) = qwp_ws_published_fsn_background(&sfa.state) else {
            // Nothing published yet, or a terminal/poisoned read: no
            // recoverable frames are queued.
            return true;
        };
        let watermark = if durable {
            qwp_ws_acked_fsn_background(&sfa.state)
        } else {
            qwp_ws_ok_fsn_background(&sfa.state)
        };
        matches!(watermark, Ok(Some(w)) if w >= published)
    }

    /// `true` once a flush of this sender failed part way, while the sender
    /// is not terminal. The frames of that flush are never confirmed, and
    /// [`Self::sfa_fully_delivered`] does not count them: the pool closes
    /// such a sender through [`Self::drain_to_deadline`] all the same, which
    /// gives them up and empties the slot.
    pub(crate) fn has_aborted_flush(&self) -> bool {
        let state = &self.backend.state;
        !qwp_ws_is_terminal_background(state) && qwp_ws_has_aborted_flush_background(state)
    }

    /// Publish a committing frame if a split left a deferred group open.
    ///
    /// Must run BEFORE [`Self::begin_close`], which stops accepting
    /// publications: after that point the close itself is what makes the
    /// publish fail, and the queue holds a tail nothing can commit -- the
    /// server withholds the ack by design, so the drain burns its whole
    /// timeout and the slot's bytes never become reclaimable.
    ///
    /// Best-effort: if the publish fails the flag stays set, so a later attempt
    /// on this backend retries. It does not cover a process death mid-split;
    /// that is why deferral is gated to memory mode, where the queue dies with
    /// the process (see
    /// [`sfa_split_deferral_enabled`](crate::ingress::sender::qwp_ws::SyncQwpWsHandlerState)).
    pub(crate) fn close_open_deferred_group(&mut self) {
        if self.backend.sfa_deferred_group_open {
            self.backend.commit_orphaned_prefix();
        }
    }

    /// Non-blocking: stop accepting new store-and-forward publications and wake
    /// the background runner to flush what is queued. Pairs with
    /// [`Self::drain_to_deadline`].
    pub(crate) fn begin_close(&self) {
        qwp_ws_begin_close_background(&self.backend.state);
    }

    /// Block until the store-and-forward queue has delivered every published
    /// frame, or `deadline` elapses, then abort any pending connects because
    /// the caller is retiring and immediately dropping this sender.
    pub(crate) fn drain_to_deadline_for_drop(
        &mut self,
        deadline: Option<Instant>,
    ) -> crate::Result<()> {
        qwp_ws_drain_to_deadline_for_drop_background(&mut self.backend.state, deadline)
    }

    /// Encode and publish `chunk` into the store-and-forward queue without
    /// waiting for a server completion boundary.
    pub fn flush(&mut self, chunk: &mut Chunk<'_>) -> Result<()> {
        self.backend
            .flush_chunk(chunk, WaitForAck::No)
            .map_err(FlushFailure::into_error)
    }

    /// Encode and publish a QWP/WebSocket row [`Buffer`] into the local
    /// store-and-forward queue. The buffer is cleared only after local
    /// publication succeeds.
    pub fn flush_buffer(&mut self, buffer: &mut Buffer) -> Result<()> {
        self.flush_buffer_and_get_fsn(buffer).map(|_| ())
    }

    /// Encode and publish a QWP/WebSocket row [`Buffer`] without clearing it.
    pub fn flush_buffer_and_keep(&mut self, buffer: &Buffer) -> Result<()> {
        self.flush_buffer_and_keep_and_get_fsn(buffer).map(|_| ())
    }

    /// Publish a QWP/WebSocket row [`Buffer`], clear it after local acceptance,
    /// and return the frame sequence number. Empty buffers publish no frame and
    /// return `None`.
    pub fn flush_buffer_and_get_fsn(&mut self, buffer: &mut Buffer) -> Result<Option<u64>> {
        let fsn = self.publish_buffer(buffer, None)?;
        buffer.clear();
        Ok(fsn)
    }

    /// Publish a QWP/WebSocket row [`Buffer`] without clearing it and return the
    /// frame sequence number. Empty buffers publish no frame and return `None`.
    pub fn flush_buffer_and_keep_and_get_fsn(&mut self, buffer: &Buffer) -> Result<Option<u64>> {
        self.publish_buffer(buffer, None)
    }

    /// Publish a QWP/WebSocket row [`Buffer`] as a completion boundary, clear
    /// it after local acceptance, and wait for every prior publication to reach
    /// `ack_level`. A wait failure after publication still leaves the buffer
    /// cleared because replay is owned by the store-and-forward queue.
    pub fn flush_buffer_and_wait(
        &mut self,
        buffer: &mut Buffer,
        ack_level: AckLevel,
    ) -> Result<()> {
        let boundary = self.publish_buffer(buffer, Some(ack_level))?;
        buffer.clear();

        let sfa = &mut self.backend;
        match boundary {
            Some(fsn) => sfa
                .wait_for_boundary(ack_level, fsn, sfa.sync_timeout)
                .map_err(FlushFailure::DeliveryUnknown)
                .map_err(FlushFailure::into_error),
            None => sfa.wait(ack_level, sfa.sync_timeout),
        }
    }

    fn publish_buffer(
        &mut self,
        buffer: &Buffer,
        ack_level: Option<AckLevel>,
    ) -> Result<Option<u64>> {
        let qwp = buffer.as_qwp_ws().ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "Pooled QWP ingestion requires a QWP/WebSocket buffer created by `QuestDb::new_buffer()`."
            )
        })?;
        self.backend
            .publish_buffer(qwp, ack_level)
            .map_err(FlushFailure::into_error)
    }

    /// Store-and-forward only: encode and publish `chunk` into the local SFA
    /// queue and return the last published frame sequence number. If a chunk is
    /// split into multiple frames, the returned FSN is the final frame boundary;
    /// cumulative ACK coverage of that boundary covers the whole chunk.
    pub fn flush_and_get_fsn(&mut self, chunk: &mut Chunk<'_>) -> Result<Option<u64>> {
        self.backend
            .flush_chunk_and_get_fsn(chunk)
            .map(Some)
            .map_err(FlushFailure::into_error)
    }

    /// Publish `chunk` as a completion boundary, then wait until every frame
    /// published before or by this call on this borrowed sender reaches
    /// `ack_level`.
    ///
    /// The boundary is cumulative: a successful return means all prior no-wait
    /// flushes plus this one are acknowledged at `ack_level`. An empty `chunk`
    /// behaves exactly like [`Self::sync`] (it encodes a header-only frame).
    ///
    /// `AckLevel::Durable` requires QuestDB Enterprise and a pool opened with
    /// `request_durable_ack=on`, `replicated`, or `local,replicated`, and
    /// `AckLevel::LocalDurable` a pool opened with `request_durable_ack=local`;
    /// otherwise the call is rejected up front (`InvalidApiCall`) before
    /// `chunk` is touched.
    ///
    /// Publication failure retains `chunk`, but splitting may already have
    /// published a prefix. Check [`crate::Error::in_doubt`] before retrying.
    ///
    /// Successful publication clears `chunk`, even if the ACK wait then fails.
    /// On an ACK error, delivery may be unknown; drop and reborrow the sender
    /// as required by the error class. There is no internal failover retry.
    pub fn flush_and_wait(&mut self, chunk: &mut Chunk<'_>, ack_level: AckLevel) -> Result<()> {
        self.backend
            .flush_chunk(chunk, WaitForAck::Yes(ack_level))
            .map_err(FlushFailure::into_error)
    }

    /// Encode and publish an Arrow [`RecordBatch`] **without** a per-row
    /// designated timestamp, explicitly delegating timestamp assignment to the
    /// server (each row is stamped on arrival).
    ///
    /// This is the opt-in counterpart to [`Self::flush_arrow_batch_at_column`].
    /// If your batch carries a real event-time column, prefer
    /// `flush_arrow_batch_at_column` — reaching for this method instead would
    /// discard that column's role as the designated timestamp and silently
    /// substitute server arrival time, producing wrong partitions/order.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::ServerNow,
            overrides,
            WaitForAck::No,
        )
        .map_err(FlushFailure::into_error)
    }

    /// Store-and-forward only: Arrow counterpart of [`Self::flush_and_get_fsn`]
    /// for server-stamped batches.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_get_fsn<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<Option<u64>>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.flush_arrow_batch_dispatch_get_fsn(table, batch, ArrowTsSource::ServerNow, overrides)
            .map_err(FlushFailure::into_error)
    }

    /// ACKing counterpart of [`Self::flush_arrow_batch_at_now`]:
    /// publish `batch` as a boundary, then wait for `ack_level`. The same
    /// boundary/durable/failure contract as [`Self::flush_and_wait`] applies.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::ServerNow,
            overrides,
            WaitForAck::Yes(ack_level),
        )
        .map_err(FlushFailure::into_error)
    }

    /// Encode and publish an Arrow [`RecordBatch`], sourcing the per-row
    /// designated timestamp from the named `Timestamp(_)` column of the batch.
    ///
    /// Use [`Self::flush_arrow_batch_at_now`] to instead let the server
    /// stamp each row on arrival.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        let ts_col_idx = arrow_batch::resolve_ts_column(batch, ts_column)?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::Column(ts_col_idx),
            overrides,
            WaitForAck::No,
        )
        .map_err(FlushFailure::into_error)
    }

    /// Encode and publish an Arrow [`RecordBatch`] with one scalar
    /// nanosecond-precision Unix epoch timestamp as every row's designated
    /// timestamp, encoded as a repeated constant. Unlike
    /// [`Self::flush_arrow_batch_at_now`] the value is fixed at the caller,
    /// so resubmission is idempotent under `DEDUP UPSERT KEYS`. Rejects
    /// negative (pre-epoch) values.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_scalar_nanos<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        nanos: i64,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::ScalarNanos(nanos),
            overrides,
            WaitForAck::No,
        )
        .map_err(FlushFailure::into_error)
    }

    /// Store-and-forward only: Arrow counterpart of [`Self::flush_and_get_fsn`]
    /// for batches whose designated timestamp is sourced from `ts_column`.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_get_fsn<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<Option<u64>>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        let ts_col_idx = arrow_batch::resolve_ts_column(batch, ts_column)?;
        self.flush_arrow_batch_dispatch_get_fsn(
            table,
            batch,
            ArrowTsSource::Column(ts_col_idx),
            overrides,
        )
        .map_err(FlushFailure::into_error)
    }

    /// ACKing counterpart of [`Self::flush_arrow_batch_at_column`]: publish
    /// `batch` as a boundary, then wait for `ack_level`. The same
    /// boundary/durable/failure contract as [`Self::flush_and_wait`] applies.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        let ts_col_idx = arrow_batch::resolve_ts_column(batch, ts_column)?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::Column(ts_col_idx),
            overrides,
            WaitForAck::Yes(ack_level),
        )
        .map_err(FlushFailure::into_error)
    }

    /// Backend dispatch shared by every Arrow flush variant.
    #[cfg(feature = "arrow-ingress")]
    fn flush_arrow_batch_dispatch(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
        wait: WaitForAck,
    ) -> std::result::Result<(), FlushFailure> {
        self.backend
            .flush_arrow_batch(table, batch, ts, overrides, wait)
    }

    #[cfg(feature = "arrow-ingress")]
    fn flush_arrow_batch_dispatch_get_fsn(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> std::result::Result<Option<u64>, FlushFailure> {
        self.backend
            .flush_arrow_batch_and_get_fsn(table, batch, ts, overrides)
            .map(Some)
    }

    /// Preflight ACK-level validation for the C FFI ACKing-flush entry points.
    /// Run before the Arrow C Data Interface import consumes `array->release`
    /// (and before chunk encode), so a rejected `AckLevel::Durable` leaves
    /// caller-owned input untouched.
    #[doc(hidden)]
    pub fn validate_ack_level(&self, ack_level: AckLevel) -> Result<()> {
        self.backend.validate_ack_level(ack_level)
    }

    /// FFI-only ACKing Arrow flush (server-stamped) that surfaces the
    /// [`FlushFailure`] delivery classification so the C layer can decide
    /// whether to re-export the caller's `ArrowArray`.
    #[doc(hidden)]
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_wait_ffi(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> std::result::Result<(), FlushFailure> {
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::ServerNow,
            overrides,
            WaitForAck::Yes(ack_level),
        )
    }

    /// FFI-only ACKing Arrow flush (column-stamped) that surfaces the
    /// [`FlushFailure`] delivery classification. A failure to resolve
    /// `ts_column` is `NotDelivered` (nothing was published).
    #[doc(hidden)]
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_wait_ffi(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> std::result::Result<(), FlushFailure> {
        let ts_col_idx =
            arrow_batch::resolve_ts_column(batch, ts_column).map_err(FlushFailure::NotDelivered)?;
        self.flush_arrow_batch_dispatch(
            table,
            batch,
            ArrowTsSource::Column(ts_col_idx),
            overrides,
            WaitForAck::Yes(ack_level),
        )
    }

    pub fn sync(&mut self, ack_level: AckLevel) -> Result<()> {
        self.backend.sync(ack_level)
    }

    /// Store-and-forward only: wait up to `timeout` for every frame published
    /// so far to reach `ack_level`. `timeout` is a no-progress deadline — it
    /// fires only if the ack watermark fails to advance for that long;
    /// `Duration::ZERO` waits indefinitely. On expiry it returns a
    /// [`ErrorCode::FailoverRetry`](crate::ErrorCode::FailoverRetry)
    /// error and the queued frames are retained for replay.
    ///
    /// Without `sf_dir`, an oversize chunk's split frames are acked only once
    /// its committing frame lands, so the watermark — and this deadline — do
    /// not advance mid-chunk. Size `timeout` for the largest chunk flushed.
    pub fn wait(&mut self, ack_level: AckLevel, timeout: Duration) -> Result<()> {
        self.backend.wait(ack_level, timeout)
    }

    /// Store-and-forward only: return the highest frame sequence number
    /// published locally by this sender, or `None` if no frame has been
    /// published.
    pub fn published_fsn(&self) -> Result<Option<u64>> {
        self.backend.published_fsn()
    }

    /// Store-and-forward only: return the highest frame sequence number
    /// completed by server ACK or server-side reject-and-continue, or `None`
    /// if no frame has completed.
    pub fn acked_fsn(&self) -> Result<Option<u64>> {
        self.backend.acked_fsn()
    }
}

impl DirectSenderCore {
    pub(crate) fn new(
        conn: ColumnConn,
        symbol_dict: SymbolGlobalDict,
        scratch: encoder::EncodeScratch,
        first_frame_sent: bool,
    ) -> Self {
        Self {
            backend: Box::new(DirectColumnBackend {
                conn,
                symbol_dict,
                scratch,
                first_frame_sent,
                commit_since_sync: false,
            }),
        }
    }

    #[must_use]
    pub fn must_close(&self) -> bool {
        self.backend.conn.must_close()
    }

    pub fn mark_must_close(&mut self) {
        self.backend.conn.mark_must_close();
    }

    pub(crate) fn in_flight(&self) -> u32 {
        self.backend.conn.in_flight()
    }

    pub(crate) fn transport_dead(&self) -> bool {
        self.backend.conn.transport_dead()
    }

    /// `true` when a best-effort commit of the already-published deferred frames
    /// can still succeed (transport alive, not hard-latched). A dictionary-full
    /// (`spent`) connection stays drainable, so the drop-time commit preserves
    /// its tail; see [`ColumnConn::can_drain_in_flight`].
    pub(crate) fn can_drain_in_flight(&self) -> bool {
        self.backend.conn.can_drain_in_flight()
    }

    pub(crate) fn endpoint_idx(&self) -> usize {
        self.backend.conn.endpoint_idx()
    }

    pub(crate) fn close_flush_timeout(&self) -> Duration {
        self.backend.conn.close_flush_timeout()
    }

    // Consumed by pooled discovery direct-writer invalidation events in `db.rs`.
    #[allow(dead_code)]
    pub(crate) fn discovered_endpoint(&self) -> Option<(&str, &str)> {
        self.backend.conn.discovered_endpoint()
    }

    // Consumed by pooled discovery direct-writer invalidation in `db.rs`.
    #[allow(dead_code)]
    pub(crate) fn bound_binding(&self) -> Option<&Arc<Binding>> {
        self.backend.conn.bound_binding()
    }

    pub fn flush(&mut self, chunk: &mut Chunk<'_>) -> Result<()> {
        self.backend
            .flush_inner(chunk, WaitForAck::No)
            .map_err(FlushFailure::into_error)
    }

    pub fn flush_and_wait(&mut self, chunk: &mut Chunk<'_>, ack_level: AckLevel) -> Result<()> {
        self.backend
            .flush_inner(chunk, WaitForAck::Yes(ack_level))
            .map_err(FlushFailure::into_error)
    }

    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.backend
            .flush_arrow_batch_inner(
                table,
                batch,
                ArrowTsSource::ServerNow,
                overrides,
                WaitForAck::No,
            )
            .map_err(FlushFailure::into_error)
    }

    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        let ts_col_idx = arrow_batch::resolve_ts_column(batch, ts_column)?;
        self.backend
            .flush_arrow_batch_inner(
                table,
                batch,
                ArrowTsSource::Column(ts_col_idx),
                overrides,
                WaitForAck::No,
            )
            .map_err(FlushFailure::into_error)
    }

    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_scalar_nanos<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        nanos: i64,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.backend
            .flush_arrow_batch_inner(
                table,
                batch,
                ArrowTsSource::ScalarNanos(nanos),
                overrides,
                WaitForAck::No,
            )
            .map_err(FlushFailure::into_error)
    }

    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        self.backend
            .flush_arrow_batch_inner(
                table,
                batch,
                ArrowTsSource::ServerNow,
                overrides,
                WaitForAck::Yes(ack_level),
            )
            .map_err(FlushFailure::into_error)
    }

    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let table: TableName<'t> = table.try_into()?;
        let ts_col_idx = arrow_batch::resolve_ts_column(batch, ts_column)?;
        self.backend
            .flush_arrow_batch_inner(
                table,
                batch,
                ArrowTsSource::Column(ts_col_idx),
                overrides,
                WaitForAck::Yes(ack_level),
            )
            .map_err(FlushFailure::into_error)
    }

    #[doc(hidden)]
    pub fn validate_ack_level(&self, ack_level: AckLevel) -> Result<()> {
        self.backend.conn.validate_ack_level(ack_level)
    }

    #[doc(hidden)]
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_wait_ffi(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> std::result::Result<(), FlushFailure> {
        self.backend.flush_arrow_batch_inner(
            table,
            batch,
            ArrowTsSource::ServerNow,
            overrides,
            WaitForAck::Yes(ack_level),
        )
    }

    #[doc(hidden)]
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_wait_ffi(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts_column: ColumnName<'_>,
        overrides: &[ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> std::result::Result<(), FlushFailure> {
        let ts_col_idx =
            arrow_batch::resolve_ts_column(batch, ts_column).map_err(FlushFailure::NotDelivered)?;
        self.backend.flush_arrow_batch_inner(
            table,
            batch,
            ArrowTsSource::Column(ts_col_idx),
            overrides,
            WaitForAck::Yes(ack_level),
        )
    }

    pub fn sync(&mut self, ack_level: AckLevel) -> Result<()> {
        self.backend.sync(ack_level)
    }

    pub(crate) fn sync_capped(
        &mut self,
        ack_level: AckLevel,
        max_wait: Option<Duration>,
    ) -> Result<()> {
        self.backend.sync_capped(ack_level, max_wait)
    }
}

impl DirectColumnBackend {
    fn sync(&mut self, ack_level: AckLevel) -> Result<()> {
        self.sync_capped(ack_level, None)
    }

    fn sync_capped(&mut self, ack_level: AckLevel, max_wait: Option<Duration>) -> Result<()> {
        // An ACKing flush of an empty chunk *is* `sync`: it publishes a
        // non-deferred header-only commit frame, then drains to the ack level
        // (`sync_all_acks_capped`). `sync` is not a data flush, so it must leave the
        // deferral state untouched — the next data flush still chooses defer
        // from `first_frame_sent` exactly as before.
        //
        // Pending deferred frames die uncommitted with the connection, so a
        // failure before this sync's commit frame could reach the wire is
        // genuinely not-delivered and a whole-operation resend is safe —
        // unless a mid-split internal sync already committed a prefix
        // (`commit_since_sync`): then the same sites must report
        // delivery-unknown or a blind resend would duplicate that prefix.
        let first_frame_sent = self.first_frame_sent;
        let mut commit_chunk = Chunk::new("");
        let mut result =
            self.flush_inner_with_cap(&mut commit_chunk, WaitForAck::Yes(ack_level), max_wait);
        self.first_frame_sent = first_frame_sent;
        if self.commit_since_sync {
            result = result.map_err(deny_retry_after_partial);
        }
        result.map_err(FlushFailure::into_error)
    }

    fn flush_inner(
        &mut self,
        chunk: &mut Chunk<'_>,
        wait: WaitForAck,
    ) -> std::result::Result<(), FlushFailure> {
        self.flush_inner_with_cap(chunk, wait, None)
    }

    fn flush_inner_with_cap(
        &mut self,
        chunk: &mut Chunk<'_>,
        wait: WaitForAck,
        max_wait: Option<Duration>,
    ) -> std::result::Result<(), FlushFailure> {
        // Anchor one monotonic deadline at entry so a caller-supplied close cap
        // bounds both frame publication (write/flush + slot-ack wait) and final
        // ACK draining as one budget instead of only the final wait.
        let cap_budget = max_wait.filter(|d| !d.is_zero());
        let cap_deadline = cap_budget.and_then(|d| Instant::now().checked_add(d));
        let remaining_cap =
            |cap_deadline: Option<Instant>| -> std::result::Result<Option<Duration>, crate::Error> {
                let Some(dl) = cap_deadline else {
                    return Ok(None);
                };
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(error::fmt!(
                        SocketError,
                        "QWP/WebSocket close flush budget ({:?}) exceeded",
                        cap_budget.unwrap_or(Duration::ZERO)
                    ));
                }
                Ok(Some(rem))
            };

        // ACK validation is a preflight: a bad / durable-without-opt-in level
        // is rejected before any encode or write touches caller-owned state.
        // An ACKing flush publishes its data-bearing frame non-deferred and
        // then drains in-flight to zero, so it neither defers nor needs the
        // reserved commit slot.
        let defer_commit = match wait {
            WaitForAck::No => self.first_frame_sent,
            WaitForAck::Yes(level) => {
                self.conn
                    .validate_ack_level(level)
                    .map_err(direct_not_delivered)?;
                false
            }
        };

        let preflight_cap = remaining_cap(cap_deadline).map_err(direct_not_delivered)?;
        self.conn
            .try_drain_acks_capped(preflight_cap)
            .map_err(direct_not_delivered)?;

        // Whole-chunk fast path: no slicing, no extra allocation. Only when a
        // single frame would exceed the negotiated cap do we fall back to
        // splitting the row range into multiple frames, all but the last
        // deferred so the chunk still commits atomically at one boundary.
        match self.publish_frame_with_cap(chunk, None, defer_commit, cap_deadline, cap_budget)? {
            FrameOutcome::Published => {}
            FrameOutcome::NoSlot(err) => return Err(FlushFailure::NotDelivered(err)),
            FrameOutcome::TooLarge(err) => {
                let row_count = chunk.row_count();
                match split_mid(row_count) {
                    Some(mid) => {
                        let fsn_before_split = self.conn.next_fsn();
                        let mut committed = false;
                        let mut result = self.publish_split_with_cap(
                            chunk,
                            0,
                            mid,
                            true,
                            &mut committed,
                            cap_deadline,
                            cap_budget,
                        );
                        if result.is_ok() {
                            result = self.publish_split_with_cap(
                                chunk,
                                mid,
                                row_count - mid,
                                defer_commit,
                                &mut committed,
                                cap_deadline,
                                cap_budget,
                            );
                        }
                        if let Err(e) = result {
                            // Discard this split's partial prefix, but preserve
                            // earlier chunks if this split published nothing.
                            if self.conn.next_fsn() != fsn_before_split {
                                self.conn.mark_must_close();
                            }
                            // A mid-split sync may already have committed a
                            // prefix. The deferred remainder is discarded on
                            // drop, but a committed prefix is real, so downgrade
                            // a "safe to retry" failure to in-doubt to avoid
                            // duplicating it.
                            return Err(if committed {
                                deny_retry_after_partial(e)
                            } else {
                                e
                            });
                        }
                    }
                    None => return Err(direct_not_delivered(err)),
                }
            }
        }

        // Once published, the chunk is no longer needed for completion/replay
        // (rule holds even if the later ACK wait fails).
        chunk.clear();

        if let WaitForAck::Yes(level) = wait {
            let sync_cap = match remaining_cap(cap_deadline) {
                Ok(rem) => rem,
                Err(err) => {
                    self.conn.mark_must_close();
                    return Err(direct_delivery_unknown(err));
                }
            };
            match sync_cap {
                Some(_) => self.conn.sync_all_acks_capped(level, sync_cap),
                None => self.conn.sync_all_acks(level),
            }
            .map_err(direct_delivery_unknown)?;
            self.commit_since_sync = false;
        }
        Ok(())
    }

    /// Publish one frame. `range` is `None` for the whole chunk (the hot path,
    /// no slice allocation) or `Some((offset, count))` for a sub-range while
    /// splitting. Returns [`FrameOutcome::TooLarge`] (nothing on the wire, dict
    /// rolled back) when the frame exceeds the cap so the caller can split;
    /// every other failure is a terminal [`FlushFailure`].
    fn publish_frame_with_cap(
        &mut self,
        chunk: &Chunk<'_>,
        range: Option<(usize, usize)>,
        defer_commit: bool,
        cap_deadline: Option<Instant>,
        cap_budget: Option<Duration>,
    ) -> std::result::Result<FrameOutcome, FlushFailure> {
        if defer_commit && !self.conn.has_sync_commit_slot() {
            return Ok(FrameOutcome::NoSlot(error::fmt!(
                InvalidApiCall,
                "column sender deferred flush capacity exhausted; call sync() \
                 before flushing more chunks."
            )));
        }

        if self.conn.at_in_flight_cap() {
            let slot_cap = match cap_deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        self.conn.mark_must_close();
                        return Err(direct_not_delivered(error::fmt!(
                            SocketError,
                            "QWP/WebSocket close flush budget ({:?}) exceeded",
                            cap_budget.unwrap_or(Duration::ZERO)
                        )));
                    }
                    Some(rem)
                }
                None => None,
            };
            self.conn
                .drain_one_ack_blocking_capped(slot_cap)
                .map_err(direct_not_delivered)?;
        }

        let io_cap = match cap_deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    self.conn.mark_must_close();
                    return Err(direct_not_delivered(error::fmt!(
                        SocketError,
                        "QWP/WebSocket close flush budget ({:?}) exceeded",
                        cap_budget.unwrap_or(Duration::ZERO)
                    )));
                }
                Some(rem)
            }
            None => None,
        };

        let dict_mark = self.symbol_dict.mark();
        let result = self
            .conn
            .publish_qwp_with_timeout(io_cap, |out| match range {
                None => encoder::encode_chunk_into(
                    out,
                    chunk,
                    &mut self.symbol_dict,
                    &mut self.scratch,
                    defer_commit,
                ),
                Some((offset, count)) => {
                    let view = unsafe { chunk.slice_rows(offset, count) };
                    encoder::encode_chunk_into(
                        out,
                        &view,
                        &mut self.symbol_dict,
                        &mut self.scratch,
                        defer_commit,
                    )
                }
            });

        match result {
            Ok(published) => {
                self.conn.push_pending(published.fsn);
                self.first_frame_sent = true;
                Ok(FrameOutcome::Published)
            }
            Err(PublishError::BeforeWrite(e)) if e.code() == ErrorCode::BatchTooLarge => {
                self.symbol_dict.rollback(dict_mark);
                Ok(FrameOutcome::TooLarge(e))
            }
            Err(PublishError::BeforeWrite(e)) => {
                if e.code() != ErrorCode::SocketError {
                    self.symbol_dict.rollback(dict_mark);
                }
                self.latch_if_connection_is_spent(&e);
                Err(direct_not_delivered(e))
            }
            // Bytes may be on the wire: do not roll back the dict, and report
            // delivery as unknown.
            Err(PublishError::DuringWrite(e)) => Err(direct_delivery_unknown(e)),
        }
    }

    /// Marks the connection **spent** when `err` reports a condition that belongs
    /// to the CONNECTION rather than to the call that surfaced it — one no later
    /// call on this connection can clear.
    ///
    /// Today that is only [`SymbolDictFull`](ErrorCode::SymbolDictFull): the
    /// connection-scoped symbol dictionary is owned by the connection, nothing
    /// resets it in place (a reconnect re-registers it rather than clearing it),
    /// and every later flush introducing a new symbol fails identically.
    ///
    /// Without the mark, [`reborrow_from_pool`] -- the documented failover
    /// primitive, and the first thing a caller reaches for after a flush error --
    /// is a silent no-op: its guard returns early on `in_flight() == 0 &&
    /// !must_close() && !transport_dead()`, and a dictionary-full connection
    /// satisfies all three (nothing reached the wire, the buffer rolled back, the
    /// socket is healthy). The caller then retries into the same wall indefinitely
    /// with no error escalation. Marked spent, the reborrow swaps in a fresh
    /// connection and the pool return retires this one instead of recycling its
    /// dictionary to the next borrower -- the free list is LIFO, so recycling
    /// hands the same full connection straight back.
    ///
    /// [`mark_spent`](ColumnConn::mark_spent), NOT `mark_must_close`: the failing
    /// frame never reached the wire and its dictionary mark was rolled back above,
    /// but frames the caller flushed *earlier* (deferred, uncommitted) are still on
    /// the wire and must not be stranded. `spent` retires the connection like
    /// `must_close` yet leaves [`can_drain_in_flight`](ColumnConn::can_drain_in_flight)
    /// `true`, so an explicit `commit()` — and the best-effort commit on plain
    /// drop — still flush that tail (a symbol-less commit interns nothing, so the
    /// full dictionary does not block it). Hard-latching would refuse both and
    /// discard the tail; see the `SymbolDictFull` remedy docs.
    ///
    /// [`reborrow_from_pool`]: crate::db::BorrowedDirectColumnSender::reborrow_from_pool
    fn latch_if_connection_is_spent(&mut self, err: &crate::Error) {
        if err.code() == ErrorCode::SymbolDictFull {
            self.conn.mark_spent();
        }
    }

    /// Publish rows `[row_offset, row_offset + row_count)`, recursively halving
    /// the range whenever a frame is still too large. The prefix half is always
    /// deferred; the tail half inherits `defer_commit` so the original commit
    /// boundary lands on the very last frame.
    #[allow(clippy::too_many_arguments)]
    fn publish_split_with_cap(
        &mut self,
        chunk: &Chunk<'_>,
        row_offset: usize,
        row_count: usize,
        defer_commit: bool,
        committed: &mut bool,
        cap_deadline: Option<Instant>,
        cap_budget: Option<Duration>,
    ) -> std::result::Result<(), FlushFailure> {
        let outcome = match self.publish_frame_with_cap(
            chunk,
            Some((row_offset, row_count)),
            defer_commit,
            cap_deadline,
            cap_budget,
        )? {
            FrameOutcome::NoSlot(_) => {
                // The deferred window filled mid-split. The extra frames are
                // an internal detail the caller cannot budget for, so commit
                // the published prefix to drain the window and retry this
                // range — rows are split whole, so the early-committed prefix
                // rows are complete.
                let sync_cap = match cap_deadline {
                    Some(dl) => {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            self.conn.mark_must_close();
                            return Err(FlushFailure::DeliveryUnknown(error::fmt!(
                                SocketError,
                                "QWP/WebSocket close flush budget ({:?}) exceeded",
                                cap_budget.unwrap_or(Duration::ZERO)
                            )));
                        }
                        Some(rem)
                    }
                    None => None,
                };
                self.sync_capped(AckLevel::Ok, sync_cap)
                    .map_err(FlushFailure::DeliveryUnknown)?;
                // The prefix is now committed on the server: a later failure
                // anywhere in this split must not report the whole chunk as
                // safe to blind-retry (it would duplicate this prefix).
                *committed = true;
                self.commit_since_sync = true;
                self.publish_frame_with_cap(
                    chunk,
                    Some((row_offset, row_count)),
                    defer_commit,
                    cap_deadline,
                    cap_budget,
                )?
            }
            outcome => outcome,
        };
        match outcome {
            FrameOutcome::Published => Ok(()),
            FrameOutcome::NoSlot(err) => Err(FlushFailure::NotDelivered(err)),
            FrameOutcome::TooLarge(err) => match split_mid(row_count) {
                Some(mid) => {
                    self.publish_split_with_cap(
                        chunk,
                        row_offset,
                        mid,
                        true,
                        committed,
                        cap_deadline,
                        cap_budget,
                    )?;
                    self.publish_split_with_cap(
                        chunk,
                        row_offset + mid,
                        row_count - mid,
                        defer_commit,
                        committed,
                        cap_deadline,
                        cap_budget,
                    )
                }
                None => Err(direct_not_delivered(err)),
            },
        }
    }

    #[cfg(feature = "arrow-ingress")]
    #[allow(clippy::too_many_arguments)]
    fn flush_arrow_batch_inner(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
        wait: WaitForAck,
    ) -> std::result::Result<(), FlushFailure> {
        let defer_commit = match wait {
            WaitForAck::No => self.first_frame_sent,
            WaitForAck::Yes(level) => {
                self.conn
                    .validate_ack_level(level)
                    .map_err(direct_not_delivered)?;
                false
            }
        };

        self.conn.try_drain_acks().map_err(direct_not_delivered)?;

        let spec = ArrowFrameSpec {
            table,
            batch,
            ts,
            overrides,
        };
        // Whole-batch fast path; split the row range only when a single frame
        // exceeds the cap, all but the last deferred so the batch still commits
        // at one boundary.
        match self.publish_arrow_frame(&spec, None, defer_commit)? {
            FrameOutcome::Published => {}
            FrameOutcome::NoSlot(err) => return Err(FlushFailure::NotDelivered(err)),
            FrameOutcome::TooLarge(err) => {
                let row_count = batch.num_rows();
                match split_mid(row_count) {
                    Some(mid) => {
                        let fsn_before_split = self.conn.next_fsn();
                        let mut committed = false;
                        let mut result =
                            self.publish_arrow_split(&spec, 0, mid, true, &mut committed);
                        if result.is_ok() {
                            result = self.publish_arrow_split(
                                &spec,
                                mid,
                                row_count - mid,
                                defer_commit,
                                &mut committed,
                            );
                        }
                        if let Err(e) = result {
                            if self.conn.next_fsn() != fsn_before_split {
                                self.conn.mark_must_close();
                            }
                            // See `flush_inner`: a mid-split sync may have
                            // committed a prefix, so a blind retry would
                            // duplicate it.
                            return Err(if committed {
                                deny_retry_after_partial(e)
                            } else {
                                e
                            });
                        }
                    }
                    None => return Err(direct_not_delivered(err)),
                }
            }
        }

        if let WaitForAck::Yes(level) = wait {
            self.conn
                .sync_all_acks(level)
                .map_err(direct_delivery_unknown)?;
            self.commit_since_sync = false;
        }
        Ok(())
    }

    /// Arrow counterpart of [`Self::publish_frame`]: `range` is `None` for the
    /// whole batch or `Some((offset, count))` for a zero-copy `batch.slice`
    /// sub-range while splitting.
    #[cfg(feature = "arrow-ingress")]
    fn publish_arrow_frame(
        &mut self,
        spec: &ArrowFrameSpec<'_>,
        range: Option<(usize, usize)>,
        defer_commit: bool,
    ) -> std::result::Result<FrameOutcome, FlushFailure> {
        if defer_commit && !self.conn.has_sync_commit_slot() {
            return Ok(FrameOutcome::NoSlot(error::fmt!(
                InvalidApiCall,
                "column sender deferred flush capacity exhausted; call sync() \
                 before flushing more arrow batches."
            )));
        }

        if self.conn.at_in_flight_cap() {
            self.conn
                .drain_one_ack_blocking()
                .map_err(direct_not_delivered)?;
        }

        let dict_mark = self.symbol_dict.mark();
        let sliced;
        let batch = match range {
            None => spec.batch,
            Some((offset, count)) => {
                sliced = spec.batch.slice(offset, count);
                &sliced
            }
        };
        let result = self.conn.publish_qwp(|out| {
            arrow_batch::encode_arrow_batch_into(
                out,
                spec.table,
                batch,
                spec.ts,
                spec.overrides,
                &mut self.symbol_dict,
                defer_commit,
            )
        });

        match result {
            Ok(published) => {
                self.conn.push_pending(published.fsn);
                self.first_frame_sent = true;
                Ok(FrameOutcome::Published)
            }
            Err(PublishError::BeforeWrite(e)) if e.code() == ErrorCode::BatchTooLarge => {
                self.symbol_dict.rollback(dict_mark);
                Ok(FrameOutcome::TooLarge(e))
            }
            Err(PublishError::BeforeWrite(e)) => {
                if e.code() != ErrorCode::SocketError {
                    self.symbol_dict.rollback(dict_mark);
                }
                self.latch_if_connection_is_spent(&e);
                Err(direct_not_delivered(e))
            }
            Err(PublishError::DuringWrite(e)) => Err(direct_delivery_unknown(e)),
        }
    }

    /// Arrow counterpart of [`Self::publish_split`].
    #[cfg(feature = "arrow-ingress")]
    fn publish_arrow_split(
        &mut self,
        spec: &ArrowFrameSpec<'_>,
        row_offset: usize,
        row_count: usize,
        defer_commit: bool,
        committed: &mut bool,
    ) -> std::result::Result<(), FlushFailure> {
        let outcome =
            match self.publish_arrow_frame(spec, Some((row_offset, row_count)), defer_commit)? {
                FrameOutcome::NoSlot(_) => {
                    // Same mid-split drain as `publish_split`: commit the
                    // published prefix and retry this range.
                    self.sync(AckLevel::Ok)
                        .map_err(FlushFailure::DeliveryUnknown)?;
                    // Prefix committed on the server: see `publish_split`.
                    *committed = true;
                    self.commit_since_sync = true;
                    self.publish_arrow_frame(spec, Some((row_offset, row_count)), defer_commit)?
                }
                outcome => outcome,
            };
        match outcome {
            FrameOutcome::Published => Ok(()),
            FrameOutcome::NoSlot(err) => Err(FlushFailure::NotDelivered(err)),
            FrameOutcome::TooLarge(err) => match split_mid(row_count) {
                Some(mid) => {
                    self.publish_arrow_split(spec, row_offset, mid, true, committed)?;
                    self.publish_arrow_split(
                        spec,
                        row_offset + mid,
                        row_count - mid,
                        defer_commit,
                        committed,
                    )
                }
                None => Err(direct_not_delivered(err)),
            },
        }
    }
}

impl SfaBackend {
    /// Lifted out of [`Self::sync`] so an ACKing flush can reject a
    /// durable-without-opt-in request *before* encode mutates the symbol dict
    /// or the Arrow import consumes the caller's array.
    fn validate_ack_level(&self, ack_level: AckLevel) -> Result<()> {
        self.request_durable_ack.check_ack_level(ack_level)
    }

    /// Marks the connection for retirement (`drop_on_return`) when `err` reports
    /// [`SymbolDictFull`](ErrorCode::SymbolDictFull) — a full connection-scoped
    /// symbol dictionary that no later flush can clear. The store-and-forward
    /// analogue of the direct backend's
    /// [`latch_if_connection_is_spent`](DirectColumnBackend::latch_if_connection_is_spent),
    /// and it exists for the same reason: without it a naive pool return / drop
    /// *recycles* the full connection, and the LIFO free list hands that same full
    /// connection straight back to the next borrow, which fails identically —
    /// an unbounded loop with no data to show for it. Latched, the pool return
    /// retires it instead, and `return_sfa_to_pool` DRAINS the queue
    /// (`drain_sfa_before_drop`, bounded by `close_flush_timeout`) before dropping,
    /// so no queued frame is lost.
    ///
    /// `drop_on_return` does not gate the foreground publish path (which only
    /// checks `qwp_ws_check_error_background`), so chunks referencing only
    /// already-interned symbols keep flushing until the caller retires the
    /// connection — matching the direct backend and the documented contract. With
    /// `sf_dir`, `wait()` for the slot to drain before the return: a drop that
    /// leaves the slot unresolved persists the dictionary too, and the next
    /// borrower re-seeds from the side-file at the same size (see the
    /// `SymbolDictFull` remedy docs).
    ///
    /// The same for [`FlushAborted`](ErrorCode::FlushAborted), the error of a
    /// flush of a row buffer that stopped part way: the connection takes no
    /// more publications, each of which is refused with that code.
    fn latch_if_connection_is_spent(&mut self, err: &crate::Error) {
        if matches!(
            err.code(),
            ErrorCode::SymbolDictFull | ErrorCode::FlushAborted
        ) {
            self.drop_on_return = true;
        }
    }

    fn publish_buffer(
        &mut self,
        buffer: &QwpWsColumnarBuffer,
        ack_level: Option<AckLevel>,
    ) -> std::result::Result<Option<u64>, FlushFailure> {
        if let Some(level) = ack_level {
            self.validate_ack_level(level)
                .map_err(FlushFailure::NotDelivered)?;
        }
        if let Err(err) = qwp_ws_check_error_background(&self.state) {
            return Err(FlushFailure::NotDelivered(err));
        }
        if buffer.is_empty() {
            return Ok(None);
        }

        buffer
            .check_can_flush()
            .map_err(FlushFailure::NotDelivered)?;

        // A buffer goes out as one frame, or in frames that the server
        // commits together when it is above the frame cap and the server
        // has told its frame limit: see `flush_qwp_ws_through`. Either way
        // it is one publication, with no soft target as a split of a chunk
        // has.
        let (frame_cap, server_frame_limit_known) = self.effective_hard_frame_cap();
        let max_buf_size = self.max_buf_size;
        // What keeps a buffer above the frame cap from going out in several
        // frames, when one thing does.
        let not_in_frames_hint = qwp_ws_not_in_frames_hint(
            frame_cap >= max_buf_size,
            server_frame_limit_known,
            self.foreground.delta_enabled(),
        );
        let result = {
            let Self {
                foreground,
                state,
                buffer_scratch,
                ..
            } = self;
            let mut encoder = SfaBufferEncoder {
                foreground,
                scratch: buffer_scratch,
            };
            flush_qwp_ws_pooled(
                state,
                &mut encoder,
                buffer,
                frame_cap,
                max_buf_size,
                server_frame_limit_known,
            )
        };
        let result = result.map_err(|err| match err {
            // The buffer did not fit one frame.
            QwpWsFlushError::Failed(err)
                if !not_in_frames_hint.is_empty() && err.code() == ErrorCode::BatchTooLarge =>
            {
                let msg = format!("{}{}", err.msg(), not_in_frames_hint);
                err.reclassified(ErrorCode::BatchTooLarge, msg)
            }
            QwpWsFlushError::Refused(err) | QwpWsFlushError::Failed(err) => err,
        });
        if let Err(err) = &result {
            self.latch_if_connection_is_spent(err);
        }
        let fsn = result.map_err(FlushFailure::NotDelivered)?;
        // The last frame of a buffer always commits, so it also closes a
        // group a failed split could not.
        self.sfa_deferred_group_open = false;
        Ok(fsn)
    }

    fn flush_chunk(
        &mut self,
        chunk: &mut Chunk<'_>,
        wait: WaitForAck,
    ) -> std::result::Result<(), FlushFailure> {
        self.flush_chunk_boundary(chunk, wait).map(|_| ())
    }

    fn flush_chunk_and_get_fsn(
        &mut self,
        chunk: &mut Chunk<'_>,
    ) -> std::result::Result<u64, FlushFailure> {
        self.flush_chunk_boundary(chunk, WaitForAck::No)
    }

    fn flush_chunk_boundary(
        &mut self,
        chunk: &mut Chunk<'_>,
        wait: WaitForAck,
    ) -> std::result::Result<u64, FlushFailure> {
        // Preflight: durable opt-in is validated before encode/append, so a
        // rejected level leaves the chunk and queue untouched.
        if let WaitForAck::Yes(level) = wait {
            self.validate_ack_level(level)
                .map_err(FlushFailure::NotDelivered)?;
        }
        if let Err(e) = qwp_ws_check_error_background(&self.state) {
            return Err(FlushFailure::NotDelivered(e));
        }
        let caps = self.effective_frame_caps();
        // Whole-chunk fast path; only split when a single frame exceeds the cap.
        //
        // A split chunk emits every frame but the last with FLAG_DEFER_COMMIT, so
        // the whole chunk commits ONCE, at its final frame, instead of once per
        // frame. The chunk stays the atomic commit boundary, which is also the
        // store-and-forward replay unit.
        //
        // Safe against the reconnect-trim hazard because the server withholds a
        // deferred frame's ack while its rows sit uncommitted in the WAL writers
        // (QwpIngressProcessorState, questdb#7366, first shipped in 10.0.0;
        // questdb#7440 adds an early ack once the rows are force-committed).
        // questdb#7144 (9.4.1) introduced the flag but still acked deferred
        // frames, so a 9.4.x server can trim a prefix the reconnect then never
        // replays -- below the documented 10.0 floor, see doc/COMPATIBILITY.md.
        // An unacknowledged frame is never trimmed, so a reconnect mid-group
        // replays it -- at-least-once, as intended. The boundary to wait for is
        // the last frame's FSN; its cumulative ack covers the prefix. (In delta
        // mode the frames are not individually self-sufficient; the driver
        // re-registers the dictionary via a catch-up frame on reconnect.)
        //
        // See `publish_split_sfa` for the window valve that keeps a long split
        // from deferring more frames than the publication window can hold.
        let boundary =
            match self.publish_chunk_sfa(chunk, None, caps.for_range(chunk.row_count()), false)? {
                SfaPublishOutcome::Published(fsn) => fsn,
                SfaPublishOutcome::TooLarge {
                    encoded_len,
                    max_buf_size,
                } => {
                    let err = sfa_frame_size_error(encoded_len, max_buf_size);
                    let row_count = chunk.row_count();
                    match split_mid(row_count) {
                        Some(mid) => {
                            // Either half can fail after enqueueing deferred
                            // frames -- the halves recurse, so the very first
                            // call can publish a prefix and then fail on its own
                            // remainder. Guard both together; see
                            // `close_failed_split`.
                            let published_before = self.sfa_published_fsn();
                            let split = match self.publish_split_sfa(chunk, 0, mid, caps, true) {
                                Ok(_) => {
                                    self.publish_split_sfa(chunk, mid, row_count - mid, caps, false)
                                }
                                Err(e) => Err(e),
                            };
                            match split {
                                Ok(fsn) => fsn,
                                Err(e) => return Err(self.close_failed_split(published_before, e)),
                            }
                        }
                        None => return Err(FlushFailure::NotDelivered(err)),
                    }
                }
            };
        chunk.clear();
        if let WaitForAck::Yes(level) = wait {
            // The frame is in the local queue; a wait failure is delivery-unknown.
            self.wait_for_boundary(level, boundary, self.sync_timeout)
                .map_err(FlushFailure::DeliveryUnknown)?;
        }
        Ok(boundary)
    }

    /// The queue's published-FSN watermark.
    ///
    /// `Err` is kept distinct from `Ok(None)`: a read can fail because the
    /// runner latched a durability or terminal error *during* the flush, i.e.
    /// after frames were already appended. Collapsing that into `None` would
    /// make an errored read look like a virgin queue.
    fn sfa_published_fsn(&self) -> crate::Result<Option<u64>> {
        qwp_ws_published_fsn_background(&self.state)
    }

    /// Handle a split that failed part-way: close the group if anything reached
    /// the queue, and classify the error accordingly.
    ///
    /// A split recurses, so a failure in either half can leave deferred frames
    /// enqueued -- including the very first call, which publishes its own prefix
    /// before failing on its own remainder. Comparing the published watermark
    /// tells the two cases apart: frames enqueued means the chunk partly reached
    /// the server, so it needs a committing frame after it AND must not be
    /// reported as safe to blind-retry. Nothing enqueued means the flush is a
    /// clean rejection and stays one.
    fn close_failed_split(
        &mut self,
        published_before: crate::Result<Option<u64>>,
        err: FlushFailure,
    ) -> FlushFailure {
        // A pair of successful reads showing the SAME watermark proves nothing
        // was enqueued. So does a failed read BEFORE the split: the terminal
        // and durability latches are permanent and every publish checks them,
        // so nothing could have been appended after. A read that fails only
        // AFTER the split latched mid-flight, when frames may already have been
        // appended: assume they were. Over-closing costs one empty frame and an
        // in_doubt error, while under-closing strands a deferred prefix nothing
        // can commit.
        let unchanged = match (&published_before, &self.sfa_published_fsn()) {
            (Ok(before), Ok(after)) => before == after,
            (Err(_), _) => true,
            (Ok(_), Err(_)) => false,
        };
        if unchanged {
            return err;
        }
        // A committing frame is only needed if a deferred group is actually
        // open. A split whose valve was closed throughout published nothing
        // deferred, so there is nothing to close -- but its frames did reach the
        // server, so the retry classification still applies.
        if self.sfa_deferred_group_open {
            self.commit_orphaned_prefix();
            // Still open: the close itself failed. Retire the connection on
            // return rather than park a queue whose tail nothing has committed
            // -- the reaper cannot reclaim it, and the next borrower's first
            // flush would commit this lease's prefix under its own boundary.
            if self.sfa_deferred_group_open {
                self.drop_on_return = true;
            }
        }
        deny_retry_after_partial(err)
    }

    /// Publish an empty committing frame to close a deferred prefix the rest of
    /// a split could not close.
    ///
    /// A deferred frame is never acked, so a prefix left with no committing
    /// frame after it can never be acked, never trimmed, and never commits: the
    /// slot's byte budget stays consumed, `wait()` can no longer succeed, and
    /// `close()` burns its whole drain timeout before giving up. If the caller
    /// then moves to another `sender_id` the slot becomes an orphan, and the
    /// orphan queue is opened with no producer, so nothing can ever append the
    /// committing frame it is waiting for.
    ///
    /// `DirectColumnBackend` handles the same case by marking the connection
    /// must-close, so the deferred remainder dies with the connection (a prefix
    /// its valve already force-committed stays committed). Store-and-forward
    /// cannot discard -- the frames are already durably enqueued -- so it does
    /// the opposite and commits them, which is the outcome
    /// `deny_retry_after_partial` already reports to the caller: delivery
    /// unknown, do not blind-retry.
    ///
    /// Best-effort by construction. The publish can itself fail (the same full
    /// queue that failed the suffix), and there is nothing further to do about
    /// it: the caller is already returning an error, and returning THIS error
    /// instead would hide the size failure that actually explains the flush.
    fn commit_orphaned_prefix(&mut self) {
        let empty = Chunk::new("");
        let frame_cap = self.effective_frame_caps().hard;
        // Deliberately does NOT clear `sfa_deferred_group_open` itself.
        // `publish_chunk_sfa` sets the flag from `defer_commit` on a successful
        // publish, so success clears it and failure leaves it set -- which is
        // what lets a later attempt on this backend try the close again. Clearing
        // it up front would record "no group open" over a queue whose tail is
        // still deferred, and nothing would ever retry.
        let _ = self.publish_chunk_sfa(&empty, None, frame_cap, false);
    }

    /// Encode `range` (`None` = whole chunk, no slice allocation) as a replay
    /// frame, check it against the cap, and append it to the queue. Returns
    /// [`SfaPublishOutcome::TooLarge`] (nothing queued, dict rolled back) when the
    /// frame exceeds the cap so the caller can split.
    fn publish_chunk_sfa(
        &mut self,
        chunk: &Chunk<'_>,
        range: Option<(usize, usize)>,
        frame_cap: usize,
        defer_commit: bool,
    ) -> std::result::Result<SfaPublishOutcome, FlushFailure> {
        let view;
        let target = match range {
            None => chunk,
            Some((offset, count)) => {
                view = unsafe { chunk.slice_rows(offset, count) };
                &view
            }
        };
        let result = {
            let Self {
                state,
                foreground,
                scratch,
                ..
            } = self;
            foreground.encode_persist_publish(
                frame_cap,
                |payload, symbol_dict, delta_enabled| {
                    if delta_enabled {
                        encoder::encode_chunk_into(
                            payload,
                            target,
                            symbol_dict,
                            scratch,
                            defer_commit,
                        )
                    } else {
                        encoder::encode_chunk_replay_into(
                            payload,
                            target,
                            symbol_dict,
                            scratch,
                            defer_commit,
                        )
                    }
                },
                |encoded| publish_qwp_ws_payload_background(state, encoded, frame_cap),
            )
        };
        if let Err(err) = &result {
            self.latch_if_connection_is_spent(err);
        }
        if matches!(result, Ok(SfaPublishOutcome::Published(_))) {
            // A committing frame closes whatever was open; a deferred one opens
            // a group. `TooLarge` queued nothing, so it changes neither.
            self.sfa_deferred_group_open = defer_commit;
        }
        result.map_err(FlushFailure::NotDelivered)
    }

    /// Append rows `[row_offset, row_offset + row_count)`, halving the range
    /// whenever a frame is still too large. Returns the last frame's FSN.
    ///
    /// `defer_commit` applies to the LAST frame this call emits; every earlier
    /// frame is deferred unconditionally. So a split chunk commits once, at its
    /// final frame, however many times the range has to halve — unless the
    /// publication window runs out first, see below.
    fn publish_split_sfa(
        &mut self,
        chunk: &Chunk<'_>,
        row_offset: usize,
        row_count: usize,
        caps: SfaFrameCaps,
        defer_commit: bool,
    ) -> std::result::Result<u64, FlushFailure> {
        // Bounded deferred window. A deferred frame is never acked, so the
        // queue bytes it occupies are never reclaimed; a split long enough to
        // fill the slot's byte budget would leave the committing frame unable
        // to submit at all — the foreground would block on back-pressure until
        // `sf_append_deadline` and fail, with the deferred prefix durably queued
        // and no frame to commit it.
        //
        // `DirectColumnBackend` bounds the same window with
        // `has_sync_commit_slot()` and force-commits the prefix when it fills
        // (see `publish_split`); the store-and-forward valve is to commit at
        // THIS frame instead, which drains the window and starts a fresh
        // deferred group. Rows are split whole, so an early-committed prefix is
        // always complete — the cost is extra commits for an over-window chunk,
        // not a partial row. The retry classification is unaffected: anything
        // enqueued before a failure already denies a blind retry.
        let defer_commit = defer_commit && sfa_has_deferred_commit_slot(&self.state);
        match self.publish_chunk_sfa(
            chunk,
            Some((row_offset, row_count)),
            caps.for_range(row_count),
            defer_commit,
        )? {
            SfaPublishOutcome::Published(fsn) => Ok(fsn),
            SfaPublishOutcome::TooLarge {
                encoded_len,
                max_buf_size,
            } => match split_mid(row_count) {
                Some(mid) => {
                    self.publish_split_sfa(chunk, row_offset, mid, caps, true)?;
                    self.publish_split_sfa(
                        chunk,
                        row_offset + mid,
                        row_count - mid,
                        caps,
                        defer_commit,
                    )
                    .map_err(deny_retry_after_partial)
                }
                None => Err(FlushFailure::NotDelivered(sfa_frame_size_error(
                    encoded_len,
                    max_buf_size,
                ))),
            },
        }
    }

    #[cfg(feature = "arrow-ingress")]
    fn flush_arrow_batch(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
        wait: WaitForAck,
    ) -> std::result::Result<(), FlushFailure> {
        self.flush_arrow_batch_boundary(table, batch, ts, overrides, wait)
            .map(|_| ())
    }

    #[cfg(feature = "arrow-ingress")]
    fn flush_arrow_batch_and_get_fsn(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
    ) -> std::result::Result<u64, FlushFailure> {
        self.flush_arrow_batch_boundary(table, batch, ts, overrides, WaitForAck::No)
    }

    #[cfg(feature = "arrow-ingress")]
    fn flush_arrow_batch_boundary(
        &mut self,
        table: TableName<'_>,
        batch: &RecordBatch,
        ts: ArrowTsSource,
        overrides: &[ArrowColumnOverride<'_>],
        wait: WaitForAck,
    ) -> std::result::Result<u64, FlushFailure> {
        if let WaitForAck::Yes(level) = wait {
            self.validate_ack_level(level)
                .map_err(FlushFailure::NotDelivered)?;
        }
        if let Err(e) = qwp_ws_check_error_background(&self.state) {
            return Err(FlushFailure::NotDelivered(e));
        }
        let caps = self.effective_frame_caps();
        let spec = ArrowFrameSpec {
            table,
            batch,
            ts,
            overrides,
        };
        // Whole-batch fast path; only split when a single frame exceeds the cap.
        // A split batch defers every frame but the last, so it commits once —
        // see `flush_chunk_boundary` for the rationale and the bounded-window
        // valve that keeps the deferred prefix from stranding.
        let boundary =
            match self.publish_arrow_sfa(&spec, None, caps.for_range(batch.num_rows()), false)? {
                SfaPublishOutcome::Published(fsn) => fsn,
                SfaPublishOutcome::TooLarge {
                    encoded_len,
                    max_buf_size,
                } => {
                    let err = sfa_frame_size_error(encoded_len, max_buf_size);
                    let row_count = batch.num_rows();
                    match split_mid(row_count) {
                        Some(mid) => {
                            // Both halves guarded together; see
                            // `flush_chunk_boundary` and `close_failed_split`.
                            let published_before = self.sfa_published_fsn();
                            let split =
                                match self.publish_arrow_split_sfa(&spec, 0, mid, caps, true) {
                                    Ok(_) => self.publish_arrow_split_sfa(
                                        &spec,
                                        mid,
                                        row_count - mid,
                                        caps,
                                        false,
                                    ),
                                    Err(e) => Err(e),
                                };
                            match split {
                                Ok(fsn) => fsn,
                                Err(e) => {
                                    return Err(self.close_failed_split(published_before, e));
                                }
                            }
                        }
                        None => return Err(FlushFailure::NotDelivered(err)),
                    }
                }
            };
        if let WaitForAck::Yes(level) = wait {
            self.wait_for_boundary(level, boundary, self.sync_timeout)
                .map_err(FlushFailure::DeliveryUnknown)?;
        }
        Ok(boundary)
    }

    /// Arrow counterpart of [`Self::publish_chunk_sfa`].
    #[cfg(feature = "arrow-ingress")]
    fn publish_arrow_sfa(
        &mut self,
        spec: &ArrowFrameSpec<'_>,
        range: Option<(usize, usize)>,
        frame_cap: usize,
        defer_commit: bool,
    ) -> std::result::Result<SfaPublishOutcome, FlushFailure> {
        let sliced;
        let batch = match range {
            None => spec.batch,
            Some((offset, count)) => {
                sliced = spec.batch.slice(offset, count);
                &sliced
            }
        };
        let result = {
            let Self {
                state, foreground, ..
            } = self;
            foreground.encode_persist_publish(
                frame_cap,
                |payload, symbol_dict, delta_enabled| {
                    if delta_enabled {
                        arrow_batch::encode_arrow_batch_into(
                            payload,
                            spec.table,
                            batch,
                            spec.ts,
                            spec.overrides,
                            symbol_dict,
                            defer_commit,
                        )
                    } else {
                        arrow_batch::encode_arrow_batch_replay_into(
                            payload,
                            spec.table,
                            batch,
                            spec.ts,
                            spec.overrides,
                            symbol_dict,
                            defer_commit,
                        )
                    }
                },
                |payload| publish_qwp_ws_payload_background(state, payload, frame_cap),
            )
        };
        if let Err(err) = &result {
            self.latch_if_connection_is_spent(err);
        }
        if matches!(result, Ok(SfaPublishOutcome::Published(_))) {
            self.sfa_deferred_group_open = defer_commit;
        }
        result.map_err(FlushFailure::NotDelivered)
    }

    /// Arrow counterpart of [`Self::publish_split_sfa`], including its
    /// bounded-deferred-window valve. Returns the last frame's FSN.
    #[cfg(feature = "arrow-ingress")]
    fn publish_arrow_split_sfa(
        &mut self,
        spec: &ArrowFrameSpec<'_>,
        row_offset: usize,
        row_count: usize,
        caps: SfaFrameCaps,
        defer_commit: bool,
    ) -> std::result::Result<u64, FlushFailure> {
        let defer_commit = defer_commit && sfa_has_deferred_commit_slot(&self.state);
        match self.publish_arrow_sfa(
            spec,
            Some((row_offset, row_count)),
            caps.for_range(row_count),
            defer_commit,
        )? {
            SfaPublishOutcome::Published(fsn) => Ok(fsn),
            SfaPublishOutcome::TooLarge {
                encoded_len,
                max_buf_size,
            } => match split_mid(row_count) {
                Some(mid) => {
                    self.publish_arrow_split_sfa(spec, row_offset, mid, caps, true)?;
                    self.publish_arrow_split_sfa(
                        spec,
                        row_offset + mid,
                        row_count - mid,
                        caps,
                        defer_commit,
                    )
                    .map_err(deny_retry_after_partial)
                }
                None => Err(FlushFailure::NotDelivered(sfa_frame_size_error(
                    encoded_len,
                    max_buf_size,
                ))),
            },
        }
    }

    fn sync(&mut self, ack_level: AckLevel) -> Result<()> {
        self.wait(ack_level, self.sync_timeout)
    }

    fn wait(&mut self, ack_level: AckLevel, timeout: Duration) -> Result<()> {
        self.validate_ack_level(ack_level)?;
        // A group a failed split could not close is un-ackable, so a wait on
        // it can only time out. Retry the close first; on success the
        // committing frame becomes the boundary.
        if self.sfa_deferred_group_open {
            self.commit_orphaned_prefix();
        }
        let Some(boundary) = qwp_ws_published_fsn_background(&self.state)? else {
            return Ok(());
        };
        self.wait_for_boundary(ack_level, boundary, timeout)
    }

    fn published_fsn(&self) -> Result<Option<u64>> {
        qwp_ws_published_fsn_background(&self.state)
    }

    fn acked_fsn(&self) -> Result<Option<u64>> {
        qwp_ws_acked_fsn_background(&self.state)
    }

    /// Block until the OK/durable watermark reaches `boundary`, then record it
    /// as the satisfied watermark (so a trailing `sync(level)`/`flush_and_wait`
    /// on the same boundary short-circuits). Short-circuits immediately when the
    /// cached watermark already covers `boundary`.
    fn wait_for_boundary(
        &mut self,
        ack_level: AckLevel,
        boundary: u64,
        timeout: Duration,
    ) -> Result<()> {
        let last_boundary = match ack_level {
            AckLevel::Ok => self.last_ok_sync_boundary,
            AckLevel::Durable | AckLevel::LocalDurable => self.last_durable_sync_boundary,
        };
        if last_boundary.is_some_and(|last| last >= boundary) {
            return Ok(());
        }

        // No-progress deadline: reset every time the ack/durable watermark
        // advances, so this only fires when the peer stays alive yet silent
        // (never advancing toward `boundary`) for `sync_timeout`. This mirrors
        // the direct backend, whose blocking read re-arms `request_timeout` on
        // every received frame and surfaces a timeout when none arrive.
        let mut deadline_anchor = Instant::now();
        let mut last_completed: Option<u64> = None;

        loop {
            // Snapshot before checking progress so an ACK/error between the
            // check and the condvar wait cannot be lost.
            let generation = qwp_ws_progress_generation_background(&self.state);
            let completed = match ack_level {
                AckLevel::Ok => qwp_ws_ok_fsn_background(&self.state)?,
                AckLevel::Durable | AckLevel::LocalDurable => {
                    qwp_ws_acked_fsn_background(&self.state)?
                }
            };
            if completed.is_some_and(|fsn| fsn >= boundary) {
                match ack_level {
                    AckLevel::Ok => self.last_ok_sync_boundary = Some(boundary),
                    AckLevel::Durable | AckLevel::LocalDurable => {
                        self.last_durable_sync_boundary = Some(boundary)
                    }
                }
                return Ok(());
            }
            // As in the row sender's wait: inside an auth callback whose
            // return this sender's reconnect needs, the ACK cannot arrive.
            // Each failed reconnect attempt notifies, so the wait below wakes
            // to recheck this as soon as the runner's token pull is refused.
            if let Some(err) = self
                .state
                .token_provider
                .as_ref()
                .and_then(|provider| provider.callback_wait_error())
            {
                return Err(err);
            }
            if completed != last_completed {
                last_completed = completed;
                deadline_anchor = Instant::now();
            }

            qwp_ws_check_error_background(&self.state)?;

            if !timeout.is_zero() && deadline_anchor.elapsed() >= timeout {
                return Err(sfa_sync_timeout(
                    timeout,
                    ack_level,
                    boundary,
                    completed,
                    qwp_ws_reconnect_failure_background(&self.state).as_ref(),
                ));
            }
            let deadline = if timeout.is_zero() {
                None
            } else {
                deadline_anchor.checked_add(timeout)
            };
            qwp_ws_wait_for_progress_background(&self.state, generation, deadline);
            // Sending, maintenance and failed reconnect attempts also notify.
            // Only watermark advancement above resets the no-progress deadline;
            // always recheck after waking, including a timeout racing the final
            // ACK or a terminal error.
        }
    }

    fn effective_hard_frame_cap(&self) -> (usize, bool) {
        let server_max = self.state.server_max_batch_size.load(Ordering::Acquire);
        effective_hard_frame_cap(
            self.max_buf_size,
            server_max,
            self.state.sfa_frame_payload_cap,
        )
    }

    fn effective_frame_caps(&self) -> SfaFrameCaps {
        let (hard, _) = self.effective_hard_frame_cap();
        SfaFrameCaps {
            hard,
            soft: hard.min(self.state.sfa_frame_split_target),
        }
    }
}

/// The store-and-forward `wait` poll loop made no progress toward `boundary`
/// for `sync_timeout`. Either the connection is alive but the server is not
/// advancing the ack/durable watermark (e.g. back-pressured WAL or a stuck
/// commit), or the connection is down and reconnecting keeps failing -- then
/// the error names that failure and carries its OIDC detail, so a credential
/// that needs a new sign-in reads as such.
///
/// Classified `FailoverRetry`, but — unlike the direct backend's
/// transport-timeout path, which drops the connection and discards its
/// uncommitted frames — the local SFA queue still holds every unacked frame
/// and the background runner keeps delivering them across reborrows and
/// reconnects. Re-flushing the same data would therefore duplicate it. The
/// correct recovery is to retry `wait()` (idempotent — it only re-observes
/// the watermark) until the runner catches up, or to close/drain the pool.
/// Delivery has *not* failed; the watermark simply has not reached `boundary`
/// yet.
fn sfa_sync_timeout(
    sync_timeout: Duration,
    ack_level: AckLevel,
    boundary: u64,
    completed: Option<u64>,
    reconnect_failure: Option<&crate::Error>,
) -> crate::Error {
    let level = match ack_level {
        AckLevel::Ok => "ok",
        AckLevel::Durable => "durable",
        AckLevel::LocalDurable => "local durable",
    };
    ack_wait_timeout_error(
        &format!("QWP/WebSocket store-and-forward wait({level})"),
        sync_timeout,
        boundary,
        completed,
        reconnect_failure,
        // The store-and-forward backend always runs a background runner.
        crate::ingress::QwpWsProgress::Background,
    )
}

#[cfg(test)]
mod tests {
    use super::{effective_hard_frame_cap, split_mid};

    #[test]
    fn effective_hard_cap_reports_whether_the_server_cap_is_known() {
        assert_eq!(effective_hard_frame_cap(1000, 0, 800), (800, false));
        assert_eq!(effective_hard_frame_cap(1000, 400, 800), (400, true));
        assert_eq!(effective_hard_frame_cap(1000, 1200, 800), (800, true));
    }

    #[test]
    fn split_mid_stops_at_one_row() {
        assert_eq!(split_mid(0), None);
        assert_eq!(split_mid(1), None);
        for count in 2..=8 {
            assert_eq!(split_mid(count), Some(count - 1));
        }
    }

    #[test]
    fn split_ranges_preserve_alignment_and_order_down_to_single_rows() {
        for rows in 1..=4096 {
            let mut pending = vec![(0usize, rows)];
            let mut next_row = 0;
            while let Some((offset, count)) = pending.pop() {
                assert!(offset.is_multiple_of(8) || count == 1);
                if let Some(mid) = split_mid(count) {
                    assert!(mid > 0 && mid < count);
                    pending.push((offset + mid, count - mid));
                    pending.push((offset, mid));
                } else {
                    assert_eq!(count, 1);
                    assert_eq!(offset, next_row);
                    next_row += 1;
                }
            }
            assert_eq!(next_row, rows);
        }
    }

    #[test]
    fn split_mid_returns_eight_aligned_point_below_count() {
        for count in [9usize, 12, 15, 16, 17, 100, 10_000, 16_384] {
            let mid = split_mid(count).unwrap();
            assert_eq!(
                mid % 8,
                0,
                "split point must be 8-aligned for count {count}"
            );
            assert!(mid >= 8, "split point must be at least 8 for count {count}");
            assert!(
                mid < count,
                "split point must make progress for count {count}"
            );
        }
    }

    #[test]
    fn sfa_frame_caps_keep_small_ranges_at_the_hard_cap() {
        use super::SfaFrameCaps;

        let caps = SfaFrameCaps {
            hard: 1000,
            soft: 400,
        };
        // Small ranges may split, but only to satisfy the hard cap.
        for rows in 0..=8 {
            assert_eq!(caps.for_range(rows), 1000);
        }
        // Larger ranges aim for the two-frames-per-segment target.
        assert_eq!(caps.for_range(9), 400);
        assert_eq!(caps.for_range(10_000), 400);
    }

    #[test]
    fn deny_retry_after_partial_downgrades_not_delivered_and_never_upgrades() {
        use super::{FlushFailure, deny_retry_after_partial};
        use crate::{Error, ErrorCode};

        // Once a split has put a prefix on the server, a "safe to retry"
        // (`NotDelivered`) failure on the remainder must become in-doubt
        // (`DeliveryUnknown`) so the caller does not blind-retry and duplicate
        // the committed / enqueued prefix.
        let nd = FlushFailure::NotDelivered(Error::new(ErrorCode::SocketError, "boom"));
        assert!(nd.is_not_delivered());
        let downgraded = deny_retry_after_partial(nd);
        assert!(!downgraded.is_not_delivered());
        assert!(
            downgraded.into_error().in_doubt(),
            "downgraded failure must be flagged in-doubt"
        );

        // The reverse must never happen: an already in-doubt failure stays in
        // doubt — upgrading it back to retryable could cause data loss.
        let du = FlushFailure::DeliveryUnknown(Error::new(ErrorCode::SocketError, "boom"));
        let still = deny_retry_after_partial(du);
        assert!(!still.is_not_delivered());
        assert!(still.into_error().in_doubt());
    }
}
