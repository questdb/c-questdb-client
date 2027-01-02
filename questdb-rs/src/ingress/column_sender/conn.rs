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

//! Dedicated pipelined QWP/WebSocket connection for the column-major
//! sender.
//!
//! `ColumnConn` owns its socket end-to-end. Each `publish_qwp` writes a
//! single QWP frame into the connection's reusable write buffer, masks it
//! per RFC 6455, and `write_all`s to the socket — then returns immediately
//! without waiting for the server's ack. Between publishes, ready acks
//! are drained non-blocking via `try_drain_acks`. When the in-flight
//! count hits the protocol cap (128), the next non-deferred publish
//! blocks until one ack frees a slot. Deferred publishes reserve one
//! in-flight slot for the later commit-triggering frame. An explicit
//! `sync_all_acks` blocks until every in-flight frame is acknowledged.
//!
//! No replay queue, no background thread — single-thread, single-socket,
//! pipelined.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::discovery::Binding;
use crate::ingress::RawQwpWsRoundStream;
use crate::ingress::conf::DurableAckTiers;
use crate::ingress::sender::qwp_ws::WsStream;
use crate::ws::frame::{self, FrameError, FrameHeader, Opcode, encode_client_frame};
use crate::ws::mask::{MaskKeySource, apply_mask};
use crate::{Result, error};

use crate::ingress::AckLevel;

use super::qwp_frame_size_error;

/// Bytes the encoder leaves untouched at the start of `write_buf` so the
/// WS header can be prepended in place without a copy. RFC 6455 §5.2: the
/// client-to-server header is at most 14 bytes (1 flag + 1 len + 8 ext len
/// + 4 mask key).
pub(crate) const WS_HEADER_RESERVE: usize = 14;

// Status bytes from the QWP/WS response opcode table. Duplicated here per
// the "no row-API code reuse" stance — the column sender never reaches
// into `crate::ingress::sender::qwp_ws_codec`.
const QWP_STATUS_OK: u8 = 0x00;
const QWP_STATUS_DURABLE_ACK: u8 = 0x02;
const QWP_STATUS_LOCAL_DURABLE_ACK: u8 = 0x0E;
const QWP_STATUS_SCHEMA_MISMATCH: u8 = 0x03;
const QWP_STATUS_PARSE_ERROR: u8 = 0x05;
const QWP_STATUS_INTERNAL_ERROR: u8 = 0x06;
const QWP_STATUS_SECURITY_ERROR: u8 = 0x08;
const QWP_STATUS_WRITE_ERROR: u8 = 0x09;
const QWP_STATUS_NOT_WRITABLE: u8 = 0x0C;

/// Cap on a single inbound WS frame. Well above QWP's 16 MiB batch limit
/// but small enough to refuse obviously bogus declared lengths early.
const MAX_INBOUND_FRAME_BYTES: u64 = 256 * 1024 * 1024;

/// Cap on published-but-unacked frames. `ColumnConn` has no queue and no
/// replay (unlike the store-and-forward path, which is bounded by its segment
/// ring), so this is the only bound on both `pending_acks` growth against a
/// peer that withholds acks and the frame count left delivery-unknown if the
/// socket dies. `has_sync_commit_slot` reserves the last slot for a deferred
/// publish's commit frame. The historical QWP spec listed 128, but the server
/// neither negotiates nor enforces a frame-count window.
const MAX_IN_FLIGHT: u32 = 128;

/// Best-effort write budget for the Close frame on Drop. Short enough
/// that a wedged peer cannot block deallocation of the connection.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(200);

/// RFC 6455 §7.4.1 normal closure status, big-endian.
const WS_CLOSE_STATUS_NORMAL: [u8; 2] = 1000u16.to_be_bytes();

/// Metadata for one published-but-unacked frame. Pushed on publish,
/// popped (front) when the matching OK arrives.
struct PendingAck {
    fsn: u64,
}

/// One pipelined QWP/WebSocket connection owned by the column-major
/// sender. See module docs.
pub(crate) struct ColumnConn {
    /// Underlying TCP/TLS WebSocket transport. Stored as `Option` so transport
    /// failures (`0x0C` demotion, timeouts, socket errors, peer `Close`) can
    /// drop the socket immediately before any reconnect sleep or coordinator
    /// lookup rather than holding the demoted peer open until `Drop`.
    stream: Option<WsStream>,
    /// Bytes the WS handshake read past the upgrade response, plus any
    /// bytes from inbound WS frames already consumed past their header.
    /// Drained before reading more from the socket.
    leftover: Vec<u8>,
    /// Reusable outbound buffer. Bytes 0..WS_HEADER_RESERVE are reserved
    /// for the WS header; the encoder writes the QWP frame body from
    /// offset WS_HEADER_RESERVE onwards.
    write_buf: Vec<u8>,
    /// Reusable inbound scratch (one ack frame's worth).
    read_buf: Vec<u8>,
    mask_keys: MaskKeySource,
    /// Sequence assigned to the next published frame. QWP server numbers
    /// client frames starting at 0; first publish gets fsn 0.
    next_fsn: u64,
    /// Published-but-unacked frames, ordered by fsn. Pushed on publish,
    /// popped (front) when the matching OK arrives.
    pending_acks: VecDeque<PendingAck>,
    /// Number of published-but-unacked frames. Redundant with
    /// `pending_acks.len()` but avoids a cast for the 128 cap check.
    in_flight: u32,
    /// For ack_level=Durable: per-table seq_txn watermark the server has
    /// reported reaching durable storage.
    durable_watermarks: HashMap<String, i64>,
    /// Per-table seq_txn high-water mark observed in OK acks but not yet
    /// confirmed durable. Populated by every Ok ack regardless of the
    /// caller's `ack_level`, so a later `sync(Durable)` can still wait
    /// for earlier frames that were drained by `sync(Ok)` or
    /// `try_drain_acks`. Satisfied entries are removed once
    /// `durable_watermarks` reaches them.
    pending_durable_targets: HashMap<String, i64>,
    /// Sticky: once `true`, the connection cannot be used for further
    /// publishes; the pool drops the slot on return.
    must_close: bool,
    /// Sticky: set when `must_close` was latched by a **transport-level**
    /// failure (socket write/read error, EOF, server-closed, framing/parse
    /// error) — i.e. the cases that surface as `FailoverRetry`. The pool reads
    /// this on return to decide whether to mark the connection's endpoint
    /// unhealthy: a transport death rotates future borrows away from the dead
    /// peer, but a server-data rejection (schema / `ServerFlushError`) or a
    /// pool-driven `mark_must_close` (un-sync'd pending frames) leaves the
    /// endpoint healthy.
    transport_dead: bool,
    /// Sticky: the connection is logically **spent** but its transport is
    /// healthy — today only a full connection-scoped symbol dictionary
    /// ([`SymbolDictFull`](crate::ErrorCode::SymbolDictFull)), which no later
    /// call can clear. It must be retired on return (like `must_close`, and
    /// [`must_close`](Self::must_close) reports it as such so the pool drops it
    /// and `reborrow_from_pool` swaps it out), but unlike a transport death the
    /// already-published deferred frames can and should still be committed:
    /// the [`publish_qwp`](Self::publish_qwp) / [`sync_all_acks`](Self::sync_all_acks)
    /// guards read the raw `must_close` field, not this one, so a symbol-less
    /// commit of the in-flight tail still goes through, and
    /// [`can_drain_in_flight`](Self::can_drain_in_flight) stays `true`. Interning
    /// a genuinely new symbol still fails `SymbolDictFull` at the dictionary, so
    /// leaving publishes open costs nothing.
    spent: bool,
    /// Index into the pool's configured endpoint list this connection was
    /// opened against. The pool marks this endpoint unhealthy in its shared
    /// health tracker when the connection dies, so subsequent borrows rotate
    /// to a live endpoint instead of re-hitting the dead peer.
    endpoint_idx: usize,
    max_buf_size: usize,
    request_timeout: Duration,
    durable_ack_tiers: DurableAckTiers,
    /// Interval between keepalive PINGs while a durable sync waits; zero
    /// disables them. See [`Self::recv_durable_response`].
    durable_ack_keepalive_interval: Duration,
    last_durable_keepalive_ping: Option<Instant>,
    /// Discovered `(host, port)` for connection events in managed mode without
    /// indexing static endpoints.
    discovered_endpoint: Option<(String, String)>,
    /// Active coordinator binding verified during the managed HTTP 101 upgrade,
    /// used to invalidate parked pooled connections on primary change.
    bound_binding: Option<Arc<Binding>>,
    /// `true` for coordinator-discovered managed connections. Enforces
    /// replicated-only durable ACKs and prevents recycling while durable
    /// targets remain unconfirmed.
    is_discovery: bool,
    /// Close-time flush budget used to cap drop commits by
    /// `min(request_timeout, close_flush_timeout)` when non-zero.
    close_flush_timeout: Duration,
}

#[derive(Clone, Copy)]
enum WaitTimeoutKind {
    SlotAck,
    SyncAck,
    SyncAckNoProgress,
    DurableSync,
    DurableSyncNoProgress,
}

#[cfg(test)]
struct TestClock {
    base: Option<Instant>,
    offset: Duration,
    step_delays: VecDeque<Duration>,
}

#[cfg(test)]
thread_local! {
    static TEST_CLOCK: std::cell::RefCell<TestClock> = const {
        std::cell::RefCell::new(TestClock {
            base: None,
            offset: Duration::ZERO,
            step_delays: VecDeque::new(),
        })
    };
}

#[inline]
fn test_now() -> Instant {
    #[cfg(test)]
    {
        TEST_CLOCK.with(|c| {
            let clock = c.borrow();
            match clock.base {
                Some(base) => base.checked_add(clock.offset).unwrap_or(base),
                None => Instant::now(),
            }
        })
    }
    #[cfg(not(test))]
    {
        Instant::now()
    }
}

#[cfg(test)]
fn advance_test_clock_step() {
    TEST_CLOCK.with(|c| {
        let mut clock = c.borrow_mut();
        if let Some(step) = clock.step_delays.pop_front() {
            clock.offset = clock.offset.saturating_add(step);
        }
    });
}

#[derive(Clone, Copy)]
struct WaitDeadline {
    deadline: Instant,
    budget: Duration,
    kind: WaitTimeoutKind,
}

impl WaitDeadline {
    fn from_budget(budget: Option<Duration>, kind: WaitTimeoutKind) -> Option<Self> {
        let budget = budget?;
        let deadline = test_now().checked_add(budget)?;
        Some(Self {
            deadline,
            budget,
            kind,
        })
    }

    fn with_kind(self, kind: WaitTimeoutKind) -> Self {
        Self { kind, ..self }
    }

    fn earlier(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) => {
                if x.deadline <= y.deadline {
                    Some(x)
                } else {
                    Some(y)
                }
            }
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }
}

fn socket_timeout_opt(timeout: Duration) -> Option<Duration> {
    (!timeout.is_zero()).then_some(timeout)
}

fn effective_sync_timeout(
    request_timeout: Duration,
    max_wait: Option<Duration>,
) -> Option<Duration> {
    match (
        socket_timeout_opt(request_timeout),
        max_wait.and_then(socket_timeout_opt),
    ) {
        (Some(req), Some(cap)) => Some(req.min(cap)),
        (Some(req), None) => Some(req),
        (None, Some(cap)) => Some(cap),
        (None, None) => None,
    }
}

fn remaining_until_deadline(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(test_now())
        .filter(|d| !d.is_zero())
}

impl ColumnConn {
    /// Wrap an already-connected, endpoint-tagged raw QWP/WS stream
    /// ([`RawQwpWsRoundStream`]) opened by the pool's shared
    /// [`crate::ingress::QwpWsConnector`]. Endpoint selection, TLS, auth, and
    /// the HTTP→WS upgrade have already happened; this only attaches the
    /// per-connection ack-bookkeeping state.
    pub(crate) fn from_round_stream(raw: RawQwpWsRoundStream) -> Result<Self> {
        let mask_keys = MaskKeySource::new()
            .map_err(|e| error::fmt!(SocketError, "MaskKeySource init failed: {}", e.0))?;
        Ok(Self {
            stream: Some(raw.stream),
            leftover: raw.leftover,
            write_buf: Vec::with_capacity(64 * 1024),
            read_buf: Vec::with_capacity(4 * 1024),
            mask_keys,
            next_fsn: 0,
            pending_acks: VecDeque::new(),
            in_flight: 0,
            durable_watermarks: HashMap::new(),
            pending_durable_targets: HashMap::new(),
            must_close: false,
            transport_dead: false,
            spent: false,
            endpoint_idx: raw.endpoint_idx,
            max_buf_size: raw.max_buf_size,
            request_timeout: raw.request_timeout,
            durable_ack_tiers: raw.durable_ack_tiers,
            durable_ack_keepalive_interval: raw.durable_ack_keepalive_interval,
            last_durable_keepalive_ping: None,
            discovered_endpoint: raw.discovered_endpoint,
            bound_binding: raw.bound_binding,
            is_discovery: raw.is_discovery,
            close_flush_timeout: raw.close_flush_timeout,
        })
    }

    /// Build a connection around an already-open `stream` without the
    /// handshake. The socket is never touched by the ack-bookkeeping
    /// logic, so tests can drive `process_response` / `push_pending`
    /// against a dummy connected pair.
    #[cfg(test)]
    pub(crate) fn for_test(stream: WsStream, durable_ack_tiers: DurableAckTiers) -> Self {
        Self {
            stream: Some(stream),
            leftover: Vec::new(),
            write_buf: Vec::new(),
            read_buf: Vec::new(),
            mask_keys: MaskKeySource::new().expect("test mask key source"),
            next_fsn: 0,
            pending_acks: VecDeque::new(),
            in_flight: 0,
            durable_watermarks: HashMap::new(),
            pending_durable_targets: HashMap::new(),
            must_close: false,
            transport_dead: false,
            spent: false,
            endpoint_idx: 0,
            max_buf_size: 1 << 20,
            request_timeout: Duration::from_secs(30),
            durable_ack_tiers,
            durable_ack_keepalive_interval: Duration::from_millis(200),
            last_durable_keepalive_ping: None,
            discovered_endpoint: None,
            bound_binding: None,
            is_discovery: false,
            close_flush_timeout: Duration::ZERO,
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_durable_target_count(&self) -> usize {
        self.pending_durable_targets.len()
    }

    /// `true` when the connection must be retired on return rather than
    /// recycled — either hard-latched (`must_close`, e.g. a transport death or a
    /// pool-driven discard), logically [`spent`](Self::mark_spent) (a full
    /// symbol dictionary), or a managed discovery connection with unconfirmed
    /// durable targets. All three make `reborrow_from_pool` swap it out and the
    /// pool drop it; only a hard latch blocks committing the in-flight tail
    /// first (see [`can_drain_in_flight`](Self::can_drain_in_flight)).
    pub(crate) fn must_close(&self) -> bool {
        self.must_close
            || self.spent
            || (self.is_discovery && !self.pending_durable_targets.is_empty())
    }

    /// Discovered `(host, port)` for this connection in managed mode.
    pub(crate) fn discovered_endpoint(&self) -> Option<(&str, &str)> {
        self.discovered_endpoint
            .as_ref()
            .map(|(host, port)| (host.as_str(), port.as_str()))
    }

    /// Coordinator binding verified during the managed HTTP 101 upgrade.
    pub(crate) fn bound_binding(&self) -> Option<&Arc<Binding>> {
        self.bound_binding.as_ref()
    }

    /// `true` when this connection was opened via coordinator discovery.
    // Consumed by pooled discovery lifecycle handling in `db.rs`.
    #[allow(dead_code)]
    pub(crate) fn is_discovery(&self) -> bool {
        self.is_discovery
    }

    /// Configured close-time flush timeout for drop-time commit capping.
    pub(crate) fn close_flush_timeout(&self) -> Duration {
        self.close_flush_timeout
    }

    /// `true` when `must_close` was latched by a transport-level failure (the
    /// pool then marks this connection's endpoint unhealthy).
    pub(crate) fn transport_dead(&self) -> bool {
        self.transport_dead
    }

    /// `true` when a best-effort commit of the already-published deferred frames
    /// can still succeed: the transport is alive and the connection was not
    /// hard-latched. A [`spent`](Self::mark_spent) (dictionary-full) connection
    /// stays drainable — that is the whole point of the distinct state — so the
    /// drop-time commit (`commit_in_flight_on_drop`) and an explicit `commit()`
    /// both preserve the tail instead of discarding it.
    pub(crate) fn can_drain_in_flight(&self) -> bool {
        !self.must_close && !self.transport_dead && self.stream.is_some()
    }

    /// Mark the connection logically spent (dictionary full) so the pool retires
    /// it on return, without hard-latching it: the in-flight tail can still be
    /// committed. See the `spent` field.
    pub(crate) fn mark_spent(&mut self) {
        self.spent = true;
    }

    /// Index of the pool endpoint this connection was opened against.
    pub(crate) fn endpoint_idx(&self) -> usize {
        self.endpoint_idx
    }

    /// Force the connection into the terminal `must_close` state so
    /// the pool drops it on return instead of recycling it. Used by
    /// the higher-level error-recovery path when a mid-call failure
    /// leaves the conn with in-flight uncommitted data that the next
    /// borrower would otherwise commit alongside their own.
    pub(crate) fn mark_must_close(&mut self) {
        self.must_close = true;
    }

    /// Hand `encode` a `&mut Vec<u8>` with `WS_HEADER_RESERVE` bytes
    /// pre-reserved at the front; `encode` appends the QWP frame body to
    /// it. Frame the result as a WS binary frame (mask in place), write
    /// the bytes to the socket, return the assigned FSN.
    ///
    /// On any socket or protocol failure the connection is latched as
    /// `must_close` and the original error is returned.
    ///
    /// The error half of the result distinguishes whether any byte of the
    /// frame could have reached the wire ([`PublishError::DuringWrite`]) from a
    /// failure proven to precede transmission ([`PublishError::BeforeWrite`]).
    /// Publish-only callers treat both alike; the ACKing flush path uses the
    /// distinction to classify delivery certainty (see `FlushFailure`).
    #[cfg_attr(
        not(any(test, feature = "arrow-ingress")),
        allow(dead_code, reason = "called by arrow-ingress and unit tests")
    )]
    pub(crate) fn publish_qwp<F>(
        &mut self,
        encode: F,
    ) -> std::result::Result<PublishedFrame, PublishError>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<()>,
    {
        self.publish_qwp_with_timeout(None, encode)
    }

    pub(crate) fn publish_qwp_with_timeout<F>(
        &mut self,
        io_timeout_cap: Option<Duration>,
        encode: F,
    ) -> std::result::Result<PublishedFrame, PublishError>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<()>,
    {
        if self.must_close || self.stream.is_none() {
            return Err(PublishError::BeforeWrite(error::fmt!(
                SocketError,
                "QWP/WebSocket connection latched as terminal; \
                 return the sender to the pool and acquire a fresh one."
            )));
        }

        // Set up the buffer: 14 zero bytes that the WS header will
        // overwrite once we know the actual payload length.
        self.write_buf.clear();
        self.write_buf.resize(WS_HEADER_RESERVE, 0);

        // Caller writes the QWP frame body.
        if let Err(e) = encode(&mut self.write_buf) {
            // Encode failure leaves the connection usable — the bytes
            // never hit the wire — but the buffer state needs resetting
            // so the next publish starts clean.
            self.write_buf.clear();
            return Err(PublishError::BeforeWrite(e));
        }

        let payload_len = self.write_buf.len() - WS_HEADER_RESERVE;
        if payload_len > self.max_buf_size {
            return Err(PublishError::BeforeWrite(qwp_frame_size_error(
                payload_len,
                self.max_buf_size,
            )));
        }

        let mask_key = match self.mask_keys.next_key() {
            Ok(k) => k,
            Err(e) => {
                return Err(PublishError::BeforeWrite(self.latch(error::fmt!(
                    SocketError,
                    "mask key entropy failed: {}",
                    e.0
                ))));
            }
        };

        // Apply the mask to the QWP frame body in place.
        apply_mask(&mut self.write_buf[WS_HEADER_RESERVE..], mask_key, 0);

        // Compute the WS header byte count for this payload length.
        let ws_header_len = ws_header_len_for(payload_len);
        let header_offset = WS_HEADER_RESERVE - ws_header_len;
        write_ws_header(
            &mut self.write_buf[header_offset..WS_HEADER_RESERVE],
            payload_len,
            mask_key,
        );

        // Arming the write timeout still precedes any byte hitting the wire.
        let io_timeout = effective_sync_timeout(self.request_timeout, io_timeout_cap);
        if let Err(e) = self.set_timeouts(io_timeout, io_timeout) {
            return Err(PublishError::BeforeWrite(e));
        }
        let write_res = match self.stream.as_mut() {
            Some(stream) => stream.write_all(&self.write_buf[header_offset..]),
            None => {
                return Err(PublishError::BeforeWrite(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                ))));
            }
        };
        if let Err(e) = write_res {
            return Err(PublishError::DuringWrite(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket socket write failed: {}",
                e
            ))));
        }
        let flush_res = match self.stream.as_mut() {
            Some(stream) => stream.flush(),
            None => {
                return Err(PublishError::DuringWrite(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                ))));
            }
        };
        if let Err(e) = flush_res {
            return Err(PublishError::DuringWrite(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket socket flush failed: {}",
                e
            ))));
        }

        let fsn = self.next_fsn;
        self.next_fsn = self.next_fsn.wrapping_add(1);
        Ok(PublishedFrame { fsn })
    }

    /// Record a just-published frame as in-flight. Called by
    /// `PooledSenderCore::flush` after `publish_qwp` succeeds.
    pub(crate) fn push_pending(&mut self, fsn: u64) {
        self.pending_acks.push_back(PendingAck { fsn });
        self.in_flight += 1;
    }

    pub(crate) fn next_fsn(&self) -> u64 {
        self.next_fsn
    }

    /// Number of published-but-unacked frames.
    pub(crate) fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// `true` when a deferred publish can still leave one in-flight slot
    /// for the later non-deferred sync commit frame.
    pub(crate) fn has_sync_commit_slot(&self) -> bool {
        self.in_flight < MAX_IN_FLIGHT - 1
    }

    pub(crate) fn validate_ack_level(&self, ack_level: AckLevel) -> Result<()> {
        if self.is_discovery && ack_level == AckLevel::LocalDurable {
            return Err(error::fmt!(
                InvalidApiCall,
                "AckLevel::LocalDurable is not supported in managed discovery mode; \
                 wait for AckLevel::Durable instead."
            ));
        }
        self.durable_ack_tiers.check_ack_level(ack_level)
    }

    /// Drain any QWP responses available without blocking, processing each
    /// (OK acks, durable acks, etc.) into the in-flight bookkeeping.
    #[cfg_attr(
        not(any(test, feature = "arrow-ingress")),
        allow(dead_code, reason = "called by arrow-ingress and unit tests")
    )]
    pub(crate) fn try_drain_acks(&mut self) -> Result<()> {
        self.try_drain_acks_capped(None)
    }

    /// Like [`try_drain_acks`](Self::try_drain_acks), while bounding inbound
    /// control-frame chatter and PONG writes by `max_wait` when supplied.
    pub(crate) fn try_drain_acks_capped(&mut self, max_wait: Option<Duration>) -> Result<()> {
        if self.must_close || self.stream.is_none() {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket connection latched as terminal."
            ));
        }
        let base_timeout = socket_timeout_opt(self.request_timeout);
        let effective = max_wait
            .map(|cap| effective_sync_timeout(self.request_timeout, Some(cap)).unwrap_or(cap));
        let deadline = WaitDeadline::from_budget(effective, WaitTimeoutKind::SyncAck);
        while let Some(response) = self.try_recv_qwp_response(deadline)? {
            self.process_response(response)?;
            self.remaining_or_timeout(deadline)?;
        }
        if deadline.is_some() {
            self.set_timeouts(base_timeout, base_timeout)?;
        }
        Ok(())
    }

    /// Block until the in-flight count drops by at least one, freeing a
    /// publish slot. Used when `in_flight == MAX_IN_FLIGHT`.
    ///
    /// "Saw an OK frame" is not the same as "freed a slot": a cumulative OK
    /// that advances no pending frame (handled as a no-op by `process_response`)
    /// frees nothing, so the loop waits for `in_flight` to actually fall rather
    /// than for the first OK. One monotonic deadline bounds the wait across
    /// every inbound frame including Ping/Pong chatter.
    #[cfg_attr(
        not(any(test, feature = "arrow-ingress")),
        allow(dead_code, reason = "called by arrow-ingress and unit tests")
    )]
    pub(crate) fn drain_one_ack_blocking(&mut self) -> Result<()> {
        self.drain_one_ack_blocking_capped(None)
    }

    pub(crate) fn drain_one_ack_blocking_capped(
        &mut self,
        max_wait: Option<Duration>,
    ) -> Result<()> {
        if self.must_close || self.stream.is_none() {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket connection latched as terminal."
            ));
        }
        let target = self.in_flight;
        if target == 0 {
            return Ok(());
        }
        let base_timeout = socket_timeout_opt(self.request_timeout);
        let effective = effective_sync_timeout(self.request_timeout, max_wait);
        let overall_deadline = WaitDeadline::from_budget(effective, WaitTimeoutKind::SlotAck);
        loop {
            let response = self.recv_qwp_response(overall_deadline)?;
            self.process_response(response)?;
            if self.in_flight < target {
                if overall_deadline.is_some() {
                    self.set_timeouts(base_timeout, base_timeout)?;
                }
                return Ok(());
            }
            self.remaining_or_timeout(overall_deadline)?;
        }
    }

    /// Block until all in-flight frames are OK-acked. For a durable level,
    /// also wait for durable watermarks to reach every pending frame's
    /// seq_txn.
    pub(crate) fn sync_all_acks(&mut self, ack_level: AckLevel) -> Result<()> {
        self.sync_all_acks_capped(ack_level, None)
    }

    /// Block until all in-flight frames are OK-acked (and durable watermarks
    /// satisfy every pending target for durable levels).
    ///
    /// In managed discovery mode, one un-resettable monotonic deadline of
    /// `min(request_timeout, max_wait)` (when non-zero) bounds both the OK and
    /// durable phases together. In static mode, `request_timeout` resets on
    /// every real progress advance (in-flight frame acked or durable watermark
    /// advanced) while still bounding Ping/Pong chatter per window, and any
    /// non-zero `max_wait` acts as an overall monotonic ceiling across both
    /// phases.
    pub(crate) fn sync_all_acks_capped(
        &mut self,
        ack_level: AckLevel,
        max_wait: Option<Duration>,
    ) -> Result<()> {
        if self.must_close || self.stream.is_none() {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket connection latched as terminal."
            ));
        }
        self.validate_ack_level(ack_level)?;

        let needs_durable_wait = matches!(ack_level, AckLevel::Durable | AckLevel::LocalDurable)
            && !self.durability_satisfied();
        if self.in_flight == 0 && !needs_durable_wait {
            self.drop_satisfied_durable_targets();
            return Ok(());
        }

        let base_timeout = socket_timeout_opt(self.request_timeout);
        let effective_timeout = effective_sync_timeout(self.request_timeout, max_wait);
        let cap_budget = max_wait.and_then(socket_timeout_opt);

        let overall_deadline = if self.is_discovery {
            WaitDeadline::from_budget(effective_timeout, WaitTimeoutKind::SyncAck)
        } else {
            WaitDeadline::from_budget(cap_budget, WaitTimeoutKind::SyncAck)
        };

        if self.in_flight > 0 {
            if self.is_discovery {
                while self.in_flight > 0 {
                    let response = self.recv_qwp_response(overall_deadline)?;
                    self.process_response(response)?;
                    if self.in_flight > 0 {
                        self.remaining_or_timeout(overall_deadline)?;
                    }
                }
            } else {
                let mut progress_deadline =
                    WaitDeadline::from_budget(base_timeout, WaitTimeoutKind::SyncAckNoProgress);
                let mut last_in_flight = self.in_flight;
                while self.in_flight > 0 {
                    let active_deadline =
                        WaitDeadline::earlier(overall_deadline, progress_deadline);
                    let response = self.recv_qwp_response(active_deadline)?;
                    self.process_response(response)?;
                    if self.in_flight < last_in_flight {
                        last_in_flight = self.in_flight;
                        progress_deadline = WaitDeadline::from_budget(
                            base_timeout,
                            WaitTimeoutKind::SyncAckNoProgress,
                        );
                    }
                    if self.in_flight > 0 {
                        let active_deadline =
                            WaitDeadline::earlier(overall_deadline, progress_deadline);
                        self.remaining_or_timeout(active_deadline)?;
                    }
                }
            }
        }

        if matches!(ack_level, AckLevel::Durable | AckLevel::LocalDurable)
            && !self.durability_satisfied()
        {
            let durable_overall =
                overall_deadline.map(|d| d.with_kind(WaitTimeoutKind::DurableSync));
            if self.is_discovery {
                while !self.durability_satisfied() {
                    if let Some(response) = self.recv_durable_response(durable_overall)? {
                        self.process_response(response)?;
                    }
                    if !self.durability_satisfied() {
                        self.remaining_or_timeout(durable_overall)?;
                    }
                }
            } else {
                let mut progress_deadline =
                    WaitDeadline::from_budget(base_timeout, WaitTimeoutKind::DurableSyncNoProgress);
                let mut last_mark = self.durable_progress_mark();
                while !self.durability_satisfied() {
                    let active_deadline = WaitDeadline::earlier(durable_overall, progress_deadline);
                    if let Some(response) = self.recv_durable_response(active_deadline)? {
                        self.process_response(response)?;
                    }
                    let mark = self.durable_progress_mark();
                    if mark != last_mark {
                        last_mark = mark;
                        progress_deadline = WaitDeadline::from_budget(
                            base_timeout,
                            WaitTimeoutKind::DurableSyncNoProgress,
                        );
                    }
                    if !self.durability_satisfied() {
                        let active_deadline =
                            WaitDeadline::earlier(durable_overall, progress_deadline);
                        self.remaining_or_timeout(active_deadline)?;
                    }
                }
            }
        }

        if effective_timeout.is_some() || !self.durable_ack_keepalive_interval.is_zero() {
            self.set_timeouts(base_timeout, base_timeout)?;
        }

        // Prune on every sync: without this a durable-ack connection driven
        // only with `sync(Ok)` retains one target per table for its pooled life.
        self.drop_satisfied_durable_targets();

        Ok(())
    }

    fn durability_satisfied(&self) -> bool {
        self.pending_durable_targets.iter().all(|(t, target)| {
            self.durable_watermarks.get(t).copied().unwrap_or(i64::MIN) >= *target
        })
    }

    fn unconfirmed_durable_target_count(&self) -> usize {
        self.pending_durable_targets
            .iter()
            .filter(|(t, target)| {
                self.durable_watermarks.get(*t).copied().unwrap_or(i64::MIN) < **target
            })
            .count()
    }

    /// Fingerprint of durable progress: table count plus the sum of per-table
    /// watermarks. Durable acks only ever add tables or raise watermarks, so
    /// any genuine advance changes this, letting the static sync loop
    /// distinguish a peer that is progressing from one that is idle-chattering.
    fn durable_progress_mark(&self) -> (usize, i128) {
        let sum = self
            .durable_watermarks
            .values()
            .fold(0i128, |acc, &v| acc.saturating_add(v as i128));
        (self.durable_watermarks.len(), sum)
    }

    fn drop_satisfied_durable_targets(&mut self) {
        let watermarks = &self.durable_watermarks;
        self.pending_durable_targets
            .retain(|t, target| watermarks.get(t).copied().unwrap_or(i64::MIN) < *target);
        // `durable_watermarks` is deliberately NOT pruned here. A watermark must
        // outlive its satisfied pending target: a later redundant OK that
        // re-reports an already-durable table would otherwise re-insert a
        // pending target with no matching watermark and strand `sync(Durable)`
        // forever. The map grows by at most one entry per distinct table over
        // the connection's life, matching the standalone ingress sender's
        // `DurableAckTracker`.
    }

    /// Dispatch a parsed QWP response: validate OK sequence, update
    /// in-flight tracking, absorb durable watermarks (DurableAck only),
    /// latch on error.
    fn process_response(&mut self, response: QwpResponse) -> Result<()> {
        match response {
            QwpResponse::Ok { sequence, tables } => {
                let mut popped = 0u32;
                while let Some(front) = self.pending_acks.front() {
                    if front.fsn > sequence {
                        break;
                    }
                    self.pending_acks.pop_front();
                    popped += 1;
                }
                if popped == 0 {
                    // QWP OK acks are cumulative ("completed through
                    // `sequence`"). An OK that advances no pending frame is a
                    // redundant/non-advancing progress ack the server may emit;
                    // tolerate it as a no-op (matching the row API) rather than
                    // tearing down the connection. It must NOT contribute a
                    // durable target: it only re-reports already-acked tables,
                    // so re-inserting one whose watermark was already satisfied
                    // would strand a later `sync(Durable)` forever.
                    return Ok(());
                }
                // Only a progress-advancing OK contributes durable targets — it
                // is the wire event paired with a following DurableAck. Opt-in
                // only (or always in managed discovery mode); otherwise durable
                // levels are rejected up front and the targets map is never
                // pruned, so accumulating would leak one entry per table.
                if self.is_discovery || self.durable_ack_tiers.is_enabled() {
                    for (t, seq_txn) in tables {
                        let already_durable =
                            self.durable_watermarks.get(&t).copied().unwrap_or(i64::MIN) >= seq_txn;
                        if !already_durable {
                            self.pending_durable_targets
                                .entry(t)
                                .and_modify(|w| {
                                    if seq_txn > *w {
                                        *w = seq_txn;
                                    }
                                })
                                .or_insert(seq_txn);
                        }
                    }
                }
                // Invariant: `pending_acks.len() + popped == in_flight_before`.
                // A future refactor that desynchronises the two would
                // otherwise silently wrap in release builds.
                self.in_flight = self.in_flight.checked_sub(popped).ok_or_else(|| {
                    self.latch(error::fmt!(
                        SocketError,
                        "QWP in-flight accounting underflow: {} acked, {} tracked",
                        popped,
                        self.in_flight
                    ))
                })?;
                Ok(())
            }
            QwpResponse::DurableAck { tables, local } => {
                self.apply_durable_watermarks(tables, local);
                Ok(())
            }
            QwpResponse::Error {
                sequence,
                status,
                message,
            } => {
                let err = map_error_status(status, &message);
                Err(self.latch(crate::Error::new(
                    err.code(),
                    format!(
                        "QWP server error on fsn {}: status=0x{:02x}, message={:?}",
                        sequence, status, message
                    ),
                )))
            }
        }
    }

    fn apply_durable_watermarks(&mut self, tables: Vec<(String, i64)>, local: bool) {
        let expect_local = !self.is_discovery && self.durable_ack_tiers.trims_on_local();
        if local != expect_local {
            return;
        }
        for (table, seq_txn) in tables {
            self.durable_watermarks
                .entry(table)
                .and_modify(|watermark| {
                    if seq_txn > *watermark {
                        *watermark = seq_txn;
                    }
                })
                .or_insert(seq_txn);
        }
        self.drop_satisfied_durable_targets();
    }

    /// `true` when the in-flight count has hit the protocol cap and a
    /// blocking drain is needed before the next publish.
    pub(crate) fn at_in_flight_cap(&self) -> bool {
        self.in_flight >= MAX_IN_FLIGHT
    }

    /// Immediately drops the underlying TCP/TLS socket so a demoted or dead
    /// peer observes closure before any reconnect sleep or coordinator lookup.
    fn drop_transport(&mut self) {
        let _ = self.stream.take();
    }

    /// Latches the connection as terminal and returns the originating
    /// error. Used by every socket-side failure path. A `SocketError` is a
    /// transport death (reconnectable), so it also flags `transport_dead` for
    /// the pool's endpoint-health bookkeeping and drops the socket immediately;
    /// server-data rejections (`ServerFlushError` / schema) latch without that
    /// flag.
    fn latch(&mut self, err: crate::Error) -> crate::Error {
        self.must_close = true;
        if err.code() == crate::ErrorCode::SocketError {
            self.transport_dead = true;
            self.drop_transport();
        }
        err
    }

    fn set_timeouts(&mut self, read: Option<Duration>, write: Option<Duration>) -> Result<()> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket connection transport is closed"
            )));
        };
        stream.set_timeouts(read, write).map_err(|e| {
            self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket socket set_timeouts failed: {}",
                e
            ))
        })
    }

    fn timeout_error(&mut self, kind: WaitTimeoutKind, budget: Duration) -> crate::Error {
        let err = match kind {
            WaitTimeoutKind::SlotAck => error::fmt!(
                SocketError,
                "QWP/WebSocket connection received no slot-freeing ack within {:?}",
                budget
            ),
            WaitTimeoutKind::SyncAck => error::fmt!(
                SocketError,
                "QWP/WebSocket sync stalled: {} frame(s) unacked within {:?}",
                self.in_flight,
                budget
            ),
            WaitTimeoutKind::SyncAckNoProgress => error::fmt!(
                SocketError,
                "QWP/WebSocket sync stalled: {} frame(s) unacked with no progress for {:?}",
                self.in_flight,
                budget
            ),
            WaitTimeoutKind::DurableSync => error::fmt!(
                SocketError,
                "QWP/WebSocket durable sync stalled: {} table target(s) unconfirmed within {:?}",
                self.unconfirmed_durable_target_count(),
                budget
            ),
            WaitTimeoutKind::DurableSyncNoProgress => error::fmt!(
                SocketError,
                "QWP/WebSocket durable sync stalled: no watermark progress within {:?}",
                budget
            ),
        };
        self.latch(err)
    }

    fn remaining_or_timeout(&mut self, deadline: Option<WaitDeadline>) -> Result<Option<Duration>> {
        let Some(wait) = deadline else {
            return Ok(None);
        };
        match remaining_until_deadline(wait.deadline) {
            Some(remaining) => Ok(Some(remaining)),
            None => Err(self.timeout_error(wait.kind, wait.budget)),
        }
    }

    fn arm_blocking_timeouts(
        &mut self,
        deadline: Option<WaitDeadline>,
        read_cap: Option<Duration>,
    ) -> Result<()> {
        let remaining = self.remaining_or_timeout(deadline)?;
        let read_timeout = match (remaining, read_cap.and_then(socket_timeout_opt)) {
            (Some(rem), Some(cap)) => Some(rem.min(cap)),
            (Some(rem), None) => Some(rem),
            (None, Some(cap)) => Some(cap),
            (None, None) => socket_timeout_opt(self.request_timeout),
        };
        let write_timeout = remaining.or_else(|| socket_timeout_opt(self.request_timeout));
        self.set_timeouts(read_timeout, write_timeout)
    }

    /// Non-blocking attempt to read one QWP/WS data frame. Returns
    /// `Ok(None)` if no complete frame is available yet (WouldBlock).
    fn try_recv_qwp_response(
        &mut self,
        deadline: Option<WaitDeadline>,
    ) -> Result<Option<QwpResponse>> {
        loop {
            #[cfg(test)]
            advance_test_clock_step();
            self.remaining_or_timeout(deadline)?;
            match FrameHeader::parse(&self.leftover) {
                Ok(h) => {
                    if !h.fin {
                        return Err(self.latch(error::fmt!(
                            SocketError,
                            "QWP/WebSocket server sent a fragmented frame; QWP is FIN-only"
                        )));
                    }
                    let (payload_len, total_len) = match validated_inbound_frame_lens(
                        h.header_len,
                        h.payload_len,
                        MAX_INBOUND_FRAME_BYTES,
                    ) {
                        Ok(lens) => lens,
                        Err(err) => return Err(self.latch(err)),
                    };
                    let header_len = h.header_len;
                    // Check if we have enough leftover for header + payload.
                    if self.leftover.len() < total_len {
                        // We have the header but not the full payload yet.
                        // Try one non-blocking read to get more.
                        if !self.try_fill_leftover()? {
                            return Ok(None);
                        }
                        continue;
                    }
                    // Consume header + payload from leftover.
                    self.leftover.drain(..header_len);
                    self.read_buf.clear();
                    if self.read_buf.try_reserve(payload_len).is_err() {
                        return Err(self.latch(error::fmt!(
                            SocketError,
                            "could not allocate {} bytes for inbound QWP frame",
                            payload_len
                        )));
                    }
                    self.read_buf
                        .extend_from_slice(&self.leftover[..payload_len]);
                    self.leftover.drain(..payload_len);
                    match h.opcode {
                        Opcode::Binary => {
                            return parse_qwp_response(&self.read_buf)
                                .inspect_err(|_| {
                                    self.must_close = true;
                                })
                                .map(Some);
                        }
                        Opcode::Continuation | Opcode::Text => {
                            return Err(self.latch(error::fmt!(
                                SocketError,
                                "QWP/WebSocket server sent unexpected non-binary opcode"
                            )));
                        }
                        Opcode::Ping => {
                            if deadline.is_some() {
                                self.arm_blocking_timeouts(deadline, None)?;
                            }
                            self.send_pong(payload_len)?;
                            self.remaining_or_timeout(deadline)?;
                            continue;
                        }
                        Opcode::Pong => {
                            self.remaining_or_timeout(deadline)?;
                            continue;
                        }
                        Opcode::Close => {
                            return Err(self.latch(error::fmt!(
                                SocketError,
                                "QWP/WebSocket server closed the connection"
                            )));
                        }
                    }
                }
                Err(FrameError::Incomplete) => {
                    if !self.try_fill_leftover()? {
                        return Ok(None);
                    }
                }
                Err(FrameError::Protocol(msg)) => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket frame parse error: {}",
                        msg
                    )));
                }
            }
        }
    }

    /// Read one QWP/WS data frame's payload and decode the QWP response.
    /// Ping frames are answered transparently; pong frames are dropped;
    /// close frames latch the connection. Enforces `deadline` across every
    /// inbound frame and partial read without resetting on Ping/Pong chatter.
    fn recv_qwp_response(&mut self, deadline: Option<WaitDeadline>) -> Result<QwpResponse> {
        loop {
            #[cfg(test)]
            advance_test_clock_step();
            self.remaining_or_timeout(deadline)?;
            let header = self.read_ws_frame_header(deadline)?;
            if !header.fin {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket server sent a fragmented frame; QWP is FIN-only"
                )));
            }
            let (payload_len, _) = match validated_inbound_frame_lens(
                header.header_len,
                header.payload_len,
                MAX_INBOUND_FRAME_BYTES,
            ) {
                Ok(lens) => lens,
                Err(err) => return Err(self.latch(err)),
            };
            self.read_buf.clear();
            if self.read_buf.try_reserve(payload_len).is_err() {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "could not allocate {} bytes for inbound QWP frame",
                    payload_len
                )));
            }
            self.read_buf.resize(payload_len, 0);
            self.read_exact_into_buf(payload_len, deadline)?;
            match header.opcode {
                Opcode::Binary => {
                    return parse_qwp_response(&self.read_buf).inspect_err(|_| {
                        // Parse error: not a transport failure; the
                        // server gave us bytes that don't conform to the
                        // QWP response schema. Latch and surface.
                        self.must_close = true;
                    });
                }
                Opcode::Continuation | Opcode::Text => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket server sent unexpected non-binary opcode"
                    )));
                }
                Opcode::Ping => {
                    self.arm_blocking_timeouts(deadline, None)?;
                    self.send_pong(payload_len)?;
                    self.remaining_or_timeout(deadline)?;
                    continue;
                }
                Opcode::Pong => {
                    self.remaining_or_timeout(deadline)?;
                    continue;
                }
                Opcode::Close => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket server closed the connection"
                    )));
                }
            }
        }
    }

    /// Read a complete WS frame header from `leftover` / the socket.
    fn read_ws_frame_header(&mut self, deadline: Option<WaitDeadline>) -> Result<FrameHeader> {
        // Need at most 10 bytes for any header we'd parse (server frames
        // are unmasked).
        loop {
            match FrameHeader::parse(&self.leftover) {
                Ok(h) => {
                    // Trim the header bytes from leftover and return.
                    let header_len = h.header_len;
                    self.leftover.drain(..header_len);
                    return Ok(h);
                }
                Err(FrameError::Incomplete) => {
                    self.arm_blocking_timeouts(deadline, None)?;
                    let map_timeout = deadline.is_some();
                    if !self.read_into_leftover(map_timeout)? {
                        self.remaining_or_timeout(deadline)?;
                    }
                }
                Err(FrameError::Protocol(msg)) => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket frame parse error: {}",
                        msg
                    )));
                }
            }
        }
    }

    /// Fill `read_buf[..len]` from `leftover` + the socket.
    fn read_exact_into_buf(&mut self, len: usize, deadline: Option<WaitDeadline>) -> Result<()> {
        let from_leftover = self.leftover.len().min(len);
        self.read_buf[..from_leftover].copy_from_slice(&self.leftover[..from_leftover]);
        self.leftover.drain(..from_leftover);
        let mut filled = from_leftover;
        while filled < len {
            self.arm_blocking_timeouts(deadline, None)?;
            let read_res = match self.stream.as_mut() {
                Some(stream) => stream.read(&mut self.read_buf[filled..]),
                None => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket connection transport is closed"
                    )));
                }
            };
            let map_timeout = deadline.is_some();
            let n = match read_res {
                Ok(n) => n,
                Err(e)
                    if map_timeout
                        && matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    self.remaining_or_timeout(deadline)?;
                    continue;
                }
                Err(e) => {
                    return Err(self.latch(error::fmt!(
                        SocketError,
                        "QWP/WebSocket socket read failed: {}",
                        e
                    )));
                }
            };
            if n == 0 {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket socket closed unexpectedly during frame read"
                )));
            }
            filled += n;
        }
        Ok(())
    }

    /// Non-blocking attempt to read more bytes from the socket into
    /// `leftover`. Returns `Ok(true)` if data was read, `Ok(false)` on
    /// WouldBlock.
    fn try_fill_leftover(&mut self) -> Result<bool> {
        let mut chunk = [0u8; 4096];
        let read_res = match self.stream.as_mut() {
            Some(stream) => stream.read_nonblocking_once(&mut chunk),
            None => {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                )));
            }
        };
        match read_res {
            Ok(0) => Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket socket closed unexpectedly"
            ))),
            Ok(n) => {
                self.leftover.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket non-blocking read failed: {}",
                e
            ))),
        }
    }

    /// Read at least one more byte from the socket into `leftover`. With
    /// `timeout_is_idle`, a read timeout returns `Ok(false)` instead of
    /// latching the connection.
    fn read_into_leftover(&mut self, timeout_is_idle: bool) -> Result<bool> {
        let mut chunk = [0u8; 1024];
        let read_res = match self.stream.as_mut() {
            Some(stream) => stream.read(&mut chunk),
            None => {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                )));
            }
        };
        let n = match read_res {
            Ok(n) => n,
            Err(e)
                if timeout_is_idle
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                return Ok(false);
            }
            Err(e) => {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket socket read failed: {}",
                    e
                )));
            }
        };
        if n == 0 {
            return Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket socket closed unexpectedly while reading frame header"
            )));
        }
        self.leftover.extend_from_slice(&chunk[..n]);
        Ok(true)
    }

    /// Wait for the next QWP response during a durable sync.
    ///
    /// The server flushes durable ACKs only on inbound events, so a client
    /// that just blocks on the socket waits out the deadline even when its
    /// data is already durable. Like the row sender, send an empty PING once
    /// per `durable_ack_keepalive_interval` and cap each read at the remaining
    /// keepalive slice and overall monotonic deadline. Returns `None` when a
    /// read ends without a complete QWP frame so the caller can check its
    /// deadline. A zero interval keeps the plain blocking read.
    fn recv_durable_response(
        &mut self,
        deadline: Option<WaitDeadline>,
    ) -> Result<Option<QwpResponse>> {
        let interval = self.durable_ack_keepalive_interval;
        if interval.is_zero() {
            return self.recv_qwp_response(deadline).map(Some);
        }
        if let Some(response) = self.try_recv_qwp_response(deadline)? {
            return Ok(Some(response));
        }
        let until_next_ping = match self.last_durable_keepalive_ping {
            Some(sent_at) => {
                let elapsed = test_now().saturating_duration_since(sent_at);
                if elapsed >= interval {
                    self.arm_blocking_timeouts(deadline, None)?;
                    self.send_control_frame(Opcode::Ping, 0)?;
                    self.last_durable_keepalive_ping = Some(test_now());
                    interval
                } else {
                    interval
                        .saturating_sub(elapsed)
                        .max(Duration::from_nanos(1))
                }
            }
            None => {
                self.arm_blocking_timeouts(deadline, None)?;
                self.send_control_frame(Opcode::Ping, 0)?;
                self.last_durable_keepalive_ping = Some(test_now());
                interval
            }
        };
        self.arm_blocking_timeouts(deadline, Some(until_next_ping))?;
        if !self.read_into_leftover(true)? {
            return Ok(None);
        }
        self.try_recv_qwp_response(deadline)
    }

    fn send_pong(&mut self, payload_len: usize) -> Result<()> {
        // The pong payload must echo the ping payload, which is in
        // read_buf[..payload_len].
        self.send_control_frame(Opcode::Pong, payload_len)
    }

    /// Write a control frame whose payload is `read_buf[..payload_len]`.
    fn send_control_frame(&mut self, opcode: Opcode, payload_len: usize) -> Result<()> {
        let mask_key = self.mask_keys.next_key().map_err(|e| {
            self.latch(error::fmt!(SocketError, "mask key entropy failed: {}", e.0))
        })?;
        // Use a small scratch buffer to encode the frame; control frames are
        // tiny (≤ 125 bytes by RFC) so this allocation is negligible.
        let mut control = Vec::with_capacity(WS_HEADER_RESERVE + payload_len);
        frame::encode_client_frame(
            &mut control,
            opcode,
            mask_key,
            &self.read_buf[..payload_len],
        );
        let write_res = match self.stream.as_mut() {
            Some(stream) => stream.write_all(&control),
            None => {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                )));
            }
        };
        if let Err(e) = write_res {
            return Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket {:?} write failed: {}",
                opcode,
                e
            )));
        }
        let flush_res = match self.stream.as_mut() {
            Some(stream) => stream.flush(),
            None => {
                return Err(self.latch(error::fmt!(
                    SocketError,
                    "QWP/WebSocket connection transport is closed"
                )));
            }
        };
        if let Err(e) = flush_res {
            return Err(self.latch(error::fmt!(
                SocketError,
                "QWP/WebSocket {:?} flush failed: {}",
                opcode,
                e
            )));
        }
        Ok(())
    }
}

impl Drop for ColumnConn {
    fn drop(&mut self) {
        let Some(mut stream) = self.stream.take() else {
            return;
        };
        // Skip the Close frame unless the write timeout pins — a hung peer
        // would otherwise block deallocation for the OS default.
        if stream
            .set_timeouts(Some(CLOSE_TIMEOUT), Some(CLOSE_TIMEOUT))
            .is_ok()
            && let Ok(mask_key) = self.mask_keys.next_key()
        {
            self.write_buf.clear();
            encode_client_frame(
                &mut self.write_buf,
                Opcode::Close,
                mask_key,
                &WS_CLOSE_STATUS_NORMAL,
            );
            let _ = stream.write_all(&self.write_buf);
            let _ = stream.flush();
        }
        stream.shutdown_tls();
    }
}

/// Outcome of a successful publish call.
pub(crate) struct PublishedFrame {
    pub(crate) fsn: u64,
}

/// Failure of [`ColumnConn::publish_qwp`], carrying whether the current frame
/// could already be on the wire.
pub(crate) enum PublishError {
    /// No byte of the frame was transmitted: the connection was already
    /// latched, encode failed, the frame was oversized, mask-key entropy
    /// failed, or arming the socket timeout failed. The frame is provably
    /// un-sent.
    BeforeWrite(crate::Error),
    /// `write_all`/`flush` failed after the write began — bytes may already be
    /// on the wire. The connection has been latched `must_close`.
    DuringWrite(crate::Error),
}

#[derive(Debug)]
enum QwpResponse {
    Ok {
        sequence: u64,
        tables: Vec<(String, i64)>,
    },
    DurableAck {
        tables: Vec<(String, i64)>,
        local: bool,
    },
    Error {
        sequence: u64,
        status: u8,
        message: String,
    },
}

/// Parse a QWP/WS response payload (the body of a binary WS frame).
fn parse_qwp_response(payload: &[u8]) -> Result<QwpResponse> {
    if payload.is_empty() {
        return Err(error::fmt!(SocketError, "Empty QWP response frame"));
    }
    let status = payload[0];
    match status {
        QWP_STATUS_OK => {
            if payload.len() < 1 + 8 + 2 {
                return Err(error::fmt!(SocketError, "QWP OK response truncated"));
            }
            let sequence = u64::from_le_bytes(payload[1..9].try_into().unwrap());
            let tables = parse_table_entries(payload, 9, "QWP OK response")?;
            Ok(QwpResponse::Ok { sequence, tables })
        }
        QWP_STATUS_DURABLE_ACK | QWP_STATUS_LOCAL_DURABLE_ACK => {
            let local = status == QWP_STATUS_LOCAL_DURABLE_ACK;
            let context = if local {
                "QWP local durable ACK response"
            } else {
                "QWP durable ACK response"
            };
            let tables = parse_table_entries(payload, 1, context)?;
            Ok(QwpResponse::DurableAck { tables, local })
        }
        _ => {
            let (sequence, message) = parse_error_body(payload)?;
            Ok(QwpResponse::Error {
                sequence,
                status,
                message,
            })
        }
    }
}

fn parse_table_entries(
    payload: &[u8],
    table_count_offset: usize,
    context: &'static str,
) -> Result<Vec<(String, i64)>> {
    let table_count_end = table_count_offset
        .checked_add(2)
        .ok_or_else(|| error::fmt!(SocketError, "{} table count offset overflow", context))?;
    if payload.len() < table_count_end {
        return Err(error::fmt!(SocketError, "{} truncated", context));
    }
    let table_count = u16::from_le_bytes(
        payload[table_count_offset..table_count_end]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut pos = table_count_end;
    // Reserve fallibly, bounded by what the payload can actually hold (every
    // entry is at least 2 name-len + 1 name + 8 seq_txn bytes), so a lying
    // `table_count` can neither abort on OOM nor over-allocate.
    let max_entries = payload.len().saturating_sub(table_count_end) / 11;
    let mut entries: Vec<(String, i64)> = Vec::new();
    if entries.try_reserve(table_count.min(max_entries)).is_err() {
        return Err(error::fmt!(
            SocketError,
            "{} could not allocate {} table entries",
            context,
            table_count
        ));
    }
    for _ in 0..table_count {
        let name_len_end = pos
            .checked_add(2)
            .ok_or_else(|| error::fmt!(SocketError, "{} table entry offset overflow", context))?;
        if payload.len() < name_len_end {
            return Err(error::fmt!(
                SocketError,
                "{} table entry truncated",
                context
            ));
        }
        let name_len = u16::from_le_bytes(payload[pos..name_len_end].try_into().unwrap()) as usize;
        pos = name_len_end;
        if name_len == 0 {
            return Err(error::fmt!(SocketError, "{} table name is empty", context));
        }
        let name_end = pos
            .checked_add(name_len)
            .ok_or_else(|| error::fmt!(SocketError, "{} table name length overflow", context))?;
        let seq_txn_end = name_end
            .checked_add(8)
            .ok_or_else(|| error::fmt!(SocketError, "{} table entry length overflow", context))?;
        if payload.len() < seq_txn_end {
            return Err(error::fmt!(
                SocketError,
                "{} table entry truncated",
                context
            ));
        }
        let name = std::str::from_utf8(&payload[pos..name_end])
            .map_err(|_| error::fmt!(SocketError, "{} table name not UTF-8", context))?
            .to_owned();
        let seq_txn = i64::from_le_bytes(payload[name_end..seq_txn_end].try_into().unwrap());
        entries.push((name, seq_txn));
        pos = seq_txn_end;
    }
    if pos != payload.len() {
        return Err(error::fmt!(
            SocketError,
            "{} has trailing bytes after table entries",
            context
        ));
    }
    Ok(entries)
}

fn parse_error_body(payload: &[u8]) -> Result<(u64, String)> {
    if payload.len() < 1 + 8 + 2 {
        return Err(error::fmt!(SocketError, "QWP error response truncated"));
    }
    let sequence = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let msg_len = u16::from_le_bytes(payload[9..11].try_into().unwrap()) as usize;
    if msg_len > 1024 {
        return Err(error::fmt!(
            SocketError,
            "QWP error response message too long (declared {} bytes, max 1024)",
            msg_len
        ));
    }
    let msg_end = 11usize
        .checked_add(msg_len)
        .ok_or_else(|| error::fmt!(SocketError, "QWP error response message length overflow"))?;
    if payload.len() < msg_end {
        return Err(error::fmt!(
            SocketError,
            "QWP error response truncated (declared {} bytes)",
            msg_len
        ));
    }
    if payload.len() != msg_end {
        return Err(error::fmt!(
            SocketError,
            "QWP error response has trailing bytes after message"
        ));
    }
    let message = std::str::from_utf8(&payload[11..msg_end])
        .map_err(|_| error::fmt!(SocketError, "QWP error message not UTF-8"))?
        .to_owned();
    Ok((sequence, message))
}

fn map_error_status(status: u8, msg: &str) -> crate::Error {
    match status {
        QWP_STATUS_SCHEMA_MISMATCH => {
            error::fmt!(InvalidApiCall, "QWP schema mismatch: {}", msg)
        }
        QWP_STATUS_PARSE_ERROR => error::fmt!(InvalidApiCall, "QWP parse error: {}", msg),
        QWP_STATUS_INTERNAL_ERROR => error::fmt!(ServerFlushError, "QWP internal error: {}", msg),
        QWP_STATUS_SECURITY_ERROR => error::fmt!(AuthError, "QWP security error: {}", msg),
        QWP_STATUS_WRITE_ERROR => error::fmt!(ServerFlushError, "QWP write error: {}", msg),
        QWP_STATUS_NOT_WRITABLE => error::fmt!(SocketError, "QWP primary not writable: {}", msg),
        _ => error::fmt!(
            ServerFlushError,
            "QWP unrecognised error status 0x{:02x}: {}",
            status,
            msg
        ),
    }
}

/// Validates an inbound WS frame's `payload_len` in 64-bit precision before
/// converting to `usize` and computing `header_len + payload_len` with
/// overflow checking.
fn validated_inbound_frame_lens(
    header_len: usize,
    payload_len: u64,
    max_payload: u64,
) -> Result<(usize, usize)> {
    if payload_len > max_payload {
        return Err(error::fmt!(
            SocketError,
            "WS frame declared {} payload bytes (max {})",
            payload_len,
            max_payload
        ));
    }
    let payload_len = usize::try_from(payload_len).map_err(|_| {
        error::fmt!(
            SocketError,
            "WS frame declared {} payload bytes exceeding platform address space",
            payload_len
        )
    })?;
    let total_len = header_len.checked_add(payload_len).ok_or_else(|| {
        error::fmt!(
            SocketError,
            "WS frame size ({} + {}) overflows usize",
            header_len,
            payload_len
        )
    })?;
    Ok((payload_len, total_len))
}

/// On-wire byte count of the client-to-server WS header for a given
/// payload length (mask bit always set ⇒ +4 bytes for the mask key).
#[inline]
fn ws_header_len_for(payload_len: usize) -> usize {
    if payload_len <= 125 {
        2 + 4
    } else if payload_len <= 0xFFFF {
        4 + 4
    } else {
        10 + 4
    }
}

/// Write the RFC 6455 binary-frame client header into `out`. `out.len()`
/// must equal `ws_header_len_for(payload_len)`.
fn write_ws_header(out: &mut [u8], payload_len: usize, mask_key: [u8; 4]) {
    const FIN_BIT: u8 = 0x80;
    const BINARY_OPCODE: u8 = 0x2;
    const MASK_BIT: u8 = 0x80;
    out[0] = FIN_BIT | BINARY_OPCODE;
    let mask_offset = if payload_len <= 125 {
        out[1] = MASK_BIT | (payload_len as u8);
        2
    } else if payload_len <= 0xFFFF {
        out[1] = MASK_BIT | 126;
        out[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
        4
    } else {
        out[1] = MASK_BIT | 127;
        out[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
        10
    };
    out[mask_offset..mask_offset + 4].copy_from_slice(&mask_key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_header_len_matches_payload_length_class() {
        assert_eq!(ws_header_len_for(0), 6);
        assert_eq!(ws_header_len_for(125), 6);
        assert_eq!(ws_header_len_for(126), 8);
        assert_eq!(ws_header_len_for(0xFFFF), 8);
        assert_eq!(ws_header_len_for(0x1_0000), 14);
        assert_eq!(ws_header_len_for(1 << 24), 14);
    }

    #[test]
    fn write_ws_header_short_form() {
        let mut buf = [0u8; 6];
        write_ws_header(&mut buf, 5, [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(buf[0], 0x82); // FIN=1, opcode=Binary
        assert_eq!(buf[1], 0x80 | 5); // MASK=1, len=5
        assert_eq!(&buf[2..6], &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn write_ws_header_16bit_form() {
        let mut buf = [0u8; 8];
        write_ws_header(&mut buf, 200, [1, 2, 3, 4]);
        assert_eq!(buf[0], 0x82);
        assert_eq!(buf[1], 0x80 | 126);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 200);
        assert_eq!(&buf[4..8], &[1, 2, 3, 4]);
    }

    #[test]
    fn write_ws_header_64bit_form() {
        let mut buf = [0u8; 14];
        write_ws_header(&mut buf, 0x1_0000, [9, 8, 7, 6]);
        assert_eq!(buf[0], 0x82);
        assert_eq!(buf[1], 0x80 | 127);
        assert_eq!(
            u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]
            ]),
            0x1_0000
        );
        assert_eq!(&buf[10..14], &[9, 8, 7, 6]);
    }

    #[test]
    fn parse_qwp_ok_with_one_table() {
        // status=OK, sequence=42, table_count=1, name_len=2, "tx", seq_txn=7
        let mut payload = vec![0u8];
        payload.extend_from_slice(&42u64.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&2u16.to_le_bytes());
        payload.extend_from_slice(b"tx");
        payload.extend_from_slice(&7i64.to_le_bytes());
        let response = parse_qwp_response(&payload).unwrap();
        match response {
            QwpResponse::Ok { sequence, tables } => {
                assert_eq!(sequence, 42);
                assert_eq!(tables, vec![("tx".to_owned(), 7)]);
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parse_qwp_durable_ack_empty() {
        // status=DurableAck, table_count=0
        let mut payload = vec![QWP_STATUS_DURABLE_ACK];
        payload.extend_from_slice(&0u16.to_le_bytes());
        let response = parse_qwp_response(&payload).unwrap();
        match response {
            QwpResponse::DurableAck {
                tables,
                local: false,
            } => {
                assert!(tables.is_empty());
            }
            other => panic!("expected DurableAck, got {other:?}"),
        }
    }

    #[test]
    fn parse_qwp_local_durable_ack_and_rejects_truncation() {
        let mut payload = vec![QWP_STATUS_LOCAL_DURABLE_ACK];
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&2u16.to_le_bytes());
        payload.extend_from_slice(b"tx");
        payload.extend_from_slice(&9i64.to_le_bytes());
        match parse_qwp_response(&payload).unwrap() {
            QwpResponse::DurableAck {
                tables,
                local: true,
            } => {
                assert_eq!(tables, vec![("tx".to_owned(), 9)]);
            }
            other => panic!("expected local DurableAck, got {other:?}"),
        }
        assert!(parse_qwp_response(&[QWP_STATUS_LOCAL_DURABLE_ACK]).is_err());
    }

    #[test]
    fn parse_qwp_error_truncated_rejected() {
        // status=PARSE_ERROR but only the status byte present
        let err = parse_qwp_response(&[QWP_STATUS_PARSE_ERROR]).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
    }

    fn dummy_ws_stream() -> WsStream {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let client = TcpStream::connect(addr).expect("connect");
        // Keep the accepted peer alive only long enough to complete the
        // connect; the ack-bookkeeping path never touches the socket.
        let _server = listener.accept().expect("accept");
        WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe"))
    }

    #[test]
    fn process_ok_pops_pending_and_tracks_durable_when_opted_in() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        conn.push_pending(0);
        conn.process_response(QwpResponse::Ok {
            sequence: 0,
            tables: vec![("trades".to_string(), 7)],
        })
        .expect("matching ok");
        assert_eq!(conn.in_flight(), 0);
        assert_eq!(conn.pending_durable_target_count(), 1);
        assert!(!conn.must_close());
    }

    #[test]
    fn direct_column_uses_only_configured_trim_tier() {
        let mut local = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Local);
        local.pending_durable_targets.insert("trades".to_owned(), 7);
        local
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 7)],
                local: false,
            })
            .unwrap();
        assert!(!local.durability_satisfied());
        local
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 7)],
                local: true,
            })
            .unwrap();
        assert!(local.durability_satisfied());
        assert!(local.validate_ack_level(AckLevel::LocalDurable).is_ok());
        assert!(local.validate_ack_level(AckLevel::Durable).is_err());

        let mut both = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LocalAndReplicated);
        both.pending_durable_targets.insert("trades".to_owned(), 7);
        both.process_response(QwpResponse::DurableAck {
            tables: vec![("trades".to_owned(), 7)],
            local: true,
        })
        .unwrap();
        assert!(
            !both.durability_satisfied(),
            "local progress must not satisfy a both-tier replicated barrier"
        );
        both.process_response(QwpResponse::DurableAck {
            tables: vec![("trades".to_owned(), 7)],
            local: false,
        })
        .unwrap();
        assert!(both.durability_satisfied());
        assert!(both.validate_ack_level(AckLevel::Durable).is_ok());
        assert!(both.validate_ack_level(AckLevel::LocalDurable).is_err());
    }

    #[test]
    fn process_ok_skips_durable_targets_without_opt_in() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        conn.push_pending(0);
        conn.process_response(QwpResponse::Ok {
            sequence: 0,
            tables: vec![("trades".to_string(), 7), ("quotes".to_string(), 3)],
        })
        .expect("matching ok");
        assert_eq!(conn.in_flight(), 0);
        assert_eq!(
            conn.pending_durable_target_count(),
            0,
            "durable targets must not accumulate without request_durable_ack"
        );
    }

    #[test]
    fn process_unmatched_ok_is_tolerated_as_noop() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        // No pending frame: a cumulative OK that advances nothing is a
        // redundant progress ack, not a fatal error. It is a no-op and
        // leaves the connection reusable.
        conn.process_response(QwpResponse::Ok {
            sequence: 0,
            tables: vec![],
        })
        .expect("redundant ok must be tolerated");
        assert!(!conn.must_close());
    }

    #[test]
    fn process_stale_ok_below_pending_fsn_is_noop_and_keeps_pending() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        conn.push_pending(5);
        // An OK whose sequence precedes the oldest pending frame advances
        // nothing; it is tolerated as a no-op and the pending frame stays
        // in flight for its real ack.
        conn.process_response(QwpResponse::Ok {
            sequence: 3,
            tables: vec![],
        })
        .expect("stale ok must be tolerated");
        assert!(!conn.must_close());
        assert_eq!(conn.in_flight(), 1);
        conn.process_response(QwpResponse::Ok {
            sequence: 5,
            tables: vec![],
        })
        .expect("matching ok must pop");
        assert_eq!(conn.in_flight(), 0);
    }

    #[test]
    fn sync_all_acks_fails_fast_on_non_advancing_peer() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        // The peer floods non-advancing OK frames (sequence 0) while the conn
        // waits for fsn 5: in_flight never drops and reads never time out, so
        // only the no-progress deadline can end the wait. Without it,
        // sync_all_acks spins forever.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);
        let flood = thread::spawn(move || {
            let mut server = server;
            let mut payload = vec![QWP_STATUS_OK];
            payload.extend_from_slice(&0u64.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            let mut ws_frame = vec![0x82u8, payload.len() as u8];
            ws_frame.extend_from_slice(&payload);
            while !stop_writer.load(Ordering::Relaxed) {
                if server.write_all(&ws_frame).is_err() {
                    break;
                }
            }
        });

        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::Off,
        );
        conn.request_timeout = Duration::from_millis(150);
        conn.push_pending(5);

        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let code = conn.sync_all_acks(AckLevel::Ok).err().map(|e| e.code());
            let _ = tx.send(code);
        });

        let outcome = rx.recv_timeout(Duration::from_secs(5));
        stop.store(true, Ordering::Relaxed);
        let _ = worker.join();
        let _ = flood.join();

        match outcome {
            Ok(Some(code)) => assert_eq!(code, crate::ErrorCode::SocketError),
            Ok(None) => panic!("sync_all_acks unexpectedly succeeded against a non-advancing peer"),
            Err(_) => panic!("sync_all_acks hung: the no-progress deadline did not fire"),
        }
    }

    /// Server-shaped peer for durable syncs: answers the published frame with
    /// an OK at once but, like QuestDB, which flushes durable ACKs only on
    /// inbound events, sends the `durable_status` ACK only after a client
    /// PING, and only once `ack_after` has passed since the OK. Every PING
    /// gets a PONG. Returns the number of PINGs seen before the client closed.
    fn spawn_durable_ack_on_ping_peer(
        server: std::net::TcpStream,
        durable_status: u8,
        ack_after: Duration,
    ) -> std::thread::JoinHandle<usize> {
        std::thread::spawn(move || {
            let mut server = server;
            let with_entry = |mut payload: Vec<u8>| {
                payload.extend_from_slice(&1u16.to_le_bytes());
                payload.extend_from_slice(&1u16.to_le_bytes());
                payload.push(b't');
                payload.extend_from_slice(&1i64.to_le_bytes());
                let mut ws_frame = vec![0x82u8, payload.len() as u8];
                ws_frame.extend_from_slice(&payload);
                ws_frame
            };
            let mut ok = vec![QWP_STATUS_OK];
            ok.extend_from_slice(&0u64.to_le_bytes());
            if server.write_all(&with_entry(ok)).is_err() {
                return 0;
            }
            let ok_sent = Instant::now();
            let mut pings = 0;
            let mut header = [0u8; 2];
            while server.read_exact(&mut header).is_ok() {
                let mut mask_and_payload = vec![0u8; 4 + (header[1] & 0x7f) as usize];
                if server.read_exact(&mut mask_and_payload).is_err() {
                    break;
                }
                if header[0] & 0x0f == 0x9 {
                    pings += 1;
                    if ok_sent.elapsed() >= ack_after {
                        let durable = with_entry(vec![durable_status]);
                        if server.write_all(&durable).is_err() {
                            break;
                        }
                    }
                    if server.write_all(&[0x8A, 0]).is_err() {
                        break;
                    }
                }
            }
            pings
        })
    }

    #[test]
    fn durable_sync_pings_a_server_that_flushes_durable_acks_on_inbound_events() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc;
        use std::thread;

        for (tiers, level, status) in [
            (
                DurableAckTiers::Local,
                AckLevel::LocalDurable,
                QWP_STATUS_LOCAL_DURABLE_ACK,
            ),
            (
                DurableAckTiers::Replicated,
                AckLevel::Durable,
                QWP_STATUS_DURABLE_ACK,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            let peer = spawn_durable_ack_on_ping_peer(server, status, Duration::ZERO);

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                tiers,
            );
            conn.request_timeout = Duration::from_secs(3);
            conn.durable_ack_keepalive_interval = Duration::from_millis(20);
            conn.push_pending(0);

            let (tx, rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let result = conn.sync_all_acks(level).map_err(|e| e.msg().to_string());
                let _ = tx.send((result, started.elapsed()));
            });
            let (result, elapsed) = rx
                .recv_timeout(Duration::from_secs(10))
                .expect("durable sync hung");
            worker.join().expect("worker");
            let pings = peer.join().expect("peer");

            assert_eq!(result, Ok(()), "{level:?}");
            assert!(
                elapsed < Duration::from_secs(1),
                "{level:?} waited {elapsed:?}: a PING, not the no-progress deadline, \
                 must prompt the durable ACK"
            );
            assert!(
                pings >= 1,
                "{level:?}: no keepalive PING reached the server"
            );
        }
    }

    #[test]
    fn durable_sync_with_keepalive_disabled_sends_no_ping() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let peer =
            spawn_durable_ack_on_ping_peer(server, QWP_STATUS_LOCAL_DURABLE_ACK, Duration::ZERO);

        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::Local,
        );
        conn.request_timeout = Duration::from_millis(150);
        conn.durable_ack_keepalive_interval = Duration::ZERO;
        conn.push_pending(0);

        let started = Instant::now();
        let err = conn
            .sync_all_acks(AckLevel::LocalDurable)
            .expect_err("nothing prompts the server, so the blocking read must time out");
        let elapsed = started.elapsed();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("durable sync stalled")
                && err.msg().contains("no watermark progress"),
            "expected a read timeout, got: {}",
            err.msg()
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "failed after {elapsed:?}, before the 150 ms read timeout: {}",
            err.msg()
        );
        drop(conn);
        assert_eq!(peer.join().expect("peer"), 0);
    }

    #[test]
    fn durable_sync_with_keepalive_fails_when_the_needed_ack_never_comes() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        // The peer answers every keepalive PING, but with the replicated ACK a
        // `local` connection ignores: with the reads no longer failing on a
        // timeout, only the no-progress deadline can end the wait.
        let peer = spawn_durable_ack_on_ping_peer(server, QWP_STATUS_DURABLE_ACK, Duration::ZERO);

        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::Local,
        );
        conn.request_timeout = Duration::from_millis(300);
        conn.durable_ack_keepalive_interval = Duration::from_millis(20);
        conn.push_pending(0);

        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let started = Instant::now();
            let result = conn
                .sync_all_acks(AckLevel::LocalDurable)
                .map_err(|e| (e.code(), e.msg().to_string()));
            let _ = tx.send((result, started.elapsed()));
        });
        let (result, elapsed) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("durable sync hung: the no-progress deadline did not fire");
        worker.join().expect("worker");
        let pings = peer.join().expect("peer");

        let (code, msg) = result.expect_err("the local durable ACK never came");
        assert_eq!(code, crate::ErrorCode::SocketError);
        assert!(msg.contains("durable sync stalled"), "got: {msg}");
        assert!(
            elapsed >= Duration::from_millis(300),
            "failed after {elapsed:?}, before the no-progress deadline"
        );
        assert!(pings >= 2, "keepalive PINGs stopped early: {pings}");
    }

    #[test]
    fn durable_sync_pings_at_most_once_per_keepalive_interval() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        // The peer answers every PING at once and holds the durable ACK back
        // for 500 ms, so only the keepalive interval spaces the PINGs out.
        let peer = spawn_durable_ack_on_ping_peer(
            server,
            QWP_STATUS_LOCAL_DURABLE_ACK,
            Duration::from_millis(500),
        );

        let interval = Duration::from_millis(100);
        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::Local,
        );
        conn.request_timeout = Duration::from_secs(5);
        conn.durable_ack_keepalive_interval = interval;
        conn.push_pending(0);

        let started = Instant::now();
        conn.sync_all_acks(AckLevel::LocalDurable)
            .expect("a PING after 500 ms draws the durable ACK");
        let elapsed = started.elapsed();
        drop(conn);
        let pings = peer.join().expect("peer");

        // One PING when the wait starts, then at most one per interval.
        let max_pings = (elapsed.as_millis() / interval.as_millis()) as usize + 1;
        assert!(
            pings <= max_pings,
            "{pings} PINGs in {elapsed:?}, more than one per {interval:?}"
        );
    }

    #[test]
    fn redundant_ok_after_durable_prune_does_not_strand_sync() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        // Table `t` runs the full OK -> DurableAck -> satisfied cycle; its
        // satisfied pending target is pruned (the prune `sync_all_acks` runs).
        conn.push_pending(0);
        conn.process_response(QwpResponse::Ok {
            sequence: 0,
            tables: vec![("t".to_string(), 7)],
        })
        .expect("ok ack");
        conn.process_response(QwpResponse::DurableAck {
            tables: vec![("t".to_string(), 7)],
            local: false,
        })
        .expect("durable ack");
        conn.drop_satisfied_durable_targets();
        assert_eq!(
            conn.pending_durable_targets.len(),
            0,
            "satisfied pending targets must be pruned"
        );

        // A later redundant OK advances no pending frame but re-reports `t`.
        // It must stay a no-op for durable tracking: re-inserting a pending
        // target whose watermark was pruned would strand `sync(Durable)`.
        conn.process_response(QwpResponse::Ok {
            sequence: 0,
            tables: vec![("t".to_string(), 7)],
        })
        .expect("redundant ok");
        assert_eq!(
            conn.pending_durable_targets.len(),
            0,
            "a redundant OK must not resurrect a satisfied durable target"
        );
        assert_eq!(
            conn.durable_watermarks.get("t").copied(),
            Some(7),
            "durable watermarks must outlive their satisfied pending target"
        );
        assert!(
            conn.durability_satisfied(),
            "no pending targets => durability is trivially satisfied"
        );
    }

    #[test]
    fn process_error_frame_maps_status_and_latches() {
        for (status, expected) in [
            (QWP_STATUS_SCHEMA_MISMATCH, crate::ErrorCode::InvalidApiCall),
            (
                QWP_STATUS_INTERNAL_ERROR,
                crate::ErrorCode::ServerFlushError,
            ),
            (QWP_STATUS_SECURITY_ERROR, crate::ErrorCode::AuthError),
            (QWP_STATUS_WRITE_ERROR, crate::ErrorCode::ServerFlushError),
        ] {
            let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
            let err = conn
                .process_response(QwpResponse::Error {
                    sequence: 0,
                    status,
                    message: "boom".to_string(),
                })
                .expect_err("server error must surface");
            assert_eq!(err.code(), expected, "status 0x{status:02x}");
            assert!(conn.must_close(), "error must latch the connection");
        }
    }

    #[test]
    fn validated_inbound_frame_lens_rejects_32bit_truncation_probe_and_overflow() {
        let probe: u64 = 0x0000_0001_0000_0005;
        let err = validated_inbound_frame_lens(10, probe, MAX_INBOUND_FRAME_BYTES).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);

        let overflow = validated_inbound_frame_lens(10, usize::MAX as u64, u64::MAX).unwrap_err();
        assert_eq!(overflow.code(), crate::ErrorCode::SocketError);

        assert_eq!(
            validated_inbound_frame_lens(4, 256, MAX_INBOUND_FRAME_BYTES).unwrap(),
            (256, 260)
        );
    }

    #[test]
    fn recv_paths_reject_32bit_truncation_probe_frame() {
        // Valid 11-byte QWP OK payload (`sequence=0`, `table_count=0`) paired with
        // declared length `0x0000_0001_0000_000Bu64`, which would narrow to `11usize`
        // and decode as `Ok(QwpResponse::Ok)` if 32-bit truncation bypassed the cap check.
        let valid_ok_payload = [QWP_STATUS_OK, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_qwp_response(&valid_ok_payload),
            Ok(QwpResponse::Ok { sequence: 0, .. })
        ));

        let mut probe_frame = vec![0x82, 127];
        probe_frame.extend_from_slice(&0x0000_0001_0000_000Bu64.to_be_bytes());
        probe_frame.extend_from_slice(&valid_ok_payload);

        let mut conn_try = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        conn_try.leftover.extend_from_slice(&probe_frame);
        let err = conn_try.try_recv_qwp_response(None).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("max"),
            "expected frame-cap rejection, got: {}",
            err.msg()
        );
        assert!(conn_try.must_close());

        let mut conn_block = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        conn_block.leftover.extend_from_slice(&probe_frame);
        let err = conn_block.recv_qwp_response(None).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("max"),
            "expected frame-cap rejection, got: {}",
            err.msg()
        );
        assert!(conn_block.must_close());
    }

    fn test_binding() -> Binding {
        use crate::discovery::{
            GrantRef, Incarnation, IntentRef, ParsedQwpOrigin, Scope, TlsPeerName,
        };
        use std::num::NonZeroU64;

        Binding {
            scope: Scope {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                cluster: "prod".to_owned(),
                storage_namespace:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_owned(),
            },
            database_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            active_intent: IntentRef {
                operation_id: "op-intent-1".to_owned(),
                intent_digest:
                    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                        .to_owned(),
            },
            epoch: NonZeroU64::new(7).expect("non-zero"),
            grant: GrantRef {
                operation_id: "op-grant-1".to_owned(),
                order: NonZeroU64::new(11).expect("non-zero"),
                owner: Incarnation {
                    node_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                    generation: NonZeroU64::new(3).expect("non-zero"),
                },
            },
            endpoint_revision: NonZeroU64::new(2).expect("non-zero"),
            qwp_origin: ParsedQwpOrigin::parse("https://primary.example:9000/api/v4/write")
                .expect("valid origin"),
            tls_identity: TlsPeerName::parse("primary.example").expect("valid tls identity"),
        }
    }

    fn build_qwp_error_payload(status: u8, sequence: u64, msg: &str) -> Vec<u8> {
        let mut payload = vec![status];
        payload.extend_from_slice(&sequence.to_le_bytes());
        payload.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        payload.extend_from_slice(msg.as_bytes());
        payload
    }

    fn loopback_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        (client, server)
    }

    fn plain_tcp(conn: &ColumnConn) -> &std::net::TcpStream {
        match conn.stream.as_ref().expect("live transport") {
            WsStream::Plain(tcp) => tcp.tcp(),
            WsStream::Tls(_) => panic!("expected plain WsStream"),
        }
    }

    fn ws_binary_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.push(0x82u8);
        assert!(payload.len() <= 125, "test helper supports short frames");
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        frame
    }

    fn ws_ok_frame(sequence: u64, tables: &[(&str, i64)]) -> Vec<u8> {
        let mut payload = vec![QWP_STATUS_OK];
        payload.extend_from_slice(&sequence.to_le_bytes());
        payload.extend_from_slice(&(tables.len() as u16).to_le_bytes());
        for (name, seq_txn) in tables {
            payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
            payload.extend_from_slice(name.as_bytes());
            payload.extend_from_slice(&seq_txn.to_le_bytes());
        }
        ws_binary_frame(&payload)
    }

    fn ws_durable_ack_frame(status: u8, tables: &[(&str, i64)]) -> Vec<u8> {
        let mut payload = vec![status];
        payload.extend_from_slice(&(tables.len() as u16).to_le_bytes());
        for (name, seq_txn) in tables {
            payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
            payload.extend_from_slice(name.as_bytes());
            payload.extend_from_slice(&seq_txn.to_le_bytes());
        }
        ws_binary_frame(&payload)
    }

    #[test]
    fn not_writable_status_latches_transport_dead_and_preserves_pending_state() {
        use crate::ws::nosigpipe::NoSigpipeTcp;

        for is_discovery in [false, true] {
            let (client, mut server) = loopback_pair();
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("server read timeout");
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = is_discovery;
            conn.push_pending(0);
            conn.pending_durable_targets.insert("trades".to_owned(), 5);

            let raw = build_qwp_error_payload(QWP_STATUS_NOT_WRITABLE, 0, "primary demoted");
            let parsed = parse_qwp_response(&raw).expect("valid 0x0C error payload");
            let err = conn
                .process_response(parsed)
                .expect_err("0x0C must fail with SocketError");
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("0x0c") && err.msg().contains("primary demoted"),
                "unexpected 0x0C error message: {}",
                err.msg()
            );
            assert!(conn.must_close(), "0x0C must latch must_close");
            assert!(conn.transport_dead(), "0x0C must latch transport_dead");
            assert!(
                !conn.can_drain_in_flight(),
                "0x0C must mark connection non-drainable"
            );
            assert!(
                conn.stream.is_none(),
                "0x0C must drop transport immediately before reconnect"
            );
            assert_eq!(conn.in_flight(), 1, "unacked frame must remain tracked");
            assert_eq!(
                conn.pending_durable_target_count(),
                1,
                "unconfirmed durable target must not be pruned on 0x0C"
            );

            // Peer must observe EOF immediately while `conn` is still alive.
            let mut eof_buf = [0u8; 8];
            let n = server
                .read(&mut eof_buf)
                .expect("peer read after 0x0C must return EOF, not timeout");
            assert_eq!(
                n, 0,
                "demoted peer must observe immediate EOF while ColumnConn is alive"
            );

            match conn.publish_qwp(|_| Ok(())) {
                Err(PublishError::BeforeWrite(pub_err)) => {
                    assert_eq!(pub_err.code(), crate::ErrorCode::SocketError);
                }
                Err(PublishError::DuringWrite(pub_err)) => {
                    panic!("expected BeforeWrite after latch, got DuringWrite({pub_err:?})");
                }
                Ok(_) => panic!("publish_qwp must fail after 0x0C latch"),
            }
            let sync_err = conn
                .sync_all_acks(AckLevel::Ok)
                .expect_err("sync_all_acks must fail after 0x0C latch");
            assert_eq!(sync_err.code(), crate::ErrorCode::SocketError);
            let try_drain_err = conn
                .try_drain_acks()
                .expect_err("try_drain_acks must fail immediately after 0x0C latch");
            assert_eq!(try_drain_err.code(), crate::ErrorCode::SocketError);
            let drain_one_err = conn
                .drain_one_ack_blocking()
                .expect_err("drain_one_ack_blocking must fail immediately after 0x0C latch");
            assert_eq!(drain_one_err.code(), crate::ErrorCode::SocketError);
        }

        // Peer Opcode::Close must also drop the socket immediately while ColumnConn is alive.
        for use_blocking in [false, true] {
            let (client, mut server) = loopback_pair();
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("server read timeout");
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.push_pending(0);

            let err = if use_blocking {
                server.write_all(&[0x88u8, 0]).expect("send close frame");
                conn.sync_all_acks(AckLevel::Ok)
                    .expect_err("Close must fail blocking sync")
            } else {
                // Feed the Close frame via leftover so no unread kernel bytes remain on client.
                conn.leftover.extend_from_slice(&[0x88u8, 0]);
                conn.try_drain_acks()
                    .expect_err("Close must fail try_drain_acks")
            };
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(conn.must_close());
            assert!(conn.transport_dead());
            assert!(conn.stream.is_none());

            let mut eof_buf = [0u8; 8];
            let n = server
                .read(&mut eof_buf)
                .expect("peer read after Close must observe EOF while conn is alive");
            assert_eq!(n, 0);
        }

        // Contrast: a server-data write error latches must_close without transport_dead,
        // and still guards try_drain_acks / drain_one_ack_blocking without blocking on I/O.
        let (client, _server) = loopback_pair();
        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::LegacyReplicated,
        );
        conn.request_timeout = Duration::from_secs(10);
        conn.push_pending(0);
        let raw = build_qwp_error_payload(QWP_STATUS_WRITE_ERROR, 0, "write error");
        let parsed = parse_qwp_response(&raw).expect("valid 0x09 error payload");
        let err = conn
            .process_response(parsed)
            .expect_err("0x09 must fail with ServerFlushError");
        assert_eq!(err.code(), crate::ErrorCode::ServerFlushError);
        assert!(conn.must_close());
        assert!(
            !conn.transport_dead(),
            "non-transport write error must not latch transport_dead"
        );
        let started = Instant::now();
        let try_err = conn
            .try_drain_acks()
            .expect_err("try_drain_acks must fail immediately on latched conn");
        assert_eq!(try_err.code(), crate::ErrorCode::SocketError);
        let block_err = conn
            .drain_one_ack_blocking()
            .expect_err("drain_one_ack_blocking must fail immediately on latched conn");
        assert_eq!(block_err.code(), crate::ErrorCode::SocketError);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "latched drain calls must not block on the socket"
        );
        assert!(
            !conn.transport_dead(),
            "latched early-return guards must preserve transport_dead == false"
        );
    }

    #[test]
    fn discovery_mode_rejects_local_durable_while_static_preserves_it() {
        let mut managed =
            ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        managed.is_discovery = true;

        assert!(managed.validate_ack_level(AckLevel::Ok).is_ok());
        assert!(managed.validate_ack_level(AckLevel::Durable).is_ok());
        let err = managed
            .validate_ack_level(AckLevel::LocalDurable)
            .expect_err("discovery mode must reject LocalDurable");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(!managed.must_close());
        assert!(!managed.transport_dead());

        let sync_err = managed
            .sync_all_acks(AckLevel::LocalDurable)
            .expect_err("sync_all_acks(LocalDurable) must fail in discovery mode");
        assert_eq!(sync_err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(
            !managed.must_close(),
            "preflight InvalidApiCall must not latch connection"
        );
        assert!(!managed.transport_dead());

        // Defense-in-depth: even with DurableAckTiers::Local, discovery mode rejects LocalDurable.
        let mut misconfigured = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Local);
        misconfigured.is_discovery = true;
        let err = misconfigured
            .validate_ack_level(AckLevel::LocalDurable)
            .expect_err("discovery mode must reject LocalDurable regardless of tiers");
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);

        // Static mode keeps LocalDurable working unchanged.
        let static_local = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Local);
        assert!(!static_local.is_discovery());
        assert!(
            static_local
                .validate_ack_level(AckLevel::LocalDurable)
                .is_ok()
        );
    }

    #[test]
    fn discovery_must_close_tracks_pending_durable_targets_and_prunes_only_on_0x02() {
        let mut managed =
            ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        managed.is_discovery = true;
        assert!(!managed.must_close());
        assert!(!managed.transport_dead());

        // Advancing OK (0x00) adds pending durable target and forces must_close() == true.
        managed.push_pending(0);
        managed
            .process_response(QwpResponse::Ok {
                sequence: 0,
                tables: vec![("trades".to_owned(), 7)],
            })
            .expect("matching ok");
        assert_eq!(managed.in_flight(), 0);
        assert_eq!(managed.pending_durable_target_count(), 1);
        assert!(
            managed.must_close(),
            "discovery connection with pending durable target must not be recycled"
        );
        assert!(!managed.transport_dead());
        assert!(
            managed.can_drain_in_flight(),
            "pending durable target must not block draining/syncing"
        );

        // Local durable ACK (0x0E) must never prune retained durable targets in discovery mode.
        managed
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 7)],
                local: true,
            })
            .expect("0x0E ignored");
        assert_eq!(managed.pending_durable_target_count(), 1);
        assert!(!managed.durability_satisfied());
        assert!(managed.must_close());

        // Replicated durable ACK (0x02) below target keeps it pending.
        managed
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 6)],
                local: false,
            })
            .expect("partial 0x02");
        assert_eq!(managed.pending_durable_target_count(), 1);
        assert!(!managed.durability_satisfied());
        assert!(managed.must_close());

        // Replicated durable ACK (0x02) reaching target prunes it and clears must_close().
        managed
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 7)],
                local: false,
            })
            .expect("satisfying 0x02");
        assert_eq!(managed.pending_durable_target_count(), 0);
        assert!(managed.durability_satisfied());
        assert!(!managed.must_close());
        assert!(!managed.transport_dead());

        // Contrast: static connection with pending durable target keeps existing must_close() == false.
        let mut static_conn =
            ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        static_conn.push_pending(0);
        static_conn
            .process_response(QwpResponse::Ok {
                sequence: 0,
                tables: vec![("trades".to_owned(), 7)],
            })
            .expect("static ok");
        assert_eq!(static_conn.pending_durable_target_count(), 1);
        assert!(
            !static_conn.must_close(),
            "static connection must_close behavior must remain unchanged"
        );
    }

    #[test]
    fn monotonic_request_timeout_expires_under_continuous_ping_pong_chatter() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc;
        use std::thread;

        // Exercise all three paths:
        // 1. Phase 1 (AckLevel::Ok, recv_qwp_response) under continuous Ping/Pong chatter.
        // 2. Phase 2 (AckLevel::Durable, keepalive = 0 -> recv_qwp_response) under Ping/Pong chatter.
        // 3. Phase 2 (AckLevel::Durable, keepalive = 50ms -> recv_durable_response + empty PINGs)
        //    under Ping/Pong chatter.
        for (send_ok, ack_level, keepalive) in [
            (false, AckLevel::Ok, Duration::ZERO),
            (true, AckLevel::Durable, Duration::ZERO),
            (true, AckLevel::Durable, Duration::from_millis(50)),
        ] {
            let (client, mut server) = loopback_pair();
            let ping_frame = [0x89u8, 2, b'h', b'b'];
            let pong_frame = [0x8Au8, 0];

            let stop = Arc::new(AtomicBool::new(false));
            let sent_controls = Arc::new(AtomicUsize::new(0));
            let client_pongs = Arc::new(AtomicUsize::new(0));
            let client_pings = Arc::new(AtomicUsize::new(0));

            // Prime initial bytes before starting the worker so the timeout window never
            // races thread spawn. For keepalive > 0, send only OK upfront so Phase 2 sees an
            // empty buffer on entry and deterministically emits its first keepalive PING;
            // the peer starts Ping/Pong chatter as soon as that PING arrives.
            if send_ok {
                server
                    .write_all(&ws_ok_frame(0, &[("t", 1)]))
                    .expect("write initial ok");
            }
            if keepalive.is_zero() {
                server.write_all(&ping_frame).expect("write initial ping");
                server.write_all(&pong_frame).expect("write initial pong");
                sent_controls.fetch_add(2, Ordering::Relaxed);
            }

            let (ready_tx, ready_rx) = mpsc::channel();
            let stop_peer = Arc::clone(&stop);
            let sent_controls_peer = Arc::clone(&sent_controls);
            let client_pongs_peer = Arc::clone(&client_pongs);
            let client_pings_peer = Arc::clone(&client_pings);
            let peer_thread = thread::spawn(move || {
                let _ = server.set_read_timeout(Some(Duration::from_millis(50)));
                let _ = server.set_write_timeout(Some(Duration::from_millis(100)));
                let _ = ready_tx.send(());
                let mut hdr = [0u8; 2];
                // Always drain until EOF/error so frames written before conn drops its socket
                // are observed; only check `stop` on read timeouts.
                loop {
                    match server.read_exact(&mut hdr) {
                        Ok(()) => {
                            let len = (hdr[1] & 0x7f) as usize;
                            let mut rest = vec![0u8; 4 + len];
                            if server.read_exact(&mut rest).is_err() {
                                break;
                            }
                            match hdr[0] & 0x0f {
                                0x9 => {
                                    client_pings_peer.fetch_add(1, Ordering::Relaxed);
                                    if sent_controls_peer.load(Ordering::Relaxed) == 0
                                        && !stop_peer.load(Ordering::Relaxed)
                                    {
                                        if server.write_all(&ping_frame).is_err()
                                            || server.write_all(&pong_frame).is_err()
                                        {
                                            break;
                                        }
                                        sent_controls_peer.fetch_add(2, Ordering::Relaxed);
                                    }
                                }
                                0xA => {
                                    client_pongs_peer.fetch_add(1, Ordering::Relaxed);
                                    if !stop_peer.load(Ordering::Relaxed) {
                                        // Brief gap lets recv_durable_response's non-blocking
                                        // drain hit WouldBlock so keepalive checks stay active.
                                        thread::sleep(Duration::from_millis(5));
                                        if !stop_peer.load(Ordering::Relaxed) {
                                            if server.write_all(&ping_frame).is_err()
                                                || server.write_all(&pong_frame).is_err()
                                            {
                                                break;
                                            }
                                            sent_controls_peer.fetch_add(2, Ordering::Relaxed);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            if stop_peer.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
            ready_rx.recv().expect("peer thread ready");

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = true;
            conn.request_timeout = Duration::from_millis(600);
            conn.durable_ack_keepalive_interval = keepalive;
            conn.push_pending(0);

            let (tx, rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let res = conn.sync_all_acks(ack_level);
                let elapsed = started.elapsed();
                let must_close = conn.must_close();
                let transport_dead = conn.transport_dead();
                let stream_dropped = conn.stream.is_none();
                let _ = tx.send((
                    res.err().map(|e| (e.code(), e.msg().to_owned())),
                    elapsed,
                    must_close,
                    transport_dead,
                    stream_dropped,
                ));
            });

            let outcome = rx.recv_timeout(Duration::from_secs(8));
            stop.store(true, Ordering::Relaxed);
            let _ = worker.join();
            let _ = peer_thread.join();

            let (err_opt, elapsed, must_close, transport_dead, stream_dropped) =
                outcome.expect("sync_all_acks hung under continuous Ping/Pong chatter");

            let (code, msg) = err_opt.expect("sync_all_acks must time out under Ping/Pong chatter");
            assert_eq!(code, crate::ErrorCode::SocketError, "got: {msg}");
            assert!(
                !msg.contains("set_timeouts failed"),
                "Duration::ZERO must never reach set_timeouts: {msg}"
            );
            assert!(must_close, "timeout must latch must_close");
            assert!(transport_dead, "timeout must latch transport_dead");
            assert!(stream_dropped, "timeout must drop transport immediately");
            assert!(
                elapsed >= Duration::from_millis(450) && elapsed < Duration::from_secs(4),
                "unexpected timeout elapsed {elapsed:?} (send_ok={send_ok}, keepalive={keepalive:?})"
            );
            assert!(
                sent_controls.load(Ordering::Relaxed) >= 4
                    && client_pongs.load(Ordering::Relaxed) >= 2,
                "expected multiple Ping/Pong rounds processed (sent_controls={}, client_pongs={}, send_ok={send_ok}, keepalive={keepalive:?})",
                sent_controls.load(Ordering::Relaxed),
                client_pongs.load(Ordering::Relaxed)
            );
            if !keepalive.is_zero() {
                assert!(
                    client_pings.load(Ordering::Relaxed) >= 1,
                    "empty keepalive PINGs must stay active during durable wait"
                );
            }
        }
    }

    #[test]
    fn sync_all_acks_capped_honors_min_of_request_and_close_flush_timeout() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::sync::mpsc;
        use std::thread;

        for (request_timeout, close_flush_timeout, label) in [
            (
                Duration::from_secs(10),
                Duration::from_millis(400),
                "close_flush_timeout caps request_timeout",
            ),
            (
                Duration::from_millis(400),
                Duration::from_secs(10),
                "request_timeout caps close_flush_timeout",
            ),
            (
                Duration::from_millis(400),
                Duration::ZERO,
                "zero close_flush_timeout falls back to request_timeout",
            ),
        ] {
            let (client, server) = loopback_pair();
            // Peer sends OK immediately and answers keepalive PINGs with Pong + local ACK (ignored).
            let peer = spawn_durable_ack_on_ping_peer(
                server,
                QWP_STATUS_LOCAL_DURABLE_ACK,
                Duration::ZERO,
            );

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = true;
            conn.request_timeout = request_timeout;
            conn.close_flush_timeout = close_flush_timeout;
            conn.durable_ack_keepalive_interval = Duration::from_millis(50);
            conn.push_pending(0);

            let (tx, rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let cap = conn.close_flush_timeout();
                let res = conn.sync_all_acks_capped(AckLevel::Durable, Some(cap));
                let elapsed = started.elapsed();
                let must_close = conn.must_close();
                let transport_dead = conn.transport_dead();
                let stream_dropped = conn.stream.is_none();
                let pending = conn.pending_durable_target_count();
                let _ = tx.send((
                    res.err().map(|e| (e.code(), e.msg().to_owned())),
                    elapsed,
                    must_close,
                    transport_dead,
                    stream_dropped,
                    pending,
                ));
            });

            let outcome = rx.recv_timeout(Duration::from_secs(8));
            let _ = worker.join();
            let pings = peer.join().unwrap_or(0);

            let (err_opt, elapsed, must_close, transport_dead, stream_dropped, pending) =
                outcome.unwrap_or_else(|_| panic!("{label}: sync_all_acks_capped hung"));

            let (code, msg) = err_opt.unwrap_or_else(|| panic!("{label}: expected timeout error"));
            assert_eq!(code, crate::ErrorCode::SocketError, "{label}: {msg}");
            assert!(
                msg.contains("durable sync stalled")
                    && msg.contains("1 table target(s) unconfirmed"),
                "{label}: expected durable sync stalled target count message, got: {msg}"
            );
            assert!(must_close, "{label}: must_close");
            assert!(transport_dead, "{label}: transport_dead");
            assert!(stream_dropped, "{label}: transport dropped immediately");
            assert_eq!(pending, 1, "{label}: pending target preserved on timeout");
            assert!(
                elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(4),
                "{label}: unexpected elapsed {elapsed:?}"
            );
            assert!(pings >= 1, "{label}: expected keepalive PINGs");
        }
    }

    /// RAII guard pinning the thread-local test clock (`test_now()`) so sync
    /// deadline tests advance time deterministically without wall-clock sleeps.
    struct TestClockGuard;

    impl TestClockGuard {
        fn with_steps(steps: &[Duration]) -> Self {
            TEST_CLOCK.with(|c| {
                let mut clock = c.borrow_mut();
                clock.base = Some(Instant::now());
                clock.offset = Duration::ZERO;
                clock.step_delays.clear();
                clock.step_delays.extend(steps.iter().copied());
            });
            Self
        }

        fn elapsed(&self) -> Duration {
            TEST_CLOCK.with(|c| c.borrow().offset)
        }

        fn remaining_steps(&self) -> usize {
            TEST_CLOCK.with(|c| c.borrow().step_delays.len())
        }
    }

    impl Drop for TestClockGuard {
        fn drop(&mut self) {
            TEST_CLOCK.with(|c| {
                let mut clock = c.borrow_mut();
                clock.base = None;
                clock.offset = Duration::ZERO;
                clock.step_delays.clear();
            });
        }
    }

    #[test]
    fn static_sync_resets_progress_deadline_while_discovery_enforces_single_overall_budget() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        // 1. Static Phase 1 (deterministic virtual clock, 0 ms wall time):
        // steadily-progressing multi-frame sync exceeding 1x request_timeout succeeds.
        // 3 frames arriving 500 ms apart each fit under request_timeout = 800 ms, while
        // total virtual elapsed = 1500 ms > 800 ms proves progress resets the deadline.
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.request_timeout = Duration::from_millis(800);
            for fsn in 0..3u64 {
                conn.push_pending(fsn);
                conn.leftover.extend_from_slice(&ws_ok_frame(fsn, &[]));
            }
            let clock = TestClockGuard::with_steps(&[
                Duration::from_millis(500),
                Duration::from_millis(500),
                Duration::from_millis(500),
            ]);
            conn.sync_all_acks(AckLevel::Ok)
                .expect("static Phase 1 progress must reset request_timeout");
            assert_eq!(clock.elapsed(), Duration::from_millis(1_500));
            assert_eq!(clock.remaining_steps(), 0);
            assert_eq!(conn.in_flight(), 0);
            assert!(!conn.must_close());
        }

        // 2. Static Phase 1 + Phase 2 (deterministic virtual clock, 0 ms wall time):
        // fresh Phase 2 anchor and durable watermark progress resets allow total elapsed
        // (2000 ms) and Phase 2 alone (1500 ms) to exceed 1x request_timeout (800 ms).
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.request_timeout = Duration::from_millis(800);
            conn.durable_ack_keepalive_interval = Duration::ZERO;
            conn.push_pending(0);
            conn.leftover
                .extend_from_slice(&ws_ok_frame(0, &[("t1", 1), ("t2", 1), ("t3", 1)]));
            for table in ["t1", "t2", "t3"] {
                conn.leftover.extend_from_slice(&ws_durable_ack_frame(
                    QWP_STATUS_DURABLE_ACK,
                    &[(table, 1)],
                ));
            }
            let clock = TestClockGuard::with_steps(&[
                Duration::from_millis(500),
                Duration::from_millis(500),
                Duration::from_millis(500),
                Duration::from_millis(500),
            ]);
            conn.sync_all_acks(AckLevel::Durable)
                .expect("static Phase 2 progress must reset request_timeout");
            assert_eq!(clock.elapsed(), Duration::from_millis(2_000));
            assert_eq!(clock.remaining_steps(), 0);
            assert!(conn.durability_satisfied());
            assert!(!conn.must_close());
        }

        // 3a. Static Phase 1 with explicit max_wait cap (deterministic virtual clock,
        // 0 ms wall time) still enforces the overall ceiling despite progress resets.
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.request_timeout = Duration::from_millis(1_000);
            for fsn in 0..4u64 {
                conn.push_pending(fsn);
                conn.leftover.extend_from_slice(&ws_ok_frame(fsn, &[]));
            }
            let clock = TestClockGuard::with_steps(&[
                Duration::from_millis(100),
                Duration::from_millis(100),
                Duration::from_millis(100),
            ]);
            let err = conn
                .sync_all_acks_capped(AckLevel::Ok, Some(Duration::from_millis(250)))
                .expect_err("explicit max_wait must cap static progressing sync");
            assert_eq!(clock.elapsed(), Duration::from_millis(300));
            assert_eq!(clock.remaining_steps(), 0);
            assert_eq!(
                conn.in_flight(),
                2,
                "initial progress frames must be consumed before overall cap fires"
            );
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("sync stalled") && !err.msg().contains("with no progress"),
                "overall cap error should report SyncAck without no-progress: {}",
                err.msg()
            );
        }

        // 3b. Static Phase 2 with explicit max_wait cap (deterministic virtual clock,
        // 0 ms wall time) still enforces the overall ceiling despite watermark progress.
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.request_timeout = Duration::from_millis(1_000);
            conn.durable_ack_keepalive_interval = Duration::from_millis(40);
            conn.pending_durable_targets.insert("t1".to_owned(), 1);
            conn.pending_durable_targets.insert("t2".to_owned(), 1);
            conn.leftover
                .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t1", 1)]));
            conn.leftover
                .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t2", 1)]));
            let clock = TestClockGuard::with_steps(&[
                Duration::from_millis(150),
                Duration::from_millis(150),
            ]);
            let err = conn
                .sync_all_acks_capped(AckLevel::Durable, Some(Duration::from_millis(250)))
                .expect_err(
                    "explicit max_wait must cap static Phase 2 durable sync despite progress",
                );
            assert_eq!(clock.elapsed(), Duration::from_millis(300));
            assert_eq!(clock.remaining_steps(), 0);
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("durable sync stalled")
                    && err.msg().contains("1 table target(s) unconfirmed")
                    && !err.msg().contains("no watermark progress"),
                "overall Phase 2 cap should report DurableSync, got: {}",
                err.msg()
            );
        }

        // 4. Static Ping/Pong chatter (deterministic virtual clock, 0 ms wall time)
        // still times out with SyncAckNoProgress without resetting progress_deadline.
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.request_timeout = Duration::from_millis(250);
            conn.push_pending(0);
            for _ in 0..4 {
                conn.leftover.extend_from_slice(&[0x8Au8, 0]);
            }
            let clock = TestClockGuard::with_steps(&[
                Duration::from_millis(100),
                Duration::from_millis(100),
                Duration::from_millis(50),
            ]);
            let err = conn
                .sync_all_acks(AckLevel::Ok)
                .expect_err("static Ping/Pong chatter must fail");
            assert_eq!(clock.elapsed(), Duration::from_millis(250));
            assert_eq!(clock.remaining_steps(), 0);
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(err.msg().contains("with no progress"), "got: {}", err.msg());
        }

        // 5a. Contrast (deterministic virtual clock, 0 ms wall time): discovery mode enforces
        // ONE un-resettable budget across Phase 1 + Phase 2 with exact millisecond precision.
        // - request_timeout = 1500 ms
        // - OK at +750 ms (a Phase 2 re-anchor would extend to 2250 ms)
        // - t1 at +150 ms (cumulative 900 ms; a progress reset would extend to 2400 ms)
        // - t2 at +600 ms (cumulative 1500 ms == budget -> MUST time out with 1 unconfirmed)
        // - t2 at +599 ms (cumulative 1499 ms < budget -> MUST succeed)
        for keepalive in [Duration::ZERO, Duration::from_millis(100)] {
            // Exact expiry at 1500 ms:
            {
                let (client, _server) = loopback_pair();
                let mut conn = ColumnConn::for_test(
                    WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                    DurableAckTiers::LegacyReplicated,
                );
                conn.is_discovery = true;
                conn.request_timeout = Duration::from_millis(1_500);
                conn.durable_ack_keepalive_interval = keepalive;
                conn.push_pending(0);
                conn.leftover
                    .extend_from_slice(&ws_ok_frame(0, &[("t1", 1), ("t2", 1)]));
                conn.leftover
                    .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t1", 1)]));
                conn.leftover
                    .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t2", 1)]));
                let clock = TestClockGuard::with_steps(&[
                    Duration::from_millis(750),
                    Duration::from_millis(150),
                    Duration::from_millis(600),
                ]);
                let err = conn
                    .sync_all_acks(AckLevel::Durable)
                    .expect_err("discovery mode must enforce single overall budget across phases");
                assert_eq!(clock.elapsed(), Duration::from_millis(1_500));
                assert_eq!(clock.remaining_steps(), 0);
                assert!(conn.must_close());
                assert!(conn.transport_dead());
                assert!(conn.stream.is_none());
                assert_eq!(conn.unconfirmed_durable_target_count(), 1);
                assert_eq!(err.code(), crate::ErrorCode::SocketError);
                assert!(
                    err.msg().contains("durable sync stalled")
                        && err.msg().contains("1 table target(s) unconfirmed"),
                    "expected 1 unconfirmed table target diagnostic (keepalive={keepalive:?}), got: {}",
                    err.msg()
                );
            }

            // 1 ms inside budget (1499 ms < 1500 ms) succeeds:
            {
                let (client, _server) = loopback_pair();
                let mut conn = ColumnConn::for_test(
                    WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                    DurableAckTiers::LegacyReplicated,
                );
                conn.is_discovery = true;
                conn.request_timeout = Duration::from_millis(1_500);
                conn.durable_ack_keepalive_interval = keepalive;
                conn.push_pending(0);
                conn.leftover
                    .extend_from_slice(&ws_ok_frame(0, &[("t1", 1), ("t2", 1)]));
                conn.leftover
                    .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t1", 1)]));
                conn.leftover
                    .extend_from_slice(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t2", 1)]));
                let clock = TestClockGuard::with_steps(&[
                    Duration::from_millis(750),
                    Duration::from_millis(150),
                    Duration::from_millis(599),
                ]);
                conn.sync_all_acks(AckLevel::Durable)
                    .expect("discovery sync completing 1 ms before deadline must succeed");
                assert_eq!(clock.elapsed(), Duration::from_millis(1_499));
                assert_eq!(clock.remaining_steps(), 0);
                assert!(conn.durability_satisfied());
                assert!(!conn.must_close());
            }
        }

        // 5b. Real-socket discovery cross-phase timeout smoke test (zero two-sided race):
        // OK and `t1` are written synchronously BEFORE `sync_all_acks` starts, and `t2` is
        // held behind `stop_peer` until AFTER `sync_all_acks` times out on the real socket.
        {
            let (client, mut server) = loopback_pair();
            let _ = server.set_nodelay(true);
            server
                .write_all(&ws_ok_frame(0, &[("t1", 1), ("t2", 1)]))
                .expect("write initial OK");
            server
                .write_all(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t1", 1)]))
                .expect("write initial durable ack t1");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_peer = Arc::clone(&stop);
            let peer = thread::spawn(move || {
                let _ = server.set_read_timeout(Some(Duration::from_millis(25)));
                let mut buf = [0u8; 64];
                while !stop_peer.load(Ordering::Acquire) {
                    match server.read(&mut buf) {
                        Ok(0) => return,
                        Ok(_) => {
                            // Answer client keepalive PINGs with Pong chatter; never release t2
                            // while `sync_all_acks` is still running.
                            if server.write_all(&[0x8Au8, 0]).is_err() {
                                return;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => return,
                    }
                }
                let _ =
                    server.write_all(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t2", 1)]));
            });
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = true;
            conn.request_timeout = Duration::from_millis(250);
            conn.durable_ack_keepalive_interval = Duration::from_millis(50);
            conn.push_pending(0);
            let started = Instant::now();
            let err = conn
                .sync_all_acks(AckLevel::Durable)
                .expect_err("discovery mode must time out while t2 is withheld");
            let elapsed = started.elapsed();
            stop.store(true, Ordering::Release);
            assert!(conn.must_close());
            assert!(conn.transport_dead());
            assert!(conn.stream.is_none());
            drop(conn);
            peer.join().expect("peer");
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("durable sync stalled")
                    && err.msg().contains("1 table target(s) unconfirmed"),
                "expected 1 unconfirmed table target diagnostic, got: {}",
                err.msg()
            );
            assert!(
                elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(6),
                "unexpected discovery timeout elapsed {elapsed:?}"
            );
        }
    }

    #[test]
    fn idle_and_phase2_only_sync_all_acks_capped_behave_cleanly() {
        // 1. Already-idle, already-durable connection with a tiny max_wait returns Ok(())
        // without latching or doing socket I/O, and prunes satisfied targets.
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        conn.is_discovery = true;
        conn.durable_watermarks.insert("trades".to_owned(), 7);
        conn.pending_durable_targets.insert("trades".to_owned(), 7);

        conn.sync_all_acks_capped(AckLevel::Ok, Some(Duration::from_nanos(1)))
            .expect("idle Ok sync with tiny max_wait must succeed without latching");
        assert!(!conn.must_close());
        assert!(!conn.transport_dead());
        assert_eq!(conn.pending_durable_target_count(), 0);

        conn.sync_all_acks_capped(AckLevel::Durable, Some(Duration::from_nanos(1)))
            .expect("idle Durable sync with tiny max_wait must succeed without latching");
        assert!(!conn.must_close());
        assert!(!conn.transport_dead());

        // 2. Phase-2-only (in_flight == 0, unconfirmed durable target) times out as DurableSync,
        // never SyncAck ("0 frame(s) unacked").
        let (client, _server) = loopback_pair();
        let mut conn = ColumnConn::for_test(
            WsStream::Plain(crate::ws::nosigpipe::NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::LegacyReplicated,
        );
        conn.is_discovery = true;
        conn.durable_ack_keepalive_interval = Duration::from_millis(10);
        conn.pending_durable_targets.insert("trades".to_owned(), 5);

        let err = conn
            .sync_all_acks_capped(AckLevel::Durable, Some(Duration::from_millis(40)))
            .expect_err("phase-2-only wait must time out");
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("durable sync stalled")
                && err.msg().contains("1 table target(s) unconfirmed"),
            "phase-2-only timeout must report DurableSync, got: {}",
            err.msg()
        );
        assert!(
            !err.msg().contains("0 frame(s) unacked"),
            "phase-2-only timeout must not report SyncAck: {}",
            err.msg()
        );
        assert!(conn.must_close());
        assert!(conn.transport_dead());
        assert!(conn.stream.is_none());
    }

    #[test]
    fn drain_one_ack_blocking_enforces_slot_timeout_and_restores_base_timeout() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::thread;

        // 1. Ping/Pong chatter + non-advancing OK frames expire at request_timeout with SlotAck
        // diagnostic and drop the socket immediately while conn is still alive.
        {
            let (client, server) = loopback_pair();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_writer = Arc::clone(&stop);
            let mut reader_peer = server.try_clone().expect("clone server");
            reader_peer
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("peer read timeout");
            let writer_peer = thread::spawn(move || {
                let mut writer = server;
                let _ = writer.set_write_timeout(Some(Duration::from_millis(100)));
                let stale_ok = ws_ok_frame(0, &[]);
                let ping = [0x89u8, 1, b'p'];
                let pong = [0x8Au8, 0];
                // Send a few Pings upfront so Ping->Pong handling is exercised, then flood
                // non-advancing OK + Pong frames continuously so remaining_or_timeout always fires.
                for _ in 0..3 {
                    if writer.write_all(&ping).is_err() {
                        return;
                    }
                }
                let mut i = 0usize;
                while !stop_writer.load(Ordering::Relaxed) {
                    let frame: &[u8] = if i.is_multiple_of(2) {
                        &stale_ok
                    } else {
                        &pong
                    };
                    if writer.write_all(frame).is_err() {
                        break;
                    }
                    i += 1;
                }
            });

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.request_timeout = Duration::from_millis(250);
            conn.push_pending(5);

            let (tx, rx) = mpsc::channel();
            let (hold_tx, hold_rx) = mpsc::channel::<()>();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let res = conn
                    .drain_one_ack_blocking()
                    .map_err(|e| (e.code(), e.msg().to_owned()));
                let elapsed = started.elapsed();
                let must_close = conn.must_close();
                let transport_dead = conn.transport_dead();
                let stream_dropped = conn.stream.is_none();
                let _ = tx.send((res, elapsed, must_close, transport_dead, stream_dropped));
                // Keep `conn` alive until the test verifies peer EOF.
                let _ = hold_rx.recv_timeout(Duration::from_secs(3));
            });

            let outcome = rx.recv_timeout(Duration::from_secs(5));
            // Drain any client PONGs on reader_peer until EOF/reset while worker still holds `conn`.
            let mut peer_closed = false;
            let mut buf = [0u8; 64];
            if outcome.is_ok() {
                loop {
                    match reader_peer.read(&mut buf) {
                        Ok(0) => {
                            peer_closed = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionAborted
                            ) =>
                        {
                            // Flood writer may leave unread bytes in client recv buf -> TCP RST.
                            peer_closed = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            stop.store(true, Ordering::Relaxed);
            let _ = hold_tx.send(());
            let _ = worker.join();
            let _ = writer_peer.join();

            let (res, elapsed, must_close, transport_dead, stream_dropped) =
                outcome.expect("drain_one_ack_blocking hung under chatter");
            let (code, msg) = res.expect_err("drain_one_ack_blocking must time out");
            assert_eq!(code, crate::ErrorCode::SocketError);
            assert!(
                msg.contains("no slot-freeing ack"),
                "expected SlotAck diagnostic, got: {msg}"
            );
            assert!(must_close);
            assert!(transport_dead);
            assert!(stream_dropped);
            assert!(
                peer_closed,
                "peer must observe closure while conn is still alive"
            );
            assert!(
                elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(4),
                "unexpected SlotAck elapsed {elapsed:?}"
            );
        }

        // 2. Slot-freeing OK after a non-advancing OK + Pong succeeds and restores base_timeout.
        {
            let (client, mut server) = loopback_pair();
            let peer = thread::spawn(move || {
                let _ = server.write_all(&ws_ok_frame(0, &[]));
                let _ = server.write_all(&[0x8Au8, 0]);
                thread::sleep(Duration::from_millis(40));
                let _ = server.write_all(&ws_ok_frame(5, &[]));
            });

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.request_timeout = Duration::from_secs(5);
            conn.push_pending(5);
            conn.push_pending(6);

            conn.drain_one_ack_blocking()
                .expect("advancing OK must free a slot");
            assert_eq!(conn.in_flight(), 1);
            assert!(!conn.must_close());
            assert_eq!(
                plain_tcp(&conn).read_timeout().expect("read_timeout"),
                Some(Duration::from_secs(5)),
                "base read timeout must be restored after slot release"
            );
            assert_eq!(
                plain_tcp(&conn).write_timeout().expect("write_timeout"),
                Some(Duration::from_secs(5)),
                "base write timeout must be restored after slot release"
            );
            drop(conn);
            peer.join().expect("peer");
        }
    }

    #[test]
    fn sync_all_acks_capped_phase1_cap_zero_request_timeout_and_timeout_restoration() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::thread;

        // 1. Phase 1 (SyncAck) capped by max_wait when request_timeout is large or ZERO.
        for (request_timeout, label) in [
            (Duration::from_secs(10), "large request_timeout"),
            (Duration::ZERO, "zero request_timeout"),
        ] {
            let (client, mut server) = loopback_pair();
            let _ = server.set_write_timeout(Some(Duration::from_millis(100)));
            let stop = Arc::new(AtomicBool::new(false));
            let stop_peer = Arc::clone(&stop);
            let peer = thread::spawn(move || {
                while !stop_peer.load(Ordering::Relaxed) {
                    if server.write_all(&[0x8Au8, 0]).is_err() {
                        break;
                    }
                }
            });

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = true;
            conn.request_timeout = request_timeout;
            conn.push_pending(0);

            let (tx, rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                let started = Instant::now();
                let res = conn
                    .sync_all_acks_capped(AckLevel::Ok, Some(Duration::from_millis(250)))
                    .map_err(|e| (e.code(), e.msg().to_owned()));
                let _ = tx.send((res, started.elapsed()));
            });

            let outcome = rx.recv_timeout(Duration::from_secs(6));
            stop.store(true, Ordering::Relaxed);
            let _ = worker.join();
            let _ = peer.join();

            let (res, elapsed) = outcome.unwrap_or_else(|_| panic!("{label}: Phase 1 cap hung"));
            let (code, msg) = res.expect_err("Phase 1 cap must time out");
            assert_eq!(code, crate::ErrorCode::SocketError, "{label}: {msg}");
            assert!(
                msg.contains("1 frame(s) unacked within"),
                "{label}: expected Phase 1 SyncAck diagnostic, got: {msg}"
            );
            assert!(
                elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(4),
                "{label}: unexpected elapsed {elapsed:?}"
            );
        }

        // 2. Successful sync_all_acks_capped restores base_timeout (both finite and None/ZERO).
        for (request_timeout, expected_restored) in [
            (Duration::from_secs(5), Some(Duration::from_secs(5))),
            (Duration::ZERO, None),
        ] {
            let (client, mut server) = loopback_pair();
            let peer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(25));
                let _ = server.write_all(&ws_ok_frame(0, &[("t", 1)]));
                let _ =
                    server.write_all(&ws_durable_ack_frame(QWP_STATUS_DURABLE_ACK, &[("t", 1)]));
            });

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.is_discovery = true;
            conn.request_timeout = request_timeout;
            conn.durable_ack_keepalive_interval = Duration::ZERO;
            conn.push_pending(0);

            conn.sync_all_acks_capped(AckLevel::Durable, Some(Duration::from_secs(2)))
                .expect("capped sync must succeed");
            assert_eq!(
                plain_tcp(&conn).read_timeout().expect("read_timeout"),
                expected_restored,
                "base read timeout must be restored on success"
            );
            assert_eq!(
                plain_tcp(&conn).write_timeout().expect("write_timeout"),
                expected_restored,
                "base write timeout must be restored on success"
            );
            drop(conn);
            peer.join().expect("peer");
        }
    }

    #[test]
    fn discovery_durable_tracking_and_watermark_guards_are_load_bearing() {
        // 1. Even with DurableAckTiers::Off, discovery mode still tracks pending durable targets
        // on advancing OK frames (exercises `self.is_discovery ||` guard).
        let mut off_managed = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Off);
        off_managed.is_discovery = true;
        off_managed.push_pending(0);
        off_managed
            .process_response(QwpResponse::Ok {
                sequence: 0,
                tables: vec![("trades".to_owned(), 4)],
            })
            .expect("ok");
        assert_eq!(
            off_managed.pending_durable_target_count(),
            1,
            "discovery mode must track durable targets even when tiers == Off"
        );
        assert!(off_managed.must_close());

        // 2. Even with DurableAckTiers::Local, discovery mode ignores local 0x0E and accepts only
        // replicated 0x02 (exercises `!self.is_discovery &&` guard).
        let mut local_managed = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::Local);
        local_managed.is_discovery = true;
        local_managed.push_pending(0);
        local_managed
            .process_response(QwpResponse::Ok {
                sequence: 0,
                tables: vec![("trades".to_owned(), 4)],
            })
            .expect("ok");
        local_managed
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 4)],
                local: true,
            })
            .expect("local durable ack ignored");
        assert_eq!(local_managed.pending_durable_target_count(), 1);
        assert!(local_managed.must_close());

        local_managed
            .process_response(QwpResponse::DurableAck {
                tables: vec![("trades".to_owned(), 4)],
                local: false,
            })
            .expect("replicated durable ack accepted");
        assert_eq!(local_managed.pending_durable_target_count(), 0);
        assert!(!local_managed.must_close());

        // 3. Advancing OK (`popped > 0`) reporting a `(table, seq_txn)` already satisfied by
        // `durable_watermarks` must NOT re-insert into `pending_durable_targets`
        // (exercises `if !already_durable` guard).
        local_managed.push_pending(1);
        local_managed
            .process_response(QwpResponse::Ok {
                sequence: 1,
                tables: vec![("trades".to_owned(), 4)],
            })
            .expect("advancing ok already covered by durable watermark");
        assert_eq!(local_managed.in_flight(), 0);
        assert_eq!(
            local_managed.pending_durable_target_count(),
            0,
            "already-durable seq_txn in advancing OK must not re-insert pending target"
        );
        assert!(
            !local_managed.must_close(),
            "discovery connection must stay recyclable when advancing OK is already durable"
        );
    }

    #[test]
    fn split_chunk_ws_reads_respect_monotonic_deadline() {
        use crate::ws::nosigpipe::NoSigpipeTcp;
        use std::thread;

        // 1. Trickled 1-byte-at-a-time WS frame (splits both 2-byte header and 11-byte payload)
        // completes cleanly within the monotonic deadline.
        {
            let (client, mut server) = loopback_pair();
            let frame = ws_ok_frame(0, &[]);
            assert_eq!(frame.len(), 13);
            let peer = thread::spawn(move || {
                for byte in frame {
                    if server.write_all(&[byte]).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(8));
                }
            });

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.is_discovery = true;
            conn.request_timeout = Duration::from_secs(2);
            conn.push_pending(0);

            conn.sync_all_acks(AckLevel::Ok)
                .expect("trickled multi-chunk frame must succeed within deadline");
            assert_eq!(conn.in_flight(), 0);
            assert!(!conn.must_close());
            drop(conn);
            peer.join().expect("peer");
        }

        // 2. Partial payload that stalls mid-frame expires at the monotonic deadline and drops
        // the socket immediately.
        {
            let (client, mut server) = loopback_pair();
            let frame = ws_ok_frame(0, &[]);
            // Send complete 2-byte header + only 3 bytes of the 11-byte payload, then stall.
            server.write_all(&frame[..5]).expect("write partial frame");

            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::Off,
            );
            conn.is_discovery = true;
            conn.request_timeout = Duration::from_millis(150);
            conn.push_pending(0);

            let started = Instant::now();
            let err = conn
                .sync_all_acks(AckLevel::Ok)
                .expect_err("stalled mid-payload read must time out");
            let elapsed = started.elapsed();
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(conn.must_close());
            assert!(conn.transport_dead());
            assert!(conn.stream.is_none());
            assert!(
                elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(3),
                "unexpected partial-frame timeout elapsed {elapsed:?}"
            );
        }
    }

    #[test]
    fn managed_metadata_accessors_and_effective_timeout_math() {
        let mut conn = ColumnConn::for_test(dummy_ws_stream(), DurableAckTiers::LegacyReplicated);
        assert_eq!(conn.discovered_endpoint(), None);
        assert_eq!(conn.bound_binding(), None);
        assert!(!conn.is_discovery());
        assert_eq!(conn.close_flush_timeout(), Duration::ZERO);

        let binding = Arc::new(test_binding());
        conn.discovered_endpoint = Some(("primary.example".to_owned(), "9000".to_owned()));
        conn.bound_binding = Some(Arc::clone(&binding));
        conn.is_discovery = true;
        conn.close_flush_timeout = Duration::from_secs(5);

        assert_eq!(
            conn.discovered_endpoint(),
            Some(("primary.example", "9000"))
        );
        assert_eq!(conn.bound_binding(), Some(&binding));
        assert!(conn.is_discovery());
        assert_eq!(conn.close_flush_timeout(), Duration::from_secs(5));

        // Pure boundary checks for effective_sync_timeout and WaitDeadline overflow safety.
        assert_eq!(
            effective_sync_timeout(Duration::from_secs(30), None),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            effective_sync_timeout(Duration::from_secs(30), Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            effective_sync_timeout(Duration::from_secs(3), Some(Duration::from_secs(5))),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            effective_sync_timeout(Duration::from_secs(30), Some(Duration::ZERO)),
            Some(Duration::from_secs(30))
        );
        assert_eq!(effective_sync_timeout(Duration::ZERO, None), None);
        assert_eq!(
            effective_sync_timeout(Duration::ZERO, Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            effective_sync_timeout(Duration::ZERO, Some(Duration::ZERO)),
            None
        );
        // Duration::MAX must never panic in checked_add.
        assert!(WaitDeadline::from_budget(Some(Duration::MAX), WaitTimeoutKind::SyncAck).is_none());

        // Pure boundary checks for WaitDeadline::earlier (x < y, y < x, tie, and None pairs).
        let base = Instant::now();
        let early = WaitDeadline {
            deadline: base + Duration::from_secs(1),
            budget: Duration::from_secs(1),
            kind: WaitTimeoutKind::SyncAck,
        };
        let late = WaitDeadline {
            deadline: base + Duration::from_secs(5),
            budget: Duration::from_secs(5),
            kind: WaitTimeoutKind::SyncAckNoProgress,
        };
        let tie_second = WaitDeadline {
            deadline: early.deadline,
            budget: Duration::from_secs(9),
            kind: WaitTimeoutKind::DurableSyncNoProgress,
        };

        let chosen = WaitDeadline::earlier(Some(early), Some(late)).expect("x < y");
        assert_eq!(chosen.deadline, early.deadline);
        assert_eq!(chosen.budget, early.budget);
        assert!(matches!(chosen.kind, WaitTimeoutKind::SyncAck));

        let chosen = WaitDeadline::earlier(Some(late), Some(early)).expect("y < x");
        assert_eq!(chosen.deadline, early.deadline);
        assert_eq!(chosen.budget, early.budget);
        assert!(matches!(chosen.kind, WaitTimeoutKind::SyncAck));

        let chosen = WaitDeadline::earlier(Some(early), Some(tie_second)).expect("tie picks a");
        assert_eq!(chosen.deadline, early.deadline);
        assert_eq!(chosen.budget, early.budget);
        assert!(matches!(chosen.kind, WaitTimeoutKind::SyncAck));

        let chosen = WaitDeadline::earlier(Some(early), None).expect("(Some, None)");
        assert_eq!(chosen.deadline, early.deadline);
        assert!(matches!(chosen.kind, WaitTimeoutKind::SyncAck));

        let chosen = WaitDeadline::earlier(None, Some(late)).expect("(None, Some)");
        assert_eq!(chosen.deadline, late.deadline);
        assert!(matches!(chosen.kind, WaitTimeoutKind::SyncAckNoProgress));

        assert!(WaitDeadline::earlier(None, None).is_none());
    }

    #[test]
    fn from_round_stream_wires_managed_metadata_and_preserves_static_defaults() {
        let (client_static, _peer_static) = loopback_pair();
        let static_raw = RawQwpWsRoundStream {
            endpoint_idx: 2,
            stream: WsStream::Plain(
                crate::ws::nosigpipe::NoSigpipeTcp::new(client_static).expect("nosigpipe static"),
            ),
            leftover: Vec::new(),
            max_buf_size: 1 << 20,
            request_timeout: Duration::from_secs(30),
            durable_ack_tiers: DurableAckTiers::Local,
            durable_ack_keepalive_interval: Duration::from_millis(200),
            discovered_endpoint: None,
            bound_binding: None,
            is_discovery: false,
            close_flush_timeout: Duration::ZERO,
        };
        let static_conn = ColumnConn::from_round_stream(static_raw).expect("static conn");
        assert_eq!(static_conn.endpoint_idx(), 2);
        assert!(!static_conn.is_discovery());
        assert_eq!(static_conn.discovered_endpoint(), None);
        assert!(static_conn.bound_binding().is_none());
        assert_eq!(static_conn.close_flush_timeout(), Duration::ZERO);
        assert!(
            static_conn
                .validate_ack_level(AckLevel::LocalDurable)
                .is_ok()
        );

        let (client_managed, _peer_managed) = loopback_pair();
        let binding = Arc::new(test_binding());
        let managed_raw = RawQwpWsRoundStream {
            endpoint_idx: 0,
            stream: WsStream::Plain(
                crate::ws::nosigpipe::NoSigpipeTcp::new(client_managed).expect("nosigpipe managed"),
            ),
            leftover: Vec::new(),
            max_buf_size: 512 * 1024,
            request_timeout: Duration::from_secs(12),
            durable_ack_tiers: DurableAckTiers::LegacyReplicated,
            durable_ack_keepalive_interval: Duration::from_millis(250),
            discovered_endpoint: Some(("primary.internal".to_owned(), "9000".to_owned())),
            bound_binding: Some(Arc::clone(&binding)),
            is_discovery: true,
            close_flush_timeout: Duration::from_millis(750),
        };
        let managed_conn = ColumnConn::from_round_stream(managed_raw).expect("managed conn");
        assert_eq!(managed_conn.endpoint_idx(), 0);
        assert!(managed_conn.is_discovery());
        assert_eq!(
            managed_conn.discovered_endpoint(),
            Some(("primary.internal", "9000"))
        );
        assert_eq!(managed_conn.bound_binding(), Some(&binding));
        assert_eq!(
            managed_conn.close_flush_timeout(),
            Duration::from_millis(750)
        );
        let err = managed_conn
            .validate_ack_level(AckLevel::LocalDurable)
            .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
        assert!(managed_conn.validate_ack_level(AckLevel::Durable).is_ok());

        let core = crate::ingress::column_sender::DirectSenderCore::new(
            managed_conn,
            crate::ingress::SymbolGlobalDict::new(),
            crate::ingress::column_sender::encoder::EncodeScratch::new(),
            false,
        );
        assert_eq!(core.close_flush_timeout(), Duration::from_millis(750));
        assert_eq!(
            core.discovered_endpoint(),
            Some(("primary.internal", "9000"))
        );
        assert_eq!(core.bound_binding(), Some(&binding));
    }

    #[test]
    fn publish_qwp_with_timeout_caps_socket_write_timeout_below_request_timeout() {
        use crate::ws::nosigpipe::NoSigpipeTcp;

        let (client, _server) = loopback_pair();
        let mut conn = ColumnConn::for_test(
            WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
            DurableAckTiers::LegacyReplicated,
        );
        conn.request_timeout = Duration::from_secs(30);

        assert!(
            conn.publish_qwp_with_timeout(Some(Duration::from_millis(120)), |out| {
                out.extend_from_slice(b"QWP1commit");
                Ok(())
            })
            .is_ok(),
            "publish with tighter cap succeeds on open loopback"
        );

        let armed = plain_tcp(&conn)
            .write_timeout()
            .expect("write_timeout query");
        assert!(
            armed.is_some_and(|t| t <= Duration::from_millis(150)),
            "publish_qwp_with_timeout must cap socket write timeout below request_timeout (30 s), got {armed:?}"
        );
    }

    #[test]
    fn try_drain_acks_capped_bounds_ping_chatter_and_restores_timeouts() {
        use crate::ws::nosigpipe::NoSigpipeTcp;

        // Subcase 1: Single Ping within cap sends Pong and restores base request_timeout.
        {
            let (client, mut server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.request_timeout = Duration::from_secs(30);
            // Server-to-client unmasked Ping frame (FIN=1, opcode=0x9, payload="hi").
            conn.leftover.extend_from_slice(&[0x89, 0x02, b'h', b'i']);

            conn.try_drain_acks_capped(Some(Duration::from_millis(120)))
                .expect("single ping within cap must drain cleanly");

            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("server read timeout");
            let mut pong = [0u8; 8];
            server.read_exact(&mut pong).expect("server receives pong");
            assert_eq!(pong[0], 0x8A, "expected FIN Pong opcode");
            assert_eq!(
                plain_tcp(&conn).write_timeout().expect("write_timeout"),
                Some(Duration::from_secs(30)),
                "base request_timeout must be restored after capped drain"
            );
        }

        // Subcase 2: Continuous Ping chatter hits deterministic cap deadline without looping.
        {
            let (client, _server) = loopback_pair();
            let mut conn = ColumnConn::for_test(
                WsStream::Plain(NoSigpipeTcp::new(client).expect("nosigpipe")),
                DurableAckTiers::LegacyReplicated,
            );
            conn.request_timeout = Duration::from_secs(30);
            for _ in 0..8 {
                conn.leftover.extend_from_slice(&[0x89, 0x02, b'p', b'!']);
            }

            let _clock = TestClockGuard::with_steps(&[
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(50),
            ]);
            let err = conn
                .try_drain_acks_capped(Some(Duration::from_millis(120)))
                .expect_err("continuous ping chatter must trip close cap deadline");
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                conn.must_close(),
                "deadline expiry during capped drain must latch connection"
            );
        }
    }
}
