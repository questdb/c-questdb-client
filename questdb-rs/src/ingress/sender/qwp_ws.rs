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

//! Sync QWP/WebSocket (RFC 6455) sender. Hand-rolled HTTP/1.1 upgrade and binary
//! framing — no external WebSocket dependency. See QWP_SPECIFICATION §2 (transport),
//! §3 (version negotiation) and §13 (response format).

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use rand::{Rng, RngCore};
use zeroize::Zeroizing;

use crate::discovery::dns::dial_qwp_origin;
use crate::discovery::os_wait::{AbortableTcpStream, is_abort_io_error};
use crate::discovery::tls::TlsRootsReloader;
use crate::discovery::types::{DiscoveryWarnEvent, warn_discovery_throttled};
use crate::discovery::ws_transport::is_tls_io_error;
use crate::discovery::{Binding, DialTarget, DiscoveryClient, LookupAbortHandle};
use crate::error;
use crate::ingress::SyncProtocolHandler;
use crate::ingress::buffer::{QwpWsColumnarBuffer, QwpWsFramePlan, QwpWsNoFramePlan};
use crate::ingress::conf::{
    DurableAckTiers, QwpWsConfig, QwpWsEndpoint, QwpWsInitialConnectMode, SfDurability,
    clamp_discovery_phase_budget, saturating_deadline,
};
use crate::ingress::tls::{TlsSettings, configure_tls};
use crate::ws::frame::{
    OPCODE_BINARY, OPCODE_CLOSE, OPCODE_CONTINUATION, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT, Opcode,
};
use crate::ws::handshake::{
    MAX_RESPONSE_HEADER_BYTES, StrictHandshakeError, upgrade_strict_managed_write,
};
use crate::ws::nosigpipe::NoSigpipeTcp;

use super::qwp_ws_codec::{self as codec, MAX_INBOUND_FRAME_BYTES};
#[cfg(test)]
use super::qwp_ws_driver::QwpWsCoreTestHarness;
use super::qwp_ws_driver::{
    BlockingQwpWsTransport, CatchUpDriveError, CloseOutcome, DriveOutcome, DriverError,
    DriverEvent, ManagedTransportContext, PublicationLifecycle, PublicationLog, PublicationState,
    QwpWsCoreTransport, QwpWsCounters, QwpWsHotResponseProgress, QwpWsHotSendProgress,
    QwpWsPublicationStore, QwpWsReconnectState, QwpWsReconnectStep, QwpWsSendCore,
    QwpWsTransportFailureAction, ReconnectPolicy, ReconnectReason, TransportFailure, TransportPoll,
    TransportResponse, reconnect_error_is_foreground_terminal, reconnect_error_is_terminal,
    reconnect_error_is_terminal_when_established, reconnect_sleep_duration,
    retry_budget_exhausted_error,
};
use super::qwp_ws_managed_fencer::{
    ConnectAttempt, ManagedConnectFencer, ManagedFencerWatchListener,
};
use super::qwp_ws_managed_upgrade::ManagedQwpUpgradeRequest;
use super::qwp_ws_orphan::{
    ManualOrphanDrainers, OrphanDrainerConfig, OrphanDrainerPool, is_candidate_orphan,
    scan_orphan_slots,
};
use super::qwp_ws_ownership::QwpWsSenderError;
use super::qwp_ws_publisher::{
    QwpWsFlushEncoder, QwpWsReplayEncoder, qwp_ws_encoded_message_size_error,
};
use super::qwp_ws_queue::{OutboundFrame, SentFrame};
use super::qwp_ws_sfa_queue::{
    SfaMemoryQueueOptions, SfaProducer, SfaProgressView, SfaQueueError, segment_payload_capacity,
    two_frame_segment_payload_capacity,
};
use super::qwp_ws_sfa_slot::{SfaSlotOptions, SfaSlotQueue};
use super::qwp_ws_sfa_symbol_dict::PersistedSymbolDict;

// ---------- transport ----------

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, NoSigpipeTcp>;

const QWP_WS_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const QWP_WS_DEFAULT_BOUNDED_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const QWP_WS_RUNNER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const QWP_WS_DISCOVERY_LOOKUP_CAP: Duration = Duration::from_millis(5_000);
/// Standalone watch attach delay so fast managed connects open zero watches.
#[allow(dead_code)] // Consumed by standalone managed connect builders in ingress.rs.
pub(crate) const QWP_WS_DISCOVERY_WATCH_ATTACH_DELAY: Duration = Duration::from_millis(1_000);
const QWP_WS_DISCOVERY_RETRY_MIN_BACKOFF: Duration = Duration::from_millis(50);
const QWP_WS_DISCOVERY_RETRY_MAX_BACKOFF: Duration = Duration::from_millis(500);

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_RECOVERED_DICT_COPY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_recovered_dict_copy_for_test() {
    FAIL_NEXT_RECOVERED_DICT_COPY.with(|fail| fail.set(true));
}

#[cfg(test)]
fn should_fail_recovered_dict_copy_for_test() -> bool {
    FAIL_NEXT_RECOVERED_DICT_COPY.with(|fail| fail.replace(false))
}
const QWP_WS_RUNNER_SHUTDOWN_POLL: Duration = Duration::from_millis(1);

/// Cold-path handle used by the runner owner to break blocking socket I/O.
///
/// The duplicated descriptor prevents fd-reuse races, and `shut` is sticky so
/// a reconnect that installs a socket after close has started is interrupted
/// immediately. The mutex is never taken by frame send/receive.
#[derive(Default)]
pub(crate) struct TrafficGate {
    state: Mutex<TrafficGateState>,
}

#[derive(Default)]
struct TrafficGateState {
    current: Option<TcpStream>,
    /// Raw handle of the ORIGINAL socket, not the `current` dup: a shutdown
    /// through the `try_clone` (WSADuplicateSocket) dup can leave later
    /// `recv()`s on the original blocking. Only valid while `current` is
    /// `Some`: every close of the original is mutex-ordered behind
    /// `clear()`/re-register, so the handle cannot be recycled while the
    /// gate still holds it.
    #[cfg(windows)]
    original: Option<std::os::windows::io::RawSocket>,
    shut: bool,
}

// Clears a newly registered socket if TLS or WebSocket setup returns early.
#[cfg(all(test, unix))]
type TestRawSocket = std::os::fd::RawFd;

#[cfg(all(test, windows))]
type TestRawSocket = std::os::windows::io::RawSocket;

struct TrafficRegistration<'a> {
    gate: &'a TrafficGate,
    armed: bool,
    #[cfg(all(test, any(unix, windows)))]
    original: TestRawSocket,
}

#[cfg(all(test, unix))]
fn test_socket_is_open(socket: TestRawSocket) -> bool {
    // SAFETY: F_GETFD only inspects the descriptor value and dereferences no pointers.
    unsafe { libc::fcntl(socket, libc::F_GETFD) != -1 }
}

#[cfg(all(test, windows))]
fn test_socket_is_open(socket: TestRawSocket) -> bool {
    use windows_sys::Win32::Networking::WinSock::{SO_TYPE, SOCKET, SOL_SOCKET, getsockopt};

    let Ok(socket) = SOCKET::try_from(socket) else {
        return false;
    };

    let mut socket_type = 0i32;
    let mut option_len = std::mem::size_of_val(&socket_type) as i32;
    // SAFETY: the output buffer is a live i32 and option_len describes its exact size.
    unsafe {
        getsockopt(
            socket,
            SOL_SOCKET,
            SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut option_len,
        ) == 0
    }
}

impl TrafficGate {
    fn register(&self, stream: &TcpStream) -> std::io::Result<TrafficRegistration<'_>> {
        let shutdown_handle = stream.try_clone()?;
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if state.shut {
            drop(state);
            shutdown_socket(&shutdown_handle)?;
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "QWP/WebSocket traffic is shutting down",
            ));
        }
        state.current = Some(shutdown_handle);
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            state.original = Some(stream.as_raw_socket());
        }
        Ok(TrafficRegistration {
            gate: self,
            armed: true,
            #[cfg(all(test, unix))]
            original: {
                use std::os::fd::AsRawFd;
                stream.as_raw_fd()
            },
            #[cfg(all(test, windows))]
            original: {
                use std::os::windows::io::AsRawSocket;
                stream.as_raw_socket()
            },
        })
    }

    pub(super) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        state.current = None;
        #[cfg(windows)]
        {
            state.original = None;
        }
    }

    fn is_shutdown(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .shut
    }

    pub(super) fn shutdown(&self) -> std::io::Result<()> {
        // The syscalls run under the gate mutex on purpose: every close of
        // the original socket is mutex-ordered behind `clear()`, so while
        // `current` is `Some` the original handle is still open and
        // `CancelIoEx` cannot hit a recycled handle. Cold path only.
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        state.shut = true;
        #[cfg(windows)]
        if let Some(original) = state.original.take() {
            use std::os::windows::io::FromRawSocket;
            use windows_sys::Win32::Foundation::HANDLE;
            // Shutdown does not wake an in-flight recv(), so CancelIoEx
            // follows it; the reverse order lets a recv() slip in between.
            // SAFETY: `original` is open while `current` is `Some`.
            let original_stream =
                std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_socket(original) });
            let shut = shutdown_socket(&original_stream);
            unsafe {
                windows_sys::Win32::System::IO::CancelIoEx(original as HANDLE, std::ptr::null());
            }
            state.current = None;
            return shut;
        }
        if let Some(stream) = state.current.take() {
            shutdown_socket(&stream)?;
        }
        Ok(())
    }
}

impl TrafficRegistration<'_> {
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for TrafficRegistration<'_> {
    fn drop(&mut self) {
        if self.armed {
            #[cfg(all(test, any(unix, windows)))]
            {
                let state = self
                    .gate
                    .state
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                if state.current.is_some() {
                    assert!(
                        test_socket_is_open(self.original),
                        "traffic gate registration outlived its original socket"
                    );
                }
            }
            self.gate.clear();
        }
    }
}

fn shutdown_socket(stream: &TcpStream) -> std::io::Result<()> {
    match stream.shutdown(Shutdown::Both) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotConnected => Ok(()),
        Err(err) => Err(err),
    }
}

/// Which lifecycle owns a shared QWP/WebSocket connect walk.
///
/// `Foreground` is a caller-thread initial connect: the user is synchronously
/// waiting and no bounded-shutdown deadline depends on the dial returning.
/// `ForegroundBounded` is foreground work whose connection setup a bounded
/// wait depends on -- I/O-runner reconnects and the async initial-connect
/// retry loop (both raced by the 30s runner shutdown), and manual-mode
/// reconnects inside `drive_once`. Only orphan-slot drainers use
/// `BackgroundDrainer`, matching Java's background-connect policy; a transport
/// stores the kind of its lifecycle (`Foreground`/`BackgroundDrainer`) and
/// derives the bounded variant per reconnect via [`Self::for_reconnect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QwpWsConnectKind {
    Foreground,
    ForegroundBounded,
    BackgroundDrainer,
}

impl QwpWsConnectKind {
    fn is_background(self) -> bool {
        self == Self::BackgroundDrainer
    }

    fn bounded_dial(self) -> bool {
        self != Self::Foreground
    }

    pub(crate) fn for_reconnect(self) -> Self {
        match self {
            Self::Foreground | Self::ForegroundBounded => Self::ForegroundBounded,
            Self::BackgroundDrainer => Self::BackgroundDrainer,
        }
    }
}

/// Extends Java's `effectiveConnectTimeoutMs`: caller-thread initial connects
/// preserve the configured value verbatim (`None` keeps the OS-default dial),
/// while an unset timeout on any bounded dial receives a finite fallback so a
/// bounded shutdown cannot remain parked until the OS TCP-connect deadline.
/// Java instead cancels an in-flight dial with `shutdown(2)` on a pre-published
/// fd (`ConnectCancellation`); that fd does not exist before
/// `TcpStream::connect` returns, and mid-`SYN_SENT` shutdown wake is
/// Linux-specific, so bounding the dial is the portable equivalent.
fn effective_connect_timeout(bounded_dial: bool, configured: Option<Duration>) -> Option<Duration> {
    if bounded_dial && configured.is_none() {
        Some(QWP_WS_DEFAULT_BOUNDED_CONNECT_TIMEOUT)
    } else {
        configured
    }
}

pub(crate) enum WsStream {
    Plain(NoSigpipeTcp),
    Tls(Box<TlsStream>),
}

impl WsStream {
    pub(crate) fn set_timeouts(
        &self,
        read: Option<Duration>,
        write: Option<Duration>,
    ) -> std::io::Result<()> {
        let sock = self.tcp_stream();
        sock.set_read_timeout(read)?;
        sock.set_write_timeout(write)?;
        Ok(())
    }

    pub(crate) fn read_nonblocking_once(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let guard = NonblockingModeGuard::new(self.tcp_stream())?;
        let read = self.read(out);
        let restore = guard.restore();
        match (read, restore) {
            (_, Err(err)) => Err(err),
            (result, Ok(())) => result,
        }
    }

    fn tcp_stream(&self) -> &TcpStream {
        match self {
            WsStream::Plain(sock) => sock.tcp(),
            WsStream::Tls(stream) => stream.get_ref().tcp(),
        }
    }

    /// Emit a TLS `close_notify` and try to flush it. No-op for plain
    /// sockets. `rustls::ClientConnection` does NOT auto-send
    /// `close_notify` on `Drop`, so callers issuing a clean shutdown
    /// (after writing the WS Close frame) must invoke this explicitly to
    /// satisfy RFC 8446 §6.1 and avoid server-side truncation warnings.
    pub(crate) fn shutdown_tls(&mut self) {
        if let WsStream::Tls(stream) = self {
            stream.conn.send_close_notify();
            let _ = stream.conn.complete_io(&mut stream.sock);
        }
    }
}

struct NonblockingModeGuard {
    sock: TcpStream,
    armed: bool,
}

impl NonblockingModeGuard {
    fn new(sock: &TcpStream) -> std::io::Result<Self> {
        let guard_sock = sock.try_clone()?;
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock: guard_sock,
            armed: true,
        })
    }

    fn restore(mut self) -> std::io::Result<()> {
        self.armed = false;
        self.sock.set_nonblocking(false)
    }
}

impl Drop for NonblockingModeGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.sock.set_nonblocking(false);
        }
    }
}

impl Read for WsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            WsStream::Plain(s) => s.read(buf),
            WsStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for WsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            WsStream::Plain(s) => s.write(buf),
            WsStream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            WsStream::Plain(s) => s.flush(),
            WsStream::Tls(s) => s.flush(),
        }
    }
}

// ---------- handler state ----------

struct QwpWsConnectedParts {
    encoder: QwpWsReplayEncoder,
    store: QwpWsPublicationStore<SfaSlotQueue>,
    send_core: QwpWsSendCore<BlockingQwpWsTransport>,
    /// Delta symbol-dict mode for the slot (memory always; file iff the side-file
    /// opened). Drives both the encoder and the driver mirror.
    delta_dict_enabled: bool,
    /// Recovered symbol-dict entries (`[len][utf8]...`) + count, to seed the
    /// producer dict and the driver mirror on file-mode recovery / orphan-drain.
    /// Empty otherwise.
    recovered_dict_entries: Vec<u8>,
    recovered_dict_count: u32,
    /// The slot's persisted symbol dictionary (file mode) for the foreground's
    /// write-ahead. `None` in memory mode / on open failure.
    persisted_symbol_dict: Option<PersistedSymbolDict>,
}

pub(crate) struct SyncQwpWsHandlerState {
    encoder: QwpWsReplayEncoder,
    runner: SyncQwpWsRunner,
    pub(crate) server_max_batch_size: Arc<AtomicUsize>,
    pub(crate) request_durable_ack: DurableAckTiers,
    /// Retained for a pending ACK wait's callback guard. Reconnects use the
    /// same provider through the runner; a warning handler may be waiting on
    /// this sender while that runner joins the handler's token worker.
    pub(crate) token_provider: Option<crate::token_provider::TokenProvider>,
    /// Hard cap on a single store-and-forward frame's payload: `sf_max_segment_bytes`
    /// minus the segment and frame headers. The queue rejects anything larger,
    /// so publishers must size-check and split against THIS bound —
    /// `max_buf_size` (100 MiB default) sits far above it and never binds
    /// first.
    pub(crate) sfa_frame_payload_cap: usize,
    /// Split target for oversize flushes: the largest payload that still packs
    /// two frames per segment, so split output amortizes segment rotation
    /// instead of forcing a fresh segment per near-cap frame.
    pub(crate) sfa_frame_split_target: usize,
    orphan_pool: Option<OrphanDrainerPool>,
    close_drain_timeout: Duration,
    /// Whether the background driver enabled its symbol-dict catch-up mirror
    /// (memory mode always; file mode iff the persisted side-file opened). The
    /// column foreground reads this so it emits delta frames on exactly the same
    /// condition — the two must stay in lockstep.
    pub(crate) delta_dict_enabled: bool,
    /// Symbols recovered from the slot's persisted dictionary on a file-mode
    /// reconnect/adopt, in id order (empty in memory mode / on a fresh slot).
    /// Seeds whichever foreground dictionary owns this state so newly ingested
    /// symbols continue above the recovered ids.
    pub(crate) recovered_dict_entries: Vec<u8>,
    pub(crate) recovered_dict_count: u32,
    /// The slot's persisted symbol dictionary (file mode) for foreground
    /// write-ahead. Routed to whichever foreground owns this state — the
    /// standalone replay encoder in [`connect_qwp_ws`] or the pooled core in
    /// [`super::column_sender::PooledSenderCore::new_store_and_forward`]; the two are
    /// mutually exclusive. `None` in memory mode / on side-file open failure.
    pub(crate) persisted_symbol_dict: Option<PersistedSymbolDict>,
    /// Whether a split chunk of a column sender may defer its non-final
    /// frames' commit. A row buffer does not ask: see
    /// [`flush_qwp_ws_through`].
    ///
    /// Memory mode only: with `sf_dir` every frame of a split chunk commits
    /// by itself. Frames that wait for their commit on disk need a slot
    /// that, when it is opened, removes the ones whose committing frame
    /// never came. A slot does that for the frames of a row buffer
    /// (`remove_unfinished_flush` in `qwp_ws_sfa_queue`); the split of a
    /// chunk has not been moved onto it.
    pub(crate) sfa_split_deferral_enabled: bool,
}

impl SyncQwpWsHandlerState {
    /// Whether the encoder of a `Sender` sends its symbols as a delta: see
    /// [`QwpWsFlushEncoder::delta_dict_enabled`].
    pub(crate) fn encoder_delta_dict_enabled(&self) -> bool {
        self.encoder.delta_dict_enabled()
    }

    /// Releases the recovered dictionary seeded into the standalone replay
    /// encoder at connect. The pooled core uses its own dictionary and never
    /// touches this encoder, so that seed is dead weight once the pooled core
    /// claims the state; called from [`PooledSenderCore::new_store_and_forward`].
    ///
    /// [`PooledSenderCore::new_store_and_forward`]: super::column_sender::PooledSenderCore::new_store_and_forward
    pub(crate) fn release_dormant_encoder_dict(&mut self) {
        self.encoder.release_dormant_dict();
    }
}

pub(crate) struct ManualQwpWsHandlerState {
    encoder: QwpWsReplayEncoder,
    store: QwpWsPublicationStore<SfaSlotQueue>,
    send_core: QwpWsSendCore<BlockingQwpWsTransport>,
    pub(crate) server_max_batch_size: Arc<AtomicUsize>,
    pub(crate) request_durable_ack: DurableAckTiers,
    pub(crate) token_provider: Option<crate::token_provider::TokenProvider>,
    /// Hard cap on a single queued frame's payload, as on
    /// [`SyncQwpWsHandlerState::sfa_frame_payload_cap`].
    pub(crate) sfa_frame_payload_cap: usize,
    /// The size that the frames of a flush above the frame cap are cut for,
    /// as [`SyncQwpWsHandlerState::sfa_frame_split_target`].
    pub(crate) sfa_frame_split_target: usize,
    /// The flush that left the sender closed for publications, if one did:
    /// see [`ManualQwpWsPublisher`].
    aborted_flush: Option<AbortedFlush>,
    orphan_drainers: Option<ManualOrphanDrainers>,
    append_deadline: Duration,
    close_drain_timeout: Duration,
    /// Whether the queue is a slot under `sf_dir`, where the frames that a
    /// close drain leaves unconfirmed stay for the next sender on the slot.
    has_sf_dir: bool,
}

impl ManualQwpWsHandlerState {
    /// As [`SyncQwpWsHandlerState::encoder_delta_dict_enabled`].
    pub(crate) fn encoder_delta_dict_enabled(&self) -> bool {
        self.encoder.delta_dict_enabled()
    }
}

pub(crate) struct SyncQwpWsRunner<Q = SfaSlotQueue> {
    shared: Arc<Mutex<QwpWsPublicationStore<Q>>>,
    sender_errors_pending: Arc<AtomicBool>,
    producer: Option<SfaProducer>,
    lifecycle: PublicationLifecycle,
    /// The flush that left the sender closed for publications, if one did:
    /// see [`Self::abort_flush`].
    aborted_flush: Option<AbortedFlush>,
    /// As [`ManualQwpWsHandlerState::has_sf_dir`]; `false` until the sender
    /// that opens the runner sets it.
    has_sf_dir: bool,
    backpressure: Arc<BackpressureNotifier>,
    ok_completed_upper: Arc<AtomicU64>,
    append_deadline: Duration,
    stop: Arc<AtomicBool>,
    root_abort: LookupAbortHandle,
    traffic_gate: Arc<TrafficGate>,
    shutdown_timeout: Duration,
    thread: Option<thread::JoinHandle<()>>,
}

/// A flush that queued some of its frames and could not queue the rest.
struct AbortedFlush {
    /// The last frame published before the flush, if there was one.
    published_before: Option<u64>,
    /// The error that the flush returned.
    error: crate::Error,
    /// The error of every later publication, which the sender refuses
    /// without queuing any of it: never in doubt, whatever the flush's
    /// error says of the flush.
    refusal: crate::Error,
}

impl AbortedFlush {
    /// A flush that queued its frames from `first_fsn` on and could not
    /// queue the rest, because of `cause`; `sent` tells whether a frame of
    /// it may have been handed to the transport before the sender gave its
    /// frames up ([`SfaProgressView::abandon_from`]). Its error keeps what
    /// the cause carried, and is in doubt exactly when a frame may have been
    /// sent: the server commits a part of a flush by itself when one table
    /// has at least as many rows as its `qwp.max.uncommitted.rows`.
    fn new(first_fsn: u64, cause: crate::Error, sent: bool) -> Self {
        let what_was_sent = if sent {
            "Some of its frames may have been sent: the server commits none of their rows \
             unless one table had at least as many rows as its qwp.max.uncommitted.rows, and \
             then may have committed a part of them by itself, which flushing the buffer again \
             stores twice unless the table has DEDUP keys. The buffer still holds its rows."
        } else {
            "None of its frames reached the server, nothing of it is committed, and the buffer \
             still holds its rows."
        };
        let cause_msg = cause.msg().trim_end_matches('.');
        let msg = format!(
            "Could not flush buffer: the flush stopped part way: {cause_msg}. {what_was_sent} \
             This sender takes no more flushes and still delivers the flushes before this one: \
             once they are confirmed, close it or return it to its pool, and flush the buffer \
             again through a new sender."
        );
        let refusal_msg = format!(
            "Could not flush: this sender takes no more flushes since an earlier flush stopped \
             part way: {cause_msg}. Nothing of this flush was sent. The sender still delivers \
             the flushes before the one that stopped: once they are confirmed, close it or \
             return it to its pool, and flush again through a new sender."
        );
        Self {
            published_before: first_fsn.checked_sub(1),
            refusal: cause
                .clone()
                .reclassified(crate::ErrorCode::FlushAborted, refusal_msg)
                .with_in_doubt(false),
            error: cause
                .reclassified(crate::ErrorCode::FlushAborted, msg)
                .with_in_doubt(sent),
        }
    }
}

/// A confirmed position `fsn` as callers see it: after a flush that failed
/// part way, no higher than the last frame published before it, which
/// callers see as the last one published. A server that commits a part of
/// that flush by itself (at least as many rows of one table as its
/// `qwp.max.uncommitted.rows`) confirms frames of it, which are not
/// reported.
fn confirmed_as_reported(aborted_flush: Option<&AbortedFlush>, fsn: Option<u64>) -> Option<u64> {
    match aborted_flush {
        // `None` orders below every `Some`.
        Some(flush) => fsn.min(flush.published_before),
        None => fsn,
    }
}

/// What a flush publishes through: the runner of a sender in background
/// progress mode, or the store and the connection of a sender in manual
/// progress mode ([`ManualQwpWsPublisher`]).
trait QwpWsFlushPublisher {
    /// The producer of the queue, which tells what room frames need. `None`
    /// once the sender has given it up to close its queue.
    fn producer(&self) -> Option<&SfaProducer>;

    /// Waits until the queue has room for frames with payloads of
    /// `payload_lens` bytes, all at once, as long as a single frame waits
    /// for the room of its own. Queues nothing.
    fn await_room(&mut self, payload_lens: &[usize]) -> crate::Result<()>;

    /// Queues one frame, and returns its number.
    fn publish(&mut self, payload: &[u8]) -> crate::Result<u64>;

    /// [`Self::publish`] for a frame after the first of a flush in frames,
    /// which has had its room. With `sf_dir` the queue may still refuse the
    /// frame while storage work of the network thread is in flight, which
    /// ends by itself: the frame waits for it beyond the append deadline.
    /// In manual progress mode that work runs on the flushing thread, so
    /// none is in flight here and this is `publish`.
    fn publish_later_frame(&mut self, payload: &[u8]) -> crate::Result<u64>;

    /// Leaves a flush that queued its frames from `first_fsn` on and could
    /// not queue the rest, because of `cause`: the sender takes no more
    /// publications. Returns the error of that flush.
    fn abort(&mut self, first_fsn: u64, cause: crate::Error) -> crate::Error;
}

struct SyncQwpWsRunnerCore<T = BlockingQwpWsTransport> {
    send_core: QwpWsSendCore<T>,
    progress: SfaProgressView,
    cold_effects: VecDeque<RunnerColdEffect>,
    backpressure: Arc<BackpressureNotifier>,
    ok_completed_upper: Arc<AtomicU64>,
    lifecycle: PublicationLifecycle,
}

struct SyncQwpWsPendingRunnerCore {
    connected: Option<SyncQwpWsRunnerCore<BlockingQwpWsTransport>>,
    pending_connect: QwpWsPendingConnect,
    progress: SfaProgressView,
    backpressure: Arc<BackpressureNotifier>,
    ok_completed_upper: Arc<AtomicU64>,
    lifecycle: PublicationLifecycle,
}

struct QwpWsPendingConnect {
    host: String,
    port: String,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    managed: Option<ManagedTransportContext>,
    qwp_ws: QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
    reconnect_policy: ReconnectPolicy,
    durable_ack: DurableAckTiers,
    server_max_batch_size: Arc<AtomicUsize>,
    traffic_gate: Arc<TrafficGate>,
    /// Whether the I/O thread enables its symbol-dict catch-up mirror once
    /// connected (memory mode always; file mode iff the side-file opened).
    delta_dict_enabled: bool,
    /// Symbols recovered from the slot's persisted dictionary (file mode), in id
    /// order, used to seed the catch-up mirror when the send core is first built.
    /// Empty in memory mode / on a fresh slot.
    recovered_dict_entries: Vec<u8>,
    recovered_dict_count: u32,
    #[cfg(test)]
    terminal_error_for_test: Option<crate::Error>,
}

#[derive(Debug, Clone, Copy)]
enum RunnerColdEffect {
    Sent { frame: SentFrame, replayed: bool },
    Event(DriverEvent),
    CompletedThrough { fsn: u64, wire_seq: u64 },
}

/// What a test runs on the network thread of a sender in background progress
/// mode each time that thread has stored a confirmation of the server in the
/// queue and not yet written it to the watermark of the slot, which waits for
/// the store lock. It gets the confirmed position that the queue holds.
#[cfg(test)]
pub(crate) type ConfirmationStoredHook = Arc<dyn Fn(Option<u64>) + Send + Sync>;

#[cfg(test)]
thread_local! {
    /// The hook of the senders started on this thread, which their network
    /// threads take over: see [`ConfirmationStoredHookGuard`].
    static CONFIRMATION_STORED_HOOK: std::cell::RefCell<Option<ConfirmationStoredHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Gives the senders started on this thread while it lives a
/// [`ConfirmationStoredHook`], and restores the one before when dropped.
#[cfg(test)]
pub(crate) struct ConfirmationStoredHookGuard(Option<ConfirmationStoredHook>);

#[cfg(test)]
impl ConfirmationStoredHookGuard {
    pub(crate) fn new(hook: ConfirmationStoredHook) -> Self {
        Self(set_confirmation_stored_hook(Some(hook)))
    }
}

#[cfg(test)]
impl Drop for ConfirmationStoredHookGuard {
    fn drop(&mut self) {
        set_confirmation_stored_hook(self.0.take());
    }
}

/// Sets the hook of this thread, and gives the one it replaces.
#[cfg(test)]
fn set_confirmation_stored_hook(
    hook: Option<ConfirmationStoredHook>,
) -> Option<ConfirmationStoredHook> {
    CONFIRMATION_STORED_HOOK.with(|current| current.replace(hook))
}

#[cfg(test)]
fn confirmation_stored_hook() -> Option<ConfirmationStoredHook> {
    CONFIRMATION_STORED_HOOK.with(|current| current.borrow().clone())
}

/// What a test runs on the thread of a flush in frames before the flush
/// cuts each frame after its first, which the flush has published: the test
/// can wait there for what the network thread and the server do with the
/// frames before.
#[cfg(test)]
pub(crate) type LaterFrameHook = Box<dyn FnMut()>;

#[cfg(test)]
thread_local! {
    /// The hook of the flushes on this thread: see [`LaterFrameHookGuard`].
    static LATER_FRAME_HOOK: std::cell::RefCell<Option<LaterFrameHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Gives the flushes on this thread a [`LaterFrameHook`] while it lives.
#[cfg(test)]
pub(crate) struct LaterFrameHookGuard;

#[cfg(test)]
impl LaterFrameHookGuard {
    pub(crate) fn new(hook: LaterFrameHook) -> Self {
        LATER_FRAME_HOOK.with(|current| *current.borrow_mut() = Some(hook));
        Self
    }
}

#[cfg(test)]
impl Drop for LaterFrameHookGuard {
    fn drop(&mut self) {
        LATER_FRAME_HOOK.with(|current| current.borrow_mut().take());
    }
}

#[derive(Debug)]
struct BackpressureNotifier {
    lock: Mutex<()>,
    available: Condvar,
    generation: AtomicU64,
}

#[cfg(test)]
const DEFAULT_APPEND_DEADLINE: Duration = Duration::from_secs(30);
const BACKPRESSURE_PARK: Duration = Duration::from_micros(50);
/// How long a later frame of a flush in frames waits for storage work of
/// the network thread before it looks again: see
/// [`SyncQwpWsRunner::wait_for_storage_work`].
const STORAGE_WORK_POLL: Duration = Duration::from_millis(100);

impl<Q> SyncQwpWsRunner<Q>
where
    Q: PublicationLog + Send + 'static,
{
    #[cfg(test)]
    fn start<T>(driver: QwpWsCoreTestHarness<Q, T>) -> Self
    where
        T: QwpWsCoreTransport + Send + 'static,
    {
        Self::start_driver_with_append_deadline(driver, DEFAULT_APPEND_DEADLINE)
    }

    #[cfg(test)]
    fn start_driver_with_append_deadline<T>(
        driver: QwpWsCoreTestHarness<Q, T>,
        append_deadline: Duration,
    ) -> Self
    where
        T: QwpWsCoreTransport + Send + 'static,
    {
        let (store, send_core) = driver.into_parts();
        Self::try_start_with_append_deadline(
            store,
            send_core,
            append_deadline,
            Arc::new(TrafficGate::default()),
            LookupAbortHandle::new(),
        )
        .expect("spawn QWP/WebSocket runner thread in test")
    }

    #[cfg(test)]
    fn start_with_append_deadline<T>(
        store: QwpWsPublicationStore<Q>,
        send_core: QwpWsSendCore<T>,
        append_deadline: Duration,
        traffic_gate: Arc<TrafficGate>,
    ) -> Self
    where
        T: QwpWsCoreTransport + Send + 'static,
    {
        Self::try_start_with_append_deadline(
            store,
            send_core,
            append_deadline,
            traffic_gate,
            LookupAbortHandle::new(),
        )
        .expect("spawn QWP/WebSocket runner thread in test")
    }

    #[cfg(test)]
    fn start_pending_connect(
        queue: Q,
        pending_connect: QwpWsPendingConnect,
        append_deadline: Duration,
        event_capacity: usize,
        rejection_sink: Option<Arc<crate::ingress::rejection_events::RejectionEventSource>>,
    ) -> Self {
        Self::try_start_pending_connect(
            queue,
            pending_connect,
            append_deadline,
            event_capacity,
            rejection_sink,
            LookupAbortHandle::new(),
        )
        .expect("spawn QWP/WebSocket pending-connect runner thread in test")
    }

    fn try_start_with_append_deadline<T>(
        mut store: QwpWsPublicationStore<Q>,
        send_core: QwpWsSendCore<T>,
        append_deadline: Duration,
        traffic_gate: Arc<TrafficGate>,
        root_abort: LookupAbortHandle,
    ) -> crate::Result<Self>
    where
        T: QwpWsCoreTransport + Send + 'static,
    {
        let lifecycle = store.lifecycle();
        let progress = store.progress_view();
        let producer = store.take_producer();
        let sender_errors_pending = store.sender_errors_pending();
        let shared = Arc::new(Mutex::new(store));
        let backpressure = Arc::new(BackpressureNotifier::new());
        let ok_completed_upper = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_shared = Arc::clone(&shared);
        let thread_backpressure = Arc::clone(&backpressure);
        let thread_ok_completed_upper = Arc::clone(&ok_completed_upper);
        let thread_stop = Arc::clone(&stop);
        let thread_root_abort = root_abort.clone();
        let thread_lifecycle = lifecycle.clone();
        #[cfg(test)]
        let thread_confirmation_stored_hook = confirmation_stored_hook();
        let thread = thread::Builder::new()
            .name("questdb-qwp-ws-io".to_owned())
            .spawn(move || {
                #[cfg(test)]
                set_confirmation_stored_hook(thread_confirmation_stored_hook);
                let mut core = SyncQwpWsRunnerCore {
                    send_core,
                    progress,
                    cold_effects: VecDeque::new(),
                    backpressure: thread_backpressure,
                    ok_completed_upper: thread_ok_completed_upper,
                    lifecycle: thread_lifecycle,
                };
                while !thread_stop.load(Ordering::Acquire) && !thread_root_abort.is_aborted() {
                    match core.drive_step(&thread_shared, &thread_stop, &thread_root_abort) {
                        RunnerStep::Idle => thread::sleep(Duration::from_micros(50)),
                        RunnerStep::Continue => {}
                        RunnerStep::Stop => break,
                    };
                }
            })
            .map_err(|err| {
                error::fmt!(
                    SocketError,
                    "could not spawn QWP/WebSocket background writer thread: {err}"
                )
            })?;

        Ok(Self {
            shared,
            sender_errors_pending,
            producer,
            lifecycle,
            aborted_flush: None,
            has_sf_dir: false,
            backpressure,
            ok_completed_upper,
            append_deadline,
            stop,
            root_abort,
            traffic_gate,
            shutdown_timeout: QWP_WS_RUNNER_SHUTDOWN_TIMEOUT,
            thread: Some(thread),
        })
    }

    fn try_start_pending_connect(
        queue: Q,
        pending_connect: QwpWsPendingConnect,
        append_deadline: Duration,
        event_capacity: usize,
        rejection_sink: Option<Arc<crate::ingress::rejection_events::RejectionEventSource>>,
        root_abort: LookupAbortHandle,
    ) -> crate::Result<Self> {
        let mut store = QwpWsPublicationStore::new(queue, event_capacity);
        store.set_rejection_sink(rejection_sink);
        let lifecycle = store.lifecycle();
        let progress = store.progress_view();
        let producer = store.take_producer();
        let sender_errors_pending = store.sender_errors_pending();
        let shared = Arc::new(Mutex::new(store));
        let backpressure = Arc::new(BackpressureNotifier::new());
        let ok_completed_upper = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let traffic_gate = Arc::clone(&pending_connect.traffic_gate);
        let thread_shared = Arc::clone(&shared);
        let thread_backpressure = Arc::clone(&backpressure);
        let thread_ok_completed_upper = Arc::clone(&ok_completed_upper);
        let thread_stop = Arc::clone(&stop);
        let thread_root_abort = root_abort.clone();
        let thread_lifecycle = lifecycle.clone();
        #[cfg(test)]
        let thread_confirmation_stored_hook = confirmation_stored_hook();
        let thread = thread::Builder::new()
            .name("questdb-qwp-ws-io".to_owned())
            .spawn(move || {
                #[cfg(test)]
                set_confirmation_stored_hook(thread_confirmation_stored_hook);
                let mut core = SyncQwpWsPendingRunnerCore {
                    connected: None,
                    pending_connect,
                    progress,
                    backpressure: thread_backpressure,
                    ok_completed_upper: thread_ok_completed_upper,
                    lifecycle: thread_lifecycle,
                };
                while !thread_stop.load(Ordering::Acquire) && !thread_root_abort.is_aborted() {
                    match core.drive_step(&thread_shared, &thread_stop, &thread_root_abort) {
                        RunnerStep::Idle => thread::sleep(Duration::from_micros(50)),
                        RunnerStep::Continue => {}
                        RunnerStep::Stop => break,
                    };
                }
            })
            .map_err(|err| {
                error::fmt!(
                    SocketError,
                    "could not spawn QWP/WebSocket background writer thread: {err}"
                )
            })?;

        Ok(Self {
            shared,
            sender_errors_pending,
            producer,
            lifecycle,
            aborted_flush: None,
            has_sf_dir: false,
            backpressure,
            ok_completed_upper,
            append_deadline,
            stop,
            root_abort,
            traffic_gate,
            shutdown_timeout: QWP_WS_RUNNER_SHUTDOWN_TIMEOUT,
            thread: Some(thread),
        })
    }

    /// Trips the runner's permanent root abort handle so any blocked managed
    /// lookup, dial, TLS handshake, HTTP upgrade, or backoff sleep wakes promptly.
    pub(crate) fn abort_connects(&self) {
        self.root_abort.abort();
    }

    fn publish_replay_payload(&mut self, payload: &[u8]) -> crate::Result<u64> {
        self.publish_frame(payload, false)
    }

    /// [`Self::publish_replay_payload`], or, with `later_frame`, the
    /// publication of a frame after the first of a flush in frames: see
    /// [`QwpWsFlushPublisher::publish_later_frame`].
    fn publish_frame(&mut self, payload: &[u8], later_frame: bool) -> crate::Result<u64> {
        self.check_publication_open()?;
        if let Some(producer) = self.producer.as_mut()
            && let Some(receipt) = producer
                .try_submit_active(payload)
                .map_err(DriverError::from)
                .map_err(driver_error_to_error_without_state)?
        {
            return Ok(receipt.fsn);
        }
        // Start the wait budget before rotation or backpressure, not on every
        // successful append to an already allocated segment.
        let deadline = Instant::now().checked_add(self.append_deadline);
        loop {
            let backpressure_generation = self.backpressure.generation();
            self.check_publication_open()?;
            if let Some(producer) = self.producer.as_mut() {
                match producer.try_submit(payload) {
                    Ok(receipt) => return Ok(receipt.fsn),
                    Err(err) => {
                        let err: DriverError = err.into();
                        let backpressure = driver_error_backpressure_queue(&err);
                        if backpressure.is_some() {
                            if !self.wait_after_refusal(
                                backpressure,
                                backpressure_generation,
                                deadline,
                                later_frame,
                            )? {
                                return Err(submit_timeout_error(
                                    backpressure,
                                    self.reconnect_failure().as_ref(),
                                ));
                            }
                            continue;
                        }
                        return Err(driver_error_to_error_without_state(err));
                    }
                }
            }

            let submit_result = {
                let mut store = self.lock_shared()?;
                check_store_error(&store)?;
                store.try_submit(payload)
            };
            match submit_result {
                Ok(receipt) => return Ok(receipt.fsn),
                Err(err) if driver_error_is_backpressure(&err) => {
                    let backpressure = driver_error_backpressure_queue(&err);
                    if !self.wait_after_refusal(
                        backpressure,
                        backpressure_generation,
                        deadline,
                        later_frame,
                    )? {
                        return Err(submit_timeout_error(
                            backpressure,
                            self.reconnect_failure().as_ref(),
                        ));
                    }
                }
                Err(err) => return Err(driver_error_to_error_without_state(err)),
            }
        }
    }

    /// Waits after the queue refused a frame for `backpressure`, and returns
    /// whether to try the frame again: whether the back-pressure changed
    /// after `generation` before `deadline`.
    ///
    /// A `later_frame` of a flush in frames that storage work of the network
    /// thread keeps out (`StorageSpareNotReady`) waits for that work without
    /// the deadline: it returns `true` after each wait, with or without a
    /// change, and fails once that thread has stopped. See
    /// [`Self::wait_for_storage_work`].
    fn wait_after_refusal(
        &self,
        backpressure: Option<super::qwp_ws_queue::QueueError>,
        generation: u64,
        deadline: Option<Instant>,
        later_frame: bool,
    ) -> crate::Result<bool> {
        use super::qwp_ws_queue::QueueError;
        if later_frame && matches!(backpressure, Some(QueueError::StorageSpareNotReady { .. })) {
            self.wait_for_storage_work(generation)?;
            return Ok(true);
        }
        Ok(self.wait_for_publication_capacity(generation, deadline))
    }

    /// Waits up to [`STORAGE_WORK_POLL`] for the back-pressure to change
    /// after `generation`, for a frame that storage work of the network
    /// thread in flight keeps out of the queue: a spare segment that it
    /// makes, the manifest write of a trim, or a periodic sync. That work
    /// ends by itself, so the caller tries the frame again either way, with
    /// no deadline.
    ///
    /// Fails once the network thread has ended: a thread that panicked
    /// leaves the sender open and its storage work marked as in flight, and
    /// notifies nobody.
    fn wait_for_storage_work(&self, generation: u64) -> crate::Result<()> {
        // A slice that ends without a change is tried again too: a storage
        // step can clear its flag without a task that notifies, as a trim
        // whose manifest write failed does.
        let slice_end = Instant::now() + STORAGE_WORK_POLL;
        if !self.wait_for_publication_capacity(generation, Some(slice_end))
            && self
                .thread
                .as_ref()
                .is_none_or(thread::JoinHandle::is_finished)
        {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket Store-and-Forward append failed: the network thread of the \
                 sender has stopped"
            ));
        }
        Ok(())
    }

    /// Waits until the queue has room for frames with payloads of
    /// `payload_lens` bytes, all at once: see [`SfaProducer::has_room_for`].
    /// Returns at once when it has.
    ///
    /// The room comes when the server confirms frames that the queue holds
    /// and the runner frees their segments. The wait is the one of a single
    /// frame in [`Self::publish_replay_payload`]: it ends at the append
    /// deadline with the same error, and at once when the sender stops
    /// taking publications. It queues nothing, so a flush that gives up here
    /// has published nothing.
    fn wait_for_room(&self, producer: &SfaProducer, payload_lens: &[usize]) -> crate::Result<()> {
        if producer.has_room_for(payload_lens) {
            return Ok(());
        }
        let deadline = Instant::now().checked_add(self.append_deadline);
        loop {
            let backpressure_generation = self.backpressure.generation();
            self.check_publication_open()?;
            if producer.has_room_for(payload_lens) {
                return Ok(());
            }
            if !self.wait_for_publication_capacity(backpressure_generation, deadline) {
                return Err(submit_timeout_error(
                    Some(producer.no_room_error()),
                    self.reconnect_failure().as_ref(),
                ));
            }
        }
    }

    fn check_publication_open(&self) -> crate::Result<()> {
        match self.lifecycle.load() {
            PublicationState::Open => Ok(()),
            PublicationState::Closing => Err(match &self.aborted_flush {
                Some(flush) => flush.refusal.clone(),
                None => driver_error_to_error_without_state(DriverError::Closing),
            }),
            PublicationState::Terminal => {
                let store = self.lock_shared()?;
                Err(driver_error_to_error_from_store(
                    &store,
                    DriverError::Terminal,
                ))
            }
        }
    }

    /// Leaves a flush that queued its frames from `first_fsn` on and could
    /// not queue the rest, because of `cause`. Returns the error of that
    /// flush.
    ///
    /// The queued frames hold rows that only a later frame could commit, so
    /// nothing may be published after them: the sender takes no more
    /// publications, and each one fails with the code of the flush, not in
    /// doubt, as nothing of it is queued ([`AbortedFlush::refusal`]). The network
    /// thread sends none of the frames of this flush from now on, on this
    /// connection or after a reconnect ([`SfaProgressView::abandon_from`]),
    /// and goes on sending the frames before it and reading the server's
    /// answers, so the flushes before this one are still delivered. The
    /// server holds the rows of the frames of this flush that were sent for
    /// a frame that commits them, and drops them when the connection ends,
    /// unless it commits a part by itself (`qwp.max.uncommitted.rows`): the
    /// error is in doubt when a frame may have been sent. The server's
    /// answers about those frames are reported as sender errors and change
    /// nothing else. So callers are told that the sender has published what
    /// it had before this flush, and wait for nothing more: see
    /// [`Self::published_fsn`] and [`Self::drain_to_deadline`].
    ///
    /// A sender that has stopped for a reason of its own goes on reporting
    /// that reason, here and at every later call: a rejection of a frame of
    /// this flush that the network thread read before the frames were given
    /// up is such a reason. The store lock orders the two: the network thread
    /// holds it while it reads an answer. The flush fails with that reason,
    /// which is in doubt as the flush's own error would be: when a frame of
    /// the flush may have been sent.
    fn abort_flush(&mut self, first_fsn: u64, cause: crate::Error) -> crate::Error {
        // Abandoning reads nothing that a panic of the network thread can
        // have left half done, so a poisoned lock does not stop it.
        let sent = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .progress_view()
            .abandon_from(first_fsn);
        let mut flush = AbortedFlush::new(first_fsn, cause, sent);
        if let Err(err) = self.check_publication_open() {
            let in_doubt = err.in_doubt() || sent;
            flush.error = err.with_in_doubt(in_doubt);
        }
        let error = flush.error.clone();
        self.aborted_flush = Some(flush);
        self.lifecycle.begin_close();
        error
    }

    fn check_error(&self) -> crate::Result<()> {
        if let Some(producer) = self.producer.as_ref() {
            producer
                .check_durability()
                .map_err(DriverError::from)
                .map_err(driver_error_to_error_without_state)?;
        } else {
            let store = self.lock_shared()?;
            check_store_error(&store)?;
        }
        if self.lifecycle.is_terminal() {
            let store = self.lock_shared()?;
            return Err(driver_error_to_error_from_store(
                &store,
                DriverError::Terminal,
            ));
        }
        Ok(())
    }

    /// Why the runner's latest attempt to (re)connect failed, while it has no
    /// connection.
    fn reconnect_failure(&self) -> Option<crate::Error> {
        self.lock_shared()
            .ok()
            .and_then(|store| store.reconnect_failure().cloned())
    }

    /// The last frame published, or the last one before the flush that
    /// failed part way, if one did: see [`Self::abort_flush`]. The queue
    /// keeps its own position, which the network thread sends up to.
    fn published_fsn(&self) -> crate::Result<Option<u64>> {
        self.check_error()?;
        if let Some(flush) = &self.aborted_flush {
            return Ok(flush.published_before);
        }
        if let Some(producer) = self.producer.as_ref() {
            return Ok(producer.published_fsn());
        }

        let store = self.lock_shared()?;
        check_store_error(&store)?;
        Ok(store.published_fsn())
    }

    /// The confirmed position, after a flush that failed part way no higher
    /// than [`Self::published_fsn`]: see [`confirmed_as_reported`].
    fn acked_fsn(&self) -> crate::Result<Option<u64>> {
        self.check_error()?;
        Ok(confirmed_as_reported(
            self.aborted_flush.as_ref(),
            self.queue_completed_fsn()?,
        ))
    }

    /// The position that the queue has confirmed, frames of a flush that
    /// failed part way included.
    fn queue_completed_fsn(&self) -> crate::Result<Option<u64>> {
        if let Some(producer) = self.producer.as_ref() {
            return Ok(producer.completed_fsn());
        }
        let store = self.lock_shared()?;
        check_store_error(&store)?;
        Ok(store.completed_fsn())
    }

    fn ok_fsn(&self) -> crate::Result<Option<u64>> {
        self.check_error()?;
        let completed_upper = if let Some(producer) = self.producer.as_ref() {
            producer
                .completed_fsn()
                .map_or(0, |fsn| fsn.saturating_add(1))
        } else {
            let store = self.lock_shared()?;
            check_store_error(&store)?;
            store.completed_fsn().map_or(0, |fsn| fsn.saturating_add(1))
        };
        let upper = self
            .ok_completed_upper
            .load(Ordering::Acquire)
            .max(completed_upper);
        Ok(confirmed_as_reported(
            self.aborted_flush.as_ref(),
            upper.checked_sub(1),
        ))
    }

    fn poll_sender_error(&self) -> crate::Result<Option<QwpWsSenderError>> {
        if !self.sender_errors_pending.load(Ordering::Acquire) && !self.shared.is_poisoned() {
            return Ok(None);
        }
        let mut store = self.lock_shared()?;
        Ok(store.poll_sender_error())
    }

    fn poll_sender_error_notification(&self) -> crate::Result<Option<QwpWsSenderError>> {
        if !self.sender_errors_pending.load(Ordering::Acquire) && !self.shared.is_poisoned() {
            return Ok(None);
        }
        let mut store = self.lock_shared()?;
        Ok(store.poll_sender_error_notification())
    }

    fn terminal_sender_error(&self) -> crate::Result<Option<QwpWsSenderError>> {
        let store = self.lock_shared()?;
        Ok(store.terminal_sender_error().cloned())
    }

    fn lifecycle_is_terminal(&self) -> bool {
        self.lifecycle.is_terminal()
    }

    /// Whether a flush failed part way: see [`Self::abort_flush`].
    fn has_aborted_flush(&self) -> bool {
        self.aborted_flush.is_some()
    }

    fn sender_errors_dropped_total(&self) -> crate::Result<u64> {
        let store = self.lock_shared()?;
        Ok(store.sender_errors_dropped_total())
    }

    fn counters(&self) -> crate::Result<QwpWsCounters> {
        let store = self.lock_shared()?;
        Ok(store.counters())
    }

    fn close_drain(&mut self, timeout: Duration) -> crate::Result<()> {
        self.begin_close();
        self.producer.take();
        if timeout.is_zero() {
            return Ok(());
        }
        self.drain_to_deadline(Instant::now().checked_add(timeout))
    }

    /// Stop accepting new publications and wake the background runner so it
    /// flushes whatever is already queued. Non-blocking and idempotent; pairs
    /// with [`Self::drain_to_deadline`]. The unified sender pool calls this on
    /// every connection being retired *before* waiting on any of them, so a
    /// multi-connection close drains in parallel rather than serially.
    fn begin_close(&self) {
        self.lifecycle.begin_close();
        self.backpressure.notify_all();
    }

    /// Block until every published frame has resolved its receipt, then close
    /// the queue; give up with a `SocketError` once `deadline` passes (an
    /// already-elapsed deadline fails fast, which is what bounds a batched pool
    /// close). While reconnecting keeps failing, that error names the latest
    /// failure, as the manual close drain's does. `deadline == None` waits
    /// indefinitely. Assumes [`Self::begin_close`] has already run.
    ///
    /// After a flush that failed part way ([`Self::abort_flush`]) the wait
    /// is for the frames before that flush: its own frames are never
    /// confirmed, and go with the queue: see
    /// [`Self::close_after_aborted_flush`]. The server's answers about its
    /// own frames do not stop the sender: see [`Self::abort_flush`].
    fn drain_to_deadline(&mut self, deadline: Option<Instant>) -> crate::Result<()> {
        // No publication can pass the Closing lifecycle latch. Release the
        // detached producer's active-segment mapping before queue.close()
        // starts the ordered unlink protocol.
        self.producer.take();
        loop {
            let backpressure_generation = self.backpressure.generation();
            {
                let mut store = self.lock_shared()?;
                // A periodic-checkpoint failure is recoverable: the runner
                // keeps retrying it, and close_queue() performs its own
                // covering sync before tearing down an undrained queue. Do
                // not let the public durability latch prevent close from
                // reaching either recovery path.
                check_store_terminal_error(&store)?;
                // The frames of a flush that failed part way are never
                // confirmed: the wait ends at the frame before them.
                let drained = match &self.aborted_flush {
                    Some(flush) => store.completed_fsn() >= flush.published_before,
                    None => store.all_published_receipts_resolved(),
                };
                if drained {
                    // Storage maintenance performs file work off the
                    // publication-store lock. A task may own segment mappings,
                    // create a hot-spare file, or unlink a retired segment, so
                    // wait for the entire task (including deferred cleanup) to
                    // retire before close tears down the slot.
                    if !store
                        .storage_maintenance_in_flight()
                        .map_err(driver_error_to_error_without_state)?
                    {
                        if self.aborted_flush.is_some() {
                            drop(store);
                            return self.close_after_aborted_flush(deadline);
                        }
                        store
                            .close_queue()
                            .map_err(driver_error_to_error_without_state)?;
                        return Ok(());
                    }
                }
            }

            if !self.wait_for_publication_capacity(backpressure_generation, deadline) {
                let unconfirmed =
                    unconfirmed_at_close(&*self.lock_shared()?, self.aborted_flush.as_ref());
                return Err(close_drain_timeout_error(
                    unconfirmed,
                    self.reconnect_failure().as_ref(),
                    self.has_sf_dir,
                ));
            }
        }
    }

    /// Closes the queue after a flush that failed part way, once the frames
    /// before it are confirmed. The network thread is stopped first: that
    /// ends the connection, so the server drops the rows that it holds of
    /// the flush, and the thread can neither send from the slot nor store a
    /// confirmation any more. The queue then closes as fully drained: it
    /// writes the confirmed position, which may be ahead of the watermark
    /// that the thread wrote, gives up the frames of the flush, and removes
    /// the files of the slot, the symbol file too. The slot is given up only
    /// then. If the thread is not gone by `deadline`, or within the bound of
    /// [`Drop`] when that comes first, nothing is closed: the drop of the
    /// sender waits for the thread again.
    ///
    /// A terminal error that the thread records once the drain found those
    /// frames confirmed does not stop the close, which does not look at it:
    /// the server's answers about the frames of the flush stop nothing (see
    /// [`Self::abort_flush`]), so it can only be of the end of the
    /// connection, which changes nothing that the flush's error says.
    fn close_after_aborted_flush(&mut self, deadline: Option<Instant>) -> crate::Result<()> {
        let wait = deadline.map_or(self.shutdown_timeout, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(self.shutdown_timeout)
        });
        if !self.stop_network_thread(wait)? {
            return Err(if wait < self.shutdown_timeout {
                close_drain_timeout_after_aborted_flush_error(self.has_sf_dir)
            } else {
                error::fmt!(
                    SocketError,
                    "QWP/WebSocket runner did not stop within {:?}",
                    self.shutdown_timeout
                )
            });
        }
        let mut store = self.lock_shared()?;
        // The thread finishes a storage task within one step, so none is in
        // flight once it is gone.
        if store
            .storage_maintenance_in_flight()
            .map_err(driver_error_to_error_without_state)?
        {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket runner stopped with storage maintenance in flight"
            ));
        }
        store
            .close_queue_abandoning_unresolved()
            .map_err(driver_error_to_error_without_state)
    }

    /// Stops the network thread and waits up to `wait` until it is gone.
    /// Whether it is gone.
    fn stop_network_thread(&mut self, wait: Duration) -> crate::Result<bool> {
        self.stop.store(true, Ordering::Release);
        self.root_abort.abort();
        if let Err(err) = self.traffic_gate.shutdown() {
            log::warn!("could not shut down QWP/WebSocket runner traffic: {err}");
        }
        let Some(thread) = self.thread.as_ref() else {
            return Ok(true);
        };
        if !wait_for_runner_exit(thread, wait) {
            return Ok(false);
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket runner thread panicked"
            ));
        }
        Ok(true)
    }

    fn lock_shared(&self) -> crate::Result<std::sync::MutexGuard<'_, QwpWsPublicationStore<Q>>> {
        self.shared
            .lock()
            .map_err(|_| error::fmt!(SocketError, "QWP/WebSocket runner state lock is poisoned"))
    }

    /// Whether the queue has room for a deferred frame AND the frame that will
    /// commit it, or `None` when the runner has no producer and cannot read the
    /// queue without blocking on the driver.
    fn has_deferred_commit_headroom(&self) -> Option<bool> {
        if let Some(producer) = self.producer.as_ref() {
            return Some(producer.has_deferred_commit_headroom());
        }
        // Only reached once `take_producer` has run (close drain), so this is
        // not the publishing path. try_lock, not lock: the answer only informs
        // a defer/commit choice and both answers are safe, so blocking the
        // foreground on the driver thread to learn it is the worse trade.
        let store = self.shared.try_lock().ok()?;
        Some(store.progress_view().has_deferred_commit_headroom())
    }

    fn wait_for_publication_capacity(&self, generation: u64, deadline: Option<Instant>) -> bool {
        self.backpressure.wait_for_change(generation, deadline)
    }
}

impl BackpressureNotifier {
    fn new() -> Self {
        Self {
            lock: Mutex::new(()),
            available: Condvar::new(),
            generation: AtomicU64::new(0),
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn notify_all(&self) {
        let _guard = self.lock();
        self.generation.fetch_add(1, Ordering::Release);
        self.available.notify_all();
    }

    fn wait_for_change(&self, generation: u64, deadline: Option<Instant>) -> bool {
        let mut guard = self.lock();
        while self.generation.load(Ordering::Acquire) == generation {
            let Some(deadline) = deadline else {
                guard = match self.available.wait(guard) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                continue;
            };
            if backpressure_deadline_expired(Some(deadline)) {
                return false;
            }
            let wait_for = deadline.saturating_duration_since(Instant::now());
            if wait_for.is_zero() {
                return false;
            }
            guard = match self.available.wait_timeout(guard, wait_for) {
                Ok((guard, _)) => guard,
                Err(poisoned) => {
                    let (guard, _) = poisoned.into_inner();
                    guard
                }
            };
        }
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        match self.lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn update_atomic_max(cell: &AtomicU64, value: u64) {
    let mut current = cell.load(Ordering::Acquire);
    while value > current {
        match cell.compare_exchange_weak(current, value, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

impl QwpWsPendingConnect {
    #[allow(clippy::too_many_arguments)]
    fn new(
        host: &str,
        port: &str,
        use_tls: bool,
        tls_settings: Option<TlsSettings>,
        qwp_ws: &QwpWsConfig,
        auth_header: Option<Zeroizing<String>>,
        durable_ack: DurableAckTiers,
        server_max_batch_size: Arc<AtomicUsize>,
        traffic_gate: Arc<TrafficGate>,
        delta_dict_enabled: bool,
        recovered_dict_entries: Vec<u8>,
        recovered_dict_count: u32,
    ) -> Self {
        Self {
            host: host.to_string(),
            port: port.to_string(),
            use_tls,
            tls_settings,
            managed: None,
            qwp_ws: qwp_ws.clone(),
            auth_header,
            reconnect_policy: ReconnectPolicy::bounded(
                *qwp_ws.reconnect_max_duration,
                *qwp_ws.reconnect_initial_backoff,
                *qwp_ws.reconnect_max_backoff,
            ),
            durable_ack,
            server_max_batch_size,
            traffic_gate,
            delta_dict_enabled,
            recovered_dict_entries,
            recovered_dict_count,
            #[cfg(test)]
            terminal_error_for_test: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_managed(
        managed: ManagedTransportContext,
        qwp_ws: &QwpWsConfig,
        auth_header: Option<Zeroizing<String>>,
        durable_ack: DurableAckTiers,
        server_max_batch_size: Arc<AtomicUsize>,
        traffic_gate: Arc<TrafficGate>,
        delta_dict_enabled: bool,
        recovered_dict_entries: Vec<u8>,
        recovered_dict_count: u32,
    ) -> Self {
        Self {
            host: String::new(),
            port: String::new(),
            use_tls: true,
            tls_settings: None,
            managed: Some(managed),
            qwp_ws: qwp_ws.clone(),
            auth_header,
            reconnect_policy: ReconnectPolicy::bounded(
                *qwp_ws.reconnect_max_duration,
                *qwp_ws.reconnect_initial_backoff,
                *qwp_ws.reconnect_max_backoff,
            ),
            durable_ack,
            server_max_batch_size,
            traffic_gate,
            delta_dict_enabled,
            recovered_dict_entries,
            recovered_dict_count,
            #[cfg(test)]
            terminal_error_for_test: None,
        }
    }

    /// `on_failure` sees each failed attempt that will be retried.
    fn connect_with_retry(
        &mut self,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        on_failure: &dyn Fn(&crate::Error),
    ) -> Result<Option<BlockingQwpWsTransport>, crate::Error> {
        #[cfg(test)]
        if let Some(err) = &self.terminal_error_for_test {
            return Err(err.clone());
        }
        let started = Instant::now();
        let zero_retry_budget = self.reconnect_policy.max_duration().is_zero();
        let deadline = (!zero_retry_budget)
            .then(|| started.checked_add(self.reconnect_policy.max_duration()))
            .flatten();
        if self.managed.is_some() {
            let mut backoff = self.reconnect_policy.initial_backoff();
            let mut attempts = 0usize;
            let mut last_error = None;
            while !stop.load(Ordering::Acquire) && !root_abort.is_aborted() {
                let outer_budget = if zero_retry_budget {
                    if attempts > 0 {
                        break;
                    }
                    None
                } else {
                    match deadline {
                        Some(deadline) => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                break;
                            }
                            Some(remaining)
                        }
                        None => None,
                    }
                };
                attempts += 1;
                let round_result = {
                    let Some(managed) = self.managed.as_mut() else {
                        return Err(error::fmt!(
                            ConfigError,
                            "managed discovery context missing on pending connect"
                        ));
                    };
                    connect_managed_write_round(
                        &managed.client,
                        &managed.fencer,
                        &managed.roots,
                        managed.attach_delay,
                        &managed.attempt_abort_slot,
                        &mut managed.addr_offset,
                        QwpWsConnectKind::ForegroundBounded,
                        &self.qwp_ws,
                        self.auth_header.as_deref().map(String::as_str),
                        self.qwp_ws.conn_events.as_deref(),
                        Some(&self.traffic_gate),
                        root_abort,
                        outer_budget,
                    )
                };
                match round_result {
                    Ok(connected) => {
                        let Some(managed) = self.managed.take() else {
                            return Err(error::fmt!(
                                ConfigError,
                                "managed discovery context missing after connect"
                            ));
                        };
                        return Ok(Some(BlockingQwpWsTransport::from_connected_managed(
                            managed,
                            QwpWsConnectKind::Foreground,
                            self.qwp_ws.clone(),
                            self.auth_header.clone(),
                            Arc::clone(&self.server_max_batch_size),
                            Some(Arc::clone(&self.traffic_gate)),
                            connected,
                        )));
                    }
                    Err(err) if reconnect_error_is_terminal(&err) => return Err(err),
                    Err(err) => {
                        let sleep_for = reconnect_sleep_duration(
                            false,
                            self.reconnect_policy.initial_backoff(),
                            backoff,
                        );
                        let budget_expired = zero_retry_budget
                            || deadline.is_some_and(|dl| {
                                dl.saturating_duration_since(Instant::now()) <= sleep_for
                            });
                        let selected = select_managed_write_retryable_error(
                            last_error.take(),
                            err,
                            budget_expired,
                        );
                        on_failure(&selected);
                        last_error = Some(selected);
                        if budget_expired {
                            break;
                        }
                        if !sleep_before_runner_reconnect(deadline, sleep_for, stop, root_abort) {
                            break;
                        }
                        backoff = double_duration(backoff).min(self.reconnect_policy.max_backoff());
                    }
                }
            }
            return if stop.load(Ordering::Acquire) || root_abort.is_aborted() {
                Ok(None)
            } else {
                Err(retry_budget_exhausted_error(
                    "QWP/WebSocket async initial connect",
                    attempts,
                    started,
                    last_error,
                ))
            };
        }

        let endpoints = qwp_ws_configured_endpoints(&self.host, &self.port, &self.qwp_ws);
        let mut tracker = QwpWsHostHealthTracker::new(endpoints.len());
        let mut previous_idx = None;
        let mut backoff = self.reconnect_policy.initial_backoff();
        let mut attempts = 0usize;
        let mut last_error = None;

        while !stop.load(Ordering::Acquire)
            && !root_abort.is_aborted()
            && if zero_retry_budget {
                attempts == 0
            } else {
                deadline.is_none_or(|deadline| Instant::now() < deadline)
            }
        {
            attempts += 1;
            match connect_qwp_ws_endpoint_round(
                &endpoints,
                &mut tracker,
                &mut previous_idx,
                None,
                self.use_tls,
                self.tls_settings.clone(),
                // Runner-owned: the 30s shutdown wait races this dial, so an
                // unset connect_timeout must not fall back to the OS deadline.
                QwpWsConnectKind::ForegroundBounded,
                &self.qwp_ws,
                self.auth_header.as_deref().map(String::as_str),
                self.qwp_ws.conn_events.as_deref(),
                Some(&self.traffic_gate),
            ) {
                Ok(connected) => {
                    return Ok(Some(BlockingQwpWsTransport::from_connected(
                        Arc::clone(&endpoints),
                        tracker,
                        self.use_tls,
                        self.tls_settings.clone(),
                        QwpWsConnectKind::Foreground,
                        self.qwp_ws.clone(),
                        self.auth_header.clone(),
                        Arc::clone(&self.server_max_batch_size),
                        Some(Arc::clone(&self.traffic_gate)),
                        connected,
                    )));
                }
                Err(err) if reconnect_error_is_terminal(&err) => return Err(err),
                Err(err) => {
                    on_failure(&err);
                    let role_reject = is_qwp_ws_role_reject_error(&err);
                    last_error = Some(err);
                    if zero_retry_budget {
                        break;
                    }
                    let sleep_for = reconnect_sleep_duration(
                        role_reject,
                        self.reconnect_policy.initial_backoff(),
                        backoff,
                    );
                    if !sleep_before_runner_reconnect(deadline, sleep_for, stop, root_abort) {
                        break;
                    }
                    backoff = if role_reject {
                        self.reconnect_policy.initial_backoff()
                    } else {
                        double_duration(backoff).min(self.reconnect_policy.max_backoff())
                    };
                }
            }
        }

        if stop.load(Ordering::Acquire) || root_abort.is_aborted() {
            Ok(None)
        } else {
            Err(retry_budget_exhausted_error(
                "QWP/WebSocket async initial connect",
                attempts,
                started,
                last_error,
            ))
        }
    }
}

impl SyncQwpWsPendingRunnerCore {
    fn drive_step<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        if let Some(connected) = self.connected.as_mut() {
            return connected.drive_step(shared, stop, root_abort);
        }

        // An ACK wait that times out before the first connection reports why
        // connecting keeps failing, exactly as after a later drop. Wake the
        // ACK waiters as after a later drop's failed attempt: see
        // `SyncQwpWsRunnerCore::record_reconnect_failure`.
        let record_failure = |err: &crate::Error| {
            if let Ok(mut store) = shared.lock() {
                store.record_reconnect_failure(err);
            }
            self.backpressure.notify_all();
        };
        match self
            .pending_connect
            .connect_with_retry(stop, root_abort, &record_failure)
        {
            Ok(Some(transport)) => {
                if let Ok(mut store) = shared.lock() {
                    store.clear_reconnect_failure();
                }
                let mut send_core = QwpWsSendCore::new_with_durable_ack_and_rejection_limit(
                    transport,
                    self.pending_connect.reconnect_policy,
                    self.pending_connect.durable_ack,
                    *self.pending_connect.qwp_ws.max_frame_rejections,
                    *self.pending_connect.qwp_ws.poison_min_escalation_window,
                );
                // Enable the symbol-dict catch-up mirror on the same condition the
                // foreground delta-encodes (memory mode always; file mode iff the
                // side-file opened), seeding it from any recovered dictionary so
                // the mirror's count matches the producer's baseline. The two must
                // stay in lockstep.
                if self.pending_connect.delta_dict_enabled {
                    // Take the recovered entries so the buffer is freed after
                    // seeding the mirror rather than living dead in
                    // `pending_connect` (a permanent runner field) for the
                    // connection's life.
                    let recovered =
                        std::mem::take(&mut self.pending_connect.recovered_dict_entries);
                    send_core.enable_delta_dict_owned(
                        recovered,
                        self.pending_connect.recovered_dict_count,
                    );
                }
                self.connected = Some(SyncQwpWsRunnerCore {
                    send_core,
                    progress: self.progress.clone(),
                    cold_effects: VecDeque::new(),
                    backpressure: Arc::clone(&self.backpressure),
                    ok_completed_upper: Arc::clone(&self.ok_completed_upper),
                    lifecycle: self.lifecycle.clone(),
                });
                RunnerStep::Continue
            }
            Ok(None) => RunnerStep::Stop,
            Err(err) => {
                if !reconnect_error_is_terminal(&err) {
                    let sleep_for = self.pending_connect.reconnect_policy.initial_backoff();
                    if !sleep_before_runner_reconnect(None, sleep_for, stop, root_abort) {
                        return RunnerStep::Stop;
                    }
                    return RunnerStep::Continue;
                }
                let mut store = match shared.lock() {
                    Ok(store) => store,
                    Err(_) => {
                        self.lifecycle.terminalize();
                        self.backpressure.notify_all();
                        return RunnerStep::Stop;
                    }
                };
                store.mark_terminal(Some(err));
                self.backpressure.notify_all();
                RunnerStep::Stop
            }
        }
    }
}

impl<T> SyncQwpWsRunnerCore<T>
where
    T: QwpWsCoreTransport,
{
    fn drive_step<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        if stop.load(Ordering::Acquire) || root_abort.is_aborted() {
            return RunnerStep::Stop;
        }

        if self.lifecycle.is_terminal() {
            return RunnerStep::Stop;
        }

        if self.flush_cold_effects(shared) == RunnerStep::Stop {
            return RunnerStep::Stop;
        }

        if self.send_core.has_pending_reconnect() {
            return self.finish_pending_reconnect(shared, stop, root_abort, Duration::ZERO, None);
        }

        // Re-register the whole symbol dictionary via a catch-up frame before the
        // first replay frame, when a reconnect armed it (delta mode). The manual
        // send path does the same in QwpWsSendCore::drive_send_available.
        match self.send_core.drive_catch_up() {
            Ok(()) => {}
            Err(CatchUpDriveError::Transport(failure)) => {
                return self.apply_transport_failure(shared, stop, root_abort, failure);
            }
            Err(CatchUpDriveError::RetryConnection { error, pace }) => {
                return self.reconnect_with_policy(
                    shared,
                    stop,
                    root_abort,
                    ReconnectReason::RetryableFailure,
                    error,
                    pace,
                );
            }
            Err(CatchUpDriveError::Terminal(err)) => {
                // A terminal catch-up failure (the dictionary cannot be
                // re-registered -- resend required) is a storage/data-integrity
                // outcome, not a transport drop, so classify it the same as the
                // sibling torn-dictionary guard below.
                return self.store_shared_driver_error(shared, DriverError::Storage(err));
            }
        }

        // Bounded send burst: ready frames are handed to the transport back to
        // back and reach the socket in grouped writes when the burst closes.
        let budget = self.send_core.begin_send_batch();
        let mut bytes = 0usize;
        let mut send_step = RunnerStep::Idle;
        while bytes < budget {
            if stop.load(Ordering::Acquire) || root_abort.is_aborted() {
                return RunnerStep::Stop;
            }
            let outbound = match self.send_core.next_outbound_sfa_frame(&self.progress) {
                Ok(Some(outbound)) => outbound,
                Ok(None) => break,
                Err(err) => return self.store_shared_driver_error(shared, err),
            };
            // Torn-dictionary guard (file mode): a replayed delta frame whose
            // base exceeds the re-registered dictionary is unrecoverable --
            // fail loudly rather than send the server a frame it cannot
            // decode. Checked per frame even within a burst.
            if let Err(err) =
                outbound.with_view(|view| self.send_core.guard_dict_not_torn(view.payload))
            {
                return self.store_shared_driver_error(shared, DriverError::Storage(err));
            }
            bytes = bytes
                .saturating_add(outbound.sent_frame().payload_len)
                .saturating_add(14);
            send_step = self.finish_send(shared, stop, root_abort, outbound);
            if send_step == RunnerStep::Stop {
                return RunnerStep::Stop;
            }
            if self.send_core.send_batch_interrupted() {
                return send_step;
            }
        }
        if let Err(failure) = self.send_core.finish_send_batch() {
            return self.apply_transport_failure(shared, stop, root_abort, failure);
        }

        let receive_step = self.drain_receive_ready(shared, stop, root_abort);
        if receive_step == RunnerStep::Stop {
            return RunnerStep::Stop;
        }

        let storage_step = self.finish_storage_maintenance(shared);
        if storage_step == RunnerStep::Stop {
            return RunnerStep::Stop;
        }

        if send_step == RunnerStep::Continue
            || receive_step == RunnerStep::Continue
            || storage_step == RunnerStep::Continue
        {
            RunnerStep::Continue
        } else {
            self.finish_keepalive(shared, stop, root_abort)
        }
    }

    fn finish_send<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        outbound: OutboundFrame,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let (frame, send_result) = self.send_core.send_frame(outbound);
        match send_result {
            Ok(send_result) => match self.send_core.finish_send_result_hot(frame, send_result) {
                Ok(QwpWsHotSendProgress::NoResponse { frame, replayed }) => {
                    self.cold_effects
                        .push_back(RunnerColdEffect::Sent { frame, replayed });
                    if self.flush_cold_effects(shared) == RunnerStep::Stop {
                        return RunnerStep::Stop;
                    }
                    let step = step_from_drive_outcome(DriveOutcome::Sent(frame));
                    self.backpressure.notify_all();
                    step
                }
                Ok(QwpWsHotSendProgress::Response {
                    frame,
                    replayed,
                    response,
                }) => {
                    self.cold_effects
                        .push_back(RunnerColdEffect::Sent { frame, replayed });
                    self.finish_response(shared, stop, root_abort, response)
                }
                Ok(QwpWsHotSendProgress::TransportFailure {
                    frame,
                    replayed,
                    failure,
                }) => {
                    self.cold_effects
                        .push_back(RunnerColdEffect::Sent { frame, replayed });
                    if self.flush_cold_effects(shared) == RunnerStep::Stop {
                        return RunnerStep::Stop;
                    }
                    self.apply_transport_failure(shared, stop, root_abort, failure)
                }
                Err(err) => self.store_shared_driver_error(shared, err),
            },
            Err(failure) => self.apply_transport_failure(shared, stop, root_abort, failure),
        }
    }

    fn finish_receive<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        match self.send_core.try_poll_response() {
            Ok(TransportPoll::Response(response)) => {
                self.finish_response(shared, stop, root_abort, response)
            }
            Ok(TransportPoll::Progress) => RunnerStep::Continue,
            Ok(TransportPoll::Idle) => RunnerStep::Idle,
            Err(failure) => self.apply_transport_failure(shared, stop, root_abort, failure),
        }
    }

    fn finish_response<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        response: TransportResponse,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        match response {
            TransportResponse::Ack { wire_seq } => {
                match self
                    .send_core
                    .finish_ack_response_sfa(&self.progress, wire_seq)
                {
                    Ok(progress) => self.finish_hot_response_progress(shared, progress),
                    Err(err) => self.store_shared_driver_error(shared, err),
                }
            }
            TransportResponse::DurableOk {
                wire_seq,
                table_seq_txns,
            } => {
                match self.send_core.finish_durable_ok_response_sfa(
                    &self.progress,
                    wire_seq,
                    table_seq_txns,
                ) {
                    Ok(progress) => self.finish_hot_response_progress(shared, progress),
                    Err(err) => self.store_shared_driver_error(shared, err),
                }
            }
            TransportResponse::DurableAck {
                table_seq_txns,
                local,
            } => {
                match self.send_core.finish_durable_ack_response_sfa(
                    &self.progress,
                    table_seq_txns,
                    local,
                ) {
                    Ok(progress) => self.finish_hot_response_progress(shared, progress),
                    Err(err) => self.store_shared_driver_error(shared, err),
                }
            }
            response @ TransportResponse::Reject { .. } => {
                let outcome = {
                    let mut store = match shared.lock() {
                        Ok(store) => store,
                        Err(_) => return self.handle_poisoned_lock(),
                    };
                    self.flush_cold_effects_locked(&mut store);
                    match self
                        .send_core
                        .finish_response_defer_reconnect(&mut store, response)
                    {
                        Ok(outcome) => outcome,
                        Err(err) => return self.store_driver_error(&mut store, err),
                    }
                };
                match outcome {
                    DriveOutcome::ReconnectDelay {
                        sleep_for,
                        deadline,
                    } => {
                        self.finish_pending_reconnect(shared, stop, root_abort, sleep_for, deadline)
                    }
                    DriveOutcome::Idle => {
                        self.backpressure.notify_all();
                        RunnerStep::Continue
                    }
                    outcome => {
                        let step = step_from_drive_outcome(outcome);
                        self.backpressure.notify_all();
                        step
                    }
                }
            }
        }
    }

    fn finish_hot_response_progress<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        progress: QwpWsHotResponseProgress,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        if let Some(fsn) = progress.ok_fsn {
            update_atomic_max(&self.ok_completed_upper, fsn.saturating_add(1));
        }
        self.enqueue_hot_response_events(progress.events);
        #[cfg(test)]
        if let Some(hook) = confirmation_stored_hook()
            && self
                .cold_effects
                .iter()
                .any(|effect| matches!(effect, RunnerColdEffect::CompletedThrough { .. }))
        {
            hook(self.progress.completed_fsn());
        }
        if self.flush_cold_effects(shared) == RunnerStep::Stop {
            return RunnerStep::Stop;
        }
        let step = if progress.outcome == DriveOutcome::Idle {
            RunnerStep::Continue
        } else {
            step_from_drive_outcome(progress.outcome)
        };
        self.backpressure.notify_all();
        step
    }

    fn enqueue_hot_response_events(&mut self, events: Vec<DriverEvent>) {
        for event in events {
            match event {
                DriverEvent::CompletedThrough { fsn, wire_seq } => {
                    self.cold_effects
                        .push_back(RunnerColdEffect::CompletedThrough { fsn, wire_seq });
                }
                event => self.cold_effects.push_back(RunnerColdEffect::Event(event)),
            }
        }
    }

    fn drain_receive_ready<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let mut step = RunnerStep::Idle;
        loop {
            match self.finish_receive(shared, stop, root_abort) {
                RunnerStep::Continue => step = RunnerStep::Continue,
                RunnerStep::Idle => return step,
                RunnerStep::Stop => return RunnerStep::Stop,
            }
        }
    }

    fn finish_keepalive<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        if self.lifecycle.is_terminal() {
            return RunnerStep::Stop;
        }
        let durable_ack_pending = self.send_core.has_pending_durable_ack();
        match self
            .send_core
            .send_durable_ack_keepalive_if_due(durable_ack_pending)
        {
            Ok(true) => RunnerStep::Idle,
            Ok(false) => RunnerStep::Idle,
            Err(failure) => self.apply_transport_failure(shared, stop, root_abort, failure),
        }
    }

    fn finish_storage_maintenance<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let task = {
            let mut store = match shared.lock() {
                Ok(store) => store,
                Err(_) => return self.handle_poisoned_lock(),
            };
            self.flush_cold_effects_locked(&mut store);
            if store.is_terminal() {
                return RunnerStep::Stop;
            }
            match store.take_storage_maintenance_step() {
                Ok(task) => task,
                Err(err) => return self.store_driver_error(&mut store, err),
            }
        };

        let Some(task) = task else {
            return RunnerStep::Idle;
        };
        let changed_before_io = task.changes_queue_before_io();
        if changed_before_io {
            self.backpressure.notify_all();
        }

        let result = match task.perform() {
            Ok(result) => result,
            Err(err) => {
                let mut store = match shared.lock() {
                    Ok(store) => store,
                    Err(_) => return self.handle_poisoned_lock(),
                };
                if let Err(completion_err) = store.complete_storage_maintenance() {
                    return self.store_driver_error(&mut store, completion_err);
                }
                return self.store_driver_error(&mut store, err.into());
            }
        };

        let finish = {
            let mut store = match shared.lock() {
                Ok(store) => store,
                Err(_) => return self.handle_poisoned_lock(),
            };
            self.flush_cold_effects_locked(&mut store);
            match store.finish_storage_maintenance(result) {
                Ok(finish) => finish,
                Err(err) => {
                    if let Err(completion_err) = store.complete_storage_maintenance() {
                        return self.store_driver_error(&mut store, completion_err);
                    }
                    return self.store_driver_error(&mut store, err);
                }
            }
        };

        let changed = changed_before_io || finish.did_change();
        if changed {
            self.backpressure.notify_all();
        }
        let cleanup_failure = finish.into_cleanup().and_then(|cleanup| cleanup.perform());
        let terminal = {
            let mut store = match shared.lock() {
                Ok(store) => store,
                Err(_) => return self.handle_poisoned_lock(),
            };
            if let Some(failure) = cleanup_failure
                && let Err(err) = store.record_storage_cleanup_failure(failure)
            {
                if let Err(completion_err) = store.complete_storage_maintenance() {
                    return self.store_driver_error(&mut store, completion_err);
                }
                return self.store_driver_error(&mut store, err);
            }
            if let Err(err) = store.complete_storage_maintenance() {
                return self.store_driver_error(&mut store, err);
            }
            store.is_terminal()
        };
        // Closing may be waiting solely for the task-wide maintenance lease,
        // including a successful task that made no queue-visible change.
        self.backpressure.notify_all();

        if terminal {
            RunnerStep::Stop
        } else if changed {
            RunnerStep::Continue
        } else {
            RunnerStep::Idle
        }
    }

    fn apply_transport_failure<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        failure: TransportFailure,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let action = {
            let mut store = match shared.lock() {
                Ok(store) => store,
                Err(_) => return self.handle_poisoned_lock(),
            };
            self.flush_cold_effects_locked(&mut store);
            self.send_core.transport_failure_action(&mut store, failure)
        };
        match action {
            QwpWsTransportFailureAction::Reconnect {
                reason,
                initial_error,
                pace,
            } => self.reconnect_with_policy(shared, stop, root_abort, reason, initial_error, pace),
            QwpWsTransportFailureAction::Terminal(_error) => {
                self.send_core.disconnect();
                self.backpressure.notify_all();
                RunnerStep::Stop
            }
        }
    }

    fn reconnect_with_policy<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        reason: ReconnectReason,
        initial_error: crate::Error,
        pace: Duration,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let mut reconnect = self
            .send_core
            .begin_reconnect("QWP/WebSocket reconnect", reason, initial_error)
            .with_pace(pace);
        self.finish_reconnect_state(
            shared,
            stop,
            root_abort,
            &mut reconnect,
            Duration::ZERO,
            None,
        )
    }

    fn finish_pending_reconnect<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        sleep_for: Duration,
        deadline: Option<Instant>,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let Some(mut reconnect) = self.send_core.take_pending_reconnect() else {
            return RunnerStep::Continue;
        };
        self.finish_reconnect_state(
            shared,
            stop,
            root_abort,
            &mut reconnect,
            sleep_for,
            deadline,
        )
    }

    fn finish_reconnect_state<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        stop: &AtomicBool,
        root_abort: &LookupAbortHandle,
        reconnect: &mut QwpWsReconnectState,
        mut sleep_for: Duration,
        mut deadline: Option<Instant>,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        while !stop.load(Ordering::Acquire) && !root_abort.is_aborted() {
            if let Some(pace) = reconnect.take_first_attempt_pace() {
                sleep_for = pace;
                deadline = reconnect.deadline();
            }
            if !sleep_before_runner_reconnect(
                deadline.or_else(|| reconnect.deadline()),
                sleep_for,
                stop,
                root_abort,
            ) && (stop.load(Ordering::Acquire) || root_abort.is_aborted())
            {
                break;
            }

            // Bump the cumulative attempt counter before each call.
            // Brief lock — the reconnect path is the slow one (network
            // I/O, backoff sleeps), so this lock isn't on the hot path
            // and won't perceptibly contend with publishers.
            {
                let mut store = match shared.lock() {
                    Ok(store) => store,
                    Err(_) => return self.handle_poisoned_lock(),
                };
                store.record_reconnect_attempt();
            }
            match self.send_core.reconnect_once(reconnect) {
                Ok(QwpWsReconnectStep::Reconnected { reason }) => {
                    let mut store = match shared.lock() {
                        Ok(store) => store,
                        Err(_) => return self.handle_poisoned_lock(),
                    };
                    self.flush_cold_effects_locked(&mut store);
                    let outcome = self.send_core.finish_reconnect_success(&mut store, reason);
                    return step_from_drive_outcome(outcome);
                }
                Ok(QwpWsReconnectStep::RetryAfter {
                    sleep_for: retry_sleep,
                }) => {
                    if let Some(step) =
                        self.record_reconnect_failure(shared, reconnect.last_error())
                    {
                        return step;
                    }
                    deadline = reconnect.deadline();
                    sleep_for = retry_sleep;
                }
                Ok(QwpWsReconnectStep::Terminal(err)) => {
                    return self.mark_store_terminal(shared, err);
                }
                Ok(QwpWsReconnectStep::BudgetExhausted(err)) => {
                    if reconnect_error_is_terminal_when_established(&err) {
                        return self.mark_store_terminal(shared, err);
                    }
                    // As in the manual driver: a budget spent before its
                    // first attempt has no reconnect failure to report.
                    if reconnect.attempts() > 0
                        && let Some(step) = self.record_reconnect_failure(shared, &err)
                    {
                        return step;
                    }
                    sleep_for = reconnect.initial_backoff();
                    *reconnect = reconnect.next_after_retryable_terminal(err);
                    deadline = reconnect.deadline();
                }
                Err(err) => {
                    let mut store = match shared.lock() {
                        Ok(store) => store,
                        Err(_) => return self.handle_poisoned_lock(),
                    };
                    return self.store_driver_error(&mut store, err);
                }
            }
        }

        if stop.load(Ordering::Acquire) || root_abort.is_aborted() {
            RunnerStep::Stop
        } else {
            RunnerStep::Continue
        }
    }

    /// Latch why this reconnect attempt failed, for an ACK wait that times out
    /// while the transport is down, and wake the ACK waiters: the attempt's
    /// token pull may have just found that a wait inside an auth callback can
    /// never complete (`TokenProvider::callback_wait_error`), and such a wait
    /// must be rejected now, not at its deadline (never, with none). `Some`
    /// only when the store lock was poisoned and the runner must stop.
    fn record_reconnect_failure<Q>(
        &self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        err: &crate::Error,
    ) -> Option<RunnerStep>
    where
        Q: PublicationLog,
    {
        match shared.lock() {
            Ok(mut store) => {
                store.record_reconnect_failure(err);
                self.backpressure.notify_all();
                None
            }
            Err(_) => Some(self.handle_poisoned_lock()),
        }
    }

    fn store_driver_error<Q>(
        &mut self,
        store: &mut QwpWsPublicationStore<Q>,
        err: DriverError,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let err = driver_error_to_error_from_store(store, err);
        self.send_core.disconnect();
        store.mark_terminal(Some(err));
        self.backpressure.notify_all();
        RunnerStep::Stop
    }

    fn flush_cold_effects<Q>(&mut self, shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>) -> RunnerStep
    where
        Q: PublicationLog,
    {
        if self.cold_effects.is_empty() {
            return RunnerStep::Idle;
        }
        match shared.try_lock() {
            Ok(mut store) => {
                self.flush_cold_effects_locked(&mut store);
                RunnerStep::Continue
            }
            Err(TryLockError::WouldBlock) => RunnerStep::Idle,
            Err(TryLockError::Poisoned(_)) => self.handle_poisoned_lock(),
        }
    }

    fn flush_cold_effects_locked<Q>(&mut self, store: &mut QwpWsPublicationStore<Q>)
    where
        Q: PublicationLog,
    {
        while let Some(effect) = self.cold_effects.pop_front() {
            match effect {
                RunnerColdEffect::Sent { frame, replayed } => {
                    store.record_sent_event(frame, replayed);
                }
                RunnerColdEffect::Event(event) => store.record_driver_event(event),
                RunnerColdEffect::CompletedThrough { fsn, wire_seq } => {
                    store.record_completed_through_event(fsn, wire_seq);
                }
            }
        }
    }

    fn store_shared_driver_error<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        err: DriverError,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let mut store = match shared.lock() {
            Ok(store) => store,
            Err(_) => return self.handle_poisoned_lock(),
        };
        self.store_driver_error(&mut store, err)
    }

    fn mark_store_terminal<Q>(
        &mut self,
        shared: &Arc<Mutex<QwpWsPublicationStore<Q>>>,
        err: crate::Error,
    ) -> RunnerStep
    where
        Q: PublicationLog,
    {
        let mut store = match shared.lock() {
            Ok(store) => store,
            Err(_) => return self.handle_poisoned_lock(),
        };
        self.send_core.disconnect();
        store.mark_terminal(Some(err));
        self.backpressure.notify_all();
        RunnerStep::Stop
    }

    /// Handle a poisoned shared-store lock.
    ///
    /// Flips the lifecycle to `Terminal` via its own atomic, and wakes condvar
    /// waiters so any `publish_replay_payload` blocked on append-deadline
    /// backpressure observes the terminal state on its next loop iteration
    /// instead of timing out per submit. The store's `terminal_error` is left
    /// unset; publishers see a generic terminal error rather than a
    /// runner-specific one, but they fail fast.
    fn handle_poisoned_lock(&self) -> RunnerStep {
        self.lifecycle.terminalize();
        self.backpressure.notify_all();
        RunnerStep::Stop
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunnerStep {
    Idle,
    Continue,
    Stop,
}

fn step_from_drive_outcome(outcome: DriveOutcome) -> RunnerStep {
    match outcome {
        DriveOutcome::Idle => RunnerStep::Idle,
        DriveOutcome::Terminal => RunnerStep::Stop,
        DriveOutcome::Sent(_)
        | DriveOutcome::Acked { .. }
        | DriveOutcome::Rejected { .. }
        | DriveOutcome::Reconnected { .. }
        | DriveOutcome::ReconnectDelay { .. }
        | DriveOutcome::Progress => RunnerStep::Continue,
    }
}

fn check_store_error<Q: PublicationLog>(store: &QwpWsPublicationStore<Q>) -> crate::Result<()> {
    store
        .check_durability()
        .map_err(driver_error_to_error_without_state)?;
    check_store_terminal_error(store)
}

fn check_store_terminal_error<Q: PublicationLog>(
    store: &QwpWsPublicationStore<Q>,
) -> crate::Result<()> {
    if let Some(err) = store.terminal_error() {
        return Err(err.clone());
    }
    if store.is_terminal() {
        return Err(error::fmt!(SocketError, "QWP/WebSocket sender is terminal"));
    }
    Ok(())
}

fn driver_error_to_error_from_store<Q: PublicationLog>(
    store: &QwpWsPublicationStore<Q>,
    err: DriverError,
) -> crate::Error {
    match err {
        DriverError::Terminal => store
            .terminal_error()
            .cloned()
            .unwrap_or_else(|| error::fmt!(SocketError, "QWP/WebSocket sender is terminal")),
        DriverError::SubmitTimedOut { backpressure } => {
            submit_timeout_error(backpressure, store.reconnect_failure())
        }
        err => driver_error_to_error_without_state(err),
    }
}

fn runner_reconnect_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn backpressure_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn sleep_before_runner_reconnect(
    deadline: Option<Instant>,
    backoff: Duration,
    stop: &AtomicBool,
    root_abort: &LookupAbortHandle,
) -> bool {
    if backoff.is_zero() {
        return !stop.load(Ordering::Acquire)
            && !root_abort.is_aborted()
            && !runner_reconnect_deadline_expired(deadline);
    }

    let sleep_for = match deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            backoff.min(remaining)
        }
        None => backoff,
    };
    let sleep_deadline = saturating_deadline(Instant::now(), sleep_for);
    while !stop.load(Ordering::Acquire) && !root_abort.is_aborted() {
        let now = Instant::now();
        if now >= sleep_deadline {
            break;
        }
        let step_deadline = saturating_deadline(now, Duration::from_millis(50)).min(sleep_deadline);
        if root_abort.sleep_until(step_deadline) {
            break;
        }
    }
    !stop.load(Ordering::Acquire)
        && !root_abort.is_aborted()
        && !runner_reconnect_deadline_expired(deadline)
}

impl<Q> Drop for SyncQwpWsRunner<Q> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.root_abort.abort();
        if let Err(err) = self.traffic_gate.shutdown() {
            log::warn!("could not shut down QWP/WebSocket runner traffic: {err}");
        }
        if let Some(thread) = self.thread.take() {
            if wait_for_runner_exit(&thread, self.shutdown_timeout) {
                if thread.join().is_err() {
                    log::error!("QWP/WebSocket runner thread panicked during shutdown");
                }
            } else {
                log::error!(
                    "QWP/WebSocket runner did not stop within {:?}; detaching it while its \
                     publication store and slot lock remain retained by the worker",
                    self.shutdown_timeout
                );
            }
        }
    }
}

fn wait_for_runner_exit(thread: &thread::JoinHandle<()>, timeout: Duration) -> bool {
    let started = Instant::now();
    while !thread.is_finished() {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(remaining.min(QWP_WS_RUNNER_SHUTDOWN_POLL));
    }
    true
}

fn open_configured_qwp_ws_queue(qwp_ws: &QwpWsConfig) -> crate::Result<SfaSlotQueue> {
    if matches!(
        *qwp_ws.sf_durability,
        SfDurability::Flush | SfDurability::Append
    ) {
        let durability = qwp_ws.sf_durability.as_conf_value();
        return Err(error::fmt!(
            ConfigError,
            "sf_durability={durability} is not yet supported (use sf_durability=memory or periodic)"
        ));
    }

    let max_bytes = usize_from_config("sf_max_total_bytes", qwp_ws.sf_max_total_bytes())?;
    let periodic_sync_interval = qwp_ws.periodic_sync_interval();

    if let Some(sf_dir) = qwp_ws.sf_dir.as_ref() {
        return SfaSlotQueue::open(SfaSlotOptions {
            sf_dir: sf_dir.clone(),
            sender_id: qwp_ws.sender_id.to_string(),
            segment_size_bytes: *qwp_ws.sf_max_segment_bytes,
            max_bytes,
            periodic_sync_interval,
        })
        .map_err(|err| match err {
            SfaQueueError::SlotInUse { slot_dir, holder } => crate::Error::new(
                if qwp_ws.pool_managed_slot {
                    crate::ErrorCode::ConfigError
                } else {
                    crate::ErrorCode::SocketError
                },
                format!(
                    "QWP/WebSocket store-and-forward slot is already in use \
                     [slot={}, holder={}]. Another process or pool holds this \
                     slot; use a unique sender_id per producer.",
                    slot_dir.display(),
                    holder
                ),
            ),
            // Intentionally propagate once; the next construction revalidates
            // the healed chain.
            SfaQueueError::SanitizedResidue { path } => error::fmt!(
                SocketError,
                "QWP/WebSocket store-and-forward recovery repaired sealed residue at {}; retry sender construction once. A repeated recovery error requires operator intervention.",
                path.display()
            ),
            err => error::fmt!(
                SocketError,
                "Could not open QWP/WebSocket Store-and-Forward queue: {:?}",
                err
            ),
        });
    }

    if periodic_sync_interval.is_some() {
        return Err(error::fmt!(
            ConfigError,
            "sf_durability=periodic requires sf_dir"
        ));
    }
    SfaSlotQueue::open_memory(SfaMemoryQueueOptions {
        segment_size_bytes: *qwp_ws.sf_max_segment_bytes,
        max_bytes,
    })
    .map_err(|err| {
        error::fmt!(
            ConfigError,
            "Invalid QWP/WebSocket memory SFA queue configuration: {:?}",
            err
        )
    })
}

fn usize_from_config(name: &str, value: u64) -> crate::Result<usize> {
    usize::try_from(value).map_err(|_| {
        error::fmt!(
            ConfigError,
            "{name} value is too large for this platform [value={value}]"
        )
    })
}

// ---------- minimal SHA-1 for Sec-WebSocket-Accept ----------

// ---------- frame I/O ----------

fn random_mask() -> [u8; 4] {
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    mask
}

/// Write a single binary frame (FIN=1, opcode=0x2). Mask-bit set as required for
/// client → server frames. `out` is a scratch buffer; the frame is then written
/// to `stream` in one or more `write_all` calls.
pub(crate) fn write_binary_frame<W: Write>(
    stream: &mut W,
    out: &mut Vec<u8>,
    payload: &[u8],
) -> std::io::Result<()> {
    codec::write_frame_to_buf(out, Opcode::Binary, payload, random_mask());
    stream.write_all(out)
}

pub(crate) fn write_ping_frame<W: Write>(
    stream: &mut W,
    out: &mut Vec<u8>,
    payload: &[u8],
) -> std::io::Result<()> {
    codec::write_frame_to_buf(out, Opcode::Ping, payload, random_mask());
    stream.write_all(out)
}

/// Read one full WebSocket message into `out`. Reassembles fragmented frames.
/// Replies to PING with PONG and treats CLOSE as an error. Returns the opcode
/// of the first data frame (text/binary).
#[cfg(test)]
pub(crate) fn read_message<S: Read + Write>(
    stream: &mut S,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> crate::Result<u8> {
    read_message_with_close(stream, scratch, out).map_err(WsMessageError::into_error)
}

#[derive(Debug)]
pub(crate) struct WsCloseFrame {
    pub(crate) code: Option<u16>,
    pub(crate) reason: String,
}

impl WsCloseFrame {
    pub(crate) fn is_orderly(&self) -> bool {
        matches!(self.code, Some(1000 | 1001))
    }

    pub(crate) fn into_error(self) -> crate::Error {
        error::fmt!(
            SocketError,
            "WebSocket connection closed by server{}",
            self.display_suffix()
        )
    }

    fn display_suffix(&self) -> String {
        match (self.code, self.reason.is_empty()) {
            (Some(code), true) => format!(" (code={code})"),
            (Some(code), false) => format!(" (code={code}, reason={})", self.reason),
            (None, _) => String::new(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum WsMessageError {
    Close(WsCloseFrame),
    ProtocolViolation(String),
    Error(crate::Error),
}

impl WsMessageError {
    #[cfg(test)]
    pub(crate) fn into_error(self) -> crate::Error {
        match self {
            Self::Close(close) => close.into_error(),
            Self::ProtocolViolation(reason) => {
                error::fmt!(SocketError, "WebSocket protocol violation: {reason}")
            }
            Self::Error(err) => err,
        }
    }
}

#[cfg(test)]
pub(crate) fn read_message_with_close<S: Read + Write>(
    stream: &mut S,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<u8, WsMessageError> {
    out.clear();
    let mut first_opcode: Option<u8> = None;
    let mut control_payload = [0u8; MAX_CONTROL_FRAME_PAYLOAD_BYTES];
    loop {
        let header = read_frame_header(stream)?;
        match header.opcode {
            OPCODE_PING => {
                let payload = read_control_frame_payload(stream, header, &mut control_payload)?;
                codec::write_frame_to_buf(scratch, Opcode::Pong, payload, random_mask());
                stream.write_all(scratch).map_err(|io| {
                    WsMessageError::Error(error::fmt!(
                        SocketError,
                        "Could not send WebSocket PONG: {}",
                        io
                    ))
                })?;
                continue;
            }
            OPCODE_PONG => {
                read_control_frame_payload(stream, header, &mut control_payload)?;
                continue;
            }
            OPCODE_CLOSE => {
                let payload = read_control_frame_payload(stream, header, &mut control_payload)?;
                return match codec::parse_ws_close_payload(payload) {
                    Ok((code, reason)) => Err(WsMessageError::Close(WsCloseFrame { code, reason })),
                    Err(reason) => Err(WsMessageError::ProtocolViolation(reason)),
                };
            }
            OPCODE_TEXT | OPCODE_BINARY => {
                if first_opcode.is_some() {
                    return Err(WsMessageError::ProtocolViolation(
                        "Unexpected new data frame mid-message".to_string(),
                    ));
                }
                first_opcode = Some(header.opcode);
                read_payload_into(stream, out, header.payload_len)?;
            }
            OPCODE_CONTINUATION => {
                if first_opcode.is_none() {
                    return Err(WsMessageError::ProtocolViolation(
                        "Continuation frame without prior data frame".to_string(),
                    ));
                }
                read_payload_into(stream, out, header.payload_len)?;
            }
            other => {
                return Err(WsMessageError::ProtocolViolation(format!(
                    "Unknown WebSocket opcode: 0x{:x}",
                    other
                )));
            }
        }
        if header.fin {
            return Ok(first_opcode.unwrap());
        }
    }
}

pub(crate) struct WsFrameReader {
    input: Vec<u8>,
    read_pos: usize,
    fragment_opcode: Option<u8>,
    message: Vec<u8>,
    #[cfg(test)]
    max_message_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WsFrameRead {
    Message { opcode: u8 },
    Progress,
    Idle,
}

impl WsFrameReader {
    pub(crate) fn new() -> Self {
        Self {
            input: Vec::with_capacity(16 * 1024),
            read_pos: 0,
            fragment_opcode: None,
            message: Vec::with_capacity(16 * 1024),
            #[cfg(test)]
            max_message_bytes: MAX_INBOUND_MESSAGE_BYTES,
        }
    }

    pub(crate) fn with_initial_input(input: Vec<u8>) -> Self {
        let mut reader = Self::new();
        if !input.is_empty() {
            reader.input = input;
        }
        reader
    }

    #[cfg(test)]
    fn with_max_message_bytes_for_test(max_message_bytes: usize) -> Self {
        let mut reader = Self::new();
        reader.max_message_bytes = max_message_bytes;
        reader
    }

    pub(crate) fn message(&self) -> &[u8] {
        &self.message
    }

    pub(crate) fn clear_message(&mut self) {
        self.message.clear();
    }

    pub(crate) fn try_read_one(
        &mut self,
        stream: &mut WsStream,
        scratch: &mut Vec<u8>,
    ) -> Result<WsFrameRead, WsMessageError> {
        match self.try_parse_buffered_one(stream, scratch)? {
            WsFrameRead::Idle => {}
            read => return Ok(read),
        }

        let mut read_buf = [0u8; 8192];
        match stream.read_nonblocking_once(&mut read_buf) {
            Ok(0) => {
                return Err(WsMessageError::Error(error::fmt!(
                    SocketError,
                    "WebSocket connection closed by server"
                )));
            }
            Ok(n) => self.input.extend_from_slice(&read_buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(WsFrameRead::Idle);
            }
            Err(err) => {
                return Err(WsMessageError::Error(error::fmt!(
                    SocketError,
                    "Could not read WebSocket frame: {}",
                    err
                )));
            }
        }

        self.try_parse_buffered_one(stream, scratch)
    }

    #[cfg(test)]
    fn append_input_for_test(&mut self, input: &[u8]) {
        self.input.extend_from_slice(input);
    }

    #[cfg(test)]
    fn try_read_buffered_for_test<W: Write>(
        &mut self,
        writer: &mut W,
        scratch: &mut Vec<u8>,
    ) -> Result<WsFrameRead, WsMessageError> {
        self.try_parse_buffered_one(writer, scratch)
    }

    fn try_parse_buffered_one<W: Write>(
        &mut self,
        writer: &mut W,
        scratch: &mut Vec<u8>,
    ) -> Result<WsFrameRead, WsMessageError> {
        let Some(header) = self.peek_buffered_frame_header()? else {
            return Ok(WsFrameRead::Idle);
        };
        match header.opcode {
            OPCODE_PING => {
                let payload = self.payload_slice(header);
                codec::write_frame_to_buf(scratch, Opcode::Pong, payload, random_mask());
                writer.write_all(scratch).map_err(|io| {
                    WsMessageError::Error(error::fmt!(
                        SocketError,
                        "Could not send WebSocket PONG: {}",
                        io
                    ))
                })?;
                self.consume_frame(header.frame_end);
                Ok(WsFrameRead::Progress)
            }
            OPCODE_PONG => {
                self.consume_frame(header.frame_end);
                Ok(WsFrameRead::Progress)
            }
            OPCODE_CLOSE => {
                let parse_result = codec::parse_ws_close_payload(self.payload_slice(header));
                self.consume_frame(header.frame_end);
                match parse_result {
                    Ok((code, reason)) => Err(WsMessageError::Close(WsCloseFrame { code, reason })),
                    Err(reason) => Err(WsMessageError::ProtocolViolation(reason)),
                }
            }
            OPCODE_TEXT | OPCODE_BINARY => {
                if self.fragment_opcode.is_some() {
                    return Err(WsMessageError::ProtocolViolation(
                        "Unexpected new data frame mid-message".to_string(),
                    ));
                }
                self.message.clear();
                self.append_message_payload(header)?;
                self.consume_frame(header.frame_end);
                if header.fin {
                    Ok(WsFrameRead::Message {
                        opcode: header.opcode,
                    })
                } else {
                    self.fragment_opcode = Some(header.opcode);
                    Ok(WsFrameRead::Progress)
                }
            }
            OPCODE_CONTINUATION => {
                let Some(opcode) = self.fragment_opcode else {
                    return Err(WsMessageError::ProtocolViolation(
                        "Continuation frame without prior data frame".to_string(),
                    ));
                };
                self.append_message_payload(header)?;
                self.consume_frame(header.frame_end);
                if header.fin {
                    self.fragment_opcode = None;
                    Ok(WsFrameRead::Message { opcode })
                } else {
                    Ok(WsFrameRead::Progress)
                }
            }
            other => Err(WsMessageError::ProtocolViolation(format!(
                "Unknown WebSocket opcode: 0x{:x}",
                other
            ))),
        }
    }

    fn peek_buffered_frame_header(&self) -> Result<Option<BufferedFrameHeader>, WsMessageError> {
        let available = self.input.len().saturating_sub(self.read_pos);
        if available < 2 {
            return Ok(None);
        }
        let frame = &self.input[self.read_pos..];
        let fin = (frame[0] & 0x80) != 0;
        let opcode = frame[0] & 0x0F;
        if frame[0] & WS_RSV_MASK != 0 {
            return Err(WsMessageError::ProtocolViolation(
                "WebSocket RSV bits are set but no extensions were negotiated".to_string(),
            ));
        }
        let masked = (frame[1] & 0x80) != 0;
        if masked {
            return Err(WsMessageError::ProtocolViolation(
                "WebSocket server frame must not be masked".to_string(),
            ));
        }

        let len_short = frame[1] & 0x7F;
        let (header_len, payload_len) = match len_short {
            126 => {
                if available < 4 {
                    return Ok(None);
                }
                (4, u16::from_be_bytes([frame[2], frame[3]]) as u64)
            }
            127 => {
                if available < 10 {
                    return Ok(None);
                }
                (
                    10,
                    u64::from_be_bytes([
                        frame[2], frame[3], frame[4], frame[5], frame[6], frame[7], frame[8],
                        frame[9],
                    ]),
                )
            }
            n => (2, n as u64),
        };

        validate_payload_length_encoding(len_short, payload_len)?;
        if payload_len > MAX_INBOUND_FRAME_BYTES {
            return Err(WsMessageError::ProtocolViolation(format!(
                "WebSocket frame too large: {} bytes",
                payload_len
            )));
        }
        let payload_len = usize::try_from(payload_len).map_err(|_| {
            WsMessageError::ProtocolViolation(format!(
                "WebSocket frame too large for this platform: {} bytes",
                payload_len
            ))
        })?;
        validate_control_frame_header(fin, opcode, payload_len)?;
        let payload_start = self.read_pos + header_len;
        let frame_end = payload_start.checked_add(payload_len).ok_or_else(|| {
            WsMessageError::ProtocolViolation("WebSocket frame too large".to_string())
        })?;
        if self.input.len() < frame_end {
            return Ok(None);
        }
        Ok(Some(BufferedFrameHeader {
            fin,
            opcode,
            payload_start,
            frame_end,
        }))
    }

    fn payload_slice(&self, header: BufferedFrameHeader) -> &[u8] {
        &self.input[header.payload_start..header.frame_end]
    }

    fn append_message_payload(
        &mut self,
        header: BufferedFrameHeader,
    ) -> Result<(), WsMessageError> {
        let payload = &self.input[header.payload_start..header.frame_end];
        let new_len =
            checked_message_len(self.message.len(), payload.len(), self.max_message_bytes())?;
        self.message.extend_from_slice(payload);
        debug_assert_eq!(self.message.len(), new_len);
        Ok(())
    }

    fn max_message_bytes(&self) -> usize {
        #[cfg(test)]
        {
            self.max_message_bytes
        }
        #[cfg(not(test))]
        {
            MAX_INBOUND_MESSAGE_BYTES
        }
    }

    fn consume_frame(&mut self, frame_end: usize) {
        self.read_pos = frame_end;
        if self.read_pos == self.input.len() {
            self.input.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 && self.read_pos * 2 >= self.input.len() {
            self.input.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BufferedFrameHeader {
    fin: bool,
    opcode: u8,
    payload_start: usize,
    frame_end: usize,
}

#[derive(Debug, Clone, Copy)]
#[cfg(test)]
struct FrameHeader {
    fin: bool,
    opcode: u8,
    payload_len: usize,
}

const MAX_CONTROL_FRAME_PAYLOAD_BYTES: usize = 125;
const MAX_INBOUND_MESSAGE_BYTES: usize = MAX_INBOUND_FRAME_BYTES as usize;
const WS_RSV_MASK: u8 = 0x70;

fn checked_message_len(
    current_len: usize,
    payload_len: usize,
    max_message_bytes: usize,
) -> Result<usize, WsMessageError> {
    let new_len = current_len.checked_add(payload_len).ok_or_else(|| {
        WsMessageError::ProtocolViolation("WebSocket message too large".to_string())
    })?;
    if new_len > max_message_bytes {
        return Err(WsMessageError::ProtocolViolation(format!(
            "WebSocket message too large: {} bytes",
            new_len
        )));
    }
    Ok(new_len)
}

fn validate_payload_length_encoding(len_short: u8, payload_len: u64) -> Result<(), WsMessageError> {
    match len_short {
        126 if payload_len <= 125 => Err(WsMessageError::ProtocolViolation(format!(
            "WebSocket frame length uses non-minimal 16-bit encoding: {} bytes",
            payload_len
        ))),
        127 if payload_len <= 0xffff => Err(WsMessageError::ProtocolViolation(format!(
            "WebSocket frame length uses non-minimal 64-bit encoding: {} bytes",
            payload_len
        ))),
        _ => Ok(()),
    }
}

fn validate_control_frame_header(
    fin: bool,
    opcode: u8,
    payload_len: usize,
) -> Result<(), WsMessageError> {
    if !matches!(opcode, OPCODE_PING | OPCODE_PONG | OPCODE_CLOSE) {
        return Ok(());
    }
    if !fin {
        return Err(WsMessageError::ProtocolViolation(
            "WebSocket control frame must not be fragmented".to_string(),
        ));
    }
    if payload_len > MAX_CONTROL_FRAME_PAYLOAD_BYTES {
        return Err(WsMessageError::ProtocolViolation(format!(
            "WebSocket control frame too large: {} bytes",
            payload_len
        )));
    }
    if opcode == OPCODE_CLOSE && payload_len == 1 {
        return Err(WsMessageError::ProtocolViolation(
            "WebSocket close frame payload length must be 0 or at least 2 bytes".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
fn read_frame_header<R: Read>(stream: &mut R) -> Result<FrameHeader, WsMessageError> {
    let mut hdr = [0u8; 2];
    read_exact_io(stream, &mut hdr, "WebSocket frame header").map_err(WsMessageError::Error)?;
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    if hdr[0] & WS_RSV_MASK != 0 {
        return Err(WsMessageError::ProtocolViolation(
            "WebSocket RSV bits are set but no extensions were negotiated".to_string(),
        ));
    }
    let masked = (hdr[1] & 0x80) != 0;
    if masked {
        return Err(WsMessageError::ProtocolViolation(
            "WebSocket server frame must not be masked".to_string(),
        ));
    }
    let len_short = hdr[1] & 0x7F;
    let payload_len: u64 = match len_short {
        126 => {
            let mut b = [0u8; 2];
            read_exact_io(stream, &mut b, "WebSocket frame length")
                .map_err(WsMessageError::Error)?;
            u16::from_be_bytes(b) as u64
        }
        127 => {
            let mut b = [0u8; 8];
            read_exact_io(stream, &mut b, "WebSocket frame length")
                .map_err(WsMessageError::Error)?;
            u64::from_be_bytes(b)
        }
        n => n as u64,
    };

    validate_payload_length_encoding(len_short, payload_len)?;
    if payload_len > MAX_INBOUND_FRAME_BYTES {
        return Err(WsMessageError::ProtocolViolation(format!(
            "WebSocket frame too large: {} bytes",
            payload_len
        )));
    }

    let payload_len = usize::try_from(payload_len).map_err(|_| {
        WsMessageError::ProtocolViolation(format!(
            "WebSocket frame too large for this platform: {} bytes",
            payload_len
        ))
    })?;
    validate_control_frame_header(fin, opcode, payload_len)?;
    Ok(FrameHeader {
        fin,
        opcode,
        payload_len,
    })
}

#[cfg(test)]
fn read_payload_into<R: Read>(
    stream: &mut R,
    out: &mut Vec<u8>,
    payload_len: usize,
) -> Result<(), WsMessageError> {
    let start = out.len();
    let end = checked_message_len(start, payload_len, MAX_INBOUND_MESSAGE_BYTES)?;
    out.resize(end, 0);
    if payload_len > 0 {
        read_exact_io(stream, &mut out[start..end], "WebSocket frame payload")
            .map_err(WsMessageError::Error)?;
    }
    Ok(())
}

#[cfg(test)]
fn read_control_frame_payload<'a, R: Read>(
    stream: &mut R,
    header: FrameHeader,
    payload: &'a mut [u8; MAX_CONTROL_FRAME_PAYLOAD_BYTES],
) -> Result<&'a [u8], WsMessageError> {
    let payload = &mut payload[..header.payload_len];
    if !payload.is_empty() {
        read_exact_io(stream, payload, "WebSocket control frame payload")
            .map_err(WsMessageError::Error)?;
    }
    Ok(payload)
}

#[cfg(test)]
fn read_exact_io<R: Read>(stream: &mut R, buf: &mut [u8], what: &str) -> crate::Result<()> {
    stream
        .read_exact(buf)
        .map_err(|io| error::fmt!(SocketError, "Could not read {}: {}", what, io))
}

// ---------- HTTP/1.1 upgrade ----------
//
// The actual RFC 6455 §4 client handshake (request build, response read,
// Sec-WebSocket-Accept validation) lives in `crate::ws::handshake`. The
// connect paths below drive `crate::ws::handshake::upgrade` directly and
// then apply the QWP-specific overlay (X-QWP-Version negotiation,
// durable-ack echo, role-reject classification) via the helpers in
// `codec::{qwp_extra_headers, validate_qwp_handshake_headers,
// handshake_error_to_ingress}`.

/// Test-only convenience wrapper used by the probes in `crate::tests::qwp_ws_*`:
/// the inline upgrade sequence the connect paths use below, in a single call,
/// without the extras-builder + validate-headers + error-mapper boilerplate. Returns
/// the version, the bytes read past the response, and the server's frame limit (0: none).
#[cfg(all(test, feature = "_sender-http"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn perform_upgrade<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    auth_header: Option<&str>,
    max_version: u32,
    client_id: Option<&str>,
    request_durable_ack: DurableAckTiers,
) -> crate::Result<(u8, Vec<u8>, usize)> {
    let extras = codec::qwp_extra_headers(
        auth_header,
        max_version,
        client_id,
        request_durable_ack,
        None,
    );
    let handshake = crate::ws::handshake::upgrade(stream, host_header, codec::WS_PATH, &extras)
        .map_err(|err| codec::handshake_error_to_ingress(err, auth_header))?;
    let result = codec::validate_qwp_handshake_headers(
        &handshake.headers,
        max_version,
        request_durable_ack,
    )?;
    let frame_limit = result.server_max_batch_size;
    Ok((result.version, handshake.leftover, frame_limit))
}

// ---------- connect ----------

fn complete_qwp_ws_tls_handshake(
    conn: &mut rustls::ClientConnection,
    tcp: &mut NoSigpipeTcp,
    tls_timeout: Duration,
) -> crate::Result<()> {
    while conn.wants_write() || conn.is_handshaking() {
        conn.complete_io(tcp).map_err(|io| {
            if matches!(io.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                error::fmt!(
                    TlsError,
                    "Failed to complete TLS handshake: timed out waiting for server response after {:?}.",
                    tls_timeout
                )
            } else {
                error::fmt!(TlsError, "Failed to complete TLS handshake: {}", io)
            }
        })?;
    }
    Ok(())
}

fn resolve_qwp_ws_addrs(host: &str, port: &str) -> crate::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;

    let port = port
        .parse::<u16>()
        .map_err(|_| error::fmt!(ConfigError, "Invalid port: {:?}", port))?;
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|io| {
            error::fmt!(
                CouldNotResolveAddr,
                "Could not resolve {}:{}: {}",
                host,
                port,
                io
            )
        })?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(error::fmt!(
            CouldNotResolveAddr,
            "No address found for {}:{}",
            host,
            port
        ));
    }
    Ok(addrs)
}

fn connect_qwp_ws_tcp(
    host: &str,
    port: &str,
    request_timeout: Duration,
    connect_timeout: Option<Duration>,
    traffic_gate: Option<&TrafficGate>,
) -> crate::Result<NoSigpipeTcp> {
    let addrs = resolve_qwp_ws_addrs(host, port)?;
    connect_tcp_to_any_addr(
        host,
        port,
        &addrs,
        request_timeout,
        connect_timeout,
        traffic_gate,
    )
}

fn connect_tcp_to_any_addr(
    host: &str,
    port: &str,
    addrs: &[SocketAddr],
    request_timeout: Duration,
    connect_timeout: Option<Duration>,
    traffic_gate: Option<&TrafficGate>,
) -> crate::Result<NoSigpipeTcp> {
    let mut failures = Vec::new();
    // Stays true only while *every* attempted address failed specifically with
    // a connect timeout — lets us surface a distinct, retryable `ConnectTimeout`
    // rather than burying it under the generic `SocketError`.
    let mut all_timed_out = true;
    for addr in addrs {
        // A dial in flight cannot be interrupted (the fd only reaches the gate
        // after connect returns), so the timeout is per address: stop between
        // addresses once shutdown is requested rather than finishing the walk.
        if traffic_gate.is_some_and(TrafficGate::is_shutdown) {
            return Err(error::fmt!(
                SocketError,
                "QWP/WebSocket runner is shutting down during connect"
            ));
        }
        // `connect_timeout = None` keeps the OS-default blocking dial; `Some`
        // uses the native non-blocking connect + poll + SO_ERROR check that
        // `connect_timeout` implements per platform, bounded per address.
        let res = match connect_timeout {
            Some(d) => TcpStream::connect_timeout(addr, d),
            None => TcpStream::connect(addr),
        };
        match res {
            Ok(tcp) => {
                tcp.set_nodelay(true).ok();
                tcp.set_read_timeout(Some(request_timeout)).ok();
                tcp.set_write_timeout(Some(request_timeout)).ok();
                // macOS only: its default send buffer (~128KB, autotune ramp)
                // is smaller than a typical QWP chunk, so `write_all` blocks
                // mid-frame; an explicit 4MiB is honored there (maxsockbuf
                // 8MiB) and skips the ramp. On Linux an explicit SO_SNDBUF /
                // SO_RCVBUF is silently clamped to net.core.{w,r}mem_max
                // (208KiB stock, granted 2x = ~416KiB) and DISABLES kernel
                // autotuning, which left alone grows the buffers to
                // tcp_{w,r}mem[2] (>= the 4MiB requested here) — the explicit
                // set caps per-connection throughput at ~426KB/RTT on any
                // real-latency path.
                #[cfg(target_os = "macos")]
                {
                    let sock = socket2::SockRef::from(&tcp);
                    sock.set_send_buffer_size(4 * 1024 * 1024).ok();
                    sock.set_recv_buffer_size(4 * 1024 * 1024).ok();
                }
                match NoSigpipeTcp::new(tcp) {
                    Ok(wrapped) => return Ok(wrapped),
                    Err(err) => {
                        all_timed_out = false;
                        failures.push(format!("{addr}: SO_NOSIGPIPE setup failed: {err}"));
                        continue;
                    }
                }
            }
            Err(io) => {
                if io.kind() != std::io::ErrorKind::TimedOut {
                    all_timed_out = false;
                }
                failures.push(format!("{addr}: {io}"));
            }
        }
    }
    let msg = format!(
        "Could not connect to {}:{}; tried {}",
        host,
        port,
        failures.join(", ")
    );
    // A dial that burned its `connect_timeout` on every candidate surfaces as a
    // distinct `ConnectTimeout` (still retryable in the reconnect loop) so
    // callers can tell a timed-out dial apart from refused / reset.
    Err(if connect_timeout.is_some() && all_timed_out {
        error::fmt!(ConnectTimeout, "{}", msg)
    } else {
        error::fmt!(SocketError, "{}", msg)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QwpWsHostState {
    Healthy,
    HealthUnknown,
    TransientReject,
    FailedThisRound,
    RoleRejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QwpWsZoneTier {
    Same,
    Unknown,
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct QwpWsHostHealthTracker {
    states: Vec<QwpWsHostState>,
    attempted_this_round: Vec<bool>,
    zone_tiers: Vec<QwpWsZoneTier>,
    last_success_epoch: Vec<u64>,
    success_epoch: u64,
}

impl QwpWsHostHealthTracker {
    pub(crate) fn new(host_count: usize) -> Self {
        assert!(host_count > 0, "host_count must be > 0");
        Self {
            states: vec![QwpWsHostState::HealthUnknown; host_count],
            attempted_this_round: vec![false; host_count],
            zone_tiers: vec![QwpWsZoneTier::Same; host_count],
            last_success_epoch: vec![0; host_count],
            success_epoch: 0,
        }
    }

    pub(super) fn begin_round(&mut self, forget_classifications: bool) {
        let mut sticky_idx = None;
        if forget_classifications {
            let mut best_epoch = 0;
            for idx in 0..self.states.len() {
                if self.states[idx] == QwpWsHostState::Healthy
                    && self.zone_tiers[idx] == QwpWsZoneTier::Same
                    && self.last_success_epoch[idx] > best_epoch
                {
                    best_epoch = self.last_success_epoch[idx];
                    sticky_idx = Some(idx);
                }
            }
        }

        self.attempted_this_round.fill(false);
        if forget_classifications {
            for idx in 0..self.states.len() {
                if Some(idx) != sticky_idx {
                    self.states[idx] = QwpWsHostState::HealthUnknown;
                }
            }
        }
    }

    pub(super) fn is_round_exhausted(&self) -> bool {
        self.attempted_this_round.iter().all(|attempted| *attempted)
    }

    fn pick_next(&self, tried_in_walk: &[bool]) -> Option<usize> {
        const STATE_ORDER: [QwpWsHostState; 5] = [
            QwpWsHostState::Healthy,
            QwpWsHostState::HealthUnknown,
            QwpWsHostState::TransientReject,
            QwpWsHostState::FailedThisRound,
            QwpWsHostState::RoleRejected,
        ];
        const ZONE_ORDER: [QwpWsZoneTier; 3] = [
            QwpWsZoneTier::Same,
            QwpWsZoneTier::Unknown,
            QwpWsZoneTier::Other,
        ];
        for state in STATE_ORDER {
            for zone in ZONE_ORDER {
                for idx in 0..self.states.len() {
                    if !self.attempted_this_round[idx]
                        && tried_in_walk.get(idx) != Some(&true)
                        && self.states[idx] == state
                        && self.zone_tiers[idx] == zone
                    {
                        return Some(idx);
                    }
                }
            }
        }
        None
    }

    pub(super) fn record_success(&mut self, idx: usize) {
        self.states[idx] = QwpWsHostState::Healthy;
        self.attempted_this_round[idx] = true;
        self.success_epoch = self.success_epoch.saturating_add(1);
        self.last_success_epoch[idx] = self.success_epoch;
    }

    pub(super) fn record_transport_error(&mut self, idx: usize) {
        self.states[idx] = QwpWsHostState::FailedThisRound;
        self.attempted_this_round[idx] = true;
    }

    pub(super) fn record_role_reject(&mut self, idx: usize, transient: bool) {
        self.states[idx] = if transient {
            QwpWsHostState::TransientReject
        } else {
            QwpWsHostState::RoleRejected
        };
        self.attempted_this_round[idx] = true;
    }

    pub(crate) fn record_mid_stream_failure(
        &mut self,
        idx: usize,
        reason: Option<ReconnectReason>,
    ) {
        if reason == Some(ReconnectReason::NotWritable) {
            self.states[idx] = QwpWsHostState::RoleRejected;
        } else if self.states[idx] == QwpWsHostState::Healthy {
            self.states[idx] = QwpWsHostState::FailedThisRound;
        }
    }

    pub(super) fn record_zone(&mut self, _idx: usize, _zone: Option<&str>) {
        // Rust is still client-zone-blind, which matches the spec's zone-unset
        // path: every endpoint remains in the Same tier.
    }
}

/// A single caller's endpoint walk. Pool borrowers share health and claims,
/// but a borrow must not count the same endpoint twice if a peer resets them.
#[derive(Default)]
struct QwpWsEndpointWalk {
    previous: Option<usize>,
    tried: Vec<bool>,
}

impl QwpWsEndpointWalk {
    fn claim_next(&mut self, health: &mut QwpWsHostHealthTracker) -> Option<usize> {
        if let Some(idx) = self.previous {
            // A successful first dial needs no per-walk allocation.
            self.tried.resize(health.states.len(), false);
            self.tried[idx] = true;
        } else if health.is_round_exhausted() {
            health.begin_round(true);
        }
        let idx = health.pick_next(&self.tried)?;
        health.attempted_this_round[idx] = true;
        self.previous = Some(idx);
        Some(idx)
    }
}

/// How [`connect_qwp_ws_endpoint_round`] reaches the health tracker.
///
/// Every tracker mutation/read goes through [`Self::with_tracker`], so an
/// implementation backed by a `Mutex` (the connection pool) acquires and
/// releases the lock *per operation*. The blocking `establish_connection`
/// between those operations therefore runs with **no** health lock held —
/// the fix for the pool's head-of-line blocking, where a single slow /
/// black-holed connect used to stall every other borrow and every dead-sender
/// return that needed the same lock. Single-connection drivers that own the
/// tracker by value implement this as a direct in-place mutation with no
/// locking.
pub(crate) trait QwpWsHealthAccess {
    fn with_tracker<R>(&mut self, f: impl FnOnce(&mut QwpWsHostHealthTracker) -> R) -> R;
}

/// Owned-tracker accessor: the single-connection background / SFA / reconnect
/// drivers hold the tracker by value, so there is no lock to take.
impl QwpWsHealthAccess for &mut QwpWsHostHealthTracker {
    fn with_tracker<R>(&mut self, f: impl FnOnce(&mut QwpWsHostHealthTracker) -> R) -> R {
        f(self)
    }
}

/// Pool accessor: locks the shared tracker for the duration of a single
/// tracker operation only, never across the blocking connect.
pub(crate) struct LockedQwpWsHealth<'a> {
    mutex: &'a Mutex<QwpWsHostHealthTracker>,
}

impl<'a> LockedQwpWsHealth<'a> {
    pub(crate) fn new(mutex: &'a Mutex<QwpWsHostHealthTracker>) -> Self {
        Self { mutex }
    }
}

impl QwpWsHealthAccess for LockedQwpWsHealth<'_> {
    fn with_tracker<R>(&mut self, f: impl FnOnce(&mut QwpWsHostHealthTracker) -> R) -> R {
        // Poison-tolerant like the pool's other lock helpers: a panic in
        // another thread's short locked region must not turn every subsequent
        // borrow/return into a panic.
        let mut guard = self.mutex.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

pub(crate) struct QwpWsConnectRoundSuccess {
    pub(crate) endpoint_idx: usize,
    pub(crate) stream: WsStream,
    pub(crate) negotiated_version: u8,
    pub(crate) server_max_batch_size: usize,
    pub(crate) leftover: Vec<u8>,
}

pub(crate) fn qwp_ws_configured_endpoints(
    host: &str,
    port: &str,
    qwp_ws: &QwpWsConfig,
) -> Arc<[QwpWsEndpoint]> {
    if qwp_ws.endpoints.is_empty() {
        Arc::from([QwpWsEndpoint::new(host.to_string(), port.to_string())])
    } else {
        Arc::from(qwp_ws.endpoints.to_vec())
    }
}

pub(crate) fn is_qwp_ws_role_reject_error(err: &crate::Error) -> bool {
    err.qwp_ws_role_reject().is_some()
}

fn qwp_ws_role_reject_is_transient(err: &crate::Error) -> bool {
    err.qwp_ws_role_reject()
        .is_some_and(|role_reject| role_reject.is_transient())
}

fn qwp_ws_role_reject_zone(err: &crate::Error) -> Option<&str> {
    err.qwp_ws_role_reject()
        .and_then(|role_reject| role_reject.zone.as_deref())
}

fn qwp_ws_all_endpoints_unreachable_error(
    endpoints: &[QwpWsEndpoint],
    last_failure: Option<(usize, crate::Error)>,
) -> crate::Error {
    match last_failure {
        Some((idx, err)) => {
            let msg = format!(
                "QWP/WebSocket all endpoints unreachable; last endpoint {}:{} failed: {}",
                endpoints[idx].host, endpoints[idx].port, err
            );
            err.reclassified(crate::ErrorCode::SocketError, msg)
        }
        None => error::fmt!(SocketError, "QWP/WebSocket all endpoints unreachable"),
    }
}

/// Establish a fresh QWP/WebSocket connection: TCP → optional TLS → HTTP
/// upgrade. Returns the connected stream, the version the server picked, and any
/// WebSocket bytes read after the HTTP upgrade response.
#[allow(clippy::too_many_arguments)]
pub(crate) fn establish_connection(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    connect_kind: QwpWsConnectKind,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<&str>,
    traffic_gate: Option<&TrafficGate>,
) -> crate::Result<(WsStream, codec::QwpWsHandshakeResult, Vec<u8>)> {
    let auth_timeout = *qwp_ws.auth_timeout;
    let request_timeout = *qwp_ws.request_timeout;
    let connect_timeout =
        effective_connect_timeout(connect_kind.bounded_dial(), *qwp_ws.connect_timeout);

    // Windows safety invariant: while the gate stores tcp's raw socket,
    // traffic_registration must drop before tcp. Keep tcp in this outer scope
    // until every fallible TLS/WebSocket setup step has completed.
    let mut tcp = connect_qwp_ws_tcp(host, port, request_timeout, connect_timeout, traffic_gate)?;
    let traffic_registration = traffic_gate
        .map(|gate| gate.register(tcp.tcp()))
        .transpose()
        .map_err(|io| {
            error::fmt!(
                SocketError,
                "Could not register QWP/WebSocket traffic shutdown handle: {}",
                io
            )
        })?;

    // RFC 9110: an IPv6 literal in a Host header must be bracketed.
    let header_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let host_header = if (use_tls && port == "443") || (!use_tls && port == "80") {
        header_host
    } else {
        format!("{header_host}:{port}")
    };

    let max_version = *qwp_ws.max_protocol_version;
    let client_id = qwp_ws.client_id.as_deref();
    let request_durable_ack = *qwp_ws.request_durable_ack;
    let owned_by = qwp_ws.owned_by.as_deref();

    let (stream, handshake_result, leftover) = if use_tls {
        let tls = tls_settings.ok_or_else(|| {
            error::fmt!(ConfigError, "TLS settings missing for QWP/WebSocket Secure")
        })?;
        let cfg: Arc<rustls::ClientConfig> = configure_tls(tls)?;
        let server_name = host
            .to_string()
            .try_into()
            .map_err(|e| error::fmt!(TlsError, "Invalid TLS server name {:?}: {}", host, e))?;
        let mut conn = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| error::fmt!(TlsError, "TLS handshake setup failed: {}", e))?;
        tcp.tcp()
            .set_read_timeout(Some(QWP_WS_TLS_HANDSHAKE_TIMEOUT))
            .ok();
        tcp.tcp()
            .set_write_timeout(Some(QWP_WS_TLS_HANDSHAKE_TIMEOUT))
            .ok();
        complete_qwp_ws_tls_handshake(&mut conn, &mut tcp, QWP_WS_TLS_HANDSHAKE_TIMEOUT)?;
        tcp.tcp().set_read_timeout(Some(request_timeout)).ok();
        tcp.tcp().set_write_timeout(Some(request_timeout)).ok();
        // The shared `upgrade()` does both the request write and the
        // response read in one call. Switch SO_RCVTIMEO to `auth_timeout`
        // first: the write happens immediately (doesn't depend on
        // read_timeout), and the response read is what auth_timeout bounds.
        tcp.tcp().set_read_timeout(Some(auth_timeout)).ok();
        let extras = codec::qwp_extra_headers(
            auth_header,
            max_version,
            client_id,
            request_durable_ack,
            owned_by,
        );
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        let handshake =
            crate::ws::handshake::upgrade(&mut tls_stream, &host_header, codec::WS_PATH, &extras)
                .map_err(|err| codec::handshake_error_to_ingress(err, auth_header))?;
        let handshake_result = codec::validate_qwp_handshake_headers(
            &handshake.headers,
            max_version,
            request_durable_ack,
        )?;
        codec::validate_owned_by_echo(&handshake.headers, owned_by, host, port)?;
        let leftover = handshake.leftover;
        (
            WsStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))),
            handshake_result,
            leftover,
        )
    } else {
        tcp.tcp().set_read_timeout(Some(auth_timeout)).ok();
        let extras = codec::qwp_extra_headers(
            auth_header,
            max_version,
            client_id,
            request_durable_ack,
            owned_by,
        );
        let handshake =
            crate::ws::handshake::upgrade(&mut tcp, &host_header, codec::WS_PATH, &extras)
                .map_err(|err| codec::handshake_error_to_ingress(err, auth_header))?;
        let handshake_result = codec::validate_qwp_handshake_headers(
            &handshake.headers,
            max_version,
            request_durable_ack,
        )?;
        codec::validate_owned_by_echo(&handshake.headers, owned_by, host, port)?;
        let leftover = handshake.leftover;
        (WsStream::Plain(tcp), handshake_result, leftover)
    };

    stream
        .set_timeouts(Some(request_timeout), Some(request_timeout))
        .ok();

    if let Some(registration) = traffic_registration {
        registration.keep();
    }
    Ok((stream, handshake_result, leftover))
}

/// Whether a provider acquisition failed only because the transport's own
/// traffic gate shut down (the user closed or dropped the sender): a normal
/// close, not a credential outage, so it must not be narrated as one.
fn provider_cancelled_by_shutdown(err: &crate::Error, traffic_gate: Option<&TrafficGate>) -> bool {
    traffic_gate.is_some_and(TrafficGate::is_shutdown)
        && crate::token_provider::is_provider_shutdown_error(err)
}

fn acquire_qwp_ws_provider_header(
    provider: &crate::token_provider::TokenProvider,
    connect_kind: QwpWsConnectKind,
    traffic_gate: Option<&TrafficGate>,
) -> crate::Result<String> {
    // Without a traffic gate (manual progress) the pull runs on the thread
    // driving progress, which may be an ACK wait inside one of the auth's
    // callbacks: record a failed pull there so that wait can be rejected.
    match traffic_gate {
        Some(gate) if connect_kind.bounded_dial() => {
            provider.bearer_header_isolated_until(|| gate.is_shutdown())
        }
        // A manual-progress reconnect, or a manual orphan drainer's connect,
        // runs inside the caller's `drive_once`, `wait`, `close_drain` or a
        // `flush` waiting for queue space. Their deadlines are checked only
        // between attempts, so a refreshing provider's cold wait (30 s by
        // default) would overrun them. Fail the attempt at once instead: the
        // provider's refresher keeps fetching, and a later attempt pulls again.
        None if connect_kind.bounded_dial() => provider.bearer_header_on_caller_without_waiting(),
        _ => provider.bearer_header_on_caller(),
    }
}

/// Acquires a Bearer header for a managed QWP write connect round within
/// `overall_deadline` and the managed cancellation boundary (`root_abort` and
/// optional `traffic_gate`).
///
/// Always uses isolated acquisition (or cancellation-aware refreshing waits) so
/// a blocking provider can never hold a managed connect or pool borrow past
/// its connect budget or cancellation, while preserving callback-reentrancy
/// checks inside `TokenProvider::bearer_header_isolated_until`.
fn acquire_managed_qwp_ws_provider_header(
    provider: &crate::token_provider::TokenProvider,
    overall_deadline: Instant,
    traffic_gate: Option<&TrafficGate>,
    root_abort: &LookupAbortHandle,
) -> crate::Result<String> {
    if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
        return Err(crate::Error::new(
            crate::ErrorCode::Cancelled,
            "managed QWP write connect cancelled",
        ));
    }
    if Instant::now() >= overall_deadline {
        return Err(crate::Error::new(
            crate::ErrorCode::ConnectTimeout,
            "managed QWP write connect budget exhausted during token acquisition",
        ));
    }
    let result = provider.bearer_header_isolated_until(|| {
        root_abort.is_aborted()
            || traffic_gate.is_some_and(TrafficGate::is_shutdown)
            || Instant::now() >= overall_deadline
    });
    if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
        return Err(crate::Error::new(
            crate::ErrorCode::Cancelled,
            "managed QWP write connect cancelled",
        ));
    }
    match result {
        Err(err)
            if crate::token_provider::is_provider_shutdown_error(&err)
                && Instant::now() >= overall_deadline =>
        {
            Err(crate::Error::new(
                crate::ErrorCode::ConnectTimeout,
                "managed QWP write connect budget exhausted during token acquisition",
            ))
        }
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_qwp_ws_endpoint_round<A: QwpWsHealthAccess>(
    endpoints: &Arc<[QwpWsEndpoint]>,
    mut health: A,
    previous_idx: &mut Option<usize>,
    previous_failure: Option<ReconnectReason>,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    connect_kind: QwpWsConnectKind,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<&str>,
    events: Option<&crate::ingress::conn_events::ConnectionEventSource>,
    traffic_gate: Option<&TrafficGate>,
) -> crate::Result<QwpWsConnectRoundSuccess> {
    // Background (orphan-drainer) walks never narrate: reporting their
    // failures would claim an outage against an endpoint the foreground
    // may be healthily using. Mirrors the Java sender's `if (!background)`
    // guards; health tracking is recorded either way.
    let events = if connect_kind.is_background() {
        None
    } else {
        events
    };
    if let Some(idx) = previous_idx.take() {
        health.with_tracker(|t| t.record_mid_stream_failure(idx, previous_failure));
    }

    // A token provider (e.g. OIDC) is pulled fresh on every (re)connect round,
    // overriding the static basic/token header, so a long-lived sender keeps a
    // valid Bearer as the token rotates. Provider acquisition/validation failures
    // are normally retryable SocketErrors: the next invocation may recover, and
    // accepted store-and-forward frames must remain drainable. An InvalidApiCall
    // from the callback is a caller-contract violation and arrives re-coded as a
    // terminal ConfigError (`classify_provider_error`). Server authentication
    // rejections happen later in the handshake and end the round with an
    // AuthError: terminal before the first connection, retried by a sender that
    // has connected (`reconnect_error_is_terminal_when_established`).
    let mut provided_header = match qwp_ws.token_provider.as_ref() {
        Some(provider) => {
            let acquired = acquire_qwp_ws_provider_header(provider, connect_kind, traffic_gate);
            // Narrate before propagating. This returns above the endpoint loop,
            // so `auth_failed` (inside it) and `all_endpoints_unreachable`
            // (after it) are both unreachable from here: without this the round
            // produces no event and no log at all. Combined with a retryable
            // provider error and a reconnect budget that restarts each round,
            // the caller would otherwise observe an indefinite silent stall
            // whose first symptom is unrelated store backpressure.
            Some(acquired.map_err(|err| {
                if provider_cancelled_by_shutdown(&err, traffic_gate) {
                    log::debug!(
                        "questdb: QWP/WebSocket token provider acquisition \
                         abandoned because the transport is shutting down"
                    );
                    return err;
                }
                match events {
                    // Foreground rounds narrate; background (orphan-drainer)
                    // walks deliberately do not, so as not to claim an outage
                    // against an endpoint the foreground may be using happily.
                    Some(events) => {
                        events.token_provider_failed(None, &err, events.next_attempt());
                        log::warn!(
                            "questdb: QWP/WebSocket token provider failed before \
                             dialling any endpoint; abandoning this connection \
                             round: {err}"
                        );
                    }
                    None => log::debug!(
                        "questdb: QWP/WebSocket token provider failed on a \
                         background walk: {err}"
                    ),
                }
                err
            })?)
        }
        None => None,
    };
    let static_auth_header = auth_header;

    let mut last_role_mismatch = None;
    let mut last_transport_failure: Option<(usize, crate::Error)> = None;
    let mut role_reject_count = 0usize;
    let mut version_reject_count = 0usize;
    let mut last_version_reject = None;

    // Pick + claim under the lock, then drop it for the blocking connect, then
    // re-acquire only to record the outcome. The lock is never held across
    // `establish_connection`.
    //
    // Reset (if needed) and claim under one tracker lock so a concurrent
    // borrower cannot take the just-reset round before this walk's first pick.
    let mut walk = QwpWsEndpointWalk::default();
    let mut auth_rotation_retry_used = false;
    while let Some(idx) = health.with_tracker(|t| walk.claim_next(t)) {
        let endpoint = &endpoints[idx];
        let mut connected = establish_connection(
            &endpoint.host,
            &endpoint.port,
            use_tls,
            tls_settings.clone(),
            connect_kind,
            qwp_ws,
            provided_header.as_deref().or(static_auth_header),
            traffic_gate,
        );
        // A credential can expire during DNS/TCP/TLS setup. Resolve once more
        // after a definite 401 and replay this endpoint only when the rotating
        // provider actually supplies a changed header. Static credentials, 403,
        // unchanged values, and a second 401 end the round, as does a 401
        // whose Bearer challenge names an error other than `invalid_token`
        // (spec §8.2): a new token cannot fix `insufficient_scope`.
        if matches!(&connected, Err(err) if err.upgrade_401_allows_token_refresh())
            && !auth_rotation_retry_used
            && let Some(provider) = qwp_ws.token_provider.as_ref()
        {
            auth_rotation_retry_used = true;
            // Name the rejected token, so a cache-first provider such as
            // `OidcDeviceAuth` refreshes it rather than handing it back.
            let rotated = match crate::token_provider::with_rejected_credential(
                provided_header.as_deref(),
                || acquire_qwp_ws_provider_header(provider, connect_kind, traffic_gate),
            ) {
                Ok(rotated) => rotated,
                Err(err) => {
                    // A credential was already presented to this endpoint. Keep
                    // the provider's retryable/terminal classification and OIDC
                    // detail, but do not report a pre-dial failure or lose the
                    // server rejection that prompted the second acquisition.
                    let code = err.code();
                    let message = format!(
                        "QWP/WebSocket credential rejected with HTTP 401 at {}:{}; \
                         token provider failed to refresh it: {}",
                        endpoint.host,
                        endpoint.port,
                        err.msg()
                    );
                    let shutdown = provider_cancelled_by_shutdown(&err, traffic_gate);
                    let err = err.reclassified(code, message);
                    if let Some(events) = events.filter(|_| !shutdown) {
                        events.token_provider_failed(
                            Some((&endpoint.host, &endpoint.port)),
                            &err,
                            events.next_attempt(),
                        );
                    }
                    return Err(err);
                }
            };
            if Some(rotated.as_str()) != provided_header.as_deref() {
                provided_header = Some(rotated);
                connected = establish_connection(
                    &endpoint.host,
                    &endpoint.port,
                    use_tls,
                    tls_settings.clone(),
                    connect_kind,
                    qwp_ws,
                    provided_header.as_deref(),
                    traffic_gate,
                );
            }
        }
        if traffic_gate.is_some_and(TrafficGate::is_shutdown) {
            return Err(match connected {
                Ok(_) => error::fmt!(
                    SocketError,
                    "QWP/WebSocket runner is shutting down during connect"
                ),
                Err(err) => err,
            });
        }
        match connected {
            Ok((stream, handshake_result, leftover)) => {
                health.with_tracker(|t| t.record_success(idx));
                *previous_idx = Some(idx);
                return Ok(QwpWsConnectRoundSuccess {
                    endpoint_idx: idx,
                    stream,
                    negotiated_version: handshake_result.version,
                    server_max_batch_size: handshake_result.server_max_batch_size,
                    leftover,
                });
            }
            Err(err) if err.code() == crate::ErrorCode::AuthError => {
                if let Some(events) = events {
                    events.auth_failed(&endpoint.host, &endpoint.port, &err, events.next_attempt());
                }
                return Err(err);
            }
            Err(err) if is_qwp_ws_role_reject_error(&err) => {
                role_reject_count += 1;
                let role_reject = err.qwp_ws_role_reject().cloned();
                let zone = qwp_ws_role_reject_zone(&err).map(str::to_string);
                let transient = qwp_ws_role_reject_is_transient(&err);
                health.with_tracker(|t| {
                    t.record_zone(idx, zone.as_deref());
                    t.record_role_reject(idx, transient);
                });
                let mut err = error::fmt!(
                    RoleMismatch,
                    "QWP/WebSocket role mismatch at {}:{}: {}",
                    endpoint.host,
                    endpoint.port,
                    err
                );
                if let Some(role_reject) = role_reject {
                    err = err.with_qwp_ws_role_reject(role_reject);
                }
                if let Some(events) = events {
                    events.connect_attempt_failed(
                        &endpoint.host,
                        &endpoint.port,
                        &err,
                        events.next_attempt(),
                    );
                }
                last_role_mismatch = Some(err);
            }
            Err(err) => {
                health.with_tracker(|t| t.record_transport_error(idx));
                if let Some(events) = events {
                    events.connect_attempt_failed(
                        &endpoint.host,
                        &endpoint.port,
                        &err,
                        events.next_attempt(),
                    );
                }
                if err.code() == crate::ErrorCode::ProtocolVersionError {
                    version_reject_count += 1;
                    last_version_reject = Some((idx, err));
                } else {
                    last_transport_failure = Some((idx, err));
                }
            }
        }
    }

    if let Some((idx, err)) = last_version_reject {
        // A capability failure is terminal only if this walk saw it on every
        // configured endpoint. A previous connection or another pool borrower
        // may already have claimed some endpoints in the shared round.
        if version_reject_count == endpoints.len() {
            return Err(err);
        }
        if last_role_mismatch.is_none() && last_transport_failure.is_none() {
            // Keep a partial walk retryable, but report the actual upgrade
            // failure rather than announcing that all endpoints are unreachable.
            let endpoint = &endpoints[idx];
            let msg = format!(
                "QWP/WebSocket partial connection round; last endpoint {}:{} failed: {err}",
                endpoint.host, endpoint.port
            );
            return Err(err.reclassified(crate::ErrorCode::SocketError, msg));
        }
    }
    if qwp_ws.request_durable_ack.is_enabled() && role_reject_count == endpoints.len() {
        let role_reject = last_role_mismatch
            .as_ref()
            .and_then(|err| err.qwp_ws_role_reject().cloned());
        let mut err = error::fmt!(
            ProtocolVersionError,
            "WebSocket upgrade failed: server did not enable durable ACK; all endpoints rejected by role"
        );
        if let Some(role_reject) = role_reject {
            err = err.with_qwp_ws_role_reject(role_reject);
        }
        return Err(err);
    }
    if let Some(err) = last_role_mismatch {
        return Err(err);
    }
    let err = qwp_ws_all_endpoints_unreachable_error(endpoints, last_transport_failure);
    if let Some(events) = events {
        events.all_endpoints_unreachable(&err);
    }
    Err(err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_qwp_ws(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
) -> crate::Result<SyncProtocolHandler> {
    let mut state =
        connect_qwp_ws_background_state(host, port, use_tls, tls_settings, qwp_ws, auth_header)?;
    // Row background sender: the encoder is the delta encode surface, so it owns
    // the slot's persisted symbol dictionary for write-ahead. (The column sender
    // claims it in new_store_and_forward instead; the two are mutually exclusive.)
    let persisted = state.persisted_symbol_dict.take();
    state.encoder.set_persisted_symbol_dict(persisted);
    // The row encoder was already seeded from the recovered entries inside
    // connect_qwp_ws_background_state (and the driver mirror seeds from the send
    // core / pending_connect, not from here), so the copy kept in the handler
    // state is dead weight for the row path -- free it.
    let _ = std::mem::take(&mut state.recovered_dict_entries);
    Ok(SyncProtocolHandler::SyncQwpWs(Box::new(state)))
}

/// Fallible copy of a recovered-dictionary byte region. A ~2 GiB recovery must
/// surface an error, not abort the host via an infallible `to_vec`/`clone` -- that
/// would defeat the fallible `try_reserve`/`MAX_FILE_LEN` guard the side-file
/// reader already applies.
pub(super) fn try_dup_recovered(src: &[u8]) -> crate::Result<Vec<u8>> {
    #[cfg(test)]
    if should_fail_recovered_dict_copy_for_test() {
        return Err(error::fmt!(
            SocketError,
            "injected recovered symbol dictionary allocation failure"
        ));
    }
    let mut v = Vec::new();
    v.try_reserve_exact(src.len()).map_err(|_| {
        error::fmt!(
            SocketError,
            "recovered symbol dictionary is too large to allocate ({} bytes)",
            src.len()
        )
    })?;
    v.extend_from_slice(src);
    Ok(v)
}

/// Give one sender its own token-provider attachment: shared acquisition, but
/// a private callback-blocked state, so senders cloned from one pool or one
/// options object never see each other's failed reconnects. Orphan drainers
/// keep the unattached provider: nothing waits on their ACKs.
fn attach_qwp_ws_token_provider(qwp_ws: &QwpWsConfig) -> Option<QwpWsConfig> {
    let provider = qwp_ws.token_provider.as_ref()?;
    let mut attached = qwp_ws.clone();
    attached.token_provider = Some(provider.for_attachment());
    Some(attached)
}

pub(crate) fn connect_qwp_ws_background_state(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
) -> crate::Result<SyncQwpWsHandlerState> {
    let orphan_config = OrphanDrainerConfig::new(
        host,
        port,
        use_tls,
        tls_settings.clone(),
        qwp_ws,
        auth_header.clone(),
    );
    let attached = attach_qwp_ws_token_provider(qwp_ws);
    let qwp_ws = attached.as_ref().unwrap_or(qwp_ws);
    let server_max_batch_size = Arc::new(AtomicUsize::new(0));
    let traffic_gate = Arc::new(TrafficGate::default());
    let (
        mut runner,
        encoder,
        delta_dict_enabled,
        recovered_dict_entries,
        recovered_dict_count,
        persisted_symbol_dict,
    ) = if *qwp_ws.initial_connect_retry == QwpWsInitialConnectMode::Async {
        let mut queue = open_configured_qwp_ws_queue(qwp_ws)?;
        // Pull the slot's delta-dict state out of the queue before it moves into
        // the runner: whether delta is on, the recovered entries (to seed the
        // foreground dict + the I/O thread's catch-up mirror), and the side-file
        // handle (routed to the owning foreground for write-ahead).
        let delta_dict_enabled = queue.is_delta_dict_enabled();
        let recovered_dict_entries = try_dup_recovered(queue.recovered_symbol_dict_entries())?;
        let recovered_dict_count = queue.recovered_symbol_dict_count();
        let persisted_symbol_dict = queue.take_persisted_symbol_dict();
        // Async connect builds the send core lazily on the I/O thread; the driver
        // enables its catch-up mirror there (see drive_step). The encoder (used by
        // standalone ingress sender; dormant for the pooled core) delta-encodes on the same
        // condition, seeded from the recovered dictionary so new ids continue above
        // it. The side-file is left in the handler state for the owning foreground
        // to claim (standalone: connect_qwp_ws; pooled: new_store_and_forward).
        //
        // Validate the recovered dictionary SYNCHRONOUSLY here, *before* the runner
        // is spawned. `seed_global_dict` is the fallible validator
        // (`SymbolGlobalDict::seed`: duplicate / torn-tail rejection), and the
        // catch-up mirror the runner arms on connect seeds the SAME recovered bytes
        // verbatim (`SentDictMirror::seed` does not re-validate). A corrupt
        // dictionary must be rejected now -- before the I/O thread connects and
        // replays queued frames -- so the caller's `StoreResendRequired`
        // (`in_doubt == false`, "re-ingest from source") cannot surface only after
        // frames were already committed on the server, which would duplicate them.
        // This mirrors the pre-arm validation the orphan drainer already performs
        // (`qwp_ws_orphan.rs`) -- but note the two diverge on what they do with a
        // failure: this one fails construction, the drainer discards the rejected
        // entries and arms its mirror EMPTY so the drain bootstraps from the
        // stored frames' own delta sections (neither degrades to dense).
        // That asymmetry is deliberate and argued in `SymbolGlobalDict::seed`'s
        // docs; the short of it is that this path has a PRODUCER that would
        // otherwise mint ids the stored frames already reference, while
        // replay-only has none. `seed` can fail `SymbolDictFull` here as well as
        // `StoreResendRequired` -- a well-formed side-file written by a
        // higher-capped client -- and it leaves the dictionary partially seeded
        // either way, so continuing with it is never an option. Failing now
        // leaves the slot intact on disk for a client that can hold it
        // (`store_and_forward_file_mode_recovery_fails_when_the_recovered_dict_
        // exceeds_the_cap`).
        let mut encoder = QwpWsReplayEncoder::new(1);
        encoder.set_delta_dict_enabled(delta_dict_enabled);
        if delta_dict_enabled {
            encoder.seed_global_dict(&recovered_dict_entries, recovered_dict_count)?;
        }
        let pending_connect = QwpWsPendingConnect::new(
            host,
            port,
            use_tls,
            tls_settings,
            qwp_ws,
            auth_header,
            *qwp_ws.request_durable_ack,
            Arc::clone(&server_max_batch_size),
            Arc::clone(&traffic_gate),
            delta_dict_enabled,
            try_dup_recovered(&recovered_dict_entries)?,
            recovered_dict_count,
        );
        let runner = SyncQwpWsRunner::try_start_pending_connect(
            queue,
            pending_connect,
            *qwp_ws.sf_append_deadline,
            *qwp_ws.error_inbox_capacity,
            qwp_ws.rejection_sink.clone(),
            LookupAbortHandle::new(),
        )?;
        (
            runner,
            encoder,
            delta_dict_enabled,
            recovered_dict_entries,
            recovered_dict_count,
            persisted_symbol_dict,
        )
    } else {
        let mut parts = open_qwp_ws_parts(
            host,
            port,
            use_tls,
            tls_settings,
            qwp_ws,
            auth_header,
            Arc::clone(&server_max_batch_size),
            Some(Arc::clone(&traffic_gate)),
        )?;
        // Delta symbol dictionaries: memory mode always (the in-process ring is
        // replayed and the I/O thread re-registers the whole dictionary via a
        // catch-up frame on reconnect); file mode iff the persisted side-file
        // opened (its recovered entries seed the encoder dict + driver mirror so
        // ids continue above them). This branch runs for the standalone
        // ingress sender and for pool borrows whose initial connect is not
        // forced async — any non-lazy pool, including the default Off mode;
        // the encoder is live only for the standalone sender and stays
        // dormant for the pooled core.
        // Encoder and mirror enable together to stay in lockstep.
        let delta_dict_enabled = parts.delta_dict_enabled;
        parts.encoder.set_delta_dict_enabled(delta_dict_enabled);
        if delta_dict_enabled {
            parts
                .encoder
                .seed_global_dict(&parts.recovered_dict_entries, parts.recovered_dict_count)?;
            parts
                .send_core
                .enable_delta_dict(&parts.recovered_dict_entries, parts.recovered_dict_count);
        }
        let runner = SyncQwpWsRunner::try_start_with_append_deadline(
            parts.store,
            parts.send_core,
            *qwp_ws.sf_append_deadline,
            traffic_gate,
            LookupAbortHandle::new(),
        )?;
        (
            runner,
            parts.encoder,
            delta_dict_enabled,
            parts.recovered_dict_entries,
            parts.recovered_dict_count,
            parts.persisted_symbol_dict,
        )
    };
    runner.has_sf_dir = qwp_ws.sf_dir.is_some();
    let orphan_candidates = orphan_candidates(qwp_ws);
    let orphan_pool = OrphanDrainerPool::start(
        orphan_candidates,
        *qwp_ws.max_background_drainers,
        orphan_config,
    );

    Ok(SyncQwpWsHandlerState {
        encoder,
        runner,
        server_max_batch_size,
        request_durable_ack: *qwp_ws.request_durable_ack,
        token_provider: qwp_ws.token_provider.clone(),
        sfa_frame_payload_cap: segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        sfa_frame_split_target: two_frame_segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        orphan_pool,
        close_drain_timeout: *qwp_ws.close_flush_timeout,
        delta_dict_enabled,
        recovered_dict_entries,
        recovered_dict_count,
        persisted_symbol_dict,
        sfa_split_deferral_enabled: qwp_ws.sf_dir.is_none(),
    })
}

/// Connected managed QWP/WebSocket primary stream plus verified Seam 2 metadata.
pub(crate) struct ManagedWriteConnectSuccess {
    pub(crate) stream: WsStream,
    pub(crate) negotiated_version: u8,
    pub(crate) server_max_batch_size: usize,
    pub(crate) leftover: Vec<u8>,
    #[allow(dead_code)] // Consumed by ColumnConn::from_round_stream.
    pub(crate) binding: Arc<Binding>,
    pub(crate) endpoint_host: String,
    pub(crate) endpoint_port: String,
}

/// Shared coordinator discovery inputs for standalone and pooled managed writers.
#[allow(dead_code)] // Consumed by ingress builders and pool wiring.
#[derive(Clone)]
pub(crate) struct ManagedQwpWsInputs {
    pub(crate) client: Arc<dyn DiscoveryClient>,
    pub(crate) roots: Arc<TlsRootsReloader>,
    pub(crate) attach_delay: Duration,
}

struct ManagedTlsAbortableStream<'a> {
    tls: rustls::ClientConnection,
    tcp: AbortableTcpStream<'a>,
}

impl Read for ManagedTlsAbortableStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).read(buf)
    }
}

impl Write for ManagedTlsAbortableStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).flush()
    }
}

struct ConnectAbortGuard(LookupAbortHandle);

impl Drop for ConnectAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct AttemptAbortSlotGuard<'a> {
    slot: &'a Arc<Mutex<Option<LookupAbortHandle>>>,
}

impl<'a> AttemptAbortSlotGuard<'a> {
    fn install(
        slot: &'a Arc<Mutex<Option<LookupAbortHandle>>>,
        attempt_abort: LookupAbortHandle,
    ) -> Self {
        let mut guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(attempt_abort);
        drop(guard);
        Self { slot }
    }
}

impl Drop for AttemptAbortSlotGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }
}

fn classify_managed_abort(
    attempt: ConnectAttempt,
    root_abort: &LookupAbortHandle,
    traffic_gate: Option<&TrafficGate>,
    stage: &str,
) -> crate::Error {
    if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
        return crate::Error::new(
            crate::ErrorCode::Cancelled,
            format!("managed QWP write {stage} cancelled"),
        );
    }
    match attempt.commit_before_write() {
        Err(err) => err,
        Ok(()) => crate::Error::new(
            crate::ErrorCode::Cancelled,
            format!("managed QWP write {stage} cancelled"),
        ),
    }
}

fn map_managed_io_error(
    io_err: std::io::Error,
    attempt: ConnectAttempt,
    root_abort: &LookupAbortHandle,
    traffic_gate: Option<&TrafficGate>,
    stage: &str,
) -> crate::Error {
    if is_abort_io_error(&io_err) {
        return classify_managed_abort(attempt, root_abort, traffic_gate, stage);
    }
    if is_tls_io_error(&io_err) {
        return crate::Error::new(
            crate::ErrorCode::TlsError,
            format!("managed QWP write {stage} TLS error: {io_err}"),
        );
    }
    if io_err.kind() == ErrorKind::TimedOut {
        return crate::Error::new(
            crate::ErrorCode::ConnectTimeout,
            format!("managed QWP write {stage} timed out: {io_err}"),
        );
    }
    crate::Error::new(
        crate::ErrorCode::SocketError,
        format!("managed QWP write {stage} failed: {io_err}"),
    )
}

fn managed_write_error_is_retryable_in_round(err: &crate::Error) -> bool {
    match err.code() {
        crate::ErrorCode::DiscoveryUnavailable
        | crate::ErrorCode::CouldNotResolveAddr
        | crate::ErrorCode::SocketError
        | crate::ErrorCode::ConnectTimeout => true,
        crate::ErrorCode::ManagedHandshakeRefused => err
            .managed_handshake_refusal()
            .is_some_and(|refusal| refusal.is_retriable()),
        _ => false,
    }
}

/// Selects the retryable error to retain or return when an attempt or round ends.
///
/// When `budget_expired` is true (remaining budget cannot cover the next backoff
/// sleep or the deadline was reached):
/// - If the final attempt ended only with a generic expiry error
///   (`DiscoveryUnavailable` or `ConnectTimeout`), preserve a prior specific
///   `ManagedHandshakeRefused` instead of overwriting it.
/// - If the final attempt ended only because a retry `lookup_fresh` timed out
///   against the exhausted connect budget (`is_discovery_lookup_budget_timeout()`),
///   preserve any prior non-`DiscoveryUnavailable` data-plane error
///   (`ConnectTimeout`, `SocketError`, etc.) so a healthy coordinator is not
///   falsely blamed for connect-budget exhaustion.
pub(crate) fn select_managed_write_retryable_error(
    prior: Option<crate::Error>,
    current: crate::Error,
    budget_expired: bool,
) -> crate::Error {
    if budget_expired && let Some(prev) = prior {
        if matches!(
            current.code(),
            crate::ErrorCode::DiscoveryUnavailable | crate::ErrorCode::ConnectTimeout
        ) && prev.code() == crate::ErrorCode::ManagedHandshakeRefused
        {
            return prev;
        }
        if current.is_discovery_lookup_budget_timeout()
            && prev.code() != crate::ErrorCode::DiscoveryUnavailable
        {
            return prev;
        }
    }
    current
}

fn managed_write_retry_sleep(backoff: Duration) -> Duration {
    let hi_ms = backoff.as_millis().clamp(
        QWP_WS_DISCOVERY_RETRY_MIN_BACKOFF.as_millis(),
        QWP_WS_DISCOVERY_RETRY_MAX_BACKOFF.as_millis(),
    ) as u64;
    let lo_ms = (hi_ms / 2).max(QWP_WS_DISCOVERY_RETRY_MIN_BACKOFF.as_millis() as u64);
    let sleep_ms = if lo_ms >= hi_ms {
        lo_ms
    } else {
        rand::rng().random_range(lo_ms..=hi_ms)
    };
    Duration::from_millis(sleep_ms)
}

fn register_managed_traffic_handle<'a>(
    tcp: &TcpStream,
    traffic_gate: Option<&'a TrafficGate>,
    root_abort: &LookupAbortHandle,
) -> crate::Result<Option<TrafficRegistration<'a>>> {
    let registration = traffic_gate
        .map(|gate| gate.register(tcp))
        .transpose()
        .map_err(|io| {
            if traffic_gate.is_some_and(TrafficGate::is_shutdown) || root_abort.is_aborted() {
                crate::Error::new(
                    crate::ErrorCode::Cancelled,
                    "managed QWP write connect cancelled during traffic registration",
                )
            } else {
                error::fmt!(
                    SocketError,
                    "Could not register managed QWP/WebSocket traffic shutdown handle: {}",
                    io
                )
            }
        })?;
    if traffic_gate.is_some_and(TrafficGate::is_shutdown) || root_abort.is_aborted() {
        return Err(crate::Error::new(
            crate::ErrorCode::Cancelled,
            "managed QWP write connect cancelled during traffic registration",
        ));
    }
    Ok(registration)
}

#[cfg(test)]
type BeforePost101CommitHook = Box<dyn FnMut()>;

#[cfg(test)]
thread_local! {
    static BEFORE_POST_101_COMMIT_HOOK: std::cell::RefCell<Option<BeforePost101CommitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct BeforePost101CommitHookGuard;

#[cfg(test)]
impl BeforePost101CommitHookGuard {
    fn new(hook: BeforePost101CommitHook) -> Self {
        BEFORE_POST_101_COMMIT_HOOK.with(|cell| *cell.borrow_mut() = Some(hook));
        Self
    }
}

#[cfg(test)]
impl Drop for BeforePost101CommitHookGuard {
    fn drop(&mut self) {
        BEFORE_POST_101_COMMIT_HOOK.with(|cell| {
            let _ = cell.borrow_mut().take();
        });
    }
}

#[cfg(test)]
fn invoke_before_post_101_commit_hook() {
    let mut hook = BEFORE_POST_101_COMMIT_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(ref mut f) = hook {
        f();
    }
    BEFORE_POST_101_COMMIT_HOOK.with(|cell| {
        if cell.borrow().is_none() {
            *cell.borrow_mut() = hook;
        }
    });
}

/// Dials, completes TLS with `binding.tls_identity` SAN verification and
/// unconditionally disabled client auth, validates the strict Seam 2 HTTP `101`
/// upgrade, and executes the atomic post-`101` fence commit check before any
/// QWP application byte is transmitted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn establish_managed_connection(
    attempt: ConnectAttempt,
    sync_fencer: Option<(&Arc<dyn DiscoveryClient>, &ManagedConnectFencer)>,
    roots: &TlsRootsReloader,
    addr_offset: &mut usize,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<&str>,
    deadline: Instant,
    traffic_gate: Option<&TrafficGate>,
    root_abort: &LookupAbortHandle,
) -> crate::Result<ManagedWriteConnectSuccess> {
    let settings = qwp_ws.validate_for_discovery()?;
    let binding = Arc::clone(attempt.binding());
    let abort = attempt.abort_handle().clone();

    // Enforce pre-dial header capacity, binding size caps, and outbound header
    // hygiene before opening any socket.
    let upgrade_req = ManagedQwpUpgradeRequest::build(
        Arc::clone(&binding),
        MAX_RESPONSE_HEADER_BYTES,
        *qwp_ws.max_protocol_version,
        qwp_ws.client_id.as_deref(),
        qwp_ws.owned_by.as_deref(),
        auth_header,
    )?;

    if root_abort.is_aborted()
        || traffic_gate.is_some_and(TrafficGate::is_shutdown)
        || abort.is_aborted()
    {
        return Err(classify_managed_abort(
            attempt,
            root_abort,
            traffic_gate,
            "pre-dial",
        ));
    }
    if Instant::now() >= deadline {
        return Err(crate::Error::new(
            crate::ErrorCode::ConnectTimeout,
            "managed QWP write connect deadline exceeded before dial",
        ));
    }

    let tls_cfg = match roots.client_config(deadline, &abort) {
        Ok(cfg) => cfg,
        Err(err) if err.code() == crate::ErrorCode::Cancelled => {
            return Err(classify_managed_abort(
                attempt,
                root_abort,
                traffic_gate,
                "TLS roots reload",
            ));
        }
        Err(err) => return Err(err),
    };

    let mut tls = rustls::ClientConnection::new(tls_cfg, binding.tls_identity.server_name())
        .map_err(|e| {
            crate::Error::new(
                crate::ErrorCode::TlsError,
                format!("managed QWP write TLS setup failed: {e}"),
            )
        })?;

    let dialed = match dial_qwp_origin(
        DialTarget {
            origin: &binding.qwp_origin,
            tls_identity: &binding.tls_identity,
        },
        addr_offset,
        deadline,
        &abort,
    ) {
        Ok(dialed) => dialed,
        Err(err) if err.code() == crate::ErrorCode::Cancelled => {
            return Err(classify_managed_abort(
                attempt,
                root_abort,
                traffic_gate,
                "TCP dial",
            ));
        }
        Err(err) => return Err(err),
    };
    let _ = dialed.tcp.tcp().set_nodelay(true);

    let mut tcp = match AbortableTcpStream::new(dialed.tcp, deadline, &abort) {
        Ok(tcp) => tcp,
        Err(err) if err.code() == crate::ErrorCode::Cancelled => {
            return Err(classify_managed_abort(
                attempt,
                root_abort,
                traffic_gate,
                "socket setup",
            ));
        }
        Err(err) => return Err(err),
    };

    while tls.is_handshaking() {
        if let Err(io_err) = tls.complete_io(&mut tcp) {
            return Err(map_managed_io_error(
                io_err,
                attempt,
                root_abort,
                traffic_gate,
                "TLS handshake",
            ));
        }
    }

    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        return Err(crate::Error::new(
            crate::ErrorCode::ConnectTimeout,
            "managed QWP write connect deadline exceeded before HTTP upgrade",
        ));
    }
    let upgrade_budget = clamp_discovery_phase_budget(settings.auth_timeout, remaining);
    let upgrade_deadline = saturating_deadline(now, upgrade_budget);
    tcp.set_phase_deadline(upgrade_deadline);

    let borrowed_headers: Vec<(&str, &str)> = upgrade_req
        .extra_headers()
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();

    let mut tls_stream = ManagedTlsAbortableStream { tls, tcp };
    let handshake = match upgrade_strict_managed_write(
        &mut tls_stream,
        upgrade_req.host_header(),
        upgrade_req.target_path(),
        &borrowed_headers,
        upgrade_deadline,
    ) {
        Ok(hs) => hs,
        Err(StrictHandshakeError::Config(err)) => return Err(err),
        Err(StrictHandshakeError::PreResponseEof) => {
            return Err(crate::Error::new(
                crate::ErrorCode::SocketError,
                "managed QWP WebSocket handshake closed before HTTP response",
            ));
        }
        Err(StrictHandshakeError::Protocol(msg)) => {
            return Err(ManagedQwpUpgradeRequest::classify_101_framing_error(&msg));
        }
        Err(StrictHandshakeError::HttpStatus(reject)) => {
            let hdr_pairs: Vec<(&str, &str)> = reject
                .headers
                .as_slice()
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str()))
                .collect();
            return Err(ManagedQwpUpgradeRequest::classify_non_101(
                reject.status,
                &hdr_pairs,
                &reject.body,
                auth_header,
            ));
        }
        Err(StrictHandshakeError::Io(io_err)) => {
            return Err(map_managed_io_error(
                io_err,
                attempt,
                root_abort,
                traffic_gate,
                "HTTP upgrade",
            ));
        }
    };

    let hdr_pairs: Vec<(&str, &str)> = handshake
        .headers
        .as_slice()
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_str()))
        .collect();
    let accepted = upgrade_req.validate_101_headers(&hdr_pairs)?;

    #[cfg(test)]
    invoke_before_post_101_commit_hook();

    // Synchronize the fencer against the shared hub's latest committed snapshot
    // (if backed by a hub) before the atomic post-101 commit check so a topology
    // change committed by another pooled lookup can never race past commit_before_write.
    if let Some((client, fencer)) = sync_fencer {
        match client.latest_snapshot() {
            Ok(Some(latest)) => {
                fencer.observe_watch_snapshot(latest)?;
            }
            Ok(None) => {}
            Err(err) => {
                if err.is_raft_history_fork() {
                    fencer.observe_raft_fork(err.clone());
                }
                return Err(err);
            }
        }
    }

    // Atomic post-101 fence commit check before any QWP byte can be transmitted.
    if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
        return Err(crate::Error::new(
            crate::ErrorCode::Cancelled,
            "managed QWP write connect cancelled before first write",
        ));
    }
    attempt.commit_before_write()?;

    let blocking_tcp = tls_stream.tcp.into_blocking()?;
    let traffic_registration =
        register_managed_traffic_handle(blocking_tcp.tcp(), traffic_gate, root_abort)?;

    let stream = WsStream::Tls(Box::new(rustls::StreamOwned::new(
        tls_stream.tls,
        blocking_tcp,
    )));
    let request_timeout = settings.request_timeout;
    stream
        .set_timeouts(Some(request_timeout), Some(request_timeout))
        .ok();
    if let Some(registration) = traffic_registration {
        registration.keep();
    }

    Ok(ManagedWriteConnectSuccess {
        stream,
        negotiated_version: accepted.negotiated_version,
        server_max_batch_size: accepted.server_max_batch_size,
        leftover: handshake.leftover,
        endpoint_host: binding.qwp_origin.host.clone(),
        endpoint_port: binding.qwp_origin.port.to_string(),
        binding,
    })
}

/// Runs one fenced managed write connect round over `client` (`CoordinatorDiscoveryClient`
/// or `SharedDiscoveryHub::shared_client()`), bounded by `min(connect_timeout, outer_budget)`.
///
/// Mints a connect-round `connect_abort = root_abort.child()` for the watch so a
/// per-attempt supersede cancels only `attempt_abort = connect_abort.child()` (stored in
/// `attempt_abort_slot`) while keeping the watch alive for Attempt #2. Permanent shutdown
/// trips `root_abort` and cascades to both the watch and active attempt in `< 50 ms`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_managed_write_round(
    client: &Arc<dyn DiscoveryClient>,
    fencer: &ManagedConnectFencer,
    roots: &TlsRootsReloader,
    attach_delay: Duration,
    attempt_abort_slot: &Arc<Mutex<Option<LookupAbortHandle>>>,
    addr_offset: &mut usize,
    connect_kind: QwpWsConnectKind,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<&str>,
    events: Option<&crate::ingress::conn_events::ConnectionEventSource>,
    traffic_gate: Option<&TrafficGate>,
    root_abort: &LookupAbortHandle,
    outer_budget: Option<Duration>,
) -> crate::Result<ManagedWriteConnectSuccess> {
    let events = if connect_kind.is_background() {
        None
    } else {
        events
    };

    let settings = qwp_ws.validate_for_discovery()?;
    let connect_timeout = settings.connect_timeout;

    if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
        return Err(crate::Error::new(
            crate::ErrorCode::Cancelled,
            "managed QWP write connect cancelled",
        ));
    }

    let budget = match outer_budget {
        Some(outer) if outer.is_zero() => {
            let err = crate::Error::new(
                crate::ErrorCode::ConnectTimeout,
                "managed QWP write connect budget exhausted",
            );
            if let Some(events) = events {
                events.all_endpoints_unreachable(&err);
            }
            return Err(err);
        }
        Some(outer) => connect_timeout.min(outer),
        None => connect_timeout,
    };
    let overall_deadline = saturating_deadline(Instant::now(), budget);

    let connect_abort = root_abort.child();
    let listener = Arc::new(ManagedFencerWatchListener::new(fencer.clone()));
    // Declare `_watch_handle` before `_connect_abort_guard` so drop order aborts
    // `connect_abort` first and wakes the watch thread before `WatchHandle::drop` joins.
    let _watch_handle = match client.watch(
        None,
        attach_delay,
        listener,
        Some(connect_abort.clone()),
    ) {
        Ok(handle) => Some(handle),
        Err(err)
            if matches!(
                err.code(),
                crate::ErrorCode::Cancelled | crate::ErrorCode::ConfigError
            ) =>
        {
            return Err(err);
        }
        Err(_) => {
            warn_discovery_throttled(
                DiscoveryWarnEvent::ThreadSpawnDegraded,
                "managed write watch could not start; continuing with fresh lookup and post-101 commit fencing",
            );
            None
        }
    };
    let _connect_abort_guard = ConnectAbortGuard(connect_abort.clone());

    let mut provided_header: Option<Zeroizing<String>> = match qwp_ws.token_provider.as_ref() {
        Some(provider) => {
            let acquired = acquire_managed_qwp_ws_provider_header(
                provider,
                overall_deadline,
                traffic_gate,
                root_abort,
            );
            Some(Zeroizing::new(acquired.map_err(|err| {
                if err.code() == crate::ErrorCode::Cancelled
                    || provider_cancelled_by_shutdown(&err, traffic_gate)
                {
                    log::debug!(
                        "questdb: QWP/WebSocket token provider acquisition \
                         abandoned because the transport is shutting down"
                    );
                    return err;
                }
                match events {
                    Some(events) => {
                        events.token_provider_failed(None, &err, events.next_attempt());
                        log::warn!(
                            "questdb: QWP/WebSocket token provider failed before \
                             dialling any managed primary; abandoning this connection \
                             round: {err}"
                        );
                    }
                    None => log::debug!(
                        "questdb: QWP/WebSocket token provider failed on a \
                         background managed walk: {err}"
                    ),
                }
                err
            })?))
        }
        None => None,
    };

    let mut backoff = QWP_WS_DISCOVERY_RETRY_MIN_BACKOFF;
    let mut last_retryable_error: Option<crate::Error> = None;
    let mut auth_rotation_retry_used = false;
    let mut attempts = 0usize;

    loop {
        if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
            return Err(crate::Error::new(
                crate::ErrorCode::Cancelled,
                "managed QWP write connect cancelled",
            ));
        }

        let now = Instant::now();
        let remaining = overall_deadline.saturating_duration_since(now);
        if remaining.is_zero() && attempts > 0 {
            let err = last_retryable_error.unwrap_or_else(|| {
                crate::Error::new(
                    crate::ErrorCode::ConnectTimeout,
                    "managed QWP write connect budget exhausted",
                )
            });
            if let Some(events) = events {
                events.all_endpoints_unreachable(&err);
            }
            return Err(err);
        }
        attempts = attempts.saturating_add(1);

        let attempt_abort = connect_abort.child();
        let _slot_guard = AttemptAbortSlotGuard::install(attempt_abort_slot, attempt_abort.clone());

        let lookup_timeout = clamp_discovery_phase_budget(
            QWP_WS_DISCOVERY_LOOKUP_CAP,
            if remaining.is_zero() {
                Duration::from_millis(1)
            } else {
                remaining
            },
        );
        let outcome = client.lookup_fresh(lookup_timeout, &attempt_abort);
        let is_lookup_request_timeout = matches!(
            &outcome,
            crate::discovery::DiscoveryOutcome::Unavailable {
                reason: crate::discovery::ReasonCode::RequestTimeout,
                quorum_unavailable: false,
                ..
            }
        );

        let attempt = match fencer.begin_connect(outcome, attempt_abort) {
            Ok(attempt) => attempt,
            Err(err) => {
                if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
                    return Err(crate::Error::new(
                        crate::ErrorCode::Cancelled,
                        "managed QWP write connect cancelled",
                    ));
                }
                if err.code() != crate::ErrorCode::Cancelled
                    && let Some(events) = events
                {
                    events.connect_attempt_failed("", "", &err, events.next_attempt());
                }
                if err.code() == crate::ErrorCode::DiscoveryUnavailable {
                    drop(_slot_guard);
                    let now = Instant::now();
                    let rem = overall_deadline.saturating_duration_since(now);
                    let raw_sleep = managed_write_retry_sleep(backoff);
                    let budget_expired = rem <= raw_sleep;
                    let err = if budget_expired && is_lookup_request_timeout {
                        err.with_discovery_lookup_budget_timeout()
                    } else {
                        err
                    };
                    let selected = select_managed_write_retryable_error(
                        last_retryable_error.take(),
                        err,
                        budget_expired,
                    );
                    if budget_expired {
                        if let Some(events) = events {
                            events.all_endpoints_unreachable(&selected);
                        }
                        return Err(selected);
                    }
                    last_retryable_error = Some(selected);
                    let sleep_deadline = saturating_deadline(now, raw_sleep);
                    if connect_abort.sleep_until(sleep_deadline) {
                        return Err(crate::Error::new(
                            crate::ErrorCode::Cancelled,
                            "managed QWP write connect cancelled during backoff",
                        ));
                    }
                    backoff = double_duration(backoff).min(QWP_WS_DISCOVERY_RETRY_MAX_BACKOFF);
                    continue;
                }
                return Err(err);
            }
        };

        let endpoint_host = attempt.binding().qwp_origin.host.clone();
        let endpoint_port = attempt.binding().qwp_origin.port.to_string();
        let effective_auth = provided_header
            .as_deref()
            .map(String::as_str)
            .or(auth_header);

        let connected = establish_managed_connection(
            attempt,
            Some((client, fencer)),
            roots,
            addr_offset,
            qwp_ws,
            effective_auth,
            overall_deadline,
            traffic_gate,
            root_abort,
        );
        drop(_slot_guard);

        if root_abort.is_aborted() || traffic_gate.is_some_and(TrafficGate::is_shutdown) {
            return Err(crate::Error::new(
                crate::ErrorCode::Cancelled,
                "managed QWP write connect cancelled",
            ));
        }

        // Preserve single 401 refresh for rotating token providers / OIDC, then
        // loop immediately so the retry runs under a fresh fenced lookup.
        if matches!(&connected, Err(err) if err.upgrade_401_allows_token_refresh())
            && !auth_rotation_retry_used
            && let Some(provider) = qwp_ws.token_provider.as_ref()
        {
            auth_rotation_retry_used = true;
            let rotated = match crate::token_provider::with_rejected_credential(
                provided_header.as_deref().map(String::as_str),
                || {
                    acquire_managed_qwp_ws_provider_header(
                        provider,
                        overall_deadline,
                        traffic_gate,
                        root_abort,
                    )
                },
            ) {
                Ok(rotated) => Zeroizing::new(rotated),
                Err(err) => {
                    if err.code() == crate::ErrorCode::Cancelled
                        || provider_cancelled_by_shutdown(&err, traffic_gate)
                    {
                        return Err(err);
                    }
                    let code = err.code();
                    let message = format!(
                        "QWP/WebSocket credential rejected with HTTP 401 at {}:{}; \
                         token provider failed to refresh it: {}",
                        endpoint_host,
                        endpoint_port,
                        err.msg()
                    );
                    let err = err.reclassified(code, message);
                    if let Some(events) = events {
                        events.token_provider_failed(
                            Some((&endpoint_host, &endpoint_port)),
                            &err,
                            events.next_attempt(),
                        );
                    }
                    return Err(err);
                }
            };
            if Some(rotated.as_str()) != provided_header.as_deref().map(String::as_str) {
                provided_header = Some(rotated);
                continue;
            }
        }

        match connected {
            Ok(connected) => return Ok(connected),
            Err(err) if err.code() == crate::ErrorCode::AuthError => {
                if let Some(events) = events {
                    events.auth_failed(&endpoint_host, &endpoint_port, &err, events.next_attempt());
                }
                return Err(err);
            }
            Err(err) if managed_write_error_is_retryable_in_round(&err) => {
                if let Some(events) = events {
                    events.connect_attempt_failed(
                        &endpoint_host,
                        &endpoint_port,
                        &err,
                        events.next_attempt(),
                    );
                }
                let now = Instant::now();
                let rem = overall_deadline.saturating_duration_since(now);
                let raw_sleep = managed_write_retry_sleep(backoff);
                let budget_expired = rem <= raw_sleep;
                let selected = select_managed_write_retryable_error(
                    last_retryable_error.take(),
                    err,
                    budget_expired,
                );
                if budget_expired {
                    if let Some(events) = events {
                        events.all_endpoints_unreachable(&selected);
                    }
                    return Err(selected);
                }
                last_retryable_error = Some(selected);
                let sleep_deadline = saturating_deadline(now, raw_sleep);
                if connect_abort.sleep_until(sleep_deadline) {
                    return Err(crate::Error::new(
                        crate::ErrorCode::Cancelled,
                        "managed QWP write connect cancelled during backoff",
                    ));
                }
                backoff = double_duration(backoff).min(QWP_WS_DISCOVERY_RETRY_MAX_BACKOFF);
            }
            Err(err) => {
                if err.code() != crate::ErrorCode::Cancelled
                    && let Some(events) = events
                {
                    events.connect_attempt_failed(
                        &endpoint_host,
                        &endpoint_port,
                        &err,
                        events.next_attempt(),
                    );
                }
                return Err(err);
            }
        }
    }
}

/// Connects a standalone managed QWP/WebSocket row/store-and-forward sender
/// over `inputs.client` (`Arc<dyn DiscoveryClient>`).
#[allow(dead_code)] // Consumed by SenderBuilder::build().
pub(crate) fn connect_managed_qwp_ws(
    inputs: ManagedQwpWsInputs,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
) -> crate::Result<SyncProtocolHandler> {
    let mut state =
        connect_managed_qwp_ws_background_state(inputs, qwp_ws, auth_header, None, None)?;
    let persisted = state.persisted_symbol_dict.take();
    state.encoder.set_persisted_symbol_dict(persisted);
    let _ = std::mem::take(&mut state.recovered_dict_entries);
    Ok(SyncProtocolHandler::SyncQwpWs(Box::new(state)))
}

/// Builds a background-runner managed QWP/WebSocket handler state shared by
/// standalone row/SF writers and pooled writers over `Arc<dyn DiscoveryClient>`.
///
/// When `parent_abort` is provided, synchronous initial connect links a child
/// abort handle to it so pool shutdown wakes blocked borrows promptly without
/// aborting an already-established runner's own `root_abort`. When
/// `outer_budget` is `Some`, synchronous initial connect (`Off` and `Sync`
/// modes) is clamped to that budget.
#[allow(dead_code)] // Consumed by QwpWsConnector and pool wiring.
pub(crate) fn connect_managed_qwp_ws_background_state(
    inputs: ManagedQwpWsInputs,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
    parent_abort: Option<&LookupAbortHandle>,
    outer_budget: Option<Duration>,
) -> crate::Result<SyncQwpWsHandlerState> {
    let normalized_qwp_ws = qwp_ws.normalized_for_discovery()?;
    let orphan_config =
        OrphanDrainerConfig::new_managed(inputs.clone(), &normalized_qwp_ws, auth_header.clone());
    let attached = attach_qwp_ws_token_provider(&normalized_qwp_ws);
    let qwp_ws = attached.as_ref().unwrap_or(&normalized_qwp_ws);
    let server_max_batch_size = Arc::new(AtomicUsize::new(0));
    let traffic_gate = Arc::new(TrafficGate::default());
    let root_abort = LookupAbortHandle::new();
    let mut managed = ManagedTransportContext {
        client: inputs.client,
        fencer: ManagedConnectFencer::new(),
        roots: inputs.roots,
        attach_delay: inputs.attach_delay,
        attempt_abort_slot: Arc::new(Mutex::new(None)),
        root_abort: root_abort.clone(),
        addr_offset: 0,
    };

    let (
        mut runner,
        encoder,
        delta_dict_enabled,
        recovered_dict_entries,
        recovered_dict_count,
        persisted_symbol_dict,
    ) = if *qwp_ws.initial_connect_retry == QwpWsInitialConnectMode::Async {
        let mut queue = open_configured_qwp_ws_queue(qwp_ws)?;
        let delta_dict_enabled = queue.is_delta_dict_enabled();
        let recovered_dict_entries = try_dup_recovered(queue.recovered_symbol_dict_entries())?;
        let recovered_dict_count = queue.recovered_symbol_dict_count();
        let persisted_symbol_dict = queue.take_persisted_symbol_dict();
        let mut encoder = QwpWsReplayEncoder::new(1);
        encoder.set_delta_dict_enabled(delta_dict_enabled);
        if delta_dict_enabled {
            encoder.seed_global_dict(&recovered_dict_entries, recovered_dict_count)?;
        }
        let pending_connect = QwpWsPendingConnect::new_managed(
            managed,
            qwp_ws,
            auth_header,
            *qwp_ws.request_durable_ack,
            Arc::clone(&server_max_batch_size),
            Arc::clone(&traffic_gate),
            delta_dict_enabled,
            try_dup_recovered(&recovered_dict_entries)?,
            recovered_dict_count,
        );
        let runner = SyncQwpWsRunner::try_start_pending_connect(
            queue,
            pending_connect,
            *qwp_ws.sf_append_deadline,
            *qwp_ws.error_inbox_capacity,
            qwp_ws.rejection_sink.clone(),
            root_abort,
        )?;
        (
            runner,
            encoder,
            delta_dict_enabled,
            recovered_dict_entries,
            recovered_dict_count,
            persisted_symbol_dict,
        )
    } else {
        let mut queue = open_configured_qwp_ws_queue(qwp_ws)?;
        let initial_abort =
            parent_abort.map_or_else(|| managed.root_abort.clone(), LookupAbortHandle::child);
        let connected = connect_managed_initial(
            &mut managed,
            qwp_ws,
            auth_header.as_deref().map(String::as_str),
            Some(&traffic_gate),
            &initial_abort,
            outer_budget,
        )?;
        let transport = BlockingQwpWsTransport::from_connected_managed(
            managed,
            QwpWsConnectKind::Foreground,
            qwp_ws.clone(),
            auth_header,
            Arc::clone(&server_max_batch_size),
            Some(Arc::clone(&traffic_gate)),
            connected,
        );
        let negotiated_version = transport.negotiated_version();
        let delta_dict_enabled = queue.is_delta_dict_enabled();
        let recovered_dict_entries = try_dup_recovered(queue.recovered_symbol_dict_entries())?;
        let recovered_dict_count = queue.recovered_symbol_dict_count();
        let persisted_symbol_dict = queue.take_persisted_symbol_dict();
        let mut store = QwpWsPublicationStore::new(queue, *qwp_ws.error_inbox_capacity);
        store.set_rejection_sink(qwp_ws.rejection_sink.clone());
        let mut send_core = QwpWsSendCore::new_with_durable_ack_and_rejection_limit(
            transport,
            ReconnectPolicy::bounded(
                *qwp_ws.reconnect_max_duration,
                *qwp_ws.reconnect_initial_backoff,
                *qwp_ws.reconnect_max_backoff,
            ),
            *qwp_ws.request_durable_ack,
            *qwp_ws.max_frame_rejections,
            *qwp_ws.poison_min_escalation_window,
        );
        let mut encoder = QwpWsReplayEncoder::new(negotiated_version);
        encoder.set_delta_dict_enabled(delta_dict_enabled);
        if delta_dict_enabled {
            encoder.seed_global_dict(&recovered_dict_entries, recovered_dict_count)?;
            send_core.enable_delta_dict(&recovered_dict_entries, recovered_dict_count);
        }
        let runner = SyncQwpWsRunner::try_start_with_append_deadline(
            store,
            send_core,
            *qwp_ws.sf_append_deadline,
            traffic_gate,
            root_abort,
        )?;
        (
            runner,
            encoder,
            delta_dict_enabled,
            recovered_dict_entries,
            recovered_dict_count,
            persisted_symbol_dict,
        )
    };
    runner.has_sf_dir = qwp_ws.sf_dir.is_some();
    let orphan_candidates = orphan_candidates(qwp_ws);
    let orphan_pool = OrphanDrainerPool::start(
        orphan_candidates,
        *qwp_ws.max_background_drainers,
        orphan_config,
    );

    Ok(SyncQwpWsHandlerState {
        encoder,
        runner,
        server_max_batch_size,
        request_durable_ack: *qwp_ws.request_durable_ack,
        token_provider: qwp_ws.token_provider.clone(),
        sfa_frame_payload_cap: segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        sfa_frame_split_target: two_frame_segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        orphan_pool,
        close_drain_timeout: *qwp_ws.close_flush_timeout,
        delta_dict_enabled,
        recovered_dict_entries,
        recovered_dict_count,
        persisted_symbol_dict,
        sfa_split_deferral_enabled: qwp_ws.sf_dir.is_none(),
    })
}

fn connect_managed_initial(
    managed: &mut ManagedTransportContext,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<&str>,
    traffic_gate: Option<&TrafficGate>,
    initial_abort: &LookupAbortHandle,
    outer_budget: Option<Duration>,
) -> crate::Result<ManagedWriteConnectSuccess> {
    match *qwp_ws.initial_connect_retry {
        QwpWsInitialConnectMode::Off => connect_managed_write_round(
            &managed.client,
            &managed.fencer,
            &managed.roots,
            managed.attach_delay,
            &managed.attempt_abort_slot,
            &mut managed.addr_offset,
            QwpWsConnectKind::Foreground,
            qwp_ws,
            auth_header,
            qwp_ws.conn_events.as_deref(),
            traffic_gate,
            initial_abort,
            outer_budget,
        ),
        QwpWsInitialConnectMode::Sync | QwpWsInitialConnectMode::Async => {
            if outer_budget.is_some_and(|b| b.is_zero()) {
                return connect_managed_write_round(
                    &managed.client,
                    &managed.fencer,
                    &managed.roots,
                    managed.attach_delay,
                    &managed.attempt_abort_slot,
                    &mut managed.addr_offset,
                    QwpWsConnectKind::Foreground,
                    qwp_ws,
                    auth_header,
                    qwp_ws.conn_events.as_deref(),
                    traffic_gate,
                    initial_abort,
                    Some(Duration::ZERO),
                );
            }
            let started = Instant::now();
            let zero_retry_budget = qwp_ws.reconnect_max_duration.is_zero();
            let effective_budget = match outer_budget {
                Some(outer) if zero_retry_budget => outer,
                Some(outer) => (*qwp_ws.reconnect_max_duration).min(outer),
                None => *qwp_ws.reconnect_max_duration,
            };
            let deadline = saturating_deadline(started, effective_budget);
            let mut backoff = *qwp_ws.reconnect_initial_backoff;
            let mut attempts = 0usize;
            let mut last_error = None;
            loop {
                let round_budget = if zero_retry_budget {
                    if attempts > 0 {
                        break;
                    }
                    outer_budget
                } else {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    Some(remaining)
                };
                attempts += 1;
                match connect_managed_write_round(
                    &managed.client,
                    &managed.fencer,
                    &managed.roots,
                    managed.attach_delay,
                    &managed.attempt_abort_slot,
                    &mut managed.addr_offset,
                    QwpWsConnectKind::Foreground,
                    qwp_ws,
                    auth_header,
                    qwp_ws.conn_events.as_deref(),
                    traffic_gate,
                    initial_abort,
                    round_budget,
                ) {
                    Ok(connected) => return Ok(connected),
                    Err(err) if reconnect_error_is_foreground_terminal(&err) => return Err(err),
                    Err(err) => {
                        let now = Instant::now();
                        let remaining = deadline.saturating_duration_since(now);
                        let raw_sleep = reconnect_sleep_duration(
                            false,
                            *qwp_ws.reconnect_initial_backoff,
                            backoff,
                        );
                        let budget_expired = zero_retry_budget || remaining <= raw_sleep;
                        let selected = select_managed_write_retryable_error(
                            last_error.take(),
                            err,
                            budget_expired,
                        );
                        last_error = Some(selected);
                        if budget_expired {
                            break;
                        }
                        if initial_abort.sleep_until(saturating_deadline(now, raw_sleep)) {
                            return Err(crate::Error::new(
                                crate::ErrorCode::Cancelled,
                                "managed QWP write initial connect cancelled",
                            ));
                        }
                        backoff = double_duration(backoff).min(*qwp_ws.reconnect_max_backoff);
                    }
                }
            }
            Err(retry_budget_exhausted_error(
                "QWP/WebSocket managed initial connect",
                attempts,
                started,
                last_error,
            ))
        }
    }
}

fn orphan_candidates(qwp_ws: &QwpWsConfig) -> Vec<std::path::PathBuf> {
    let Some(sf_dir) = qwp_ws.sf_dir.as_ref() else {
        return Vec::new();
    };
    let mut candidates = if *qwp_ws.drain_orphans {
        scan_orphan_slots(
            sf_dir,
            qwp_ws.sender_id.as_str(),
            &qwp_ws.orphan_exclude_managed_slots,
        )
    } else {
        Vec::new()
    };
    let own_slot = sf_dir.join(qwp_ws.sender_id.as_str());
    for slot in &qwp_ws.orphan_extra_slots {
        if slot != &own_slot && is_candidate_orphan(slot) && !candidates.iter().any(|s| s == slot) {
            candidates.push(slot.clone());
        }
    }
    candidates
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_manual_qwp_ws(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
) -> crate::Result<ManualQwpWsHandlerState> {
    let orphan_config = OrphanDrainerConfig::new(
        host,
        port,
        use_tls,
        tls_settings.clone(),
        qwp_ws,
        auth_header.clone(),
    );
    let attached = attach_qwp_ws_token_provider(qwp_ws);
    let qwp_ws = attached.as_ref().unwrap_or(qwp_ws);
    let server_max_batch_size = Arc::new(AtomicUsize::new(0));
    let mut parts = open_qwp_ws_parts(
        host,
        port,
        use_tls,
        tls_settings,
        qwp_ws,
        auth_header,
        Arc::clone(&server_max_batch_size),
        None,
    )?;
    // Delta symbol dictionaries: the encoder ships only ids new since the dict
    // last grew, and the driver re-registers the whole dictionary via a catch-up
    // frame on reconnect. Enabled in memory mode always, and in file mode once the
    // persisted side-file opened -- then the recovered entries seed the encoder
    // dict + driver mirror (ids continue above them) and the encoder owns the
    // side-file for write-ahead. Manual progress is row-only, so the encoder is
    // the live surface. Encoder and mirror enable together to stay in lockstep.
    let delta_dict_enabled = parts.delta_dict_enabled;
    parts.encoder.set_delta_dict_enabled(delta_dict_enabled);
    if delta_dict_enabled {
        parts
            .encoder
            .seed_global_dict(&parts.recovered_dict_entries, parts.recovered_dict_count)?;
        parts
            .encoder
            .set_persisted_symbol_dict(parts.persisted_symbol_dict.take());
        parts
            .send_core
            .enable_delta_dict(&parts.recovered_dict_entries, parts.recovered_dict_count);
    }
    let orphan_drainers = ManualOrphanDrainers::new(
        orphan_candidates(qwp_ws),
        *qwp_ws.max_background_drainers,
        orphan_config,
    );
    Ok(ManualQwpWsHandlerState {
        encoder: parts.encoder,
        store: parts.store,
        send_core: parts.send_core,
        server_max_batch_size,
        request_durable_ack: *qwp_ws.request_durable_ack,
        token_provider: qwp_ws.token_provider.clone(),
        sfa_frame_payload_cap: segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        sfa_frame_split_target: two_frame_segment_payload_capacity(*qwp_ws.sf_max_segment_bytes),
        aborted_flush: None,
        orphan_drainers,
        append_deadline: *qwp_ws.sf_append_deadline,
        close_drain_timeout: *qwp_ws.close_flush_timeout,
        has_sf_dir: qwp_ws.sf_dir.is_some(),
    })
}

#[allow(clippy::too_many_arguments)]
fn open_qwp_ws_parts(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
    server_max_batch_size: Arc<AtomicUsize>,
    traffic_gate: Option<Arc<TrafficGate>>,
) -> crate::Result<QwpWsConnectedParts> {
    let mut queue = open_configured_qwp_ws_queue(qwp_ws)?;
    let transport = connect_blocking_transport(
        host,
        port,
        use_tls,
        tls_settings,
        qwp_ws,
        auth_header,
        Arc::clone(&server_max_batch_size),
        traffic_gate,
    )?;
    let negotiated_version = transport.negotiated_version();
    // Extract the slot's delta-dict state before the queue moves into the store:
    // whether delta is on, the recovered entries (to seed the producer dict + the
    // driver mirror), and the side-file handle (for the foreground's write-ahead).
    let delta_dict_enabled = queue.is_delta_dict_enabled();
    // Fallible copy: a large recovered dictionary (up to ~2 GiB for a crafted
    // CRC-valid side-file) must surface an error, not abort the host via an
    // infallible `to_vec` -- exactly the guard `try_dup_recovered` documents and the
    // async connect path already applies.
    let recovered_dict_entries = try_dup_recovered(queue.recovered_symbol_dict_entries())?;
    let recovered_dict_count = queue.recovered_symbol_dict_count();
    let persisted_symbol_dict = queue.take_persisted_symbol_dict();
    let mut store = QwpWsPublicationStore::new(queue, *qwp_ws.error_inbox_capacity);
    store.set_rejection_sink(qwp_ws.rejection_sink.clone());
    let send_core = QwpWsSendCore::new_with_durable_ack_and_rejection_limit(
        transport,
        ReconnectPolicy::bounded(
            *qwp_ws.reconnect_max_duration,
            *qwp_ws.reconnect_initial_backoff,
            *qwp_ws.reconnect_max_backoff,
        ),
        *qwp_ws.request_durable_ack,
        *qwp_ws.max_frame_rejections,
        *qwp_ws.poison_min_escalation_window,
    );

    Ok(QwpWsConnectedParts {
        encoder: QwpWsReplayEncoder::new(negotiated_version),
        store,
        send_core,
        delta_dict_enabled,
        recovered_dict_entries,
        recovered_dict_count,
        persisted_symbol_dict,
    })
}

#[allow(clippy::too_many_arguments)]
fn connect_blocking_transport(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
    server_max_batch_size: Arc<AtomicUsize>,
    traffic_gate: Option<Arc<TrafficGate>>,
) -> crate::Result<BlockingQwpWsTransport> {
    match *qwp_ws.initial_connect_retry {
        QwpWsInitialConnectMode::Off => BlockingQwpWsTransport::connect(
            host,
            port,
            use_tls,
            tls_settings,
            QwpWsConnectKind::Foreground,
            qwp_ws.clone(),
            auth_header,
            server_max_batch_size,
            traffic_gate,
        ),
        QwpWsInitialConnectMode::Sync | QwpWsInitialConnectMode::Async => {
            connect_blocking_transport_with_retry(
                host,
                port,
                use_tls,
                tls_settings,
                qwp_ws,
                auth_header,
                server_max_batch_size,
                traffic_gate,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn connect_blocking_transport_with_retry(
    host: &str,
    port: &str,
    use_tls: bool,
    tls_settings: Option<TlsSettings>,
    qwp_ws: &QwpWsConfig,
    auth_header: Option<Zeroizing<String>>,
    server_max_batch_size: Arc<AtomicUsize>,
    traffic_gate: Option<Arc<TrafficGate>>,
) -> crate::Result<BlockingQwpWsTransport> {
    let started = Instant::now();
    let deadline = started.checked_add(*qwp_ws.reconnect_max_duration);
    let endpoints = qwp_ws_configured_endpoints(host, port, qwp_ws);
    let mut tracker = QwpWsHostHealthTracker::new(endpoints.len());
    let mut previous_idx = None;
    let mut attempts = 0usize;
    let mut backoff = *qwp_ws.reconnect_initial_backoff;
    let mut last_error = None;

    // Always run one full endpoint round: a very short connect budget can
    // already be used up by the time setup finishes.
    while attempts == 0 || deadline.is_none_or(|deadline| Instant::now() < deadline) {
        attempts += 1;
        match connect_qwp_ws_endpoint_round(
            &endpoints,
            &mut tracker,
            &mut previous_idx,
            None,
            use_tls,
            tls_settings.clone(),
            QwpWsConnectKind::Foreground,
            qwp_ws,
            auth_header.as_deref().map(String::as_str),
            qwp_ws.conn_events.as_deref(),
            traffic_gate.as_deref(),
        ) {
            Ok(connected) => {
                return Ok(BlockingQwpWsTransport::from_connected(
                    Arc::clone(&endpoints),
                    tracker,
                    use_tls,
                    tls_settings,
                    QwpWsConnectKind::Foreground,
                    qwp_ws.clone(),
                    auth_header,
                    server_max_batch_size,
                    traffic_gate.clone(),
                    connected,
                ));
            }
            Err(err) if reconnect_error_is_foreground_terminal(&err) => return Err(err),
            Err(err) => {
                let role_reject = is_qwp_ws_role_reject_error(&err);
                last_error = Some(err);

                let sleep_for = reconnect_sleep_duration(
                    role_reject,
                    *qwp_ws.reconnect_initial_backoff,
                    backoff,
                );
                let Some(deadline) = deadline else {
                    thread::sleep(sleep_for);
                    backoff = if role_reject {
                        *qwp_ws.reconnect_initial_backoff
                    } else {
                        double_duration(backoff).min(*qwp_ws.reconnect_max_backoff)
                    };
                    continue;
                };
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                thread::sleep(sleep_for.min(remaining));
                backoff = if role_reject {
                    *qwp_ws.reconnect_initial_backoff
                } else {
                    double_duration(backoff).min(*qwp_ws.reconnect_max_backoff)
                };
            }
        }
    }

    Err(retry_budget_exhausted_error(
        "QWP/WebSocket initial connect",
        attempts,
        started,
        last_error,
    ))
}

// ---------- send / receive ----------

/// Public flush entry point: publish through the replay queue and return once
/// the buffer is locally accepted. A sender-owned runner advances WebSocket I/O.
/// See [`flush_qwp_ws_through`].
pub(crate) fn flush_qwp_ws(
    state: &mut SyncQwpWsHandlerState,
    buffer: &QwpWsColumnarBuffer,
    frame_cap: usize,
    max_buf_size: usize,
    server_frame_limit_known: bool,
) -> Result<Option<u64>, QwpWsFlushError> {
    let split_target = server_frame_limit_known.then_some(state.sfa_frame_split_target);
    flush_qwp_ws_through(
        &mut state.encoder,
        &mut state.runner,
        buffer,
        frame_cap,
        max_buf_size,
        split_target,
    )
}

/// [`flush_qwp_ws`] for a sender of a pool, which has no encoder of its own:
/// its row and column flushes share `encoder`. See [`flush_qwp_ws_through`].
pub(crate) fn flush_qwp_ws_pooled(
    state: &mut SyncQwpWsHandlerState,
    encoder: &mut impl QwpWsFlushEncoder,
    buffer: &QwpWsColumnarBuffer,
    frame_cap: usize,
    max_buf_size: usize,
    server_frame_limit_known: bool,
) -> Result<Option<u64>, QwpWsFlushError> {
    let split_target = server_frame_limit_known.then_some(state.sfa_frame_split_target);
    flush_qwp_ws_through(
        encoder,
        &mut state.runner,
        buffer,
        frame_cap,
        max_buf_size,
        split_target,
    )
}

/// Ends the refusal of a buffer that is above the frame cap and that would
/// go out in several frames, had the server told its frame limit:
/// `max_buf_size` is not what the buffer is held against.
///
/// A server tells its frame limit since the release that can commit several
/// frames together, so the frames of a buffer are never cut for a server
/// that tells none. A sender that is not connected yet does not know its
/// server, and cannot be told from one whose server tells no limit.
pub(crate) const NO_FRAME_LIMIT_TOLD: &str = " It is not sent in several frames, because the \
    server has not told its frame limit: either the sender is not connected yet (flush again \
    once it is), or the server is too old to commit several frames together (upgrade it, or \
    flush smaller batches).";

/// Ends the refusal of a buffer that is above the frame cap and that would
/// go out in several frames, had the sender a symbol file in the slot of its
/// `sf_dir`: it could not make the file when it started, or could not take
/// the symbols of a frame out of it again. Without the file it sends every
/// symbol with every frame, and the frames of a flush are not cut for that.
pub(crate) const NO_SYMBOL_FILE: &str = " It is not sent in several frames, because this \
    sender could not write the symbol file of its store-and-forward slot: flush smaller \
    batches, or close the sender, see to the disk of sf_dir, and build a new one.";

/// Publishes a buffer through `publisher`: for a sender in either progress
/// mode, and for a sender of a pool.
///
/// A buffer goes out as one frame, which is refused when it is larger than
/// `frame_cap`. When the server has told its frame limit (`split_target`,
/// the size its frames are then cut for) and `encoder` sends its symbols as
/// a delta, a buffer whose one frame is above `frame_cap` goes out in
/// several frames that the server commits together instead. Such a flush
/// waits until the queue has room for all its frames, as a flush of one
/// frame waits for the room of its frame, and queues nothing before.
///
/// The encoded frame decides, not the size bound of the buffer
/// ([`QwpWsColumnarBuffer::len`]), which takes more than the frame for
/// symbols: a buffer whose frame fits `frame_cap` goes out as that one
/// frame, as it would from a sender that cuts no frames, whatever its bound.
/// Only a buffer whose bound is above `frame_cap` and whose frame may still
/// fit, by [`QwpWsColumnarBuffer::one_frame_min_len`], is encoded as one
/// frame first; that encoding is thrown away when the frame is too large.
///
/// A buffer that cannot be cut into frames goes the way of one frame, whose
/// encoder gives a value that cannot be sent the error of that value. What
/// the bound keeps from frames may fit one frame all the same: a buffer
/// above `max_buf_size`, a buffer whose frames the queue cannot hold
/// together, and a buffer with a row that fits no frame by its bound. Such a
/// buffer is sent when it fits one frame. When it does not, it is refused
/// with an error that names `max_buf_size`, the queue, or the row.
fn flush_qwp_ws_through(
    encoder: &mut impl QwpWsFlushEncoder,
    publisher: &mut impl QwpWsFlushPublisher,
    buffer: &QwpWsColumnarBuffer,
    frame_cap: usize,
    max_buf_size: usize,
    split_target: Option<usize>,
) -> Result<Option<u64>, QwpWsFlushError> {
    // What keeps the buffer from being cut into frames by its size bound,
    // when one thing does.
    let mut not_in_frames = None;
    // The error of the one frame, when it was tried and is too large.
    let mut one_frame_too_large = None;
    if let Some(split_target) = split_target.filter(|_| encoder.delta_dict_enabled()) {
        let len = buffer.len();
        if len > frame_cap && len > max_buf_size {
            // A buffer that needs several frames is held against
            // `max_buf_size` by its size.
            not_in_frames = Some(QwpWsNotInFrames::AboveMaxBufSize { len, max_buf_size });
        } else if len > frame_cap {
            // The bound takes more than the frame for symbols: a buffer
            // whose one frame may fit the cap goes out as that frame, with
            // room in the queue or without, and is cut into frames only
            // when that frame is too large.
            let known = encoder.known_symbols_max_encoded_len();
            if buffer.one_frame_min_len(known) <= frame_cap {
                match publish_qwp_ws_buffer(encoder, buffer, frame_cap, |payload| {
                    publisher.publish(payload)
                }) {
                    Err(err) if err.code() == crate::ErrorCode::BatchTooLarge => {
                        one_frame_too_large = Some(err);
                    }
                    published => return published.map_err(QwpWsFlushError::Failed),
                }
            }
            let target = frame_cap.min(split_target);
            match buffer.plan_frames(target, frame_cap) {
                Ok(plan) => {
                    if let Some(producer) = publisher.producer()
                        && let Some(min_total_bytes) =
                            producer.min_total_bytes_for(plan.frame_sizes())
                    {
                        let frame_sizes = plan.frame_sizes();
                        let max_total_bytes = producer.max_total_bytes();
                        if min_total_bytes > max_total_bytes {
                            not_in_frames = Some(QwpWsNotInFrames::AboveQueue {
                                frame_count: frame_sizes.len(),
                                min_total_bytes,
                                max_total_bytes,
                            });
                        } else {
                            // Room that the queue has now stays until the
                            // frames are queued, so they wait for no room
                            // then. With `sf_dir` a later frame may still
                            // wait for storage work of the network thread,
                            // which ends by itself.
                            if !producer.has_room_for(frame_sizes) {
                                // The queue can hold the frames together, so
                                // the room comes once the server has
                                // confirmed what the queue holds now.
                                publisher
                                    .await_room(frame_sizes)
                                    .map_err(QwpWsFlushError::Failed)?;
                            }
                            return publish_qwp_ws_frames(
                                encoder, publisher, buffer, &plan, frame_cap,
                            )
                            .map_err(QwpWsFlushError::Failed);
                        }
                    }
                }
                Err(QwpWsNoFramePlan::RowAboveCap {
                    table_idx,
                    frame_size,
                    ..
                }) => {
                    not_in_frames = Some(QwpWsNotInFrames::RowAboveCap {
                        table_idx,
                        frame_size,
                    })
                }
                Err(
                    QwpWsNoFramePlan::UnsendableValue
                    | QwpWsNoFramePlan::NoRows
                    | QwpWsNoFramePlan::NoSizeBound,
                ) => {}
            }
        }
    }
    match one_frame_too_large {
        Some(err) => Err(err),
        None => publish_qwp_ws_buffer(encoder, buffer, frame_cap, |payload| {
            publisher.publish(payload)
        }),
    }
    .map_err(|err| match not_in_frames {
        // The buffer is too large for one frame too: the error names what
        // kept it from going out in several.
        Some(not_in_frames) if err.code() == crate::ErrorCode::BatchTooLarge => {
            not_in_frames.error(buffer, frame_cap)
        }
        _ => QwpWsFlushError::Failed(err),
    })
}

/// What keeps a buffer above the frame cap from being cut into frames, by
/// the size bound of the buffer or of its frames. The bound takes more than
/// the encoded frame for symbols, so such a buffer goes out as one frame
/// when that frame fits, and gets the error of what kept it from frames
/// when it does not.
enum QwpWsNotInFrames {
    /// The buffer is larger than `max_buf_size`.
    AboveMaxBufSize { len: usize, max_buf_size: usize },
    /// The queue cannot hold the `frame_count` frames of the plan together,
    /// whatever the server confirms: they need `min_total_bytes`.
    AboveQueue {
        frame_count: usize,
        min_total_bytes: u64,
        max_total_bytes: u64,
    },
    /// A row of table `table_idx` fits no frame: a frame that holds it alone
    /// takes `frame_size` bytes.
    RowAboveCap { table_idx: usize, frame_size: usize },
}

impl QwpWsNotInFrames {
    /// The error of a buffer that is too large for one frame too.
    fn error(self, buffer: &QwpWsColumnarBuffer, frame_cap: usize) -> QwpWsFlushError {
        match self {
            Self::AboveMaxBufSize { len, max_buf_size } => {
                QwpWsFlushError::Refused(buffer_exceeds_max_buf_size_error(len, max_buf_size))
            }
            Self::AboveQueue {
                frame_count,
                min_total_bytes,
                max_total_bytes,
            } => QwpWsFlushError::Refused(flush_exceeds_queue_error(
                frame_count,
                min_total_bytes,
                max_total_bytes,
            )),
            Self::RowAboveCap {
                table_idx,
                frame_size,
            } => QwpWsFlushError::Failed(row_exceeds_frame_cap_error(
                &buffer.table_name(table_idx),
                frame_size,
                frame_cap,
            )),
        }
    }
}

/// What ends the refusal of a buffer above the frame cap, when one thing
/// keeps a sender from cutting it into frames: the server's silence about
/// its frame limit, or a slot without a symbol file. Empty when the buffer
/// is held against `max_buf_size` itself (`frame_cap_is_max_buf_size`), and
/// when such a buffer is cut.
pub(crate) fn qwp_ws_not_in_frames_hint(
    frame_cap_is_max_buf_size: bool,
    server_frame_limit_known: bool,
    delta_dict_enabled: bool,
) -> &'static str {
    if frame_cap_is_max_buf_size {
        ""
    } else if !server_frame_limit_known {
        NO_FRAME_LIMIT_TOLD
    } else if !delta_dict_enabled {
        NO_SYMBOL_FILE
    } else {
        ""
    }
}

/// Why [`flush_qwp_ws`] or [`flush_qwp_ws_manual`] did not publish a buffer.
#[derive(Debug)]
pub(crate) enum QwpWsFlushError {
    /// The buffer is refused with an error that names the limit in the way
    /// and what to do about it, which is not the frame cap.
    Refused(crate::Error),
    /// Any other error. Among these are the two that name the frame cap, to
    /// which `Sender` adds what sets it: the size error of a buffer that goes
    /// out as one frame, and the refusal of a row that fits no frame. Another
    /// is the error of a flush that waited in vain for room in the queue.
    Failed(crate::Error),
}

/// The refusal of a buffer that is larger than `max_buf_size`.
fn buffer_exceeds_max_buf_size_error(len: usize, max_buf_size: usize) -> crate::Error {
    error::fmt!(
        BatchTooLarge,
        "Could not flush buffer: its size is {len} bytes, and max_buf_size is {max_buf_size} \
         bytes. Set max_buf_size to at least {len}, or flush more often."
    )
}

/// The refusal of a buffer with a row that fits no frame: by its size bound,
/// a frame that holds the row alone takes `frame_size` bytes.
fn row_exceeds_frame_cap_error(table: &str, frame_size: usize, frame_cap: usize) -> crate::Error {
    error::fmt!(
        BatchTooLarge,
        "Could not flush buffer: a row of table '{table}' needs a frame of {frame_size} bytes, \
         and the per-frame cap is {frame_cap} bytes. Make the row smaller, or raise the cap."
    )
}

/// The refusal of a flush whose frames the queue cannot hold together,
/// whatever the server confirms: see [`SfaProducer::min_total_bytes_for`].
fn flush_exceeds_queue_error(
    frame_count: usize,
    min_total_bytes: u64,
    max_total_bytes: u64,
) -> crate::Error {
    error::fmt!(
        BatchTooLarge,
        "Could not flush buffer: its {frame_count} frames need a store-and-forward queue of \
         {min_total_bytes} bytes, and sf_max_total_bytes is {max_total_bytes} bytes. Set \
         sf_max_total_bytes to at least {min_total_bytes}, or flush more often."
    )
}

pub(crate) fn publish_qwp_ws_payload_background(
    state: &mut SyncQwpWsHandlerState,
    payload: &[u8],
    max_buf_size: usize,
) -> crate::Result<u64> {
    if payload.is_empty() {
        return Err(error::fmt!(
            InvalidApiCall,
            "Could not flush buffer: QWP/WebSocket encoded message is empty."
        ));
    }
    if payload.len() > max_buf_size {
        return Err(qwp_ws_encoded_message_size_error(
            payload.len(),
            max_buf_size,
        ));
    }
    state.runner.publish_replay_payload(payload)
}

/// Whether a deferred frame may be published without stranding the frame that
/// will commit it.
///
/// A deferred frame is never acked, so the queue storage it occupies is never
/// reclaimed. Publishing one that consumes the slot's last byte budget would
/// leave the committing frame unable to publish at all: it would block on
/// back-pressure until the append deadline and then fail, with the deferred
/// prefix durably queued and nothing able to commit it. This is the
/// store-and-forward counterpart of the direct backend's
/// `Conn::has_sync_commit_slot`.
///
/// Normally answered from the foreground's own producer handle, which takes the
/// engine's state lock briefly. The `try_lock` fallback only applies once the
/// producer has been handed off (close drain), and answers conservatively
/// (`false`) there: committing a frame that could have been deferred costs
/// throughput, deferring one that should have committed costs liveness.
pub(crate) fn sfa_has_deferred_commit_slot(state: &SyncQwpWsHandlerState) -> bool {
    state.sfa_split_deferral_enabled && state.runner.has_deferred_commit_headroom().unwrap_or(false)
}

/// [`flush_qwp_ws`] for a sender in manual progress mode, where nobody sends
/// or reads the server's answers unless the caller drives: the flush only
/// queues its frames, and where it waits for room in the queue it drives the
/// connection itself. See [`flush_qwp_ws_through`].
pub(crate) fn flush_qwp_ws_manual(
    state: &mut ManualQwpWsHandlerState,
    buffer: &QwpWsColumnarBuffer,
    frame_cap: usize,
    max_buf_size: usize,
    server_frame_limit_known: bool,
) -> Result<Option<u64>, QwpWsFlushError> {
    let split_target = server_frame_limit_known.then_some(state.sfa_frame_split_target);
    let mut publisher = ManualQwpWsPublisher {
        store: &mut state.store,
        send_core: &mut state.send_core,
        aborted_flush: &mut state.aborted_flush,
        append_deadline: state.append_deadline,
    };
    flush_qwp_ws_through(
        &mut state.encoder,
        &mut publisher,
        buffer,
        frame_cap,
        max_buf_size,
        split_target,
    )
}

/// The store and the connection of a sender in manual progress mode, as what
/// a flush publishes through.
///
/// After a flush that failed part way ([`QwpWsFlushPublisher::abort`]) the
/// sender is in the state of [`SyncQwpWsRunner::abort_flush`]: the store is
/// closed for publications, each of which is refused with the code of that
/// flush ([`AbortedFlush::refusal`]);
/// what the caller drives goes on sending the frames before that flush, none
/// of its own, and reading the answers; and callers are told that the
/// sender has published what it had before that flush: see
/// [`qwp_ws_published_fsn_manual`] and [`qwp_ws_close_drain_manual`].
struct ManualQwpWsPublisher<'a> {
    store: &'a mut QwpWsPublicationStore<SfaSlotQueue>,
    send_core: &'a mut QwpWsSendCore<BlockingQwpWsTransport>,
    aborted_flush: &'a mut Option<AbortedFlush>,
    append_deadline: Duration,
}

impl ManualQwpWsPublisher<'_> {
    /// The error of a publication that the store did not take.
    fn error_of(&self, err: DriverError) -> crate::Error {
        match (err, &*self.aborted_flush) {
            (DriverError::Closing, Some(flush)) => flush.refusal.clone(),
            (err, _) => driver_error_to_error_from_store(self.store, err),
        }
    }
}

impl QwpWsFlushPublisher for ManualQwpWsPublisher<'_> {
    fn producer(&self) -> Option<&SfaProducer> {
        self.store.producer()
    }

    fn await_room(&mut self, payload_lens: &[usize]) -> crate::Result<()> {
        let has_room = |store: &mut QwpWsPublicationStore<SfaSlotQueue>| match store.producer() {
            Some(producer) if !producer.has_room_for(payload_lens) => {
                Err(match store.lifecycle().load() {
                    PublicationState::Open => DriverError::Queue(producer.no_room_error()),
                    _ => DriverError::Closing,
                })
            }
            _ => Ok(()),
        };
        manual_drive_until_taken(self.store, self.send_core, self.append_deadline, has_room)
            .map_err(|err| self.error_of(err))
    }

    fn publish(&mut self, payload: &[u8]) -> crate::Result<u64> {
        let submit = |store: &mut QwpWsPublicationStore<SfaSlotQueue>| {
            store.try_submit(payload).map(|receipt| receipt.fsn)
        };
        manual_drive_until_taken(self.store, self.send_core, self.append_deadline, submit)
            .map_err(|err| self.error_of(err))
    }

    fn publish_later_frame(&mut self, payload: &[u8]) -> crate::Result<u64> {
        self.publish(payload)
    }

    /// As [`SyncQwpWsRunner::abort_flush`], but nothing can have stopped the
    /// sender during the flush: the flush drives the connection only while
    /// it waits for room before its first frame.
    fn abort(&mut self, first_fsn: u64, cause: crate::Error) -> crate::Error {
        let sent = self.store.progress_view().abandon_from(first_fsn);
        // A store stops for good only inside a drive, and nothing drives
        // between two frames of a flush: `flush_qwp_ws_through` takes the
        // room of every frame before the first (`has_room_for` of upper
        // bounds of their sizes), and the storage work of a sender in manual
        // progress mode runs inline, so a rotation without a spare makes its
        // segment itself (`SfaProducer::rotate_active`). No later frame
        // waits for room.
        debug_assert!(
            !self.store.is_terminal(),
            "a sender in manual progress mode stopped between two frames of a flush, \
             which drives the connection only before its first frame"
        );
        let flush = AbortedFlush::new(first_fsn, cause, sent);
        let error = flush.error.clone();
        *self.aborted_flush = Some(flush);
        self.store.set_closing();
        error
    }
}

impl<Q> QwpWsFlushPublisher for SyncQwpWsRunner<Q>
where
    Q: PublicationLog + Send + 'static,
{
    fn producer(&self) -> Option<&SfaProducer> {
        self.producer.as_ref()
    }

    fn await_room(&mut self, payload_lens: &[usize]) -> crate::Result<()> {
        match self.producer.as_ref() {
            Some(producer) => self.wait_for_room(producer, payload_lens),
            None => Ok(()),
        }
    }

    fn publish(&mut self, payload: &[u8]) -> crate::Result<u64> {
        self.publish_replay_payload(payload)
    }

    fn publish_later_frame(&mut self, payload: &[u8]) -> crate::Result<u64> {
        self.publish_frame(payload, true)
    }

    fn abort(&mut self, first_fsn: u64, cause: crate::Error) -> crate::Error {
        self.abort_flush(first_fsn, cause)
    }
}

fn publish_qwp_ws_buffer(
    encoder: &mut impl QwpWsFlushEncoder,
    buffer: &QwpWsColumnarBuffer,
    max_buf_size: usize,
    publish: impl FnOnce(&[u8]) -> crate::Result<u64>,
) -> crate::Result<Option<u64>> {
    // `encode_and_publish` rolls the dict + side-file back if `publish` fails, so a
    // recoverable publish failure (e.g. `SubmitTimedOut` back-pressure) does not
    // leave the encoder dict ahead of the driver's send mirror and trip the
    // torn-dict guard on the next frame (which would abandon all queued data).
    encoder
        .encode_and_publish(buffer, max_buf_size, publish)
        .map(Some)
}

/// Publishes the frames of `plan` back to back, as one flush that the server
/// commits once: every frame but the last asks the server to hold its rows,
/// and the last one commits them all. Returns the number of the last frame.
///
/// When the first frame cannot be published, nothing of the flush is queued
/// and the sender stays usable. When a later one cannot, the sender takes no
/// more publications: see [`SyncQwpWsRunner::abort_flush`].
fn publish_qwp_ws_frames(
    encoder: &mut impl QwpWsFlushEncoder,
    publisher: &mut impl QwpWsFlushPublisher,
    buffer: &QwpWsColumnarBuffer,
    plan: &QwpWsFramePlan,
    frame_cap: usize,
) -> crate::Result<Option<u64>> {
    let mut frames = plan.frames().peekable();
    let mut first_fsn = None;
    let mut last_fsn = None;
    while let Some(blocks) = frames.next() {
        #[cfg(test)]
        if first_fsn.is_some() {
            LATER_FRAME_HOOK.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook();
                }
            });
        }
        let defer_commit = frames.peek().is_some();
        let published =
            encoder.encode_and_publish_frame(buffer, blocks, defer_commit, frame_cap, |payload| {
                match first_fsn {
                    None => publisher.publish(payload),
                    Some(_) => publisher.publish_later_frame(payload),
                }
            });
        match (published, first_fsn) {
            (Ok(fsn), _) => {
                first_fsn.get_or_insert(fsn);
                last_fsn = Some(fsn);
            }
            (Err(err), None) => return Err(err),
            (Err(err), Some(first_fsn)) => return Err(publisher.abort(first_fsn, err)),
        }
    }
    Ok(last_fsn)
}

pub(crate) fn qwp_ws_drive_once(state: &mut ManualQwpWsHandlerState) -> crate::Result<bool> {
    let outcome = state.send_core.drive_once(&mut state.store);
    let foreground_progress = match outcome {
        Ok(DriveOutcome::Idle) => Ok(false),
        Ok(DriveOutcome::Terminal) => qwp_ws_manual_terminal_error(state),
        Ok(DriveOutcome::ReconnectDelay {
            sleep_for,
            deadline,
        }) => {
            sleep_before_manual_reconnect(deadline, sleep_for, None);
            Ok(true)
        }
        Ok(
            DriveOutcome::Sent(_)
            | DriveOutcome::Acked { .. }
            | DriveOutcome::Rejected { .. }
            | DriveOutcome::Reconnected { .. }
            | DriveOutcome::Progress,
        ) => Ok(true),
        Err(err) => Err(driver_error_to_error_from_store(&state.store, err)),
    }?;
    let orphan_progress = state
        .orphan_drainers
        .as_mut()
        .is_some_and(ManualOrphanDrainers::drive_once);
    Ok(foreground_progress || orphan_progress)
}

pub(crate) fn qwp_ws_published_fsn_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    state.runner.published_fsn()
}

pub(crate) fn qwp_ws_acked_fsn_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    state.runner.acked_fsn()
}

pub(crate) fn qwp_ws_ok_fsn_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    state.runner.ok_fsn()
}

/// Why the background runner's latest attempt to (re)connect failed, while it
/// has no connection.
pub(crate) fn qwp_ws_reconnect_failure_background(
    state: &SyncQwpWsHandlerState,
) -> Option<crate::Error> {
    state.runner.reconnect_failure()
}

/// Why the latest manually driven attempt to (re)connect failed, while there
/// is no connection.
pub(crate) fn qwp_ws_reconnect_failure_manual(
    state: &ManualQwpWsHandlerState,
) -> Option<crate::Error> {
    state.store.reconnect_failure().cloned()
}

/// Take before checking a completion watermark or error condition.
pub(crate) fn qwp_ws_progress_generation_background(state: &SyncQwpWsHandlerState) -> u64 {
    state.runner.backpressure.generation()
}

/// Wait for runner progress or the absolute deadline. The caller must recheck
/// its watermark/error predicate: sends, storage maintenance and failed
/// reconnect attempts also notify.
pub(crate) fn qwp_ws_wait_for_progress_background(
    state: &SyncQwpWsHandlerState,
    generation: u64,
    deadline: Option<Instant>,
) {
    state
        .runner
        .backpressure
        .wait_for_change(generation, deadline);
}

pub(crate) fn qwp_ws_published_fsn_manual(
    state: &ManualQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    check_manual_driver_error(state)?;
    Ok(match &state.aborted_flush {
        Some(flush) => flush.published_before,
        None => state.store.published_fsn(),
    })
}

/// The position that the queue of a sender has confirmed, frames of a flush
/// that failed part way included: what [`confirmed_as_reported`] bounds.
#[cfg(test)]
pub(crate) fn qwp_ws_queue_completed_fsn_for_test_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    state.runner.queue_completed_fsn()
}

/// [`qwp_ws_queue_completed_fsn_for_test_background`] in manual progress
/// mode.
#[cfg(test)]
pub(crate) fn qwp_ws_queue_completed_fsn_for_test_manual(
    state: &ManualQwpWsHandlerState,
) -> Option<u64> {
    state.store.completed_fsn()
}

pub(crate) fn qwp_ws_acked_fsn_manual(
    state: &ManualQwpWsHandlerState,
) -> crate::Result<Option<u64>> {
    check_manual_driver_error(state)?;
    Ok(confirmed_as_reported(
        state.aborted_flush.as_ref(),
        state.store.completed_fsn(),
    ))
}

/// Manual-mode OK watermark. Manual progress keeps no separate OK tracker,
/// so this is the completed watermark: with durable ACKs requested it advances
/// on the durable ACK the sender trims on, not on the server's ordinary OK.
pub(crate) fn qwp_ws_ok_fsn_manual(state: &ManualQwpWsHandlerState) -> crate::Result<Option<u64>> {
    check_manual_driver_error(state)?;
    Ok(confirmed_as_reported(
        state.aborted_flush.as_ref(),
        state.store.completed_fsn(),
    ))
}

pub(crate) fn qwp_ws_check_error_background(state: &SyncQwpWsHandlerState) -> crate::Result<()> {
    state.runner.check_error()
}

pub(crate) fn qwp_ws_check_error_manual(state: &ManualQwpWsHandlerState) -> crate::Result<()> {
    check_manual_driver_error(state)
}

pub(crate) fn qwp_ws_poll_sender_error_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    state.runner.poll_sender_error()
}

pub(crate) fn qwp_ws_poll_sender_error_notification_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    state.runner.poll_sender_error_notification()
}

pub(crate) fn qwp_ws_poll_sender_error_manual(
    state: &mut ManualQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    Ok(state.store.poll_sender_error())
}

pub(crate) fn qwp_ws_poll_sender_error_notification_manual(
    state: &mut ManualQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    Ok(state.store.poll_sender_error_notification())
}

pub(crate) fn qwp_ws_terminal_sender_error_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    state.runner.terminal_sender_error()
}

pub(crate) fn qwp_ws_terminal_sender_error_manual(
    state: &ManualQwpWsHandlerState,
) -> crate::Result<Option<QwpWsSenderError>> {
    Ok(state.store.terminal_sender_error().cloned())
}

pub(crate) fn qwp_ws_is_terminal_background(state: &SyncQwpWsHandlerState) -> bool {
    state.runner.lifecycle_is_terminal()
}

pub(crate) fn qwp_ws_has_aborted_flush_background(state: &SyncQwpWsHandlerState) -> bool {
    state.runner.has_aborted_flush()
}

pub(crate) fn qwp_ws_is_terminal_manual(state: &ManualQwpWsHandlerState) -> bool {
    state.store.is_terminal()
}

pub(crate) fn qwp_ws_sender_errors_dropped_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<u64> {
    state.runner.sender_errors_dropped_total()
}

pub(crate) fn qwp_ws_sender_errors_dropped_manual(
    state: &ManualQwpWsHandlerState,
) -> crate::Result<u64> {
    Ok(state.store.sender_errors_dropped_total())
}

pub(crate) fn qwp_ws_counters_background(
    state: &SyncQwpWsHandlerState,
) -> crate::Result<QwpWsCounters> {
    state.runner.counters()
}

pub(crate) fn qwp_ws_counters_manual(
    state: &ManualQwpWsHandlerState,
) -> crate::Result<QwpWsCounters> {
    Ok(state.store.counters())
}

pub(crate) fn qwp_ws_close_drain_background(
    state: &mut SyncQwpWsHandlerState,
) -> crate::Result<()> {
    let deadline = saturating_deadline(Instant::now(), state.close_drain_timeout);
    let result = state.runner.close_drain(state.close_drain_timeout);
    // Only abort background connects once delivery actually drained cleanly and
    // closed the queue (non-zero timeout returning Ok). When close_drain times
    // out or close_drain_timeout == 0 skips waiting, the caller still owns the
    // sender and pending frames must keep draining until either they finish or
    // the sender is dropped (`SyncQwpWsRunner::drop` aborts connects on drop).
    if result.is_ok() && !state.close_drain_timeout.is_zero() {
        state.runner.abort_connects();
    }
    if let Some(mut orphan_pool) = state.orphan_pool.take() {
        orphan_pool.close_by_deadline(deadline);
    }
    result
}

/// Non-blocking: stop accepting new publications and wake the runner to flush
/// what is queued. The unified sender pool signals every connection being
/// retired before waiting on any, so a batched close drains in parallel.
pub(crate) fn qwp_ws_begin_close_background(state: &SyncQwpWsHandlerState) {
    state.runner.begin_close();
}

/// Wait (until `deadline`) for the background runner to deliver every published
/// frame, then close the queue and the orphan-drainer pool. A `None` deadline
/// waits indefinitely; an already-elapsed deadline fails fast. Pairs with
/// [`qwp_ws_begin_close_background`].
///
/// Leaves the background runner active if the drain times out while the caller
/// still retains the sender; disposal paths that immediately drop the sender
/// should call [`qwp_ws_drain_to_deadline_for_drop_background`].
#[allow(dead_code)]
pub(crate) fn qwp_ws_drain_to_deadline_background(
    state: &mut SyncQwpWsHandlerState,
    deadline: Option<Instant>,
) -> crate::Result<()> {
    qwp_ws_drain_to_deadline_background_inner(state, deadline, false)
}

/// Pool-retirement disposal variant of [`qwp_ws_drain_to_deadline_background`]:
/// unconditionally aborts pending runner connects after the drain attempt
/// because the caller is immediately dropping the sender.
pub(crate) fn qwp_ws_drain_to_deadline_for_drop_background(
    state: &mut SyncQwpWsHandlerState,
    deadline: Option<Instant>,
) -> crate::Result<()> {
    qwp_ws_drain_to_deadline_background_inner(state, deadline, true)
}

fn qwp_ws_drain_to_deadline_background_inner(
    state: &mut SyncQwpWsHandlerState,
    deadline: Option<Instant>,
    disposing: bool,
) -> crate::Result<()> {
    let orphan_deadline =
        deadline.unwrap_or_else(|| saturating_deadline(Instant::now(), state.close_drain_timeout));
    let result = state.runner.drain_to_deadline(deadline);
    if disposing || result.is_ok() {
        state.runner.abort_connects();
    }
    if let Some(mut orphan_pool) = state.orphan_pool.take() {
        orphan_pool.close_by_deadline(orphan_deadline);
    }
    result
}

pub(crate) fn qwp_ws_close_drain_manual(state: &mut ManualQwpWsHandlerState) -> crate::Result<()> {
    if state.close_drain_timeout.is_zero() {
        state.store.set_closing();
        return Ok(());
    }
    let deadline = Instant::now().checked_add(state.close_drain_timeout);
    loop {
        // The frames of a flush that failed part way are never confirmed:
        // the wait ends at the frame before them, and they go with the queue,
        // which closes as fully drained and leaves an empty slot. Nothing
        // sends from the queue once it is closed, so the connection may stay
        // until the sender is dropped: the server holds the rows of the flush
        // for a frame that never comes, and drops them then.
        if let Some(flush) = &state.aborted_flush
            && !state.store.is_terminal()
            && state.store.completed_fsn() >= flush.published_before
        {
            return state
                .send_core
                .close_publication_queue_abandoning_unresolved(&mut state.store)
                .map_err(driver_error_to_error_without_state);
        }
        match state.send_core.close_drain_ready_once(&mut state.store) {
            Ok(CloseOutcome::Drained) => return Ok(()),
            Ok(CloseOutcome::Terminal) => return qwp_ws_manual_terminal_error(state),
            Ok(CloseOutcome::Waiting {
                sleep_for,
                deadline: reconnect_deadline,
            }) => {
                // A retryable provider/connect failure keeps the driver in
                // `Waiting`. Once the outer close budget expires, the sleep
                // helper returns immediately; without this check the loop
                // drives reconnect continuously, spins a core and never lets
                // close (or a language runtime's Ctrl-C handling) return.
                if backpressure_deadline_expired(deadline) {
                    return Err(qwp_ws_manual_close_timeout_error(state));
                }
                sleep_before_manual_reconnect(reconnect_deadline, sleep_for, deadline);
            }
            Ok(CloseOutcome::Timeout) => {
                if backpressure_deadline_expired(deadline) {
                    return Err(qwp_ws_manual_close_timeout_error(state));
                }
                thread::sleep(BACKPRESSURE_PARK);
            }
            Err(err) => return Err(driver_error_to_error_from_store(&state.store, err)),
        }
    }
}

/// Asks `queue` until it takes what the caller has for it. While it answers
/// that it has no room, drives the connection, which nobody else does in
/// manual progress mode: the room comes when the server confirms frames that
/// the queue holds. Gives up at the append deadline.
fn manual_drive_until_taken<Q, T, R>(
    store: &mut QwpWsPublicationStore<Q>,
    send_core: &mut QwpWsSendCore<T>,
    append_deadline: Duration,
    queue: impl Fn(&mut QwpWsPublicationStore<Q>) -> Result<R, DriverError>,
) -> Result<R, DriverError>
where
    Q: PublicationLog,
    T: QwpWsCoreTransport,
{
    let deadline = Instant::now().checked_add(append_deadline);
    loop {
        if store.is_terminal() {
            return Err(DriverError::Terminal);
        }
        match queue(store) {
            Ok(taken) => return Ok(taken),
            Err(err) => {
                let Some(backpressure) = driver_error_backpressure_queue(&err) else {
                    return Err(err);
                };
                if backpressure_deadline_expired(deadline) {
                    return Err(DriverError::SubmitTimedOut {
                        backpressure: Some(backpressure),
                    });
                }
                match send_core.drive_once(store)? {
                    DriveOutcome::Idle => sleep_until_backpressure_deadline(deadline),
                    DriveOutcome::ReconnectDelay {
                        sleep_for,
                        deadline: reconnect_deadline,
                    } => sleep_before_manual_reconnect(reconnect_deadline, sleep_for, deadline),
                    _ => {}
                }
            }
        }
    }
}

fn sleep_until_backpressure_deadline(deadline: Option<Instant>) {
    let sleep_for = match deadline {
        Some(deadline) => deadline
            .saturating_duration_since(Instant::now())
            .min(BACKPRESSURE_PARK),
        None => BACKPRESSURE_PARK,
    };
    if !sleep_for.is_zero() {
        thread::sleep(sleep_for);
    }
}

fn sleep_before_manual_reconnect(
    reconnect_deadline: Option<Instant>,
    sleep_for: Duration,
    outer_deadline: Option<Instant>,
) {
    let mut sleep_for = sleep_for;
    if let Some(deadline) = reconnect_deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        sleep_for = sleep_for.min(remaining);
    }
    if let Some(deadline) = outer_deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        sleep_for = sleep_for.min(remaining);
    }
    if !sleep_for.is_zero() {
        thread::sleep(sleep_for);
    }
}

fn check_manual_driver_error(state: &ManualQwpWsHandlerState) -> crate::Result<()> {
    state
        .store
        .check_durability()
        .map_err(driver_error_to_error_without_state)?;
    if let Some(err) = state.store.terminal_error() {
        return Err(err.clone());
    }
    if state.store.is_terminal() {
        return Err(error::fmt!(SocketError, "QWP/WebSocket sender is terminal"));
    }
    Ok(())
}

fn qwp_ws_manual_terminal_error<T>(state: &ManualQwpWsHandlerState) -> crate::Result<T> {
    Err(state
        .store
        .terminal_error()
        .cloned()
        .unwrap_or_else(|| error::fmt!(SocketError, "QWP/WebSocket sender is terminal")))
}

fn qwp_ws_manual_close_timeout_error(state: &ManualQwpWsHandlerState) -> crate::Error {
    close_drain_timeout_error(
        unconfirmed_at_close(&state.store, state.aborted_flush.as_ref()),
        state.store.reconnect_failure(),
        state.has_sf_dir,
    )
}

/// How many of the frames that a close drain waits for the server has not
/// confirmed: of all that were published, or of those before a flush that
/// failed part way.
fn unconfirmed_at_close<Q: PublicationLog>(
    store: &QwpWsPublicationStore<Q>,
    aborted_flush: Option<&AbortedFlush>,
) -> u64 {
    store.unconfirmed_through(match aborted_flush {
        Some(flush) => flush.published_before,
        None => store.published_fsn(),
    })
}

/// The error of a close drain, in either progress mode, whose deadline passed
/// before every published frame was acknowledged. It says how many frames
/// are not confirmed, names the latest reconnect failure if there is one,
/// says where those frames go, which depends on `has_sf_dir`, and says what
/// a caller can do. As for an ACK-wait timeout, the failure's diagnostics are
/// kept except a server-rejection diagnostic, which marks a terminal error.
fn close_drain_timeout_error(
    unconfirmed: u64,
    reconnect_failure: Option<&crate::Error>,
    has_sf_dir: bool,
) -> crate::Error {
    let not_confirmed = match unconfirmed {
        1 => "1 of them is not confirmed".to_string(),
        frames => format!("{frames} of them are not confirmed"),
    };
    let what_to_do = if has_sf_dir {
        "They stay in the slot under sf_dir and the next sender on the slot sends them: to \
         deliver them with this sender, call wait before closing or raise \
         close_flush_timeout_millis."
    } else {
        "Without sf_dir they are dropped with the sender: call wait before closing, raise \
         close_flush_timeout_millis, or use sf_dir."
    };
    let msg = |cause: &str| {
        format!(
            "QWP/WebSocket close drain timed out before all published frames were \
             acknowledged: {not_confirmed}{cause}. {what_to_do}"
        )
    };
    match reconnect_failure {
        Some(cause) => cause.clone().without_qwp_ws_rejection().reclassified(
            crate::ErrorCode::SocketError,
            msg(&format!(" (the latest reconnect failed: {})", cause.msg())),
        ),
        None => error::fmt!(SocketError, "{}", msg("")),
    }
}

/// The error of a close drain in background progress mode whose deadline
/// passed while the network thread was stopping after a flush that failed
/// part way, with the flushes before it confirmed. Nothing is closed, and
/// where the frames of the failed flush go depends on `has_sf_dir`.
fn close_drain_timeout_after_aborted_flush_error(has_sf_dir: bool) -> crate::Error {
    let what_to_do = if has_sf_dir {
        "Drop the sender: the next sender on the slot under sf_dir removes that flush."
    } else {
        "Drop the sender: the frames of that flush go with it."
    };
    error::fmt!(
        SocketError,
        "QWP/WebSocket close drain timed out while the sender was closing its connection after \
         the flush that stopped part way. The flushes before it are confirmed, and nothing of \
         that flush is committed: only a flush with at least as many rows of one table as the \
         server's qwp.max.uncommitted.rows may be committed in part. {what_to_do}"
    )
}

fn double_duration(duration: Duration) -> Duration {
    duration.checked_mul(2).unwrap_or(Duration::MAX)
}

fn driver_error_to_error_without_state(err: DriverError) -> crate::Error {
    match err {
        DriverError::Transport(err) | DriverError::Storage(err) => err,
        DriverError::Queue(err) => error::fmt!(
            InvalidApiCall,
            "QWP/WebSocket queue rejected publication: {:?}",
            err
        ),
        DriverError::SubmitTimedOut { backpressure } => submit_timeout_error(backpressure, None),
        DriverError::Terminal => error::fmt!(SocketError, "QWP/WebSocket sender is terminal"),
        DriverError::Closing => error::fmt!(InvalidApiCall, "QWP/WebSocket sender is closing"),
        DriverError::UnknownReceipt { fsn } => error::fmt!(
            InvalidApiCall,
            "QWP/WebSocket receipt is unknown [fsn={fsn}]"
        ),
    }
}

fn driver_error_is_backpressure(err: &DriverError) -> bool {
    driver_error_backpressure_queue(err).is_some()
}

fn driver_error_backpressure_queue(err: &DriverError) -> Option<super::qwp_ws_queue::QueueError> {
    use super::qwp_ws_queue::QueueError;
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

/// The error of a publication that waited out its append deadline on
/// store-and-forward back-pressure.
///
/// While the connection is down and reconnecting keeps failing, that failure is
/// why no acknowledgement frees queue space, so the error names it instead of
/// advising a larger `sf_max_total_bytes`, which would send the caller to fix
/// the wrong thing. As for an ACK-wait timeout, the failure's diagnostics are
/// kept except a server-rejection diagnostic, which marks a terminal error.
fn submit_timeout_error(
    backpressure: Option<super::qwp_ws_queue::QueueError>,
    reconnect_failure: Option<&crate::Error>,
) -> crate::Error {
    use super::qwp_ws_queue::QueueError;
    if let Some(cause) = reconnect_failure {
        let waited_for = match backpressure {
            Some(QueueError::StorageSpareNotReady {
                segment_size_bytes,
                allocated_segment_bytes,
                max_total_bytes,
            }) => format!(
                "a prepared segment spare [segment_size_bytes={segment_size_bytes}, allocated_segment_bytes={allocated_segment_bytes}, max_total_bytes={max_total_bytes}]"
            ),
            Some(QueueError::StorageSegmentCapFull {
                segment_size_bytes,
                allocated_segment_bytes,
                max_total_bytes,
            }) => format!(
                "ACK-driven segment trim [segment_size_bytes={segment_size_bytes}, allocated_segment_bytes={allocated_segment_bytes}, max_total_bytes={max_total_bytes}]"
            ),
            _ => "local queue capacity".to_string(),
        };
        let msg = format!(
            "QWP/WebSocket Store-and-Forward append timed out waiting for {waited_for}; the \
             connection is down and reconnecting keeps failing: {}. The frames already \
             published remain queued and the sender keeps reconnecting: retry the flush once \
             that is resolved, or close the sender to give up.",
            cause.msg()
        );
        return cause
            .clone()
            .without_qwp_ws_rejection()
            .reclassified(crate::ErrorCode::SocketError, msg);
    }
    match backpressure {
        Some(QueueError::StorageSpareNotReady {
            segment_size_bytes,
            allocated_segment_bytes,
            max_total_bytes,
        }) => error::fmt!(
            SocketError,
            "QWP/WebSocket Store-and-Forward append timed out waiting for a prepared segment spare [segment_size_bytes={segment_size_bytes}, allocated_segment_bytes={allocated_segment_bytes}, max_total_bytes={max_total_bytes}]"
        ),
        Some(QueueError::StorageSegmentCapFull {
            segment_size_bytes,
            allocated_segment_bytes,
            max_total_bytes,
        }) => error::fmt!(
            SocketError,
            "QWP/WebSocket Store-and-Forward append timed out waiting for ACK-driven segment trim; increase sf_max_total_bytes or drive pending acknowledgements [segment_size_bytes={segment_size_bytes}, allocated_segment_bytes={allocated_segment_bytes}, max_total_bytes={max_total_bytes}]"
        ),
        _ => error::fmt!(
            SocketError,
            "QWP/WebSocket flush timed out waiting for local queue capacity"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::qwp_ws_driver::{
        DriverError, DriverEvent, FakeOrderedServer, ReconnectReason, TableSeqTxn,
        TransportFailure, TransportPoll, TransportResponse, TransportSendResult,
    };
    use super::super::qwp_ws_queue::{OutboundFrameView, SentFrame};
    use super::super::qwp_ws_sfa_queue::{
        SfaFrameQueue, SfaMemoryQueueOptions, SfaQueueOptions, SfaStorageStep,
    };
    use super::*;
    use crate::ingress::Buffer;
    use crate::tests::qwp_ws_server_model::{
        QwpWsModelConnection, QwpWsServerModel, buffer_of, rows_of,
    };
    use std::sync::{Arc, mpsc};
    use tempfile::TempDir;

    fn memory_queue(max_bytes: usize) -> SfaFrameQueue {
        SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 256,
            max_bytes,
        })
        .unwrap()
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn endpoint_aggregation_preserves_oidc_detail() {
        let endpoints = [QwpWsEndpoint::new("localhost".into(), "9000".into())];
        let original = crate::Error::from(crate::oidc::OidcError::interaction_required("sign in"));

        let err = qwp_ws_all_endpoints_unreachable_error(&endpoints, Some((0, original)));
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(err.msg().contains("localhost:9000"));
        assert_eq!(
            err.oidc_error().map(crate::oidc::OidcError::kind),
            Some(crate::oidc::OidcErrorKind::InteractionRequired)
        );
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn retry_budget_exhaustion_preserves_oidc_detail() {
        let original = crate::Error::from(crate::oidc::OidcError::interaction_required("sign in"))
            .reclassified(crate::ErrorCode::SocketError, "token provider failed");

        let err = retry_budget_exhausted_error(
            "QWP/WebSocket initial connect",
            3,
            Instant::now(),
            Some(original),
        );

        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(err.msg().contains("retry budget exhausted"));
        assert_eq!(
            err.oidc_error().map(crate::oidc::OidcError::kind),
            Some(crate::oidc::OidcErrorKind::InteractionRequired)
        );
    }

    fn retriable_server_rejection(msg: &str) -> crate::Error {
        crate::Error::new(crate::ErrorCode::ServerRejection, msg).with_qwp_ws_rejection(
            crate::ingress::QwpWsSenderError {
                category: crate::ingress::QwpWsErrorCategory::WriteError,
                applied_policy: crate::ingress::QwpWsErrorPolicy::Retriable,
                status: Some(0x09),
                message: Some(msg.to_string()),
                message_sequence: Some(0),
                from_fsn: 0,
                to_fsn: 0,
            },
        )
    }

    #[test]
    fn close_drain_timeout_carries_no_server_rejection_diagnostic() {
        // A close-drain timeout is not a terminal error, so it must not carry
        // the structured rejection that marks one (`line_sender_error_qwpws_get_view`).
        let cause = retriable_server_rejection("write failed");

        let err = close_drain_timeout_error(3, Some(&cause), false);
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert_eq!(
            err.msg(),
            "QWP/WebSocket close drain timed out before all published frames were \
             acknowledged: 3 of them are not confirmed (the latest reconnect failed: write \
             failed). Without sf_dir they are dropped with the sender: call wait before \
             closing, raise close_flush_timeout_millis, or use sf_dir."
        );
        assert!(err.qwp_ws_rejection().is_none());

        let err = close_drain_timeout_error(1, None, false);
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert_eq!(
            err.msg(),
            "QWP/WebSocket close drain timed out before all published frames were \
             acknowledged: 1 of them is not confirmed. Without sf_dir they are dropped with \
             the sender: call wait before closing, raise close_flush_timeout_millis, or use sf_dir."
        );
        assert!(err.qwp_ws_rejection().is_none());

        let err = close_drain_timeout_error(2, None, true);
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert_eq!(
            err.msg(),
            "QWP/WebSocket close drain timed out before all published frames were \
             acknowledged: 2 of them are not confirmed. They stay in the slot under sf_dir and \
             the next sender on the slot sends them: to deliver them with this sender, call \
             wait before closing or raise close_flush_timeout_millis."
        );
        assert!(err.qwp_ws_rejection().is_none());
    }

    #[test]
    fn append_timeout_names_a_failing_reconnect_instead_of_the_buffer_size() {
        use super::super::qwp_ws_queue::QueueError;
        let cap_full = Some(QueueError::StorageSegmentCapFull {
            segment_size_bytes: 512,
            allocated_segment_bytes: 1024,
            max_total_bytes: 1024,
        });

        // Connected: the queue really is too small for what the server acks.
        let err = submit_timeout_error(cap_full, None);
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(err.msg().contains("increase sf_max_total_bytes"), "{err}");

        // Disconnected: the failing reconnect is why nothing is acked.
        let cause = crate::Error::new(
            crate::ErrorCode::AuthError,
            "WebSocket upgrade authentication failed: HTTP status 401",
        )
        .with_ws_http_status(401);
        let err = submit_timeout_error(cap_full, Some(&cause));
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg()
                .starts_with("QWP/WebSocket Store-and-Forward append timed out"),
            "{err}"
        );
        assert!(
            err.msg().contains(
                "reconnecting keeps failing: WebSocket upgrade authentication failed: HTTP status 401"
            ),
            "{err}"
        );
        assert!(err.msg().contains("max_total_bytes=1024"), "{err}");
        assert!(!err.msg().contains("increase sf_max_total_bytes"), "{err}");
        assert!(!err.in_doubt());

        let err = submit_timeout_error(cap_full, Some(&retriable_server_rejection("rejected")));
        assert!(err.qwp_ws_rejection().is_none(), "{err}");
    }

    #[cfg(any(unix, windows))]
    fn periodic_qwp_ws_config(sf_dir: &std::path::Path, sender_id: &str) -> QwpWsConfig {
        crate::ingress::SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:1;sf_dir={};sender_id={sender_id};\
             sf_max_segment_bytes=256;sf_max_total_bytes=1024;\
             sf_durability=periodic;sf_sync_interval_millis=3600000;",
            sf_dir.display()
        ))
        .unwrap()
        .qwp_ws
        .unwrap()
    }

    #[cfg(any(unix, windows))]
    struct BlockedProviderControl {
        started: mpsc::Receiver<()>,
        release: mpsc::Sender<()>,
        finished: mpsc::Receiver<()>,
    }

    #[cfg(any(unix, windows))]
    impl BlockedProviderControl {
        fn wait_until_started(&self) {
            self.started
                .recv_timeout(Duration::from_secs(5))
                .expect("token provider did not start");
        }

        fn release_and_wait(self) {
            self.release.send(()).unwrap();
            self.finished
                .recv_timeout(Duration::from_secs(5))
                .expect("token provider did not finish after release");
        }
    }

    #[cfg(any(unix, windows))]
    fn qwp_ws_config_with_blocked_provider(
        sf_dir: &std::path::Path,
        sender_id: &str,
    ) -> (QwpWsConfig, BlockedProviderControl) {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let qwp_ws = crate::ingress::SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:1;sf_dir={};sender_id={sender_id};\
             sf_max_segment_bytes=4096;sf_max_total_bytes=8192;\
             initial_connect_retry=async;",
            sf_dir.display()
        ))
        .unwrap()
        .qwp_ws_token_provider(move || {
            let _ = started_tx.send(());
            release_rx.lock().unwrap().recv().unwrap();
            let _ = finished_tx.send(());
            Ok::<_, crate::Error>("eventual-token".to_string())
        })
        .unwrap()
        .qwp_ws
        .unwrap();

        (
            qwp_ws,
            BlockedProviderControl {
                started: started_rx,
                release: release_tx,
                finished: finished_rx,
            },
        )
    }

    #[test]
    fn ws_close_frame_orderly_detection() {
        assert!(
            WsCloseFrame {
                code: Some(1000),
                reason: String::new(),
            }
            .is_orderly()
        );
        assert!(
            WsCloseFrame {
                code: Some(1001),
                reason: String::new(),
            }
            .is_orderly()
        );
        assert!(
            !WsCloseFrame {
                code: Some(1002),
                reason: String::new(),
            }
            .is_orderly()
        );
        assert!(
            !WsCloseFrame {
                code: None,
                reason: String::new(),
            }
            .is_orderly()
        );
    }

    #[test]
    fn host_tracker_picks_by_state_zone_then_configured_order() {
        let mut tracker = QwpWsHostHealthTracker::new(3);
        tracker.zone_tiers[0] = QwpWsZoneTier::Other;
        tracker.zone_tiers[1] = QwpWsZoneTier::Same;
        tracker.zone_tiers[2] = QwpWsZoneTier::Unknown;

        assert_eq!(tracker.pick_next(&[]), Some(1));
        tracker.record_transport_error(1);
        assert_eq!(tracker.pick_next(&[]), Some(2));
        tracker.record_transport_error(2);
        assert_eq!(tracker.pick_next(&[]), Some(0));
    }

    #[test]
    fn host_tracker_demotes_midstream_failure_without_marking_attempted() {
        let mut tracker = QwpWsHostHealthTracker::new(2);
        tracker.record_success(0);
        tracker.begin_round(true);

        tracker.record_mid_stream_failure(0, Some(ReconnectReason::RetryableFailure));

        assert_eq!(tracker.states[0], QwpWsHostState::FailedThisRound);
        assert!(!tracker.attempted_this_round[0]);
        assert_eq!(tracker.pick_next(&[]), Some(1));
    }

    #[test]
    fn host_tracker_marks_midstream_not_writable_as_role_reject_without_marking_attempted() {
        let mut tracker = QwpWsHostHealthTracker::new(2);
        tracker.record_success(0);
        tracker.begin_round(true);

        tracker.record_mid_stream_failure(0, Some(ReconnectReason::NotWritable));

        assert_eq!(tracker.states[0], QwpWsHostState::RoleRejected);
        assert!(!tracker.attempted_this_round[0]);
        assert_eq!(tracker.pick_next(&[]), Some(1));
    }

    #[test]
    fn host_tracker_round_reset_preserves_only_latest_same_zone_healthy_state() {
        let mut tracker = QwpWsHostHealthTracker::new(4);
        tracker.record_success(0);
        tracker.record_success(2);
        tracker.record_success(1);
        tracker.zone_tiers[1] = QwpWsZoneTier::Other;
        tracker.record_role_reject(3, false);

        tracker.begin_round(true);

        assert_eq!(tracker.states[0], QwpWsHostState::HealthUnknown);
        assert_eq!(tracker.states[1], QwpWsHostState::HealthUnknown);
        assert_eq!(tracker.states[2], QwpWsHostState::Healthy);
        assert_eq!(tracker.states[3], QwpWsHostState::HealthUnknown);
        assert_eq!(tracker.pick_next(&[]), Some(2));
    }

    #[test]
    fn locked_health_access_never_holds_lock_between_operations() {
        // The pool's head-of-line fix relies on this: the connect round only
        // touches the shared tracker inside `with_tracker`, and the blocking
        // `establish_connection` runs *between* those calls. So the lock must
        // be fully released the instant each `with_tracker` returns — a
        // returning sender recording a transport failure, or a concurrent
        // cold-start borrow, must never stall behind one slow / black-holed
        // connect.
        let mutex = std::sync::Mutex::new(QwpWsHostHealthTracker::new(2));
        let mut access = LockedQwpWsHealth::new(&mutex);

        let idx = access
            .with_tracker(|t| QwpWsEndpointWalk::default().claim_next(t))
            .unwrap();
        assert!(
            mutex.try_lock().is_ok(),
            "health lock must be released after pick+claim, not held across the connect"
        );

        access.with_tracker(|t| t.record_success(idx));
        assert!(
            mutex.try_lock().is_ok(),
            "health lock must be released after recording the outcome"
        );
    }

    #[test]
    fn locked_health_access_lets_another_thread_lock_between_operations() {
        // Concrete proof that a second actor (a returning sender / another
        // borrow) can take `inner.health` while a connect round is mid-flight
        // between its pick and its record steps.
        let mutex = Arc::new(std::sync::Mutex::new(QwpWsHostHealthTracker::new(2)));
        let mut access = LockedQwpWsHealth::new(&mutex);

        let idx = access
            .with_tracker(|t| QwpWsEndpointWalk::default().claim_next(t))
            .unwrap();

        // Simulates the gap during which `establish_connection` blocks: no
        // health lock is held here, so another thread grabs it freely.
        let other = Arc::clone(&mutex);
        std::thread::spawn(move || {
            other
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_mid_stream_failure(1, Some(ReconnectReason::RetryableFailure));
        })
        .join()
        .unwrap();

        access.with_tracker(|t| t.record_transport_error(idx));
    }

    #[test]
    fn concurrent_walks_claim_distinct_endpoints_even_across_a_shared_reset() {
        let mut tracker = QwpWsHostHealthTracker::new(2);
        let mut borrower = QwpWsEndpointWalk::default();
        assert_eq!(
            QwpWsEndpointWalk::default().claim_next(&mut tracker),
            Some(0)
        );
        assert_eq!(borrower.claim_next(&mut tracker), Some(1));
        // Endpoint 1 omitted the owner echo. Before this borrower picks again,
        // a new borrower resets the exhausted shared round and claims endpoint 0.
        tracker.record_transport_error(1);
        assert_eq!(
            QwpWsEndpointWalk::default().claim_next(&mut tracker),
            Some(0)
        );
        assert_eq!(borrower.claim_next(&mut tracker), None);
        // Endpoint 1 was excluded only from the walk that saw the rejection.
        assert_eq!(
            QwpWsEndpointWalk::default().claim_next(&mut tracker),
            Some(1)
        );
    }

    #[test]
    fn connect_round_start_resets_and_claims_single_endpoint_atomically() {
        let mut tracker = QwpWsHostHealthTracker::new(1);
        tracker.record_success(0);
        assert!(tracker.is_round_exhausted());

        let mut walk = QwpWsEndpointWalk::default();
        assert_eq!(walk.claim_next(&mut tracker), Some(0));
        assert!(tracker.is_round_exhausted());

        tracker.record_transport_error(0);
        assert_eq!(walk.claim_next(&mut tracker), None);
        assert_eq!(
            QwpWsEndpointWalk::default().claim_next(&mut tracker),
            Some(0)
        );
    }

    #[test]
    fn a_later_claim_does_not_reset_an_exhausted_round() {
        // Connected to endpoint 0, which then failed mid-stream. Its claim
        // holds for the rest of the round, so the reconnect walk starts on 1.
        let mut tracker = QwpWsHostHealthTracker::new(2);
        assert_eq!(
            QwpWsEndpointWalk::default().claim_next(&mut tracker),
            Some(0)
        );
        tracker.record_success(0);
        tracker.record_mid_stream_failure(0, Some(ReconnectReason::RetryableFailure));
        let mut reconnect = QwpWsEndpointWalk::default();
        assert_eq!(reconnect.claim_next(&mut tracker), Some(1));
        tracker.record_transport_error(1);
        // Exhausting the round ends the walk, and endpoint 0 waits for the next
        // round, after the reconnect backoff. A reset here would also clear the
        // claims of a pool's concurrent borrows.
        assert_eq!(reconnect.claim_next(&mut tracker), None);
        assert!(tracker.is_round_exhausted());
    }

    #[test]
    fn role_reject_helpers_use_structured_error_not_message_prefix() {
        let string_only = crate::Error::new(
            crate::ErrorCode::SocketError,
            "QWP/WebSocket upgrade rejected by role=PRIMARY_CATCHUP zone=az-a",
        );
        assert!(!is_qwp_ws_role_reject_error(&string_only));
        assert!(!qwp_ws_role_reject_is_transient(&string_only));
        assert_eq!(qwp_ws_role_reject_zone(&string_only), None);

        let structured = crate::Error::new(crate::ErrorCode::SocketError, "unrelated message")
            .with_qwp_ws_role_reject(crate::ingress::QwpWsRoleReject::new(
                "primary_catchup",
                Some("az-a"),
            ));
        assert!(is_qwp_ws_role_reject_error(&structured));
        assert!(qwp_ws_role_reject_is_transient(&structured));
        assert_eq!(qwp_ws_role_reject_zone(&structured), Some("az-a"));
    }

    #[test]
    fn backpressure_notifier_remembers_progress_before_wait() {
        let notifier = BackpressureNotifier::new();
        let generation = notifier.generation();

        notifier.notify_all();

        assert!(notifier.wait_for_change(generation, Some(Instant::now())));
    }

    #[test]
    fn backpressure_notifier_deadline_expires_without_progress() {
        let notifier = BackpressureNotifier::new();
        let generation = notifier.generation();

        assert!(!notifier.wait_for_change(generation, Some(Instant::now())));
    }

    #[test]
    fn pending_connect_terminal_failure_with_poisoned_store_wakes_waiters() {
        let qwp_ws = crate::ingress::SenderBuilder::from_conf("ws::addr=127.0.0.1:1;")
            .unwrap()
            .qwp_ws
            .unwrap();
        let mut pending_connect = QwpWsPendingConnect::new(
            "127.0.0.1",
            "1",
            false,
            None,
            &qwp_ws,
            None,
            DurableAckTiers::Off,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(TrafficGate::default()),
            false,
            Vec::new(),
            0,
        );
        // Fail before any real socket operation, through the production
        // pending-connect error branch.
        pending_connect.terminal_error_for_test = Some(crate::Error::new(
            crate::ErrorCode::AuthError,
            "injected initial-connect failure",
        ));
        let mut store = QwpWsPublicationStore::new(memory_queue(1024), 32);
        store.try_submit(b"waiting").unwrap();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let poison_target = Arc::clone(&shared);
        assert!(
            thread::spawn(move || {
                let _guard = poison_target.lock().unwrap();
                panic!("injected store-lock poison");
            })
            .join()
            .is_err()
        );
        let notifier = Arc::new(BackpressureNotifier::new());
        let generation = notifier.generation();
        let mut core = SyncQwpWsPendingRunnerCore {
            connected: None,
            pending_connect,
            progress,
            backpressure: Arc::clone(&notifier),
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle: lifecycle.clone(),
        };

        assert_eq!(
            core.drive_step(&shared, &AtomicBool::new(false), &LookupAbortHandle::new(),),
            RunnerStep::Stop
        );
        assert!(lifecycle.is_terminal());
        assert_ne!(notifier.generation(), generation);
        assert!(
            notifier.wait_for_change(generation, None),
            "even an unlimited wait must observe the poisoned initial-connect failure"
        );
    }

    fn pooled_boundary_wait_sender<T: QwpWsCoreTransport + Send + 'static>(
        transport: T,
        durable: DurableAckTiers,
    ) -> (
        crate::ingress::column_sender::PooledSenderCore,
        Arc<BackpressureNotifier>,
    ) {
        let queue = SfaSlotQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 4096,
            max_bytes: 8192,
        })
        .unwrap();
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            queue,
            transport,
            ReconnectPolicy::bounded(Duration::MAX, Duration::ZERO, Duration::ZERO),
            durable,
        );
        driver.try_submit(b"boundary").unwrap();
        let runner = SyncQwpWsRunner::start(driver);
        let notifier = Arc::clone(&runner.backpressure);
        let state = SyncQwpWsHandlerState {
            encoder: QwpWsReplayEncoder::new(1),
            runner,
            server_max_batch_size: Arc::new(AtomicUsize::new(4096)),
            request_durable_ack: durable,
            token_provider: None,
            sfa_frame_payload_cap: segment_payload_capacity(4096),
            sfa_frame_split_target: two_frame_segment_payload_capacity(4096),
            orphan_pool: None,
            close_drain_timeout: Duration::ZERO,
            delta_dict_enabled: false,
            recovered_dict_entries: Vec::new(),
            recovered_dict_count: 0,
            persisted_symbol_dict: None,
            sfa_split_deferral_enabled: true,
        };
        let sender = crate::ingress::column_sender::PooledSenderCore::new_store_and_forward(
            state,
            4096,
            durable,
            Duration::from_secs(5),
        )
        .unwrap();
        (sender, notifier)
    }

    #[test]
    fn pooled_boundary_wait_unrelated_notifications_do_not_extend_timeout() {
        let (mut sender, notifier) =
            pooled_boundary_wait_sender(FakeOrderedServer::no_response(), DurableAckTiers::Off);
        let (stop_tx, stop_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let notifying = scope.spawn(move || {
                while matches!(
                    stop_rx.recv_timeout(Duration::from_millis(5)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    notifier.notify_all();
                }
            });
            let waiting = scope.spawn(move || {
                let result = sender.wait(crate::ingress::AckLevel::Ok, Duration::from_millis(40));
                let _ = result_tx.send(result);
            });
            let result = result_rx.recv_timeout(Duration::from_secs(5));
            let _ = stop_tx.send(());
            notifying.join().unwrap();
            waiting.join().unwrap();
            let err = result
                .expect("unrelated notifications must not renew the no-progress deadline")
                .unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::FailoverRetry);
            assert!(err.msg().contains("no ack progress"));
        });
    }

    #[test]
    fn pooled_boundary_wait_wakes_for_ack_and_terminal_error() {
        for terminal in [false, true] {
            let (sent_tx, sent_rx) = mpsc::channel();
            let (ack_tx, ack_rx) = mpsc::channel();
            let (terminal_tx, terminal_rx) = mpsc::channel();
            let transport = SignalResponseTransport {
                sent_frame: sent_tx,
                ack: ack_rx,
                terminal: terminal_rx,
                sent_frames: Vec::new(),
            };
            let (mut sender, notifier) =
                pooled_boundary_wait_sender(transport, DurableAckTiers::Off);
            sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let (waiting_tx, waiting_rx) = mpsc::channel();
            let (result_tx, result_rx) = mpsc::channel();
            std::thread::scope(|scope| {
                let waiting = scope.spawn(move || {
                    waiting_tx.send(()).unwrap();
                    let result = sender.wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10));
                    let _ = result_tx.send(result);
                });
                waiting_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                if terminal {
                    terminal_tx.send(()).unwrap();
                } else {
                    ack_tx.send(()).unwrap();
                }
                let result = result_rx.recv_timeout(Duration::from_secs(2));
                if result.is_err() {
                    // Rescue the waiter before asserting a missing notification;
                    // reaching its own deadline must not make this test pass.
                    notifier.notify_all();
                }
                waiting.join().unwrap();
                let result = result.expect("ACK and terminal errors must wake a boundary wait");
                if terminal {
                    let err = result.unwrap_err();
                    assert_eq!(err.code(), crate::ErrorCode::SocketError);
                    assert!(err.msg().contains("synthetic terminal failure"));
                } else {
                    result.unwrap();
                }
            });
        }
    }

    #[test]
    fn pooled_boundary_wait_keeps_ok_and_durable_notifications_distinct() {
        let ack_ready = Arc::new(AtomicBool::new(false));
        let transport = DurableAckWhenReadyTransport {
            ack_ready: Arc::clone(&ack_ready),
            sent_frames: Vec::new(),
        };
        let (mut sender, _) =
            pooled_boundary_wait_sender(transport, DurableAckTiers::LegacyReplicated);
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap();
        assert_eq!(sender.acked_fsn().unwrap(), None);
        let err = sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_millis(20))
            .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::FailoverRetry);
        ack_ready.store(true, Ordering::Release);
        sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
            .unwrap();
        assert_eq!(sender.acked_fsn().unwrap(), Some(0));
    }

    #[test]
    fn effective_connect_timeout_defaults_only_for_bounded_dials() {
        let explicit = Some(Duration::from_millis(250));

        assert_eq!(
            effective_connect_timeout(true, None),
            Some(Duration::from_secs(15))
        );
        assert_eq!(effective_connect_timeout(true, explicit), explicit);
        assert_eq!(effective_connect_timeout(false, None), None);
        assert_eq!(effective_connect_timeout(false, explicit), explicit);
    }

    #[test]
    fn connect_kind_bounds_reconnects_and_background_dials() {
        assert!(!QwpWsConnectKind::Foreground.bounded_dial());
        assert!(QwpWsConnectKind::ForegroundBounded.bounded_dial());
        assert!(QwpWsConnectKind::BackgroundDrainer.bounded_dial());
        assert_eq!(
            QwpWsConnectKind::Foreground.for_reconnect(),
            QwpWsConnectKind::ForegroundBounded
        );
        assert_eq!(
            QwpWsConnectKind::ForegroundBounded.for_reconnect(),
            QwpWsConnectKind::ForegroundBounded
        );
        assert_eq!(
            QwpWsConnectKind::BackgroundDrainer.for_reconnect(),
            QwpWsConnectKind::BackgroundDrainer
        );
    }

    /// A refreshing provider whose every fetch stalls until `release` fires.
    fn stalled_refreshing_provider(
        cold_wait: Duration,
    ) -> (
        crate::token_provider::RefreshingTokenProvider,
        mpsc::Sender<()>,
    ) {
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let provider = crate::token_provider::RefreshingTokenProvider::builder(
            move || -> crate::Result<crate::token_provider::ExpiringToken> {
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30));
                Err(crate::Error::token_unavailable(
                    true,
                    None,
                    "stalled source",
                ))
            },
        )
        .name("stalled")
        .cold_wait(cold_wait)
        .build()
        .unwrap();
        (provider, release)
    }

    #[test]
    fn a_manual_reconnect_does_not_wait_for_a_refreshing_provider() {
        // A manual-progress reconnect, and a manual orphan drainer's connect,
        // run inside a caller's close_drain, wait or flush: waiting out the
        // cold wait there overran the caller's deadline.
        let (refreshing, release) = stalled_refreshing_provider(Duration::from_secs(20));
        let provider = crate::token_provider::TokenProvider::new(refreshing.clone());
        for kind in [
            QwpWsConnectKind::ForegroundBounded,
            QwpWsConnectKind::BackgroundDrainer,
        ] {
            let started = Instant::now();
            let err = acquire_qwp_ws_provider_header(&provider, kind, None)
                .expect_err("no token is held");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{kind:?} waited {:?} for the provider",
                started.elapsed()
            );
            assert_eq!(err.code(), crate::ErrorCode::SocketError, "{err}");
            assert!(err.is_provider_failure(), "{err}");
            assert!(err.msg().contains("no usable token"), "{err}");
        }
        let _ = release.send(());
        refreshing.close();

        // A connect the caller waits for still waits for the provider's fetch.
        let (refreshing, release) = stalled_refreshing_provider(Duration::from_millis(300));
        let provider = crate::token_provider::TokenProvider::new(refreshing.clone());
        let started = Instant::now();
        acquire_qwp_ws_provider_header(&provider, QwpWsConnectKind::Foreground, None)
            .expect_err("no token is held");
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "a waited-for connect gave up after {:?}",
            started.elapsed()
        );
        let _ = release.send(());
        refreshing.close();
    }

    #[test]
    fn traffic_gate_shutdown_is_sticky_across_socket_registration() {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        let gate = TrafficGate::default();
        gate.register(&client).unwrap().keep();
        gate.shutdown().unwrap();

        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        let err = match gate.register(&client) {
            Ok(_) => panic!("a socket registered after shutdown must be interrupted"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::Interrupted);
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    fn reject_websocket_upgrade(stream: &mut (impl Read + Write)) {
        let mut request = Vec::new();
        let mut chunk = [0u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "client closed before sending the upgrade request");
            request.extend_from_slice(&chunk[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Accept: invalid\r\n\
                  \r\n",
            )
            .unwrap();
        stream.flush().unwrap();
    }

    fn test_tls_server_config() -> Arc<rustls::ServerConfig> {
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};
        use std::fs::File;

        let mut certs_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        certs_dir.pop();
        certs_dir.push("tls_certs");
        let cert_file = File::open(certs_dir.join("server.crt")).unwrap();
        let key_file = File::open(certs_dir.join("server.key")).unwrap();
        let certs = CertificateDer::pem_reader_iter(cert_file)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_reader(key_file).unwrap();
        Arc::new(
            crate::tls_crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    #[test]
    fn failed_upgrade_clears_traffic_gate_before_original_socket_closes() {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            reject_websocket_upgrade(&mut peer);
        });

        let qwp_ws =
            crate::ingress::SenderBuilder::from_conf(format!("ws::addr=127.0.0.1:{port};"))
                .unwrap()
                .qwp_ws
                .unwrap();
        let gate = TrafficGate::default();
        let result = establish_connection(
            "127.0.0.1",
            &port.to_string(),
            false,
            None,
            QwpWsConnectKind::Foreground,
            &qwp_ws,
            None,
            Some(&gate),
        );

        assert!(result.is_err());
        server.join().unwrap();
    }

    #[test]
    fn failed_tls_upgrade_clears_traffic_gate_before_original_socket_closes() {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_config = test_tls_server_config();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            let mut tls_stream = rustls::Stream::new(&mut conn, &mut peer);
            reject_websocket_upgrade(&mut tls_stream);
        });

        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.push("tls_certs/server_rootCA.pem");
        let builder = crate::ingress::SenderBuilder::from_conf(format!(
            "wss::addr=localhost:{port};tls_roots={};",
            root.display()
        ))
        .unwrap();
        let (use_tls, tls_settings, qwp_ws, auth_header) =
            builder.resolve_qwp_ws_ingredients().unwrap();
        let gate = TrafficGate::default();
        let result = establish_connection(
            "localhost",
            &port.to_string(),
            use_tls,
            tls_settings,
            QwpWsConnectKind::Foreground,
            &qwp_ws,
            auth_header.as_deref().map(String::as_str),
            Some(&gate),
        );

        assert!(result.is_err());
        server.join().unwrap();
    }

    /// Reads an upgrade request from `stream`, up to the blank line that ends
    /// its headers.
    fn read_upgrade_request(stream: &mut impl Read) -> String {
        let mut request = Vec::new();
        let mut chunk = [0u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "client closed before sending the upgrade request");
            request.extend_from_slice(&chunk[..read]);
        }
        String::from_utf8(request).unwrap()
    }

    /// The value of the header `name` in an upgrade `request`, matched
    /// case-insensitively.
    fn upgrade_request_header(request: &str, name: &str) -> Option<String> {
        request.split("\r\n").find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    /// Completes the upgrade on `stream` with the `X-QWP-Owned-By` echo of
    /// the owner the request named, or without it when `confirm` is false.
    /// Returns the number of bytes the client sent after the response, until
    /// it hung up.
    fn upgrade_with_owned_by_echo(stream: &mut (impl Read + Write), confirm: bool) -> usize {
        let request = read_upgrade_request(stream);
        let header = |name: &str| upgrade_request_header(&request, name);
        let accept = crate::ws::crypto::compute_accept(&header("Sec-WebSocket-Key").unwrap());
        let owned_by = header("X-QWP-Owned-By").unwrap();
        let echo = if confirm {
            format!("X-QWP-Owned-By: {owned_by}\r\n")
        } else {
            String::new()
        };
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             {echo}\r\n"
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut written = 0;
        let mut buf = [0u8; 256];
        while let Ok(read @ 1..) = stream.read(&mut buf) {
            written += read;
        }
        written
    }

    /// Refuses the upgrade on `stream` with a 403 whose plain-text reason
    /// echoes the request's `Authorization` header, as a proxy may.
    fn refuse_upgrade_echoing_authorization(stream: &mut (impl Read + Write)) {
        let request = read_upgrade_request(stream);
        let authorization = upgrade_request_header(&request, "Authorization").unwrap();
        let reason = format!("refused [Authorization: {authorization}]");
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {reason}",
            reason.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
    }

    /// Connects with `establish_connection` to a one-shot TLS mock, configured
    /// by a `wss` connect string with the extra `settings`, and returns the
    /// mock's port, the outcome, and what `answer` returned. After the TLS
    /// handshake, `answer` responds to the upgrade request. The client's stream
    /// is dropped before the mock is joined, so `answer` may read until the
    /// client hangs up.
    fn establish_tls_connection_to_mock<T: Send + 'static>(
        settings: &str,
        answer: impl FnOnce(&mut rustls::Stream<'_, rustls::ServerConnection, std::net::TcpStream>) -> T
        + Send
        + 'static,
    ) -> (u16, crate::Result<()>, T) {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_config = test_tls_server_config();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            answer(&mut rustls::Stream::new(&mut conn, &mut peer))
        });

        let mut root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.push("tls_certs/server_rootCA.pem");
        let builder = crate::ingress::SenderBuilder::from_conf(format!(
            "wss::addr=localhost:{port};tls_roots={};{settings}",
            root.display()
        ))
        .unwrap();
        let (use_tls, tls_settings, qwp_ws, auth_header) =
            builder.resolve_qwp_ws_ingredients().unwrap();
        let result = establish_connection(
            "localhost",
            &port.to_string(),
            use_tls,
            tls_settings,
            QwpWsConnectKind::Foreground,
            &qwp_ws,
            auth_header.as_deref().map(String::as_str),
            None,
        )
        .map(|_| ());
        let answered = server.join().unwrap();
        (port, result, answered)
    }

    #[test]
    fn tls_upgrade_requires_the_owned_by_echo() {
        for confirm in [true, false] {
            let (port, result, written) =
                establish_tls_connection_to_mock("owned_by=team_a;", move |stream| {
                    upgrade_with_owned_by_echo(stream, confirm)
                });
            match result {
                Ok(()) => assert!(confirm, "connected without the owned_by echo"),
                Err(err) => {
                    assert!(!confirm, "{err}");
                    assert_eq!(written, 0, "the client wrote without the owned_by echo");
                    assert_eq!(err.code(), crate::ErrorCode::ProtocolVersionError);
                    assert_eq!(
                        err.msg(),
                        format!(
                            "WebSocket upgrade failed: server did not confirm owned_by, it \
                             cannot set the owner of auto-created tables and columns \
                             [host=localhost, port={port}, owned_by=team_a, \
                             echoed=<no X-QWP-Owned-By header>]"
                        )
                    );
                }
            }
        }
    }

    #[test]
    fn a_tls_refusal_does_not_reveal_the_token_it_echoes() {
        // The wss twin of `a_refusal_does_not_reveal_the_token_it_echoes`: the
        // TLS branch of `establish_connection` must pass on the credential it
        // sent too, or the reason it reports keeps the token.
        let (_, result, ()) =
            establish_tls_connection_to_mock("token=sentinel-secret-token;", |stream| {
                refuse_upgrade_echoing_authorization(stream)
            });
        let err = result.expect_err("a refused upgrade must fail the connection");
        assert_eq!(err.code(), crate::ErrorCode::AuthError);
        assert_eq!(
            err.msg(),
            "WebSocket upgrade authentication failed: HTTP status 403 \
             [reason=refused [Authorization: Bearer [redacted credential]]]"
        );
    }

    #[test]
    fn connect_tcp_to_any_addr_falls_back_after_refused_ipv6() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::thread::spawn(move || listener.accept().unwrap());
        let bad_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
        let good_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

        let tcp = connect_tcp_to_any_addr(
            "localhost",
            &port.to_string(),
            &[bad_v6, good_v4],
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();

        drop(tcp);
        let _ = accepted.join().unwrap();
    }

    #[test]
    fn connect_tcp_to_any_addr_times_out_against_blackhole() {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        // 192.0.2.1 is RFC 5737 TEST-NET-1: globally unrouted, so the SYN is
        // dropped and the dial blocks until connect_timeout fires (instead of
        // the OS default, which is tens of seconds).
        let blackhole = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 19009));
        let start = std::time::Instant::now();
        let err = match connect_tcp_to_any_addr(
            "192.0.2.1",
            "19009",
            &[blackhole],
            Duration::from_secs(1),
            Some(Duration::from_millis(300)),
            None,
        ) {
            Err(e) => e,
            Ok(_) => panic!("dialing a blackhole endpoint must not succeed"),
        };
        assert_eq!(
            err.code(),
            crate::ErrorCode::ConnectTimeout,
            "expected ConnectTimeout, got {:?}: {}",
            err.code(),
            err.msg()
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the dial must be bounded by connect_timeout (~300ms)"
        );
    }

    #[test]
    fn connect_tcp_to_any_addr_stops_between_addresses_after_gate_shutdown() {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

        let gate = TrafficGate::default();
        gate.shutdown().unwrap();
        let blackhole = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 19009));

        let start = std::time::Instant::now();
        let err = match connect_tcp_to_any_addr(
            "192.0.2.1",
            "19009",
            &[blackhole],
            Duration::from_secs(1),
            Some(Duration::from_millis(300)),
            Some(&gate),
        ) {
            Err(e) => e,
            Ok(_) => panic!("a shut gate must stop the dial walk"),
        };
        assert!(
            err.msg().contains("shutting down during connect"),
            "unexpected error: {}",
            err.msg()
        );
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "a shut gate must skip the dial entirely"
        );
    }

    #[test]
    fn connect_tcp_sets_post_connect_io_timeout() {
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::thread::spawn(move || listener.accept().unwrap());
        let io_timeout = Duration::from_millis(250);

        let tcp =
            connect_qwp_ws_tcp("127.0.0.1", &port.to_string(), io_timeout, None, None).unwrap();

        assert_eq!(tcp.tcp().read_timeout().unwrap(), Some(io_timeout));
        assert_eq!(tcp.tcp().write_timeout().unwrap(), Some(io_timeout));
        drop(tcp);
        let _ = accepted.join().unwrap();
    }

    #[test]
    fn frame_short_payload_is_masked() {
        let mut out = Vec::new();
        let payload = b"hello";
        codec::write_frame_to_buf(&mut out, Opcode::Binary, payload, [0; 4]);
        assert_eq!(out[0], 0x82); // FIN | binary
        assert_eq!(out[1] & 0x80, 0x80); // masked
        assert_eq!(out[1] & 0x7F, 5); // length
    }

    #[test]
    fn write_ping_frame_masks_client_ping() {
        let mut stream = InMemoryWs::new(Vec::new());
        let mut scratch = Vec::new();

        write_ping_frame(&mut stream, &mut scratch, b"da").unwrap();

        assert_eq!(stream.written[0], 0x80 | OPCODE_PING);
        assert_eq!(stream.written[1] & 0x80, 0x80);
        assert_eq!(stream.written[1] & 0x7f, 2);
    }

    #[test]
    fn masked_server_frame_is_protocol_error() {
        let mut masked_frame = Vec::new();
        codec::write_frame_to_buf(&mut masked_frame, Opcode::Binary, b"hello", [0; 4]);
        let err = read_message(
            &mut std::io::Cursor::new(masked_frame),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();

        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg().contains("must not be masked"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn frame_reader_rejects_rsv_bits_without_extension() {
        let mut frame = Vec::new();
        append_server_frame(&mut frame, true, OPCODE_BINARY, b"hello");
        frame[0] |= 0x40;
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        let err = reader
            .try_read_buffered_for_test(&mut written, &mut scratch)
            .unwrap_err();

        assert_protocol_violation_contains(err, "RSV bits");
    }

    #[test]
    fn frame_reader_rejects_one_byte_close_payload() {
        let mut frame = Vec::new();
        append_server_frame(&mut frame, true, OPCODE_CLOSE, &[0x03]);
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        let err = reader
            .try_read_buffered_for_test(&mut written, &mut scratch)
            .unwrap_err();

        assert_protocol_violation_contains(err, "payload length must be 0 or at least 2 bytes");
    }

    #[test]
    fn frame_reader_rejects_non_minimal_16_bit_payload_length() {
        let frame = [0x80 | OPCODE_BINARY, 126, 0, 125];
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        let err = reader
            .try_read_buffered_for_test(&mut written, &mut scratch)
            .unwrap_err();

        assert_protocol_violation_contains(err, "non-minimal 16-bit encoding");
    }

    #[test]
    fn frame_reader_rejects_non_minimal_64_bit_payload_length() {
        let mut frame = vec![0x80 | OPCODE_BINARY, 127];
        frame.extend_from_slice(&0xffffu64.to_be_bytes());
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        let err = reader
            .try_read_buffered_for_test(&mut written, &mut scratch)
            .unwrap_err();

        assert_protocol_violation_contains(err, "non-minimal 64-bit encoding");
    }

    struct InMemoryWs {
        read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl InMemoryWs {
        fn new(read: Vec<u8>) -> Self {
            Self {
                read: std::io::Cursor::new(read),
                written: Vec::new(),
            }
        }
    }

    impl std::io::Read for InMemoryWs {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.read, buf)
        }
    }

    impl std::io::Write for InMemoryWs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct UpgradeResponseWithFrame {
        written: Vec<u8>,
        read: std::io::Cursor<Vec<u8>>,
        payload: Vec<u8>,
        response_built: bool,
    }

    impl UpgradeResponseWithFrame {
        fn new(payload: &[u8]) -> Self {
            Self {
                written: Vec::new(),
                read: std::io::Cursor::new(Vec::new()),
                payload: payload.to_vec(),
                response_built: false,
            }
        }

        fn build_response(&mut self) {
            let request = std::str::from_utf8(&self.written).unwrap();
            let key = request
                .split("\r\n")
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim())
                })
                .unwrap();
            let accept = crate::ws::crypto::compute_accept(key);
            let mut response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Version: 1\r\n\
                 \r\n"
            )
            .into_bytes();
            append_server_frame(&mut response, true, OPCODE_BINARY, &self.payload);
            self.read = std::io::Cursor::new(response);
            self.response_built = true;
        }
    }

    impl std::io::Read for UpgradeResponseWithFrame {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.response_built {
                self.build_response();
            }
            std::io::Read::read(&mut self.read, buf)
        }
    }

    impl std::io::Write for UpgradeResponseWithFrame {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn append_server_frame(out: &mut Vec<u8>, fin: bool, opcode: u8, payload: &[u8]) {
        let fin_bit = if fin { 0x80 } else { 0x00 };
        out.push(fin_bit | (opcode & 0x0F));
        let plen = payload.len();
        if plen <= 125 {
            out.push(plen as u8);
        } else if plen <= 0xFFFF {
            out.push(126);
            out.extend_from_slice(&(plen as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(plen as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
    }

    #[test]
    fn perform_upgrade_preserves_coalesced_websocket_frame() {
        // Server coalesces a WS data frame onto the tail of the upgrade
        // response. The shared `handshake::upgrade` MUST surface those
        // bytes via `Handshake.leftover` so the ingress frame reader can
        // consume them without losing the leading frame.
        let mut stream = UpgradeResponseWithFrame::new(b"\x02\x00");

        let extras = codec::qwp_extra_headers(None, 1, None, DurableAckTiers::Off, None);
        let handshake =
            crate::ws::handshake::upgrade(&mut stream, "localhost:9000", codec::WS_PATH, &extras)
                .unwrap();
        let result =
            codec::validate_qwp_handshake_headers(&handshake.headers, 1, DurableAckTiers::Off)
                .unwrap();
        let leftover = handshake.leftover;

        assert_eq!(result.version, 1);
        let mut reader = WsFrameReader::with_initial_input(leftover);
        let mut written = Vec::new();
        let mut scratch = Vec::new();
        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Message {
                opcode: OPCODE_BINARY
            }
        );
        assert_eq!(reader.message(), b"\x02\x00");
    }

    fn assert_protocol_violation_contains(err: WsMessageError, needle: &str) {
        match err {
            WsMessageError::ProtocolViolation(reason) => {
                assert!(reason.contains(needle), "got: {reason}");
            }
            other => panic!("expected protocol violation, got {other:?}"),
        }
    }

    #[test]
    fn normal_close_is_reconnectable_role_movement_shape() {
        let mut frames = Vec::new();
        append_server_frame(&mut frames, true, OPCODE_CLOSE, &1000u16.to_be_bytes());
        let mut stream = InMemoryWs::new(frames);
        let mut scratch = Vec::new();
        let mut out = Vec::new();

        let err = read_message_with_close(&mut stream, &mut scratch, &mut out).unwrap_err();

        match err {
            WsMessageError::Close(close) => {
                assert_eq!(close.code, Some(1000));
                assert!(close.reason.is_empty());
            }
            other => panic!("expected normal close, got {other:?}"),
        }
    }

    #[test]
    fn read_message_preserves_fragment_across_ping() {
        let mut frames = Vec::new();
        append_server_frame(&mut frames, false, OPCODE_BINARY, b"hello ");
        append_server_frame(&mut frames, true, OPCODE_PING, b"p");
        append_server_frame(&mut frames, true, OPCODE_CONTINUATION, b"world");
        let mut stream = InMemoryWs::new(frames);
        let mut scratch = Vec::new();
        let mut out = Vec::new();

        let opcode = read_message_with_close(&mut stream, &mut scratch, &mut out).unwrap();

        assert_eq!(opcode, OPCODE_BINARY);
        assert_eq!(out, b"hello world");
        assert!(!stream.written.is_empty());
    }

    #[test]
    fn frame_reader_rejects_fragmented_message_over_aggregate_limit() {
        let mut frames = Vec::new();
        append_server_frame(&mut frames, false, OPCODE_BINARY, b"abc");
        append_server_frame(&mut frames, true, OPCODE_CONTINUATION, b"def");
        let mut reader = WsFrameReader::with_max_message_bytes_for_test(5);
        reader.append_input_for_test(&frames);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Progress
        );
        let err = reader
            .try_read_buffered_for_test(&mut written, &mut scratch)
            .unwrap_err();

        assert_protocol_violation_contains(err, "WebSocket message too large: 6 bytes");
        assert_eq!(reader.message(), b"abc");
    }

    #[test]
    fn frame_reader_consumes_pong_then_buffered_binary_message() {
        let mut frames = Vec::new();
        append_server_frame(&mut frames, true, OPCODE_PONG, b"");
        append_server_frame(&mut frames, true, OPCODE_BINARY, b"\x02\x00");
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frames);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Progress
        );
        assert!(written.is_empty());
        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Message {
                opcode: OPCODE_BINARY
            }
        );
        assert_eq!(reader.message(), b"\x02\x00");
    }

    #[test]
    fn frame_reader_answers_ping_and_returns_progress() {
        let mut frame = Vec::new();
        append_server_frame(&mut frame, true, OPCODE_PING, b"p");
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Progress
        );
        assert_eq!(written[0], 0x80 | OPCODE_PONG);
        assert_eq!(written[1] & 0x80, 0x80);
        assert_eq!(written[1] & 0x7f, 1);
    }

    #[test]
    fn frame_reader_preserves_incomplete_buffered_payload_until_complete() {
        let mut frame = Vec::new();
        append_server_frame(&mut frame, true, OPCODE_BINARY, b"ok");
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frame[..3]);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Idle
        );
        reader.append_input_for_test(&frame[3..]);
        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Message {
                opcode: OPCODE_BINARY
            }
        );
        assert_eq!(reader.message(), b"ok");
    }

    #[test]
    fn frame_reader_compacts_consumed_small_frames() {
        let mut frames = Vec::new();
        for _ in 0..2500 {
            append_server_frame(&mut frames, true, OPCODE_PONG, b"");
        }
        append_server_frame(&mut frames, true, OPCODE_BINARY, b"done");
        let original_len = frames.len();
        let mut reader = WsFrameReader::new();
        reader.append_input_for_test(&frames);
        let mut written = Vec::new();
        let mut scratch = Vec::new();

        for _ in 0..2500 {
            assert_eq!(
                reader
                    .try_read_buffered_for_test(&mut written, &mut scratch)
                    .unwrap(),
                WsFrameRead::Progress
            );
        }
        assert!(
            reader.input.len() < original_len,
            "reader did not compact consumed frames"
        );
        assert_eq!(
            reader
                .try_read_buffered_for_test(&mut written, &mut scratch)
                .unwrap(),
            WsFrameRead::Message {
                opcode: OPCODE_BINARY
            }
        );
        assert_eq!(reader.message(), b"done");
    }

    /// Run with:
    /// `cargo test --features sync-sender-qwp-ws --lib read_message_zero_alloc_after_warmup -- --ignored --test-threads=1`
    #[test]
    #[ignore]
    fn read_message_zero_alloc_after_warmup() {
        use crate::alloc_counter;

        let mut frame = Vec::new();
        append_server_frame(&mut frame, true, OPCODE_BINARY, b"\x00\x00");
        let mut scratch = Vec::with_capacity(64);
        let mut out = Vec::with_capacity(64);

        let mut warmup = InMemoryWs::new(frame.clone());
        assert_eq!(
            read_message_with_close(&mut warmup, &mut scratch, &mut out).unwrap(),
            OPCODE_BINARY
        );
        assert_eq!(out, b"\x00\x00");

        let mut counted = InMemoryWs::new(frame);
        alloc_counter::start_counting();
        assert_eq!(
            read_message_with_close(&mut counted, &mut scratch, &mut out).unwrap(),
            OPCODE_BINARY
        );
        let alloc_count = alloc_counter::stop_counting();

        assert_eq!(out, b"\x00\x00");
        assert_eq!(
            alloc_count, 0,
            "Expected zero allocations for warmed QWP/WebSocket inbound message read, got {alloc_count}"
        );
    }

    #[derive(Debug)]
    struct BlockingFirstSendTransport {
        send_started: mpsc::Sender<()>,
        release_send: mpsc::Receiver<()>,
        should_block_send: bool,
        sent_frames: Vec<SentFrame>,
    }

    impl QwpWsCoreTransport for BlockingFirstSendTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            let sent_frame = frame.sent_frame();
            if self.should_block_send {
                self.should_block_send = false;
                self.send_started.send(()).unwrap();
                self.release_send
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            self.sent_frames.push(sent_frame);
            Ok(TransportSendResult::NoResponse)
        }
    }

    #[derive(Debug)]
    struct AckWhenReadyTransport {
        ack_ready: Arc<AtomicBool>,
        sent_frames: Vec<SentFrame>,
    }

    impl QwpWsCoreTransport for AckWhenReadyTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            if self.ack_ready.swap(false, Ordering::AcqRel) {
                Ok(TransportPoll::Response(TransportResponse::Ack {
                    wire_seq: 0,
                }))
            } else {
                Ok(TransportPoll::Idle)
            }
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            self.sent_frames.push(frame.sent_frame());
            Ok(TransportSendResult::NoResponse)
        }
    }

    #[derive(Debug)]
    struct DurableAckWhenReadyTransport {
        ack_ready: Arc<AtomicBool>,
        sent_frames: Vec<SentFrame>,
    }

    impl DurableAckWhenReadyTransport {
        fn table_seq_txns() -> Vec<TableSeqTxn> {
            vec![TableSeqTxn {
                table: "trades".to_string(),
                seq_txn: 10,
            }]
        }
    }

    impl QwpWsCoreTransport for DurableAckWhenReadyTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            if self.ack_ready.swap(false, Ordering::AcqRel) {
                Ok(TransportPoll::Response(TransportResponse::DurableAck {
                    table_seq_txns: Self::table_seq_txns(),
                    local: false,
                }))
            } else {
                Ok(TransportPoll::Idle)
            }
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            self.sent_frames.push(frame.sent_frame());
            Ok(TransportSendResult::Response(
                TransportResponse::DurableOk {
                    wire_seq: 0,
                    table_seq_txns: Self::table_seq_txns(),
                },
            ))
        }
    }

    #[test]
    fn threaded_runner_accepts_publication_while_transport_send_is_blocked() {
        let (send_started_tx, send_started_rx) = mpsc::channel();
        let (release_send_tx, release_send_rx) = mpsc::channel();
        let queue = memory_queue(1024);
        let transport = BlockingFirstSendTransport {
            send_started: send_started_tx,
            release_send: release_send_rx,
            should_block_send: true,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let mut runner = SyncQwpWsRunner::start(driver);

        runner.publish_replay_payload(b"first").unwrap();
        send_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        std::thread::scope(|scope| {
            let (published_tx, published_rx) = mpsc::channel();
            let runner = &mut runner;
            let publish_thread = scope.spawn(move || {
                let result = runner.publish_replay_payload(b"second");
                let _ = published_tx.send(result.map(|_| ()));
            });

            let publish_result = match published_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(result) => result,
                Err(err) => {
                    let _ = release_send_tx.send(());
                    publish_thread.join().unwrap();
                    panic!("publication waited for blocked transport send: {err:?}");
                }
            };
            publish_result.unwrap();
            publish_thread.join().unwrap();
        });

        release_send_tx.send(()).unwrap();
        drop(runner);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn runner_shutdown_timeout_keeps_slot_locked_until_worker_exit() {
        let dir = TempDir::new().unwrap();
        let slot_options = SfaSlotOptions {
            sf_dir: dir.path().to_path_buf(),
            sender_id: "blocked-runner".to_string(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        };
        let queue = SfaSlotQueue::open(slot_options.clone()).unwrap();
        let (send_started_tx, send_started_rx) = mpsc::channel();
        let (release_send_tx, release_send_rx) = mpsc::channel();
        let transport = BlockingFirstSendTransport {
            send_started: send_started_tx,
            release_send: release_send_rx,
            should_block_send: true,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let mut runner = SyncQwpWsRunner::start(driver);
        runner.shutdown_timeout = Duration::from_millis(50);

        runner.publish_replay_payload(b"blocked").unwrap();
        send_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        let started = Instant::now();
        drop(runner);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "runner drop exceeded its shutdown backstop"
        );

        match SfaSlotQueue::open(slot_options.clone()) {
            Err(SfaQueueError::SlotInUse { .. }) => {}
            Err(err) => panic!("expected the detached worker to retain the slot lock: {err:?}"),
            Ok(_) => panic!("detached worker released its slot before exiting"),
        }

        release_send_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match SfaSlotQueue::open(slot_options.clone()) {
                Ok(queue) => {
                    // The unacked frame must survive the detached worker's
                    // exit and replay to the next adopter of the slot.
                    let mut driver =
                        QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::ack_each_send());
                    assert_eq!(
                        driver.drive_once().unwrap(),
                        DriveOutcome::Acked { wire_seq: 0 }
                    );
                    assert_eq!(
                        driver.poll_event(),
                        Some(DriverEvent::Sent {
                            fsn: 0,
                            wire_seq: 0
                        })
                    );
                    break;
                }
                Err(SfaQueueError::SlotInUse { .. }) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("slot did not become reusable after worker exit: {err:?}"),
            }
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn async_initial_connect_shutdown_releases_slot_while_provider_is_blocked() {
        let dir = TempDir::new().unwrap();
        let (qwp_ws, provider) =
            qwp_ws_config_with_blocked_provider(dir.path(), "blocked-initial-provider");
        let queue = open_configured_qwp_ws_queue(&qwp_ws).unwrap();
        let traffic_gate = Arc::new(TrafficGate::default());
        let pending_connect = QwpWsPendingConnect::new(
            "127.0.0.1",
            "1",
            false,
            None,
            &qwp_ws,
            None,
            *qwp_ws.request_durable_ack,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&traffic_gate),
            false,
            Vec::new(),
            0,
        );
        let mut runner = SyncQwpWsRunner::start_pending_connect(
            queue,
            pending_connect,
            Duration::from_secs(1),
            *qwp_ws.error_inbox_capacity,
            None,
        );
        runner.shutdown_timeout = Duration::from_millis(100);
        provider.wait_until_started();

        let started = Instant::now();
        drop(runner);
        let drop_elapsed = started.elapsed();
        let reopened = open_configured_qwp_ws_queue(&qwp_ws);
        provider.release_and_wait();

        assert!(
            drop_elapsed < Duration::from_secs(1),
            "runner shutdown waited for the blocked token provider: {drop_elapsed:?}"
        );
        drop(reopened.unwrap_or_else(|err| {
            panic!("blocked initial-connect provider retained the SFA slot after shutdown: {err}")
        }));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn reconnect_shutdown_releases_slot_while_provider_is_blocked() {
        use std::net::{Ipv4Addr, TcpListener};

        let dir = TempDir::new().unwrap();
        let (qwp_ws, provider) =
            qwp_ws_config_with_blocked_provider(dir.path(), "blocked-reconnect-provider");
        let queue = open_configured_qwp_ws_queue(&qwp_ws).unwrap();

        // Seed the transport with an already-connected socket, then close its
        // peer. The first publication drives the real blocking transport into
        // its reconnect path, where token acquisition deliberately blocks.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (peer, _) = listener.accept().unwrap();
        drop(peer);

        let traffic_gate = Arc::new(TrafficGate::default());
        let endpoints = qwp_ws_configured_endpoints("127.0.0.1", &port.to_string(), &qwp_ws);
        let transport = BlockingQwpWsTransport::from_connected(
            Arc::clone(&endpoints),
            QwpWsHostHealthTracker::new(endpoints.len()),
            false,
            None,
            QwpWsConnectKind::Foreground,
            qwp_ws.clone(),
            None,
            Arc::new(AtomicUsize::new(0)),
            Some(Arc::clone(&traffic_gate)),
            QwpWsConnectRoundSuccess {
                endpoint_idx: 0,
                stream: WsStream::Plain(NoSigpipeTcp::new(client).unwrap()),
                negotiated_version: 1,
                server_max_batch_size: 0,
                leftover: Vec::new(),
            },
        );
        let driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let (store, send_core) = driver.into_parts();
        let mut runner = SyncQwpWsRunner::start_with_append_deadline(
            store,
            send_core,
            Duration::from_secs(1),
            traffic_gate,
        );
        runner.shutdown_timeout = Duration::from_millis(100);
        runner.publish_replay_payload(b"blocked reconnect").unwrap();
        provider.wait_until_started();

        let started = Instant::now();
        drop(runner);
        let drop_elapsed = started.elapsed();
        let reopened = open_configured_qwp_ws_queue(&qwp_ws);
        provider.release_and_wait();

        assert!(
            drop_elapsed < Duration::from_secs(1),
            "runner shutdown waited for the blocked reconnect provider: {drop_elapsed:?}"
        );
        drop(reopened.unwrap_or_else(|err| {
            panic!("blocked reconnect provider retained the SFA slot after shutdown: {err}")
        }));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn runner_drives_periodic_sync_from_config() {
        let dir = TempDir::new().unwrap();
        let qwp_ws = periodic_qwp_ws_config(dir.path(), "periodic-driver");
        let queue = open_configured_qwp_ws_queue(&qwp_ws).unwrap();
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let (mut store, send_core) = driver.into_parts();
        store.try_submit(b"periodic").unwrap();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress,
            cold_effects: VecDeque::new(),
            backpressure: Arc::new(BackpressureNotifier::new()),
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle,
        };

        assert_eq!(
            core.drive_step(&shared, &AtomicBool::new(false), &LookupAbortHandle::new(),),
            RunnerStep::Continue
        );

        let mut store = shared.lock().unwrap();
        assert!(!store.storage_maintenance_in_flight().unwrap());
        assert!(
            store.take_storage_maintenance_step().unwrap().is_none(),
            "the runner must finish the initial periodic sync and arm its configured cadence"
        );
        store.close_queue().unwrap();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn runner_periodic_sync_failure_notifies_completion_waiters() {
        use super::super::qwp_ws_sfa_segment::fail_sync_after_for_test;

        let dir = TempDir::new().unwrap();
        let qwp_ws = periodic_qwp_ws_config(dir.path(), "periodic-wait-error");
        let queue = open_configured_qwp_ws_queue(&qwp_ws).unwrap();
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let (mut store, send_core) = driver.into_parts();
        store.try_submit(b"periodic").unwrap();
        let producer = store.take_producer().unwrap();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let notifier = Arc::new(BackpressureNotifier::new());
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress,
            cold_effects: VecDeque::new(),
            backpressure: Arc::clone(&notifier),
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle,
        };

        let generation = notifier.generation();
        producer.check_durability().unwrap();
        fail_sync_after_for_test(0);
        assert_eq!(
            core.finish_storage_maintenance(&shared),
            RunnerStep::Continue
        );
        assert!(
            notifier.wait_for_change(generation, Some(Instant::now())),
            "a periodic failure must be observable even if it precedes the wait"
        );
        assert!(matches!(
            producer.check_durability(),
            Err(SfaQueueError::Durability(_))
        ));
        assert!(
            !core.lifecycle.is_terminal(),
            "periodic sync failure is retryable"
        );
        drop(producer);
        shared.lock().unwrap().close_queue().unwrap();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn threaded_runner_waits_for_in_flight_periodic_sync_before_close() {
        let dir = TempDir::new().unwrap();
        let sender_id = "periodic-runner";
        let qwp_ws = periodic_qwp_ws_config(dir.path(), sender_id);
        let slot_options = SfaSlotOptions {
            sf_dir: dir.path().to_path_buf(),
            sender_id: sender_id.to_owned(),
            segment_size_bytes: 256,
            max_bytes: 1024,
            periodic_sync_interval: Some(Duration::from_secs(3600)),
        };
        let mut queue = open_configured_qwp_ws_queue(&qwp_ws).unwrap();
        let receipt = PublicationLog::try_publish(&mut queue, b"periodic").unwrap();
        PublicationLog::progress_view(&queue)
            .complete_through_fsn(receipt.fsn)
            .unwrap();
        PublicationLog::persist_completed_fsn(&mut queue, receipt.fsn);

        // Hold the real sync step instead of racing a filesystem call: taking
        // it sets the production in-flight flag until finish is reported.
        let sync_step = PublicationLog::take_storage_maintenance_step(&mut queue, false)
            .unwrap()
            .expect("periodic queue must offer its initial sync step");
        assert!(matches!(sync_step, SfaStorageStep::SyncPublished(_)));
        assert!(PublicationLog::storage_maintenance_in_flight(&queue).unwrap());

        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let mut runner = SyncQwpWsRunner::start(driver);
        runner.begin_close();

        // An already-expired deadline probes the gate without sleeping.
        let err = runner
            .drain_to_deadline(Some(Instant::now()))
            .expect_err("close must wait for the held periodic sync step");
        assert!(err.msg().contains("close drain timed out"));
        assert!(matches!(
            SfaSlotQueue::open(slot_options.clone()),
            Err(SfaQueueError::SlotInUse { .. })
        ));

        let sync_result = sync_step.perform().unwrap();
        runner
            .shared
            .lock()
            .unwrap()
            .finish_storage_maintenance(sync_result)
            .unwrap();
        runner
            .shared
            .lock()
            .unwrap()
            .complete_storage_maintenance()
            .unwrap();
        runner.drain_to_deadline(None).unwrap();

        SfaSlotQueue::open(slot_options).unwrap();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn threaded_runner_waits_for_in_flight_hot_spare_creation_before_close() {
        let dir = TempDir::new().unwrap();
        let slot_options = SfaSlotOptions {
            sf_dir: dir.path().to_path_buf(),
            sender_id: "hot-spare-runner".to_string(),
            segment_size_bytes: 38,
            max_bytes: 114,
            periodic_sync_interval: None,
        };
        let mut queue = SfaSlotQueue::open(slot_options.clone()).unwrap();
        PublicationLog::try_publish(&mut queue, b"first").unwrap();
        let last = PublicationLog::try_publish(&mut queue, b"second").unwrap();
        PublicationLog::progress_view(&queue)
            .complete_through_fsn(last.fsn)
            .unwrap();
        PublicationLog::persist_completed_fsn(&mut queue, last.fsn);

        // Retire the sealed segment first so the next maintenance task is the
        // hot-spare creation involved in the close race.
        let trim_step = PublicationLog::take_storage_maintenance_step(&mut queue, false)
            .unwrap()
            .expect("completed sealed segment must schedule trim");
        assert!(matches!(trim_step, SfaStorageStep::Trim(_)));
        let trim_result = trim_step.perform().unwrap();
        PublicationLog::finish_storage_maintenance(&mut queue, trim_result, false).unwrap();
        PublicationLog::complete_storage_maintenance(&mut queue).unwrap();

        // Hold the real task after taking it. This is the precise window where
        // its off-lock file creation used to race a fully drained close.
        let create_step = PublicationLog::take_storage_maintenance_step(&mut queue, true)
            .unwrap()
            .expect("queue without a spare must schedule creation");
        assert!(matches!(create_step, SfaStorageStep::CreateHotSpare { .. }));
        assert!(PublicationLog::storage_maintenance_in_flight(&queue).unwrap());

        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let mut runner = SyncQwpWsRunner::start(driver);
        runner.begin_close();

        let err = runner
            .drain_to_deadline(Some(Instant::now()))
            .expect_err("close must wait for the held hot-spare creation");
        assert!(err.msg().contains("close drain timed out"));
        assert!(matches!(
            SfaSlotQueue::open(slot_options.clone()),
            Err(SfaQueueError::SlotInUse { .. })
        ));

        let create_result = create_step.perform().unwrap();
        let cleanup = runner
            .shared
            .lock()
            .unwrap()
            .finish_storage_maintenance(create_result)
            .unwrap()
            .into_cleanup()
            .expect("closing queue must abandon the created spare");
        assert!(cleanup.perform().is_none());
        runner
            .shared
            .lock()
            .unwrap()
            .complete_storage_maintenance()
            .unwrap();
        runner.drain_to_deadline(None).unwrap();

        SfaSlotQueue::open(slot_options).unwrap();
    }

    #[test]
    fn empty_sender_error_polls_do_not_wait_for_storage_maintenance() {
        let driver =
            QwpWsCoreTestHarness::from_queue(memory_queue(8192), FakeOrderedServer::no_response());
        let runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));
        let shared = Arc::clone(&runner.shared);
        let guard = shared.lock().unwrap();
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let runner = &runner;
            let polling = scope.spawn(move || {
                tx.send((
                    runner.poll_sender_error(),
                    runner.poll_sender_error_notification(),
                ))
                .unwrap();
            });
            let result = rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            polling.join().unwrap();
            let (error, notification) = result.expect("empty polls must not wait on the store");
            assert_eq!(error.unwrap(), None);
            assert_eq!(notification.unwrap(), None);
        });
    }

    #[test]
    fn threaded_sfa_publication_does_not_take_shared_store_mutex() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));
        let shared = Arc::clone(&runner.shared);
        let guard = shared.lock().unwrap();

        std::thread::scope(|scope| {
            let (published_tx, published_rx) = mpsc::channel();
            let runner = &mut runner;
            let publish_thread = scope.spawn(move || {
                let result = runner.publish_replay_payload(b"sfa-first");
                let _ = published_tx.send(result);
            });

            assert_eq!(
                published_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .unwrap(),
                0
            );
            publish_thread.join().unwrap();
        });

        drop(guard);
        drop(runner);
    }

    #[test]
    fn threaded_sfa_send_progress_does_not_take_shared_store_mutex() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let (send_started_tx, send_started_rx) = mpsc::channel();
        let (release_send_tx, release_send_rx) = mpsc::channel();
        let transport = BlockingFirstSendTransport {
            send_started: send_started_tx,
            release_send: release_send_rx,
            should_block_send: true,
            sent_frames: Vec::new(),
        };
        let mut driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let receipt = driver.try_submit(b"sfa-first").unwrap();
        assert_eq!(receipt.fsn, 0);
        let (store, send_core) = driver.into_parts();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let mut guard = Some(shared.lock().unwrap());
        let backpressure = Arc::new(BackpressureNotifier::new());
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress,
            cold_effects: VecDeque::new(),
            backpressure,
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle,
        };
        let stop = AtomicBool::new(false);
        let shared_for_step = Arc::clone(&shared);

        std::thread::scope(|scope| {
            let step_thread =
                scope.spawn(|| core.drive_step(&shared_for_step, &stop, &LookupAbortHandle::new()));
            match send_started_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(()) => {}
                Err(err) => {
                    drop(guard.take());
                    let _ = send_started_rx.recv_timeout(Duration::from_secs(2));
                    let _ = release_send_tx.send(());
                    step_thread.join().unwrap();
                    panic!("send progress waited for shared-store mutex: {err:?}");
                }
            }
            release_send_tx.send(()).unwrap();
            drop(guard.take());
            assert_eq!(step_thread.join().unwrap(), RunnerStep::Continue);
        });
    }

    #[test]
    fn threaded_sfa_ack_progress_does_not_take_shared_store_mutex() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let ack_ready = Arc::new(AtomicBool::new(false));
        let transport = AckWhenReadyTransport {
            ack_ready: Arc::clone(&ack_ready),
            sent_frames: Vec::new(),
        };
        let mut driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let receipt = driver.try_submit(b"sfa-first").unwrap();
        assert_eq!(receipt.fsn, 0);
        let (store, send_core) = driver.into_parts();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let backpressure = Arc::new(BackpressureNotifier::new());
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress: progress.clone(),
            cold_effects: VecDeque::new(),
            backpressure,
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle,
        };
        let stop = AtomicBool::new(false);

        assert_eq!(
            core.drive_step(&shared, &stop, &LookupAbortHandle::new()),
            RunnerStep::Continue
        );
        assert_eq!(progress.completed_fsn(), None);

        let mut guard = Some(shared.lock().unwrap());
        ack_ready.store(true, Ordering::Release);
        let shared_for_step = Arc::clone(&shared);
        std::thread::scope(|scope| {
            let step_thread =
                scope.spawn(|| core.drive_step(&shared_for_step, &stop, &LookupAbortHandle::new()));
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if progress.completed_fsn() == Some(0) {
                    drop(guard.take());
                    assert_eq!(step_thread.join().unwrap(), RunnerStep::Continue);
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            drop(guard.take());
            let _ = step_thread.join();
            panic!("ACK progress waited for shared-store mutex");
        });
    }

    #[test]
    fn threaded_sfa_durable_ack_progress_does_not_take_shared_store_mutex() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let ack_ready = Arc::new(AtomicBool::new(false));
        let transport = DurableAckWhenReadyTransport {
            ack_ready: Arc::clone(&ack_ready),
            sent_frames: Vec::new(),
        };
        let mut driver = QwpWsCoreTestHarness::from_queue_with_reconnect_policy(
            queue,
            transport,
            ReconnectPolicy::bounded(Duration::MAX, Duration::ZERO, Duration::ZERO),
            DurableAckTiers::LegacyReplicated,
        );
        let receipt = driver.try_submit(b"sfa-first").unwrap();
        assert_eq!(receipt.fsn, 0);
        let (store, send_core) = driver.into_parts();
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let backpressure = Arc::new(BackpressureNotifier::new());
        let ok_completed_upper = Arc::new(AtomicU64::new(0));
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress: progress.clone(),
            cold_effects: VecDeque::new(),
            backpressure,
            ok_completed_upper: Arc::clone(&ok_completed_upper),
            lifecycle,
        };
        let stop = AtomicBool::new(false);

        assert_eq!(
            core.drive_step(&shared, &stop, &LookupAbortHandle::new()),
            RunnerStep::Continue
        );
        assert_eq!(ok_completed_upper.load(Ordering::Acquire), 1);
        assert_eq!(progress.completed_fsn(), None);

        let mut guard = Some(shared.lock().unwrap());
        ack_ready.store(true, Ordering::Release);
        let shared_for_step = Arc::clone(&shared);
        std::thread::scope(|scope| {
            let step_thread =
                scope.spawn(|| core.drive_step(&shared_for_step, &stop, &LookupAbortHandle::new()));
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if progress.completed_fsn() == Some(0) {
                    drop(guard.take());
                    assert_eq!(step_thread.join().unwrap(), RunnerStep::Continue);
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            drop(guard.take());
            let _ = step_thread.join();
            panic!("durable ACK progress waited for shared-store mutex");
        });
    }

    #[test]
    fn threaded_sfa_ok_fsn_uses_completed_fsn_lower_bound() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let mut driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let receipt = driver.try_submit(b"sfa-completed").unwrap();
        let (store, send_core) = driver.into_parts();
        let progress = store.progress_view();
        progress.complete_through_fsn(receipt.fsn).unwrap();
        let runner = SyncQwpWsRunner::start_with_append_deadline(
            store,
            send_core,
            Duration::from_secs(5),
            Arc::new(TrafficGate::default()),
        );

        assert_eq!(runner.ok_fsn().unwrap(), Some(receipt.fsn));
    }

    #[test]
    fn threaded_sfa_watermark_reads_do_not_take_shared_store_mutex() {
        let dir = TempDir::new().unwrap();
        let queue = SfaFrameQueue::open(SfaQueueOptions {
            slot_dir: dir.path().to_path_buf(),
            segment_size_bytes: 4096,
            max_bytes: 8192,
            periodic_sync_interval: None,
        })
        .unwrap();
        let driver = QwpWsCoreTestHarness::from_queue(queue, FakeOrderedServer::no_response());
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));
        let fsn = runner.publish_replay_payload(b"sfa-first").unwrap();

        let shared = Arc::clone(&runner.shared);
        let mut guard = Some(shared.lock().unwrap());
        std::thread::scope(|scope| {
            let (watermarks_tx, watermarks_rx) = mpsc::channel();
            let runner = &runner;
            scope.spawn(move || {
                let result = (runner.published_fsn(), runner.ok_fsn(), runner.acked_fsn());
                let _ = watermarks_tx.send(result);
            });

            let (published, ok, acked) = match watermarks_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(result) => result,
                Err(err) => {
                    drop(guard.take());
                    let _ = watermarks_rx.recv_timeout(Duration::from_secs(2));
                    panic!("watermark read waited for shared-store mutex: {err:?}");
                }
            };
            assert_eq!(published.unwrap(), Some(fsn));
            assert_eq!(ok.unwrap(), None);
            assert_eq!(acked.unwrap(), None);
        });

        drop(guard);
        drop(runner);
    }

    #[derive(Debug)]
    struct BlockingReconnectTransport {
        send_started: mpsc::Sender<()>,
        reconnect_started: mpsc::Sender<()>,
        release_reconnect: mpsc::Receiver<()>,
        should_fail_send: bool,
        sent_frames: Vec<SentFrame>,
    }

    impl QwpWsCoreTransport for BlockingReconnectTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            if self.should_fail_send {
                self.should_fail_send = false;
                self.send_started.send(()).unwrap();
                return Err(TransportFailure::Disconnect(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    "fake disconnect before reconnect",
                )));
            }
            self.sent_frames.push(frame.sent_frame());
            Ok(TransportSendResult::NoResponse)
        }

        fn restart_connection(&mut self, _reason: ReconnectReason) -> Result<(), DriverError> {
            self.reconnect_started.send(()).unwrap();
            self.release_reconnect
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Ok(())
        }
    }

    #[test]
    fn threaded_runner_accepts_publication_while_reconnect_is_blocked() {
        let (send_started_tx, send_started_rx) = mpsc::channel();
        let (reconnect_started_tx, reconnect_started_rx) = mpsc::channel();
        let (release_reconnect_tx, release_reconnect_rx) = mpsc::channel();
        let queue = memory_queue(1024);
        let transport = BlockingReconnectTransport {
            send_started: send_started_tx,
            reconnect_started: reconnect_started_tx,
            release_reconnect: release_reconnect_rx,
            should_fail_send: true,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let mut runner = SyncQwpWsRunner::start(driver);

        runner.publish_replay_payload(b"first").unwrap();
        send_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        reconnect_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        std::thread::scope(|scope| {
            let (published_tx, published_rx) = mpsc::channel();
            let runner = &mut runner;
            let publish_thread = scope.spawn(move || {
                let result = runner.publish_replay_payload(b"second");
                let _ = published_tx.send(result.map(|_| ()));
            });

            let publish_result = match published_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(result) => result,
                Err(err) => {
                    let _ = release_reconnect_tx.send(());
                    publish_thread.join().unwrap();
                    panic!("publication waited for blocked reconnect: {err:?}");
                }
            };
            publish_result.unwrap();
            publish_thread.join().unwrap();
        });

        release_reconnect_tx.send(()).unwrap();
        drop(runner);
    }

    #[derive(Debug)]
    struct SignalResponseTransport {
        sent_frame: mpsc::Sender<SentFrame>,
        ack: mpsc::Receiver<()>,
        terminal: mpsc::Receiver<()>,
        sent_frames: Vec<SentFrame>,
    }

    impl QwpWsCoreTransport for SignalResponseTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            if self.terminal.try_recv().is_ok() {
                return Err(TransportFailure::Terminal(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    "synthetic terminal failure",
                )));
            }
            if self.ack.try_recv().is_ok() {
                return Ok(TransportPoll::Response(TransportResponse::Ack {
                    wire_seq: 0,
                }));
            }
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            let sent_frame = frame.sent_frame();
            self.sent_frames.push(sent_frame);
            self.sent_frame.send(sent_frame).unwrap();
            Ok(TransportSendResult::NoResponse)
        }
    }

    // Two 10-byte frames fill the two-segment byte budget; a third publish then
    // backpressures until acks trim an earlier frame's segment.
    fn byte_backpressured_queue() -> SfaFrameQueue {
        SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
            segment_size_bytes: 48,
            max_bytes: 96,
        })
        .unwrap()
    }

    #[test]
    fn threaded_runner_waits_for_ack_when_sfa_publication_is_backpressured() {
        let (sent_tx, sent_rx) = mpsc::channel();
        let (ack_tx, ack_rx) = mpsc::channel();
        let (_terminal_tx, terminal_rx) = mpsc::channel();
        let transport = SignalResponseTransport {
            sent_frame: sent_tx,
            ack: ack_rx,
            terminal: terminal_rx,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(byte_backpressured_queue(), transport);
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));

        runner.publish_replay_payload(b"aaaaaaaaaa").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 0);
        runner.publish_replay_payload(b"bbbbbbbbbb").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 1);

        std::thread::scope(|scope| {
            let (published_tx, published_rx) = mpsc::channel();
            let runner = &mut runner;
            let publish_thread = scope.spawn(move || {
                let result = runner.publish_replay_payload(b"cccccccccc");
                let _ = published_tx.send(result.map(|_| ()));
            });

            assert!(
                published_rx
                    .recv_timeout(Duration::from_millis(50))
                    .is_err()
            );
            ack_tx.send(()).unwrap();
            published_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            publish_thread.join().unwrap();
        });
    }

    #[test]
    fn threaded_runner_times_out_when_sfa_publication_stays_backpressured() {
        let (sent_tx, sent_rx) = mpsc::channel();
        let (_ack_tx, ack_rx) = mpsc::channel();
        let (_terminal_tx, terminal_rx) = mpsc::channel();
        let transport = SignalResponseTransport {
            sent_frame: sent_tx,
            ack: ack_rx,
            terminal: terminal_rx,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(byte_backpressured_queue(), transport);
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_millis(20));

        runner.publish_replay_payload(b"aaaaaaaaaa").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 0);
        runner.publish_replay_payload(b"bbbbbbbbbb").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 1);

        let err = runner.publish_replay_payload(b"cccccccccc").unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert!(
            err.msg()
                .contains("timed out waiting for ACK-driven segment trim"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn threaded_runner_wakes_backpressured_publication_on_terminal_error() {
        let (sent_tx, sent_rx) = mpsc::channel();
        let (_ack_tx, ack_rx) = mpsc::channel();
        let (terminal_tx, terminal_rx) = mpsc::channel();
        let transport = SignalResponseTransport {
            sent_frame: sent_tx,
            ack: ack_rx,
            terminal: terminal_rx,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(byte_backpressured_queue(), transport);
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));

        runner.publish_replay_payload(b"aaaaaaaaaa").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 0);
        runner.publish_replay_payload(b"bbbbbbbbbb").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 1);

        std::thread::scope(|scope| {
            let (published_tx, published_rx) = mpsc::channel();
            let runner = &mut runner;
            let publish_thread = scope.spawn(move || {
                let result = runner.publish_replay_payload(b"cccccccccc");
                let _ = published_tx.send(result.map(|_| ()));
            });

            assert!(
                published_rx
                    .recv_timeout(Duration::from_millis(50))
                    .is_err()
            );
            terminal_tx.send(()).unwrap();
            let err = published_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("synthetic terminal failure"),
                "got: {}",
                err.msg()
            );
            publish_thread.join().unwrap();
        });
    }

    #[test]
    fn threaded_runner_wakes_a_wait_for_room_on_terminal_error() {
        let (sent_tx, sent_rx) = mpsc::channel();
        let (_ack_tx, ack_rx) = mpsc::channel();
        let (terminal_tx, terminal_rx) = mpsc::channel();
        let transport = SignalResponseTransport {
            sent_frame: sent_tx,
            ack: ack_rx,
            terminal: terminal_rx,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(byte_backpressured_queue(), transport);
        let mut runner =
            SyncQwpWsRunner::start_driver_with_append_deadline(driver, Duration::from_secs(5));

        runner.publish_replay_payload(b"aaaaaaaaaa").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 0);
        runner.publish_replay_payload(b"bbbbbbbbbb").unwrap();
        assert_eq!(sent_rx.recv_timeout(Duration::from_secs(5)).unwrap().fsn, 1);

        std::thread::scope(|scope| {
            let (waited_tx, waited_rx) = mpsc::channel();
            let runner = &mut runner;
            let wait_thread = scope.spawn(move || {
                // One more frame needs a segment that the queue does not
                // have while the two before are not confirmed.
                let producer = runner.producer.as_ref().unwrap();
                let _ = waited_tx.send(runner.wait_for_room(producer, &[10]));
            });

            assert!(waited_rx.recv_timeout(Duration::from_millis(50)).is_err());
            terminal_tx.send(()).unwrap();
            let err = waited_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("the wait ends when the sender stops, before its deadline")
                .unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert!(
                err.msg().contains("synthetic terminal failure"),
                "got: {}",
                err.msg()
            );
            wait_thread.join().unwrap();
        });
    }

    #[derive(Debug)]
    struct ImmediateFailureReconnectTransport {
        reconnect_started: mpsc::Sender<()>,
        release_reconnect: mpsc::Receiver<()>,
        should_fail_send: bool,
        sent_frames: Vec<SentFrame>,
    }

    impl QwpWsCoreTransport for ImmediateFailureReconnectTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            let sent_frame = frame.sent_frame();
            self.sent_frames.push(sent_frame);
            if self.should_fail_send {
                self.should_fail_send = false;
                return Ok(TransportSendResult::Failure(TransportFailure::Disconnect(
                    crate::Error::new(crate::ErrorCode::SocketError, "fake disconnect after send"),
                )));
            }
            Ok(TransportSendResult::NoResponse)
        }

        fn restart_connection(&mut self, _reason: ReconnectReason) -> Result<(), DriverError> {
            self.reconnect_started.send(()).unwrap();
            self.release_reconnect
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Ok(())
        }
    }

    #[test]
    fn threaded_runner_records_immediate_transport_failure_as_sent() {
        let (reconnect_started_tx, reconnect_started_rx) = mpsc::channel();
        let (release_reconnect_tx, release_reconnect_rx) = mpsc::channel();
        let queue = memory_queue(1024);
        let transport = ImmediateFailureReconnectTransport {
            reconnect_started: reconnect_started_tx,
            release_reconnect: release_reconnect_rx,
            should_fail_send: true,
            sent_frames: Vec::new(),
        };
        let driver = QwpWsCoreTestHarness::from_queue(queue, transport);
        let mut runner = SyncQwpWsRunner::start(driver);

        runner.publish_replay_payload(b"first").unwrap();
        reconnect_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        // The sent event is flushed before reconnect I/O starts. Pin the
        // background-runner counter path while reconnect is deliberately
        // blocked so no replay can race this assertion.
        {
            let store = runner.lock_shared().unwrap();
            let counters = store.counters();
            assert_eq!(counters.total_frames_sent, 1);
            assert_eq!(counters.total_frames_replayed, 0);
        }

        release_reconnect_tx.send(()).unwrap();

        let events = {
            let mut store = runner.lock_shared().unwrap();
            let mut events = Vec::new();
            while let Some(event) = store.poll_event() {
                events.push(event);
            }
            events
        };
        assert_eq!(
            events.first(),
            Some(&DriverEvent::Sent {
                fsn: 0,
                wire_seq: 0,
            })
        );
        if let Some(reconnect_idx) = events
            .iter()
            .position(|event| matches!(event, DriverEvent::Reconnected { .. }))
        {
            assert!(
                reconnect_idx > 0,
                "immediate transport failure was not recorded as sent before reconnect: {events:?}"
            );
        }
        drop(runner);
    }

    /// Records which frames each bounded send burst hands to the transport.
    #[derive(Debug)]
    struct BurstRecordingTransport {
        open: bool,
        current: Vec<u64>,
        bursts: Arc<Mutex<Vec<Vec<u64>>>>,
    }

    impl QwpWsCoreTransport for BurstRecordingTransport {
        fn begin_send_batch(&mut self) -> usize {
            self.open = true;
            64 * 1024
        }

        fn finish_send_batch(&mut self) -> Result<(), TransportFailure> {
            assert!(self.open, "finish_send_batch without begin_send_batch");
            self.open = false;
            let burst = std::mem::take(&mut self.current);
            if !burst.is_empty() {
                self.bursts.lock().unwrap().push(burst);
            }
            Ok(())
        }

        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            assert!(self.open, "background sends must happen inside a burst");
            self.current.push(frame.sent_frame().fsn);
            Ok(TransportSendResult::NoResponse)
        }

        fn restart_connection(&mut self, _reason: ReconnectReason) -> Result<(), DriverError> {
            Ok(())
        }
    }

    #[test]
    fn runner_step_sends_every_ready_frame_in_one_burst() {
        let bursts = Arc::new(Mutex::new(Vec::new()));
        let transport = BurstRecordingTransport {
            open: false,
            current: Vec::new(),
            bursts: Arc::clone(&bursts),
        };
        let driver = QwpWsCoreTestHarness::from_queue(memory_queue(4096), transport);
        let (mut store, send_core) = driver.into_parts();
        for payload in [b"first".as_slice(), b"second", b"third"] {
            store.try_submit(payload).unwrap();
        }
        let progress = store.progress_view();
        let lifecycle = store.lifecycle();
        let shared = Arc::new(Mutex::new(store));
        let mut core = SyncQwpWsRunnerCore {
            send_core,
            progress,
            cold_effects: VecDeque::new(),
            backpressure: Arc::new(BackpressureNotifier::new()),
            ok_completed_upper: Arc::new(AtomicU64::new(0)),
            lifecycle,
        };

        assert_eq!(
            core.drive_step(&shared, &AtomicBool::new(false), &LookupAbortHandle::new(),),
            RunnerStep::Continue
        );
        assert_eq!(*bursts.lock().unwrap(), [vec![0, 1, 2]]);

        let mut store = shared.lock().unwrap();
        let counters = store.counters();
        assert_eq!(counters.total_frames_sent, 3);
        let mut sent = Vec::new();
        while let Some(event) = store.poll_event() {
            if let DriverEvent::Sent { fsn, wire_seq } = event {
                sent.push((fsn, wire_seq));
            }
        }
        assert_eq!(sent, [(0, 0), (1, 1), (2, 2)]);
    }

    #[derive(Debug)]
    struct FailFirstBatchFlushTransport {
        fail_next_flush: bool,
        unflushed: bool,
        sent_fsns: Arc<Mutex<Vec<u64>>>,
    }

    impl QwpWsCoreTransport for FailFirstBatchFlushTransport {
        fn begin_send_batch(&mut self) -> usize {
            64 * 1024
        }

        fn finish_send_batch(&mut self) -> Result<(), TransportFailure> {
            if std::mem::take(&mut self.unflushed) && std::mem::take(&mut self.fail_next_flush) {
                return Err(TransportFailure::Disconnect(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    "fake batch flush failure",
                )));
            }
            Ok(())
        }

        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(TransportPoll::Idle)
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            self.unflushed = true;
            self.sent_fsns.lock().unwrap().push(frame.sent_frame().fsn);
            Ok(TransportSendResult::NoResponse)
        }

        fn restart_connection(&mut self, _reason: ReconnectReason) -> Result<(), DriverError> {
            Ok(())
        }
    }

    #[test]
    fn threaded_runner_replays_frames_whose_batch_write_failed() {
        let sent_fsns = Arc::new(Mutex::new(Vec::new()));
        let transport = FailFirstBatchFlushTransport {
            fail_next_flush: true,
            unflushed: false,
            sent_fsns: Arc::clone(&sent_fsns),
        };
        let driver = QwpWsCoreTestHarness::from_queue(memory_queue(1024), transport);
        let mut runner = SyncQwpWsRunner::start(driver);

        runner.publish_replay_payload(b"first").unwrap();
        let replayed = || {
            runner
                .lock_shared()
                .unwrap()
                .counters()
                .total_frames_replayed
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while replayed() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(replayed(), 1);
        assert_eq!(*sent_fsns.lock().unwrap(), [0, 0]);
        drop(runner);
    }

    // ---------- a flush of several frames ----------

    const FLUSH_TABLE: &str = "flush_rows";
    /// A segment this small holds two frames of the flushes below.
    const SMALL_SEGMENT: u64 = 1024;

    /// What the connection of a [`ServerModelTransport`] saw.
    #[derive(Default)]
    struct ModelWire {
        /// Each frame sent, and whether it has the defer flag.
        sent: Mutex<Vec<(SentFrame, bool)>>,
        /// The server keeps its answers to itself while this is set.
        answers_held: AtomicBool,
        /// The transport is gone, as a connection is once its runner thread
        /// has ended.
        closed: AtomicBool,
    }

    /// The connection of a runner to a [`QwpWsServerModel`]: the model takes
    /// every frame the runner sends, and its answer is the next response the
    /// runner reads.
    struct ServerModelTransport {
        connection: QwpWsModelConnection,
        answers: VecDeque<Vec<u8>>,
        wire: Arc<ModelWire>,
        /// The frame at which the connection fails for good.
        fails_at_fsn: Option<u64>,
        /// The frame that the server rejects for good, as one whose columns
        /// disagree with the table. It takes no frame after it.
        rejects_at_fsn: Option<u64>,
    }

    impl QwpWsCoreTransport for ServerModelTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            if self.wire.answers_held.load(Ordering::Acquire) {
                return Ok(TransportPoll::Idle);
            }
            let Some(answer) = self.answers.pop_front() else {
                return Ok(TransportPoll::Idle);
            };
            match codec::parse_pipelined_response(&answer) {
                Ok(codec::PipelinedResponse::Ok { sequence }) => {
                    Ok(TransportPoll::Response(TransportResponse::Ack {
                        wire_seq: sequence,
                    }))
                }
                Ok(codec::PipelinedResponse::Error(error)) => {
                    Ok(TransportPoll::Response(TransportResponse::Reject {
                        wire_seq: error.sequence,
                        error: crate::ingress::sender::qwp_ws_driver::QwpServerError::from(error),
                    }))
                }
                _ => panic!("the server model answers with an OK or an error"),
            }
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            const QWP_FLAGS_OFFSET: usize = 5;
            const QWP_FLAG_DEFER_COMMIT: u8 = 0x01;
            if self.fails_at_fsn == Some(frame.fsn) {
                return Err(TransportFailure::Terminal(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    "synthetic terminal failure",
                )));
            }
            let defer_commit = frame.payload[QWP_FLAGS_OFFSET] & QWP_FLAG_DEFER_COMMIT != 0;
            self.wire
                .sent
                .lock()
                .unwrap()
                .push((frame.sent_frame(), defer_commit));
            if self.rejects_at_fsn == Some(frame.fsn) {
                self.answers.push_back(self.connection.reject(0x03));
                return Ok(TransportSendResult::NoResponse);
            }
            // The model panics at a frame it does not take: that stops the
            // sender, so the test fails at its next call instead of waiting.
            let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.connection.receive(frame.payload)
            }))
            .map_err(|_| {
                TransportFailure::Terminal(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    format!("the server model refused frame {}", frame.fsn),
                ))
            })?;
            self.answers.extend(answer);
            Ok(TransportSendResult::NoResponse)
        }
    }

    impl Drop for ServerModelTransport {
        fn drop(&mut self) {
            self.wire.closed.store(true, Ordering::Release);
        }
    }

    /// A runner on a memory queue with its connection to `server`, and the
    /// encoder of its sender.
    fn runner_on_model(
        server: &QwpWsServerModel,
        queue: SfaMemoryQueueOptions,
        append_deadline: Duration,
        fails_at_fsn: Option<u64>,
    ) -> (
        SyncQwpWsRunner<SfaFrameQueue>,
        QwpWsReplayEncoder,
        Arc<ModelWire>,
    ) {
        runner_on_model_rejecting(server, queue, append_deadline, fails_at_fsn, None)
    }

    /// [`runner_on_model`] whose server rejects frame `rejects_at_fsn` for
    /// good.
    fn runner_on_model_rejecting(
        server: &QwpWsServerModel,
        queue: SfaMemoryQueueOptions,
        append_deadline: Duration,
        fails_at_fsn: Option<u64>,
        rejects_at_fsn: Option<u64>,
    ) -> (
        SyncQwpWsRunner<SfaFrameQueue>,
        QwpWsReplayEncoder,
        Arc<ModelWire>,
    ) {
        let wire = Arc::new(ModelWire::default());
        let transport = ServerModelTransport {
            connection: server.connect(),
            answers: VecDeque::new(),
            wire: Arc::clone(&wire),
            fails_at_fsn,
            rejects_at_fsn,
        };
        let driver =
            QwpWsCoreTestHarness::from_queue(SfaFrameQueue::open_memory(queue).unwrap(), transport);
        // As for a sender that keeps its queue in memory: a frame brings the
        // symbols that are new to the connection, and the driver keeps what
        // it has sent, to bring it again on a new connection.
        let (store, mut send_core) = driver.into_parts();
        send_core.enable_delta_dict(&[], 0);
        let runner = SyncQwpWsRunner::start_with_append_deadline(
            store,
            send_core,
            append_deadline,
            Arc::new(TrafficGate::default()),
        );
        let mut encoder = QwpWsReplayEncoder::new(1);
        encoder.set_delta_dict_enabled(true);
        (runner, encoder, wire)
    }

    fn small_segments(segment_count: u64) -> SfaMemoryQueueOptions {
        SfaMemoryQueueOptions {
            segment_size_bytes: SMALL_SEGMENT,
            max_bytes: (segment_count * SMALL_SEGMENT) as usize,
        }
    }

    /// The largest frame a sender with segments of [`SMALL_SEGMENT`] sends.
    fn small_frame_cap() -> usize {
        segment_payload_capacity(SMALL_SEGMENT)
    }

    /// The frames such a sender cuts `buffer` into.
    fn small_frames_plan(buffer: &Buffer) -> QwpWsFramePlan {
        buffer
            .as_qwp_ws()
            .unwrap()
            .plan_frames(
                two_frame_segment_payload_capacity(SMALL_SEGMENT),
                small_frame_cap(),
            )
            .unwrap()
    }

    /// Flushes `buffer` as the frames of `plan`.
    fn publish_frames(
        encoder: &mut QwpWsReplayEncoder,
        runner: &mut SyncQwpWsRunner<SfaFrameQueue>,
        buffer: &Buffer,
        plan: &QwpWsFramePlan,
    ) -> crate::Result<Option<u64>> {
        let rows = buffer.as_qwp_ws().unwrap();
        publish_qwp_ws_frames(encoder, runner, rows, plan, small_frame_cap())
    }

    /// Flushes `buffer` as one frame, the way every flush goes today.
    fn publish_as_one_frame(
        encoder: &mut QwpWsReplayEncoder,
        runner: &mut SyncQwpWsRunner<SfaFrameQueue>,
        buffer: &Buffer,
    ) -> u64 {
        publish_as_one_frame_within(encoder, runner, buffer, small_frame_cap())
    }

    fn publish_as_one_frame_within(
        encoder: &mut QwpWsReplayEncoder,
        runner: &mut SyncQwpWsRunner<SfaFrameQueue>,
        buffer: &Buffer,
        frame_cap: usize,
    ) -> u64 {
        let rows = buffer.as_qwp_ws().unwrap();
        publish_qwp_ws_buffer(encoder, rows, frame_cap, |payload| {
            runner.publish_replay_payload(payload)
        })
        .unwrap()
        .unwrap()
    }

    /// Waits until the server has confirmed every frame up to `fsn`.
    fn wait_for_ack(runner: &SyncQwpWsRunner<SfaFrameQueue>, fsn: u64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while runner.acked_fsn().unwrap() != Some(fsn) {
            assert!(Instant::now() < deadline, "frame {fsn} was not confirmed");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// One flush of many frames, between two flushes of one frame each. The
    /// server must hold the rows of the three, in three commits. Returns the
    /// bytes that the frames of the three flushes take in the queue.
    fn assert_a_flush_of_many_frames_is_one_commit(queue: SfaMemoryQueueOptions) -> u64 {
        let server = QwpWsServerModel::new();
        let (mut runner, mut encoder, wire) =
            runner_on_model(&server, queue, Duration::from_secs(5), None);
        let before = buffer_of(FLUSH_TABLE, 0..3);
        let buffer = buffer_of(FLUSH_TABLE, 3..403);
        let after = buffer_of(FLUSH_TABLE, 403..406);
        let plan = small_frames_plan(&buffer);
        let frame_count = plan.frames().count() as u64;
        assert!(frame_count > 8, "{frame_count} frames");

        assert_eq!(publish_as_one_frame(&mut encoder, &mut runner, &before), 0);
        // Frame 0 is the flush before, so this flush is frames 1 to
        // `frame_count`.
        let fsn = publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap();
        assert_eq!(fsn, Some(frame_count));
        assert_eq!(runner.published_fsn().unwrap(), fsn);
        assert_eq!(
            publish_as_one_frame(&mut encoder, &mut runner, &after),
            frame_count + 1
        );
        wait_for_ack(&runner, frame_count + 1);

        let sent = wire.sent.lock().unwrap().clone();
        assert_eq!(sent.len() as u64, frame_count + 2);
        for (idx, (frame, defer_commit)) in sent.iter().enumerate() {
            let idx = idx as u64;
            assert_eq!((frame.fsn, frame.wire_seq), (idx, idx));
            assert_eq!(
                *defer_commit,
                (1..frame_count).contains(&idx),
                "frame {idx}: of the flush in frames, every frame but the last has the flag"
            );
        }
        let table = server.table(FLUSH_TABLE).unwrap();
        assert_eq!(table.commits, 3, "one commit for each flush");
        let rows: Vec<String> = [&before, &buffer, &after]
            .into_iter()
            .flat_map(|flushed| rows_of(FLUSH_TABLE, flushed))
            .collect();
        assert_eq!(table.rows_as_text(), rows);
        // In a segment a frame takes its payload and a header of 8 bytes.
        sent.iter()
            .map(|(frame, _)| frame.payload_len as u64 + 8)
            .sum()
    }

    #[test]
    fn a_flush_of_many_frames_is_one_commit() {
        let segment_size_bytes = 64 * SMALL_SEGMENT;
        let queued = assert_a_flush_of_many_frames_is_one_commit(SfaMemoryQueueOptions {
            segment_size_bytes,
            max_bytes: 2 * segment_size_bytes as usize,
        });
        // A segment starts with a header of 24 bytes.
        assert!(
            queued + 24 <= segment_size_bytes,
            "{queued} bytes of frames must fit the first segment"
        );
    }

    #[test]
    fn a_flush_of_many_frames_is_one_commit_when_it_fills_several_segments() {
        let queued = assert_a_flush_of_many_frames_is_one_commit(small_segments(64));
        assert!(queued > 4 * SMALL_SEGMENT, "{queued} bytes of frames");
    }

    #[test]
    fn a_flush_whose_first_frame_is_refused_leaves_the_sender_usable() {
        let server = QwpWsServerModel::new();
        let (mut runner, mut encoder, wire) =
            runner_on_model(&server, small_segments(64), Duration::from_secs(5), None);
        let buffer = buffer_of(FLUSH_TABLE, 0..400);
        let plan = small_frames_plan(&buffer);
        let rows = buffer.as_qwp_ws().unwrap();

        // No frame of the flush is as small as 64 bytes.
        let err = publish_qwp_ws_frames(&mut encoder, &mut runner, rows, &plan, 64).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::BatchTooLarge);
        assert!(
            err.msg().contains("exceeds the per-frame cap of 64 bytes"),
            "got: {}",
            err.msg()
        );
        assert!(!runner.lifecycle_is_terminal());
        assert_eq!(runner.published_fsn().unwrap(), None);
        assert!(wire.sent.lock().unwrap().is_empty());

        let fsn = publish_frames(&mut encoder, &mut runner, &buffer, &plan)
            .unwrap()
            .unwrap();
        wait_for_ack(&runner, fsn);
        let table = server.table(FLUSH_TABLE).unwrap();
        assert_eq!(table.commits, 1);
        assert_eq!(table.rows_as_text(), rows_of(FLUSH_TABLE, &buffer));
    }

    #[test]
    fn a_flush_whose_first_frame_is_refused_gives_its_symbols_back() {
        let server = QwpWsServerModel::new();
        let (mut runner, mut encoder, wire) =
            runner_on_model(&server, small_segments(64), Duration::from_secs(5), None);
        // A new symbol in every row: every frame brings some.
        let mut buffer = Buffer::new_qwp_ws();
        for id in 0..400 {
            buffer.table(FLUSH_TABLE).unwrap();
            buffer.symbol("sym", format!("s{id}")).unwrap();
            buffer.column_i64("id", id).unwrap();
            buffer.at_now().unwrap();
        }
        let plan = small_frames_plan(&buffer);
        assert!(plan.frames().count() > 8);
        let rows = buffer.as_qwp_ws().unwrap();

        // No frame of the flush is as small as 64 bytes.
        let err = publish_qwp_ws_frames(&mut encoder, &mut runner, rows, &plan, 64).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::BatchTooLarge);
        assert!(!runner.lifecycle_is_terminal());
        assert!(wire.sent.lock().unwrap().is_empty());

        // The symbols of the refused frame did not stay with the sender: the
        // server model refuses a frame whose symbols start behind those that
        // its connection holds.
        let fsn = publish_frames(&mut encoder, &mut runner, &buffer, &plan)
            .unwrap()
            .unwrap();
        wait_for_ack(&runner, fsn);
        let table = server.table(FLUSH_TABLE).unwrap();
        assert_eq!(table.commits, 1);
        assert_eq!(table.rows_as_text(), rows_of(FLUSH_TABLE, &buffer));
    }

    #[test]
    fn a_flush_that_cannot_queue_a_later_frame_closes_the_sender_for_more() {
        let server = QwpWsServerModel::new();
        // Two segments hold the flush before and three frames of the flush.
        // The server confirms none of them before the last frame of the
        // flush, so their segments are never freed and the fourth frame
        // finds no room.
        let (mut runner, mut encoder, wire) =
            runner_on_model(&server, small_segments(2), Duration::from_millis(50), None);
        let before = buffer_of(FLUSH_TABLE, 0..3);
        let buffer = buffer_of(FLUSH_TABLE, 3..403);
        let plan = small_frames_plan(&buffer);
        assert!(plan.frames().count() > 8);

        // The server takes the flush before and keeps its answer to itself.
        wire.answers_held.store(true, Ordering::Release);
        assert_eq!(publish_as_one_frame(&mut encoder, &mut runner, &before), 0);

        // The network thread has sent the three frames of the flush before
        // the flush comes to the fourth.
        let err = {
            let (sending, mut later_frames) = (Arc::clone(&wire), 0);
            let _hook = LaterFrameHookGuard::new(Box::new(move || {
                later_frames += 1;
                if later_frames == 3 {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while sending.sent.lock().unwrap().len() < 4 {
                        assert!(Instant::now() < deadline, "the queued frames were not sent");
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }));
            publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap_err()
        };
        assert_eq!(err.code(), crate::ErrorCode::FlushAborted);
        for part in [
            "Could not flush buffer: the flush stopped part way: ",
            "timed out waiting for ACK-driven segment trim",
            "Some of its frames may have been sent: the server commits none of their rows \
             unless one table had at least as many rows as its qwp.max.uncommitted.rows",
            "This sender takes no more flushes and still delivers the flushes before this one: \
             once they are confirmed, close it or return it to its pool, and flush the buffer \
             again through a new sender.",
        ] {
            assert!(err.msg().contains(part), "no {part:?} in: {}", err.msg());
        }
        assert!(err.in_doubt());
        // The sender is not stopped. It says that it has published the flush
        // before and no more, while its queue holds the frames of the failed
        // flush too, which the network thread sent before the flush failed.
        assert!(!runner.lifecycle_is_terminal());
        assert_eq!(runner.published_fsn().unwrap(), Some(0));
        assert_eq!(runner.lock_shared().unwrap().published_fsn(), Some(3));
        assert_eq!(runner.acked_fsn().unwrap(), None);

        // Every later publication is refused with the code of the flush,
        // and is not in doubt: nothing of it is queued.
        let refused = publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap_err();
        assert_refused_after_the_flush(&refused, "timed out waiting for ACK-driven segment trim");
        let refused = runner.publish_replay_payload(b"more").unwrap_err();
        assert_refused_after_the_flush(&refused, "timed out waiting for ACK-driven segment trim");
        assert_eq!(runner.lock_shared().unwrap().published_fsn(), Some(3));

        // The close drain waits for the answer to the flush before, and for
        // nothing else: the server never answers a frame of the failed flush.
        thread::scope(|scope| {
            let drain = scope.spawn(|| runner.close_drain(Duration::from_secs(5)));
            let deadline = Instant::now() + Duration::from_secs(5);
            while wire.sent.lock().unwrap().len() < 4 {
                assert!(Instant::now() < deadline, "the queued frames were not sent");
                thread::sleep(Duration::from_millis(1));
            }
            thread::sleep(Duration::from_millis(100));
            assert!(
                !drain.is_finished(),
                "the close drain did not wait for the flush before"
            );
            wire.answers_held.store(false, Ordering::Release);
            drain.join().unwrap().unwrap();
        });
        assert_eq!(runner.acked_fsn().unwrap(), Some(0));

        // The server has committed the flush before. It took the three
        // frames of the failed flush and holds their rows.
        let sent = wire.sent.lock().unwrap().clone();
        let flags: Vec<bool> = sent.iter().map(|(_, defer)| *defer).collect();
        assert_eq!(flags, [false, true, true, true]);
        let table = server.table(FLUSH_TABLE).unwrap();
        assert_eq!(table.commits, 1);
        assert_eq!(table.rows_as_text(), rows_of(FLUSH_TABLE, &before));

        // What the error tells the user to do: a new sender, the same
        // buffer. The connection of the old one goes with it, and with the
        // connection the rows that the server held.
        drop(runner);
        assert!(wire.closed.load(Ordering::Acquire));
        let (mut runner, mut encoder, _wire) =
            runner_on_model(&server, small_segments(64), Duration::from_secs(5), None);
        let fsn = publish_frames(&mut encoder, &mut runner, &buffer, &plan)
            .unwrap()
            .unwrap();
        wait_for_ack(&runner, fsn);
        let table = server.table(FLUSH_TABLE).unwrap();
        assert_eq!(table.commits, 2);
        let mut rows = rows_of(FLUSH_TABLE, &before);
        rows.extend(rows_of(FLUSH_TABLE, &buffer));
        assert_eq!(table.rows_as_text(), rows);
    }

    /// After a flush that failed part way, the close drain stops the network
    /// thread before it closes the queue. It waits for the thread until its
    /// deadline, and never longer than the drop of the runner does: what ends
    /// the wait first names the error. Here the thread is parked with the
    /// confirmation of the flush before stored in the queue.
    #[test]
    fn a_close_drain_after_a_flush_that_failed_part_way_waits_for_the_thread_until_its_deadline_or_the_drop_bound()
     {
        const SHORT: Duration = Duration::from_millis(100);
        let parked = Arc::new(AtomicBool::new(false));
        let held = Arc::new(AtomicBool::new(false));
        let _hook = {
            let (parked, held) = (Arc::clone(&parked), Arc::clone(&held));
            ConfirmationStoredHookGuard::new(Arc::new(move |_| {
                while held.load(Ordering::Acquire) {
                    parked.store(true, Ordering::Release);
                    thread::sleep(Duration::from_millis(1));
                }
            }))
        };
        let timed_out = "QWP/WebSocket close drain timed out while the sender was closing its \
                         connection after the flush that stopped part way. The flushes before \
                         it are confirmed, and nothing of that flush is committed: only a \
                         flush with at least as many rows of one table as the server's \
                         qwp.max.uncommitted.rows may be committed in part. Drop the sender: \
                         the frames of that flush go with it.";
        for (shutdown_timeout, close_timeout, expected) in [
            (Duration::from_secs(5), SHORT, timed_out),
            (
                SHORT,
                Duration::from_secs(5),
                "QWP/WebSocket runner did not stop within 100ms",
            ),
        ] {
            let server = QwpWsServerModel::new();
            let (mut runner, mut encoder, wire) =
                runner_on_model(&server, small_segments(2), Duration::from_millis(50), None);
            runner.shutdown_timeout = shutdown_timeout;
            let before = buffer_of(FLUSH_TABLE, 0..3);
            let buffer = buffer_of(FLUSH_TABLE, 3..403);
            let plan = small_frames_plan(&buffer);
            wire.answers_held.store(true, Ordering::Release);
            assert_eq!(publish_as_one_frame(&mut encoder, &mut runner, &before), 0);
            let err = publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::FlushAborted);

            parked.store(false, Ordering::Release);
            held.store(true, Ordering::Release);
            wire.answers_held.store(false, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !parked.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "the network thread did not park");
                thread::sleep(Duration::from_millis(1));
            }
            let started = Instant::now();
            let err = runner.close_drain(close_timeout).unwrap_err();
            let took = started.elapsed();
            held.store(false, Ordering::Release);
            assert!(
                took >= SHORT && took < SHORT + Duration::from_secs(2),
                "close drain took {took:?}"
            );
            assert_eq!(err.code(), crate::ErrorCode::SocketError);
            assert_eq!(err.msg(), expected);
            drop(runner);
        }
    }

    #[test]
    fn a_sender_that_turns_terminal_during_a_flush_reports_its_own_error() {
        let server = QwpWsServerModel::new();
        // The flush cannot queue its fifth frame, as above, and waits for
        // room. The connection fails for good at the second frame.
        let (mut runner, mut encoder, _wire) =
            runner_on_model(&server, small_segments(2), Duration::from_secs(5), Some(1));
        let buffer = buffer_of(FLUSH_TABLE, 0..400);
        let plan = small_frames_plan(&buffer);

        let err = publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::SocketError);
        assert_eq!(err.msg(), "synthetic terminal failure");
        assert!(runner.lifecycle_is_terminal());
        let refused = runner.publish_replay_payload(b"more").unwrap_err();
        assert_eq!((refused.code(), refused.msg()), (err.code(), err.msg()));
    }

    /// The server rejects a frame of a flush in frames while the flush still
    /// queues its frames, so the sender stops for that rejection before the
    /// flush gives up: the flush, every later publication and every call
    /// about the flushes before it get the rejection itself, as for a flush
    /// of one frame that the server rejects. The server has committed the
    /// flush before.
    #[test]
    fn a_flush_that_the_server_rejects_while_it_is_queued_fails_with_the_rejection() {
        let server = QwpWsServerModel::new();
        // The flush cannot queue all its frames at once and waits for room,
        // as above. The server rejects its second frame, frame 2.
        let (mut runner, mut encoder, _wire) = runner_on_model_rejecting(
            &server,
            small_segments(2),
            Duration::from_secs(5),
            None,
            Some(2),
        );
        let before = buffer_of(FLUSH_TABLE, 0..3);
        assert_eq!(publish_as_one_frame(&mut encoder, &mut runner, &before), 0);
        wait_for_ack(&runner, 0);
        let buffer = buffer_of(FLUSH_TABLE, 3..403);
        let plan = small_frames_plan(&buffer);

        let err = publish_frames(&mut encoder, &mut runner, &buffer, &plan).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::ServerRejection,
            "{}",
            err.msg()
        );
        let rejection = err.qwp_ws_rejection().unwrap();
        assert_eq!((rejection.from_fsn, rejection.to_fsn), (2, 2));
        assert!(runner.lifecycle_is_terminal());
        let refused = runner.publish_replay_payload(b"more").unwrap_err();
        assert_eq!((refused.code(), refused.msg()), (err.code(), err.msg()));
        for refused in [
            runner.published_fsn().unwrap_err(),
            runner.acked_fsn().unwrap_err(),
            runner.close_drain(Duration::from_secs(5)).unwrap_err(),
        ] {
            assert_eq!(
                refused.qwp_ws_rejection(),
                err.qwp_ws_rejection(),
                "{}",
                refused.msg()
            );
        }
        assert_eq!(server.table(FLUSH_TABLE).unwrap().commits, 1);
    }

    #[test]
    fn the_error_of_an_aborted_flush_keeps_what_its_cause_says() {
        let server = QwpWsServerModel::new();
        let (mut runner, _encoder, _wire) =
            runner_on_model(&server, small_segments(2), Duration::from_secs(5), None);
        // A cause that could not tell whether its frame had gone out.
        let cause = crate::Error::new(
            crate::ErrorCode::AuthError,
            "WebSocket upgrade authentication failed: HTTP status 401.",
        )
        .with_ws_http_status(401)
        .with_in_doubt(true);

        let err = runner.abort_flush(0, cause);
        assert_eq!(err.code(), crate::ErrorCode::FlushAborted);
        assert_eq!(
            err.msg(),
            "Could not flush buffer: the flush stopped part way: WebSocket upgrade \
             authentication failed: HTTP status 401. None of its frames reached the server, \
             nothing of it is committed, and the buffer still holds its rows. This sender \
             takes no more flushes and still delivers the flushes before this one: once they \
             are confirmed, close it or return it to its pool, and flush the buffer again \
             through a new sender."
        );
        assert_eq!(err.ws_http_status(), Some(401));
        // Whatever its cause, the error is in doubt only when a frame of the
        // flush was sent, and none was.
        assert!(!err.in_doubt());
        assert!(!runner.lifecycle_is_terminal());
        // The flush was the first of its sender: nothing was published
        // before it, and the close drain has nothing to wait for.
        assert_eq!(runner.published_fsn().unwrap(), None);
        let refused = runner.publish_replay_payload(b"more").unwrap_err();
        assert_eq!(refused.code(), crate::ErrorCode::FlushAborted);
        assert_eq!(
            refused.msg(),
            "Could not flush: this sender takes no more flushes since an earlier flush stopped \
             part way: WebSocket upgrade authentication failed: HTTP status 401. Nothing of \
             this flush was sent. The sender still delivers the flushes before the one that \
             stopped: once they are confirmed, close it or return it to its pool, and flush \
             again through a new sender."
        );
        assert_eq!(refused.ws_http_status(), Some(401));
        assert!(!refused.in_doubt());
        runner.close_drain(Duration::from_secs(5)).unwrap();
    }

    /// Checks the error of a publication after a flush that stopped part way
    /// because of `cause`: the code of the flush, the cause, and not in
    /// doubt, whatever the flush's error says, as nothing of it is queued.
    fn assert_refused_after_the_flush(refused: &crate::Error, cause: &str) {
        assert_eq!(refused.code(), crate::ErrorCode::FlushAborted);
        for (part, at_start) in [
            (
                "Could not flush: this sender takes no more flushes since an earlier flush \
                 stopped part way: ",
                true,
            ),
            (cause, false),
            ("Nothing of this flush was sent.", false),
        ] {
            let found = if at_start {
                refused.msg().starts_with(part)
            } else {
                refused.msg().contains(part)
            };
            assert!(found, "no {part:?} in: {}", refused.msg());
        }
        assert!(!refused.in_doubt());
    }

    /// A server that reads no rows, so that a flush is timed without it. It
    /// confirms each frame without the defer flag, or none at all.
    struct SinkTransport {
        confirms: bool,
        confirmed: VecDeque<u64>,
    }

    impl QwpWsCoreTransport for SinkTransport {
        fn try_poll_response(&mut self) -> Result<TransportPoll, TransportFailure> {
            Ok(match self.confirmed.pop_front() {
                Some(wire_seq) => TransportPoll::Response(TransportResponse::Ack { wire_seq }),
                None => TransportPoll::Idle,
            })
        }

        fn send_frame(
            &mut self,
            frame: OutboundFrameView<'_>,
        ) -> Result<TransportSendResult, TransportFailure> {
            if self.confirms && frame.payload[5] & 0x01 == 0 {
                self.confirmed.push_back(frame.wire_seq);
            }
            Ok(TransportSendResult::NoResponse)
        }
    }

    /// Times the `flush` of a large buffer in frames (plan, encode and copy
    /// into the queue) next to the same rows flushed as buffers of one frame
    /// each, into a memory queue of the default size. Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_flush_in_frames_benchmark --lib -- --ignored --nocapture --test-threads=1`
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_flush_in_frames_benchmark() {
        const SEGMENT: u64 = 4 * 1024 * 1024;
        const QUEUE: usize = 128 * 1024 * 1024;
        // The frame limit a server advertises by default.
        const SERVER_FRAME_LIMIT: usize = 2_097_138;
        let frame_cap = SERVER_FRAME_LIMIT.min(segment_payload_capacity(SEGMENT));
        let target = frame_cap.min(two_frame_segment_payload_capacity(SEGMENT));
        let runner_and_encoder = |confirms: bool| {
            let queue = SfaFrameQueue::open_memory(SfaMemoryQueueOptions {
                segment_size_bytes: SEGMENT,
                max_bytes: QUEUE,
            })
            .unwrap();
            let transport = SinkTransport {
                confirms,
                confirmed: VecDeque::new(),
            };
            let runner = SyncQwpWsRunner::start(QwpWsCoreTestHarness::from_queue(queue, transport));
            let mut encoder = QwpWsReplayEncoder::new(1);
            encoder.set_delta_dict_enabled(true);
            (runner, encoder)
        };
        let ms = |elapsed: Duration| elapsed.as_secs_f64() * 1e3;

        println!(
            "MiB,frames,single_frames,plan_ms,in_frames_ms,single_frames_ms,single_frames_unconfirmed_ms"
        );
        for mib in [10usize, 50, 100] {
            // The same rows twice: in one buffer, and in buffers of one frame.
            let mut large = Buffer::new_qwp_ws();
            let mut small = vec![Buffer::new_qwp_ws()];
            let mut id = 0i64;
            while large.len() < mib << 20 {
                for buffer in [&mut large, small.last_mut().unwrap()] {
                    buffer.table("flush_bench").unwrap();
                    for column in ["a", "b", "c", "d", "e", "f"] {
                        buffer.column_i64(column, id).unwrap();
                    }
                    buffer
                        .at(crate::ingress::TimestampNanos::new(
                            1_700_000_000_000_000_000 + id,
                        ))
                        .unwrap();
                }
                id += 1;
                if small.last().unwrap().len() + 256 > target {
                    small.push(Buffer::new_qwp_ws());
                }
            }
            small.retain(|buffer| !buffer.is_empty());
            let rows = large.as_qwp_ws().unwrap();

            for _ in 0..7 {
                let (mut runner, mut encoder) = runner_and_encoder(true);
                let started = Instant::now();
                let plan = rows.plan_frames(target, frame_cap).unwrap();
                let planned = started.elapsed();
                let fsn = publish_qwp_ws_frames(&mut encoder, &mut runner, rows, &plan, frame_cap)
                    .unwrap()
                    .unwrap();
                let in_frames = started.elapsed();
                wait_for_ack(&runner, fsn);
                drop(runner);

                let mut single_frames = [Duration::ZERO; 2];
                for (confirms, elapsed) in [true, false].into_iter().zip(&mut single_frames) {
                    let (mut runner, mut encoder) = runner_and_encoder(confirms);
                    let started = Instant::now();
                    let mut fsn = 0;
                    for buffer in &small {
                        fsn = publish_as_one_frame_within(
                            &mut encoder,
                            &mut runner,
                            buffer,
                            frame_cap,
                        );
                    }
                    *elapsed = started.elapsed();
                    if confirms {
                        wait_for_ack(&runner, fsn);
                    }
                    drop(runner);
                }
                println!(
                    "{mib},{},{},{:.2},{:.1},{:.1},{:.1}",
                    plan.frames().count(),
                    small.len(),
                    ms(planned),
                    ms(in_frames),
                    ms(single_frames[0]),
                    ms(single_frames[1]),
                );
            }
        }
    }

    /// Times the `flush` of a buffer that fits one frame, for rows of
    /// `columns` long columns and a timestamp: the call alone, on a buffer
    /// that is cleared and filled again before every call, as a caller's is.
    /// The queue is a memory queue of the default size, the server reads no
    /// rows and confirms every frame. Run with:
    /// `cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_flush_single_frame_benchmark --lib -- --ignored --nocapture --test-threads=1`
    #[test]
    #[ignore = "performance benchmark"]
    fn qwp_ws_flush_single_frame_benchmark() {
        const SEGMENT: u64 = 4 * 1024 * 1024;
        const QUEUE: usize = 128 * 1024 * 1024;
        // The frame limit a server advertises by default.
        const SERVER_FRAME_LIMIT: usize = 2_097_138;
        const MAX_BUF_SIZE: usize = 100 * 1024 * 1024;
        let frame_cap = SERVER_FRAME_LIMIT.min(segment_payload_capacity(SEGMENT));
        let samples = std::env::var("QWP_WS_FLUSH_BENCH_SAMPLES")
            .ok()
            .and_then(|samples| samples.parse().ok())
            .unwrap_or(9);

        println!("rows,columns,bytes,flushes,ns_per_flush");
        for (rows, columns) in [
            (1usize, 6usize),
            (1, 100),
            (1, 1000),
            (100, 6),
            (10_000, 6),
            (100, 100),
            (10, 1000),
        ] {
            let queue = SfaSlotQueue::open_memory(SfaMemoryQueueOptions {
                segment_size_bytes: SEGMENT,
                max_bytes: QUEUE,
            })
            .unwrap();
            let transport = SinkTransport {
                confirms: true,
                confirmed: VecDeque::new(),
            };
            let mut encoder = QwpWsReplayEncoder::new(1);
            encoder.set_delta_dict_enabled(true);
            let mut state = SyncQwpWsHandlerState {
                encoder,
                runner: SyncQwpWsRunner::start(QwpWsCoreTestHarness::from_queue(queue, transport)),
                server_max_batch_size: Arc::new(AtomicUsize::new(SERVER_FRAME_LIMIT)),
                request_durable_ack: DurableAckTiers::Off,
                token_provider: None,
                sfa_frame_payload_cap: segment_payload_capacity(SEGMENT),
                sfa_frame_split_target: two_frame_segment_payload_capacity(SEGMENT),
                orphan_pool: None,
                close_drain_timeout: Duration::ZERO,
                delta_dict_enabled: true,
                recovered_dict_entries: Vec::new(),
                recovered_dict_count: 0,
                persisted_symbol_dict: None,
                sfa_split_deferral_enabled: true,
            };
            let names: Vec<String> = (0..columns).map(|column| format!("c{column}")).collect();
            let flushes = (4_000_000 / (rows * (columns + 1))).clamp(20, 100_000);
            let mut buffer = Buffer::new_qwp_ws();
            for _ in 0..samples {
                let mut in_flush = Duration::ZERO;
                for _ in 0..flushes {
                    buffer.clear();
                    for row in 0..rows as i64 {
                        buffer.table("flush_bench").unwrap();
                        for name in &names {
                            buffer.column_i64(name.as_str(), row).unwrap();
                        }
                        buffer
                            .at(crate::ingress::TimestampNanos::new(
                                1_700_000_000_000_000_000 + row,
                            ))
                            .unwrap();
                    }
                    let rows_of_buffer = buffer.as_qwp_ws().unwrap();
                    let started = Instant::now();
                    let fsn =
                        flush_qwp_ws(&mut state, rows_of_buffer, frame_cap, MAX_BUF_SIZE, true);
                    in_flush += started.elapsed();
                    assert!(fsn.unwrap().is_some());
                }
                println!(
                    "{rows},{columns},{},{flushes},{}",
                    buffer.len(),
                    in_flush.as_nanos() / flushes as u128
                );
            }
        }
    }

    mod managed_write_unit_tests {
        use super::*;
        use std::fs;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::num::NonZeroU64;
        use std::path::PathBuf;

        use crate::discovery::{
            Cursor, DiscoveryOutcome, DiscoverySnapshot, GrantRef, Incarnation, IntentRef,
            ObservedScopePins, ParsedQwpOrigin, PrimaryProjection, ReasonCode, Scope, TlsPeerName,
            WatchHandle, WatchListener, WatchNotification,
        };
        use crate::ingress::conf::ConfigSetting;
        use crate::ingress::conn_events::{
            ConnectionEvent, ConnectionEventKind, ConnectionEventSource,
        };
        use crate::ingress::{CertificateAuthority, QwpWsProgress};
        use crate::token_provider::TokenProvider;

        struct ScriptedDiscoveryClient {
            outcomes: Mutex<VecDeque<DiscoveryOutcome>>,
            lookups: AtomicUsize,
            watch_attach_delays: Mutex<Vec<Duration>>,
            watch_parent_stops: Mutex<Vec<Option<LookupAbortHandle>>>,
            watch_listeners: Mutex<Vec<Arc<dyn WatchListener>>>,
            fail_watch_spawn: AtomicBool,
            block_lookup_until_abort: AtomicBool,
            lookup_parked: (Mutex<bool>, Condvar),
        }

        impl ScriptedDiscoveryClient {
            fn new(outcomes: Vec<DiscoveryOutcome>) -> Self {
                Self {
                    outcomes: Mutex::new(VecDeque::from(outcomes)),
                    lookups: AtomicUsize::new(0),
                    watch_attach_delays: Mutex::new(Vec::new()),
                    watch_parent_stops: Mutex::new(Vec::new()),
                    watch_listeners: Mutex::new(Vec::new()),
                    fail_watch_spawn: AtomicBool::new(false),
                    block_lookup_until_abort: AtomicBool::new(false),
                    lookup_parked: (Mutex::new(false), Condvar::new()),
                }
            }

            fn wait_until_lookup_parked(&self, timeout: Duration) {
                let deadline = Instant::now() + timeout;
                let (lock, cv) = &self.lookup_parked;
                let mut parked = lock.lock().unwrap();
                while !*parked {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for lookup_fresh to park");
                    let (guard, _) = cv.wait_timeout(parked, rem).unwrap();
                    parked = guard;
                }
            }
        }

        impl DiscoveryClient for ScriptedDiscoveryClient {
            fn lookup_fresh(
                &self,
                timeout: Duration,
                abort: &LookupAbortHandle,
            ) -> DiscoveryOutcome {
                self.lookups.fetch_add(1, Ordering::Relaxed);
                if self.block_lookup_until_abort.load(Ordering::Acquire) {
                    {
                        let (lock, cv) = &self.lookup_parked;
                        let mut parked = lock.lock().unwrap();
                        *parked = true;
                        cv.notify_all();
                    }
                    let deadline = saturating_deadline(Instant::now(), timeout);
                    if abort.sleep_until(deadline) {
                        return DiscoveryOutcome::Cancelled(crate::Error::new(
                            crate::ErrorCode::Cancelled,
                            "lookup aborted",
                        ));
                    }
                }
                self.outcomes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::BootPending,
                        quorum_unavailable: false,
                        detail: "no primary".to_owned(),
                    })
            }

            fn watch(
                &self,
                _after_cursor: Option<Cursor>,
                attach_delay: Duration,
                listener: Arc<dyn WatchListener>,
                parent_stop: Option<LookupAbortHandle>,
            ) -> crate::Result<WatchHandle> {
                self.watch_attach_delays.lock().unwrap().push(attach_delay);
                self.watch_parent_stops.lock().unwrap().push(parent_stop);
                self.watch_listeners.lock().unwrap().push(listener);
                if self.fail_watch_spawn.load(Ordering::Acquire) {
                    return Err(crate::Error::new(
                        crate::ErrorCode::SocketError,
                        "EAGAIN simulated watch thread exhaustion",
                    ));
                }
                Ok(WatchHandle::noop())
            }

            fn pinned_scope(&self) -> ObservedScopePins {
                ObservedScopePins::default()
            }

            fn close(&self) {}
        }

        fn test_roots() -> Arc<TlsRootsReloader> {
            test_roots_with_ca(None)
        }

        fn test_roots_with_ca(roots_path: Option<PathBuf>) -> Arc<TlsRootsReloader> {
            #[cfg(feature = "tls-webpki-certs")]
            let ca = CertificateAuthority::WebpkiRoots;
            #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
            let ca = CertificateAuthority::OsRoots;
            Arc::new(TlsRootsReloader::new(roots_path, None, ca).unwrap())
        }

        fn tls_fixture_bytes(name: &str) -> Vec<u8> {
            let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            path.pop();
            path.push("tls_certs");
            path.push(name);
            fs::read(path).unwrap()
        }

        fn active_snapshot(
            host: &str,
            port: u16,
            index: u64,
            epoch: u64,
        ) -> Arc<DiscoverySnapshot> {
            let origin =
                ParsedQwpOrigin::parse(&format!("wss://{host}:{port}/api/v4/write")).unwrap();
            let tls_identity = TlsPeerName::parse("localhost").unwrap();
            let binding = Box::new(Binding {
                scope: Scope {
                    authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                    cluster: "test-cluster".to_owned(),
                    storage_namespace: format!("sha256:{}", "a".repeat(64)),
                },
                database_id: "22222222-2222-4222-8222-222222222222".to_owned(),
                active_intent: IntentRef {
                    operation_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                    intent_digest: "b".repeat(64),
                },
                epoch: NonZeroU64::new(epoch).unwrap(),
                grant: GrantRef {
                    operation_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                    order: NonZeroU64::new(epoch).unwrap(),
                    owner: Incarnation {
                        node_id: "55555555-5555-4555-8555-555555555555".to_owned(),
                        generation: NonZeroU64::new(1).unwrap(),
                    },
                },
                endpoint_revision: NonZeroU64::new(1).unwrap(),
                qwp_origin: origin,
                tls_identity,
            });
            Arc::new(DiscoverySnapshot {
                cursor: test_cursor(index),
                primary: PrimaryProjection::Active { binding },
                servers: Vec::new(),
            })
        }

        fn build_valid_managed_101_response(req_text: &str) -> String {
            let mut ws_key = None;
            let mut binding_hdr = None;
            for line in req_text.split("\r\n") {
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                        ws_key = Some(value.trim().to_owned());
                    } else if name.eq_ignore_ascii_case("X-QWP-Managed-Binding") {
                        binding_hdr = Some(value.trim().to_owned());
                    }
                }
            }
            let accept = crate::ws::crypto::compute_accept(
                ws_key.as_deref().expect("Sec-WebSocket-Key present"),
            );
            let binding = binding_hdr.expect("X-QWP-Managed-Binding present");
            format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Managed-Format: mc/1\r\n\
                 X-QWP-Durable-Ack: enabled\r\n\
                 X-QWP-Managed-Binding: {binding}\r\n\
                 X-QWP-Version: 1\r\n\r\n"
            )
        }

        enum ManagedTlsServerAction {
            Accept101 { post_101_bytes: Arc<AtomicUsize> },
            Accept101AndAckOneFrame,
            RawResponse(String),
            StallUntil(Arc<LookupAbortHandle>),
        }

        struct ManagedTlsServerHandle {
            shutdown: Arc<AtomicBool>,
            handle: Option<thread::JoinHandle<()>>,
        }

        impl ManagedTlsServerHandle {
            fn join(mut self) -> thread::Result<()> {
                self.handle.take().map_or(Ok(()), thread::JoinHandle::join)
            }

            fn stop_and_join(mut self) {
                self.shutdown.store(true, Ordering::Release);
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
            }
        }

        impl Drop for ManagedTlsServerHandle {
            fn drop(&mut self) {
                self.shutdown.store(true, Ordering::Release);
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
            }
        }

        fn graceful_tls_shutdown(
            conn: &mut rustls::ServerConnection,
            tcp: &mut std::net::TcpStream,
        ) {
            conn.send_close_notify();
            while conn.wants_write() {
                match conn.write_tls(tcp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tcp.flush();
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut drain = [0u8; 256];
            while Instant::now() < deadline {
                match tcp.read(&mut drain) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        fn spawn_managed_tls_server<F>(
            accept_count: usize,
            mut handler: F,
        ) -> (u16, ManagedTlsServerHandle)
        where
            F: FnMut(usize, &str) -> ManagedTlsServerAction + Send + 'static,
        {
            use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let cert_pem = tls_fixture_bytes("server.crt");
            let key_pem = tls_fixture_bytes("server.key");
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
            let server_cfg = Arc::new(
                crate::tls_crypto::server_config_builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_srv = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                for conn_idx in 0..accept_count {
                    let accept_deadline = Instant::now() + Duration::from_secs(15);
                    let mut tcp = loop {
                        if shutdown_srv.load(Ordering::Acquire) {
                            return;
                        }
                        match listener.accept() {
                            Ok((tcp, _)) => {
                                tcp.set_nonblocking(false).unwrap();
                                break tcp;
                            }
                            Err(ref err) if err.kind() == ErrorKind::WouldBlock => {
                                if Instant::now() >= accept_deadline {
                                    return;
                                }
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => return,
                        }
                    };
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 2048];
                    let mut handshake_ok = true;
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Err(ref err) if err.kind() == ErrorKind::Interrupted => continue,
                            Ok(0) | Err(_) => {
                                handshake_ok = false;
                                break;
                            }
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    if !handshake_ok {
                        continue;
                    }
                    let req_text = String::from_utf8_lossy(&req).into_owned();
                    match handler(conn_idx, &req_text) {
                        ManagedTlsServerAction::Accept101 { post_101_bytes } => {
                            let resp = build_valid_managed_101_response(&req_text);
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                            let mut total = 0usize;
                            while let Ok(n) = tls.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                total += n;
                            }
                            post_101_bytes.store(total, Ordering::Release);
                        }
                        ManagedTlsServerAction::Accept101AndAckOneFrame => {
                            let resp = build_valid_managed_101_response(&req_text);
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                            // Read the first client QWP WS binary frame, then reply with
                            // QWP OK (0x00, seq=0, [("t", 1)]) + DurableAck (0x02, [("t", 1)]).
                            if let Ok(n) = tls.read(&mut buf)
                                && n > 0
                            {
                                let mut ok_payload = vec![0x00u8];
                                ok_payload.extend_from_slice(&0u64.to_le_bytes());
                                ok_payload.extend_from_slice(&1u16.to_le_bytes());
                                ok_payload.extend_from_slice(&1u16.to_le_bytes());
                                ok_payload.extend_from_slice(b"t");
                                ok_payload.extend_from_slice(&1i64.to_le_bytes());

                                let mut durable_payload = vec![0x02u8];
                                durable_payload.extend_from_slice(&1u16.to_le_bytes());
                                durable_payload.extend_from_slice(&1u16.to_le_bytes());
                                durable_payload.extend_from_slice(b"t");
                                durable_payload.extend_from_slice(&1i64.to_le_bytes());

                                for payload in [ok_payload, durable_payload] {
                                    let mut frame = Vec::with_capacity(2 + payload.len());
                                    frame.push(0x82u8);
                                    frame.push(payload.len() as u8);
                                    frame.extend_from_slice(&payload);
                                    let _ = tls.write_all(&frame);
                                }
                                let _ = tls.flush();
                                while !shutdown_srv.load(Ordering::Acquire) {
                                    match tls.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(_) => {}
                                        Err(ref err)
                                            if matches!(
                                                err.kind(),
                                                ErrorKind::WouldBlock
                                                    | ErrorKind::TimedOut
                                                    | ErrorKind::Interrupted
                                            ) => {}
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        ManagedTlsServerAction::RawResponse(resp) => {
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                            graceful_tls_shutdown(&mut conn, &mut tcp);
                        }
                        ManagedTlsServerAction::StallUntil(release) => {
                            let _ = release.sleep_until(Instant::now() + Duration::from_secs(10));
                        }
                    }
                }
            });
            (
                port,
                ManagedTlsServerHandle {
                    shutdown,
                    handle: Some(handle),
                },
            )
        }

        fn test_cursor(index: u64) -> Cursor {
            Cursor {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                database_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
                term: NonZeroU64::new(1).unwrap(),
                leader_id: 1,
                index: NonZeroU64::new(index).unwrap(),
            }
        }

        #[test]
        fn managed_write_round_maps_binding_refused_fast_and_degrades_watch_spawn() {
            let refused_snap = Arc::new(DiscoverySnapshot {
                cursor: test_cursor(5),
                primary: PrimaryProjection::BindingRefused {
                    reason: ReasonCode::IdentityConflict,
                },
                servers: Vec::new(),
            });
            let client = Arc::new(ScriptedDiscoveryClient::new(vec![DiscoveryOutcome::Ok(
                refused_snap,
            )]));
            client.fail_watch_spawn.store(true, Ordering::Release);

            let recorded: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
            let recorded_cb = Arc::clone(&recorded);
            let events = Arc::new(ConnectionEventSource::new(
                Arc::new(move |ev: &ConnectionEvent| {
                    recorded_cb.lock().unwrap().push(ev.clone());
                }),
                16,
            ));

            let qwp_ws = QwpWsConfig {
                request_durable_ack: ConfigSetting::new_specified(
                    DurableAckTiers::LegacyReplicated,
                ),
                conn_events: Some(Arc::clone(&events)),
                ..Default::default()
            };

            let fencer = ManagedConnectFencer::new();
            let roots = test_roots();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;

            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();
            let err = match connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                QWP_WS_DISCOVERY_WATCH_ATTACH_DELAY,
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                Some(&events),
                None,
                &root_abort,
                None,
            ) {
                Ok(_) => panic!("expected BindingRefused to fail with DiscoveryRefused"),
                Err(err) => err,
            };

            assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
            // Fail-fast: exactly 1 lookup, watch attach delay forwarded, connect_abort aborted on exit.
            assert_eq!(client.lookups.load(Ordering::Relaxed), 1);
            assert_eq!(
                *client.watch_attach_delays.lock().unwrap(),
                vec![Duration::from_millis(1_000)]
            );
            let watch_stop = client.watch_parent_stops.lock().unwrap()[0]
                .clone()
                .expect("connect_abort passed to watch");
            assert!(
                watch_stop.is_aborted(),
                "connect_abort must be aborted when connect round exits"
            );
            assert!(
                !root_abort.is_aborted(),
                "connect round exit must NOT trip permanent root_abort"
            );
            assert!(attempt_abort_slot.lock().unwrap().is_none());

            // Wait for the asynchronous event dispatcher thread to deliver the event
            // before `close()` discards any unpopped inbox backlog.
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while events.delivered() < 1 && Instant::now() < wait_deadline {
                thread::sleep(Duration::from_millis(5));
            }
            events.close();
            let seen = recorded.lock().unwrap();
            assert!(
                seen.iter().any(|ev| {
                    ev.kind == ConnectionEventKind::EndpointAttemptFailed
                        && ev.host.as_deref() == Some("")
                        && ev.port.as_deref() == Some("")
                        && ev.cause_code == Some(crate::ErrorCode::DiscoveryRefused)
                }),
                "expected pre-dial DiscoveryRefused event with empty host/port, got {seen:?}"
            );
        }

        #[test]
        fn managed_write_round_clamps_to_outer_budget_and_retries_no_active() {
            let no_active = |idx: u64| {
                DiscoveryOutcome::Ok(Arc::new(DiscoverySnapshot {
                    cursor: test_cursor(idx),
                    primary: PrimaryProjection::NoActive {
                        reason: ReasonCode::BootPending,
                    },
                    servers: Vec::new(),
                }))
            };
            let refused = DiscoveryOutcome::Ok(Arc::new(DiscoverySnapshot {
                cursor: test_cursor(3),
                primary: PrimaryProjection::BindingRefused {
                    reason: ReasonCode::IdentityConflict,
                },
                servers: Vec::new(),
            }));

            let qwp_ws = QwpWsConfig {
                request_durable_ack: ConfigSetting::new_specified(
                    DurableAckTiers::LegacyReplicated,
                ),
                ..Default::default()
            };
            let roots = test_roots();

            // Part 1: Retry deterministically across scripted [NoActive, NoActive, BindingRefused]
            // under a generous 5 s budget -> exact 3 lookups before failing fast with DiscoveryRefused.
            {
                let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                    no_active(1),
                    no_active(2),
                    refused,
                ]));
                let fencer = ManagedConnectFencer::new();
                let attempt_abort_slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut addr_offset = 0usize;
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &attempt_abort_slot,
                    &mut addr_offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_secs(5)),
                ) {
                    Ok(_) => panic!("expected BindingRefused after two NoActive retries"),
                    Err(err) => err,
                };
                assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
                assert_eq!(
                    client.lookups.load(Ordering::Relaxed),
                    3,
                    "expected exact 3 lookups across [NoActive, NoActive, BindingRefused]"
                );
                assert!(attempt_abort_slot.lock().unwrap().is_none());
            }

            // Part 2: Outer budget (30 ms < 50 ms min retry backoff) clamps default 15 s
            // connect_timeout and triggers immediate budget_expired in < 1 s.
            {
                let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
                let fencer = ManagedConnectFencer::new();
                let attempt_abort_slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut addr_offset = 0usize;
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

                let started = Instant::now();
                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &attempt_abort_slot,
                    &mut addr_offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(30)),
                ) {
                    Ok(_) => panic!("expected DiscoveryUnavailable"),
                    Err(err) => err,
                };
                let elapsed = started.elapsed();

                assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
                assert_eq!(
                    client.lookups.load(Ordering::Relaxed),
                    1,
                    "30 ms outer budget (< 50 ms min backoff) must expire immediately after lookup #1"
                );
                assert!(
                    elapsed < Duration::from_secs(1),
                    "outer budget must clamp 15 s default connect_timeout immediately; took {elapsed:?}"
                );
                assert!(attempt_abort_slot.lock().unwrap().is_none());
            }
        }

        #[test]
        fn managed_runner_root_abort_wakes_blocked_async_connect_promptly() {
            let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            client
                .block_lookup_until_abort
                .store(true, Ordering::Release);

            let qwp_ws = QwpWsConfig {
                initial_connect_retry: ConfigSetting::new_specified(QwpWsInitialConnectMode::Async),
                request_durable_ack: ConfigSetting::new_specified(
                    DurableAckTiers::LegacyReplicated,
                ),
                ..Default::default()
            };

            let inputs = ManagedQwpWsInputs {
                client: client.clone(),
                roots: test_roots(),
                attach_delay: Duration::from_millis(1_000),
            };
            let state =
                connect_managed_qwp_ws_background_state(inputs, &qwp_ws, None, None, None).unwrap();

            // Prove the background runner's lookup_fresh is parked before tripping abort.
            client.wait_until_lookup_parked(Duration::from_secs(5));

            let started = Instant::now();
            state.runner.abort_connects();
            drop(state);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(3),
                "root_abort must wake blocked managed connect promptly; took {elapsed:?}"
            );
        }

        #[test]
        fn establish_managed_connection_happy_101_and_post_101_commit_cancel_sends_zero_qwp_bytes()
        {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            let fencer = ManagedConnectFencer::new();
            let fencer_for_server = fencer.clone();
            let post_101_bytes_0 = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_bytes_1 = Arc::new(AtomicUsize::new(usize::MAX));
            let bytes_0_srv = Arc::clone(&post_101_bytes_0);
            let bytes_1_srv = Arc::clone(&post_101_bytes_1);
            let port_cell = Arc::new(Mutex::new(0u16));
            let port_for_srv = Arc::clone(&port_cell);

            let (port, server) = spawn_managed_tls_server(2, move |idx, _req| {
                if idx == 0 {
                    ManagedTlsServerAction::Accept101 {
                        post_101_bytes: Arc::clone(&bytes_0_srv),
                    }
                } else {
                    // Supersede the fencer right before sending HTTP 101 so
                    // establish_managed_connection validates 101 and then fails
                    // at commit_before_write() with zero QWP bytes transmitted.
                    let p = *port_for_srv.lock().unwrap();
                    fencer_for_server
                        .observe_watch_snapshot(active_snapshot("127.0.0.1", p, 20, 2))
                        .unwrap();
                    ManagedTlsServerAction::Accept101 {
                        post_101_bytes: Arc::clone(&bytes_1_srv),
                    }
                }
            });
            *port_cell.lock().unwrap() = port;

            let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;

            // Connection 0: happy 101 path.
            let attempt0 = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 1, 1)),
                    root_abort.child(),
                )
                .unwrap();
            let connected = establish_managed_connection(
                attempt0,
                None,
                &roots,
                &mut addr_offset,
                &qwp_ws,
                None,
                Instant::now() + Duration::from_secs(5),
                None,
                &root_abort,
            )
            .expect("happy 101 upgrade must succeed");
            assert_eq!(connected.negotiated_version, 1);
            assert_eq!(connected.endpoint_host, "127.0.0.1");
            assert_eq!(connected.binding.epoch.get(), 1);
            drop(connected);

            // Connection 1: superseded right before 101 commits -> DiscoveryUnavailable, 0 bytes.
            let attempt1 = fencer
                .begin_connect(
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 1)),
                    root_abort.child(),
                )
                .unwrap();
            let err = match establish_managed_connection(
                attempt1,
                None,
                &roots,
                &mut addr_offset,
                &qwp_ws,
                None,
                Instant::now() + Duration::from_secs(5),
                None,
                &root_abort,
            ) {
                Ok(_) => panic!("superseded attempt must fail at commit_before_write"),
                Err(err) => err,
            };
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);

            server.join().unwrap();
            assert_eq!(post_101_bytes_0.load(Ordering::Acquire), 0);
            assert_eq!(
                post_101_bytes_1.load(Ordering::Acquire),
                0,
                "post-101 cancelled attempt must transmit 0 QWP bytes"
            );
        }

        #[test]
        fn managed_write_round_attempt_1_superseded_retries_attempt_2_keeping_watch_alive() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            let watch_live_during_attempt_2 = Arc::new(AtomicBool::new(false));
            let watch_live_srv = Arc::clone(&watch_live_during_attempt_2);
            let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            let client_for_srv = Arc::clone(&client);
            let port_cell = Arc::new(Mutex::new(0u16));
            let port_for_srv = Arc::clone(&port_cell);
            let bytes_0 = Arc::new(AtomicUsize::new(usize::MAX));
            let bytes_1 = Arc::new(AtomicUsize::new(usize::MAX));
            let bytes_0_srv = Arc::clone(&bytes_0);
            let bytes_1_srv = Arc::clone(&bytes_1);

            let (port, server) = spawn_managed_tls_server(2, move |idx, _req| {
                if idx == 0 {
                    // Deliver a newer epoch through the live WatchListener to supersede
                    // Attempt #1 without tripping connect_abort.
                    let p = *port_for_srv.lock().unwrap();
                    let listener = client_for_srv.watch_listeners.lock().unwrap()[0].clone();
                    listener.on_notification(WatchNotification::Snapshot(active_snapshot(
                        "127.0.0.1",
                        p,
                        2,
                        2,
                    )));
                    ManagedTlsServerAction::Accept101 {
                        post_101_bytes: Arc::clone(&bytes_0_srv),
                    }
                } else {
                    let watch_stop = client_for_srv.watch_parent_stops.lock().unwrap()[0]
                        .clone()
                        .expect("watch stop present");
                    watch_live_srv.store(!watch_stop.is_aborted(), Ordering::Release);
                    ManagedTlsServerAction::Accept101 {
                        post_101_bytes: Arc::clone(&bytes_1_srv),
                    }
                }
            });
            *port_cell.lock().unwrap() = port;
            {
                let mut outcomes = client.outcomes.lock().unwrap();
                outcomes.push_back(DiscoveryOutcome::Ok(active_snapshot(
                    "127.0.0.1",
                    port,
                    1,
                    1,
                )));
                outcomes.push_back(DiscoveryOutcome::Ok(active_snapshot(
                    "127.0.0.1",
                    port,
                    2,
                    2,
                )));
            }

            let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            let fencer = ManagedConnectFencer::new();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;
            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

            let connected = connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                Duration::from_millis(1_000),
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort,
                Some(Duration::from_secs(5)),
            )
            .expect("Attempt #2 must succeed after Attempt #1 supersede");

            assert_eq!(connected.binding.epoch.get(), 2);
            assert_eq!(client.lookups.load(Ordering::Relaxed), 2);
            assert!(
                watch_live_during_attempt_2.load(Ordering::Acquire),
                "connect_abort must stay live for Attempt #2 after Attempt #1 is superseded"
            );
            let watch_stop = client.watch_parent_stops.lock().unwrap()[0]
                .clone()
                .expect("watch stop present");
            assert!(
                watch_stop.is_aborted(),
                "connect_abort must abort once connect_managed_write_round exits"
            );
            assert!(!root_abort.is_aborted());
            drop(connected);
            server.join().unwrap();
            assert_eq!(bytes_0.load(Ordering::Acquire), 0);
        }

        #[test]
        fn managed_write_round_refreshes_rotating_token_once_on_401() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen_auth_srv = Arc::clone(&seen_auth);
            let post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_srv = Arc::clone(&post_101_bytes);

            let (port, server) = spawn_managed_tls_server(2, move |idx, req| {
                let auth_line = req
                    .split("\r\n")
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("")
                    .to_owned();
                seen_auth_srv.lock().unwrap().push(auth_line);
                if idx == 0 {
                    ManagedTlsServerAction::RawResponse(
                        "HTTP/1.1 401 Unauthorized\r\n\
                         WWW-Authenticate: Bearer error=\"invalid_token\"\r\n\
                         Content-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned(),
                    )
                } else {
                    ManagedTlsServerAction::Accept101 {
                        post_101_bytes: Arc::clone(&post_101_srv),
                    }
                }
            });

            let pulls = Arc::new(AtomicUsize::new(0));
            let pulls_cb = Arc::clone(&pulls);
            let provider = TokenProvider::new(move || -> crate::Result<String> {
                let n = pulls_cb.fetch_add(1, Ordering::AcqRel);
                Ok(if n == 0 {
                    "tok-stale-1".to_owned()
                } else {
                    "tok-fresh-2".to_owned()
                })
            });

            let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 1, 1)),
                DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 1)),
            ]));
            let mut qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            qwp_ws.token_provider = Some(provider);

            let fencer = ManagedConnectFencer::new();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;
            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

            let connected = connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                Duration::from_millis(1_000),
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort,
                Some(Duration::from_secs(5)),
            )
            .expect("single 401 refresh with rotated token must succeed");

            drop(connected);
            server.join().unwrap();

            assert_eq!(pulls.load(Ordering::Acquire), 2);
            assert_eq!(client.lookups.load(Ordering::Relaxed), 2);
            let headers = seen_auth.lock().unwrap();
            assert_eq!(headers.len(), 2);
            assert!(
                headers[0].contains("Bearer tok-stale-1"),
                "first attempt must send initial token, got {:?}",
                headers[0]
            );
            assert!(
                headers[1].contains("Bearer tok-fresh-2"),
                "second attempt must send rotated token, got {:?}",
                headers[1]
            );
        }

        #[test]
        fn connect_managed_initial_sync_fails_fast_on_tls_error_while_async_retries() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            // Seed with non-CA leaf cert so TLS handshake fails with UnknownIssuer (TlsError).
            fs::write(&ca_path, tls_fixture_bytes("server.crt")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path.clone()));

            // 4 connections total: Off (1) + Sync (1) + Async attempt 1 (1 fail) + Async attempt 2 (1 ok).
            let post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_srv = Arc::clone(&post_101_bytes);
            let (port, server) =
                spawn_managed_tls_server(4, move |_idx, _req| ManagedTlsServerAction::Accept101 {
                    post_101_bytes: Arc::clone(&post_101_srv),
                });

            // Off and Sync must fail fast on TlsError in exactly 1 lookup.
            for mode in [QwpWsInitialConnectMode::Off, QwpWsInitialConnectMode::Sync] {
                let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 1, 1)),
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 1)),
                ]));
                let mut managed = ManagedTransportContext {
                    client: client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots: Arc::clone(&roots),
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: LookupAbortHandle::new(),
                    addr_offset: 0,
                };
                let mut qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
                qwp_ws.initial_connect_retry = ConfigSetting::new_specified(mode);
                qwp_ws.reconnect_max_duration =
                    ConfigSetting::new_specified(Duration::from_secs(5));
                qwp_ws.reconnect_initial_backoff =
                    ConfigSetting::new_specified(Duration::from_millis(10));
                let init_abort = managed.root_abort.clone();
                let err = match connect_managed_initial(
                    &mut managed,
                    &qwp_ws,
                    None,
                    None,
                    &init_abort,
                    None,
                ) {
                    Ok(_) => panic!("{mode:?}: expected TlsError"),
                    Err(err) => err,
                };
                assert_eq!(err.code(), crate::ErrorCode::TlsError, "{mode:?}: {err}");
                assert_eq!(
                    client.lookups.load(Ordering::Relaxed),
                    1,
                    "{mode:?} must fail fast on TlsError without retrying"
                );
            }

            // Async (QwpWsPendingConnect::connect_with_retry) must retry TlsError
            // and succeed once the CA file on disk rotates to the valid root CA.
            let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 1, 1)),
                DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 1)),
            ]));
            let mut qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            qwp_ws.initial_connect_retry =
                ConfigSetting::new_specified(QwpWsInitialConnectMode::Async);
            qwp_ws.reconnect_max_duration = ConfigSetting::new_specified(Duration::from_secs(5));
            qwp_ws.reconnect_initial_backoff =
                ConfigSetting::new_specified(Duration::from_millis(10));
            qwp_ws.reconnect_max_backoff = ConfigSetting::new_specified(Duration::from_millis(20));

            let root_abort = LookupAbortHandle::new();
            let managed = ManagedTransportContext {
                client: client.clone(),
                fencer: ManagedConnectFencer::new(),
                roots: Arc::clone(&roots),
                attach_delay: Duration::from_millis(1_000),
                attempt_abort_slot: Arc::new(Mutex::new(None)),
                root_abort: root_abort.clone(),
                addr_offset: 0,
            };
            let mut pending = QwpWsPendingConnect::new_managed(
                managed,
                &qwp_ws,
                None,
                *qwp_ws.request_durable_ack,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(TrafficGate::default()),
                false,
                Vec::new(),
                0,
            );
            let stop = AtomicBool::new(false);
            let failures = AtomicUsize::new(0);
            let transport = pending
                .connect_with_retry(&stop, &root_abort, &|err| {
                    assert_eq!(err.code(), crate::ErrorCode::TlsError);
                    failures.fetch_add(1, Ordering::AcqRel);
                    // Rotate CA to the valid root CA so attempt 2 reloads and succeeds.
                    fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
                })
                .expect("async pending connect must retry TlsError and succeed")
                .expect("transport connected");
            assert_eq!(failures.load(Ordering::Acquire), 1);
            assert_eq!(client.lookups.load(Ordering::Relaxed), 2);
            drop(transport);
            server.join().unwrap();
        }

        #[test]
        fn qwp_ws_close_drain_and_drain_to_deadline_abort_connects_and_close_orphan_pool() {
            for use_drain_to_deadline in [false, true] {
                let temp = TempDir::new().unwrap();
                let sf_dir = temp.path().join("sf");
                let orphan_slot_dir = sf_dir.join("dead-orphan");
                {
                    let mut q = SfaSlotQueue::open(SfaSlotOptions {
                        sf_dir: sf_dir.clone(),
                        sender_id: "dead-orphan".to_owned(),
                        segment_size_bytes: 256,
                        max_bytes: 1024,
                        periodic_sync_interval: None,
                    })
                    .unwrap();
                    PublicationLog::try_publish(&mut q, b"orphan-payload").unwrap();
                    q.close().unwrap();
                }

                let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
                client
                    .block_lookup_until_abort
                    .store(true, Ordering::Release);

                let qwp_ws = QwpWsConfig {
                    sf_dir: ConfigSetting::new_specified(Some(sf_dir.clone())),
                    sender_id: ConfigSetting::new_specified("live-sender".to_owned()),
                    sf_max_segment_bytes: ConfigSetting::new_default(256),
                    sf_max_total_bytes: ConfigSetting::new_default(Some(1024)),
                    drain_orphans: ConfigSetting::new_specified(true),
                    initial_connect_retry: ConfigSetting::new_specified(
                        QwpWsInitialConnectMode::Async,
                    ),
                    close_flush_timeout: ConfigSetting::new_specified(Duration::from_millis(20)),
                    ..Default::default()
                };
                let inputs = ManagedQwpWsInputs {
                    client: client.clone(),
                    roots: test_roots(),
                    attach_delay: Duration::from_millis(1_000),
                };
                let mut state =
                    connect_managed_qwp_ws_background_state(inputs, &qwp_ws, None, None, None)
                        .unwrap();
                assert!(state.orphan_pool.is_some());

                // Wait until at least one lookup_fresh is parked.
                client.wait_until_lookup_parked(Duration::from_secs(2));

                let started = Instant::now();
                let _ = if use_drain_to_deadline {
                    qwp_ws_begin_close_background(&state);
                    qwp_ws_drain_to_deadline_for_drop_background(&mut state, Some(Instant::now()))
                } else {
                    qwp_ws_close_drain_background(&mut state)
                };
                let elapsed = started.elapsed();

                assert!(
                    elapsed < Duration::from_secs(2),
                    "close drain (drain_to_deadline={use_drain_to_deadline}) must abort connects and close orphan pool promptly; took {elapsed:?}"
                );
                assert!(
                    state.orphan_pool.is_none(),
                    "orphan_pool must be taken and closed"
                );
                assert!(
                    !orphan_slot_dir.join(".last_error").exists(),
                    "aborted orphan pool close must not write .last_error"
                );
                assert!(
                    !orphan_slot_dir.join(".failed").exists(),
                    "aborted orphan pool close must not write .failed"
                );
            }
        }

        #[test]
        fn managed_write_round_zero_outer_budget_fails_immediately_without_watch_or_dial() {
            let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            let recorded: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
            let recorded_cb = Arc::clone(&recorded);
            let events = Arc::new(ConnectionEventSource::new(
                Arc::new(move |ev: &ConnectionEvent| {
                    recorded_cb.lock().unwrap().push(ev.clone());
                }),
                16,
            ));

            let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            let fencer = ManagedConnectFencer::new();
            let roots = test_roots();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;
            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

            let err = match connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                Duration::from_millis(1_000),
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                Some(&events),
                None,
                &root_abort,
                Some(Duration::ZERO),
            ) {
                Ok(_) => panic!("Some(Duration::ZERO) outer budget must fail immediately"),
                Err(err) => err,
            };

            assert_eq!(err.code(), crate::ErrorCode::ConnectTimeout);
            assert_eq!(
                client.lookups.load(Ordering::Relaxed),
                0,
                "zero outer budget must not call lookup_fresh"
            );
            assert!(
                client.watch_attach_delays.lock().unwrap().is_empty(),
                "zero outer budget must not start a watch"
            );

            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while events.delivered() < 1 && Instant::now() < wait_deadline {
                thread::sleep(Duration::from_millis(5));
            }
            events.close();
            let seen = recorded.lock().unwrap();
            assert!(
                seen.iter().any(|ev| {
                    ev.kind == ConnectionEventKind::AllEndpointsUnreachable
                        && ev.cause_code == Some(crate::ErrorCode::ConnectTimeout)
                }),
                "expected AllEndpointsUnreachable(ConnectTimeout), got {seen:?}"
            );

            // Configured reconnect_max_duration = 0 in connect_managed_initial must run
            // one attempt using unclamped connect_timeout (None outer budget).
            let init_client = Arc::new(ScriptedDiscoveryClient::new(vec![
                DiscoveryOutcome::Refused {
                    error_code: None,
                    reason: ReasonCode::IdentityConflict,
                    http_status: Some(403),
                    detail: "refused".to_owned(),
                },
            ]));
            let mut managed = ManagedTransportContext {
                client: init_client.clone(),
                fencer: ManagedConnectFencer::new(),
                roots: test_roots(),
                attach_delay: Duration::from_millis(1_000),
                attempt_abort_slot: Arc::new(Mutex::new(None)),
                root_abort: LookupAbortHandle::new(),
                addr_offset: 0,
            };
            let mut init_qwp = QwpWsConfig::default().normalized_for_discovery().unwrap();
            init_qwp.initial_connect_retry =
                ConfigSetting::new_specified(QwpWsInitialConnectMode::Sync);
            init_qwp.reconnect_max_duration = ConfigSetting::new_specified(Duration::ZERO);
            let init_abort = managed.root_abort.clone();
            let init_err = match connect_managed_initial(
                &mut managed,
                &init_qwp,
                None,
                None,
                &init_abort,
                None,
            ) {
                Ok(_) => panic!("expected DiscoveryRefused"),
                Err(err) => err,
            };
            assert_eq!(init_err.code(), crate::ErrorCode::DiscoveryRefused);
            assert_eq!(init_client.lookups.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn managed_write_round_retries_could_not_resolve_addr_within_budget() {
            assert!(managed_write_error_is_retryable_in_round(
                &crate::Error::new(crate::ErrorCode::CouldNotResolveAddr, "NXDOMAIN",)
            ));

            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            let post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_srv = Arc::clone(&post_101_bytes);
            let (port, server) =
                spawn_managed_tls_server(1, move |_idx, _req| ManagedTlsServerAction::Accept101 {
                    post_101_bytes: Arc::clone(&post_101_srv),
                });

            // Snapshot 1 uses RFC 2606 .invalid (NXDOMAIN -> CouldNotResolveAddr);
            // Snapshot 2 points to the live local TLS server and must succeed in the same round.
            let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(active_snapshot("dying-primary.invalid", 9000, 1, 1)),
                DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 2)),
            ]));
            let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            let fencer = ManagedConnectFencer::new();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;
            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

            let connected = connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                Duration::from_millis(1_000),
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort,
                Some(Duration::from_secs(5)),
            )
            .expect("CouldNotResolveAddr on dying primary must retry and succeed on lookup #2");

            assert_eq!(connected.binding.epoch.get(), 2);
            assert_eq!(client.lookups.load(Ordering::Relaxed), 2);
            drop(connected);
            server.join().unwrap();
        }

        #[test]
        fn managed_connect_boundaries_normalize_and_validate_discovery_config() {
            // Default QwpWsConfig (request_durable_ack = Default(Off)) must normalize
            // to LegacyReplicated in connect_managed_qwp_ws_background_state.
            let client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            client
                .block_lookup_until_abort
                .store(true, Ordering::Release);
            let default_async = QwpWsConfig {
                initial_connect_retry: ConfigSetting::new_specified(QwpWsInitialConnectMode::Async),
                ..Default::default()
            };
            assert_eq!(*default_async.request_durable_ack, DurableAckTiers::Off);
            let inputs = ManagedQwpWsInputs {
                client: client.clone(),
                roots: test_roots(),
                attach_delay: Duration::from_millis(1_000),
            };
            let state =
                connect_managed_qwp_ws_background_state(inputs, &default_async, None, None, None)
                    .unwrap();
            assert_eq!(state.request_durable_ack, DurableAckTiers::LegacyReplicated);
            state.runner.abort_connects();
            drop(state);

            // Invalid discovery configs must be rejected with ConfigError before any
            // lookup or watch at both connect_managed_qwp_ws_background_state and
            // connect_managed_write_round.
            let bad_configs: Vec<(&str, QwpWsConfig)> = vec![
                (
                    "manual_progress",
                    QwpWsConfig {
                        progress: ConfigSetting::new_specified(QwpWsProgress::Manual),
                        ..Default::default()
                    },
                ),
                (
                    "zero_connect_timeout",
                    QwpWsConfig {
                        connect_timeout: ConfigSetting::new_specified(Some(Duration::ZERO)),
                        ..Default::default()
                    },
                ),
                (
                    "zero_auth_timeout",
                    QwpWsConfig {
                        auth_timeout: ConfigSetting::new_specified(Duration::ZERO),
                        ..Default::default()
                    },
                ),
                (
                    "zero_request_timeout",
                    QwpWsConfig {
                        request_timeout: ConfigSetting::new_specified(Duration::ZERO),
                        ..Default::default()
                    },
                ),
                (
                    "zero_keepalive_interval",
                    QwpWsConfig {
                        durable_ack_keepalive_interval: ConfigSetting::new_specified(
                            Duration::ZERO,
                        ),
                        ..Default::default()
                    },
                ),
                (
                    "explicit_durable_ack_off",
                    QwpWsConfig {
                        request_durable_ack: ConfigSetting::new_specified(DurableAckTiers::Off),
                        ..Default::default()
                    },
                ),
                (
                    "durable_ack_local",
                    QwpWsConfig {
                        request_durable_ack: ConfigSetting::new_specified(DurableAckTiers::Local),
                        ..Default::default()
                    },
                ),
            ];

            for (label, bad_cfg) in bad_configs {
                let c_bg = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
                let inputs_bg = ManagedQwpWsInputs {
                    client: c_bg.clone(),
                    roots: test_roots(),
                    attach_delay: Duration::from_millis(1_000),
                };
                let bg_err = match connect_managed_qwp_ws_background_state(
                    inputs_bg, &bad_cfg, None, None, None,
                ) {
                    Ok(_) => panic!("{label}: background state must reject invalid config"),
                    Err(err) => err,
                };
                assert_eq!(bg_err.code(), crate::ErrorCode::ConfigError, "{label}");
                assert_eq!(c_bg.lookups.load(Ordering::Relaxed), 0, "{label}");

                let c_round = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
                let c_dyn: Arc<dyn DiscoveryClient> = c_round.clone();
                let fencer = ManagedConnectFencer::new();
                let slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut offset = 0usize;
                let round_err = match connect_managed_write_round(
                    &c_dyn,
                    &fencer,
                    &test_roots(),
                    Duration::from_millis(1_000),
                    &slot,
                    &mut offset,
                    QwpWsConnectKind::Foreground,
                    &bad_cfg,
                    None,
                    None,
                    None,
                    &root_abort,
                    None,
                ) {
                    Ok(_) => panic!("{label}: connect round must reject invalid config"),
                    Err(err) => err,
                };
                assert_eq!(round_err.code(), crate::ErrorCode::ConfigError, "{label}");
                assert_eq!(c_round.lookups.load(Ordering::Relaxed), 0, "{label}");
                assert!(c_round.watch_attach_delays.lock().unwrap().is_empty());
            }
        }

        #[test]
        fn managed_write_shutdown_during_traffic_registration_returns_cancelled_without_failure_events()
         {
            // Part A: directly exercise register_managed_traffic_handle under both
            // TrafficGate shutdown (register returns BrokenPipe) and root_abort
            // cancellation (post-register check rejects keeping the handle).
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let client_tcp = TcpStream::connect(addr).unwrap();
            let _accepted = listener.accept().unwrap();

            let closed_gate = TrafficGate::default();
            closed_gate.shutdown().unwrap();
            let open_abort = LookupAbortHandle::new();
            let reg_err =
                match register_managed_traffic_handle(&client_tcp, Some(&closed_gate), &open_abort)
                {
                    Ok(_) => panic!("shut-down TrafficGate must reject traffic registration"),
                    Err(err) => err,
                };
            assert_eq!(reg_err.code(), crate::ErrorCode::Cancelled);
            assert!(reg_err.msg().contains("traffic registration"), "{reg_err}");

            let open_gate = TrafficGate::default();
            let aborted = LookupAbortHandle::new();
            aborted.abort();
            let abort_err =
                match register_managed_traffic_handle(&client_tcp, Some(&open_gate), &aborted) {
                    Ok(_) => panic!("aborted root_abort must reject traffic registration"),
                    Err(err) => err,
                };
            assert_eq!(abort_err.code(), crate::ErrorCode::Cancelled);
            assert!(
                abort_err.msg().contains("traffic registration"),
                "{abort_err}"
            );

            // Part B: trigger TrafficGate::shutdown() right before returning HTTP 401 so
            // establish_managed_connection returns AuthError (bypassing the pre-commit
            // 101 check) and connect_managed_write_round's post-establish shutdown fence
            // converts it to Cancelled without refreshing the token or emitting failures.
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            let traffic_gate = Arc::new(TrafficGate::default());
            let gate_for_srv = Arc::clone(&traffic_gate);

            let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                gate_for_srv.shutdown().unwrap();
                ManagedTlsServerAction::RawResponse(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_owned(),
                )
            });

            let provider_calls = Arc::new(AtomicUsize::new(0));
            let provider_calls_cb = Arc::clone(&provider_calls);
            let provider = crate::token_provider::TokenProvider::new(move || {
                let n = provider_calls_cb.fetch_add(1, Ordering::AcqRel) + 1;
                Ok::<String, crate::Error>(format!("token-{n}"))
            });

            let recorded: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
            let recorded_cb = Arc::clone(&recorded);
            let events = Arc::new(ConnectionEventSource::new(
                Arc::new(move |ev: &ConnectionEvent| {
                    recorded_cb.lock().unwrap().push(ev.clone());
                }),
                16,
            ));

            let client = Arc::new(ScriptedDiscoveryClient::new(vec![DiscoveryOutcome::Ok(
                active_snapshot("127.0.0.1", port, 1, 1),
            )]));
            let mut qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            qwp_ws.token_provider = Some(provider);
            let fencer = ManagedConnectFencer::new();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;
            let client_dyn: Arc<dyn DiscoveryClient> = client.clone();

            let err = match connect_managed_write_round(
                &client_dyn,
                &fencer,
                &roots,
                Duration::from_millis(1_000),
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                Some(&events),
                Some(&traffic_gate),
                &root_abort,
                Some(Duration::from_secs(5)),
            ) {
                Ok(_) => panic!("TrafficGate shutdown must return Cancelled"),
                Err(err) => err,
            };

            assert_eq!(err.code(), crate::ErrorCode::Cancelled);
            assert_eq!(
                provider_calls.load(Ordering::Acquire),
                1,
                "shutdown fence must suppress post-401 token refresh"
            );
            server.join().unwrap();
            events.close();
            let seen = recorded.lock().unwrap();
            assert!(
                !seen.iter().any(|ev| matches!(
                    ev.kind,
                    ConnectionEventKind::AuthFailed
                        | ConnectionEventKind::CredentialUnavailable
                        | ConnectionEventKind::EndpointAttemptFailed
                        | ConnectionEventKind::AllEndpointsUnreachable
                )),
                "shutdown cancellation must not emit failure events; got {seen:?}"
            );
        }

        #[test]
        fn managed_pending_connect_zero_reconnect_budget_and_positive_deadline() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));

            // Subtest A: reconnect_max_duration = ZERO connects cleanly on the first
            // unclamped attempt against a healthy primary instead of livelocking at attempts = 0.
            let post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_srv = Arc::clone(&post_101_bytes);
            let (port, server) =
                spawn_managed_tls_server(1, move |_idx, _req| ManagedTlsServerAction::Accept101 {
                    post_101_bytes: Arc::clone(&post_101_srv),
                });

            let ok_client = Arc::new(ScriptedDiscoveryClient::new(vec![DiscoveryOutcome::Ok(
                active_snapshot("127.0.0.1", port, 1, 1),
            )]));
            let mut zero_qwp = QwpWsConfig::default().normalized_for_discovery().unwrap();
            zero_qwp.connect_timeout = ConfigSetting::new_specified(Some(Duration::from_secs(5)));
            zero_qwp.reconnect_max_duration = ConfigSetting::new_specified(Duration::ZERO);
            zero_qwp.reconnect_initial_backoff =
                ConfigSetting::new_specified(Duration::from_millis(20));
            zero_qwp.reconnect_max_backoff =
                ConfigSetting::new_specified(Duration::from_millis(50));

            let ok_abort = LookupAbortHandle::new();
            let ok_stop = AtomicBool::new(false);
            let mut ok_pending = QwpWsPendingConnect::new_managed(
                ManagedTransportContext {
                    client: ok_client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots: Arc::clone(&roots),
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: ok_abort.clone(),
                    addr_offset: 0,
                },
                &zero_qwp,
                None,
                DurableAckTiers::LegacyReplicated,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(TrafficGate::default()),
                false,
                Vec::new(),
                0,
            );
            let connected = ok_pending
                .connect_with_retry(&ok_stop, &ok_abort, &|_| {})
                .expect("zero reconnect_max_duration must run one unclamped attempt and connect");
            assert!(connected.is_some());
            assert_eq!(ok_client.lookups.load(Ordering::Relaxed), 1);
            drop(connected);
            server.join().unwrap();

            // Subtest B: reconnect_max_duration = ZERO on retryable failure runs exactly one
            // attempt using connect_timeout and breaks immediately without sleeping into a second.
            let fail_client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            let mut fail_qwp = zero_qwp;
            fail_qwp.connect_timeout =
                ConfigSetting::new_specified(Some(Duration::from_millis(100)));
            fail_qwp.reconnect_initial_backoff =
                ConfigSetting::new_specified(Duration::from_secs(3));
            fail_qwp.reconnect_max_backoff = ConfigSetting::new_specified(Duration::from_secs(3));

            let fail_abort = LookupAbortHandle::new();
            let fail_stop = AtomicBool::new(false);
            let mut fail_pending = QwpWsPendingConnect::new_managed(
                ManagedTransportContext {
                    client: fail_client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots: Arc::clone(&roots),
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: fail_abort.clone(),
                    addr_offset: 0,
                },
                &fail_qwp,
                None,
                DurableAckTiers::LegacyReplicated,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(TrafficGate::default()),
                false,
                Vec::new(),
                0,
            );
            let failure_callbacks = AtomicUsize::new(0);
            let started = Instant::now();
            let fail_err = match fail_pending.connect_with_retry(&fail_stop, &fail_abort, &|_| {
                failure_callbacks.fetch_add(1, Ordering::Relaxed);
            }) {
                Ok(_) => panic!("expected retry budget exhausted on unavailable primary"),
                Err(err) => err,
            };
            let elapsed = started.elapsed();
            assert_eq!(fail_err.code(), crate::ErrorCode::DiscoveryUnavailable);
            assert!(fail_err.msg().contains("attempts=1"), "{fail_err}");
            assert_eq!(failure_callbacks.load(Ordering::Relaxed), 1);
            assert!(fail_client.lookups.load(Ordering::Relaxed) >= 1);
            assert!(
                elapsed < Duration::from_secs(2),
                "zero budget must break immediately after attempt 1 without sleeping 3 s backoff; elapsed={elapsed:?}"
            );

            // Subtest C: positive reconnect_max_duration clamps connect_timeout and exits cleanly
            // once its deadline expires.
            let tight_client = Arc::new(ScriptedDiscoveryClient::new(Vec::new()));
            let mut tight_qwp = QwpWsConfig::default().normalized_for_discovery().unwrap();
            tight_qwp.connect_timeout = ConfigSetting::new_specified(Some(Duration::from_secs(15)));
            tight_qwp.reconnect_max_duration =
                ConfigSetting::new_specified(Duration::from_millis(150));
            tight_qwp.reconnect_initial_backoff =
                ConfigSetting::new_specified(Duration::from_millis(10));
            tight_qwp.reconnect_max_backoff =
                ConfigSetting::new_specified(Duration::from_millis(20));

            let tight_abort = LookupAbortHandle::new();
            let tight_stop = AtomicBool::new(false);
            let mut tight_pending = QwpWsPendingConnect::new_managed(
                ManagedTransportContext {
                    client: tight_client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots,
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: tight_abort.clone(),
                    addr_offset: 0,
                },
                &tight_qwp,
                None,
                DurableAckTiers::LegacyReplicated,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(TrafficGate::default()),
                false,
                Vec::new(),
                0,
            );
            let tight_started = Instant::now();
            let tight_err =
                match tight_pending.connect_with_retry(&tight_stop, &tight_abort, &|_| {}) {
                    Ok(_) => panic!("expected expired positive deadline error"),
                    Err(err) => err,
                };
            let tight_elapsed = tight_started.elapsed();
            assert_eq!(tight_err.code(), crate::ErrorCode::DiscoveryUnavailable);
            assert!(tight_client.lookups.load(Ordering::Relaxed) >= 1);
            assert!(
                tight_elapsed < Duration::from_secs(3),
                "positive reconnect_max_duration must clamp 15 s connect_timeout; elapsed={tight_elapsed:?}"
            );
        }

        #[test]
        fn managed_write_round_budget_expiry_preserves_prior_managed_handshake_refused() {
            use crate::error::ManagedHandshakeRefusal;

            let refusal_err =
                |code: &str| {
                    crate::Error::new(
                        crate::ErrorCode::ManagedHandshakeRefused,
                        format!("refused: {code}"),
                    )
                    .with_managed_handshake_refusal(
                        ManagedHandshakeRefusal::new(true, Some(503), Some(code.to_owned()), None),
                    )
                };

            // Direct unit oracle for `select_managed_write_retryable_error`.
            let kept_disc = select_managed_write_retryable_error(
                Some(refusal_err("authority_unavailable")),
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "lookup timed out"),
                true,
            );
            assert_eq!(kept_disc.code(), crate::ErrorCode::ManagedHandshakeRefused);
            assert_eq!(
                kept_disc
                    .managed_handshake_refusal()
                    .and_then(|r| r.error_code()),
                Some("authority_unavailable")
            );

            let kept_timeout = select_managed_write_retryable_error(
                Some(refusal_err("authority_unavailable")),
                crate::Error::new(crate::ErrorCode::ConnectTimeout, "dial timed out"),
                true,
            );
            assert_eq!(
                kept_timeout.code(),
                crate::ErrorCode::ManagedHandshakeRefused
            );
            assert_eq!(
                kept_timeout
                    .managed_handshake_refusal()
                    .and_then(|r| r.error_code()),
                Some("authority_unavailable")
            );

            // When budget has not expired, keep the newer error.
            let mid_round_disc = select_managed_write_retryable_error(
                Some(refusal_err("authority_unavailable")),
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "boot_pending"),
                false,
            );
            assert_eq!(
                mid_round_disc.code(),
                crate::ErrorCode::DiscoveryUnavailable
            );

            let mid_round_timeout = select_managed_write_retryable_error(
                Some(refusal_err("authority_unavailable")),
                crate::Error::new(crate::ErrorCode::ConnectTimeout, "slow node"),
                false,
            );
            assert_eq!(mid_round_timeout.code(), crate::ErrorCode::ConnectTimeout);

            // A newer ManagedHandshakeRefused replaces an older one even at expiry.
            let newer_refusal = select_managed_write_retryable_error(
                Some(refusal_err("authority_unavailable")),
                refusal_err("revision_conflict"),
                true,
            );
            assert_eq!(
                newer_refusal
                    .managed_handshake_refusal()
                    .and_then(|r| r.error_code()),
                Some("revision_conflict")
            );

            // Generic or absent prior errors still surface an untagged expiry error.
            let generic_prior = select_managed_write_retryable_error(
                Some(crate::Error::new(crate::ErrorCode::SocketError, "reset")),
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "lookup timed out"),
                true,
            );
            assert_eq!(generic_prior.code(), crate::ErrorCode::DiscoveryUnavailable);

            // A budget-truncated retry lookup timeout preserves prior data-plane errors
            // at budget expiry, but still surfaces DiscoveryUnavailable mid-round or when
            // no prior data-plane error exists.
            let preserved_timeout = select_managed_write_retryable_error(
                Some(crate::Error::new(
                    crate::ErrorCode::ConnectTimeout,
                    "upgrade timed out",
                )),
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "lookup timed out")
                    .with_discovery_lookup_budget_timeout(),
                true,
            );
            assert_eq!(preserved_timeout.code(), crate::ErrorCode::ConnectTimeout);

            let mid_round_budget_timeout = select_managed_write_retryable_error(
                Some(crate::Error::new(
                    crate::ErrorCode::ConnectTimeout,
                    "upgrade timed out",
                )),
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "lookup timed out")
                    .with_discovery_lookup_budget_timeout(),
                false,
            );
            assert_eq!(
                mid_round_budget_timeout.code(),
                crate::ErrorCode::DiscoveryUnavailable
            );

            let absent_prior_budget_timeout = select_managed_write_retryable_error(
                None,
                crate::Error::new(crate::ErrorCode::DiscoveryUnavailable, "lookup timed out")
                    .with_discovery_lookup_budget_timeout(),
                true,
            );
            assert_eq!(
                absent_prior_budget_timeout.code(),
                crate::ErrorCode::DiscoveryUnavailable
            );

            let absent_prior = select_managed_write_retryable_error(
                None,
                crate::Error::new(crate::ErrorCode::ConnectTimeout, "dial timed out"),
                true,
            );
            assert_eq!(absent_prior.code(), crate::ErrorCode::ConnectTimeout);

            // End-to-end round paths:
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));
            let refuse_503 = "HTTP/1.1 503 Service Unavailable\r\n\
                              X-QuestDB-Error-Code: authority_unavailable\r\n\
                              Content-Length: 0\r\n\r\n"
                .to_owned();

            // Subtest A: Attempt 1 gets retryable ManagedHandshakeRefused; Attempt 2 expires
            // overall_deadline during lookup_fresh (DiscoveryUnavailable, rem == 0) -> preserves refusal.
            {
                let resp = refuse_503.clone();
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::RawResponse(resp.clone())
                });

                struct FirstActiveThenExpireClient {
                    snap: Arc<DiscoverySnapshot>,
                    lookups: AtomicUsize,
                    leave_remaining: Duration,
                }

                impl DiscoveryClient for FirstActiveThenExpireClient {
                    fn lookup_fresh(
                        &self,
                        timeout: Duration,
                        abort: &LookupAbortHandle,
                    ) -> DiscoveryOutcome {
                        let n = self.lookups.fetch_add(1, Ordering::AcqRel) + 1;
                        if n == 1 {
                            return DiscoveryOutcome::Ok(Arc::clone(&self.snap));
                        }
                        let sleep_for = if self.leave_remaining.is_zero() {
                            timeout.saturating_add(Duration::from_millis(5))
                        } else {
                            timeout.saturating_sub(self.leave_remaining)
                        };
                        if !sleep_for.is_zero() {
                            let _ =
                                abort.sleep_until(saturating_deadline(Instant::now(), sleep_for));
                        }
                        DiscoveryOutcome::Unavailable {
                            reason: ReasonCode::BootPending,
                            quorum_unavailable: false,
                            detail: "lookup budget expired".to_owned(),
                        }
                    }

                    fn watch(
                        &self,
                        _after_cursor: Option<Cursor>,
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

                let client = Arc::new(FirstActiveThenExpireClient {
                    snap: active_snapshot("127.0.0.1", port, 1, 1),
                    lookups: AtomicUsize::new(0),
                    leave_remaining: Duration::ZERO,
                });
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();
                let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
                let fencer = ManagedConnectFencer::new();
                let slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut offset = 0usize;

                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot,
                    &mut offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(2_000)),
                ) {
                    Ok(_) => panic!("expected round to fail at budget expiry"),
                    Err(err) => err,
                };
                server.stop_and_join();
                assert_eq!(client.lookups.load(Ordering::Acquire), 2);
                assert_eq!(err.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    err.managed_handshake_refusal().and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );

                // Subtest A2: Attempt 1 gets retryable ManagedHandshakeRefused; Attempt 2
                // returns DiscoveryUnavailable early with 0 < rem < QWP_WS_DISCOVERY_RETRY_MIN_BACKOFF
                // (matching CoordinatorDiscoveryClient::lookup_fresh early-break) -> preserves refusal
                // without sleeping out the remaining budget.
                let resp2 = refuse_503.clone();
                let (port2, server2) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::RawResponse(resp2.clone())
                });
                let client2 = Arc::new(FirstActiveThenExpireClient {
                    snap: active_snapshot("127.0.0.1", port2, 1, 1),
                    lookups: AtomicUsize::new(0),
                    leave_remaining: Duration::from_millis(25),
                });
                let client2_dyn: Arc<dyn DiscoveryClient> = client2.clone();
                let fencer2 = ManagedConnectFencer::new();
                let slot2 = Arc::new(Mutex::new(None));
                let mut offset2 = 0usize;

                let err2 = match connect_managed_write_round(
                    &client2_dyn,
                    &fencer2,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot2,
                    &mut offset2,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(2_000)),
                ) {
                    Ok(_) => panic!("expected round to fail when rem <= raw_sleep"),
                    Err(err) => err,
                };
                server2.stop_and_join();
                assert_eq!(client2.lookups.load(Ordering::Acquire), 2);
                assert_eq!(err2.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    err2.managed_handshake_refusal()
                        .and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );
            }

            // Subtest B: Attempt 1 gets retryable ManagedHandshakeRefused; Attempt 2 stalls
            // during HTTP upgrade until overall_deadline expires (ConnectTimeout) -> preserves refusal.
            {
                let resp = refuse_503;
                let release_stall = Arc::new(LookupAbortHandle::new());
                let release_srv = Arc::clone(&release_stall);
                let (port, server) = spawn_managed_tls_server(2, move |idx, _req| {
                    if idx == 0 {
                        ManagedTlsServerAction::RawResponse(resp.clone())
                    } else {
                        ManagedTlsServerAction::StallUntil(Arc::clone(&release_srv))
                    }
                });

                let client = Arc::new(ScriptedDiscoveryClient::new(vec![
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 1, 1)),
                    DiscoveryOutcome::Ok(active_snapshot("127.0.0.1", port, 2, 2)),
                ]));
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();
                let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
                let fencer = ManagedConnectFencer::new();
                let slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut offset = 0usize;

                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot,
                    &mut offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(2_000)),
                ) {
                    Ok(_) => panic!("expected round to fail at budget expiry"),
                    Err(err) => err,
                };
                release_stall.abort();
                server.stop_and_join();
                assert_eq!(client.lookups.load(Ordering::Relaxed), 2);
                assert_eq!(err.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    err.managed_handshake_refusal().and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );
            }

            // Subtest C: Absent a prior ManagedHandshakeRefused, stalling until overall_deadline
            // expiry still returns ConnectTimeout.
            {
                let release_stall = Arc::new(LookupAbortHandle::new());
                let release_srv = Arc::clone(&release_stall);
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::StallUntil(Arc::clone(&release_srv))
                });

                let client = Arc::new(ScriptedDiscoveryClient::new(vec![DiscoveryOutcome::Ok(
                    active_snapshot("127.0.0.1", port, 1, 1),
                )]));
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();
                let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
                let fencer = ManagedConnectFencer::new();
                let slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut offset = 0usize;

                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot,
                    &mut offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(1_000)),
                ) {
                    Ok(_) => panic!("expected ConnectTimeout on stalled single attempt"),
                    Err(err) => err,
                };
                release_stall.abort();
                server.stop_and_join();
                assert_eq!(err.code(), crate::ErrorCode::ConnectTimeout);
            }

            // Subtest D: Attempt 1 times out during data-plane HTTP upgrade (ConnectTimeout);
            // Attempt 2 runs out of overall_deadline mid-lookup (ReasonCode::RequestTimeout,
            // quorum_unavailable=false) -> must preserve ConnectTimeout instead of blaming
            // the healthy coordinator with DiscoveryUnavailable.
            {
                let release_stall = Arc::new(LookupAbortHandle::new());
                let release_srv = Arc::clone(&release_stall);
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::StallUntil(Arc::clone(&release_srv))
                });

                struct FirstActiveThenReasonClient {
                    snap: Arc<DiscoverySnapshot>,
                    lookups: AtomicUsize,
                    second_reason: ReasonCode,
                    second_quorum_unavailable: bool,
                }

                impl DiscoveryClient for FirstActiveThenReasonClient {
                    fn lookup_fresh(
                        &self,
                        timeout: Duration,
                        abort: &LookupAbortHandle,
                    ) -> DiscoveryOutcome {
                        let n = self.lookups.fetch_add(1, Ordering::AcqRel) + 1;
                        if n == 1 {
                            return DiscoveryOutcome::Ok(Arc::clone(&self.snap));
                        }
                        let _ = abort.sleep_until(saturating_deadline(
                            Instant::now(),
                            timeout.saturating_add(Duration::from_millis(5)),
                        ));
                        DiscoveryOutcome::Unavailable {
                            reason: self.second_reason,
                            quorum_unavailable: self.second_quorum_unavailable,
                            detail: "coordinator discovery lookup timed out".to_owned(),
                        }
                    }

                    fn watch(
                        &self,
                        _after_cursor: Option<Cursor>,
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

                let mut qwp_ws_short_auth =
                    QwpWsConfig::default().normalized_for_discovery().unwrap();
                qwp_ws_short_auth.auth_timeout =
                    ConfigSetting::new_specified(Duration::from_millis(80));

                let client = Arc::new(FirstActiveThenReasonClient {
                    snap: active_snapshot("127.0.0.1", port, 1, 1),
                    lookups: AtomicUsize::new(0),
                    second_reason: ReasonCode::RequestTimeout,
                    second_quorum_unavailable: false,
                });
                let client_dyn: Arc<dyn DiscoveryClient> = client.clone();
                let fencer = ManagedConnectFencer::new();
                let slot = Arc::new(Mutex::new(None));
                let root_abort = LookupAbortHandle::new();
                let mut offset = 0usize;

                let err = match connect_managed_write_round(
                    &client_dyn,
                    &fencer,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot,
                    &mut offset,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws_short_auth,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(400)),
                ) {
                    Ok(_) => panic!("expected round to fail at budget expiry"),
                    Err(err) => err,
                };
                release_stall.abort();
                server.stop_and_join();
                assert_eq!(client.lookups.load(Ordering::Acquire), 2);
                assert_eq!(
                    err.code(),
                    crate::ErrorCode::ConnectTimeout,
                    "budget-exhausted retry lookup timeout must preserve prior ConnectTimeout, got: {err}"
                );

                // Subtest E: Same setup, except Attempt 2 reports explicit coordinator
                // AuthorityUnavailable (quorum_unavailable=true) -> must still surface
                // DiscoveryUnavailable rather than masking real coordinator unavailability.
                let release_stall2 = Arc::new(LookupAbortHandle::new());
                let release_srv2 = Arc::clone(&release_stall2);
                let (port2, server2) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::StallUntil(Arc::clone(&release_srv2))
                });
                let client2 = Arc::new(FirstActiveThenReasonClient {
                    snap: active_snapshot("127.0.0.1", port2, 1, 1),
                    lookups: AtomicUsize::new(0),
                    second_reason: ReasonCode::AuthorityUnavailable,
                    second_quorum_unavailable: true,
                });
                let client2_dyn: Arc<dyn DiscoveryClient> = client2.clone();
                let fencer2 = ManagedConnectFencer::new();
                let slot2 = Arc::new(Mutex::new(None));
                let mut offset2 = 0usize;

                let err2 = match connect_managed_write_round(
                    &client2_dyn,
                    &fencer2,
                    &roots,
                    Duration::from_millis(1_000),
                    &slot2,
                    &mut offset2,
                    QwpWsConnectKind::Foreground,
                    &qwp_ws_short_auth,
                    None,
                    None,
                    None,
                    &root_abort,
                    Some(Duration::from_millis(400)),
                ) {
                    Ok(_) => panic!("expected round to fail at budget expiry"),
                    Err(err) => err,
                };
                release_stall2.abort();
                server2.stop_and_join();
                assert_eq!(client2.lookups.load(Ordering::Acquire), 2);
                assert_eq!(err2.code(), crate::ErrorCode::DiscoveryUnavailable);
            }
        }

        #[test]
        fn multi_round_managed_retry_loops_preserve_prior_managed_handshake_refused() {
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));
            let refuse_503 = "HTTP/1.1 503 Service Unavailable\r\n\
                              X-QuestDB-Error-Code: authority_unavailable\r\n\
                              Content-Length: 0\r\n\r\n"
                .to_owned();

            struct Round1RefuseRound2ExpireClient {
                snap: Arc<DiscoverySnapshot>,
                lookups: AtomicUsize,
            }

            impl DiscoveryClient for Round1RefuseRound2ExpireClient {
                fn lookup_fresh(
                    &self,
                    timeout: Duration,
                    abort: &LookupAbortHandle,
                ) -> DiscoveryOutcome {
                    let n = self.lookups.fetch_add(1, Ordering::AcqRel) + 1;
                    if n == 1 {
                        return DiscoveryOutcome::Ok(Arc::clone(&self.snap));
                    }
                    // Consume the trailing round's short budget so the round returns
                    // DiscoveryUnavailable at outer deadline expiry.
                    let _ = abort.sleep_until(saturating_deadline(
                        Instant::now(),
                        timeout.saturating_add(Duration::from_millis(5)),
                    ));
                    DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::BootPending,
                        quorum_unavailable: false,
                        detail: "trailing round lookup expired".to_owned(),
                    }
                }

                fn watch(
                    &self,
                    _after_cursor: Option<Cursor>,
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

            let make_cfg = |mode: QwpWsInitialConnectMode| {
                // Round 1 gets 1,250 ms (ample for a Debug TLS 1.3 handshake + 503 refusal,
                // then Lookup #2 consumes the rest of Round 1 -> returns ManagedHandshakeRefused).
                // After 50 ms outer backoff, Round 2 receives the remaining <= 1,200 ms
                // (< connect_timeout) as its full round budget and expires with
                // DiscoveryUnavailable at outer deadline exhaustion (preserving the refusal).
                let cfg = QwpWsConfig {
                    connect_timeout: ConfigSetting::Specified(Some(Duration::from_millis(1_250))),
                    initial_connect_retry: ConfigSetting::Specified(mode),
                    reconnect_max_duration: ConfigSetting::Specified(Duration::from_millis(2_500)),
                    reconnect_initial_backoff: ConfigSetting::Specified(Duration::from_millis(50)),
                    reconnect_max_backoff: ConfigSetting::Specified(Duration::from_millis(100)),
                    ..QwpWsConfig::default()
                };
                cfg.normalized_for_discovery().unwrap()
            };

            // 1. `connect_managed_initial` preserves Round 1's ManagedHandshakeRefused when a
            // short trailing round expires with DiscoveryUnavailable.
            {
                let resp = refuse_503.clone();
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::RawResponse(resp.clone())
                });
                let client = Arc::new(Round1RefuseRound2ExpireClient {
                    snap: active_snapshot("127.0.0.1", port, 1, 1),
                    lookups: AtomicUsize::new(0),
                });
                let qwp_ws = make_cfg(QwpWsInitialConnectMode::Sync);
                let root_abort = LookupAbortHandle::new();
                let mut managed = ManagedTransportContext {
                    client: client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots: Arc::clone(&roots),
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: root_abort.clone(),
                    addr_offset: 0,
                };
                let err = match connect_managed_initial(
                    &mut managed,
                    &qwp_ws,
                    None,
                    None,
                    &root_abort,
                    None,
                ) {
                    Ok(_) => panic!("expected connect_managed_initial to exhaust retry budget"),
                    Err(err) => err,
                };
                server.stop_and_join();
                assert!(
                    client.lookups.load(Ordering::Acquire) >= 3,
                    "expected >= 3 lookups across Round 1 and Round 2"
                );
                assert_eq!(err.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    err.managed_handshake_refusal().and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );
            }

            // 2. `QwpWsPendingConnect::connect_with_retry` preserves Round 1's
            // ManagedHandshakeRefused in both the returned error and `on_failure`.
            {
                let resp = refuse_503;
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::RawResponse(resp.clone())
                });
                let client = Arc::new(Round1RefuseRound2ExpireClient {
                    snap: active_snapshot("127.0.0.1", port, 1, 1),
                    lookups: AtomicUsize::new(0),
                });
                let qwp_ws = make_cfg(QwpWsInitialConnectMode::Async);
                let root_abort = LookupAbortHandle::new();
                let managed = ManagedTransportContext {
                    client: client.clone(),
                    fencer: ManagedConnectFencer::new(),
                    roots: Arc::clone(&roots),
                    attach_delay: Duration::from_millis(1_000),
                    attempt_abort_slot: Arc::new(Mutex::new(None)),
                    root_abort: root_abort.clone(),
                    addr_offset: 0,
                };
                let mut pending = QwpWsPendingConnect::new_managed(
                    managed,
                    &qwp_ws,
                    None,
                    *qwp_ws.request_durable_ack,
                    Arc::new(AtomicUsize::new(0)),
                    Arc::new(TrafficGate::default()),
                    false,
                    Vec::new(),
                    0,
                );
                let stop = AtomicBool::new(false);
                let last_reported = Mutex::new(None::<crate::Error>);
                let err = match pending.connect_with_retry(&stop, &root_abort, &|e| {
                    *last_reported.lock().unwrap() = Some(e.clone());
                }) {
                    Ok(_) => panic!("expected connect_with_retry to exhaust retry budget"),
                    Err(err) => err,
                };
                server.stop_and_join();
                assert!(
                    client.lookups.load(Ordering::Acquire) >= 3,
                    "expected >= 3 lookups across Round 1 and Round 2"
                );
                assert_eq!(err.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    err.managed_handshake_refusal().and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );
                let reported = last_reported
                    .into_inner()
                    .unwrap()
                    .expect("on_failure must be called");
                assert_eq!(reported.code(), crate::ErrorCode::ManagedHandshakeRefused);
                assert_eq!(
                    reported
                        .managed_handshake_refusal()
                        .and_then(|r| r.error_code()),
                    Some("authority_unavailable")
                );
            }
        }

        #[test]
        fn pooled_lookup_withdrawal_after_101_fences_first_qwp_byte_deterministically() {
            use crate::discovery::hub::SharedDiscoveryHub;

            let post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));
            let post_101_bytes_s = Arc::clone(&post_101_bytes);
            let (port, server) =
                spawn_managed_tls_server(1, move |_idx, _req| ManagedTlsServerAction::Accept101 {
                    post_101_bytes: Arc::clone(&post_101_bytes_s),
                });

            let snap1 = active_snapshot("127.0.0.1", port, 1, 1);
            let snap2_no_active = Arc::new(DiscoverySnapshot {
                cursor: test_cursor(2),
                primary: PrimaryProjection::NoActive {
                    reason: ReasonCode::CatchupPending,
                },
                servers: Vec::new(),
            });
            let snap3_refused = Arc::new(DiscoverySnapshot {
                cursor: test_cursor(3),
                primary: PrimaryProjection::BindingRefused {
                    reason: ReasonCode::IdentityConflict,
                },
                servers: Vec::new(),
            });

            let raw_client = Arc::new(ScriptedDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap1),
                DiscoveryOutcome::Ok(snap2_no_active),
                DiscoveryOutcome::Ok(snap3_refused),
            ]));
            let temp = TempDir::new().unwrap();
            let ca_path = temp.path().join("ca.pem");
            fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
            let roots = test_roots_with_ca(Some(ca_path));
            let hub = SharedDiscoveryHub::new(
                raw_client as Arc<dyn DiscoveryClient>,
                Arc::clone(&roots),
                Duration::from_secs(30),
            )
            .expect("hub");
            let shared = hub.shared_client();

            // Strictly AFTER HTTP 101 is accepted and validated, simulate a concurrent
            // pooled lookup committing index 2 (NoActive) into `hub.latest` while the
            // watch stream is silent.
            let hook_ran = Arc::new(AtomicBool::new(false));
            let hook_ran_cb = Arc::clone(&hook_ran);
            let shared_hook = Arc::clone(&shared);
            let _hook_guard = BeforePost101CommitHookGuard::new(Box::new(move || {
                hook_ran_cb.store(true, Ordering::Release);
                let abort = LookupAbortHandle::new();
                let outcome = shared_hook.lookup_fresh(Duration::from_secs(2), &abort);
                assert!(matches!(outcome, DiscoveryOutcome::Ok(_)));
            }));

            let qwp_ws = QwpWsConfig::default().normalized_for_discovery().unwrap();
            let fencer = ManagedConnectFencer::new();
            let attempt_abort_slot = Arc::new(Mutex::new(None));
            let root_abort = LookupAbortHandle::new();
            let mut addr_offset = 0usize;

            let err = match connect_managed_write_round(
                &shared,
                &fencer,
                &roots,
                Duration::ZERO,
                &attempt_abort_slot,
                &mut addr_offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort,
                Some(Duration::from_secs(5)),
            ) {
                Ok(_) => panic!("withdrawn primary must be fenced before first QWP byte"),
                Err(err) => err,
            };

            server.stop_and_join();
            hub.close(Duration::from_millis(100));

            assert!(hook_ran.load(Ordering::Acquire), "post-101 hook must fire");
            assert_eq!(
                err.code(),
                crate::ErrorCode::DiscoveryRefused,
                "attempt 1 fenced by NoActive (idx 2), attempt 2 fails fast on idx 3: {err}"
            );
            assert_eq!(
                post_101_bytes.load(Ordering::Acquire),
                0,
                "withdrawn primary must receive 0 QWP bytes after HTTP 101"
            );
        }

        #[test]
        fn close_drain_timeout_and_zero_timeout_keep_runner_alive_for_later_wait() {
            use std::sync::Condvar;

            for close_timeout in [Duration::from_millis(20), Duration::ZERO] {
                let gate = Arc::new((Mutex::new(false), Condvar::new()));
                let entered = Arc::new((Mutex::new(false), Condvar::new()));

                struct GatedClient {
                    gate: Arc<(Mutex<bool>, Condvar)>,
                    entered: Arc<(Mutex<bool>, Condvar)>,
                    snap: Arc<DiscoverySnapshot>,
                }
                impl DiscoveryClient for GatedClient {
                    fn lookup_fresh(
                        &self,
                        timeout: Duration,
                        abort: &LookupAbortHandle,
                    ) -> DiscoveryOutcome {
                        {
                            let mut e = self.entered.0.lock().unwrap();
                            *e = true;
                            self.entered.1.notify_all();
                        }
                        let deadline = Instant::now() + timeout;
                        let mut g = self.gate.0.lock().unwrap();
                        while !*g && !abort.is_aborted() {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                return DiscoveryOutcome::Unavailable {
                                    reason: ReasonCode::RequestTimeout,
                                    quorum_unavailable: false,
                                    detail: "gated lookup timeout".to_owned(),
                                };
                            }
                            let (next, _) = self
                                .gate
                                .1
                                .wait_timeout(g, rem.min(Duration::from_millis(20)))
                                .unwrap();
                            g = next;
                        }
                        if abort.is_aborted() {
                            return DiscoveryOutcome::Cancelled(crate::Error::new(
                                crate::ErrorCode::Cancelled,
                                "cancelled",
                            ));
                        }
                        DiscoveryOutcome::Ok(Arc::clone(&self.snap))
                    }
                    fn watch(
                        &self,
                        _: Option<Cursor>,
                        _: Duration,
                        _: Arc<dyn WatchListener>,
                        parent_stop: Option<LookupAbortHandle>,
                    ) -> crate::Result<WatchHandle> {
                        Ok(WatchHandle::from_parts(
                            parent_stop
                                .as_ref()
                                .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child),
                            None,
                        ))
                    }
                    fn pinned_scope(&self) -> ObservedScopePins {
                        ObservedScopePins::default()
                    }
                    fn close(&self) {}
                }

                // Server accepts 101, reads 1 QWP binary frame, and sends 0x00 OK + 0x02 DurableAck.
                let (port, server) = spawn_managed_tls_server(1, move |_idx, _req| {
                    ManagedTlsServerAction::Accept101AndAckOneFrame
                });

                let client = Arc::new(GatedClient {
                    gate: Arc::clone(&gate),
                    entered: Arc::clone(&entered),
                    snap: active_snapshot("127.0.0.1", port, 1, 1),
                });
                let temp = TempDir::new().unwrap();
                let ca_path = temp.path().join("ca.pem");
                fs::write(&ca_path, tls_fixture_bytes("server_rootCA.pem")).unwrap();
                let roots = test_roots_with_ca(Some(ca_path));
                let qwp_ws = QwpWsConfig {
                    initial_connect_retry: ConfigSetting::new_specified(
                        QwpWsInitialConnectMode::Async,
                    ),
                    close_flush_timeout: ConfigSetting::new_specified(close_timeout),
                    ..Default::default()
                }
                .normalized_for_discovery()
                .unwrap();
                let inputs = ManagedQwpWsInputs {
                    client: client as Arc<dyn DiscoveryClient>,
                    roots,
                    attach_delay: Duration::from_millis(1_000),
                };
                let mut state =
                    connect_managed_qwp_ws_background_state(inputs, &qwp_ws, None, None, None)
                        .expect("start async background sender");

                // Publish a frame before the server is reachable.
                let fsn =
                    publish_qwp_ws_payload_background(&mut state, b"QWP1pending", 65_536).unwrap();
                assert_eq!(fsn, 0);

                // Wait until the runner has entered its lookup.
                {
                    let mut e = entered.0.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while !*e {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        assert!(!rem.is_zero(), "runner did not enter lookup");
                        let (next, _) = entered.1.wait_timeout(e, rem).unwrap();
                        e = next;
                    }
                }

                // close_drain times out (for 20 ms) or skips wait (for 0 ms),
                // but MUST keep the runner active so delivery can still complete.
                let drain_res = qwp_ws_close_drain_background(&mut state);
                if close_timeout.is_zero() {
                    assert!(drain_res.is_ok(), "zero timeout skips wait: {drain_res:?}");
                } else {
                    assert!(
                        drain_res.is_err(),
                        "finite timeout must fail while lookup is blocked"
                    );
                }

                // Release lookup gate: runner must still connect and confirm fsn 0.
                {
                    let mut g = gate.0.lock().unwrap();
                    *g = true;
                    gate.1.notify_all();
                }

                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while qwp_ws_acked_fsn_background(&state).unwrap() != Some(0) {
                    assert!(
                        Instant::now() < wait_deadline,
                        "runner stopped after close_drain({close_timeout:?}); fsn 0 never confirmed"
                    );
                    let progress_gen = qwp_ws_progress_generation_background(&state);
                    qwp_ws_wait_for_progress_background(&state, progress_gen, Some(wait_deadline));
                }

                drop(state);
                server.stop_and_join();
            }
        }

        #[test]
        fn managed_foreground_credential_acquisition_honors_abort_and_deadline() {
            use std::sync::Condvar;

            struct BlockingGuard {
                gate: Arc<(Mutex<bool>, Condvar)>,
            }
            impl Drop for BlockingGuard {
                fn drop(&mut self) {
                    let mut g = self.gate.0.lock().unwrap();
                    *g = true;
                    self.gate.1.notify_all();
                }
            }

            let gate = Arc::new((Mutex::new(false), Condvar::new()));
            let _release_on_drop = BlockingGuard {
                gate: Arc::clone(&gate),
            };
            let entered = Arc::new((Mutex::new(false), Condvar::new()));

            let gate_p = Arc::clone(&gate);
            let entered_p = Arc::clone(&entered);
            let provider = crate::token_provider::TokenProvider::new(move || {
                {
                    let mut e = entered_p.0.lock().unwrap();
                    *e = true;
                    entered_p.1.notify_all();
                }
                let mut g = gate_p.0.lock().unwrap();
                while !*g {
                    g = gate_p.1.wait(g).unwrap();
                }
                Ok::<_, crate::Error>("NEVER_REACHED".to_owned())
            });

            let qwp_ws = QwpWsConfig {
                token_provider: Some(provider),
                connect_timeout: ConfigSetting::new_specified(Some(Duration::from_secs(10))),
                ..Default::default()
            }
            .normalized_for_discovery()
            .unwrap();

            let client: Arc<dyn DiscoveryClient> = Arc::new(ScriptedDiscoveryClient::new(vec![]));
            let roots = test_roots();

            // 1. Pooled direct foreground connect (traffic_gate = None) wakes promptly on root_abort.
            let root_abort = LookupAbortHandle::new();
            let abort_trigger = root_abort.clone();
            let entered_w = Arc::clone(&entered);
            let aborter = thread::spawn(move || {
                let mut e = entered_w.0.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                while !*e {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "blocking token provider never entered");
                    let (next, _) = entered_w.1.wait_timeout(e, rem).unwrap();
                    e = next;
                }
                abort_trigger.abort();
            });

            let fencer = ManagedConnectFencer::new();
            let slot = Arc::new(Mutex::new(None));
            let mut offset = 0usize;
            let err = match connect_managed_write_round(
                &client,
                &fencer,
                &roots,
                Duration::from_secs(1),
                &slot,
                &mut offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort,
                None,
            ) {
                Ok(_) => panic!("aborted blocking provider must fail"),
                Err(err) => err,
            };
            aborter.join().unwrap();
            assert_eq!(err.code(), crate::ErrorCode::Cancelled, "{err}");

            // 2. Short outer budget bounds blocking provider acquisition with ConnectTimeout.
            let root_abort2 = LookupAbortHandle::new();
            let fencer2 = ManagedConnectFencer::new();
            let slot2 = Arc::new(Mutex::new(None));
            let t0 = Instant::now();
            let err2 = match connect_managed_write_round(
                &client,
                &fencer2,
                &roots,
                Duration::from_secs(1),
                &slot2,
                &mut offset,
                QwpWsConnectKind::Foreground,
                &qwp_ws,
                None,
                None,
                None,
                &root_abort2,
                Some(Duration::from_millis(30)),
            ) {
                Ok(_) => panic!("expired budget during blocking provider must fail"),
                Err(err) => err,
            };
            assert_eq!(err2.code(), crate::ErrorCode::ConnectTimeout, "{err2}");
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "blocking provider overrun outer budget: {:?}",
                t0.elapsed()
            );
        }
    }
}
