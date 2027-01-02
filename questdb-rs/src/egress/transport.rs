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

//! Sync WebSocket transport for the QWP egress endpoint.
//!
//! Supports both `ws://` and `wss://` via a small custom `Stream` enum
//! (plain TCP / rustls-wrapped TCP). The transport handles the HTTP
//! upgrade (with negotiation headers and any Authorization), then
//! exposes frame-level read/write that maps each QWP frame to one
//! WebSocket binary message.
//!
//! TLS is wired through `rustls::StreamOwned` directly with a
//! `rustls::ClientConfig` built from the egress connect-string knobs
//! (`tls_ca`, `tls_roots`, `tls_verify`) — see `egress/tls.rs`.
//!
//! The previous tungstenite-based implementation has been removed in
//! favour of a purpose-built RFC 6455 client in [`crate::egress::ws`].
//! Motivation: tungstenite's general-purpose defaults (128 KiB recv
//! buffer with eager `BytesMut::resize` zero-fill before every syscall,
//! full opcode-dispatch state machine, control-frame handling on every
//! read) were measurably costly on the streaming hot path — see the PR
//! 140 perf write-up.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::discovery::dns::dial_qwp_origin;
use crate::discovery::os_wait::{AbortableTcpStream, is_abort_io_error};
use crate::discovery::tls::{TlsPeerName, TlsRootsReloader};
use crate::discovery::{
    DialTarget, LookupAbortHandle, ParsedQwpOrigin, validate_outbound_http_header,
    validate_outbound_http_host, validate_outbound_http_path,
};
use crate::egress::config::{DEFAULT_PATH, ReaderConfig};
use crate::egress::server_event::UpgradeReject;
use crate::egress::tls::{build_client_config, create_discovery_tls_connection};
use crate::egress::wire::MsgKind;
use crate::egress::wire::header::{FrameHeader, HEADER_LEN};
use crate::egress::wire::roles;
use crate::egress::ws::client::{Stream, WsClient, WsReadError, validated_frame_lens};
use crate::error::{Error, ErrorCode, Result, fmt};
use crate::ws::crypto::{b64_encode, compute_accept};
use crate::ws::frame::{
    FrameError as WsFrameError, FrameHeader as WsFrameHeader, Opcode as WsOpcode,
    encode_client_frame,
};
use crate::ws::handshake::{self, HandshakeError as WsHandshakeError, Headers, HttpReject};
use crate::ws::mask::MaskKeySource;
use crate::ws::nosigpipe::NoSigpipeTcp;

/// Per-write upper bound applied to the underlying `TcpStream` after a
/// successful handshake. Caps any single `write()` syscall — including
/// the WS Close frame written from `Drop` / `close_in_place` — so a
/// stuck-but-not-RST'd peer can't hang the calling thread indefinitely.
/// Generous enough that realistic large-payload writes (multi-MB binds)
/// are not affected, tight enough that failover teardown stays
/// responsive.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Shorter timeout applied right before the WS Close write on
/// teardown. The connection is being released regardless; a graceful
/// close-frame ACK is best-effort, so prioritise fast FD release over
/// peer-friendliness.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_millis(200);

/// Per-batch wire-size ceiling we accept on the read side.
///
/// Spec §16 lists `Max RESULT_BATCH wire size: 16 MiB`. We pad a 4× margin
/// (matching the `MAX_ZSTD_DECOMPRESSED` cap in `decoder.rs`) so legitimate
/// frames near the spec ceiling never trip the guard, while a malformed or
/// hostile server can't get the client to allocate gigabytes from a single
/// `header.payload_length` value (which is itself a u32 — i.e. up to 4 GiB
/// of raw wire bytes if left unbounded). Applied at two layers:
/// - [`WsClient`]'s frame-length guard, so the parser refuses to keep
///   reading into the buffer past the cap before any QWP parsing runs.
/// - An explicit `header.payload_length` check in [`WsTransport::read_frame`],
///   pinning the cap independently of the framing layer so a future
///   `WsClient` default change can't silently raise our ceiling.
const MAX_BATCH_WIRE_BYTES: usize = 64 * 1024 * 1024;

/// Header key the server uses to advertise the negotiated QWP version.
const HDR_VERSION: &str = "x-qwp-version";

/// Header key carrying the server-selected payload encoding (per spec §3:
/// `raw` / `identity` / `zstd[;level=N]`). Validated at handshake time so
/// a missing-feature failure surfaces here, not on the first batch.
const HDR_CONTENT_ENCODING: &str = "x-qwp-content-encoding";

/// Header key carrying the server's cluster role on a `421` upgrade
/// reject (failover.md §5). The value SHOULD be one of
/// `STANDALONE` / `PRIMARY` / `REPLICA` / `PRIMARY_CATCHUP`; the client
/// matches `PRIMARY_CATCHUP` case-insensitively and treats every other
/// non-empty value as topological.
const HDR_ROLE: &str = "x-questdb-role";

/// Optional header on a `421` upgrade reject identifying the server's
/// zone. Compared case-insensitively against the client's `zone=`
/// connect-string knob. Absent (or empty after trimming) leaves the
/// host's zone tier as `Unknown`.
const HDR_ZONE: &str = "x-questdb-zone";

/// Sync WebSocket transport bound to a single QWP read connection.
pub struct WsTransport {
    socket: WsClient,
    server_version: u8,
}

pub(crate) trait UpgradeHeaderValue {
    fn as_header_str(&self) -> &str;
}

impl UpgradeHeaderValue for String {
    fn as_header_str(&self) -> &str {
        self.as_str()
    }
}

impl UpgradeHeaderValue for zeroize::Zeroizing<String> {
    fn as_header_str(&self) -> &str {
        self.as_str()
    }
}

impl WsTransport {
    /// Connect to a specific endpoint in `config.addrs` by index using headers
    /// resolved once for the surrounding endpoint walk.
    pub(crate) fn connect_to<V: UpgradeHeaderValue>(
        config: &ReaderConfig,
        addr_idx: usize,
        extra_headers: &[(&'static str, V)],
    ) -> Result<Self> {
        if addr_idx >= config.addrs.len() {
            return Err(fmt!(
                ConfigError,
                "addr index {} out of range ({} endpoints)",
                addr_idx,
                config.addrs.len()
            ));
        }
        let endpoint = &config.addrs[addr_idx];

        // Resolve & TCP-connect ourselves so a name-resolution failure
        // surfaces as `CouldNotResolveAddr` (distinct from a connect-time
        // `SocketError`). `TcpStream::connect((host, port))` collapses
        // both into a single `io::Error` whose `kind()` is `Other` —
        // losing the user-actionable distinction.
        // Try every resolved address before declaring the endpoint
        // dead — Happy-Eyeballs-style. A dual-stack host with broken
        // IPv6 routing would otherwise fail every dial even though
        // IPv4 is reachable.
        let resolved: Vec<_> = (endpoint.host.as_str(), endpoint.port)
            .to_socket_addrs()
            .map_err(|e| fmt!(CouldNotResolveAddr, "could not resolve {}: {}", endpoint, e))?
            .collect();
        if resolved.is_empty() {
            return Err(fmt!(
                CouldNotResolveAddr,
                "name resolution returned no addresses for {}",
                endpoint
            ));
        }
        let tcp = {
            let mut last_err: Option<std::io::Error> = None;
            let mut connected: Option<TcpStream> = None;
            for addr in &resolved {
                // `connect_timeout = 0` keeps the OS-default blocking dial;
                // `> 0` uses the native non-blocking connect + poll +
                // SO_ERROR check that `connect_timeout` implements per
                // platform, bounded per resolved address.
                let res = match config.connect_timeout_ms {
                    0 => TcpStream::connect(addr),
                    ms => TcpStream::connect_timeout(addr, Duration::from_millis(ms)),
                };
                match res {
                    Ok(s) => {
                        connected = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            match connected {
                Some(s) => s,
                None => {
                    let e = last_err.expect("non-empty addrs but no last_err");
                    let msg = format!(
                        "could not connect to {} (tried {} address(es)): {}",
                        endpoint,
                        resolved.len(),
                        e
                    );
                    // A dial that burned its `connect_timeout` budget
                    // surfaces as a distinct, failover-eligible
                    // `ConnectTimeout` so callers can tell a timed-out dial
                    // apart from refused / reset.
                    return Err(if e.kind() == std::io::ErrorKind::TimedOut {
                        fmt!(ConnectTimeout, "{}", msg)
                    } else {
                        fmt!(SocketError, "{}", msg)
                    });
                }
            }
        };

        // Wrap in `NoSigpipeTcp` immediately so every subsequent write
        // (including teardown `CANCEL`/`Close` from `Cursor::Drop`) is
        // SIGPIPE-safe — see `ws::nosigpipe`. On macOS/BSD this also
        // performs the single `SO_NOSIGPIPE` setsockopt before the
        // socket reaches the rustls handshake path.
        let tcp = NoSigpipeTcp::new(tcp).map_err(|e| {
            fmt!(
                SocketError,
                "could not configure SO_NOSIGPIPE on {}: {}",
                endpoint,
                e
            )
        })?;

        // Bound the upgrade-response read with `auth_timeout_ms` per
        // failover.md §1.1. Catches the "TCP accepts but server never
        // replies" blackhole that the OS connect timeout misses — a
        // stuck peer would otherwise hang the calling thread for the
        // process default (often minutes). The timeout applies to the
        // handshake read; it is cleared post-upgrade so subsequent
        // batch reads run without artificial deadlines.
        //
        // Failures here are swallowed (best-effort): if the platform's
        // socket layer rejects the timeout (vanishingly rare on the
        // supported targets), the upgrade still proceeds with the OS
        // default. Surfacing the SetTimeout error as a connect failure
        // would be more obstructive than helpful.
        let _ = tcp
            .tcp()
            .set_read_timeout(Some(Duration::from_millis(config.auth_timeout_ms)));

        // Build the framed stream: plain TCP or rustls-over-TCP. The
        // rustls handshake runs lazily on the first read/write — i.e.
        // it happens transparently during the WS upgrade write below.
        let mut stream = build_stream(&tcp, endpoint.host.as_str(), config)?;

        // Run the WebSocket upgrade. The handshake module owns request
        // construction, response parsing, and Sec-WebSocket-Accept
        // validation.
        let host_header = endpoint.to_string();
        let path = config.path.clone();
        let borrowed_headers: Vec<(&str, &str)> = extra_headers
            .iter()
            .map(|(name, value)| (*name, value.as_header_str()))
            .collect();
        let handshake_result =
            handshake::upgrade_borrowed(&mut stream, &host_header, &path, &borrowed_headers);

        let handshake = match handshake_result {
            Ok(h) => h,
            Err(e) => return Err(map_handshake_error(e)),
        };

        finish_connected_transport(stream, &handshake.headers, handshake.leftover, config)
    }

    /// Connect to a coordinator-discovered QuestDB server over TLS using
    /// [`dial_qwp_origin`], [`AbortableTcpStream`], an explicit [`TlsPeerName`]
    /// SAN override, and a pool-shared or standalone [`TlsRootsReloader`].
    ///
    /// Uses the server's non-root path verbatim and normalizes empty or bare-root
    /// `"/"` paths to [`DEFAULT_PATH`] (`/read/v1`).
    #[cfg(test)]
    #[allow(
        clippy::too_many_arguments,
        reason = "test convenience wrapper forwarding discovered-endpoint parameters directly"
    )]
    pub(crate) fn connect_discovered<V: UpgradeHeaderValue>(
        config: &ReaderConfig,
        origin: &ParsedQwpOrigin,
        tls_identity: &TlsPeerName,
        roots_reloader: &TlsRootsReloader,
        addr_offset: &mut usize,
        extra_headers: &[(&'static str, V)],
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> Result<Self> {
        let req = DiscoveredConnectRequest {
            config,
            origin,
            tls_identity,
            roots_reloader,
            extra_headers,
        };
        let (tls_stream, handshake) =
            connect_discovered_upgraded(req, addr_offset, deadline, abort)?;

        let blocking_tcp = tls_stream.tcp.into_blocking()?;
        let stream = Stream::Tls(Box::new(rustls::StreamOwned::new(
            tls_stream.tls,
            blocking_tcp,
        )));

        finish_connected_transport(stream, &handshake.headers, handshake.leftover, config)
    }

    /// Connect to a coordinator-discovered QuestDB server and, when the
    /// negotiated QWP version is `>= 1`, read the initial `SERVER_INFO` frame
    /// while the stream is still abortable and bounded by one absolute deadline
    /// `min(server_info_timeout_ms, min(candidate_deadline, walk_deadline))`.
    ///
    /// Keeps `abort` registration active and checks the absolute deadline across
    /// every WebSocket control frame (Ping/Pong) and partial read so a slow or
    /// chattering server cannot starve later candidates or outlive hub shutdown /
    /// Raft-fork cancellation. Converts the socket to blocking mode only after
    /// the initial frame is read.
    pub(crate) fn connect_discovered_with_initial_frame<V: UpgradeHeaderValue>(
        req: DiscoveredConnectRequest<'_, V>,
        addr_offset: &mut usize,
        candidate_deadline: Instant,
        walk_deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> Result<(Self, Option<(FrameHeader, Bytes)>)> {
        let config = req.config;
        let effective_deadline = candidate_deadline.min(walk_deadline);
        let (mut tls_stream, handshake) =
            connect_discovered_upgraded(req, addr_offset, effective_deadline, abort)?;

        let server_version = validate_negotiated_headers(&handshake.headers, config)?;
        let mut mask_keys = MaskKeySource::new().map_err(|e| fmt!(ConfigError, "{}", e.0))?;
        let mut recv = BytesMut::with_capacity(handshake.leftover.len().max(4096));
        recv.extend_from_slice(&handshake.leftover);

        let initial_frame = if server_version >= 1 {
            if abort.is_aborted() {
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "discovered reader SERVER_INFO read cancelled",
                ));
            }
            let now = Instant::now();
            let rem = effective_deadline.saturating_duration_since(now);
            if rem.is_zero() {
                return Err(Error::new(
                    ErrorCode::ConnectTimeout,
                    "connect candidate deadline exceeded before SERVER_INFO",
                ));
            }
            let si_budget = Duration::from_millis(config.server_info_timeout_ms).min(rem);
            let si_deadline = now
                .checked_add(si_budget)
                .map_or(effective_deadline, |d| d.min(effective_deadline));
            tls_stream.tcp.set_phase_deadline(si_deadline);

            let raw_frame = read_initial_binary_frame_abortable(
                &mut tls_stream,
                &mut recv,
                &mut mask_keys,
                MAX_BATCH_WIRE_BYTES,
                si_deadline,
                abort,
            )?;
            Some(parse_qwp_frame_bytes(raw_frame, server_version)?)
        } else {
            None
        };

        let blocking_tcp = tls_stream.tcp.into_blocking()?;
        let mut stream = Stream::Tls(Box::new(rustls::StreamOwned::new(
            tls_stream.tls,
            blocking_tcp,
        )));
        set_tcp_write_timeout(stream.tcp_mut(), Some(WRITE_TIMEOUT));
        set_tcp_read_timeout(stream.tcp_mut(), None);
        let socket = WsClient::new(stream, recv.to_vec(), mask_keys, MAX_BATCH_WIRE_BYTES);
        Ok((
            WsTransport {
                socket,
                server_version,
            },
            initial_frame,
        ))
    }

    /// Negotiated QWP version. The frame header `version` byte must equal
    /// this on every send and receive (server closes the WS otherwise).
    pub fn server_version(&self) -> u8 {
        self.server_version
    }

    /// Write a client-to-server message as a single WebSocket binary
    /// message. Per QWP, client frames are bare payloads — only
    /// server-to-client frames carry the 12-byte `QWP1` header.
    ///
    /// Takes `Bytes` by value so the caller can hand off a refcounted
    /// buffer with no internal copy. The current `WsClient::write_binary_frame`
    /// takes `&[u8]` so we deref the `Bytes` (zero-copy reference into the
    /// underlying buffer).
    pub fn write_message(&mut self, payload: Bytes) -> Result<()> {
        self.socket
            .write_binary_frame(&payload)
            .map_err(|e| map_io_error(e, ErrorCode::SocketError))
    }

    /// Read the next QWP frame (header + payload). Pings/pongs are
    /// handled transparently; a `Close` from the server surfaces as a
    /// `SocketError`.
    pub fn read_frame(&mut self) -> Result<(FrameHeader, Bytes)> {
        let bytes = match self.socket.read_binary_frame() {
            Ok(b) => b,
            Err(e) => return Err(map_ws_read_error(e)),
        };

        parse_qwp_frame_bytes(bytes, self.server_version)
    }

    /// Apply (or clear) a TCP read timeout on the underlying stream.
    ///
    /// `Some(t)` causes the next blocking read that goes longer than `t`
    /// to surface as an `Io` error (`SocketError`); `None` reverts to
    /// the default (no timeout). Used by `Cursor::cancel()` to bound
    /// the post-CANCEL drain so a stuck-but-not-RST'd peer cannot hang
    /// the cancel forever.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        set_tcp_read_timeout(self.socket.stream_mut().tcp_mut(), timeout);
    }

    /// Apply (or clear) a TCP write timeout on the underlying stream.
    ///
    /// `Some(t)` caps any subsequent blocking `write()` syscall at `t`,
    /// surfacing as a transport error if exceeded; `None` reverts to no
    /// timeout. Used by `Cursor::cancel()` to tighten the post-CANCEL
    /// credit-nudge write so a stuck peer cannot inflate the worst-case
    /// cancel latency by an extra `WRITE_TIMEOUT`.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        set_tcp_write_timeout(self.socket.stream_mut().tcp_mut(), timeout);
    }

    /// Best-effort in-place close. Initiates the WS closing handshake
    /// without consuming `self` so callers borrowing `&mut WsTransport`
    /// (e.g. `Cursor::Drop`) can release the connection.
    ///
    /// Tightens the write timeout to `CLOSE_TIMEOUT` for the WS Close
    /// write, then issues a TCP `Shutdown::Both` so the FD is released
    /// regardless of peer state. Subsequent reads/writes on this
    /// transport will fail at the WS layer. Bounded teardown: critical
    /// on the failover path, where a stuck peer would otherwise stall
    /// the calling thread before the backoff sleep had a chance to
    /// start.
    pub fn close_in_place(&mut self) {
        teardown_inplace(&mut self.socket);
    }

    /// Best-effort CANCEL frame, tightly bounded for use from Drop.
    ///
    /// Tightens the write timeout to `CLOSE_TIMEOUT` first so an
    /// unresponsive peer can't hold the dropping thread for the full
    /// `WRITE_TIMEOUT` (60 s). All errors are swallowed: this runs
    /// after the user has already abandoned the cursor, so reporting a
    /// failure has nowhere to go. The caller must follow up with
    /// `close_in_place` (or rely on `WsTransport::Drop`) to actually
    /// tear the socket down — this method only sends the frame.
    pub fn try_write_cancel(&mut self, request_id: i64) {
        set_tcp_write_timeout(self.socket.stream_mut().tcp_mut(), Some(CLOSE_TIMEOUT));
        let mut payload = Vec::with_capacity(9);
        payload.push(MsgKind::Cancel.as_u8());
        payload.extend_from_slice(&request_id.to_le_bytes());
        let _ = self.socket.write_binary_frame(&payload);
    }
}

impl Drop for WsTransport {
    fn drop(&mut self) {
        // Fire-and-forget close per the project policy. Bounded by
        // `CLOSE_TIMEOUT` plus the unconditional `Shutdown::Both` —
        // see `close_in_place`.
        teardown_inplace(&mut self.socket);
    }
}

/// Resolves the HTTP upgrade path for a discovered `qwp_origin`: keeps non-root
/// paths verbatim and normalizes absent or bare-root `"/"` paths to `/read/v1`.
pub(crate) fn resolved_discovered_path(origin: &ParsedQwpOrigin) -> &str {
    match origin.path.as_deref() {
        None | Some("") | Some("/") => DEFAULT_PATH,
        Some(path) => path,
    }
}

struct TlsAbortableStream<'a> {
    tls: rustls::ClientConnection,
    tcp: AbortableTcpStream<'a>,
}

impl Read for TlsAbortableStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).read(buf)
    }
}

impl Write for TlsAbortableStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).flush()?;
        while self.tls.wants_write() {
            let n = self.tls.write_tls(&mut self.tcp)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to flush TLS ciphertext to socket",
                ));
            }
        }
        self.tcp.flush()
    }
}

/// Endpoint and TLS parameters for dialing a coordinator-discovered egress server.
pub(crate) struct DiscoveredConnectRequest<'a, V: UpgradeHeaderValue> {
    pub(crate) config: &'a ReaderConfig,
    pub(crate) origin: &'a ParsedQwpOrigin,
    pub(crate) tls_identity: &'a TlsPeerName,
    pub(crate) roots_reloader: &'a TlsRootsReloader,
    pub(crate) extra_headers: &'a [(&'static str, V)],
}

fn connect_discovered_upgraded<'a, V: UpgradeHeaderValue>(
    req: DiscoveredConnectRequest<'_, V>,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &'a LookupAbortHandle,
) -> Result<(TlsAbortableStream<'a>, DataPlaneHandshake)> {
    let DiscoveredConnectRequest {
        config,
        origin,
        tls_identity,
        roots_reloader,
        extra_headers,
    } = req;
    let path = resolved_discovered_path(origin);
    validate_outbound_http_path(path)?;
    let host_header = TlsPeerName::format_http_host(&origin.host, origin.port);
    validate_outbound_http_host(&host_header)?;
    for (name, value) in extra_headers {
        validate_outbound_http_header(name, value.as_header_str())?;
    }

    if abort.is_aborted() {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "discovered reader connect cancelled",
        ));
    }
    if Instant::now() >= deadline {
        return Err(Error::new(
            ErrorCode::ConnectTimeout,
            "discovered reader connect deadline exceeded",
        ));
    }

    let mut tls = create_discovery_tls_connection(roots_reloader, tls_identity, deadline, abort)?;

    let dialed = dial_qwp_origin(
        DialTarget {
            origin,
            tls_identity,
        },
        addr_offset,
        deadline,
        abort,
    )?;

    let mut tcp = AbortableTcpStream::new(dialed.tcp, deadline, abort)?;

    // Complete the TLS handshake under the monotonic walk deadline before writing HTTP bytes.
    while tls.is_handshaking() {
        if let Err(e) = tls.complete_io(&mut tcp) {
            return Err(map_discovered_io_error(e, "TLS handshake"));
        }
    }

    // Clamp the HTTP upgrade phase to `min(auth_timeout_ms, remaining candidate deadline)`.
    let auth_deadline = Instant::now()
        .checked_add(Duration::from_millis(config.auth_timeout_ms))
        .map_or(deadline, |d| d.min(deadline));
    tcp.set_phase_deadline(auth_deadline);

    let borrowed_headers: Vec<(&str, &str)> = extra_headers
        .iter()
        .map(|(name, value)| (*name, value.as_header_str()))
        .collect();

    let mut tls_stream = TlsAbortableStream { tls, tcp };
    let handshake = match upgrade_discovered_data_plane(
        &mut tls_stream,
        &host_header,
        path,
        &borrowed_headers,
        auth_deadline,
    ) {
        Ok(hs) => hs,
        Err(DataPlaneHandshakeError::PreResponseEof) => {
            return Err(Error::new(
                ErrorCode::SocketError,
                "WebSocket handshake closed before HTTP response",
            ));
        }
        Err(DataPlaneHandshakeError::Protocol(msg)) => {
            return Err(Error::new(
                ErrorCode::HandshakeError,
                format!("WebSocket handshake protocol error: {msg}"),
            ));
        }
        Err(DataPlaneHandshakeError::HttpStatus { status, headers }) => {
            return Err(map_http_reject_parts(status, &headers));
        }
        Err(DataPlaneHandshakeError::Io(io_err)) => {
            return Err(map_discovered_io_error(io_err, "HTTP upgrade"));
        }
    };

    Ok((tls_stream, handshake))
}

fn read_initial_binary_frame_abortable(
    tls_stream: &mut TlsAbortableStream<'_>,
    recv: &mut BytesMut,
    mask_keys: &mut MaskKeySource,
    max_payload: usize,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<Bytes> {
    let mut chunk = [0u8; 8 * 1024];
    loop {
        if abort.is_aborted() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "discovered reader SERVER_INFO read cancelled",
            ));
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorCode::ConnectTimeout,
                "discovered reader SERVER_INFO read timed out",
            ));
        }

        let header = match WsFrameHeader::parse(recv) {
            Ok(h) => h,
            Err(WsFrameError::Incomplete) => {
                let n = tls_stream
                    .read(&mut chunk)
                    .map_err(|e| map_discovered_io_error(e, "SERVER_INFO read"))?;
                if n == 0 {
                    return Err(Error::new(
                        ErrorCode::SocketError,
                        "WebSocket peer closed connection before SERVER_INFO",
                    ));
                }
                recv.extend_from_slice(&chunk[..n]);
                continue;
            }
            Err(WsFrameError::Protocol(msg)) => {
                return Err(fmt!(ProtocolError, "WebSocket protocol error: {}", msg));
            }
        };

        let (payload_len, total) =
            validated_frame_lens(header.header_len, header.payload_len, max_payload)
                .map_err(map_ws_read_error)?;
        if recv.len() < total {
            let n = tls_stream
                .read(&mut chunk)
                .map_err(|e| map_discovered_io_error(e, "SERVER_INFO read"))?;
            if n == 0 {
                return Err(Error::new(
                    ErrorCode::SocketError,
                    "WebSocket peer closed connection mid-SERVER_INFO frame",
                ));
            }
            recv.extend_from_slice(&chunk[..n]);
            continue;
        }

        let _ = recv.split_to(header.header_len);
        let payload = recv.split_to(payload_len).freeze();

        match header.opcode {
            WsOpcode::Binary => {
                if !header.fin {
                    return Err(fmt!(
                        ProtocolError,
                        "fragmented binary frame; QWP frames are never fragmented"
                    ));
                }
                return Ok(payload);
            }
            WsOpcode::Continuation | WsOpcode::Text => {
                return Err(fmt!(
                    ProtocolError,
                    "unexpected non-binary WS data opcode on QWP stream"
                ));
            }
            WsOpcode::Ping => {
                if abort.is_aborted() {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "discovered reader SERVER_INFO read cancelled",
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(Error::new(
                        ErrorCode::ConnectTimeout,
                        "discovered reader SERVER_INFO read timed out",
                    ));
                }
                let mask_key = mask_keys
                    .next_key()
                    .map_err(|e| fmt!(SocketError, "{}", e.0))?;
                let mut out = Vec::with_capacity(payload.len() + 14);
                encode_client_frame(&mut out, WsOpcode::Pong, mask_key, &payload);
                tls_stream
                    .write_all(&out)
                    .and_then(|()| tls_stream.flush())
                    .map_err(|e| map_discovered_io_error(e, "SERVER_INFO pong write"))?;
                continue;
            }
            WsOpcode::Pong => {
                // Drop unsolicited Pong without extending the absolute deadline.
                continue;
            }
            WsOpcode::Close => {
                let code = if payload.len() >= 2 {
                    Some(u16::from_be_bytes([payload[0], payload[1]]))
                } else {
                    None
                };
                return Err(map_ws_read_error(WsReadError::ServerClose { code }));
            }
        }
    }
}

fn parse_qwp_frame_bytes(bytes: Bytes, server_version: u8) -> Result<(FrameHeader, Bytes)> {
    if bytes.len() < HEADER_LEN {
        return Err(fmt!(
            ProtocolError,
            "WS message too short for frame header: {} bytes",
            bytes.len()
        ));
    }
    let header = FrameHeader::parse(&bytes[..HEADER_LEN])?;
    if header.version != server_version {
        return Err(fmt!(
            ProtocolError,
            "frame header version {} != negotiated {}",
            header.version,
            server_version
        ));
    }
    if header.payload_length as usize != bytes.len() - HEADER_LEN {
        return Err(fmt!(
            ProtocolError,
            "header payload_length {} != actual {}",
            header.payload_length,
            bytes.len() - HEADER_LEN
        ));
    }
    // Belt-and-suspenders check: `WsClient` already guards
    // `max_payload`, but anchoring the protocol-level cap at the
    // parser too makes the ceiling testable without standing up a
    // socket. Spec §16 caps RESULT_BATCH at 16 MiB; our 4x-margin
    // cap surfaces server bugs / wire corruption as a clean
    // ProtocolError instead of either a silent multi-GiB
    // allocation or a transport-layer error that's harder to map
    // to "frame too large".
    if bytes.len() > MAX_BATCH_WIRE_BYTES {
        return Err(fmt!(
            LimitExceeded,
            "frame size {} bytes exceeds client cap {} (spec §16: \
             RESULT_BATCH max 16 MiB; client allows 4x margin)",
            bytes.len(),
            MAX_BATCH_WIRE_BYTES
        ));
    }
    // Zero-copy slice: `Bytes` is ref-counted, so `slice` only
    // bumps the refcount and updates the offset/length.
    let payload = bytes.slice(HEADER_LEN..);
    Ok((header, payload))
}

fn map_discovered_io_error(io_err: std::io::Error, stage: &str) -> Error {
    if is_abort_io_error(&io_err) {
        return Error::new(
            ErrorCode::Cancelled,
            format!("discovered reader {stage} cancelled"),
        );
    }
    if is_tls_io_error(&io_err) {
        return Error::new(
            ErrorCode::TlsError,
            format!("discovered reader {stage} TLS error: {io_err}"),
        );
    }
    if io_err.kind() == std::io::ErrorKind::TimedOut {
        return Error::new(
            ErrorCode::ConnectTimeout,
            format!("discovered reader {stage} timed out: {io_err}"),
        );
    }
    Error::new(
        ErrorCode::SocketError,
        format!("discovered reader {stage} IO error: {io_err}"),
    )
}

/// Cap on response header bytes read while looking for `\r\n\r\n`.
const MAX_DATA_PLANE_RESPONSE_HEADER_BYTES: usize = 32 * 1024;

/// Maximum length of a single HTTP response status or header line.
const MAX_DATA_PLANE_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Chunk size used when reading HTTP response headers on the data plane.
const DATA_PLANE_HEADER_CHUNK_BYTES: usize = 4 * 1024;

trait HeaderLookup {
    fn find_ci(&self, name: &str) -> Option<&str>;
    fn join_all_ci(&self, name: &str) -> Option<String>;
}

impl HeaderLookup for Headers {
    fn find_ci(&self, name: &str) -> Option<&str> {
        Headers::find_ci(self, name)
    }

    fn join_all_ci(&self, name: &str) -> Option<String> {
        Headers::join_all_ci(self, name)
    }
}

#[derive(Debug, Default)]
struct DataPlaneHeaders(Vec<(String, String)>);

impl DataPlaneHeaders {
    fn count_ci(&self, name: &str) -> usize {
        self.0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }

    fn find_unique_ci(&self, name: &str) -> std::result::Result<Option<&str>, usize> {
        let mut found: Option<&str> = None;
        let mut count: usize = 0;
        for (k, v) in &self.0 {
            if k.eq_ignore_ascii_case(name) {
                count += 1;
                if count == 1 {
                    found = Some(trim_http_ows(v));
                }
            }
        }
        if count > 1 { Err(count) } else { Ok(found) }
    }

    fn header_has_token_any(&self, name: &str, token: &str) -> bool {
        self.0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .any(|(_, v)| {
                v.split(',')
                    .any(|t| trim_http_ows(t).eq_ignore_ascii_case(token))
            })
    }
}

impl HeaderLookup for DataPlaneHeaders {
    fn find_ci(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    fn join_all_ci(&self, name: &str) -> Option<String> {
        let mut values = self
            .0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim());
        let first = values.next()?;
        Some(values.fold(first.to_string(), |mut joined, value| {
            joined.push_str(", ");
            joined.push_str(value);
            joined
        }))
    }
}

struct DataPlaneHandshake {
    headers: DataPlaneHeaders,
    leftover: Vec<u8>,
}

enum DataPlaneHandshakeError {
    PreResponseEof,
    Io(std::io::Error),
    Protocol(String),
    HttpStatus {
        status: u16,
        headers: DataPlaneHeaders,
    },
}

impl From<std::io::Error> for DataPlaneHandshakeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn has_forbidden_header_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b <= 0x08 || (0x0A..=0x1F).contains(&b) || b == 0x7F)
}

fn read_data_plane_response_prefix<S: Read>(
    stream: &mut S,
    deadline: Instant,
) -> std::result::Result<(Vec<u8>, Vec<u8>), DataPlaneHandshakeError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; DATA_PLANE_HEADER_CHUNK_BYTES];
    let mut search_from: usize = 0;

    loop {
        if Instant::now() >= deadline {
            return Err(DataPlaneHandshakeError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP upgrade header read deadline exceeded",
            )));
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DataPlaneHandshakeError::Io(e)),
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(DataPlaneHandshakeError::PreResponseEof);
            }
            return Err(DataPlaneHandshakeError::Protocol(format!(
                "server closed during HTTP header read (got {} bytes without terminator)",
                buf.len()
            )));
        }
        buf.try_reserve(n).map_err(|e| {
            DataPlaneHandshakeError::Protocol(format!("handshake recv buffer growth failed: {e}"))
        })?;
        buf.extend_from_slice(&chunk[..n]);

        let scan_from = search_from.saturating_sub(3);
        if let Some(idx) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let term_end = scan_from + idx + 4;
            if term_end > MAX_DATA_PLANE_RESPONSE_HEADER_BYTES {
                return Err(DataPlaneHandshakeError::Protocol(format!(
                    "handshake response headers exceeded {MAX_DATA_PLANE_RESPONSE_HEADER_BYTES} bytes"
                )));
            }
            let leftover = buf.split_off(term_end);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_DATA_PLANE_RESPONSE_HEADER_BYTES {
            return Err(DataPlaneHandshakeError::Protocol(format!(
                "handshake response exceeded {MAX_DATA_PLANE_RESPONSE_HEADER_BYTES} bytes without terminator"
            )));
        }
        search_from = buf.len();
    }
}

fn parse_data_plane_status_line(line: &[u8]) -> std::result::Result<u16, &'static str> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or("status line must start with 'HTTP/1.1 '")?;
    if rest.len() < 3 {
        return Err("status line missing 3-digit HTTP status code");
    }
    let digits = &rest[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err("status code must be exactly 3 ASCII digits");
    }
    let tail = &rest[3..];
    if !tail.is_empty() {
        let Some(reason) = tail.strip_prefix(b" ") else {
            return Err("status code must be followed by space or end of line");
        };
        if has_forbidden_header_ctl(reason) {
            return Err("status line reason phrase contains control bytes");
        }
        if std::str::from_utf8(reason).is_err() {
            return Err("status line reason phrase is not valid UTF-8");
        }
    }
    let code = u16::from(digits[0] - b'0') * 100
        + u16::from(digits[1] - b'0') * 10
        + u16::from(digits[2] - b'0');
    Ok(code)
}

fn parse_data_plane_response_headers(
    bytes: &[u8],
) -> std::result::Result<(u16, DataPlaneHeaders), &'static str> {
    let body_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing \\r\\n\\r\\n terminator")?;
    let header_block = &bytes[..body_end];
    if header_block.is_empty() {
        return Err("response has empty header block");
    }

    let mut lines = Vec::new();
    let mut start = 0;
    while start <= header_block.len() {
        let rel = header_block[start..].windows(2).position(|w| w == b"\r\n");
        let end = match rel {
            Some(pos) => start + pos,
            None => header_block.len(),
        };
        let line = &header_block[start..end];
        if line.is_empty() {
            return Err("empty line inside HTTP response headers");
        }
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err("bare CR or LF inside HTTP response headers");
        }
        lines.push(line);
        match rel {
            Some(_) => start = end + 2,
            None => break,
        }
    }

    let mut iter = lines.into_iter();
    let status_line = iter.next().ok_or("response has no status line")?;
    if status_line.len() > MAX_DATA_PLANE_HEADER_LINE_BYTES {
        return Err("status line exceeds 8 KiB");
    }
    let status = parse_data_plane_status_line(status_line)?;

    let mut headers = DataPlaneHeaders::default();
    for line in iter {
        if line.len() > MAX_DATA_PLANE_HEADER_LINE_BYTES {
            return Err("header line exceeds 8 KiB");
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return Err("folded header continuation is not supported");
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or("header line missing ':'")?;
        let name_bytes = &line[..colon];
        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_rfc9110_tchar) {
            return Err("invalid HTTP header name");
        }
        let value_bytes = &line[colon + 1..];
        if has_forbidden_header_ctl(value_bytes) {
            return Err("HTTP header value contains forbidden control bytes");
        }
        let name = std::str::from_utf8(name_bytes).map_err(|_| "header name is not UTF-8")?;
        let value = std::str::from_utf8(value_bytes).map_err(|_| "header value is not UTF-8")?;
        headers
            .0
            .push((name.to_string(), trim_http_ows(value).to_string()));
    }

    Ok((status, headers))
}

/// Strict HTTP/1.1 WebSocket upgrade for discovered QuestDB data-plane
/// endpoints (`/read/v1`).
///
/// Preserves strict RFC 6455 / HTTP/1.1 framing on `101` responses and
/// fail-closed rejection of `3xx` redirects, while classifying `400..=599`
/// responses directly from their headers without rejecting
/// `Transfer-Encoding: chunked` (emitted by QuestDB OSS/Enterprise on `401`
/// and `403` auth rejections) or blocking for an error body on HTTP/1.1
/// keep-alive connections (the QWP read transport discards HTTP error bodies
/// and closes the socket immediately).
fn upgrade_discovered_data_plane<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    deadline: Instant,
) -> std::result::Result<DataPlaneHandshake, DataPlaneHandshakeError> {
    if Instant::now() >= deadline {
        return Err(DataPlaneHandshakeError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP upgrade deadline exceeded before request write",
        )));
    }

    let rng = MaskKeySource::new().map_err(|e| DataPlaneHandshakeError::Protocol(e.0))?;
    let mut key_bytes = [0u8; 16];
    rng.fill(&mut key_bytes)
        .map_err(|e| DataPlaneHandshakeError::Protocol(e.0))?;
    let key = b64_encode(&key_bytes);
    let expected_accept = compute_accept(&key);

    let request = handshake::build_upgrade_request(path, host_header, &key, extra_headers)
        .map_err(DataPlaneHandshakeError::Protocol)?;

    stream.write_all(&request)?;
    stream.flush()?;

    let (header_bytes, leftover) = read_data_plane_response_prefix(stream, deadline)?;
    let (status, headers) = parse_data_plane_response_headers(&header_bytes)
        .map_err(|reason| DataPlaneHandshakeError::Protocol(reason.to_string()))?;

    if (300..=399).contains(&status) {
        return Err(DataPlaneHandshakeError::Protocol(format!(
            "HTTP redirect {status} is not allowed during WebSocket upgrade"
        )));
    }

    if (400..=599).contains(&status) {
        return Err(DataPlaneHandshakeError::HttpStatus { status, headers });
    }

    if status != 101 {
        return Err(DataPlaneHandshakeError::Protocol(format!(
            "unexpected HTTP status {status} during WebSocket upgrade"
        )));
    }

    for forbidden in [
        "Sec-WebSocket-Extensions",
        "Content-Length",
        "Transfer-Encoding",
    ] {
        if headers.count_ci(forbidden) > 0 {
            return Err(DataPlaneHandshakeError::Protocol(format!(
                "forbidden header '{forbidden}' present on HTTP 101 response"
            )));
        }
    }

    if !headers.header_has_token_any("Connection", "Upgrade") {
        return Err(DataPlaneHandshakeError::Protocol(
            "missing/invalid Connection header on HTTP 101 response".into(),
        ));
    }

    let upgrade_val = headers
        .find_unique_ci("Upgrade")
        .map_err(|_| {
            DataPlaneHandshakeError::Protocol("duplicate Upgrade header on HTTP 101".into())
        })?
        .ok_or_else(|| {
            DataPlaneHandshakeError::Protocol("missing Upgrade header on HTTP 101".into())
        })?;
    if !upgrade_val.eq_ignore_ascii_case("websocket") {
        return Err(DataPlaneHandshakeError::Protocol(
            "invalid Upgrade header value on HTTP 101".into(),
        ));
    }

    let accept = headers
        .find_unique_ci("Sec-WebSocket-Accept")
        .map_err(|_| {
            DataPlaneHandshakeError::Protocol(
                "duplicate Sec-WebSocket-Accept header on HTTP 101".into(),
            )
        })?
        .ok_or_else(|| {
            DataPlaneHandshakeError::Protocol(
                "missing Sec-WebSocket-Accept header on HTTP 101".into(),
            )
        })?;
    if accept != expected_accept {
        return Err(DataPlaneHandshakeError::Protocol(
            "Sec-WebSocket-Accept mismatch on HTTP 101".into(),
        ));
    }

    Ok(DataPlaneHandshake { headers, leftover })
}

fn validate_negotiated_headers<H: HeaderLookup>(headers: &H, config: &ReaderConfig) -> Result<u8> {
    let server_version =
        read_version_header(headers).and_then(|v| validate_content_encoding(headers).map(|_| v))?;

    if server_version > config.max_version {
        // Per failover.md §6 (2026-05-08 change): version-out-of-range
        // is per-endpoint transient, not cluster-wide terminal. One
        // mid-rolling-upgrade node speaking a newer version while
        // peers haven't caught up MUST NOT lock the client out of
        // compatible siblings. Surface as `HandshakeError` so the
        // failover walk treats it as a transport-class transient and
        // keeps trying other endpoints; if every peer disagrees the
        // round-exhaustion error surfaces the version detail.
        return Err(fmt!(
            HandshakeError,
            "server negotiated QWP version {} but client advertised max {}",
            server_version,
            config.max_version
        ));
    }
    Ok(server_version)
}

fn finish_connected_transport<H: HeaderLookup>(
    mut stream: Stream,
    headers: &H,
    leftover: Vec<u8>,
    config: &ReaderConfig,
) -> Result<WsTransport> {
    // Validate negotiated headers BEFORE we hand the stream over to
    // WsClient — if either check fails we want to tear down here
    // and surface the diagnostic, not stash the new state.
    let server_version = match validate_negotiated_headers(headers, config) {
        Ok(v) => v,
        Err(e) => {
            set_tcp_write_timeout(stream.tcp_mut(), Some(CLOSE_TIMEOUT));
            stream.shutdown();
            return Err(e);
        }
    };

    // Bound every subsequent write to the peer. Without this, a
    // stuck/blackholed peer can hang the WS Close in `Drop` /
    // `close_in_place` indefinitely — defeating the failover
    // backoff schedule, and making `Cursor::cancel()` look like
    // it's hung on a network blip.
    set_tcp_write_timeout(stream.tcp_mut(), Some(WRITE_TIMEOUT));
    // Clear the per-upgrade read deadline now that the handshake
    // is done. The post-upgrade read path is driven by `Cursor`
    // and `Cursor::cancel()` toggles its own timeout via
    // `set_read_timeout`; leaving the `auth_timeout_ms` value in
    // place would mean every batch-read would silently fault after
    // that interval of server silence (legitimate on slow queries).
    set_tcp_read_timeout(stream.tcp_mut(), None);

    let mask_keys = MaskKeySource::new().map_err(|e| fmt!(ConfigError, "{}", e.0))?;
    let socket = WsClient::new(stream, leftover, mask_keys, MAX_BATCH_WIRE_BYTES);

    Ok(WsTransport {
        socket,
        server_version,
    })
}

fn build_stream(tcp: &NoSigpipeTcp, host: &str, config: &ReaderConfig) -> Result<Stream> {
    // Clone the TCP socket so the stream owns its own handle for the
    // rustls wrapper without losing the original; both halves point at
    // the same FD, so timeouts set on one apply to the other.
    // `NoSigpipeTcp::try_clone` `dup`s the underlying fd — the kernel
    // socket (and its `SO_NOSIGPIPE` flag, where applicable) is shared
    // across both handles, so no re-setsockopt is needed.
    let owned = tcp
        .try_clone()
        .map_err(|e| fmt!(SocketError, "could not clone TCP socket: {}", e))?;

    if let Some(client_config) = build_client_config(config)? {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| fmt!(ConfigError, "invalid TLS server name {:?}: {}", host, e))?;
        let conn = rustls::ClientConnection::new(Arc::clone(&client_config), server_name)
            .map_err(|e| fmt!(TlsError, "rustls handshake setup failed: {}", e))?;
        let stream_owned = rustls::StreamOwned::new(conn, owned);
        Ok(Stream::Tls(Box::new(stream_owned)))
    } else {
        Ok(Stream::Plain(owned))
    }
}

/// Set `set_write_timeout` on the `TcpStream`. Best-effort: returns
/// `false` on failure so callers can choose to skip the subsequent
/// write rather than hang for the OS default.
fn set_tcp_write_timeout(stream: &mut TcpStream, timeout: Option<Duration>) -> bool {
    stream.set_write_timeout(timeout).is_ok()
}

fn set_tcp_read_timeout(stream: &mut TcpStream, timeout: Option<Duration>) {
    let _ = stream.set_read_timeout(timeout);
}

/// Bounded teardown sequence: tighten the write timeout, attempt the
/// WS Close (best-effort), then TCP-shutdown to force FD release. Used
/// by `Drop`, `close_in_place`, and the `close` consuming variant so
/// they share identical semantics.
fn teardown_inplace(socket: &mut WsClient) {
    // Skip `send_close` if we can't pin the write timeout — a hung
    // peer would otherwise block for the kernel default.
    if set_tcp_write_timeout(socket.stream_mut().tcp_mut(), Some(CLOSE_TIMEOUT)) {
        let _ = socket.send_close(1000);
    }
    socket.stream_mut().shutdown();
}

// ---------------------------------------------------------------------------
// Helpers — operate on our `Headers` type from `ws::handshake`.
// ---------------------------------------------------------------------------

fn read_version_header<H: HeaderLookup>(headers: &H) -> Result<u8> {
    let raw = headers.find_ci(HDR_VERSION).ok_or_else(|| {
        fmt!(
            HandshakeError,
            "server response missing X-QWP-Version header"
        )
    })?;
    raw.parse::<u8>()
        .map_err(|_| fmt!(HandshakeError, "X-QWP-Version {:?} is not a u8", raw))
}

/// Validate the server's chosen body encoding against the features the
/// client was actually built with.
///
/// Spec §3: the server echoes its choice in `X-QWP-Content-Encoding`
/// (omitted means `raw`). Tokens are `name` or `name;param=value`;
/// `raw` and `identity` are aliases for "no compression"; for `zstd`
/// the spec example explicitly shows the server emitting
/// `zstd;level=3`, where the level is a server-side encoder setting
/// (the zstd bitstream is self-describing on the decompress side, so
/// the client doesn't need the level to decode).
///
/// The check fails fast at handshake when the server selected a codec
/// this client build can't handle (e.g. `zstd` against a binary built
/// without the `sync-reader-zstd` feature) so the operator sees a
/// clear "this build can't talk to that server" error before any
/// query runs. Parameters attached to a recognised codec are
/// tolerated and ignored: they're server-side state, and the
/// runtime decoder pulls everything it needs from the frame itself.
fn validate_content_encoding<H: HeaderLookup>(headers: &H) -> Result<()> {
    let raw = match headers.find_ci(HDR_CONTENT_ENCODING) {
        Some(v) => v,
        // Header absent => spec §3 default = `raw`. No constraint.
        None => return Ok(()),
    };
    // Token = name `;` params... — the name selects the codec; the
    // params are codec-scoped server-side state. The QuestDB server
    // emits e.g. `zstd;level=3` per spec §3 example. We do not act on
    // the parameter at decode time (zstd's bitstream carries its own
    // header), so tolerating unknown parameters on a recognised codec
    // is safe and forward-compatible — a future spec revision that
    // adds e.g. `zstd;dict=<id>` will still let this client decode
    // its way through every batch whose dict happens to be the
    // default.
    //
    // Splitting off the codec name keeps the unknown-codec error
    // message tidy (no trailing parameter noise).
    let mut parts = raw.split(';');
    let name = parts.next().unwrap_or("").trim();
    // RFC 7231 §3.1.2.1: "All content-codings are case-insensitive."
    // A standards-compliant server or any transparent proxy along
    // the path may rewrite the casing (`Zstd`, `ZSTD`, `Identity`).
    // Compare ignoring ASCII case so the handshake doesn't fail on
    // capitalisation alone.
    if name.eq_ignore_ascii_case("raw") || name.eq_ignore_ascii_case("identity") || name.is_empty()
    {
        // `raw` and `identity` are spec-aliases for no compression.
        Ok(())
    } else if name.eq_ignore_ascii_case("zstd") {
        #[cfg(feature = "sync-reader-zstd")]
        {
            Ok(())
        }
        #[cfg(not(feature = "sync-reader-zstd"))]
        {
            Err(fmt!(
                HandshakeError,
                "server selected X-QWP-Content-Encoding {:?} but this client was built \
                 without the `sync-reader-zstd` feature",
                raw
            ))
        }
    } else {
        Err(fmt!(
            HandshakeError,
            "server selected X-QWP-Content-Encoding {:?} (unknown codec {:?})",
            raw,
            name
        ))
    }
}

/// Map a stream-level IO error to the public egress `Error`. The
/// `default_code` is used as the fallback when we can't infer something
/// more specific from the io::Error's kind.
fn map_io_error(e: std::io::Error, default_code: ErrorCode) -> Error {
    let msg = e.to_string();
    Error::new(default_code, msg)
}

fn map_ws_read_error(e: WsReadError) -> Error {
    match e {
        WsReadError::Io(io_err) => Error::new(ErrorCode::SocketError, io_err.to_string()),
        WsReadError::Protocol(msg) => Error::new(ErrorCode::ProtocolError, msg),
        WsReadError::ServerClose { code } => Error::new(
            ErrorCode::SocketError,
            match code {
                Some(c) => format!("server closed WebSocket (code={})", c),
                None => "server closed WebSocket".to_string(),
            },
        ),
    }
}

/// Convert a [`WsHandshakeError`] into the public egress `Error`,
/// preserving the existing classification rules (401/403 → AuthError,
/// 421 + X-QuestDB-Role → RoleMismatch with structured body, other
/// 4xx/5xx → HandshakeError, TLS / connect failures keep their codes).
fn map_handshake_error(e: WsHandshakeError) -> Error {
    match e {
        WsHandshakeError::Io(io_err) => {
            // rustls reports cert validation / handshake failures via
            // `io::Error::other(rustls::Error)` (or wraps them in
            // `ErrorKind::InvalidData` for cert-validation failures).
            // Peel the IO jacket so cert problems don't get
            // misclassified as `SocketError` — failover keeps walking
            // on `SocketError`, but a TLS-class failure (untrusted
            // cert, hostname mismatch, protocol version mismatch) is a
            // config problem the user has to fix, not a transient one
            // to retry.
            let code = if is_tls_io_error(&io_err) {
                ErrorCode::TlsError
            } else {
                ErrorCode::SocketError
            };
            Error::new(code, format!("WebSocket handshake IO error: {}", io_err))
        }
        WsHandshakeError::Protocol(msg) => Error::new(
            ErrorCode::HandshakeError,
            format!("WebSocket handshake protocol error: {}", msg),
        ),
        WsHandshakeError::BadAccept => fmt!(
            HandshakeError,
            "WebSocket handshake response had invalid Sec-WebSocket-Accept (server not speaking WS \
             RFC 6455 or signing with the wrong key)"
        ),
        WsHandshakeError::HttpStatus(reject) => map_http_reject(reject),
    }
}

fn map_http_reject(reject: HttpReject) -> Error {
    let HttpReject {
        status,
        headers,
        body: _,
    } = reject;
    map_http_reject_parts(status, &headers)
}

fn map_http_reject_parts<H: HeaderLookup>(status: u16, headers: &H) -> Error {
    // 421 carries an `X-QuestDB-Role` upgrade-reject (failover.md §5).
    // Handled out-of-line so the mapped Error can attach `UpgradeReject`.
    if status == 421
        && let Some(upgrade_reject) = parse_upgrade_reject(headers)
    {
        return Error::new(
            ErrorCode::RoleMismatch,
            format!(
                "server rejected WebSocket upgrade with 421 + X-QuestDB-Role={} \
                 (zone={:?}); host is in {} state",
                upgrade_reject.role_name,
                upgrade_reject.zone,
                if upgrade_reject.is_transient() {
                    "transient (PRIMARY_CATCHUP)"
                } else {
                    "topological"
                },
            ),
        )
        .with_upgrade_reject(upgrade_reject);
    }
    let code = if status == 401 || status == 403 {
        ErrorCode::AuthError
    } else {
        // Covers 421-without-role-header, 404, 503, 426, and every
        // other 4xx/5xx that isn't 401/403. Per failover.md §6 all
        // of these are transient/per-endpoint — `HandshakeError`
        // is failover-eligible.
        ErrorCode::HandshakeError
    };
    // A Bearer challenge's `error` decides whether a 401 is worth a token
    // refresh (RFC 6750 §3.1).
    let bearer_error = if code == ErrorCode::AuthError {
        crate::token_provider::bearer_challenge::sanitized_bearer_error(
            headers.join_all_ci("www-authenticate").as_deref(),
        )
    } else {
        None
    };
    let detail = bearer_error
        .as_deref()
        .map_or_else(String::new, |error| format!(" [error={error}]"));
    Error::new(
        code,
        format!("WebSocket handshake failed with HTTP {status}{detail}"),
    )
    .with_ws_http_status(status)
    .with_bearer_challenge_error(bearer_error)
}

/// Extract `X-QuestDB-Role` (and the optional `X-QuestDB-Zone`) from a
/// `421` upgrade reject response. Returns `None` when the role header is
/// absent or empty after trimming — that case degrades to a generic
/// transient transport error per failover.md §5, letting the failover
/// walk continue without recording a topology classification.
///
/// Header lookup is case-insensitive (RFC 7230); whitespace around the
/// value is trimmed. The role value is uppercased to match the spec's
/// enum tokens (`PRIMARY_CATCHUP` etc.), which gives us a stable
/// `role_name` field regardless of whether the server emits mixed case.
fn parse_upgrade_reject<H: HeaderLookup>(headers: &H) -> Option<UpgradeReject> {
    let role_raw = headers.find_ci(HDR_ROLE)?;
    if role_raw.is_empty() {
        return None;
    }
    let role_name = role_raw.to_ascii_uppercase();
    // Unrecognised token: keep the wire bytes (uppercased) so the operator
    // can see exactly what the server said; the byte falls back to
    // `roles::UNKNOWN_NAME` as a sentinel for "byte is unknown" and the
    // tracker still classifies via `is_transient()`, which inspects the
    // case-insensitive name. See failover.md §5.
    let role_byte = roles::byte_for_name(&role_name).unwrap_or(roles::UNKNOWN_NAME);
    let zone = headers.find_ci(HDR_ZONE).and_then(|v| {
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    });
    Some(UpgradeReject::new(role_byte, role_name, zone))
}

/// Best-effort classifier: does this `io::Error` actually carry a
/// rustls TLS failure underneath? Rustls returns its errors via
/// `io::Error::other(rustls::Error)` (or wraps them in
/// `ErrorKind::InvalidData` for cert-validation failures), so
/// downcasting through `get_ref()` is the canonical way to recover
/// the TLS classification. Falls back to a substring check on the
/// rendered message for older rustls combinations that don't preserve
/// the source chain.
fn is_tls_io_error(e: &std::io::Error) -> bool {
    if let Some(src) = e.get_ref() {
        if src.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        // Walk the chain — some rustls errors are double-wrapped
        // (e.g. `io::Error -> io::Error -> rustls::Error`) when they
        // bubble through stream adapters.
        let mut cur: Option<&(dyn std::error::Error + 'static)> = src.source();
        while let Some(s) = cur {
            if s.downcast_ref::<rustls::Error>().is_some() {
                return true;
            }
            cur = s.source();
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Real handshake/round-trip tests live in
    // questdb-rs/tests/egress_failover.rs and egress_tls.rs so they
    // can spin up an in-process tungstenite server. Tungstenite stays
    // available as a dev-dependency for those tests.

    use super::*;

    fn header_map(value: &str) -> Headers {
        Headers::from_pairs([("X-QWP-Content-Encoding", value)])
    }

    #[test]
    fn module_is_compilable() {
        // Sanity check: the `cfg(feature = "sync-reader-qwp-ws")` gate is open
        // when this test runs.
    }

    #[test]
    fn content_encoding_absent_is_ok() {
        validate_content_encoding(&Headers::default()).unwrap();
    }

    #[test]
    fn content_encoding_raw_is_ok() {
        validate_content_encoding(&header_map("raw")).unwrap();
        validate_content_encoding(&header_map("identity")).unwrap();
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn content_encoding_zstd_bare_is_ok() {
        validate_content_encoding(&header_map("zstd")).unwrap();
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn content_encoding_zstd_with_level_parameter_is_ok() {
        // Spec §3 example: server echoes `zstd;level=3`. The `level`
        // is server-side encoder state — the decompressor pulls
        // everything it needs from the frame header — so the client
        // must accept and ignore it.
        validate_content_encoding(&header_map("zstd;level=3")).unwrap();
        validate_content_encoding(&header_map("zstd; level=3")).unwrap();
        validate_content_encoding(&header_map("zstd;level=1")).unwrap();
        validate_content_encoding(&header_map("zstd;level=9")).unwrap();
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn content_encoding_zstd_with_unknown_parameter_is_ok() {
        // Future-compat: parameters not defined at this spec revision
        // (e.g. `dict=<id>`) MUST NOT block the handshake. Server-side
        // parameters are tolerated unconditionally on a recognised
        // codec — the decoder reads what it needs from the frame.
        validate_content_encoding(&header_map("zstd;dict=42")).unwrap();
        validate_content_encoding(&header_map("zstd;foo=bar;baz=qux")).unwrap();
        // Even an out-of-spec level value is informational and
        // tolerated — the server has already clamped on the wire side.
        validate_content_encoding(&header_map("zstd;level=99")).unwrap();
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn content_encoding_trailing_semicolon_is_ok() {
        // Empty post-`;` segments are tolerated (whitespace / accidental
        // trailing separator).
        validate_content_encoding(&header_map("zstd;")).unwrap();
        validate_content_encoding(&header_map("zstd; ; ")).unwrap();
    }

    #[test]
    fn content_encoding_unknown_codec_rejected() {
        let err = validate_content_encoding(&header_map("brotli")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::HandshakeError);
        assert!(err.msg().contains("unknown codec"), "got: {}", err.msg());
    }

    /// RFC 7231 §3.1.2.1: content codings are case-insensitive. A
    /// server (or transparent proxy that rewrites the response
    /// headers) sending mixed- or upper-case codec names must not
    /// trip the handshake — the codec choice is identical, only the
    /// spelling differs.
    #[test]
    fn content_encoding_codec_name_is_case_insensitive() {
        validate_content_encoding(&header_map("RAW")).unwrap();
        validate_content_encoding(&header_map("Raw")).unwrap();
        validate_content_encoding(&header_map("IDENTITY")).unwrap();
        validate_content_encoding(&header_map("Identity")).unwrap();
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn content_encoding_zstd_case_insensitive() {
        validate_content_encoding(&header_map("ZSTD")).unwrap();
        validate_content_encoding(&header_map("Zstd")).unwrap();
        validate_content_encoding(&header_map("zStd")).unwrap();
        // Mixed case on the codec name with a lowercase parameter
        // (the parameter side is server-state and isn't matched on).
        validate_content_encoding(&header_map("Zstd;level=3")).unwrap();
    }

    #[cfg(not(feature = "sync-reader-zstd"))]
    #[test]
    fn content_encoding_zstd_case_insensitive_rejected_without_feature() {
        // A client built without `sync-reader-zstd` must reject `Zstd`
        // / `ZSTD` the same way it rejects `zstd` — the rejection
        // logic must not silently accept the mixed-case form.
        let err = validate_content_encoding(&header_map("ZSTD")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::HandshakeError);
        let err = validate_content_encoding(&header_map("Zstd")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::HandshakeError);
    }

    #[test]
    fn content_encoding_unknown_codec_with_parameters_still_rejected() {
        // The codec name itself is unknown — the parameter tail
        // doesn't rescue it.
        let err = validate_content_encoding(&header_map("brotli;q=1.0")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::HandshakeError);
    }

    #[test]
    fn resolved_discovered_path_normalizes_bare_root_and_preserves_custom() {
        let empty = ParsedQwpOrigin::parse("wss://node1.example.com:9000").unwrap();
        assert_eq!(resolved_discovered_path(&empty), DEFAULT_PATH);

        let bare_root = ParsedQwpOrigin::parse("wss://node1.example.com:9000/").unwrap();
        assert_eq!(resolved_discovered_path(&bare_root), DEFAULT_PATH);

        let custom = ParsedQwpOrigin::parse("wss://node1.example.com:9000/custom/read").unwrap();
        assert_eq!(resolved_discovered_path(&custom), "/custom/read");
    }

    #[test]
    fn connect_discovered_rejects_bad_headers_and_aborted_handle_before_dial() {
        let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.pop();
        p.push("tls_certs");
        p.push("server_rootCA.pem");
        let cfg = ReaderConfig::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={};",
            p.display()
        ))
        .unwrap();
        let reloader = crate::egress::tls::build_discovery_roots_reloader(&cfg).unwrap();
        let origin = ParsedQwpOrigin::parse("wss://127.0.0.1:1/").unwrap();
        let peer = TlsPeerName::parse("localhost").unwrap();
        let mut offset = 0usize;
        let deadline = Instant::now() + Duration::from_secs(5);
        let abort = LookupAbortHandle::new();

        // Control byte in outbound header fails with ConfigError before dialing.
        let bad_headers = vec![("X-QWP-Client-Id", "bad\r\nX-Injected: 1".to_string())];
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin,
            &peer,
            &reloader,
            &mut offset,
            &bad_headers,
            deadline,
            &abort,
        )
        .err()
        .expect("must reject control byte header");
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // Pre-aborted handle fails immediately with Cancelled.
        abort.abort();
        let empty_headers: &[(&'static str, String)] = &[];
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin,
            &peer,
            &reloader,
            &mut offset,
            empty_headers,
            deadline,
            &abort,
        )
        .err()
        .expect("must return Cancelled");
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    fn test_tls_certs_dir() -> std::path::PathBuf {
        let mut dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        dir.pop();
        dir.push("tls_certs");
        dir
    }

    fn build_test_tls_server_config(
        request_optional_client_cert: bool,
    ) -> Arc<rustls::ServerConfig> {
        use rustls::server::WebPkiClientVerifier;
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};

        let dir = test_tls_certs_dir();
        let ca_path = dir.join("server_rootCA.pem");
        let cert_bytes = std::fs::read(dir.join("server.crt")).unwrap();
        let key_bytes = std::fs::read(dir.join("server.key")).unwrap();
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key_bytes).unwrap();
        let builder = rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
            .with_safe_default_protocol_versions()
            .unwrap();
        let cfg = if request_optional_client_cert {
            let ca_bytes = std::fs::read(&ca_path).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(&ca_bytes) {
                roots.add(c.unwrap()).unwrap();
            }
            let client_verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                crate::tls_crypto::provider(),
            )
            .allow_unauthenticated()
            .build()
            .unwrap();
            builder
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(certs, key)
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap()
        };
        Arc::new(cfg)
    }

    fn graceful_tls_shutdown(conn: &mut rustls::ServerConnection, tcp: &mut std::net::TcpStream) {
        conn.send_close_notify();
        while conn.wants_write() {
            match conn.write_tls(tcp) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    /// RAII server thread guard that stops accepting and joins cleanly even if
    /// an assertion in the test body panics early.
    struct TestTlsServerGuard {
        addr: std::net::SocketAddr,
        stop: Arc<std::sync::atomic::AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl TestTlsServerGuard {
        fn start<F>(server_cfg: Arc<rustls::ServerConfig>, handler: F) -> Self
        where
            F: Fn(
                    &mut rustls::Stream<'_, rustls::ServerConnection, TcpStream>,
                    &Arc<std::sync::atomic::AtomicBool>,
                ) + Send
                + Sync
                + 'static,
        {
            use std::sync::atomic::Ordering;

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let handler = Arc::new(handler);

            let join = std::thread::spawn(move || {
                let mut workers = Vec::new();
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                            let cfg = Arc::clone(&server_cfg);
                            let h = Arc::clone(&handler);
                            let wstop = Arc::clone(&stop_bg);
                            workers.push(std::thread::spawn(move || {
                                let Ok(mut conn) = rustls::ServerConnection::new(cfg) else {
                                    return;
                                };
                                {
                                    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                                    h(&mut stream, &wstop);
                                }
                                graceful_tls_shutdown(&mut conn, &mut tcp);
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            });

            Self {
                addr,
                stop,
                join: Some(join),
            }
        }

        fn port(&self) -> u16 {
            self.addr.port()
        }

        fn stop_and_join(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    impl Drop for TestTlsServerGuard {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }

    fn read_http_upgrade_request(
        stream: &mut rustls::Stream<'_, rustls::ServerConnection, TcpStream>,
    ) -> Option<(String, String, bool)> {
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return None,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let peer_certs_present = stream.conn.peer_certificates().is_some();
        let req_str = String::from_utf8(req).ok()?;
        let ws_key = req_str
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())?;
        Some((req_str, ws_key, peer_certs_present))
    }

    fn discovery_test_cfg_and_reloader() -> (ReaderConfig, Arc<TlsRootsReloader>) {
        let ca_path = test_tls_certs_dir().join("server_rootCA.pem");
        let cfg = ReaderConfig::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={};",
            ca_path.display()
        ))
        .unwrap();
        let reloader = crate::egress::tls::build_discovery_roots_reloader(&cfg).unwrap();
        (cfg, reloader)
    }

    #[test]
    fn connect_discovered_tls_san_override_path_normalization_and_no_client_auth() {
        let server_cfg = build_test_tls_server_config(true);
        let recorded: Arc<std::sync::Mutex<Vec<(String, bool)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);

        let mut server = TestTlsServerGuard::start(server_cfg, move |stream, _stop| {
            let Some((req_str, ws_key, peer_certs_present)) = read_http_upgrade_request(stream)
            else {
                return;
            };
            let accept = compute_accept(&ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Version: 1\r\n\
                 X-QWP-Content-Encoding: raw\r\n\r\n"
            );
            recorded_bg
                .lock()
                .unwrap()
                .push((req_str, peer_certs_present));
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        let (cfg, reloader) = discovery_test_cfg_and_reloader();
        let headers = cfg.upgrade_headers().unwrap();
        let mut offset = 0usize;
        let abort = LookupAbortHandle::new();

        // Dial IP literal 127.0.0.1 while verifying SAN `localhost` (`server.crt` SAN).
        let custom_origin =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/custom/qwp", server.port()))
                .unwrap();
        let peer_san = TlsPeerName::parse("localhost").unwrap();
        let t1 = WsTransport::connect_discovered(
            &cfg,
            &custom_origin,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .expect("custom path with SAN override");
        assert_eq!(t1.server_version(), 1);
        drop(t1);

        let root_origin =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", server.port())).unwrap();
        let t2 = WsTransport::connect_discovered(
            &cfg,
            &root_origin,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .expect("bare root normalized to /read/v1");
        assert_eq!(t2.server_version(), 1);
        drop(t2);

        server.stop_and_join();

        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(
            recorded[0].0.starts_with("GET /custom/qwp HTTP/1.1\r\n"),
            "req0={}",
            recorded[0].0
        );
        assert!(
            !recorded[0].1,
            "data-plane TLS must never present a client certificate"
        );
        assert!(
            !recorded[0]
                .0
                .to_ascii_lowercase()
                .contains("x-questdb-identity")
                && !recorded[0]
                    .0
                    .to_ascii_lowercase()
                    .contains("x-questdb-authority"),
            "coordinator headers leaked to data plane: {}",
            recorded[0].0
        );
        assert!(
            recorded[1].0.starts_with("GET /read/v1 HTTP/1.1\r\n"),
            "req1={}",
            recorded[1].0
        );
        assert!(!recorded[1].1);
    }

    #[test]
    fn connect_discovered_chunked_401_403_and_keepalive_error_responses() {
        let (cfg, reloader) = discovery_test_cfg_and_reloader();
        let headers = cfg.upgrade_headers().unwrap();
        let peer_san = TlsPeerName::parse("localhost").unwrap();
        let abort = LookupAbortHandle::new();

        // 1. QuestDB OSS/Enterprise chunked 401 Unauthorized + WWW-Authenticate Bearer challenge.
        let srv_401 =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, _| {
                if read_http_upgrade_request(stream).is_none() {
                    return;
                }
                let resp = "HTTP/1.1 401 Unauthorized\r\n\
                        Transfer-Encoding: chunked\r\n\
                        WWW-Authenticate: Bearer error=\"invalid_token\"\r\n\r\n\
                        c\r\nUnauthorized\r\n0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        let origin_401 =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_401.port())).unwrap();
        let mut offset = 0usize;
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_401,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .err()
        .expect("chunked 401 must fail with AuthError");
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert_eq!(err.ws_http_status(), Some(401));
        assert!(err.msg().contains("[error=invalid_token]"));
        assert!(err.upgrade_401_allows_token_refresh());

        // 2. QuestDB chunked 403 Forbidden -> AuthError without refresh eligibility.
        let srv_403 =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, _| {
                if read_http_upgrade_request(stream).is_none() {
                    return;
                }
                let resp = "HTTP/1.1 403 Forbidden\r\n\
                        Transfer-Encoding: chunked\r\n\r\n\
                        9\r\nForbidden\r\n0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        let origin_403 =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_403.port())).unwrap();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_403,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .err()
        .expect("chunked 403 must fail with AuthError");
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert_eq!(err.ws_http_status(), Some(403));
        assert!(!err.upgrade_401_allows_token_refresh());

        // 3. Keep-alive 503 without Content-Length where peer keeps TCP open:
        //    must return HandshakeError promptly without waiting for auth_timeout_ms (15s).
        let srv_503 =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, stop| {
                if read_http_upgrade_request(stream).is_none() {
                    return;
                }
                let resp = "HTTP/1.1 503 Service Unavailable\r\n\
                            Connection: keep-alive\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                // Keep socket open until the client disconnects or test stops.
                let mut drain = [0u8; 64];
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    match stream.read(&mut drain) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        let origin_503 =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_503.port())).unwrap();
        let started = Instant::now();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_503,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(10),
            &abort,
        )
        .err()
        .expect("keep-alive 503 must fail with HandshakeError");
        assert_eq!(err.code(), ErrorCode::HandshakeError);
        assert_eq!(err.ws_http_status(), Some(503));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "keep-alive 503 must not stall until deadline; elapsed={:?}",
            started.elapsed()
        );
    }

    #[test]
    fn connect_discovered_rejects_redirects_and_hostile_101_framing() {
        let (cfg, reloader) = discovery_test_cfg_and_reloader();
        let headers = cfg.upgrade_headers().unwrap();
        let peer_san = TlsPeerName::parse("localhost").unwrap();
        let abort = LookupAbortHandle::new();
        let mut offset = 0usize;

        type HostileResponseBuilder = fn(&str) -> String;
        let cases: Vec<(&str, HostileResponseBuilder)> = vec![
            ("302 redirect", |_| {
                "HTTP/1.1 302 Found\r\nLocation: wss://evil.example/read/v1\r\n\r\n".to_string()
            }),
            ("101 with Content-Length", |accept| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     Content-Length: 0\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
            ("101 with Transfer-Encoding", |accept| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     Transfer-Encoding: chunked\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
            ("101 with Sec-WebSocket-Extensions", |accept| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     Sec-WebSocket-Extensions: permessage-deflate\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
            ("101 with duplicate Upgrade", |accept| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
            ("101 with bad Sec-WebSocket-Accept", |_| {
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\
                 X-QWP-Version: 1\r\n\r\n"
                    .to_string()
            }),
            ("101 with bare LF", |accept| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
            ("HTTP/1.0 101", |accept| {
                format!(
                    "HTTP/1.0 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     X-QWP-Version: 1\r\n\r\n"
                )
            }),
        ];

        for (label, builder) in cases {
            let srv =
                TestTlsServerGuard::start(build_test_tls_server_config(false), move |stream, _| {
                    let Some((_, ws_key, _)) = read_http_upgrade_request(stream) else {
                        return;
                    };
                    let accept = compute_accept(&ws_key);
                    let resp = builder(&accept);
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                });
            let origin =
                ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv.port())).unwrap();
            let err = WsTransport::connect_discovered(
                &cfg,
                &origin,
                &peer_san,
                &reloader,
                &mut offset,
                &headers,
                Instant::now() + Duration::from_secs(5),
                &abort,
            )
            .err()
            .unwrap_or_else(|| panic!("case '{label}' must be rejected"));
            assert_eq!(
                err.code(),
                ErrorCode::HandshakeError,
                "case '{label}' got {:?}",
                err
            );
        }
    }

    #[test]
    fn connect_discovered_non_401_error_arms_and_io_mapping() {
        let (cfg, reloader) = discovery_test_cfg_and_reloader();
        let headers = cfg.upgrade_headers().unwrap();
        let peer_san = TlsPeerName::parse("localhost").unwrap();
        let abort = LookupAbortHandle::new();
        let mut offset = 0usize;

        // 1. PreResponseEof: TLS completes, request read, server sends clean TLS close_notify
        //    with 0 HTTP response bytes.
        let srv_eof =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, _| {
                let _ = read_http_upgrade_request(stream);
                stream.conn.send_close_notify();
                let _ = stream.conn.write_tls(&mut stream.sock);
                let _ = stream.sock.flush();
            });
        let origin_eof =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_eof.port())).unwrap();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_eof,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .err()
        .expect("PreResponseEof must return SocketError");
        assert_eq!(err.code(), ErrorCode::SocketError);
        assert!(err.msg().contains("closed before HTTP response"));

        // 2. Protocol: truncated HTTP header block before \r\n\r\n followed by clean EOF.
        let srv_proto =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, _| {
                if read_http_upgrade_request(stream).is_none() {
                    return;
                }
                let _ = stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: web");
                let _ = stream.flush();
                stream.conn.send_close_notify();
                let _ = stream.conn.write_tls(&mut stream.sock);
                let _ = stream.sock.flush();
            });
        let origin_proto =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_proto.port())).unwrap();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_proto,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .err()
        .expect("truncated header must return HandshakeError");
        assert_eq!(err.code(), ErrorCode::HandshakeError);

        // 3. TlsError: wrong SAN fails certificate verification.
        let srv_tls =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, _| {
                let _ = read_http_upgrade_request(stream);
            });
        let origin_tls =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_tls.port())).unwrap();
        let wrong_san = TlsPeerName::parse("wrong.example.invalid").unwrap();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_tls,
            &wrong_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_secs(5),
            &abort,
        )
        .err()
        .expect("wrong SAN must return TlsError");
        assert_eq!(err.code(), ErrorCode::TlsError);

        // 4. ConnectTimeout: server accepts TLS then stalls past a tight deadline.
        let srv_stall =
            TestTlsServerGuard::start(build_test_tls_server_config(false), |stream, stop| {
                if read_http_upgrade_request(stream).is_none() {
                    return;
                }
                let mut drain = [0u8; 16];
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    match stream.read(&mut drain) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        let origin_stall =
            ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/", srv_stall.port())).unwrap();
        let err = WsTransport::connect_discovered(
            &cfg,
            &origin_stall,
            &peer_san,
            &reloader,
            &mut offset,
            &headers,
            Instant::now() + Duration::from_millis(400),
            &abort,
        )
        .err()
        .expect("stalled upgrade must return ConnectTimeout");
        assert_eq!(err.code(), ErrorCode::ConnectTimeout);

        // 5. Direct unit coverage for every `map_discovered_io_error` arm.
        let cancelled =
            map_discovered_io_error(crate::discovery::os_wait::abort_io_error(), "HTTP upgrade");
        assert_eq!(cancelled.code(), ErrorCode::Cancelled);

        let tls_err = map_discovered_io_error(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InappropriateHandshakeMessage {
                    expect_types: vec![],
                    got_type: rustls::HandshakeType::Finished,
                },
            ),
            "TLS handshake",
        );
        assert_eq!(tls_err.code(), ErrorCode::TlsError);

        let timed_out = map_discovered_io_error(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"),
            "HTTP upgrade",
        );
        assert_eq!(timed_out.code(), ErrorCode::ConnectTimeout);

        let sock_err = map_discovered_io_error(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"),
            "HTTP upgrade",
        );
        assert_eq!(sock_err.code(), ErrorCode::SocketError);
    }

    #[test]
    fn upgrade_discovered_data_plane_matches_build_upgrade_request_for_large_and_boundary_auth() {
        struct RecordingUpgradeStream {
            written: Vec<u8>,
            response: std::io::Cursor<Vec<u8>>,
            prepared: bool,
        }

        impl RecordingUpgradeStream {
            fn new() -> Self {
                Self {
                    written: Vec::new(),
                    response: std::io::Cursor::new(Vec::new()),
                    prepared: false,
                }
            }

            fn prepare_101(&mut self) {
                let req = std::str::from_utf8(&self.written).expect("UTF-8 HTTP request");
                let sec_key = req
                    .lines()
                    .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                    .expect("missing Sec-WebSocket-Key");
                let accept = compute_accept(sec_key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                self.response = std::io::Cursor::new(resp.into_bytes());
                self.prepared = true;
            }
        }

        impl Write for RecordingUpgradeStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl Read for RecordingUpgradeStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.prepared {
                    self.prepare_101();
                }
                self.response.read(buf)
            }
        }

        let jwt_auth = format!("Bearer {}", "a".repeat(1200));
        let binding = "b".repeat(700);
        // Exact 512 / 513 B and 1024 / 1025 B serialized requests for `/read/v1` +
        // `reader.example:9000` (189 + N).
        let boundary_512_auth = format!("Bearer {}", "c".repeat(323));
        let boundary_513_auth = format!("Bearer {}", "c".repeat(324));
        let boundary_1024_auth = format!("Bearer {}", "d".repeat(835));
        let boundary_1025_auth = format!("Bearer {}", "d".repeat(836));
        let deadline = Instant::now() + Duration::from_secs(5);

        let cases = [
            (
                "reader.example:9000",
                "/read/v1",
                vec![
                    ("X-QWP-Managed-Binding", binding.as_str()),
                    ("Authorization", jwt_auth.as_str()),
                ],
                2114usize,
            ),
            (
                "reader.example:9000",
                "/read/v1",
                vec![("Authorization", boundary_512_auth.as_str())],
                512usize,
            ),
            (
                "reader.example:9000",
                "/read/v1",
                vec![("Authorization", boundary_513_auth.as_str())],
                513usize,
            ),
            (
                "reader.example:9000",
                "/read/v1",
                vec![("Authorization", boundary_1024_auth.as_str())],
                1024usize,
            ),
            (
                "reader.example:9000",
                "/read/v1",
                vec![("Authorization", boundary_1025_auth.as_str())],
                1025usize,
            ),
        ];

        for (host, path, headers, expected_len) in cases {
            let mut stream = RecordingUpgradeStream::new();
            let Ok(hs) = upgrade_discovered_data_plane(&mut stream, host, path, &headers, deadline)
            else {
                panic!("101 upgrade must succeed");
            };
            assert!(hs.leftover.is_empty());

            let req_text = std::str::from_utf8(&stream.written).expect("UTF-8 HTTP request");
            let sec_key = req_text
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .expect("Sec-WebSocket-Key header");
            let exact_len = handshake::request_encoded_len(path, host, sec_key, &headers)
                .expect("exact request length");
            let built = handshake::build_upgrade_request(path, host, sec_key, &headers)
                .expect("build_upgrade_request");

            assert_eq!(exact_len, expected_len);
            assert_eq!(built.len(), expected_len);
            assert_eq!(built.capacity(), expected_len);
            assert_eq!(stream.written.len(), expected_len);
            assert_eq!(stream.written.as_slice(), built.as_slice());
        }
    }
}
