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

//! Strict RFC 6455 discovery WebSocket framing over TLS 1.3 and [`AbortableTcpStream`].

// Partial Cargo feature subsets (such as sender-only builds without egress) leave some
// transport helpers unused; keep full `dead_code` checks active under `#[cfg(test)]`.
#![cfg_attr(not(test), allow(dead_code))]

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::dns::dial_coordinator;
use crate::discovery::os_wait::{AbortableTcpStream, is_abort_io_error};
use crate::discovery::tls::ActiveCoordinatorTls;
use crate::discovery::types::{
    CoordinatorEndpoint, MAX_DISCOVERY_REPLY_BYTES, TlsPeerName, is_valid_lowercase_uuid,
    validate_outbound_http_header, validate_outbound_http_host, validate_outbound_http_path,
};
use crate::discovery::wire::generate_uuid_v4;
use crate::error::{Error, ErrorCode, Result};
use crate::ws::frame::{FrameError, FrameHeader, Opcode, encode_client_frame};
use crate::ws::handshake::{HttpReject, StrictHandshakeError, upgrade_strict};
use crate::ws::mask::MaskKeySource;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Fixed HTTP request target for coordinator discovery upgrades.
pub(crate) const DISCOVERY_PATH: &str = "/v1/discovery";
/// Maximum fragments permitted in one reassembled discovery WebSocket message.
pub(crate) const MAX_DISCOVERY_WS_FRAGMENTS: usize = 1_024;
/// Maximum reassembled payload length of one inbound discovery WebSocket message (64 KiB).
pub(crate) const MAX_DISCOVERY_WS_MESSAGE_BYTES: usize = MAX_DISCOVERY_REPLY_BYTES;
/// Maximum interleaved control frames (`Ping`, `Pong`, `Close`) allowed during one fragmented message.
pub(crate) const MAX_INTERLEAVED_CONTROL_FRAMES: usize = 64;
/// RFC 6455 §5.5 maximum control-frame payload length.
pub(crate) const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;
/// Tight write cap for best-effort WebSocket Close frames so a zero-window peer cannot stall
/// teardown, Raft-fork propagation, or multi-voter rotation.
pub(crate) const BEST_EFFORT_CLOSE_TIMEOUT: Duration = Duration::from_millis(50);

const READ_CHUNK_BYTES: usize = 4_096;
const RECV_COMPACT_THRESHOLD: usize = 4_096;

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

fn coordinator_tls_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::TlsError, msg).with_coordinator_tls_error()
}

/// Returns `true` when `err` wraps a `rustls::Error` anywhere in its error source chain.
///
/// Catches both TLS handshake failures and TLS 1.3 post-handshake alerts (such as mTLS
/// `bad_certificate` or `certificate_required`) surfaced during HTTP upgrade or WS reads.
pub(crate) fn is_tls_io_error(err: &io::Error) -> bool {
    if let Some(src) = err.get_ref() {
        if src.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        let mut cur: Option<&(dyn std::error::Error + 'static)> = src.source();
        while let Some(next) = cur {
            if next.downcast_ref::<rustls::Error>().is_some() {
                return true;
            }
            cur = next.source();
        }
    }
    false
}

/// Validated RFC 6455 Close frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WsCloseFrame {
    pub code: Option<u16>,
    pub reason: String,
}

/// Returns `true` iff `code` is permitted on the wire per RFC 6455 §7.4.1.
pub(crate) fn is_valid_wire_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Validates an inbound RFC 6455 Close frame payload.
///
/// Rejects 1-byte payloads, forbidden wire codes (`1004`, `1005`, `1006`, `1015`, etc.),
/// and non-UTF-8 close reason bytes with a non-fork discovery `ProtocolError`.
pub(crate) fn validate_close_payload(payload: &[u8]) -> Result<WsCloseFrame> {
    if payload.is_empty() {
        return Ok(WsCloseFrame {
            code: None,
            reason: String::new(),
        });
    }
    if payload.len() == 1 {
        return Err(protocol_err(
            "WebSocket Close frame has invalid 1-byte payload",
        ));
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_wire_close_code(code) {
        return Err(protocol_err(format!(
            "WebSocket Close frame has forbidden wire status code {code}"
        )));
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| protocol_err("WebSocket Close frame reason is not valid UTF-8"))?
        .to_string();
    Ok(WsCloseFrame {
        code: Some(code),
        reason,
    })
}

/// Inbound event produced by [`DiscoveryWsStream::recv_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WsInbound {
    Text(String),
    Pong(Vec<u8>),
    Close(WsCloseFrame),
    Eof,
}

/// Error returned while reading from or writing to a discovery WebSocket stream.
#[derive(Debug)]
pub(crate) enum WsRecvError {
    Protocol(Error),
    Tls(Error),
    TimedOut,
    Aborted,
    UnexpectedEof,
    Io(io::Error),
}

fn map_ws_io_error(err: io::Error) -> WsRecvError {
    if is_abort_io_error(&err) {
        return WsRecvError::Aborted;
    }
    if is_tls_io_error(&err) {
        return WsRecvError::Tls(coordinator_tls_err(format!(
            "coordinator TLS stream error: {err}"
        )));
    }
    if err.kind() == io::ErrorKind::TimedOut {
        return WsRecvError::TimedOut;
    }
    WsRecvError::Io(err)
}

/// Error returned while dialing, handshaking TLS 1.3, or upgrading `/v1/discovery`.
#[derive(Debug)]
pub(crate) enum WsConnectError {
    Config(Error),
    Cancelled,
    TimedOut(String),
    PreResponseEof,
    Transport(Error),
    Tls(Error),
    Protocol(Error),
    HttpStatus {
        reject: HttpReject,
        upgrade_request_id: String,
    },
}

fn classify_connect_io_error(err: io::Error, phase: &str) -> WsConnectError {
    if is_abort_io_error(&err) {
        return WsConnectError::Cancelled;
    }
    if is_tls_io_error(&err) {
        return WsConnectError::Tls(coordinator_tls_err(format!(
            "coordinator TLS error during {phase}: {err}"
        )));
    }
    if err.kind() == io::ErrorKind::TimedOut {
        return WsConnectError::TimedOut(format!("coordinator {phase} timed out"));
    }
    WsConnectError::Transport(Error::new(
        ErrorCode::SocketError,
        format!("coordinator I/O error during {phase}: {err}"),
    ))
}

/// TLS 1.3 `Read + Write` stream over [`AbortableTcpStream`].
///
/// Flushes all pending encrypted TLS records to the underlying abortable socket on every
/// `flush()` call so outbound frames never stall inside rustls's write buffer.
pub(crate) struct TlsAbortableStream<'a> {
    tls: rustls::ClientConnection,
    tcp: AbortableTcpStream<'a>,
}

impl<'a> TlsAbortableStream<'a> {
    pub(crate) fn set_deadline(&mut self, deadline: Instant) {
        self.tcp.set_phase_deadline(deadline);
    }

    fn drain_tls_writes(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            let n = self.tls.write_tls(&mut self.tcp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush TLS ciphertext to socket",
                ));
            }
        }
        self.tcp.flush()
    }
}

impl Read for TlsAbortableStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).read(buf)
    }
}

impl Write for TlsAbortableStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain_tls_writes()
    }
}

#[derive(Default)]
struct FragmentReassembly {
    active: bool,
    buf: Vec<u8>,
    fragment_count: usize,
    interleaved_control_frames: usize,
}

impl FragmentReassembly {
    fn reset(&mut self) {
        self.active = false;
        self.buf.clear();
        self.fragment_count = 0;
        self.interleaved_control_frames = 0;
    }
}

/// Strict RFC 6455 Text/Continuation/Close/Ping/Pong WebSocket framing engine.
///
/// Enforces all discovery wire framing invariants before payload allocation:
/// - Rejects Binary frames, masked server frames, non-zero RSV bits, non-minimal lengths,
///   64-bit MSB set, 32-bit length truncation probes, fragmented or oversized control frames,
///   unsolicited continuations, and interleaved data frames.
/// - Caps fragmented messages at `<= 1,024` fragments, `<= 65,536` reassembled bytes, and
///   `<= 64` interleaved control frames per fragmented message.
/// - Validates UTF-8 once on the reassembled payload so multi-byte codepoints split across
///   continuation fragments decode cleanly.
pub(crate) struct DiscoveryWsStream<S> {
    stream: S,
    recv_buf: Vec<u8>,
    recv_pos: usize,
    reassembly: FragmentReassembly,
    mask_source: MaskKeySource,
    send_buf: Vec<u8>,
}

impl<S: Read + Write> DiscoveryWsStream<S> {
    #[cfg(test)]
    pub(crate) fn new(stream: S) -> std::result::Result<Self, WsRecvError> {
        Self::with_leftover(stream, Vec::new())
    }

    pub(crate) fn with_leftover(
        stream: S,
        leftover: Vec<u8>,
    ) -> std::result::Result<Self, WsRecvError> {
        let mask_source = MaskKeySource::new().map_err(|e| {
            WsRecvError::Io(io::Error::other(format!(
                "WebSocket mask entropy unavailable: {e}"
            )))
        })?;
        Ok(Self {
            stream,
            recv_buf: leftover,
            recv_pos: 0,
            reassembly: FragmentReassembly::default(),
            mask_source,
            send_buf: Vec::new(),
        })
    }

    pub(crate) fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Sends a masked RFC 6455 Text frame and flushes the underlying stream.
    pub(crate) fn send_text(&mut self, text: &str) -> std::result::Result<(), WsRecvError> {
        self.send_frame(Opcode::Text, text.as_bytes())
    }

    /// Sends a masked RFC 6455 Ping frame (`<= 125` bytes) and flushes.
    pub(crate) fn send_ping(&mut self, payload: &[u8]) -> std::result::Result<(), WsRecvError> {
        if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(WsRecvError::Protocol(protocol_err(
                "outbound WebSocket Ping payload exceeds 125 bytes",
            )));
        }
        self.send_frame(Opcode::Ping, payload)
    }

    /// Sends a masked RFC 6455 Pong frame (`<= 125` bytes) and flushes.
    pub(crate) fn send_pong(&mut self, payload: &[u8]) -> std::result::Result<(), WsRecvError> {
        if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(WsRecvError::Protocol(protocol_err(
                "outbound WebSocket Pong payload exceeds 125 bytes",
            )));
        }
        self.send_frame(Opcode::Pong, payload)
    }

    /// Sends a masked RFC 6455 Close frame with an optional 2-byte status code.
    pub(crate) fn send_close(&mut self, code: Option<u16>) -> std::result::Result<(), WsRecvError> {
        match code {
            Some(c) => {
                let bytes = c.to_be_bytes();
                self.send_frame(Opcode::Close, &bytes)
            }
            None => self.send_frame(Opcode::Close, &[]),
        }
    }

    fn send_frame(
        &mut self,
        opcode: Opcode,
        payload: &[u8],
    ) -> std::result::Result<(), WsRecvError> {
        let mask = self.mask_source.next_key().map_err(|e| {
            WsRecvError::Io(io::Error::other(format!(
                "WebSocket mask entropy unavailable: {e}"
            )))
        })?;
        self.send_buf.clear();
        let needed = payload.len().checked_add(14).ok_or_else(|| {
            WsRecvError::Protocol(protocol_err("outbound WebSocket frame length overflow"))
        })?;
        self.send_buf.try_reserve(needed).map_err(|_| {
            WsRecvError::Protocol(protocol_err("outbound WebSocket frame allocation failed"))
        })?;
        encode_client_frame(&mut self.send_buf, opcode, mask, payload);
        self.stream
            .write_all(&self.send_buf)
            .map_err(map_ws_io_error)?;
        self.stream.flush().map_err(map_ws_io_error)?;
        Ok(())
    }

    /// Reads the next complete [`WsInbound`] event from the discovery WebSocket stream.
    ///
    /// Automatically replies to inbound `Ping` frames with matching `Pong` frames while
    /// enforcing the `<= 64` interleaved control-frame cap during fragmented messages.
    pub(crate) fn recv_event(&mut self) -> std::result::Result<WsInbound, WsRecvError> {
        loop {
            let available = &self.recv_buf[self.recv_pos..];
            match FrameHeader::parse_rfc6455(available) {
                Ok(header) => {
                    self.validate_header_before_payload(&header)?;

                    let payload_len = usize::try_from(header.payload_len).map_err(|_| {
                        WsRecvError::Protocol(protocol_err(
                            "WebSocket frame payload length exceeds platform address space",
                        ))
                    })?;
                    let frame_total =
                        header.header_len.checked_add(payload_len).ok_or_else(|| {
                            WsRecvError::Protocol(protocol_err(
                                "WebSocket frame total length overflow",
                            ))
                        })?;

                    if self.recv_buf.len() - self.recv_pos < frame_total {
                        if !self.read_more()? {
                            return Err(WsRecvError::UnexpectedEof);
                        }
                        continue;
                    }

                    let payload_start = self.recv_pos + header.header_len;
                    let payload_end = payload_start + payload_len;
                    self.recv_pos = payload_end;

                    match header.opcode {
                        Opcode::Text => {
                            if header.fin {
                                let text =
                                    std::str::from_utf8(&self.recv_buf[payload_start..payload_end])
                                        .map_err(|_| {
                                            WsRecvError::Protocol(protocol_err(
                                                "WebSocket Text frame payload is not valid UTF-8",
                                            ))
                                        })?
                                        .to_string();
                                self.compact_recv_buf();
                                return Ok(WsInbound::Text(text));
                            }

                            // Begin fragmented message; validate UTF-8 once after reassembly.
                            self.reassembly.active = true;
                            self.reassembly.fragment_count = 1;
                            self.reassembly.interleaved_control_frames = 0;
                            self.reassembly.buf.clear();
                            self.reassembly.buf.try_reserve(payload_len).map_err(|_| {
                                WsRecvError::Protocol(protocol_err(
                                    "WebSocket fragment reassembly allocation failed",
                                ))
                            })?;
                            self.reassembly
                                .buf
                                .extend_from_slice(&self.recv_buf[payload_start..payload_end]);
                            self.compact_recv_buf();
                        }
                        Opcode::Continuation => {
                            self.reassembly.fragment_count =
                                self.reassembly.fragment_count.saturating_add(1);
                            self.reassembly.buf.try_reserve(payload_len).map_err(|_| {
                                WsRecvError::Protocol(protocol_err(
                                    "WebSocket fragment reassembly allocation failed",
                                ))
                            })?;
                            self.reassembly
                                .buf
                                .extend_from_slice(&self.recv_buf[payload_start..payload_end]);
                            self.compact_recv_buf();

                            if header.fin {
                                let bytes = std::mem::take(&mut self.reassembly.buf);
                                self.reassembly.reset();
                                let text = String::from_utf8(bytes).map_err(|_| {
                                    WsRecvError::Protocol(protocol_err(
                                        "reassembled WebSocket Text message is not valid UTF-8",
                                    ))
                                })?;
                                return Ok(WsInbound::Text(text));
                            }
                        }
                        Opcode::Ping => {
                            let payload = self.recv_buf[payload_start..payload_end].to_vec();
                            self.compact_recv_buf();
                            if self.reassembly.active {
                                self.reassembly.interleaved_control_frames =
                                    self.reassembly.interleaved_control_frames.saturating_add(1);
                            }
                            self.send_pong(&payload)?;
                        }
                        Opcode::Pong => {
                            let payload = self.recv_buf[payload_start..payload_end].to_vec();
                            self.compact_recv_buf();
                            if self.reassembly.active {
                                self.reassembly.interleaved_control_frames =
                                    self.reassembly.interleaved_control_frames.saturating_add(1);
                            }
                            return Ok(WsInbound::Pong(payload));
                        }
                        Opcode::Close => {
                            let payload = self.recv_buf[payload_start..payload_end].to_vec();
                            self.compact_recv_buf();
                            if self.reassembly.active {
                                self.reassembly.interleaved_control_frames =
                                    self.reassembly.interleaved_control_frames.saturating_add(1);
                            }
                            let close =
                                validate_close_payload(&payload).map_err(WsRecvError::Protocol)?;
                            return Ok(WsInbound::Close(close));
                        }
                        Opcode::Binary => {
                            return Err(WsRecvError::Protocol(protocol_err(
                                "unexpected Binary WebSocket frame on discovery stream",
                            )));
                        }
                    }
                }
                Err(FrameError::Protocol(reason)) => {
                    return Err(WsRecvError::Protocol(protocol_err(reason)));
                }
                Err(FrameError::Incomplete) => {
                    let idle_boundary =
                        self.recv_buf.len() == self.recv_pos && !self.reassembly.active;
                    if !self.read_more()? {
                        if idle_boundary {
                            return Ok(WsInbound::Eof);
                        }
                        return Err(WsRecvError::UnexpectedEof);
                    }
                }
            }
        }
    }

    /// Validates opcode legality, fragmentation transitions, overflow-safe `u64` message length
    /// bounds, and interleaved control-frame caps before reading or allocating frame payloads.
    fn validate_header_before_payload(
        &self,
        header: &FrameHeader,
    ) -> std::result::Result<(), WsRecvError> {
        let max_msg_u64 = MAX_DISCOVERY_WS_MESSAGE_BYTES as u64;
        match header.opcode {
            Opcode::Binary => Err(WsRecvError::Protocol(protocol_err(
                "Binary WebSocket frames are forbidden on discovery streams",
            ))),
            Opcode::Text => {
                if self.reassembly.active {
                    return Err(WsRecvError::Protocol(protocol_err(
                        "interleaved Text data frame received during fragmented WebSocket message",
                    )));
                }
                if header.payload_len > max_msg_u64 {
                    return Err(WsRecvError::Protocol(protocol_err(format!(
                        "WebSocket Text message length {} exceeds {MAX_DISCOVERY_WS_MESSAGE_BYTES}-byte cap",
                        header.payload_len
                    ))));
                }
                Ok(())
            }
            Opcode::Continuation => {
                if !self.reassembly.active {
                    return Err(WsRecvError::Protocol(protocol_err(
                        "unsolicited WebSocket Continuation frame outside fragmented message",
                    )));
                }
                if self.reassembly.fragment_count >= MAX_DISCOVERY_WS_FRAGMENTS {
                    return Err(WsRecvError::Protocol(protocol_err(format!(
                        "fragmented WebSocket message exceeds {MAX_DISCOVERY_WS_FRAGMENTS}-fragment cap"
                    ))));
                }
                let accumulated = self.reassembly.buf.len() as u64;
                let total = accumulated.checked_add(header.payload_len).ok_or_else(|| {
                    WsRecvError::Protocol(protocol_err(
                        "fragmented WebSocket message length overflow",
                    ))
                })?;
                if total > max_msg_u64 {
                    return Err(WsRecvError::Protocol(protocol_err(format!(
                        "reassembled WebSocket message length {total} exceeds {MAX_DISCOVERY_WS_MESSAGE_BYTES}-byte cap"
                    ))));
                }
                Ok(())
            }
            Opcode::Ping | Opcode::Pong | Opcode::Close => {
                if header.payload_len > MAX_CONTROL_PAYLOAD_BYTES as u64 {
                    return Err(WsRecvError::Protocol(protocol_err(
                        "WebSocket control frame payload exceeds 125 bytes",
                    )));
                }
                if self.reassembly.active
                    && self.reassembly.interleaved_control_frames >= MAX_INTERLEAVED_CONTROL_FRAMES
                {
                    return Err(WsRecvError::Protocol(protocol_err(format!(
                        "exceeded {MAX_INTERLEAVED_CONTROL_FRAMES} interleaved control frames per fragmented WebSocket message"
                    ))));
                }
                Ok(())
            }
        }
    }

    fn read_more(&mut self) -> std::result::Result<bool, WsRecvError> {
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.recv_buf.try_reserve(n).map_err(|_| {
                        WsRecvError::Protocol(protocol_err(
                            "WebSocket receive buffer allocation failed",
                        ))
                    })?;
                    self.recv_buf.extend_from_slice(&chunk[..n]);
                    return Ok(true);
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_ws_io_error(e)),
            }
        }
    }

    fn compact_recv_buf(&mut self) {
        if self.recv_pos == self.recv_buf.len() {
            self.recv_buf.clear();
            self.recv_pos = 0;
        } else if self.recv_pos >= RECV_COMPACT_THRESHOLD {
            self.recv_buf.drain(..self.recv_pos);
            self.recv_pos = 0;
        }
    }
}

/// Active TLS 1.3 discovery WebSocket connection established via [`connect_discovery_ws`].
pub(crate) struct DiscoveryWsConnection<'a> {
    ws: DiscoveryWsStream<TlsAbortableStream<'a>>,
    echoed_authority: Option<String>,
    upgrade_request_id: String,
    deadline: Instant,
}

impl<'a> DiscoveryWsConnection<'a> {
    pub(crate) fn echoed_authority(&self) -> Option<&str> {
        self.echoed_authority.as_deref()
    }

    pub(crate) fn upgrade_request_id(&self) -> &str {
        &self.upgrade_request_id
    }

    pub(crate) fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
        self.ws.stream_mut().set_deadline(deadline);
    }

    pub(crate) fn send_text(&mut self, text: &str) -> std::result::Result<(), WsRecvError> {
        self.ws.send_text(text)
    }

    pub(crate) fn send_ping(&mut self, payload: &[u8]) -> std::result::Result<(), WsRecvError> {
        self.ws.send_ping(payload)
    }

    /// Sends a terminal best-effort RFC 6455 Close frame capped at the tighter of the active
    /// stream deadline and [`BEST_EFFORT_CLOSE_TIMEOUT`], preventing zero-window peers from
    /// stalling watch teardown, fork propagation, or multi-voter rotation.
    pub(crate) fn send_close_best_effort(&mut self, code: Option<u16>) {
        let now = Instant::now();
        let cap = now.checked_add(BEST_EFFORT_CLOSE_TIMEOUT).unwrap_or(now);
        let close_deadline = self.deadline.min(cap);
        self.ws.stream_mut().set_deadline(close_deadline);
        let _ = self.ws.send_close(code);
        self.ws.stream_mut().set_deadline(self.deadline);
    }

    pub(crate) fn recv_event(&mut self) -> std::result::Result<WsInbound, WsRecvError> {
        self.ws.recv_event()
    }
}

/// Validates allowlisted `:9093` headers, dials the coordinator, completes a TLS 1.3 handshake,
/// performs strict HTTP/1.1 `101` WebSocket upgrade, and validates any echoed `X-QuestDB-Authority`.
///
/// Only the `:9093` allowlisted headers (`Host`, `Upgrade`, `Connection`, `Sec-WebSocket-Key`,
/// `Sec-WebSocket-Version`, `X-Request-ID`, optional `X-QuestDB-Authority`, optional
/// `X-QuestDB-Identity`) are ever transmitted.
pub(crate) fn connect_discovery_ws<'a>(
    endpoint: &CoordinatorEndpoint,
    tls_bundle: &ActiveCoordinatorTls,
    pinned_authority: Option<&str>,
    addr_offset: &mut usize,
    deadline: Instant,
    abort: &'a LookupAbortHandle,
) -> std::result::Result<DiscoveryWsConnection<'a>, WsConnectError> {
    if abort.is_aborted() {
        return Err(WsConnectError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(WsConnectError::TimedOut(
            "coordinator discovery connect deadline exceeded".to_string(),
        ));
    }

    let host_header = TlsPeerName::format_http_host(&endpoint.host, endpoint.port);
    let upgrade_request_id = generate_uuid_v4().map_err(WsConnectError::Transport)?;

    // Strictly allowlisted :9093 extra headers; never emit QuestDB credentials or X-QWP-* headers.
    let mut extra_headers: Vec<(&str, &str)> = Vec::with_capacity(3);
    extra_headers.push(("X-Request-ID", upgrade_request_id.as_str()));
    if let Some(auth) = pinned_authority {
        extra_headers.push(("X-QuestDB-Authority", auth));
    }
    if let Some(ident) = tls_bundle.identity.as_deref() {
        extra_headers.push(("X-QuestDB-Identity", ident));
    }

    // Validate outbound target and headers before opening any socket.
    validate_outbound_http_path(DISCOVERY_PATH).map_err(WsConnectError::Config)?;
    validate_outbound_http_host(&host_header).map_err(WsConnectError::Config)?;
    for &(name, value) in &extra_headers {
        validate_outbound_http_header(name, value).map_err(WsConnectError::Config)?;
    }

    let dialed = dial_coordinator(&endpoint.host, endpoint.port, addr_offset, deadline, abort)
        .map_err(|err| match err.code() {
            ErrorCode::Cancelled => WsConnectError::Cancelled,
            ErrorCode::ConnectTimeout => WsConnectError::TimedOut(err.msg().to_string()),
            _ => WsConnectError::Transport(err),
        })?;

    let mut tcp = AbortableTcpStream::new(dialed.tcp, deadline, abort).map_err(|err| {
        if err.code() == ErrorCode::Cancelled {
            WsConnectError::Cancelled
        } else {
            WsConnectError::Transport(err)
        }
    })?;

    let mut tls = rustls::ClientConnection::new(
        Arc::clone(&tls_bundle.client_config),
        endpoint.tls_peer_name.server_name(),
    )
    .map_err(|e| {
        WsConnectError::Tls(coordinator_tls_err(format!(
            "failed to initialize coordinator TLS 1.3 connection: {e}"
        )))
    })?;

    // Complete TLS 1.3 handshake before writing any HTTP upgrade bytes.
    while tls.is_handshaking() {
        if let Err(e) = tls.complete_io(&mut tcp) {
            return Err(classify_connect_io_error(e, "TLS handshake"));
        }
    }
    if tls.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(WsConnectError::Tls(coordinator_tls_err(
            "coordinator connection did not negotiate TLS 1.3",
        )));
    }

    let mut tls_stream = TlsAbortableStream { tls, tcp };
    let handshake = match upgrade_strict(
        &mut tls_stream,
        &host_header,
        DISCOVERY_PATH,
        &extra_headers,
        deadline,
    ) {
        Ok(hs) => hs,
        Err(StrictHandshakeError::Config(err)) => return Err(WsConnectError::Config(err)),
        Err(StrictHandshakeError::PreResponseEof) => return Err(WsConnectError::PreResponseEof),
        Err(StrictHandshakeError::Protocol(msg)) => {
            return Err(WsConnectError::Protocol(protocol_err(msg)));
        }
        Err(StrictHandshakeError::HttpStatus(reject)) => {
            return Err(WsConnectError::HttpStatus {
                reject,
                upgrade_request_id,
            });
        }
        Err(StrictHandshakeError::Io(e)) => {
            return Err(classify_connect_io_error(e, "HTTP upgrade"));
        }
    };

    let echoed_authority = match handshake.headers.find_unique_ci("X-QuestDB-Authority") {
        Ok(None) => None,
        Ok(Some(val)) => {
            if !is_valid_lowercase_uuid(val) {
                return Err(WsConnectError::Protocol(protocol_err(
                    "HTTP 101 X-QuestDB-Authority header is not a valid 36-character lowercase UUID",
                )));
            }
            Some(val.to_string())
        }
        Err(_) => {
            return Err(WsConnectError::Protocol(protocol_err(
                "duplicate X-QuestDB-Authority header on HTTP 101 response",
            )));
        }
    };

    let ws =
        DiscoveryWsStream::with_leftover(tls_stream, handshake.leftover).map_err(
            |err| match err {
                WsRecvError::Protocol(e) => WsConnectError::Protocol(e),
                WsRecvError::Tls(e) => WsConnectError::Tls(e),
                WsRecvError::Aborted => WsConnectError::Cancelled,
                WsRecvError::TimedOut => {
                    WsConnectError::TimedOut("WebSocket initialization timed out".to_string())
                }
                WsRecvError::UnexpectedEof => WsConnectError::PreResponseEof,
                WsRecvError::Io(e) => classify_connect_io_error(e, "WebSocket setup"),
            },
        )?;

    Ok(DiscoveryWsConnection {
        ws,
        echoed_authority,
        upgrade_request_id,
        deadline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws::mask::apply_mask;
    use std::io::Cursor;

    struct MockStream {
        incoming: Cursor<Vec<u8>>,
        outgoing: Vec<u8>,
        max_read_chunk: usize,
    }

    impl MockStream {
        fn new(incoming: Vec<u8>) -> Self {
            Self {
                incoming: Cursor::new(incoming),
                outgoing: Vec::new(),
                max_read_chunk: usize::MAX,
            }
        }

        fn with_chunk_size(incoming: Vec<u8>, max_read_chunk: usize) -> Self {
            Self {
                incoming: Cursor::new(incoming),
                outgoing: Vec::new(),
                max_read_chunk,
            }
        }
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let cap = buf.len().min(self.max_read_chunk);
            self.incoming.read(&mut buf[..cap])
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.outgoing.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn push_server_frame(out: &mut Vec<u8>, fin: bool, opcode: u8, payload: &[u8]) {
        let b0 = if fin { 0x80 | opcode } else { opcode };
        out.push(b0);
        let len = payload.len();
        if len <= 125 {
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
    }

    fn decode_client_frame(raw: &[u8]) -> (u8, Vec<u8>) {
        assert!(raw.len() >= 6, "client frame too short");
        let b0 = raw[0];
        let b1 = raw[1];
        assert_ne!(b0 & 0x80, 0, "client frame must set FIN=1");
        assert_ne!(b1 & 0x80, 0, "client frame must set MASK=1");
        let len_field = b1 & 0x7F;
        let (len, hdr_len) = match len_field {
            0..=125 => (len_field as usize, 2),
            126 => (u16::from_be_bytes([raw[2], raw[3]]) as usize, 4),
            127 => (
                u64::from_be_bytes([
                    raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
                ]) as usize,
                10,
            ),
            _ => unreachable!(),
        };
        let mask = [
            raw[hdr_len],
            raw[hdr_len + 1],
            raw[hdr_len + 2],
            raw[hdr_len + 3],
        ];
        let mut payload = raw[hdr_len + 4..hdr_len + 4 + len].to_vec();
        apply_mask(&mut payload, mask, 0);
        (b0 & 0x0F, payload)
    }

    fn assert_non_fork_protocol(err: WsRecvError) {
        let WsRecvError::Protocol(e) = err else {
            panic!("expected WsRecvError::Protocol, got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::ProtocolError);
        assert!(e.is_discovery_protocol_error());
        assert!(!e.is_raft_history_fork());
    }

    #[test]
    fn accepts_text_frames_up_to_64kib_and_reassembles_split_multibyte_utf8() {
        // 1. Exact 65,536-byte unfragmented Text message (requires 64-bit length encoding).
        let max_text = "a".repeat(MAX_DISCOVERY_WS_MESSAGE_BYTES);
        let mut wire = Vec::new();
        push_server_frame(&mut wire, true, 0x1, max_text.as_bytes());
        let mut ws = DiscoveryWsStream::new(MockStream::new(wire)).unwrap();
        assert_eq!(ws.recv_event().unwrap(), WsInbound::Text(max_text));
        assert_eq!(ws.recv_event().unwrap(), WsInbound::Eof);

        // 2. 4-byte UTF-8 codepoint (U+1F980 crab) split 1 byte per fragment across 4 frames,
        //    plus 1-byte TCP reads to stress incremental header/payload reassembly.
        let crab = "hi-\u{1F980}-end";
        let bytes = crab.as_bytes();
        let mut wire = Vec::new();
        push_server_frame(&mut wire, false, 0x1, &bytes[..4]); // "hi-" + first byte of crab
        push_server_frame(&mut wire, false, 0x0, &bytes[4..5]); // 2nd byte
        push_server_frame(&mut wire, false, 0x0, &bytes[5..6]); // 3rd byte
        push_server_frame(&mut wire, true, 0x0, &bytes[6..]); // 4th byte + "-end"
        let mut ws = DiscoveryWsStream::new(MockStream::with_chunk_size(wire, 1)).unwrap();
        assert_eq!(ws.recv_event().unwrap(), WsInbound::Text(crab.to_string()));
    }

    #[test]
    fn accepts_exact_1024_fragments_and_rejects_1025th_fragment() {
        // Exactly 1,024 fragments succeeds.
        let mut ok_wire = Vec::new();
        push_server_frame(&mut ok_wire, false, 0x1, b"x");
        for _ in 1..1_023 {
            push_server_frame(&mut ok_wire, false, 0x0, b"x");
        }
        push_server_frame(&mut ok_wire, true, 0x0, b"x");
        let mut ws = DiscoveryWsStream::new(MockStream::new(ok_wire)).unwrap();
        assert_eq!(
            ws.recv_event().unwrap(),
            WsInbound::Text("x".repeat(MAX_DISCOVERY_WS_FRAGMENTS))
        );

        // 1,025th fragment fails closed on its header before reading payload.
        let mut bad_wire = Vec::new();
        push_server_frame(&mut bad_wire, false, 0x1, b"x");
        for _ in 1..1_024 {
            push_server_frame(&mut bad_wire, false, 0x0, b"x");
        }
        // Only the 2-byte header of fragment #1,025 (no payload bytes).
        bad_wire.extend_from_slice(&[0x80, 0x01]);
        let mut ws = DiscoveryWsStream::new(MockStream::new(bad_wire)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());
    }

    #[test]
    fn rejects_hostile_rfc6455_headers_and_32bit_truncation_probes_before_allocation() {
        let hostile_headers: &[(&str, &[u8])] = &[
            ("binary frame", &[0x82, 0x02, b'o', b'k']),
            ("masked server frame", &[0x81, 0x81, 1, 2, 3, 4, b'a']),
            ("rsv1 bit set", &[0xC1, 0x01, b'a']),
            ("rsv2 bit set", &[0xA1, 0x01, b'a']),
            ("rsv3 bit set", &[0x91, 0x01, b'a']),
            ("non-minimal 16-bit len < 126", &[0x81, 126, 0x00, 125]),
            (
                "non-minimal 64-bit len <= 0xFFFF",
                &[0x81, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF],
            ),
            ("64-bit MSB set", &[0x81, 127, 0x80, 0, 0, 0, 0, 0, 0, 0x01]),
            (
                "32-bit truncation probe 0x0000_0001_0000_0005",
                &[0x81, 127, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05],
            ),
            (
                "single Text frame 65,537 bytes (header only)",
                &[0x81, 127, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01],
            ),
            ("fragmented Ping", &[0x09, 0x00]),
            ("oversized Ping control frame", &[0x89, 126, 0x00, 126]),
            ("unsolicited Continuation frame", &[0x80, 0x01, b'a']),
            ("reserved opcode 0x3", &[0x83, 0x00]),
        ];

        for &(label, raw) in hostile_headers {
            let mut ws = DiscoveryWsStream::new(MockStream::new(raw.to_vec())).unwrap();
            let err = ws
                .recv_event()
                .expect_err(&format!("expected rejection for {label}"));
            assert_non_fork_protocol(err);
        }

        // Interleaved Text frame mid-fragmentation.
        let mut interleaved = Vec::new();
        push_server_frame(&mut interleaved, false, 0x1, b"part1");
        push_server_frame(&mut interleaved, true, 0x1, b"illegal");
        let mut ws = DiscoveryWsStream::new(MockStream::new(interleaved)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());

        // Multi-fragment accumulated size 65,537 bytes rejected on continuation header before payload.
        let mut oversize_frag = Vec::new();
        push_server_frame(&mut oversize_frag, false, 0x1, &vec![b'a'; 60_000]);
        // Continuation claiming 5,537 bytes (60,000 + 5,537 = 65,537 > 65,536), header only.
        let ext_len = 5_537u16.to_be_bytes();
        oversize_frag.extend_from_slice(&[0x80, 126, ext_len[0], ext_len[1]]);
        let mut ws = DiscoveryWsStream::new(MockStream::new(oversize_frag)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());

        // Invalid UTF-8 in single Text frame and in reassembled fragmented message.
        let mut bad_utf8_single = Vec::new();
        push_server_frame(&mut bad_utf8_single, true, 0x1, &[0xFF, 0xFE]);
        let mut ws = DiscoveryWsStream::new(MockStream::new(bad_utf8_single)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());

        let mut bad_utf8_frag = Vec::new();
        push_server_frame(&mut bad_utf8_frag, false, 0x1, &[0xE2, 0x82]); // truncated 3-byte UTF-8
        push_server_frame(&mut bad_utf8_frag, true, 0x0, b"x");
        let mut ws = DiscoveryWsStream::new(MockStream::new(bad_utf8_frag)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());
    }

    #[test]
    fn enforces_64_interleaved_control_frame_cap_and_echoes_server_pings() {
        // Exactly 64 interleaved Pings inside one fragmented message succeeds and replies with 64 Pongs.
        let mut ok_wire = Vec::new();
        push_server_frame(&mut ok_wire, false, 0x1, b"hello ");
        for i in 0..MAX_INTERLEAVED_CONTROL_FRAMES {
            push_server_frame(&mut ok_wire, true, 0x9, &[i as u8]);
        }
        push_server_frame(&mut ok_wire, true, 0x0, b"world");

        let mut ws = DiscoveryWsStream::new(MockStream::new(ok_wire)).unwrap();
        assert_eq!(
            ws.recv_event().unwrap(),
            WsInbound::Text("hello world".to_string())
        );
        // Verify 64 masked Pong replies (each 2 hdr + 4 mask + 1 payload = 7 bytes).
        let out = &ws.stream_mut().outgoing;
        assert_eq!(out.len(), MAX_INTERLEAVED_CONTROL_FRAMES * 7);
        for i in 0..MAX_INTERLEAVED_CONTROL_FRAMES {
            let (opcode, payload) = decode_client_frame(&out[i * 7..(i + 1) * 7]);
            assert_eq!(opcode, 0xA);
            assert_eq!(payload, vec![i as u8]);
        }

        // 65th interleaved Ping fails closed on its header.
        let mut too_many_pings = Vec::new();
        push_server_frame(&mut too_many_pings, false, 0x1, b"a");
        for i in 0..=MAX_INTERLEAVED_CONTROL_FRAMES {
            push_server_frame(&mut too_many_pings, true, 0x9, &[i as u8]);
        }
        push_server_frame(&mut too_many_pings, true, 0x0, b"b");
        let mut ws = DiscoveryWsStream::new(MockStream::new(too_many_pings)).unwrap();
        assert_non_fork_protocol(ws.recv_event().unwrap_err());

        // 64 interleaved Pongs + 1 interleaved Close (total 65) fails closed while preserving fragment state.
        let mut pongs_then_close = Vec::new();
        push_server_frame(&mut pongs_then_close, false, 0x1, b"a");
        for i in 0..MAX_INTERLEAVED_CONTROL_FRAMES {
            push_server_frame(&mut pongs_then_close, true, 0xA, &[i as u8]);
        }
        push_server_frame(&mut pongs_then_close, true, 0x8, &1000u16.to_be_bytes());
        let mut ws = DiscoveryWsStream::new(MockStream::new(pongs_then_close)).unwrap();
        for i in 0..MAX_INTERLEAVED_CONTROL_FRAMES {
            assert_eq!(ws.recv_event().unwrap(), WsInbound::Pong(vec![i as u8]));
        }
        assert_non_fork_protocol(ws.recv_event().unwrap_err());
    }

    #[test]
    fn validates_close_payloads_per_rfc6455_contract() {
        // Bare Close (0 bytes) is valid.
        assert_eq!(
            validate_close_payload(&[]).unwrap(),
            WsCloseFrame {
                code: None,
                reason: String::new(),
            }
        );

        // Valid wire codes and UTF-8 reason.
        for code in [
            1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999,
        ] {
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend_from_slice(b"closing");
            let parsed = validate_close_payload(&payload).unwrap();
            assert_eq!(parsed.code, Some(code));
            assert_eq!(parsed.reason, "closing");
        }

        // 1-byte Close payload rejected.
        let err = validate_close_payload(&[0x03]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());

        // Forbidden wire Close codes rejected.
        for bad_code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535] {
            let err = validate_close_payload(&bad_code.to_be_bytes())
                .expect_err(&format!("expected Close code {bad_code} to be rejected"));
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }

        // Non-UTF-8 Close reason rejected.
        let mut bad_reason = 1000u16.to_be_bytes().to_vec();
        bad_reason.extend_from_slice(&[0xC3, 0x28]);
        let err = validate_close_payload(&bad_reason).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
    }

    #[test]
    fn outbound_text_ping_and_close_frames_are_masked_and_bounded() {
        let mut ws = DiscoveryWsStream::new(MockStream::new(Vec::new())).unwrap();
        ws.send_text(r#"{"format":"mc/1"}"#).unwrap();
        let (op, body) = decode_client_frame(&ws.stream_mut().outgoing);
        assert_eq!(op, 0x1);
        assert_eq!(body, br#"{"format":"mc/1"}"#);

        ws.stream_mut().outgoing.clear();
        let ping_payload = 42u64.to_be_bytes();
        ws.send_ping(&ping_payload).unwrap();
        let (op, body) = decode_client_frame(&ws.stream_mut().outgoing);
        assert_eq!(op, 0x9);
        assert_eq!(body, ping_payload);

        // Oversized Ping/Pong (> 125 bytes) fails closed.
        assert_non_fork_protocol(ws.send_ping(&[0u8; 126]).unwrap_err());
        assert_non_fork_protocol(ws.send_pong(&[0u8; 126]).unwrap_err());

        ws.stream_mut().outgoing.clear();
        ws.send_close(Some(1000)).unwrap();
        let (op, body) = decode_client_frame(&ws.stream_mut().outgoing);
        assert_eq!(op, 0x8);
        assert_eq!(body, 1000u16.to_be_bytes());
    }
}
