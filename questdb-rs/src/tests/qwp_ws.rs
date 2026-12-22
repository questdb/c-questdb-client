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

//! Integration tests for the QWP/WebSocket sync sender. Stands up a minimal
//! in-process server that performs the HTTP upgrade and round-trips a single
//! QWP message, and asserts the wire bytes for the simplest case.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::ErrorCode;
use crate::ingress::sender::fail_next_catch_up_allocation_for_test;
use crate::ingress::sender::has_any_sfa_file as slot_has_sfa_file;
use crate::ingress::sender::qwp_ws::fail_next_recovered_dict_copy_for_test;
use crate::ingress::{
    Buffer, ColumnName, Protocol, QwpWsEncodeScratch, QwpWsErrorCategory, QwpWsErrorPolicy,
    QwpWsProgress, SenderBuilder, SymbolGlobalDict, TableName, TimestampNanos,
};
// `ProtocolVersion` is only referenced by the HTTP-gated sibling-sender checks
// below, so gate the import to avoid an unused-import warning when the
// qwp-ws sender is built without `sync-sender-http` (e.g. run_all_tests.py).
#[cfg(feature = "sync-sender-http")]
use crate::ingress::ProtocolVersion;
use crate::ws::frame::OPCODE_CLOSE;

pub(crate) const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const FIRST_WIRE_SEQUENCE: u64 = 0;
const QWP_STATUS_OK: u8 = 0x00;
const QWP_STATUS_DURABLE_ACK: u8 = 0x02;
const QWP_STATUS_LOCAL_DURABLE_ACK: u8 = 0x0E;
const QWP_STATUS_SCHEMA_MISMATCH: u8 = 0x03;
const QWP_STATUS_PARSE_ERROR: u8 = 0x05;
const QWP_STATUS_WRITE_ERROR: u8 = 0x09;
const QWP_STATUS_NOT_WRITABLE: u8 = 0x0C;
const QWP_WS_PUBLIC_BENCH_DEFAULT_ROWS: usize = 20_000_000;
const QWP_WS_PUBLIC_BENCH_DEFAULT_BATCH_SIZE: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProgressCase {
    Background,
    Manual,
}

impl ProgressCase {
    fn name(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Manual => "manual",
        }
    }
}

fn build_qwp_ws_sender_from_builder(
    progress: ProgressCase,
    builder: SenderBuilder,
) -> crate::ingress::Sender {
    match progress {
        ProgressCase::Background => builder.build().unwrap(),
        ProgressCase::Manual => builder
            .qwp_ws_progress(QwpWsProgress::Manual)
            .unwrap()
            .build()
            .unwrap(),
    }
}

fn build_qwp_ws_sender(progress: ProgressCase, port: u16) -> crate::ingress::Sender {
    build_qwp_ws_sender_from_builder(
        progress,
        SenderBuilder::new(Protocol::Ws, "127.0.0.1", port),
    )
}

// ---------- mock server ----------

struct MockResult {
    request_lines: Vec<String>,
    received_frames: Vec<Vec<u8>>,
}

pub(crate) fn read_request_until_blank<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

/// True for the errors a read or write hits when the client has closed its end
/// of the connection. Tests drop their sender while the mock server is still
/// running, so this is a normal thing for a mock to see. Which of these kinds
/// comes back depends on the platform and on the timing.
fn client_went_away(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

pub(crate) fn parse_header(req: &str, name: &str) -> Option<String> {
    for line in req.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

pub(crate) fn read_frame<S: Read>(stream: &mut S) -> std::io::Result<(bool, u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len_short = hdr[1] & 0x7F;
    let payload_len = match len_short {
        126 => {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b)?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b)?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok((fin, opcode, payload))
}

pub(crate) fn write_server_binary_frame<S: Write>(
    stream: &mut S,
    payload: &[u8],
) -> std::io::Result<()> {
    // FIN | binary, no mask (server→client).
    let mut frame = vec![0x82];
    let plen = payload.len();
    if plen <= 125 {
        frame.push(plen as u8);
    } else if plen <= 0xFFFF {
        frame.push(126);
        frame.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(plen as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame)
}

pub(crate) fn perform_server_upgrade(stream: &mut TcpStream) -> std::io::Result<Vec<String>> {
    perform_server_upgrade_with_version(stream, 1)
}

/// Like [`perform_server_upgrade`] but advertises `X-QWP-Durable-Ack: enabled`,
/// which the durable-ACK runner requires before it will request durable
/// confirmation. Sets the same read/write timeouts as `perform_server_upgrade`.
pub(crate) fn perform_server_upgrade_durable(
    stream: &mut TcpStream,
) -> std::io::Result<Vec<String>> {
    perform_server_upgrade_with_durable_tier(stream, MOCK_DURABLE_ON)
}

/// Like [`perform_server_upgrade_durable`] but grants `tier` instead of `on`.
pub(crate) fn perform_server_upgrade_with_durable_tier(
    stream: &mut TcpStream,
    tier: MockDurableTier,
) -> std::io::Result<Vec<String>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(upgrade_mock_stream_with_durable_ack(stream, Some(tier)))
}

/// Like [`perform_server_upgrade`] but advertises an arbitrary
/// `X-QWP-Version`. The egress reader skips the `SERVER_INFO` read and the
/// role check when the negotiated version is `0`, which lets a park-only
/// mock satisfy `Reader::from_conf` without emitting a `SERVER_INFO` frame.
pub(crate) fn perform_server_upgrade_with_version(
    stream: &mut TcpStream,
    version: u8,
) -> std::io::Result<Vec<String>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let req_bytes = read_request_until_blank(stream)?;
    let req = String::from_utf8_lossy(&req_bytes).to_string();
    let request_lines: Vec<String> = req
        .split("\r\n")
        .take_while(|l| !l.is_empty())
        .map(String::from)
        .collect();

    let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
    let accept = compute_accept(&key);

    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         X-QWP-Version: {version}\r\n\
         \r\n"
    );
    stream.write_all(response.as_bytes())?;
    Ok(request_lines)
}

/// Write a minimal `SERVER_INFO` frame: the first server→client frame an
/// egress [`crate::egress::Reader`] consumes after the upgrade when the
/// negotiated version is `>= 1`. Role is `Standalone` with `capabilities=0`
/// (no zone trailer), which a `target=any` reader accepts. Emitted as an
/// unmasked WS binary message. Bytes are written by hand (mirroring
/// `egress::server_event::decode_server_info` + `egress::wire::header`) so
/// the helper stays self-contained.
#[cfg(feature = "sync-reader-qwp-ws")]
pub(crate) fn write_server_info_frame(stream: &mut TcpStream) -> std::io::Result<()> {
    // SERVER_INFO payload.
    let mut payload = Vec::new();
    payload.push(0x18); // MsgKind::ServerInfo
    payload.push(0x00); // role = Standalone
    payload.extend_from_slice(&1u64.to_le_bytes()); // epoch
    payload.extend_from_slice(&0u32.to_le_bytes()); // capabilities (no CAP_ZONE)
    payload.extend_from_slice(&0i64.to_le_bytes()); // server_wall_ns
    payload.extend_from_slice(&0u16.to_le_bytes()); // cluster_id length = 0
    payload.extend_from_slice(&0u16.to_le_bytes()); // node_id length = 0

    // 12-byte QWP1 frame header wrapping the payload.
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(b"QWP1");
    frame.push(1); // version
    frame.push(0); // flags
    frame.extend_from_slice(&0u16.to_le_bytes()); // table_count = 0
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);

    write_server_frame(stream, 0x2, &frame, false)
}

pub(crate) fn write_server_frame<S: Write>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
    masked: bool,
) -> std::io::Result<()> {
    let mut frame = vec![0x80 | (opcode & 0x0F)];
    let mask_bit = if masked { 0x80 } else { 0 };
    let plen = payload.len();
    if plen <= 125 {
        frame.push(mask_bit | plen as u8);
    } else if plen <= 0xFFFF {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(plen as u64).to_be_bytes());
    }

    if masked {
        let mask = [0u8; 4];
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(*byte ^ mask[index & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }

    stream.write_all(&frame)
}

fn write_server_close_frame(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
) -> std::io::Result<()> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());

    let mut frame = vec![0x88];
    let plen = payload.len();
    if plen <= 125 {
        frame.push(plen as u8);
    } else {
        frame.push(126);
        frame.extend_from_slice(&(plen as u16).to_be_bytes());
    }
    frame.extend_from_slice(&payload);
    stream.write_all(&frame)
}

/// Write a server-origin frame with a caller-controlled first byte
/// (FIN | RSV1..3 | opcode). Used to construct deliberately malformed frames
/// — FIN=0 for fragmentation, RSV bits set without extensions, exotic
/// opcodes, undersized close payloads, etc.
fn write_raw_ws_frame(stream: &mut TcpStream, byte0: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut frame = vec![byte0];
    let plen = payload.len();
    if plen <= 125 {
        frame.push(plen as u8);
    } else if plen <= 0xFFFF {
        frame.push(126);
        frame.extend_from_slice(&(plen as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(plen as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame)
}

pub(crate) fn write_qwp_ok_response(stream: &mut TcpStream, wire_seq: u64) -> std::io::Result<()> {
    let mut ok = Vec::new();
    ok.push(QWP_STATUS_OK);
    ok.extend_from_slice(&wire_seq.to_le_bytes());
    append_table_seq_txns(&mut ok, &[]);
    write_server_binary_frame(stream, &ok)
}

pub(crate) fn write_qwp_ok_response_with_table_entries<S: Write>(
    stream: &mut S,
    wire_seq: u64,
    entries: &[(&str, i64)],
) -> std::io::Result<()> {
    let mut ok = Vec::new();
    ok.push(QWP_STATUS_OK);
    ok.extend_from_slice(&wire_seq.to_le_bytes());
    append_table_seq_txns(&mut ok, entries);
    write_server_binary_frame(stream, &ok)
}

pub(crate) fn write_qwp_durable_ack_response(
    stream: &mut TcpStream,
    entries: &[(&str, i64)],
) -> std::io::Result<()> {
    write_qwp_durable_ack_response_with_status(stream, QWP_STATUS_DURABLE_ACK, entries)
}

/// Write a durable ack with status `status`: replicated (`0x02`) or local (`0x0E`).
pub(crate) fn write_qwp_durable_ack_response_with_status<S: Write>(
    stream: &mut S,
    status: u8,
    entries: &[(&str, i64)],
) -> std::io::Result<()> {
    let mut ack = Vec::new();
    ack.push(status);
    append_table_seq_txns(&mut ack, entries);
    write_server_binary_frame(stream, &ack)
}

fn append_table_seq_txns(payload: &mut Vec<u8>, entries: &[(&str, i64)]) {
    payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (table, seq_txn) in entries {
        payload.extend_from_slice(&(table.len() as u16).to_le_bytes());
        payload.extend_from_slice(table.as_bytes());
        payload.extend_from_slice(&seq_txn.to_le_bytes());
    }
}

pub(crate) fn write_qwp_error_response(
    stream: &mut TcpStream,
    status: u8,
    wire_seq: u64,
    msg: &[u8],
) -> std::io::Result<()> {
    let mut err = Vec::new();
    err.push(status);
    err.extend_from_slice(&wire_seq.to_le_bytes());
    err.extend_from_slice(&(msg.len() as u16).to_le_bytes());
    err.extend_from_slice(msg);
    write_server_binary_frame(stream, &err)
}

pub(crate) fn compute_accept(key_b64: &str) -> String {
    use base64ct::{Base64, Encoding};
    let combined = format!("{key_b64}{WS_GUID}");
    let digest = sha1(combined.as_bytes());
    Base64::encode_string(&digest)
}

fn upgrade_mock_stream(stream: &mut TcpStream) -> Vec<String> {
    upgrade_mock_stream_with_durable_ack(stream, None)
}

/// The durable-ack tier a mock server grants: the `X-QWP-Request-Durable-Ack`
/// value it expects, the `X-QWP-Durable-Ack` value it echoes back only when the
/// request carries that value, and the status byte of its durable acks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MockDurableTier {
    pub(crate) request: &'static str,
    pub(crate) echo: &'static str,
    pub(crate) ack_status: u8,
}

pub(crate) const MOCK_DURABLE_ON: MockDurableTier = MockDurableTier {
    request: "true",
    echo: "enabled",
    ack_status: QWP_STATUS_DURABLE_ACK,
};

pub(crate) const MOCK_DURABLE_LOCAL: MockDurableTier = MockDurableTier {
    request: "local",
    echo: "local",
    ack_status: QWP_STATUS_LOCAL_DURABLE_ACK,
};

/// Grants `local` but sends only replicated acks, which a `local` sender
/// ignores: its frames are OK'd but never become locally durable.
pub(crate) const MOCK_DURABLE_LOCAL_WITH_REPLICATED_ACKS: MockDurableTier = MockDurableTier {
    ack_status: QWP_STATUS_DURABLE_ACK,
    ..MOCK_DURABLE_LOCAL
};

pub(crate) fn upgrade_mock_stream_with_durable_ack<S: Read + Write>(
    stream: &mut S,
    durable_ack: Option<MockDurableTier>,
) -> Vec<String> {
    try_upgrade_mock_stream_with_durable_ack(stream, durable_ack)
        .unwrap()
        .expect("client closed before sending the WS upgrade request")
}

/// Same as [`upgrade_mock_stream`], but returns `None` if the client closed the
/// connection before it finished sending the request. A client that keeps
/// reconnecting can open a connection and then walk away from it without
/// sending anything, and a mock server that is still accepting will pick that
/// one up. Dropping the sender at the end of a test is the usual cause.
///
/// A request that does arrive in full, but without a `Sec-WebSocket-Key`
/// header, still panics: that means the client is broken.
fn try_upgrade_mock_stream(stream: &mut TcpStream) -> std::io::Result<Option<Vec<String>>> {
    try_upgrade_mock_stream_with_durable_ack(stream, None)
}

fn try_upgrade_mock_stream_with_durable_ack<S: Read + Write>(
    stream: &mut S,
    durable_ack: Option<MockDurableTier>,
) -> std::io::Result<Option<Vec<String>>> {
    let req_bytes = read_request_until_blank(stream)?;
    // The read above stops at the blank line that ends the request, or at the
    // end of the input if the client closed first. So the blank line is what
    // tells a complete request from one that was cut short.
    if !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        return Ok(None);
    }
    let req = String::from_utf8_lossy(&req_bytes).to_string();
    let request_lines: Vec<String> = req
        .split("\r\n")
        .take_while(|l| !l.is_empty())
        .map(String::from)
        .collect();
    let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
    let accept = compute_accept(&key);
    let requested = parse_header(&req, "X-QWP-Request-Durable-Ack");
    let durable_ack_header = match durable_ack {
        Some(tier) if requested.as_deref() == Some(tier.request) => {
            format!("X-QWP-Durable-Ack: {}\r\n", tier.echo)
        }
        _ => String::new(),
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
    stream.write_all(response.as_bytes())?;
    Ok(Some(request_lines))
}

fn upgrade_mock_stream_with_version(stream: &mut TcpStream, version: u8) -> Vec<String> {
    let req_bytes = read_request_until_blank(stream).unwrap();
    let req = String::from_utf8_lossy(&req_bytes).to_string();
    let request_lines: Vec<String> = req
        .split("\r\n")
        .take_while(|l| !l.is_empty())
        .map(String::from)
        .collect();
    let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
    let accept = compute_accept(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         X-QWP-Version: {version}\r\n\
         \r\n"
    );
    stream.write_all(response.as_bytes()).unwrap();
    request_lines
}

fn upgrade_mock_stream_without_upgrade_header(stream: &mut TcpStream) {
    let req_bytes = read_request_until_blank(stream).unwrap();
    let req = String::from_utf8_lossy(&req_bytes).to_string();
    let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
    let accept = compute_accept(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         X-QWP-Version: 1\r\n\
         \r\n"
    );
    stream.write_all(response.as_bytes()).unwrap();
}

// Mirror of the production SHA-1 used by the sender, reproduced here to
// validate the upgrade handshake from the server side without poking at
// internals. ~50 lines is cheaper than another dependency.
pub(crate) fn sha1(input: &[u8]) -> [u8; 20] {
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    );
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut p = Vec::with_capacity(input.len() + 64);
    p.extend_from_slice(input);
    p.push(0x80);
    while p.len() % 64 != 56 {
        p.push(0);
    }
    p.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in p.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
    }
    out
}

/// Accept exactly one connection, do the upgrade, read frames, and return them
/// to the test thread. The first frame received is replied to with an OK
/// response (status=0x00, sequence=0, table_count=0).
fn spawn_mock_server() -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request_lines = perform_server_upgrade(&mut stream).unwrap();

        // Tolerate a client that closes after the handshake without sending a
        // frame (locally-rejected flush, teardown on drop): a hangup is a clean
        // end-of-client, not a reason to panic this detached thread.
        let mut received_frames = Vec::new();
        if let Ok((_fin, _opcode, payload)) = read_frame(&mut stream) {
            received_frames.push(payload);
            let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE);
        }

        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
        // Hold the connection open briefly so the client side reads the reply.
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

/// Like [`spawn_mock_server`] but for a recovered (file-mode) slot: delta mode
/// re-registers the slot's symbol dictionary with a table-less catch-up frame
/// (wire seq 0) before the replayed data frame (wire seq 1). Reads past the
/// catch-up and acks the data frame so `close_drain` can complete; records only
/// the data frame in `received_frames`.
fn spawn_recovery_mock_server() -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request_lines = perform_server_upgrade(&mut stream).unwrap();

        let mut received_frames = Vec::new();
        if read_frame(&mut stream).is_ok()
            && let Ok((_fin, _opcode, payload)) = read_frame(&mut stream)
        {
            received_frames.push(payload);
            let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE + 1);
        }

        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

fn spawn_one_response_server(response: MockQwpResponse) -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request_lines = perform_server_upgrade(&mut stream).unwrap();

        let mut received_frames = Vec::new();
        if let Ok((_fin, _opcode, payload)) = read_frame(&mut stream) {
            received_frames.push(payload);
            let _ = write_mock_qwp_response(&mut stream, response);
        }

        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

fn spawn_401_then_response_server() -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let request = read_request_until_blank(&mut first).unwrap();
        let request_lines = String::from_utf8_lossy(&request)
            .split("\r\n")
            .take_while(|line| !line.is_empty())
            .map(String::from)
            .collect();
        first
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        tx.send(MockResult {
            request_lines,
            received_frames: Vec::new(),
        })
        .unwrap();

        let (mut second, _) = listener.accept().unwrap();
        let request_lines = perform_server_upgrade(&mut second).unwrap();
        let mut received_frames = Vec::new();
        if let Ok((_fin, _opcode, payload)) = read_frame(&mut second) {
            received_frames.push(payload);
            let _ = write_qwp_error_response(
                &mut second,
                QWP_STATUS_SCHEMA_MISMATCH,
                FIRST_WIRE_SEQUENCE,
                b"done",
            );
        }
        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
    });
    (port, rx)
}

/// Captures the upgrade `Authorization` header on every connection and NACKs each
/// posted frame with a retryable `WRITE_ERROR`, so a background drainer keeps
/// reconnecting (re-running the handshake). Streams one [`MockResult`] per
/// connection so a test can compare the auth header across reconnects.
fn spawn_reconnect_auth_capture_server() -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let Ok(request_lines) = perform_server_upgrade(&mut stream) else {
                        continue;
                    };
                    let mut received_frames = Vec::new();
                    if let Ok((_fin, _opcode, payload)) = read_frame(&mut stream) {
                        received_frames.push(payload);
                        let _ = write_qwp_error_response(
                            &mut stream,
                            QWP_STATUS_WRITE_ERROR,
                            FIRST_WIRE_SEQUENCE,
                            b"retry later",
                        );
                    }
                    if tx
                        .send(MockResult {
                            request_lines,
                            received_frames,
                        })
                        .is_err()
                    {
                        break; // the test finished and dropped the receiver
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (port, rx)
}

#[derive(Clone, Copy)]
enum MockQwpResponse {
    Error {
        status: u8,
        wire_seq: u64,
        message: &'static [u8],
    },
}

#[derive(Clone, Copy)]
enum RecycleServerAction {
    WriteError,
    NonOrderlyClose,
}

fn write_mock_qwp_response(
    stream: &mut TcpStream,
    response: MockQwpResponse,
) -> std::io::Result<()> {
    match response {
        MockQwpResponse::Error {
            status,
            wire_seq,
            message,
        } => write_qwp_error_response(stream, status, wire_seq, message),
    }
}

fn spawn_recycling_server(
    action: RecycleServerAction,
    run_for: Duration,
) -> (u16, thread::JoinHandle<usize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let connection_count = Arc::new(AtomicUsize::new(0));
    let shared_count = Arc::clone(&connection_count);
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + run_for;
        // A stalled client may not manage its second connection inside
        // `run_for`; keep serving (bounded) until it does, so the callers'
        // non-vacuity lower bound cannot flip on a slow machine. A longer
        // quiet window only lowers the connection rate, so the pacing upper
        // bound stays in the safe direction.
        let hard_deadline = Instant::now() + Duration::from_secs(10);
        let mut connections = 0usize;
        while Instant::now() < deadline || (connections < 2 && Instant::now() < hard_deadline) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // The listener is non-blocking so the accept loop can honor
                    // `run_for`. On macOS/BSD and Windows the accepted socket
                    // inherits that flag (unlike Linux), which makes
                    // `set_read_timeout` a no-op and turns `read_frame` into an
                    // immediate `WouldBlock`. Force the stream back to blocking.
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    match try_upgrade_mock_stream(&mut stream) {
                        Ok(Some(_)) => {}
                        // This server is still accepting connections while the
                        // test drops the sender, so now and then it picks up a
                        // connection the client opened and then walked away
                        // from. Skip it, the same way the frame read below
                        // ignores a client that has gone. If the client could
                        // never complete a handshake, the test still fails:
                        // it checks how many connections got past this point.
                        Ok(None) => continue,
                        Err(err) if client_went_away(&err) => continue,
                        Err(err) => panic!("recycling server failed the upgrade: {err}"),
                    }
                    match read_frame(&mut stream) {
                        Ok((_fin, 0x2, _payload)) => {
                            connections += 1;
                            // The client may tear down at any moment once the
                            // caller has seen enough connections, so a failed
                            // response write is a legitimate outcome here,
                            // like the reset/EOF kinds tolerated on the read
                            // side below.
                            match action {
                                RecycleServerAction::WriteError => {
                                    let _ = write_qwp_error_response(
                                        &mut stream,
                                        QWP_STATUS_WRITE_ERROR,
                                        FIRST_WIRE_SEQUENCE,
                                        b"retry later",
                                    );
                                }
                                RecycleServerAction::NonOrderlyClose => {
                                    let _ =
                                        write_server_close_frame(&mut stream, 1002, "retry later");
                                }
                            }
                            // Published only after the response write: the
                            // caller drops the sender once it observes the
                            // count, and publishing earlier would let that
                            // teardown race the write above.
                            shared_count.store(connections, Ordering::Release);
                        }
                        Ok((_fin, _opcode, _payload)) => {}
                        Err(err) if client_went_away(&err) => {}
                        Err(err) => panic!("recycling server failed to read frame: {err}"),
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("recycling server accept failed: {err}"),
            }
        }
        connections
    });

    (port, handle, connection_count)
}

type ServerUpgrade = fn(&mut TcpStream) -> std::io::Result<Vec<String>>;

/// Hands the first frame to the test, then parks until released; a configured
/// rejection is written on release, otherwise the socket just closes.
fn spawn_gated_server(
    upgrade: ServerUpgrade,
    reject: Option<(u8, &'static [u8])>,
) -> (u16, mpsc::Receiver<Vec<u8>>, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        upgrade(&mut stream).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();

        let released = release_rx.recv_timeout(Duration::from_secs(5));
        if let (Ok(()), Some((status, message))) = (released, reject) {
            let _ = write_qwp_error_response(&mut stream, status, FIRST_WIRE_SEQUENCE, message);
            thread::sleep(Duration::from_millis(50));
        }
    });

    (port, frame_rx, release_tx)
}

/// Accepts one connection and reads QWP frames forever without ever acking,
/// forwarding each payload. Lets a test observe how many frames the client is
/// willing to put on the wire with zero ack progress.
fn spawn_silent_never_acking_server() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        while let Ok((_fin, _opcode, payload)) = read_frame(&mut stream) {
            if frame_tx.send(payload).is_err() {
                break;
            }
        }
    });

    (port, frame_rx)
}

fn spawn_delayed_durable_ack_server(
    tier: MockDurableTier,
) -> (
    u16,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Sender<()>,
    mpsc::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();
    let (ok_tx, ok_rx) = mpsc::channel();
    let (durable_tx, durable_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade_with_durable_tier(&mut stream, tier).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();

        ok_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_ok_response_with_table_entries(
            &mut stream,
            FIRST_WIRE_SEQUENCE,
            &[("trades", 10)],
        )
        .unwrap();

        durable_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_durable_ack_response_with_status(&mut stream, tier.ack_status, &[("trades", 10)])
            .unwrap();
        // Hold the socket open until the client has consumed the durable ack
        // and closed: dropping after a fixed sleep can turn into an RST that
        // discards the still-buffered ack on a slow client (keepalive pings
        // land after our last read). The read timeout bounds the hold.
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });

    (port, frame_rx, ok_tx, durable_tx)
}

struct DurableBacklogServer {
    port: u16,
    initial_ok_count: Arc<AtomicUsize>,
    disconnect_tx: mpsc::Sender<usize>,
    replayed_rx: mpsc::Receiver<usize>,
    release_durable_tx: mpsc::Sender<()>,
    resumed_rx: mpsc::Receiver<()>,
    done_tx: mpsc::Sender<()>,
    handle: thread::JoinHandle<()>,
}

fn qwp_frame_has_tables(payload: &[u8]) -> bool {
    assert!(
        payload.len() >= 8,
        "short QWP frame: {} bytes",
        payload.len()
    );
    assert_eq!(&payload[0..4], b"QWP1");
    u16::from_le_bytes([payload[6], payload[7]]) != 0
}

/// Ordinary-OKs every data frame without advancing the durable watermark.
/// Once told how many frames filled the ring, drops the connection, verifies
/// that every unresolved frame is replayed, and releases `tier`'s durable ACKs
/// in two steps, the first after an ACK of the other tier that must not trim.
/// It then accepts and durably ACKs one fresh publication so the test can
/// prove that segment trimming restored producer capacity.
fn spawn_durable_backlog_reconnect_server(tier: MockDurableTier) -> DurableBacklogServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let initial_ok_count = Arc::new(AtomicUsize::new(0));
    let server_initial_ok_count = Arc::clone(&initial_ok_count);
    let (disconnect_tx, disconnect_rx) = mpsc::channel();
    let (replayed_tx, replayed_rx) = mpsc::channel();
    let (release_durable_tx, release_durable_rx) = mpsc::channel();
    let (resumed_tx, resumed_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let (mut initial, _) = listener.accept().unwrap();
        perform_server_upgrade_with_durable_tier(&mut initial, tier).unwrap();
        initial
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let mut initial_frames = 0usize;
        let mut wire_seq = FIRST_WIRE_SEQUENCE;
        let expected_replay = loop {
            match disconnect_rx.try_recv() {
                Ok(expected_replay) => break expected_replay,
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    panic!("durable backlog test dropped the disconnect signal")
                }
            }

            match read_frame(&mut initial) {
                Ok((_fin, 0x2, payload)) => {
                    let response_wire_seq = wire_seq;
                    wire_seq += 1;
                    if !qwp_frame_has_tables(&payload) {
                        continue;
                    }
                    initial_frames += 1;
                    write_qwp_ok_response_with_table_entries(
                        &mut initial,
                        response_wire_seq,
                        &[("trades", initial_frames as i64)],
                    )
                    .unwrap();
                    server_initial_ok_count.store(initial_frames, Ordering::Release);
                }
                Ok((_fin, 0x9, payload)) => {
                    write_server_frame(&mut initial, 0xA, &payload, false).unwrap();
                }
                Ok((_fin, 0x8, _payload)) => {
                    panic!("client closed before the durable backlog was released")
                }
                Ok((_fin, _opcode, _payload)) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(err) => panic!("initial durable backlog connection failed: {err}"),
            }
        };
        assert_eq!(
            initial_frames, expected_replay,
            "every published frame must receive an ordinary OK before reconnect"
        );
        drop(initial);

        let (mut replay, _) = listener.accept().unwrap();
        perform_server_upgrade_with_durable_tier(&mut replay, tier).unwrap();

        let mut replayed = 0usize;
        let mut wire_seq = FIRST_WIRE_SEQUENCE;
        while replayed < expected_replay {
            match read_frame(&mut replay) {
                Ok((_fin, 0x2, payload)) => {
                    let response_wire_seq = wire_seq;
                    wire_seq += 1;
                    // A non-empty symbol dictionary would be re-registered in
                    // a table-less catch-up frame. It consumes a wire sequence
                    // but is not one of the unresolved publications.
                    if !qwp_frame_has_tables(&payload) {
                        continue;
                    }
                    replayed += 1;
                    write_qwp_ok_response_with_table_entries(
                        &mut replay,
                        response_wire_seq,
                        &[("trades", replayed as i64)],
                    )
                    .unwrap();
                }
                Ok((_fin, 0x9, payload)) => {
                    write_server_frame(&mut replay, 0xA, &payload, false).unwrap();
                }
                Ok((_fin, 0x8, _payload)) => {
                    panic!("client closed before replaying the durable backlog")
                }
                Ok((_fin, _opcode, _payload)) => {}
                Err(err) => panic!("durable backlog replay failed: {err}"),
            }
        }
        replayed_tx.send(replayed).unwrap();

        // First release: the other tier's ack covers the whole backlog and
        // must be ignored; this tier's ack covers all but the last frame.
        release_durable_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let other_tier_status = if tier.ack_status == QWP_STATUS_LOCAL_DURABLE_ACK {
            QWP_STATUS_DURABLE_ACK
        } else {
            QWP_STATUS_LOCAL_DURABLE_ACK
        };
        write_qwp_durable_ack_response_with_status(
            &mut replay,
            other_tier_status,
            &[("trades", replayed as i64)],
        )
        .unwrap();
        write_qwp_durable_ack_response_with_status(
            &mut replay,
            tier.ack_status,
            &[("trades", replayed as i64 - 1)],
        )
        .unwrap();
        release_durable_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        write_qwp_durable_ack_response_with_status(
            &mut replay,
            tier.ack_status,
            &[("trades", replayed as i64)],
        )
        .unwrap();

        loop {
            match read_frame(&mut replay) {
                Ok((_fin, 0x2, payload)) => {
                    let response_wire_seq = wire_seq;
                    wire_seq += 1;
                    if !qwp_frame_has_tables(&payload) {
                        continue;
                    }
                    let resumed_txn = replayed as i64 + 1;
                    write_qwp_ok_response_with_table_entries(
                        &mut replay,
                        response_wire_seq,
                        &[("trades", resumed_txn)],
                    )
                    .unwrap();
                    write_qwp_durable_ack_response_with_status(
                        &mut replay,
                        tier.ack_status,
                        &[("trades", resumed_txn)],
                    )
                    .unwrap();
                    resumed_tx.send(()).unwrap();
                    break;
                }
                Ok((_fin, 0x9, payload)) => {
                    write_server_frame(&mut replay, 0xA, &payload, false).unwrap();
                }
                Ok((_fin, 0x8, _payload)) => {
                    panic!("client closed before producer capacity recovered")
                }
                Ok((_fin, _opcode, _payload)) => {}
                Err(err) => panic!("post-durable publication failed: {err}"),
            }
        }

        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });

    DurableBacklogServer {
        port,
        initial_ok_count,
        disconnect_tx,
        replayed_rx,
        release_durable_tx,
        resumed_rx,
        done_tx,
        handle,
    }
}

fn spawn_ack_each_frame_server() -> (u16, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();

        let mut next_wire_seq = FIRST_WIRE_SEQUENCE;
        let mut binary_frames = 0usize;
        loop {
            match read_frame(&mut stream) {
                Ok((_fin, 0x2, _payload)) => {
                    write_qwp_ok_response(&mut stream, next_wire_seq).unwrap();
                    next_wire_seq += 1;
                    binary_frames += 1;
                }
                Ok((_fin, 0x8, _payload)) => break,
                Ok((_fin, 0x9, payload)) => {
                    write_server_frame(&mut stream, 0xA, &payload, false).unwrap();
                }
                Ok((_fin, _opcode, _payload)) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(err) => panic!("benchmark ACK server failed to read frame: {err}"),
            }
        }
        binary_frames
    });

    (port, handle)
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut predicate: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    predicate()
}

/// How long a stall mock holds an orphan drainer. Until the hold ends, only the
/// close's interrupt can free the drainer's slot: its handshake read waits for
/// `auth_timeout` (the tests set it above this hold) and its blocked write for
/// the 30s socket timeout. A test proves the interrupt with two checks: the
/// reopen shows the slot came free, and `server.join()` shows that happened
/// inside the hold, because the mock fails if the hold ends before the test
/// releases it. Neither check needs a tight deadline, however slow the host.
const ORPHAN_STALL_HOLD: Duration = Duration::from_secs(20);

fn reopen_orphan_slot(conf: &str) -> crate::ingress::Sender {
    // Only bounds the retries. It starts after the close, later than the hold,
    // so a reopen can still succeed after the hold ended; the mock's join
    // catches that.
    let deadline = Instant::now() + ORPHAN_STALL_HOLD;
    loop {
        match SenderBuilder::from_conf(conf).unwrap().build() {
            Ok(sender) => return sender,
            Err(err)
                if err.code() == ErrorCode::SocketError
                    && err
                        .msg()
                        .starts_with("QWP/WebSocket store-and-forward slot is already in use ")
                    && Instant::now() < deadline =>
            {
                // Bounded close may detach a cancelled worker while it finishes cleanup.
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("orphan slot was not reusable after close: {err}"),
        }
    }
}

fn spawn_upgrade_only_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        // Never respond, but stay alive until the client closes: dying after
        // a fixed sleep turns a slow client's later flush/close into an
        // RST-surfacing path instead of the silent-server path under test.
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });

    port
}

fn qwp_ws_replay_encoded_len(buf: &Buffer) -> usize {
    let mut scratch = QwpWsEncodeScratch::new();
    let mut global_dict = SymbolGlobalDict::new();
    buf.as_qwp_ws()
        .unwrap()
        .encode_ws_replay_message(&mut scratch, &mut global_dict, 1)
        .unwrap();
    scratch.message.len()
}

fn qwp_ws_public_bench_env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn qwp_ws_public_bench_env_bool(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1" | "on" | "true" | "yes")
    )
}

#[derive(Clone, Copy)]
enum QwpWsPublicBenchWorkload {
    Base,
    Numeric,
    Symbol,
    String,
    Full,
}

impl QwpWsPublicBenchWorkload {
    fn from_env() -> Self {
        match std::env::var("QWP_WS_PUBLIC_BENCH_WORKLOAD")
            .unwrap_or_else(|_| "full".to_string())
            .as_str()
        {
            "base" => Self::Base,
            "numeric" => Self::Numeric,
            "symbol" => Self::Symbol,
            "string" => Self::String,
            "full" => Self::Full,
            other => panic!("unknown QWP_WS_PUBLIC_BENCH_WORKLOAD: {other}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Numeric => "numeric",
            Self::Symbol => "symbol",
            Self::String => "string",
            Self::Full => "full",
        }
    }
}

fn fill_qwp_ws_public_benchmark_batch(
    buffer: &mut Buffer,
    workload: QwpWsPublicBenchWorkload,
    prevalidated_names: bool,
    batch_idx: usize,
    batch_size: usize,
    rows_in_batch: usize,
) {
    const SYMBOLS: [&str; 8] = [
        "SYM000", "SYM001", "SYM002", "SYM003", "SYM004", "SYM005", "SYM006", "SYM007",
    ];
    const VENUES: [&str; 8] = ["ldn", "nyc", "ams", "fra", "sin", "hkg", "tyo", "sfo"];

    for row_idx in 0..rows_in_batch {
        let seq = (batch_idx * batch_size + row_idx) as i64;
        match workload {
            QwpWsPublicBenchWorkload::Base => {
                bench_table(buffer, prevalidated_names).unwrap();
                bench_qty(buffer, prevalidated_names, seq).unwrap();
                buffer.at(TimestampNanos::new(seq)).unwrap();
            }
            QwpWsPublicBenchWorkload::Numeric => {
                bench_table(buffer, prevalidated_names).unwrap();
                bench_qty(buffer, prevalidated_names, seq).unwrap();
                bench_px(buffer, prevalidated_names, 100.0 + (seq & 1023) as f64).unwrap();
                buffer.at(TimestampNanos::new(seq)).unwrap();
            }
            QwpWsPublicBenchWorkload::Symbol => {
                bench_table(buffer, prevalidated_names).unwrap();
                bench_symbol(buffer, prevalidated_names, SYMBOLS[row_idx & 7]).unwrap();
                bench_qty(buffer, prevalidated_names, seq).unwrap();
                buffer.at(TimestampNanos::new(seq)).unwrap();
            }
            QwpWsPublicBenchWorkload::String => {
                bench_table(buffer, prevalidated_names).unwrap();
                bench_qty(buffer, prevalidated_names, seq).unwrap();
                bench_venue(buffer, prevalidated_names, VENUES[row_idx & 7]).unwrap();
                buffer.at(TimestampNanos::new(seq)).unwrap();
            }
            QwpWsPublicBenchWorkload::Full => {
                bench_table(buffer, prevalidated_names).unwrap();
                bench_symbol(buffer, prevalidated_names, SYMBOLS[row_idx & 7]).unwrap();
                bench_qty(buffer, prevalidated_names, seq).unwrap();
                bench_px(buffer, prevalidated_names, 100.0 + (seq & 1023) as f64).unwrap();
                bench_venue(buffer, prevalidated_names, VENUES[row_idx & 7]).unwrap();
                bench_event_ts(buffer, prevalidated_names, TimestampNanos::new(seq)).unwrap();
                buffer.at(TimestampNanos::new(seq)).unwrap();
            }
        }
    }
}

fn bench_table(buffer: &mut Buffer, prevalidated_names: bool) -> crate::Result<&mut Buffer> {
    if prevalidated_names {
        buffer.table(TableName::new_unchecked("trades"))
    } else {
        buffer.table("trades")
    }
}

fn bench_symbol<'a>(
    buffer: &'a mut Buffer,
    prevalidated_names: bool,
    value: &str,
) -> crate::Result<&'a mut Buffer> {
    if prevalidated_names {
        buffer.symbol(ColumnName::new_unchecked("sym"), value)
    } else {
        buffer.symbol("sym", value)
    }
}

fn bench_qty(
    buffer: &mut Buffer,
    prevalidated_names: bool,
    value: i64,
) -> crate::Result<&mut Buffer> {
    if prevalidated_names {
        buffer.column_i64(ColumnName::new_unchecked("qty"), value)
    } else {
        buffer.column_i64("qty", value)
    }
}

fn bench_px(
    buffer: &mut Buffer,
    prevalidated_names: bool,
    value: f64,
) -> crate::Result<&mut Buffer> {
    if prevalidated_names {
        buffer.column_f64(ColumnName::new_unchecked("px"), value)
    } else {
        buffer.column_f64("px", value)
    }
}

fn bench_venue<'a>(
    buffer: &'a mut Buffer,
    prevalidated_names: bool,
    value: &str,
) -> crate::Result<&'a mut Buffer> {
    if prevalidated_names {
        buffer.column_str(ColumnName::new_unchecked("venue"), value)
    } else {
        buffer.column_str("venue", value)
    }
}

fn bench_event_ts(
    buffer: &mut Buffer,
    prevalidated_names: bool,
    value: TimestampNanos,
) -> crate::Result<&mut Buffer> {
    if prevalidated_names {
        buffer.column_ts(ColumnName::new_unchecked("event_ts"), value)
    } else {
        buffer.column_ts("event_ts", value)
    }
}

fn no_symbol_frame_at_local_hint_overcount_boundary(max: usize) -> Buffer {
    for len in 0..max {
        let mut buf = Buffer::qwp_ws_with_max_name_len(127);
        let note = "x".repeat(len);
        buf.table("trades")
            .unwrap()
            .column_str("note", note.as_str())
            .unwrap()
            .at_now()
            .unwrap();

        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        if buf.len() > max && encoded_len <= max {
            return buf;
        }
    }
    panic!("no QWP/WS size-boundary frame found for max={max}");
}

fn spawn_manual_orphan_drain_server() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        // Delta mode: a recovered/orphan-drained slot re-registers its whole
        // symbol dictionary with a table-less catch-up frame (wire seq 0) before
        // replaying the queued data frame (wire seq 1). Read past the catch-up
        // and ack the data frame so the drain completes.
        let (_fin, _opcode, _catch_up) = read_frame(&mut orphan).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut orphan).unwrap();
        write_qwp_ok_response(&mut orphan, FIRST_WIRE_SEQUENCE + 1).unwrap();
        tx.send(payload).unwrap();

        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

fn spawn_two_frame_orphan_drain_server() -> (u16, mpsc::Receiver<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut orphan).unwrap();
        let (_fin, _opcode, first) = read_frame(&mut orphan).unwrap();
        write_qwp_ok_response(&mut orphan, FIRST_WIRE_SEQUENCE + 1).unwrap();
        let (_fin, _opcode, second) = read_frame(&mut orphan).unwrap();
        write_qwp_ok_response(&mut orphan, FIRST_WIRE_SEQUENCE + 2).unwrap();
        tx.send(vec![first, second]).unwrap();
    });

    (port, rx)
}

fn spawn_manual_orphan_reject_server(status: u8) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        // Delta mode: the orphan re-registers its dictionary with a table-less
        // catch-up frame (wire seq 0) before replaying the queued data frame (wire
        // seq 1). Read past the catch-up and reject the DATA frame at seq 1, so the
        // test exercises a rejected replayed data frame -- not the dictionary
        // re-registration -- and reports back the data frame it was written to check.
        let (_fin, _opcode, _catch_up) = read_frame(&mut orphan).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut orphan).unwrap();
        write_qwp_error_response(&mut orphan, status, FIRST_WIRE_SEQUENCE + 1, b"bad orphan")
            .unwrap();
        tx.send(payload).unwrap();

        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

struct TerminalThenDrainOrphanServer {
    port: u16,
    terminal_rx: mpsc::Receiver<Vec<u8>>,
    drained_rx: mpsc::Receiver<Vec<u8>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_terminal_then_drain_orphan_server() -> TerminalThenDrainOrphanServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (terminal_tx, terminal_rx) = mpsc::channel();
    let (drained_tx, drained_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut terminal_orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut terminal_orphan).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut terminal_orphan).unwrap();
        let (_fin, _opcode, terminal_payload) = read_frame(&mut terminal_orphan).unwrap();
        write_qwp_error_response(
            &mut terminal_orphan,
            QWP_STATUS_PARSE_ERROR,
            FIRST_WIRE_SEQUENCE + 1,
            b"bad orphan",
        )
        .unwrap();
        terminal_tx.send(terminal_payload).unwrap();

        let (mut drainable_orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut drainable_orphan).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut drainable_orphan).unwrap();
        let (_fin, _opcode, drained_payload) = read_frame(&mut drainable_orphan).unwrap();
        write_qwp_ok_response(&mut drainable_orphan, FIRST_WIRE_SEQUENCE + 1).unwrap();
        drained_tx.send(drained_payload).unwrap();

        thread::sleep(Duration::from_millis(50));
    });

    TerminalThenDrainOrphanServer {
        port,
        terminal_rx,
        drained_rx,
        handle: server,
    }
}

struct RoleRejectThenDrainOrphanServer {
    port: u16,
    rejected_rx: mpsc::Receiver<Vec<u8>>,
    drained_rx: mpsc::Receiver<Vec<u8>>,
    handle: thread::JoinHandle<()>,
}

struct CatchUpFailureThenDrainOrphanServer {
    port: u16,
    retried_rx: mpsc::Receiver<()>,
    drained_rx: mpsc::Receiver<Vec<u8>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_catch_up_failure_then_drain_orphan_server(
    first_max_batch_size: Option<usize>,
) -> CatchUpFailureThenDrainOrphanServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (retried_tx, retried_rx) = mpsc::channel();
    let (drained_tx, drained_rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut failed_orphan, _) = listener.accept().unwrap();
        upgrade_mock_stream_with_max_batch_size(&mut failed_orphan, first_max_batch_size);

        let (mut retry_orphan, _) = listener.accept().unwrap();
        retried_tx.send(()).unwrap();
        drop(failed_orphan);
        retry_orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut retry_orphan).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut retry_orphan).unwrap();
        let (_fin, _opcode, drained_payload) = read_frame(&mut retry_orphan).unwrap();
        write_qwp_ok_response(&mut retry_orphan, FIRST_WIRE_SEQUENCE + 1).unwrap();
        drained_tx.send(drained_payload).unwrap();
    });

    CatchUpFailureThenDrainOrphanServer {
        port,
        retried_rx,
        drained_rx,
        handle,
    }
}

/// One listener modelling a mid-drain role switch: the orphan drainer's first
/// wire session reaches a replica that accepts the upgrade and the catch-up
/// but answers the data frame with NOT_WRITABLE; the recycled connection
/// reaches the promoted primary, which ACKs the replayed frame.
fn spawn_role_reject_then_drain_orphan_server() -> RoleRejectThenDrainOrphanServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (rejected_tx, rejected_rx) = mpsc::channel();
    let (drained_tx, drained_rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut replica, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut replica).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut replica).unwrap();
        let (_fin, _opcode, rejected_payload) = read_frame(&mut replica).unwrap();
        write_qwp_error_response(
            &mut replica,
            QWP_STATUS_NOT_WRITABLE,
            FIRST_WIRE_SEQUENCE + 1,
            b"replica",
        )
        .unwrap();
        rejected_tx.send(rejected_payload).unwrap();

        let (mut primary, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut primary).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut primary).unwrap();
        let (_fin, _opcode, drained_payload) = read_frame(&mut primary).unwrap();
        write_qwp_ok_response(&mut primary, FIRST_WIRE_SEQUENCE + 1).unwrap();
        drained_tx.send(drained_payload).unwrap();

        thread::sleep(Duration::from_millis(50));
    });

    RoleRejectThenDrainOrphanServer {
        port,
        rejected_rx,
        drained_rx,
        handle,
    }
}

struct ReplicaWindowThenPromoteServer {
    port: u16,
    promoted: Arc<AtomicBool>,
    reject_count: Arc<AtomicUsize>,
    handle: thread::JoinHandle<Vec<Vec<u8>>>,
}

/// One listener modelling an in-place role switch: every pre-promotion
/// upgrade is answered `421` + `X-QuestDB-Role: REPLICA`; the first
/// post-promotion connection completes the upgrade, reads the queued data
/// frame, and ACKs it. Mirrors the Java `TestWebSocketServer`
/// `setRejectWithRole("REPLICA")` -> `setRejectWithRole(null)` script.
fn spawn_replica_window_then_promote_server() -> ReplicaWindowThenPromoteServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let promoted = Arc::new(AtomicBool::new(false));
    let reject_count = Arc::new(AtomicUsize::new(0));
    let thread_promoted = Arc::clone(&promoted);
    let thread_reject_count = Arc::clone(&reject_count);

    let handle = thread::spawn(move || {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(15) {
            let (mut stream, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(err) => panic!("replica-window listener failed: {err}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            if !thread_promoted.load(Ordering::Acquire) {
                let _ = read_request_until_blank(&mut stream).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 421 Misdirected Request\r\n\
                          Connection: close\r\n\
                          Content-Length: 0\r\n\
                          X-QuestDB-Role: REPLICA\r\n\
                          \r\n",
                    )
                    .unwrap();
                thread_reject_count.fetch_add(1, Ordering::AcqRel);
                continue;
            }
            perform_server_upgrade(&mut stream).unwrap();
            let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
            write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
            thread::sleep(Duration::from_millis(100));
            return vec![payload];
        }
        Vec::new()
    });

    ReplicaWindowThenPromoteServer {
        port,
        promoted,
        reject_count,
        handle,
    }
}

fn spawn_stalled_background_orphan_drain_server() -> (u16, mpsc::Receiver<Vec<u8>>, mpsc::Sender<()>)
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut orphan).unwrap();
        tx.send(payload).unwrap();

        // Keep the orphan connection open until the test releases it. A
        // regression that waits for stalled orphan work would block close.
        // The window matches the other stalled-orphan mocks: a shorter one
        // lets a slow CI host time out before the test gets to release.
        // Tests release best-effort for the same reason: an expired park has
        // dropped the receiver, which is not a product failure.
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    });

    (port, rx, release_tx)
}

fn spawn_stalled_background_orphan_connect_server() -> (
    u16,
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = read_request_until_blank(&mut orphan).unwrap();
        assert!(request.ends_with(b"\r\n\r\n"));
        accepted_tx.send(()).unwrap();
        assert_ne!(
            release_rx.recv_timeout(ORPHAN_STALL_HOLD),
            Err(mpsc::RecvTimeoutError::Timeout),
            "stalled-connect mock expired before explicit release"
        );
    });

    (port, accepted_rx, release_tx, server)
}

fn spawn_stalled_first_background_orphan_connect_server() -> (
    u16,
    mpsc::Receiver<TcpListener>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = read_request_until_blank(&mut orphan).unwrap();
        assert!(request.ends_with(b"\r\n\r\n"));
        accepted_tx.send(listener.try_clone().unwrap()).unwrap();
        assert_ne!(
            release_rx.recv_timeout(ORPHAN_STALL_HOLD),
            Err(mpsc::RecvTimeoutError::Timeout),
            "stalled-connect mock expired before explicit release"
        );
    });

    (port, accepted_rx, release_tx, server)
}

fn spawn_blocked_background_orphan_send_server() -> (
    u16,
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send_started_tx, send_started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        socket2::SockRef::from(&orphan)
            .set_recv_buffer_size(4096)
            .unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        // Wait until the receive window contains data without consuming it.
        // The queued orphan frame is 8 MiB, so leaving even this small window
        // full forces the drainer into its blocking write path.
        let mut peek_buf = [0u8; 4096];
        loop {
            if orphan.peek(&mut peek_buf).unwrap() == peek_buf.len() {
                break;
            }
            thread::yield_now();
        }
        send_started_tx.send(()).unwrap();
        // Expiry invalidates the blocked-send premise; the test joins this
        // thread to surface it. Disconnection is allowed for panic cleanup.
        assert_ne!(
            release_rx.recv_timeout(ORPHAN_STALL_HOLD),
            Err(mpsc::RecvTimeoutError::Timeout),
            "blocked-send mock expired before explicit release"
        );
    });

    (port, send_started_rx, release_tx, server)
}

fn spawn_role_reject_upgrade_server(
    expected_attempts: usize,
    role: &'static str,
) -> (u16, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        let started = Instant::now();
        let mut attempts = 0usize;
        while attempts < expected_attempts && started.elapsed() < Duration::from_secs(5) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    attempts += 1;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let _ = read_request_until_blank(&mut stream).unwrap();
                    let response = format!(
                        "HTTP/1.1 421 Misdirected Request\r\n\
                         Connection: close\r\n\
                         Content-Length: 0\r\n\
                         X-QuestDB-Role: {role}\r\n\
                         \r\n"
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("role-reject listener failed: {err}"),
            }
        }
        attempts
    });

    (port, handle)
}

/// Accepts upgrades and completes them WITHOUT echoing durable ACK (the
/// pre-durable-ack server in a rolling upgrade) until `done` flips. Returns
/// the number of accepted connections.
fn spawn_no_durable_ack_upgrade_server(done: Arc<AtomicBool>) -> (u16, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        let mut attempts = 0usize;
        while !done.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    attempts += 1;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let _ = upgrade_mock_stream(&mut stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("no-durable-ack listener failed: {err}"),
            }
        }
        attempts
    });

    (port, handle)
}

fn seed_orphan_slot(sf_dir: &Path) {
    seed_orphan_slot_named(sf_dir, "orphan");
}

fn seed_orphan_slot_named(sf_dir: &Path, sender_id: &str) {
    seed_orphan_slot_named_with_symbol(sf_dir, sender_id, "old");
}

fn seed_orphan_slot_named_with_symbol(sf_dir: &Path, sender_id: &str, symbol: &str) {
    let seed_port = spawn_upgrade_only_server();
    let seed_conf = format!(
        "ws::addr=127.0.0.1:{seed_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id={sender_id};sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.display(),
    );
    let mut seed_sender = SenderBuilder::from_conf(&seed_conf)
        .unwrap()
        .build()
        .unwrap();
    let mut seed_buf = seed_sender.new_buffer();
    seed_buf
        .table("orphaned")
        .unwrap()
        .symbol("src", symbol)
        .unwrap()
        .column_i64("value", 42)
        .unwrap()
        .at_now()
        .unwrap();

    seed_sender.flush(&mut seed_buf).unwrap();
    drop(seed_sender);
}

/// Like [`seed_orphan_slot`], but leaves TWO queued frames behind, each interning
/// a distinct symbol, so the second bases at `delta_start == 1` and is NOT
/// self-sufficient: it only resolves against a dictionary that already holds the
/// first frame's symbol. The seed server upgrades but never acks, so both frames
/// stay unresolved in the slot.
fn seed_orphan_slot_with_two_delta_frames(sf_dir: &Path) {
    let seed_port = spawn_upgrade_only_server();
    let seed_conf = format!(
        "ws::addr=127.0.0.1:{seed_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.display()
    );
    let mut seed_sender = SenderBuilder::from_conf(&seed_conf)
        .unwrap()
        .build()
        .unwrap();
    for symbol in ["alpha", "bravo"] {
        let mut seed_buf = seed_sender.new_buffer();
        seed_buf
            .table("orphaned")
            .unwrap()
            .symbol("src", symbol)
            .unwrap()
            .column_i64("value", 42)
            .unwrap()
            .at_now()
            .unwrap();
        seed_sender.flush(&mut seed_buf).unwrap();
    }
    drop(seed_sender);
}

fn seed_large_orphan_slot(sf_dir: &Path) {
    let seed_port = spawn_upgrade_only_server();
    let seed_conf = format!(
        "ws::addr=127.0.0.1:{seed_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=16777216;",
        sf_dir.display()
    );
    let mut seed_sender = SenderBuilder::from_conf(&seed_conf)
        .unwrap()
        .build()
        .unwrap();
    let value = "x".repeat(8 * 1024 * 1024);
    let mut seed_buf = seed_sender.new_buffer();
    seed_buf
        .table("orphaned")
        .unwrap()
        .column_str("payload", value.as_str())
        .unwrap()
        .at_now()
        .unwrap();

    seed_sender.flush(&mut seed_buf).unwrap();
    drop(seed_sender);
}

/// Accepts the primary foreground sender's connection (upgraded and ignored),
/// then the orphan drainer's: upgrades it and acks every frame it reads,
/// forwarding each payload. Unlike [`spawn_orphan_capture_first_frame_server`]
/// this keeps acking, so a multi-frame slot can drain to completion and a test
/// can assert on how many frames actually arrived.
fn spawn_orphan_drain_all_frames_server() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        // The primary foreground sender's own connection. Upgrade and ignore.
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        // The orphan drainer's connection: ack each frame in wire-sequence order
        // until it closes or the test drops the receiver.
        let (mut orphan, _) = listener.accept().unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        orphan
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        let mut wire_seq = FIRST_WIRE_SEQUENCE;
        while let Ok((_fin, opcode, payload)) = read_frame(&mut orphan) {
            if opcode == OPCODE_CLOSE {
                break;
            }
            if write_qwp_ok_response(&mut orphan, wire_seq).is_err() {
                break;
            }
            wire_seq += 1;
            if tx.send(payload).is_err() {
                break;
            }
        }
    });

    (port, rx)
}

// ---------- tests ----------

#[test]
fn qwp_ws_round_trip_minimal_message() {
    let (port, rx) = spawn_mock_server();

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();

    sender.flush(&mut buf).unwrap();

    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Validate the upgrade request basics.
    assert!(
        result
            .request_lines
            .first()
            .unwrap()
            .contains("/api/v4/write"),
        "request line: {:?}",
        result.request_lines.first()
    );
    let has_max_version = result
        .request_lines
        .iter()
        .any(|l| l.eq_ignore_ascii_case("X-QWP-Max-Version: 1"));
    assert!(has_max_version, "expected X-QWP-Max-Version header");

    // Validate the QWP message header on the wire.
    let frame = result.received_frames.first().expect("frame received");
    assert!(frame.len() >= 12, "frame too small: {}", frame.len());
    assert_eq!(&frame[0..4], b"QWP1");
    assert_eq!(frame[4], 1, "version");
    assert_eq!(frame[5] & 0x08, 0x08, "FLAG_DELTA_SYMBOL_DICT must be set");
    let table_count = u16::from_le_bytes([frame[6], frame[7]]);
    assert_eq!(table_count, 1);
    let payload_len = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]) as usize;
    assert_eq!(12 + payload_len, frame.len());

    // The payload starts with the delta dictionary section. delta_start = 0,
    // delta_count = 1 (the symbol "ETH-USD") on the first message.
    let payload = &frame[12..];
    assert_eq!(payload[0], 0x00, "delta_start = 0 (varint)");
    assert_eq!(payload[1], 0x01, "delta_count = 1 (varint)");
    // followed by varint(7) "ETH-USD"
    assert_eq!(payload[2], 0x07);
    assert_eq!(&payload[3..10], b"ETH-USD");
}

#[test]
fn qwp_ws_max_buf_size_allows_frame_when_encoded_replay_len_fits_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let max = 1024;
        let (port, rx) = spawn_mock_server();
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(max)
            .unwrap();
        let mut sender = match progress {
            ProgressCase::Background => builder.build().unwrap(),
            ProgressCase::Manual => builder
                .qwp_ws_progress(QwpWsProgress::Manual)
                .unwrap()
                .build()
                .unwrap(),
        };
        let mut buf = no_symbol_frame_at_local_hint_overcount_boundary(max);
        let local_hint = buf.len();
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        assert!(local_hint > max, "local_hint={local_hint}, max={max}");
        assert!(encoded_len <= max, "encoded_len={encoded_len}, max={max}");

        sender.flush(&mut buf).unwrap();
        if progress == ProgressCase::Manual {
            assert!(
                sender.drive_once().unwrap(),
                "{} mode did not report foreground progress",
                progress.name()
            );
        }

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let frame = result.received_frames.first().expect("frame received");
        assert_eq!(frame.len(), encoded_len, "mode={}", progress.name());
        assert!(frame.len() <= max, "mode={}", progress.name());
    }
}

#[test]
fn qwp_ws_max_buf_size_rejects_oversized_replay_frame_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let mut buf = Buffer::qwp_ws_with_max_name_len(127);
        for idx in 0..131 {
            buf.table(format!("t{idx}").as_str())
                .unwrap()
                .column_i64(format!("c{idx}").as_str(), idx)
                .unwrap()
                .at_now()
                .unwrap();
        }
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        // Strictly greater than 1024 so `encoded_len - 1` is still >= 1024,
        // the `max_buf_size` floor (see `ingress.rs`). At exactly 1024 the
        // builder would reject `max_buf_size(1023)` and the `.unwrap()` below
        // would panic before the flush ever measures the oversized frame.
        assert!(encoded_len > 1024, "encoded_len={encoded_len}");
        // Cap one byte below the actual replay-encoded size so the flush is
        // rejected once the encoder measures the full frame.
        let max = encoded_len - 1;

        let port = spawn_upgrade_only_server();
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(max)
            .unwrap();
        let mut sender = match progress {
            ProgressCase::Background => builder.build().unwrap(),
            ProgressCase::Manual => builder
                .qwp_ws_progress(QwpWsProgress::Manual)
                .unwrap()
                .build()
                .unwrap(),
        };
        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        assert_eq!(
            err.msg(),
            format!(
                "Could not flush buffer: QWP/WebSocket encoded message size of {encoded_len} bytes exceeds the per-frame cap of {max} bytes. The cap is set by max_buf_size."
            ),
            "mode={}",
            progress.name()
        );
        assert!(!buf.is_empty(), "mode={}", progress.name());
    }
}

fn assert_durable_ack_without_opt_in(err: crate::Error, mode: ProgressCase) {
    assert_eq!(
        err.code(),
        ErrorCode::InvalidApiCall,
        "mode={}",
        mode.name()
    );
    assert_eq!(
        err.msg(),
        "AckLevel::Durable requires `request_durable_ack=on`, `replicated`, or `local,replicated` in the connect string.",
        "mode={}",
        mode.name()
    );
}

#[test]
fn qwp_ws_wait_durable_without_opt_in_fails_with_no_published_frames_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let port = spawn_upgrade_only_server();
        let mut sender = build_qwp_ws_sender(progress, port);

        let err = sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
            .expect_err("durable wait without opt-in must fail before the empty-stream shortcut");
        assert_durable_ack_without_opt_in(err, progress);
        assert_eq!(sender.published_fsn().unwrap(), None);
    }
}

#[test]
fn qwp_ws_wait_durable_without_opt_in_fails_after_ok_ack_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_mock_server();
        let mut sender = build_qwp_ws_sender(progress, port);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 7)
            .unwrap()
            .at_now()
            .unwrap();

        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mode={}: {e}", progress.name()));
        assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));

        let err = sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
            .expect_err("durable wait without opt-in must fail after OK coverage too");
        assert_durable_ack_without_opt_in(err, progress);

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());
    }
}

#[test]
fn qwp_ws_publish_ack_completes_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_mock_server();
        let mut sender = build_qwp_ws_sender(progress, port);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 7)
            .unwrap()
            .at_now()
            .unwrap();

        assert!(!sender.must_close(), "mode={}", progress.name());

        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        assert_eq!(fsn, 0, "mode={}", progress.name());
        assert!(buf.is_empty(), "mode={}", progress.name());
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mode={}: {e}", progress.name()));
        assert_eq!(sender.published_fsn().unwrap(), Some(fsn));
        assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));
        assert!(!sender.must_close(), "mode={}", progress.name());

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());
        assert_eq!(&result.received_frames[0][0..4], b"QWP1");
    }
}

#[test]
fn qwp_ws_schema_reject_terminalizes_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_one_response_server(MockQwpResponse::Error {
            status: QWP_STATUS_SCHEMA_MISMATCH,
            wire_seq: FIRST_WIRE_SEQUENCE,
            message: b"bad schema",
        });
        let mut sender = build_qwp_ws_sender(progress, port);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        assert_eq!(fsn, 0, "mode={}", progress.name());

        let err = sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ServerRejection);
        assert!(
            err.msg().contains("bad schema"),
            "mode={}, got: {}",
            progress.name(),
            err.msg()
        );
        assert_eq!(
            err.qwp_ws_rejection().map(|error| error.category),
            Some(QwpWsErrorCategory::SchemaMismatch),
            "mode={}",
            progress.name()
        );

        let received = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            received.received_frames.len(),
            1,
            "mode={}",
            progress.name()
        );

        let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
        assert_eq!(qwp_error.category, QwpWsErrorCategory::SchemaMismatch);
        assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(qwp_error.status, Some(QWP_STATUS_SCHEMA_MISMATCH));
        assert_eq!(qwp_error.message.as_deref(), Some("bad schema"));
        assert_eq!(qwp_error.message_sequence, Some(FIRST_WIRE_SEQUENCE));
        assert_eq!(qwp_error.from_fsn, fsn);
        assert_eq!(qwp_error.to_fsn, fsn);
        assert_eq!(sender.poll_qwp_ws_error().unwrap(), None);

        let err = sender
            .completed_fsn(crate::ingress::AckLevel::Ok)
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::ServerRejection,
            "mode={}: {}",
            progress.name(),
            err.msg()
        );
        // The durable opt-in check runs ahead of the terminal state, on the
        // poll and the barrier alike.
        assert_durable_ack_without_opt_in(
            sender
                .completed_fsn(crate::ingress::AckLevel::Durable)
                .unwrap_err(),
            progress,
        );
        assert_durable_ack_without_opt_in(
            sender
                .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
                .unwrap_err(),
            progress,
        );
        assert_eq!(
            sender.acked_fsn().unwrap_err().code(),
            ErrorCode::ServerRejection,
            "mode={}",
            progress.name()
        );
    }
}

#[test]
fn qwp_ws_token_provider_reaches_upgrade_handshake() {
    // The rotating Bearer provider is pulled at connect and its token reaches the
    // WS upgrade as `Authorization: Bearer <tok>` — the ingress-side counterpart of
    // the HTTP (`provider_token_reaches_wire_and_rotates`) and reader
    // (`token_provider_pulled_fresh_each_header_resolution`) coverage. Per-connect
    // resolution is what makes a rotating token rotate across reconnects.
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let (port, rx) = spawn_one_response_server(MockQwpResponse::Error {
        status: QWP_STATUS_SCHEMA_MISMATCH,
        wire_seq: FIRST_WIRE_SEQUENCE,
        message: b"n/a",
    });
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                provider_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, crate::Error>("rotating-tok".to_string())
            }
        })
        .unwrap();
    // Background progress: the drainer connects on its own after the flush.
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let _ = sender.flush_and_get_fsn(&mut buf);

    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let auth = result
        .request_lines
        .iter()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| v.trim().to_string())
        })
        .expect("the WS upgrade must carry an Authorization header");
    assert_eq!(auth, "Bearer rotating-tok");
    assert!(
        provider_calls.load(Ordering::SeqCst) >= 1,
        "the token provider must be pulled at connect"
    );
}

#[test]
fn qwp_ws_does_not_replay_a_401_with_an_unchanged_provider_token() {
    // The other half of `qwp_ws_retries_one_401_with_a_changed_provider_token`.
    // Only the changed-token branch was covered, so neutralising the guard --
    // replaying unconditionally -- failed nothing, and a genuine rejection
    // would cost a second full TCP+TLS+upgrade round trip per connect round.
    // The HTTP sender has both halves (`a_401_with_an_unchanged_token_is_not_
    // retried`); this brings QWP/WebSocket up to the same level.
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let (port, rx) = spawn_401_then_response_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            // Byte-identical every time: the IdP re-issuing the same credential
            // means the 401 is a real rejection, not an expiry to rotate out of.
            move || {
                provider_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, crate::Error>("same".to_string())
            }
        })
        .unwrap();
    // Unlike the changed-token case, no attempt here succeeds, so the connect
    // itself is what returns -- and it must return the server's rejection
    // rather than a second attempt's.
    let err = builder.build().unwrap_err();
    assert_eq!(err.code(), crate::ErrorCode::AuthError);
    assert_eq!(err.ws_http_status(), Some(401));

    // Exactly one upgrade attempt reaches the server.
    rx.recv_timeout(Duration::from_secs(5))
        .expect("the first upgrade attempt");
    assert!(
        rx.recv_timeout(Duration::from_millis(500)).is_err(),
        "an unchanged token bought a second upgrade attempt"
    );
    // The provider is re-asked once to find out whether the credential rotated;
    // it is the replay, not the re-resolution, that the guard prevents.
    assert_eq!(provider_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn qwp_ws_provider_failure_after_401_retains_rejected_endpoint() {
    use crate::ingress::ConnectionEventKind;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = read_request_until_blank(&mut stream).unwrap();
        assert!(
            String::from_utf8_lossy(&request)
                .to_ascii_lowercase()
                .contains("authorization: bearer stale"),
            "the rejected credential must have reached the server"
        );
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let provider_calls = Arc::clone(&calls);
    let (tx, rx) = mpsc::channel();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider(move || {
            if provider_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok("stale".to_string())
            } else {
                Err(crate::Error::new(ErrorCode::SocketError, "refresh failed"))
            }
        })
        .unwrap()
        .connection_listener(Arc::new(move |event| tx.send(event.clone()).unwrap()), 0)
        .unwrap();
    let _keep_events_alive = builder.connection_event_source_for_test().unwrap();
    let err = builder.build().unwrap_err();
    server.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(err.code(), ErrorCode::SocketError);
    assert!(err.msg().contains("HTTP 401"), "{err}");
    assert!(err.msg().contains("refresh failed"), "{err}");

    let event = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(event.kind, ConnectionEventKind::CredentialUnavailable);
    assert_eq!(event.host.as_deref(), Some("127.0.0.1"));
    assert_eq!(event.port.as_deref(), Some(port.to_string().as_str()));
    assert_eq!(event.cause_code, Some(ErrorCode::SocketError));
    assert!(event.cause_msg.as_deref().unwrap().contains("HTTP 401"));
    assert!(
        rx.try_iter()
            .all(|event| event.kind != ConnectionEventKind::AuthFailed)
    );
}

/// Closing a sender whose token provider is still resolving cancels that
/// acquisition. That is the user's own close, not a credential outage: no
/// `CredentialUnavailable` event may reach the listener.
#[test]
fn qwp_ws_close_during_provider_acquisition_reports_no_credential_event() {
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let (event_tx, event_rx) = mpsc::channel();
    let builder = SenderBuilder::from_conf("ws::addr=127.0.0.1:1;initial_connect_retry=async;")
        .unwrap()
        .qwp_ws_token_provider(move || {
            let _ = started_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            Ok::<_, crate::Error>("token".to_string())
        })
        .unwrap()
        .connection_listener(
            Arc::new(move |event| {
                let _ = event_tx.send(event.clone());
            }),
            0,
        )
        .unwrap();
    let _keep_events_alive = builder.connection_event_source_for_test().unwrap();
    let sender = builder.build().unwrap();
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the provider must be called");
    drop(sender);
    release_tx.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let events: Vec<_> = event_rx.try_iter().map(|event| event.kind).collect();
    assert!(
        !events.contains(&crate::ingress::ConnectionEventKind::CredentialUnavailable),
        "a close must not be reported as an unavailable credential: {events:?}"
    );
}

#[test]
fn qwp_ws_provider_failure_before_dial_has_no_endpoint() {
    use crate::ingress::ConnectionEventKind;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider(|| {
            Err::<String, _>(crate::Error::new(ErrorCode::SocketError, "refresh failed"))
        })
        .unwrap()
        .connection_listener(Arc::new(move |event| tx.send(event.clone()).unwrap()), 0)
        .unwrap();
    let _keep_events_alive = builder.connection_event_source_for_test().unwrap();
    let err = builder.build().unwrap_err();
    assert_eq!(err.code(), ErrorCode::SocketError);
    assert!(!err.msg().contains("HTTP 401"), "{err}");
    let event = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(event.kind, ConnectionEventKind::CredentialUnavailable);
    assert_eq!(event.host, None);
    assert_eq!(event.port, None);
    assert_eq!(event.cause_code, Some(ErrorCode::SocketError));
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        listener.accept(),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn qwp_ws_retries_one_401_with_a_changed_provider_token() {
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let (port, rx) = spawn_401_then_response_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                let n = provider_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, crate::Error>(if n == 0 { "stale" } else { "fresh" }.to_string())
            }
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let _ = sender.flush_and_get_fsn(&mut buf);

    let auth_of = |result: &MockResult| {
        result
            .request_lines
            .iter()
            .find_map(|line| line.split_once(':'))
            .and_then(|_| {
                result.request_lines.iter().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("authorization")
                        .then(|| value.trim().to_string())
                })
            })
            .expect("authorization header")
    };
    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(auth_of(&first), "Bearer stale");
    assert_eq!(auth_of(&second), "Bearer fresh");
    assert_eq!(provider_calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "_oidc")]
#[test]
fn qwp_ws_401_re_resolution_names_the_rejected_token() {
    // As above, but the provider changes its answer only when told which token
    // the server refused -- the cache-first behaviour of `OidcDeviceAuth`,
    // which would otherwise hand the rejected token straight back and leave
    // the 401 standing until that token neared expiry.
    let (port, rx) = spawn_401_then_response_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider(|| {
            Ok::<_, crate::Error>(crate::token_provider::inspect_rejected_token(|rejected| {
                if rejected == Some("stale") {
                    "fresh".to_string()
                } else {
                    "stale".to_string()
                }
            }))
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let _ = sender.flush_and_get_fsn(&mut buf);

    let authorization = |result: &MockResult| {
        result
            .request_lines
            .iter()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().to_string())
            })
            .expect("authorization header")
    };
    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the rejected token was handed back, so the endpoint was not replayed");
    assert_eq!(authorization(&first), "Bearer stale");
    assert_eq!(authorization(&second), "Bearer fresh");
}

#[cfg(all(feature = "sync-reader-qwp-ws", feature = "_oidc"))]
#[test]
fn reader_401_re_resolution_names_the_rejected_token() {
    // The egress reader replays an endpoint after a 401 only when its provider
    // hands back a different token, so it must say which token was refused.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let request = read_request_until_blank(&mut first).unwrap();
        tx.send(String::from_utf8_lossy(&request).into_owned())
            .unwrap();
        first
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        drop(first);
        let (mut second, _) = listener.accept().unwrap();
        // Version 0 lets the reader connect without a SERVER_INFO frame.
        let request_lines = perform_server_upgrade_with_version(&mut second, 0).unwrap();
        tx.send(request_lines.join("\r\n")).unwrap();
        let mut sink = [0u8; 256];
        let _ = second.read(&mut sink);
    });
    let cfg = crate::egress::ReaderConfig::from_conf(format!("ws::addr=127.0.0.1:{port};"))
        .unwrap()
        .token_provider(|| {
            Ok::<_, crate::Error>(crate::token_provider::inspect_rejected_token(|rejected| {
                if rejected == Some("stale") {
                    "fresh".to_string()
                } else {
                    "stale".to_string()
                }
            }))
        })
        .unwrap();
    let reader = crate::egress::Reader::from_config(&cfg);

    let has_authorization = |request: &str, value: &str| {
        request.split("\r\n").any(|line| {
            line.split_once(':').is_some_and(|(key, found)| {
                key.eq_ignore_ascii_case("authorization") && found.trim() == value
            })
        })
    };
    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(has_authorization(&first, "Bearer stale"), "{first}");
    let second = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the rejected token was handed back, so the endpoint was not replayed");
    assert!(has_authorization(&second, "Bearer fresh"), "{second}");
    let reader = reader.expect("the replay with the fresh token connects");
    drop(reader);
    server.join().unwrap();
}

/// An ACK wait that ran out of time while the sender could not reconnect,
/// because its OIDC credential needs a new sign-in, must say so: with the OIDC
/// detail `line_sender_opts_oidc_auth` promises, and without blaming a live
/// server for not acknowledging.
#[cfg(feature = "_oidc")]
fn assert_wait_names_the_lapsed_credential(err: &crate::Error) {
    assert_eq!(err.code(), ErrorCode::FailoverRetry, "{err}");
    assert!(!err.in_doubt(), "{err}");
    let oidc = err
        .oidc_error()
        .unwrap_or_else(|| panic!("no OIDC detail on: {err}"));
    assert_eq!(oidc.kind(), crate::oidc::OidcErrorKind::InteractionRequired);
    assert!(!oidc.acquisition_busy());
    assert!(err.msg().contains("no ack progress"), "{err}");
    assert!(err.msg().contains("reconnecting keeps failing"), "{err}");
    assert!(err.msg().contains("sign_in()"), "{err}");
    assert!(!err.msg().contains("the connection is alive"), "{err}");
}

#[cfg(feature = "_oidc")]
#[test]
fn qwp_ws_wait_names_a_credential_that_blocks_the_initial_connect() {
    // `initial_connect_retry=async` builds the sender before any connection,
    // and nobody has signed in for the token the runner's first connect needs.
    let auth = Arc::new(
        crate::oidc::OidcDeviceAuth::builder()
            .client_id("questdb")
            .device_authorization_endpoint("https://idp.example.com/device")
            .token_endpoint("https://idp.example.com/token")
            .scope("openid")
            .interactive(false)
            .open_browser(false)
            .build()
            .unwrap(),
    );
    let mut sender = SenderBuilder::from_conf("ws::addr=127.0.0.1:1;initial_connect_retry=async;")
        .unwrap()
        .qwp_ws_token_provider({
            let auth = Arc::clone(&auth);
            move || auth.token()
        })
        .unwrap()
        .build()
        .unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    sender.flush(&mut buffer).unwrap();

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(500))
        .unwrap_err();
    assert_wait_names_the_lapsed_credential(&err);
}

/// Connect once, have the server drop the connection, and wait for an ACK
/// while every reconnect fails because the credential needs a new sign-in.
#[cfg(feature = "_oidc")]
fn wait_after_the_credential_lapses_mid_stream(progress: ProgressCase) -> crate::Error {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
    });
    let pulls = Arc::new(AtomicUsize::new(0));
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_token_provider({
            let pulls = Arc::clone(&pulls);
            move || {
                if pulls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok("tok".to_string())
                } else {
                    Err(crate::Error::from(
                        crate::oidc::OidcError::interaction_required(
                            "No usable cached or refreshable OIDC token is available. \
                             Call sign_in() explicitly before starting the transport.",
                        ),
                    ))
                }
            }
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(progress, builder);
    // The server drops the connection once the upgrade is done.
    server.join().unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    sender.flush(&mut buffer).unwrap();

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(800))
        .unwrap_err();
    assert!(pulls.load(Ordering::SeqCst) >= 2, "no reconnect was tried");
    err
}

#[cfg(feature = "_oidc")]
#[test]
fn qwp_ws_wait_names_a_credential_that_blocks_a_background_reconnect() {
    let err = wait_after_the_credential_lapses_mid_stream(ProgressCase::Background);
    assert_wait_names_the_lapsed_credential(&err);
}

#[cfg(feature = "_oidc")]
#[test]
fn qwp_ws_wait_names_a_credential_that_blocks_a_manual_reconnect() {
    let err = wait_after_the_credential_lapses_mid_stream(ProgressCase::Manual);
    assert_wait_names_the_lapsed_credential(&err);
}

#[cfg(feature = "_oidc")]
#[test]
fn qwp_ws_wait_forgets_a_credential_failure_once_reconnected() {
    // One reconnect fails for want of a credential, the next succeeds, and then
    // the server stays silent. The wait's timeout is the server's again: it
    // must not report a reconnect failure that has since been overcome.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (reconnected_tx, reconnected_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut first).unwrap();
        drop(first);
        let (mut second, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut second).unwrap();
        reconnected_tx.send(()).unwrap();
        // Read whatever arrives and never acknowledge it.
        let mut sink = [0u8; 4096];
        while matches!(second.read(&mut sink), Ok(n) if n > 0) {}
    });
    let pulls = Arc::new(AtomicUsize::new(0));
    let mut sender = SenderBuilder::from_conf(format!(
        "ws::addr=127.0.0.1:{port};reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=10;"
    ))
    .unwrap()
    .qwp_ws_token_provider({
        let pulls = Arc::clone(&pulls);
        move || {
            if pulls.fetch_add(1, Ordering::SeqCst) == 1 {
                Err(crate::Error::from(
                    crate::oidc::OidcError::interaction_required("sign in"),
                ))
            } else {
                Ok("tok".to_string())
            }
        }
    })
    .unwrap()
    .build()
    .unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    // Sending finds the dropped connection and starts the reconnect.
    sender.flush(&mut buffer).unwrap();
    reconnected_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the sender reconnected");

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(300))
        .unwrap_err();
    assert!(pulls.load(Ordering::SeqCst) >= 3, "no successful reconnect");
    assert_eq!(err.code(), ErrorCode::FailoverRetry, "{err}");
    assert!(err.oidc_error().is_none(), "{err}");
    assert!(err.msg().contains("the connection is alive"), "{err}");
    drop(sender);
    server.join().unwrap();
}

#[test]
fn qwp_ws_token_provider_rotates_across_reconnects() {
    // The rotating provider must be re-pulled on each (re)connect handshake, so a
    // reconnect carries a freshly rotated token — not the one captured at first
    // connect. Strengthens `qwp_ws_token_provider_reaches_upgrade_handshake`
    // (which only proves the token reaches the FIRST handshake) up to the level
    // of the HTTP (`provider_token_reaches_wire_and_rotates`) and reader
    // (`token_provider_pulled_fresh_each_header_resolution`) rotation guards.
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let (port, rx) = spawn_reconnect_auth_capture_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        // Reconnect fast and tolerate many NACK recycles without poisoning, so a
        // couple of reconnect handshakes happen well within the test window.
        .max_frame_rejections(1000)
        .unwrap()
        .poison_min_escalation_window(Duration::from_secs(60))
        .unwrap()
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(5))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(10))
        .unwrap()
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                let n = provider_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, crate::Error>(format!("rotating-tok-{n}"))
            }
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let _ = sender.flush_and_get_fsn(&mut buf);

    // Two successive (re)connect handshakes, each carrying the next rotated token.
    let auth_of = |result: &MockResult| {
        result
            .request_lines
            .iter()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then(|| v.trim().to_string())
            })
            .expect("the WS upgrade must carry an Authorization header")
    };
    let first = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first handshake");
    let second = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reconnect handshake");
    assert_eq!(auth_of(&first), "Bearer rotating-tok-0");
    assert_eq!(
        auth_of(&second),
        "Bearer rotating-tok-1",
        "the reconnect handshake must re-pull the provider for a rotated token"
    );
    assert!(provider_calls.load(Ordering::SeqCst) >= 2);
}

#[test]
fn qwp_ws_provider_failure_keeps_sf_frames_recoverable() {
    // The QWP/WebSocket ingress counterpart of the ILP/HTTP
    // `provider_error_leaves_buffer_intact_for_retry`, for the initial connect:
    // the reconnect knobs below select the synchronous initial-connect retry, so
    // the provider failure is absorbed inside `build()` -- before any frame is
    // queued -- and must be retried rather than failing the build. The queued
    // frame then drains against the real connect path carrying the recovered
    // token. A provider failure on a *reconnect* with a frame already queued is
    // `qwp_ws_reconnect_provider_failure_keeps_queued_frame_recoverable`.
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let (port, rx) = spawn_mock_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(5))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(10))
        .unwrap()
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                // Fail the first connect round's provider resolution, then recover.
                // A connect the caller waits for retries only a failure the
                // provider classifies retryable (spec D6, D8).
                if provider_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(crate::Error::token_unavailable(
                        true,
                        None,
                        "token source temporarily unavailable",
                    ))
                } else {
                    Ok::<_, crate::Error>("recovered-tok".to_string())
                }
            }
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    // The failed provider round and its retry both ran inside `build()`.
    assert_eq!(provider_calls.load(Ordering::SeqCst), 2);
    sender.flush_and_get_fsn(&mut buf).unwrap();

    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10))
        .expect("the frame must drain once the initial connect recovered");

    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        result.received_frames.len(),
        1,
        "the queued frame drained after the provider recovered"
    );
    assert_eq!(&result.received_frames[0][0..4], b"QWP1");
    let auth = result
        .request_lines
        .iter()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| v.trim().to_string())
        })
        .expect("the recovered handshake must carry an Authorization header");
    assert_eq!(auth, "Bearer recovered-tok");

    // The provider was re-pulled after its failure (the failed round + the
    // recovered round), proving the failure was retried, not terminalized.
    assert!(
        provider_calls.load(Ordering::SeqCst) >= 2,
        "the provider must be re-pulled on the reconnect after a failed round"
    );
}

#[test]
fn qwp_ws_reconnect_provider_failure_keeps_queued_frame_recoverable() {
    // A token-provider failure on a real background *reconnect*, with a frame
    // already sent and unacked, must NOT terminalize the queued
    // store-and-forward frame: the provider failure is a retryable
    // `SocketError`, so the drainer keeps reconnecting and replays the frame
    // once the provider recovers. Connection 0 accepts the frame and drops it
    // unacked; the reconnect's first provider pull fails; connection 1 receives
    // the replayed frame and acks it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel::<(usize, Vec<String>, usize)>();
    thread::spawn(move || {
        for conn in 0..2usize {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let lines = perform_server_upgrade(&mut stream).unwrap();
            let mut frames = 0;
            if read_frame(&mut stream).is_ok() {
                frames += 1;
                if conn == 1 {
                    let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE);
                }
            }
            let _ = tx.send((conn, lines, frames));
            if conn == 0 {
                // Unacked: forces a real mid-stream reconnect.
                drop(stream);
            } else {
                thread::sleep(Duration::from_millis(200));
            }
        }
    });
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(5))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(10))
        .unwrap()
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                // Call 0 is the initial connect; call 1 is the reconnect.
                match provider_calls.fetch_add(1, Ordering::SeqCst) {
                    1 => Err(crate::Error::new(
                        crate::ErrorCode::AuthError,
                        "reconnect-time provider outage",
                    )),
                    n => Ok::<_, crate::Error>(format!("tok-{n}")),
                }
            }
        })
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush_and_get_fsn(&mut buf).unwrap();

    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10))
        .expect("a reconnect-time provider failure must keep the queued frame recoverable");

    let (conn0, _, frames0) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        (conn0, frames0),
        (0, 1),
        "the frame was sent before the drop"
    );
    let (conn1, lines1, frames1) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        (conn1, frames1),
        (1, 1),
        "the frame was replayed after recovery"
    );
    let auth = lines1
        .iter()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| v.trim().to_string())
        })
        .expect("the recovered handshake must carry an Authorization header");
    assert_eq!(auth, "Bearer tok-2", "the failed pull was retried");
}

#[test]
fn qwp_ws_reconnect_401_rotates_token_and_completes_pending_durable_ack() {
    // Ordinary OK does not make an SFA publication durable. Drop that session,
    // reject the first reconnect's stale token, then accept the retry with a
    // rotated token and durably ACK the replay. Each gate is channel-driven so
    // the reconnect cannot race ahead of the withheld durable watermark.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (disconnect_tx, disconnect_rx) = mpsc::channel();
    let (replayed_tx, replayed_rx) = mpsc::channel();
    let (release_durable_tx, release_durable_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut initial, _) = listener.accept().unwrap();
        let initial_lines = perform_server_upgrade_durable(&mut initial).unwrap();
        assert_eq!(
            parse_header(&initial_lines.join("\r\n"), "Authorization").as_deref(),
            Some("Bearer initial")
        );
        assert!(
            initial_lines
                .iter()
                .any(|line| line.eq_ignore_ascii_case("X-QWP-Request-Durable-Ack: true"))
        );

        let mut wire_seq = FIRST_WIRE_SEQUENCE;
        loop {
            let (_, opcode, payload) = read_frame(&mut initial).unwrap();
            match opcode {
                0x2 => {
                    let seq = wire_seq;
                    wire_seq += 1;
                    if !qwp_frame_has_tables(&payload) {
                        continue; // A dictionary catch-up frame is not the publication.
                    }
                    write_qwp_ok_response_with_table_entries(&mut initial, seq, &[("trades", 10)])
                        .unwrap();
                    break;
                }
                0x9 => write_server_frame(&mut initial, 0xA, &payload, false).unwrap(),
                _ => panic!("unexpected opcode {opcode} before the first publication"),
            }
        }
        disconnect_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(initial); // A real mid-stream reconnect with no durable ACK.

        let (mut rejected, _) = listener.accept().unwrap();
        rejected
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = read_request_until_blank(&mut rejected).unwrap();
        assert_eq!(
            parse_header(&String::from_utf8_lossy(&request), "Authorization").as_deref(),
            Some("Bearer stale")
        );
        rejected
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        drop(rejected);

        let (mut replay, _) = listener.accept().unwrap();
        let replay_lines = perform_server_upgrade_durable(&mut replay).unwrap();
        assert_eq!(
            parse_header(&replay_lines.join("\r\n"), "Authorization").as_deref(),
            Some("Bearer fresh")
        );
        assert!(
            replay_lines
                .iter()
                .any(|line| line.eq_ignore_ascii_case("X-QWP-Request-Durable-Ack: true"))
        );

        let mut wire_seq = FIRST_WIRE_SEQUENCE;
        loop {
            let (_, opcode, payload) = read_frame(&mut replay).unwrap();
            match opcode {
                0x2 => {
                    let seq = wire_seq;
                    wire_seq += 1;
                    if !qwp_frame_has_tables(&payload) {
                        continue;
                    }
                    write_qwp_ok_response_with_table_entries(&mut replay, seq, &[("trades", 10)])
                        .unwrap();
                    replayed_tx.send(()).unwrap();
                    break;
                }
                0x9 => write_server_frame(&mut replay, 0xA, &payload, false).unwrap(),
                _ => panic!("unexpected opcode {opcode} before the replay"),
            }
        }
        release_durable_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        write_qwp_durable_ack_response(&mut replay, &[("trades", 10)]).unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });

    let provider_calls = Arc::new(AtomicUsize::new(0));
    let conf = format!(
        "ws::addr=127.0.0.1:{port};\
         request_durable_ack=on;\
         durable_ack_keepalive_interval_millis=10;\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=5000;"
    );
    let builder = SenderBuilder::from_conf(conf)
        .unwrap()
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || {
                let credential = match provider_calls.fetch_add(1, Ordering::SeqCst) {
                    0 => "initial",
                    1 => "stale",
                    _ => "fresh",
                };
                Ok::<_, crate::Error>(credential.to_string())
            }
        })
        .unwrap();
    let mut sender = builder.build().unwrap();
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
        .unwrap();
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(fsn)
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None
    );

    disconnect_tx.send(()).unwrap();
    replayed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let err = sender
        .wait(crate::ingress::AckLevel::Durable, Duration::from_millis(50))
        .expect_err("ordinary OK on the replay must not complete the durable watermark");
    assert_eq!(err.code(), ErrorCode::FailoverRetry);
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(fsn),
        "the replay must have received an ordinary OK"
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None
    );
    release_durable_tx.send(()).unwrap();
    sender
        .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
        .expect("a rotated token must keep the pending publication drainable");
    assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));
    assert_eq!(provider_calls.load(Ordering::SeqCst), 3);
    done_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn qwp_ws_terminal_reject_terminalizes_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_one_response_server(MockQwpResponse::Error {
            status: QWP_STATUS_PARSE_ERROR,
            wire_seq: FIRST_WIRE_SEQUENCE,
            message: b"bad column",
        });
        let mut sender = build_qwp_ws_sender(progress, port);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        assert_eq!(fsn, 0, "mode={}", progress.name());

        let err = sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ServerRejection);
        assert!(
            err.msg().contains("bad column"),
            "mode={}, got: {}",
            progress.name(),
            err.msg()
        );
        assert_eq!(
            err.qwp_ws_rejection().map(|error| error.category),
            Some(QwpWsErrorCategory::ParseError),
            "mode={}",
            progress.name()
        );

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());

        let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
        assert_eq!(qwp_error.category, QwpWsErrorCategory::ParseError);
        assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
        assert_eq!(qwp_error.status, Some(QWP_STATUS_PARSE_ERROR));
        assert_eq!(qwp_error.message.as_deref(), Some("bad column"));
        assert_eq!(qwp_error.message_sequence, Some(FIRST_WIRE_SEQUENCE));
        assert_eq!(qwp_error.from_fsn, fsn);
        assert_eq!(qwp_error.to_fsn, fsn);

        let mut later = sender.new_buffer();
        later
            .table("trades")
            .unwrap()
            .column_i64("qty", 2)
            .unwrap()
            .at_now()
            .unwrap();
        let later_err = sender.flush(&mut later).unwrap_err();
        assert_eq!(later_err.code(), ErrorCode::ServerRejection);
        assert!(
            later_err.msg().contains("bad column"),
            "mode={}, got: {}",
            progress.name(),
            later_err.msg()
        );
        assert!(!later.is_empty(), "mode={}", progress.name());
        assert!(sender.must_close(), "mode={}", progress.name());
    }
}

/// The QWP/WebSocket wire has no frame-count cap: the client streams every
/// buffered frame to a server that never acks a single one, bounded only by
/// the store-and-forward byte budget.
#[test]
fn qwp_ws_wire_has_no_frame_count_cap() {
    // Comfortably above the 128 frames the QWP spec once listed as the
    // per-connection limit, so any frame-count cap up to that size fails
    // this test rather than passing under it.
    const FRAMES: usize = 200;

    let (port, frames) = spawn_silent_never_acking_server();
    let conf = format!("ws::addr=127.0.0.1:{port};");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

    for qty in 0..FRAMES as i64 {
        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .at_now()
            .unwrap();
        sender.flush(&mut buf).unwrap();
    }

    for i in 0..FRAMES {
        let payload = frames
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| {
                panic!("only {i} of {FRAMES} frames reached the server without any ack")
            });
        assert_eq!(&payload[0..4], b"QWP1");
    }
}

#[test]
fn qwp_ws_backpressure_timeout_matches_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, frame_rx, release_tx) = spawn_gated_server(perform_server_upgrade, None);
        // In ordinary-ACK mode the frame-count window is gone, so backpressure
        // comes solely from the segment ring's byte budget: two 512-byte
        // segments, neither of which can be trimmed while the server sits on
        // the first frame without acking it.
        let conf = format!(
            "ws::addr=127.0.0.1:{port};\
             qwp_ws_progress={};\
             sf_max_segment_bytes=512;\
             sf_max_total_bytes=1024;\
             sf_append_deadline_millis=20;",
            progress.name()
        );
        let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

        let mut first = sender.new_buffer();
        first
            .table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let first_fsn = sender.flush_and_get_fsn(&mut first).unwrap().unwrap();
        assert_eq!(first_fsn, 0, "mode={}", progress.name());
        if progress == ProgressCase::Manual {
            assert!(sender.drive_once().unwrap(), "mode={}", progress.name());
        }
        assert_eq!(
            &frame_rx.recv_timeout(Duration::from_secs(5)).unwrap()[0..4],
            b"QWP1"
        );

        // Keep publishing until the ring's byte budget is exhausted. Nothing
        // can be trimmed while the server withholds its ack, so this always
        // terminates well inside the loop bound.
        let mut backpressured = None;
        for _ in 0..64 {
            let mut next = sender.new_buffer();
            next.table("trades")
                .unwrap()
                .column_i64("qty", 2)
                .unwrap()
                .at_now()
                .unwrap();
            if let Err(err) = sender.flush(&mut next) {
                assert!(!next.is_empty(), "mode={}", progress.name());
                backpressured = Some(err);
                break;
            }
        }
        let err = backpressured.unwrap_or_else(|| {
            panic!(
                "the full segment ring must reject a flush, mode={}",
                progress.name()
            )
        });
        assert_eq!(err.code(), ErrorCode::SocketError);
        assert!(
            err.msg()
                .starts_with("QWP/WebSocket Store-and-Forward append timed out"),
            "mode={}, got: {}",
            progress.name(),
            err.msg()
        );
        let _ = release_tx.send(());
    }
}

#[test]
fn qwp_ws_durable_ack_requires_upgrade_echo() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (request_tx, request_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request_lines = upgrade_mock_stream(&mut stream);
        request_tx.send(request_lines).unwrap();
    });

    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=on;");
    let err = SenderBuilder::from_conf(conf).unwrap().build().unwrap_err();
    assert!(
        err.msg().contains("server did not enable durable ACK"),
        "got: {}",
        err.msg()
    );

    let request_lines = request_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        request_lines
            .iter()
            .any(|line| line.eq_ignore_ascii_case("X-QWP-Request-Durable-Ack: true"))
    );
    server.join().unwrap();
}

#[test]
fn qwp_ws_durable_ack_completion_waits_for_durable_confirmation_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (allow_ack_tx, allow_ack_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request_lines =
                upgrade_mock_stream_with_durable_ack(&mut stream, Some(MOCK_DURABLE_ON));
            assert!(
                request_lines
                    .iter()
                    .any(|line| line.eq_ignore_ascii_case("X-QWP-Request-Durable-Ack: true"))
            );

            let (_, opcode, payload) = read_frame(&mut stream).unwrap();
            assert_eq!(opcode, 0x2);
            assert_eq!(&payload[0..4], b"QWP1");
            write_qwp_ok_response_with_table_entries(
                &mut stream,
                FIRST_WIRE_SEQUENCE,
                &[("trades", 10)],
            )
            .unwrap();

            allow_ack_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Keep this test about durable completion. Keepalive scheduling is
            // covered independently by the transport driver tests.
            write_qwp_durable_ack_response(&mut stream, &[("trades", 10)]).unwrap();

            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });

        let conf = format!(
            "ws::addr=127.0.0.1:{port};\
             qwp_ws_progress={};\
             request_durable_ack=on;",
            progress.name()
        );
        let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 7)
            .unwrap()
            .at_now()
            .unwrap();

        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        // The durable ack is gated server-side: a bounded wait must time out.
        let err = sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_millis(50))
            .expect_err("gated durable ack must time out the bounded wait");
        assert_eq!(
            err.code(),
            ErrorCode::FailoverRetry,
            "mode={}: {}",
            progress.name(),
            err.msg()
        );
        assert!(
            err.msg().contains("timed out"),
            "mode={}: {}",
            progress.name(),
            err.msg()
        );
        assert_eq!(
            sender.acked_fsn().unwrap(),
            None,
            "mode={}",
            progress.name()
        );

        allow_ack_tx.send(()).unwrap();
        sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mode={}: {e}", progress.name()));
        assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));
        done_tx.send(()).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn qwp_ws_sender_fsn_watermarks_and_close_drain_work_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_mock_server();
        let mut sender = build_qwp_ws_sender(progress, port);
        assert_eq!(sender.published_fsn().unwrap(), None);
        assert_eq!(sender.acked_fsn().unwrap(), None);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 7)
            .unwrap()
            .at_now()
            .unwrap();

        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        assert_eq!(fsn, 0, "mode={}", progress.name());
        assert!(buf.is_empty(), "mode={}", progress.name());
        assert_eq!(sender.published_fsn().unwrap(), Some(fsn));

        sender.close_drain().unwrap();
        assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());
    }
}

#[test]
fn sender_sfa_fully_delivered_tracks_ok_and_durable_watermarks() {
    let (port, frame_rx, ok_tx, durable_tx) = spawn_delayed_durable_ack_server(MOCK_DURABLE_ON);
    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=on;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    assert!(sender.sfa_fully_delivered(false));
    assert!(sender.sfa_fully_delivered(true));

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert_eq!(fsn, FIRST_WIRE_SEQUENCE);
    let payload = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&payload[0..4], b"QWP1");
    assert!(!sender.sfa_fully_delivered(false));
    assert!(!sender.sfa_fully_delivered(true));

    ok_tx.send(()).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || sender.sfa_fully_delivered(false)),
        "OK watermark should cover the published frame"
    );
    assert!(
        !sender.sfa_fully_delivered(true),
        "durable watermark must wait for durable ACK coverage"
    );

    durable_tx.send(()).unwrap();
    sender
        .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
        .unwrap();
    assert!(sender.sfa_fully_delivered(false));
    assert!(sender.sfa_fully_delivered(true));

    #[cfg(feature = "sync-sender-http")]
    {
        let http_sender = SenderBuilder::new(Protocol::Http, "127.0.0.1", 1)
            .protocol_version(ProtocolVersion::V1)
            .unwrap()
            .build()
            .unwrap();
        assert!(http_sender.sfa_fully_delivered(false));
        assert!(http_sender.sfa_fully_delivered(true));
    }
}

/// `completed_fsn` is the non-blocking counterpart to `wait`: it must expose
/// the OK (server-accepted) watermark separately from the durable one, without
/// blocking. A caller that polls watermarks on the thread owning the socket
/// cannot use `wait` for this — a blocking barrier there stalls the whole
/// pipeline — so the split has to be observable by polling alone.
#[test]
fn sender_completed_fsn_polls_ok_ahead_of_durable() {
    let (port, frame_rx, ok_tx, durable_tx) = spawn_delayed_durable_ack_server(MOCK_DURABLE_ON);
    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=on;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        None
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None
    );

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Publication alone must not move either completion level, so a
    // watermark wired to `published_fsn()` cannot pass the gate below.
    assert_eq!(sender.published_fsn().unwrap(), Some(fsn));
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        None,
        "OK watermark must not cover a frame the server has not accepted"
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None,
        "durable watermark must not cover a frame the server has not accepted"
    );
    assert_eq!(sender.acked_fsn().unwrap(), None);

    // Server accepts the frame but the durable ACK is still gated: the OK
    // watermark must cover the frame while the durable one does not.
    ok_tx.send(()).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || sender
            .completed_fsn(crate::ingress::AckLevel::Ok)
            .unwrap()
            == Some(fsn)),
        "OK watermark must cover the published frame once the server accepts it"
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None,
        "durable watermark must not advance before durable ACK coverage"
    );
    // The durable poll must agree with the existing accessor at all times.
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        sender.acked_fsn().unwrap()
    );

    durable_tx.send(()).unwrap();
    sender
        .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
        .unwrap();
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(fsn)
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        Some(fsn)
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        sender.acked_fsn().unwrap()
    );
}

#[test]
fn sender_local_durable_ack_trims_only_on_local_ack() {
    use crate::ingress::AckLevel;
    // The mock grants `local` only if the request header asks for `local`.
    let (port, frame_rx, ok_tx, durable_tx) = spawn_delayed_durable_ack_server(MOCK_DURABLE_LOCAL);
    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=local;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    let err = sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect_err("Durable needs a replicated tier");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall);
    assert_eq!(
        err.msg(),
        "AckLevel::Durable requires `request_durable_ack=on`, `replicated`, or `local,replicated` in the connect string."
    );

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    ok_tx.send(()).unwrap();
    assert!(wait_until(Duration::from_secs(5), || sender
        .completed_fsn(AckLevel::Ok)
        .unwrap()
        == Some(fsn)));
    assert_eq!(sender.acked_fsn().unwrap(), None);
    assert_eq!(sender.completed_fsn(AckLevel::LocalDurable).unwrap(), None);
    assert!(!sender.sfa_fully_delivered(true));

    durable_tx.send(()).unwrap();
    sender
        .wait(AckLevel::LocalDurable, Duration::from_secs(5))
        .unwrap();
    assert_eq!(sender.acked_fsn().unwrap(), Some(fsn));
    assert_eq!(
        sender.completed_fsn(AckLevel::LocalDurable).unwrap(),
        Some(fsn)
    );
    assert!(sender.sfa_fully_delivered(true));
}

#[test]
fn sender_local_and_replicated_trims_only_on_replicated_ack() {
    use crate::ingress::AckLevel;
    const LOCAL_AND_REPLICATED: MockDurableTier = MockDurableTier {
        request: "local,replicated",
        echo: "local,replicated",
        ack_status: QWP_STATUS_DURABLE_ACK,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (replicated_tx, replicated_rx) = mpsc::channel::<()>();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade_with_durable_tier(&mut stream, LOCAL_AND_REPLICATED).unwrap();
        let read_data_frame = |stream: &mut TcpStream| loop {
            let (_fin, opcode, _payload) = read_frame(stream).unwrap();
            if opcode == 0x2 {
                break;
            }
        };
        read_data_frame(&mut stream);
        write_qwp_ok_response_with_table_entries(&mut stream, 0, &[("trades", 10)]).unwrap();
        read_data_frame(&mut stream);
        // The local ack covers both frames; the OK after it marks it consumed.
        write_qwp_durable_ack_response_with_status(
            &mut stream,
            QWP_STATUS_LOCAL_DURABLE_ACK,
            &[("trades", 11)],
        )
        .unwrap();
        write_qwp_ok_response_with_table_entries(&mut stream, 1, &[("trades", 11)]).unwrap();

        replicated_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_durable_ack_response(&mut stream, &[("trades", 11)]).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });

    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=local,replicated;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    let mut fsns = Vec::new();
    for qty in [1, 2] {
        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .at_now()
            .unwrap();
        fsns.push(sender.flush_and_get_fsn(&mut buf).unwrap().unwrap());
    }
    let last = fsns[1];

    assert!(wait_until(Duration::from_secs(5), || sender
        .completed_fsn(AckLevel::Ok)
        .unwrap()
        == Some(last)));
    assert_eq!(sender.acked_fsn().unwrap(), None);
    assert_eq!(sender.completed_fsn(AckLevel::Durable).unwrap(), None);
    assert!(!sender.sfa_fully_delivered(true));
    let err = sender
        .wait(AckLevel::Durable, Duration::from_millis(50))
        .expect_err("a local ack must not complete a replicated wait");
    assert_eq!(err.code(), ErrorCode::FailoverRetry, "{}", err.msg());
    let err = sender
        .wait(AckLevel::LocalDurable, Duration::from_secs(5))
        .expect_err("LocalDurable is refused when the set trims on replicated");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall);

    replicated_tx.send(()).unwrap();
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .unwrap();
    assert_eq!(sender.acked_fsn().unwrap(), Some(last));
    assert!(sender.sfa_fully_delivered(true));
    drop(sender);
    server.join().unwrap();
}

#[test]
fn qwp_ws_local_durable_ack_requires_full_upgrade_echo() {
    let partial_grant = MockDurableTier {
        request: "local,replicated",
        echo: "local",
        ack_status: QWP_STATUS_LOCAL_DURABLE_ACK,
    };
    for (setting, grant, echoed) in [
        ("local", None, "<no X-QWP-Durable-Ack header>"),
        ("local,replicated", Some(partial_grant), "local"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            upgrade_mock_stream_with_durable_ack(&mut stream, grant)
        });

        let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack={setting};");
        let err = SenderBuilder::from_conf(conf).unwrap().build().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolVersionError, "{}", err.msg());
        assert_eq!(
            err.msg(),
            format!(
                "WebSocket upgrade failed: server did not enable durable ACK \
                 [requested={setting}, echoed={echoed}]"
            )
        );
        let request_lines = server.join().unwrap();
        let expected = format!("X-QWP-Request-Durable-Ack: {setting}");
        assert!(request_lines.contains(&expected));
    }
}

/// Negative control: the poll is QWP/WebSocket-only and must say so rather
/// than silently reporting "nothing completed" on a transport that has no
/// frame sequence numbers at all.
#[cfg(feature = "sync-sender-http")]
#[test]
fn sender_completed_fsn_rejects_non_qwp_ws_senders() {
    let http_sender = SenderBuilder::new(Protocol::Http, "127.0.0.1", 1)
        .protocol_version(ProtocolVersion::V1)
        .unwrap()
        .build()
        .unwrap();
    let err = http_sender
        .completed_fsn(crate::ingress::AckLevel::Ok)
        .expect_err("completed_fsn is QWP/WebSocket-only");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall);
    assert!(
        err.msg().contains("completed_fsn"),
        "error should name the rejected call, got: {}",
        err.msg()
    );
}

/// `wait` guards the handler variant before dispatching to
/// `qwp_ws_completed_fsn`, whose own fallback is a plain error rather than a
/// panic. Sibling of the `completed_fsn` control above, which was covered
/// while this one was not.
#[cfg(feature = "sync-sender-http")]
#[test]
fn qwp_ws_wait_rejects_non_qwp_ws_senders() {
    let mut http_sender = SenderBuilder::new(Protocol::Http, "127.0.0.1", 1)
        .protocol_version(ProtocolVersion::V1)
        .unwrap()
        .build()
        .unwrap();
    let err = http_sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(100))
        .expect_err("wait is QWP/WebSocket-only");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall);
    assert!(
        err.msg().contains("wait"),
        "error should name the rejected call, got: {}",
        err.msg()
    );
}

/// An explicit `Durable` poll is refused without `request_durable_ack=on`,
/// exactly as `wait` refuses it: in that configuration the durable watermark
/// is only acceptance coverage, so answering the poll would hand a caller a
/// weaker guarantee than it asked for. `acked_fsn` keeps its older unchecked
/// behaviour, which this pins too.
#[test]
fn sender_completed_fsn_rejects_durable_without_opt_in_like_wait() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, _rx) = spawn_mock_server();
        let mut sender = build_qwp_ws_sender(progress, port);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", 1)
            .unwrap()
            .at_now()
            .unwrap();
        let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mode={}: {e}", progress.name()));

        let err = sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .expect_err("completed_fsn must reject Durable without opt-in");
        assert_durable_ack_without_opt_in(err, progress);

        // The blocking barrier refuses the same input.
        let err = sender
            .wait(crate::ingress::AckLevel::Durable, Duration::from_secs(5))
            .expect_err("wait must reject Durable without opt-in");
        assert_durable_ack_without_opt_in(err, progress);

        // `acked_fsn` predates the check and still reports the watermark,
        // which is acceptance coverage here.
        assert_eq!(
            sender.acked_fsn().unwrap(),
            Some(fsn),
            "mode={}",
            progress.name()
        );
        assert_eq!(
            sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
            Some(fsn),
            "mode={}",
            progress.name()
        );
    }
}

/// The poll reports a terminal rejection but is not a dispatch point: the
/// buffered diagnostic must survive it for the error handler, which only runs
/// on `flush`, `flush_and_get_fsn`, `wait`, `drive_once` and `close_drain`.
/// Background mode only: a manual sender observes the socket solely through
/// `drive_once`, which dispatches in the same call, so nothing can be polled
/// ahead of the handler there.
#[test]
fn sender_completed_fsn_polls_terminal_reject_without_dispatching_handler() {
    let (port, frame_rx, reject_tx) = spawn_gated_server(
        perform_server_upgrade,
        Some((QWP_STATUS_PARSE_ERROR, b"bad column")),
    );
    let (error_tx, error_rx) = mpsc::channel();
    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_error_handler(move |error| {
            error_tx.send(error.clone()).unwrap();
        })
        .unwrap()
        .build()
        .unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // The rejection is gated until after publication, so the flush above
    // cannot have dispatched it and polling is the only thing that observes it.
    reject_tx.send(()).unwrap();
    let mut polled = None;
    assert!(
        wait_until(Duration::from_secs(5), || {
            polled = sender.completed_fsn(crate::ingress::AckLevel::Ok).err();
            polled.is_some()
        }),
        "the poll must surface the terminal rejection"
    );
    let polled = polled.unwrap();
    assert_eq!(polled.code(), ErrorCode::ServerRejection);
    assert_eq!(
        polled.qwp_ws_rejection().map(|error| error.category),
        Some(QwpWsErrorCategory::ParseError)
    );
    assert_eq!(
        error_rx.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "polling must not dispatch to the error handler"
    );

    let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
    assert_eq!(qwp_error.category, QwpWsErrorCategory::ParseError);
    assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(qwp_error.status, Some(QWP_STATUS_PARSE_ERROR));
    assert_eq!(qwp_error.from_fsn, fsn);

    // The next flush is the dispatch point a polling caller reaches first;
    // it must deliver the notification exactly once.
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 2)
        .unwrap()
        .at_now()
        .unwrap();
    let err = sender.flush(&mut buf).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ServerRejection);
    let callback_error = error_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(callback_error.category, QwpWsErrorCategory::ParseError);
    assert_eq!(callback_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(callback_error.from_fsn, fsn);

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ServerRejection);
    assert_eq!(error_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
}

/// A durable-ACK sender whose frame is rejected outright never receives a
/// durable ACK, so the `Durable` poll must report the terminal rejection
/// rather than `None`: a poller reading `None` would take a dead sender for a
/// stalled one.
#[test]
fn sender_completed_fsn_durable_poll_reports_terminal_reject() {
    let (port, frame_rx, reject_tx) = spawn_gated_server(
        perform_server_upgrade_durable,
        Some((QWP_STATUS_SCHEMA_MISMATCH, b"bad schema")),
    );
    let conf = format!("ws::addr=127.0.0.1:{port};request_durable_ack=on;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None
    );

    reject_tx.send(()).unwrap();
    let mut polled = None;
    assert!(
        wait_until(Duration::from_secs(5), || {
            polled = sender
                .completed_fsn(crate::ingress::AckLevel::Durable)
                .err();
            polled.is_some()
        }),
        "the durable poll must surface the terminal rejection"
    );
    let polled = polled.unwrap();
    assert_eq!(polled.code(), ErrorCode::ServerRejection);
    assert_eq!(
        polled.qwp_ws_rejection().map(|error| error.category),
        Some(QwpWsErrorCategory::SchemaMismatch)
    );
    assert_eq!(
        sender.acked_fsn().unwrap_err().code(),
        ErrorCode::ServerRejection
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Ok)
            .unwrap_err()
            .code(),
        ErrorCode::ServerRejection
    );

    let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
    assert_eq!(qwp_error.category, QwpWsErrorCategory::SchemaMismatch);
    assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(qwp_error.from_fsn, fsn);
}

/// Manual progress mode has no separate OK tracker, so `Ok` does not become
/// observable on acceptance the way it does in background mode. The doc
/// scopes the "Ok advances ahead of Durable" split to background mode; this
/// pins the manual half of that claim, which nothing covered.
#[test]
fn sender_completed_fsn_manual_mode_reports_one_watermark_under_durable_ack() {
    let (port, frame_rx, ok_tx, durable_tx) = spawn_delayed_durable_ack_server(MOCK_DURABLE_ON);
    let conf = format!("ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;request_durable_ack=on;");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();

    // Manual mode does not touch the socket until driven, so the frame only
    // reaches the server once `drive_once` runs.
    let mut published = false;
    assert!(
        wait_until(Duration::from_secs(5), || {
            let _ = sender.drive_once();
            published |= frame_rx.try_recv().is_ok();
            published
        }),
        "manual mode must publish the frame once driven"
    );

    // Acceptance only: drive until the OK response has been consumed.
    // Background mode would report `Ok` covering the frame here while
    // `Durable` stayed `None`; manual mode must keep the two equal.
    ok_tx.send(()).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            let _ = sender.drive_once();
            sender.qwp_ws_totals().unwrap().acks >= 1
        }),
        "server OK must be consumed"
    );
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        None,
        "manual mode must not expose a separate OK watermark"
    );
    assert_eq!(
        sender
            .completed_fsn(crate::ingress::AckLevel::Durable)
            .unwrap(),
        None
    );

    durable_tx.send(()).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            let _ = sender.drive_once();
            sender
                .completed_fsn(crate::ingress::AckLevel::Durable)
                .unwrap()
                == Some(fsn)
        }),
        "durable watermark must cover the frame once driven"
    );
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(fsn),
        "both levels converge once the durable ACK lands"
    );
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        sender.acked_fsn().unwrap()
    );
}

#[test]
fn qwp_ws_deep_durable_backlog_fills_byte_ring_replays_and_recovers() {
    check_deep_durable_backlog_replays_and_recovers(
        "on",
        MOCK_DURABLE_ON,
        crate::ingress::AckLevel::Durable,
    );
}

#[test]
fn qwp_ws_deep_local_durable_backlog_fills_byte_ring_replays_and_recovers() {
    check_deep_durable_backlog_replays_and_recovers(
        "local",
        MOCK_DURABLE_LOCAL,
        crate::ingress::AckLevel::LocalDurable,
    );
}

fn check_deep_durable_backlog_replays_and_recovers(
    request_durable_ack: &str,
    tier: MockDurableTier,
    durable_level: crate::ingress::AckLevel,
) {
    const MIN_DEEP_BACKLOG: usize = 64;

    let DurableBacklogServer {
        port,
        initial_ok_count,
        disconnect_tx,
        replayed_rx,
        release_durable_tx,
        resumed_rx,
        done_tx,
        handle,
    } = spawn_durable_backlog_reconnect_server(tier);
    let conf = format!(
        "ws::addr=127.0.0.1:{port};\
         request_durable_ack={request_durable_ack};\
         sf_max_segment_bytes=512;\
         sf_max_total_bytes=8192;\
         sf_append_deadline_millis=100;\
         durable_ack_keepalive_interval_millis=10;\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=5000;"
    );
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

    let mut published = 0usize;
    let mut last_fsn = None;
    let mut before_last_fsn = None;
    let (mut blocked, backpressure) = loop {
        let mut next = sender.new_buffer();
        next.table("trades")
            .unwrap()
            .column_i64("qty", published as i64)
            .unwrap()
            .at_now()
            .unwrap();
        match sender.flush_and_get_fsn(&mut next) {
            Ok(Some(fsn)) => {
                published += 1;
                before_last_fsn = last_fsn.replace(fsn);
            }
            Ok(None) => panic!("non-empty durable frame did not publish an FSN"),
            Err(err) => break (next, err),
        }
    };

    let last_fsn = last_fsn.unwrap();
    assert!(!blocked.is_empty());
    assert_eq!(backpressure.code(), ErrorCode::SocketError);
    assert!(
        backpressure
            .msg()
            .contains("timed out waiting for ACK-driven segment trim"),
        "expected byte-ring backpressure, got: {}",
        backpressure.msg()
    );
    assert!(
        published >= MIN_DEEP_BACKLOG,
        "byte ring held only {published} frames; test did not build a deep backlog"
    );

    assert!(
        wait_until(Duration::from_secs(5), || {
            initial_ok_count.load(Ordering::Acquire) == published
        }),
        "server ordinary-OKed only {} of {published} frames",
        initial_ok_count.load(Ordering::Acquire)
    );
    assert!(
        wait_until(Duration::from_secs(5), || sender.sfa_fully_delivered(false)),
        "ordinary OK watermark did not cover the deep backlog"
    );
    assert!(
        !sender.sfa_fully_delivered(true),
        "durable watermark advanced while durable ACKs were withheld"
    );
    assert_eq!(sender.acked_fsn().unwrap(), None);
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(last_fsn),
        "OK poll must cover every ordinary-OKed frame"
    );
    assert_eq!(sender.completed_fsn(durable_level).unwrap(), None);

    disconnect_tx.send(published).unwrap();
    let replayed = replayed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(replayed, published);
    assert!(
        wait_until(Duration::from_secs(5), || sender.sfa_fully_delivered(false)),
        "ordinary OK watermark did not recover after replay"
    );
    assert!(!sender.sfa_fully_delivered(true));
    assert_eq!(sender.acked_fsn().unwrap(), None);
    // Replay must leave the OK poll covering the backlog while the durable
    // level is still withheld.
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(last_fsn)
    );
    assert_eq!(sender.completed_fsn(durable_level).unwrap(), None);
    assert!(
        wait_until(Duration::from_secs(5), || {
            let totals = sender.qwp_ws_totals().unwrap();
            totals.reconnects_succeeded >= 1 && totals.frames_replayed >= published as u64
        }),
        "reconnect/replay counters did not cover the deep backlog: {:?}",
        sender.qwp_ws_totals().unwrap()
    );
    let totals = sender.qwp_ws_totals().unwrap();
    assert_eq!(totals.reconnects_succeeded, 1);
    assert_eq!(totals.frames_replayed, published as u64);

    // The other tier's ack for the whole backlog arrives first; only this
    // tier's ack, which stops one frame short, may trim.
    release_durable_tx.send(()).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            sender.completed_fsn(durable_level).unwrap() == before_last_fsn
        }),
        "durable watermark {:?}, expected {before_last_fsn:?}",
        sender.completed_fsn(durable_level).unwrap()
    );
    assert_eq!(sender.acked_fsn().unwrap(), before_last_fsn);
    assert!(!sender.sfa_fully_delivered(true));

    release_durable_tx.send(()).unwrap();
    sender.wait(durable_level, Duration::from_secs(5)).unwrap();
    assert_eq!(sender.completed_fsn(durable_level).unwrap(), Some(last_fsn));
    assert_eq!(
        sender.completed_fsn(crate::ingress::AckLevel::Ok).unwrap(),
        Some(last_fsn)
    );
    assert_eq!(sender.acked_fsn().unwrap(), Some(last_fsn));
    assert!(sender.sfa_fully_delivered(true));

    let resumed_fsn = sender
        .flush_and_get_fsn(&mut blocked)
        .unwrap()
        .expect("the blocked frame must publish after durable segment trim");
    assert_eq!(resumed_fsn, last_fsn + 1);
    sender.wait(durable_level, Duration::from_secs(5)).unwrap();
    resumed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(sender.acked_fsn().unwrap(), Some(resumed_fsn));
    assert_eq!(
        sender.completed_fsn(durable_level).unwrap(),
        Some(resumed_fsn)
    );

    done_tx.send(()).unwrap();
    drop(sender);
    handle.join().unwrap();
}

#[test]
fn qwp_ws_close_flush_timeout_minus_one_skips_close_drain_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);
        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        // Stay silent but alive until the client closes, so a fast
        // `close_drain` is provably "skipped the wait" and not "server went
        // away". If close regresses into waiting for the un-acked frame, the
        // 5s read timeout above ends the hold and unblocks it via EOF, which
        // the elapsed assertion below then catches.
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });

    let conf = format!("ws::addr=127.0.0.1:{port};close_flush_timeout_millis=-1;");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();

    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert_eq!(fsn, 0);
    let frame = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");

    let started = Instant::now();
    sender.close_drain().unwrap();
    // 2s is far above any scheduler stall but well below the ~5s a close that
    // regressed into waiting for the un-acked frame would take (see the
    // server hold above).
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "close_drain waited despite close_flush_timeout_millis=-1"
    );
    drop(sender);
    server.join().unwrap();
}

/// Upgrade the first connection and hand it to `first`, then drop every later
/// connection as soon as it is accepted, until `done` is set.
///
/// Every reconnect then fails fast at the WebSocket upgrade. A closed port
/// would not: Windows retransmits the SYN against a refused port before
/// failing the connect, which outlasts these tests' deadlines (see
/// `spawn_accept_then_drop_server`).
fn spawn_upgrade_once_then_drop_server(
    done: Arc<AtomicBool>,
    first: impl FnOnce(TcpStream) + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        first(stream);
        listener.set_nonblocking(true).unwrap();
        while !done.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => drop(stream),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("accept-then-drop listener failed: {err}"),
            }
        }
    });
    (port, handle)
}

#[test]
fn qwp_ws_manual_close_honors_deadline_while_token_refresh_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        // Drop the only listener with the frame still unacknowledged. The next
        // drive enters the retryable reconnect/provider Waiting state.
    });

    let provider_calls = Arc::new(AtomicUsize::new(0));
    let conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         close_flush_timeout_millis=120;reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=20;"
    );
    let mut sender = SenderBuilder::from_conf(&conf)
        .unwrap()
        .qwp_ws_token_provider({
            let provider_calls = Arc::clone(&provider_calls);
            move || match provider_calls.fetch_add(1, Ordering::SeqCst) {
                0 => Ok("initial-token".to_string()),
                _ => Err(crate::Error::new(
                    crate::ErrorCode::SocketError,
                    "refresh failed while closing",
                )),
            }
        })
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();
    assert!(sender.drive_once().unwrap());
    frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    server.join().unwrap();

    let started = Instant::now();
    let err = sender
        .close_drain()
        .expect_err("unacknowledged close must stop at its configured deadline");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "manual close ignored its deadline: {elapsed:?}"
    );
    assert!(err.msg().contains("close drain timed out"), "{err}");
    assert!(
        err.msg().contains("refresh failed while closing"),
        "the timeout must carry the reconnect failure: {err}"
    );
    assert!(provider_calls.load(Ordering::SeqCst) >= 2);
}

/// Connect once, have the server go away, and wait for an ACK while every
/// reconnect fails.
fn wait_after_the_server_disappears_mid_stream(progress: ProgressCase) -> crate::Error {
    let done = Arc::new(AtomicBool::new(false));
    let (dropped_tx, dropped_rx) = mpsc::channel();
    let (port, server) = spawn_upgrade_once_then_drop_server(Arc::clone(&done), move |stream| {
        drop(stream);
        dropped_tx.send(()).unwrap();
    });
    let builder = SenderBuilder::from_conf(format!(
        "ws::addr=127.0.0.1:{port};reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=20;"
    ))
    .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(progress, builder);
    dropped_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    sender.flush(&mut buffer).unwrap();

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(800))
        .unwrap_err();
    drop(sender);
    done.store(true, Ordering::Release);
    server.join().unwrap();
    err
}

fn assert_wait_names_the_failing_reconnect(err: &crate::Error) {
    assert_eq!(err.code(), ErrorCode::FailoverRetry, "{err}");
    assert!(!err.in_doubt(), "{err}");
    assert!(err.msg().contains("no ack progress"), "{err}");
    assert!(err.msg().contains("reconnecting keeps failing"), "{err}");
    assert!(!err.msg().contains("the connection is alive"), "{err}");
}

#[test]
fn qwp_ws_wait_names_a_failing_initial_connect() {
    // `initial_connect_retry=async` builds the sender before any connection,
    // and the endpoint drops every connection before the upgrade, so the
    // runner's first connect fails.
    let done = Arc::new(AtomicBool::new(false));
    let (port, server) = spawn_accept_then_drop_server(Arc::clone(&done));
    let mut sender = SenderBuilder::from_conf(format!(
        "ws::addr=127.0.0.1:{port};initial_connect_retry=async;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;"
    ))
    .unwrap()
    .build()
    .unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    sender.flush(&mut buffer).unwrap();

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(500))
        .unwrap_err();
    drop(sender);
    done.store(true, Ordering::Release);
    server.join().unwrap();
    assert_wait_names_the_failing_reconnect(&err);
}

#[test]
fn qwp_ws_wait_names_a_failing_background_reconnect() {
    let err = wait_after_the_server_disappears_mid_stream(ProgressCase::Background);
    assert_wait_names_the_failing_reconnect(&err);
    assert!(err.msg().contains("background runner"), "{err}");
}

#[test]
fn qwp_ws_wait_names_a_failing_manual_reconnect() {
    let err = wait_after_the_server_disappears_mid_stream(ProgressCase::Manual);
    assert_wait_names_the_failing_reconnect(&err);
    // No runner reconnects a manual-progress sender: its caller does.
    assert!(!err.msg().contains("background runner"), "{err}");
    assert!(err.msg().contains("only while it is driven"), "{err}");
}

#[test]
fn qwp_ws_wait_forgets_a_reconnect_failure_once_reconnected() {
    // One reconnect fails, the next succeeds, and then the server stays
    // silent. The wait's timeout is the server's again: it must not report a
    // reconnect failure that has since been overcome.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (reconnected_tx, reconnected_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut first).unwrap();
        drop(first);
        // Fail one reconnect: hang up before answering the upgrade.
        let (mut refused, _) = listener.accept().unwrap();
        let _ = read_request_until_blank(&mut refused);
        drop(refused);
        let (mut second, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut second).unwrap();
        reconnected_tx.send(()).unwrap();
        // Read whatever arrives and never acknowledge it.
        let mut sink = [0u8; 4096];
        while matches!(second.read(&mut sink), Ok(n) if n > 0) {}
    });
    let mut sender = SenderBuilder::from_conf(format!(
        "ws::addr=127.0.0.1:{port};reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=10;"
    ))
    .unwrap()
    .build()
    .unwrap();
    let mut buffer = sender.new_buffer();
    buffer
        .table("t")
        .unwrap()
        .column_i64("x", 1)
        .unwrap()
        .at(TimestampNanos::now())
        .unwrap();
    // Sending finds the dropped connection and starts the reconnect.
    sender.flush(&mut buffer).unwrap();
    reconnected_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the sender reconnected");

    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_millis(300))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::FailoverRetry, "{err}");
    assert!(err.msg().contains("the connection is alive"), "{err}");
    drop(sender);
    server.join().unwrap();
}

#[test]
fn qwp_ws_drop_interrupts_blocked_background_send() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send_started_tx, send_started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        socket2::SockRef::from(&stream)
            .set_recv_buffer_size(4096)
            .unwrap();
        upgrade_mock_stream(&mut stream);
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        // Observe the first data byte without consuming it, then leave the
        // receive window full so the client's large frame blocks in write().
        let mut byte = [0u8; 1];
        stream.peek(&mut byte).unwrap();
        send_started_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{port};\
         close_flush_timeout_millis=-1;\
         sf_max_segment_bytes=16777216;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    let value = "x".repeat(8 * 1024 * 1024);
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_str("payload", value.as_str())
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    send_started_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap();

    let started = Instant::now();
    drop(sender);
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    server.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(1),
        "drop waited for the socket write timeout: {elapsed:?}"
    );
}

fn assert_qwp_ws_drop_interrupts_stalled_connect(scheme: &str, tls_options: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let wait_for_client_hello = scheme == "wss";
    let (connect_stalled_tx, connect_stalled_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if wait_for_client_hello {
            let mut record_header = [0u8; 5];
            stream.read_exact(&mut record_header).unwrap();
            assert_eq!(record_header[0], 0x16, "expected a TLS handshake record");

            let record_len = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
            let mut record = vec![0u8; record_len];
            stream.read_exact(&mut record).unwrap();
            assert_eq!(record.first(), Some(&0x01), "expected a TLS ClientHello");
        } else {
            let request = read_request_until_blank(&mut stream).unwrap();
            assert!(
                request.ends_with(b"\r\n\r\n"),
                "expected a complete WebSocket upgrade request"
            );
        }

        // Give the client time to finish writing and block waiting for the
        // reply, so the drop exercises the traffic gate waking a recv already
        // in flight (CancelIoEx on Windows). This delay is outside the
        // measured sender shutdown interval.
        thread::sleep(Duration::from_millis(200));
        connect_stalled_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    });

    let conf = format!(
        "{scheme}::addr=127.0.0.1:{port};\
         initial_connect_retry=async;\
         {tls_options}"
    );
    let sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    connect_stalled_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap();

    let started = Instant::now();
    drop(sender);
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    server.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(1),
        "{scheme} drop did not interrupt the stalled connect phase: {elapsed:?}"
    );
}

#[test]
fn qwp_ws_drop_interrupts_stalled_websocket_upgrade() {
    assert_qwp_ws_drop_interrupts_stalled_connect("ws", "");
}

#[test]
fn qwp_ws_drop_interrupts_stalled_tls_handshake() {
    let mut cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    cert.pop();
    cert.push("tls_certs/server_rootCA.pem");
    let tls_options = format!("tls_roots={};", cert.display());
    assert_qwp_ws_drop_interrupts_stalled_connect("wss", &tls_options);
}

/// Run with:
/// `QWP_WS_PUBLIC_BENCH_ROWS=20000000 cargo test --release --manifest-path questdb-rs/Cargo.toml --features sync-sender-qwp-ws qwp_ws_public_sender_batch_throughput_benchmark --lib -- --ignored --nocapture --test-threads=1`
#[test]
#[ignore = "performance benchmark"]
fn qwp_ws_public_sender_batch_throughput_benchmark() {
    let rows =
        qwp_ws_public_bench_env_usize("QWP_WS_PUBLIC_BENCH_ROWS", QWP_WS_PUBLIC_BENCH_DEFAULT_ROWS);
    let batch_size = qwp_ws_public_bench_env_usize(
        "QWP_WS_PUBLIC_BENCH_BATCH_SIZE",
        QWP_WS_PUBLIC_BENCH_DEFAULT_BATCH_SIZE,
    );
    let workload = QwpWsPublicBenchWorkload::from_env();
    let prevalidated_names = qwp_ws_public_bench_env_bool("QWP_WS_PUBLIC_BENCH_PREVALIDATED_NAMES");
    assert!(rows > 0);
    assert!(batch_size > 0);

    let (port, server) = spawn_ack_each_frame_server();
    let conf = format!("ws::addr=127.0.0.1:{port};");
    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    let mut buffer = sender.new_buffer();

    fill_qwp_ws_public_benchmark_batch(
        &mut buffer,
        workload,
        prevalidated_names,
        0,
        batch_size,
        batch_size,
    );
    sender.flush(&mut buffer).unwrap();

    let started = Instant::now();
    let mut build_elapsed = Duration::ZERO;
    let mut flush_elapsed = Duration::ZERO;
    let mut published_rows = 0usize;
    let mut batch_idx = 0usize;
    while published_rows < rows {
        let rows_in_batch = (rows - published_rows).min(batch_size);

        let build_started = Instant::now();
        fill_qwp_ws_public_benchmark_batch(
            &mut buffer,
            workload,
            prevalidated_names,
            batch_idx,
            batch_size,
            rows_in_batch,
        );
        build_elapsed += build_started.elapsed();

        let flush_started = Instant::now();
        sender.flush(&mut buffer).unwrap();
        flush_elapsed += flush_started.elapsed();

        published_rows += rows_in_batch;
        batch_idx += 1;
    }

    let close_started = Instant::now();
    sender.close_drain().unwrap();
    let close_elapsed = close_started.elapsed();
    let elapsed = started.elapsed();
    drop(sender);

    let binary_frames = server.join().unwrap();
    let expected_frames = rows.div_ceil(batch_size) + 1;
    assert_eq!(binary_frames, expected_frames);

    eprintln!(
        "qwp_ws_public_sender_batch_throughput workload={} prevalidated_names={} rows={} batch_size={} frames={} total_ms={} build_ms={} flush_ms={} close_ms={} rows_per_sec={:.2}",
        workload.as_str(),
        prevalidated_names,
        rows,
        batch_size,
        binary_frames,
        elapsed.as_millis(),
        build_elapsed.as_millis(),
        flush_elapsed.as_millis(),
        close_elapsed.as_millis(),
        rows as f64 / elapsed.as_secs_f64()
    );
    eprintln!(
        "qwp_ws_public_sender_batch_build workload={} prevalidated_names={} rows={} batch_size={} elapsed_ms={} rows_per_sec={:.2}",
        workload.as_str(),
        prevalidated_names,
        rows,
        batch_size,
        build_elapsed.as_millis(),
        rows as f64 / build_elapsed.as_secs_f64()
    );
    eprintln!(
        "qwp_ws_public_sender_batch_flush workload={} prevalidated_names={} rows={} batch_size={} elapsed_ms={} rows_per_sec={:.2}",
        workload.as_str(),
        prevalidated_names,
        rows,
        batch_size,
        flush_elapsed.as_millis(),
        rows as f64 / flush_elapsed.as_secs_f64()
    );
}

#[test]
fn qwp_ws_manual_sender_can_pipeline_before_waiting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frames_tx, frames_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(response.as_bytes()).unwrap();

        let mut received = Vec::new();
        let (_fin, _opcode, first) = read_frame(&mut stream).unwrap();
        received.push(first);
        let (_fin, _opcode, second) = read_frame(&mut stream).unwrap();
        received.push(second);
        frames_tx.send(received).unwrap();

        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE + 1).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_progress(QwpWsProgress::Manual)
        .unwrap()
        .build()
        .unwrap();

    let mut first = sender.new_buffer();
    first
        .table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    let first_fsn = sender.flush_and_get_fsn(&mut first).unwrap().unwrap();
    assert!(first.is_empty());
    assert_eq!(first_fsn, 0);

    let mut second = sender.new_buffer();
    second
        .table("trades")
        .unwrap()
        .symbol("sym", "BTC-USD")
        .unwrap()
        .column_i64("qty", 11)
        .unwrap()
        .at_now()
        .unwrap();
    let second_fsn = sender.flush_and_get_fsn(&mut second).unwrap().unwrap();
    assert!(second.is_empty());
    assert_eq!(second_fsn, 1);
    assert_eq!(sender.published_fsn().unwrap(), Some(second_fsn));
    assert_eq!(sender.acked_fsn().unwrap(), None);

    assert!(sender.drive_once().unwrap());
    assert!(sender.drive_once().unwrap());

    let frames = frames_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(&frames[0][0..4], b"QWP1");
    assert_eq!(&frames[1][0..4], b"QWP1");

    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
        .unwrap();
    assert_eq!(sender.acked_fsn().unwrap(), Some(second_fsn));
}

#[test]
fn qwp_ws_manual_sender_schema_rejection_terminalizes_without_ack_advance() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(response.as_bytes()).unwrap();

        let (_fin, _opcode, _first) = read_frame(&mut stream).unwrap();
        write_qwp_error_response(
            &mut stream,
            QWP_STATUS_SCHEMA_MISMATCH,
            FIRST_WIRE_SEQUENCE,
            b"first bad",
        )
        .unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_progress(QwpWsProgress::Manual)
        .unwrap()
        .build()
        .unwrap();

    let mut first = sender.new_buffer();
    first
        .table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    let first_fsn = sender.flush_and_get_fsn(&mut first).unwrap().unwrap();

    assert_eq!(first_fsn, 0);
    assert_eq!(sender.acked_fsn().unwrap(), None);
    let deadline = Instant::now() + Duration::from_secs(5);
    let err = loop {
        match sender.drive_once() {
            Ok(_) if Instant::now() < deadline => {
                assert_eq!(sender.acked_fsn().ok().flatten(), None);
                thread::sleep(Duration::from_millis(10));
            }
            Ok(progressed) => {
                panic!("schema rejection did not terminalize sender; last progressed={progressed}")
            }
            Err(err) => break err,
        }
    };
    assert_eq!(err.code(), ErrorCode::ServerRejection);
    assert_eq!(
        err.qwp_ws_rejection().map(|error| error.category),
        Some(QwpWsErrorCategory::SchemaMismatch)
    );
    let first_error = sender.poll_qwp_ws_error().unwrap().unwrap();
    assert_eq!(first_error.category, QwpWsErrorCategory::SchemaMismatch);
    assert_eq!(first_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(first_error.status, Some(QWP_STATUS_SCHEMA_MISMATCH));
    assert_eq!(first_error.message.as_deref(), Some("first bad"));
    assert_eq!(first_error.message_sequence, Some(FIRST_WIRE_SEQUENCE));
    assert_eq!(first_error.from_fsn, first_fsn);
    assert_eq!(first_error.to_fsn, first_fsn);
    assert_eq!(sender.poll_qwp_ws_error().unwrap(), None);
    assert_eq!(sender.qwp_ws_errors_dropped().unwrap(), 0);
}

#[test]
fn qwp_ws_store_and_forward_config_opens_java_slot_layout() {
    let (port, rx) = spawn_mock_server();
    let sf_dir = tempfile::TempDir::new().unwrap();
    let conf = format!(
        "ws::addr=127.0.0.1:{port};sf_dir={};sender_id=primary;",
        sf_dir.path().display()
    );

    let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();

    sender.flush(&mut buf).unwrap();

    let _ = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(sf_dir.path().join("primary").join(".lock").exists());
}

#[test]
fn qwp_ws_store_and_forward_rejects_one_segment_total_capacity() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    let conf = format!(
        "ws::addr=127.0.0.1:1;sf_dir={};sender_id=primary;\
         sf_max_segment_bytes=256;sf_max_total_bytes=256;",
        sf_dir.path().display()
    );

    let err = SenderBuilder::from_conf(conf).unwrap().build().unwrap_err();
    assert_eq!(err.code(), crate::ErrorCode::SocketError);
    assert!(
        err.msg().contains("Store-and-Forward queue") && err.msg().contains("InvalidCapacity"),
        "got: {}",
        err.msg()
    );
    assert!(
        !sf_dir
            .path()
            .join("primary")
            .join("sf-initial.sfa")
            .exists()
    );
}

#[test]
fn qwp_ws_manual_orphan_drainer_replays_sibling_slot() {
    let seed_port = spawn_upgrade_only_server();
    let sf_dir = tempfile::TempDir::new().unwrap();
    let seed_conf = format!(
        "ws::addr=127.0.0.1:{seed_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut seed_sender = SenderBuilder::from_conf(&seed_conf)
        .unwrap()
        .build()
        .unwrap();
    let mut seed_buf = seed_sender.new_buffer();
    seed_buf
        .table("orphaned")
        .unwrap()
        .symbol("src", "old")
        .unwrap()
        .column_i64("value", 42)
        .unwrap()
        .at_now()
        .unwrap();

    seed_sender.flush(&mut seed_buf).unwrap();
    drop(seed_sender);

    let (port, rx) = spawn_manual_orphan_drain_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let mut orphan_payload = None;
    for _ in 0..20 {
        let _ = sender.drive_once().unwrap();
        if let Ok(payload) = rx.try_recv() {
            orphan_payload = Some(payload);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let payload = orphan_payload.expect("orphan payload was not replayed");
    assert!(!payload.is_empty());
    let orphan_slot = sf_dir.path().join("orphan");
    for _ in 0..20 {
        let _ = sender.drive_once().unwrap();
        if !slot_has_sfa_file(&orphan_slot) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!slot_has_sfa_file(&orphan_slot));
    assert!(!sf_dir.path().join("primary").join(".failed").exists());
    assert!(!orphan_slot.join(".failed").exists());
}

#[test]
fn qwp_ws_orphan_dict_copy_oom_retries_without_failed_sentinel() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot_with_two_delta_frames(sf_dir.path());
    let orphan_slot = sf_dir.path().join("orphan");

    let (port, drained_rx) = spawn_two_frame_orphan_drain_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    fail_next_recovered_dict_copy_for_test();
    assert!(sender.drive_once().unwrap());

    let last_error = orphan_slot.join(".last_error");
    assert!(
        !orphan_slot.join(".failed").exists(),
        "transient dictionary allocation failure must not quarantine the slot"
    );
    let retry_reason = std::fs::read_to_string(&last_error)
        .expect("transient dictionary allocation failure must record its retry reason");
    assert!(
        retry_reason.contains("injected recovered symbol dictionary allocation failure"),
        "unexpected orphan retry reason: {retry_reason}"
    );
    assert!(
        slot_has_sfa_file(&orphan_slot),
        "a retryable allocation failure must retain the durable slot"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut drained_frames = None;
    while Instant::now() < deadline {
        if let Ok(frames) = drained_rx.try_recv() {
            drained_frames = Some(frames);
            break;
        }
        let _ = sender.drive_once().unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let drained_frames = drained_frames.expect("the retried orphan drain did not complete");
    assert_eq!(drained_frames.len(), 2);
    let mut delta_pos = 12;
    assert_eq!(
        read_varint(&drained_frames[1], &mut delta_pos),
        1,
        "the second persisted frame must depend on recovered dictionary id 0"
    );
    assert!(
        !orphan_slot.join(".failed").exists(),
        "a retried allocation failure must never write the permanent sentinel"
    );

    let fully_drained = wait_until(Duration::from_secs(5), || {
        let _ = sender.drive_once().unwrap();
        !slot_has_sfa_file(&orphan_slot) && !last_error.exists()
    });
    assert!(
        fully_drained,
        "the intact delta slot did not drain cleanly after the allocation failure cleared; \
         has_sfa={}, last_error={}",
        slot_has_sfa_file(&orphan_slot),
        std::fs::read_to_string(&last_error).unwrap_or_default()
    );
    assert!(!orphan_slot.join(".failed").exists());
}

/// Captures the FIRST frame an orphan drainer sends, then acks it at wire seq 0
/// (the dense-fallback case sends the data frame first, with no preceding
/// table-less catch-up), so a corrupt-dict orphan drain can complete. The first
/// accepted connection is the primary foreground sender (upgraded and ignored);
/// the second is the orphan drainer.
fn spawn_orphan_capture_first_frame_server() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        // The primary foreground sender's own connection. Upgrade and ignore.
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        // The orphan drainer's connection: capture its first frame and ack it.
        let (mut orphan, _) = listener.accept().unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        orphan
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        if let Ok((_fin, _op, first)) = read_frame(&mut orphan) {
            let _ = tx.send(first);
            let _ = write_qwp_ok_response(&mut orphan, FIRST_WIRE_SEQUENCE);
        }
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

#[test]
fn qwp_ws_orphan_drain_heals_a_zero_extended_side_file_and_replays_via_delta() {
    // A host/power crash can zero-extend a delta slot's `.symbol-dict`. With the
    // per-chunk CRC (see `qwp_ws_sfa_symbol_dict`), those trailing zeros cannot
    // form a valid chunk -- their leading entryCount varint decodes to 0, which
    // `open` rejects -- so `open` heals them at recovery and the recovered
    // dictionary is exactly the real symbols -- never inflated with phantom
    // entries (the pre-CRC hazard this test used to exercise). The orphan
    // drainer therefore arms delta on the CLEAN recovered dictionary and
    // re-registers the real symbol via a table-less catch-up frame before replaying
    // the DATA frame, and the slot stays recoverable.
    //
    // Observable: the orphan's FIRST sent frame is the table-less catch-up
    // (`table_count == 0`) that re-registers the one real recovered symbol. (Before
    // the CRC, the zero tail inflated the count and the drainer fell back to dense,
    // sending the DATA frame first with `table_count >= 1`.)
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    // Simulate unflushed tail pages read back as zeros: append `[len=0]` entries
    // to the slot's side-file so the recovered count is inflated past the one
    // real symbol the seed persisted.
    let side_file = sf_dir.path().join("orphan").join(".symbol-dict");
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&side_file)
            .expect("seed must have written a delta-mode side-file");
        f.write_all(&[0u8; 4]).unwrap();
    }

    let (port, rx) = spawn_orphan_capture_first_frame_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let mut first_frame = None;
    for _ in 0..60 {
        let _ = sender.drive_once().unwrap();
        if let Ok(frame) = rx.try_recv() {
            first_frame = Some(frame);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let frame = first_frame.expect("orphan drainer sent no frame");
    assert!(
        frame.len() >= 12 && &frame[..4] == b"QWP1",
        "not a QWP frame: {:?}",
        &frame[..frame.len().min(12)]
    );
    let table_count = u16::from_le_bytes([frame[6], frame[7]]);
    assert_eq!(
        table_count, 0,
        "the zero tail is healed at open, so the orphan arms delta on the clean \
         recovered dictionary and re-registers the real symbol via a table-less \
         catch-up first (table_count == 0); a DATA frame first (table_count >= 1) \
         would mean it fell back to dense. table_count = {table_count}"
    );
    assert!(
        !sf_dir.path().join("orphan").join(".failed").exists(),
        "healing a zero tail must keep the slot recoverable, not fail it"
    );
}

#[test]
fn qwp_ws_orphan_drain_discards_a_duplicate_entry_dict_and_arms_the_mirror_empty() {
    // A recovered `.symbol-dict` can be corrupt in a way the per-chunk CRC does NOT
    // catch: a host/power crash that leaves the append-only file with a duplicate
    // chunk (e.g. a torn tail whose bytes re-form an already-present, still-CRC-valid
    // chunk). `open` loads every CRC-valid chunk -- so the recovered count is
    // inflated -- but a well-formed dictionary holds strictly unique symbols, so
    // `SymbolGlobalDict::seed` rejects the duplicate id (`StoreResendRequired`).
    //
    // The orphan drainer builds no producer `SymbolGlobalDict`, so it must validate
    // the recovered region itself with a throwaway `SymbolGlobalDict::seed` and
    // seed the delta catch-up mirror FROM THE SIDE-FILE only when that succeeds
    // (see `qwp_ws_orphan::open`). Seeding the unvalidated `SentDictMirror`
    // verbatim with the inflated count would slacken the torn-dict guard
    // (`delta_start > mirror.count()`) and let a stored delta frame replay against
    // a desynced dictionary -- resolving ids to the wrong symbols on the fresh
    // server (silent corruption).
    //
    // On rejection the entries are DISCARDED and the mirror is armed EMPTY -- not
    // left disabled. Count 0 is the strictest guard state, the opposite of the
    // inflated count this validation exists to keep out, and it lets the drain
    // bootstrap from the frames' own delta sections instead of abandoning the slot
    // (see `qwp_ws_orphan_drain_arms_an_empty_mirror_when_the_recovered_dict_
    // exceeds_the_cap` for what dense costs).
    //
    // This is the inverse of
    // `qwp_ws_orphan_drain_heals_a_zero_extended_side_file_and_replays_via_delta`,
    // where the CRC heals the tail to a CLEAN dictionary and the mirror is seeded
    // from the side-file.
    //
    // Observable: the orphan's FIRST sent frame is the DATA frame (`table_count >=
    // 1`) with no preceding table-less catch-up (`table_count == 0`) -- which is
    // exactly what proves the rejected dictionary was not seeded -- and the slot
    // stays recoverable (no `.failed`).
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    // Duplicate the recovered chunk region (everything after the 8-byte
    // `SYD1`+version header) back onto the file. Each copied chunk keeps its original
    // valid CRC, so `open` accepts them all and reports an inflated count, but the
    // repeat makes `SymbolGlobalDict::seed` fail on the first duplicate id.
    let side_file = sf_dir.path().join("orphan").join(".symbol-dict");
    {
        let existing =
            std::fs::read(&side_file).expect("seed must have written a delta-mode side-file");
        let entries_region = existing[8..].to_vec();
        assert!(
            !entries_region.is_empty(),
            "seed must have persisted at least one symbol entry to duplicate"
        );
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&side_file)
            .unwrap();
        f.write_all(&entries_region).unwrap();
    }

    let (port, rx) = spawn_orphan_capture_first_frame_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let mut first_frame = None;
    for _ in 0..60 {
        let _ = sender.drive_once().unwrap();
        if let Ok(frame) = rx.try_recv() {
            first_frame = Some(frame);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let frame = first_frame.expect("orphan drainer sent no frame");
    assert!(
        frame.len() >= 12 && &frame[..4] == b"QWP1",
        "not a QWP frame: {:?}",
        &frame[..frame.len().min(12)]
    );
    let table_count = u16::from_le_bytes([frame[6], frame[7]]);
    assert!(
        table_count >= 1,
        "a corrupt (duplicate-entry) recovered dictionary must be DISCARDED, so the \
         mirror arms empty, emits no catch-up, and the DATA frame goes first \
         (table_count >= 1); a table-less catch-up first (table_count == 0) would mean \
         it wrongly seeded the mirror from the corrupt dictionary. \
         table_count = {table_count}"
    );
    assert!(
        !sf_dir.path().join("orphan").join(".failed").exists(),
        "a corrupt recovered dictionary must leave the slot recoverable, not fail it"
    );
}

#[test]
fn qwp_ws_orphan_drain_arms_an_empty_mirror_when_the_recovered_dict_exceeds_the_cap() {
    // Regression (abandoned data). The replay-only half of the asymmetry argued in
    // `SymbolGlobalDict::seed`'s docs. `seed` re-interns every recovered entry, so
    // a side-file holding more symbols than this client's cap is refused with
    // `SymbolDictFull` -- a well-formed dictionary, merely bigger than this client
    // will hold (written by a higher-capped one), not a corrupt one.
    //
    // `store_and_forward_file_mode_recovery_fails_when_the_recovered_dict_exceeds_
    // the_cap` pins the FOREGROUND response: fail construction, because a producer
    // would otherwise mint ids the stored frames already reference. The drainer
    // must not do that -- it is replay-only, so nothing can collide -- but the
    // answer is not the dense fallback either.
    //
    // Dense LOSES the slot. With the mirror disabled the `delta_start == 0` frame
    // replays and commits, the `delta_start == 1` frame behind it is terminally
    // rejected, and `StoreResendRequired` is classified proven-local unrecoverable,
    // so the drain writes `.failed` and every later scan skips the slot until an
    // operator clears the sentinel -- recoverable frames abandoned over a side-file
    // this client merely could not hold.
    //
    // So the rejected entries are discarded but the mirror is armed EMPTY. Count 0
    // is the STRICTEST guard state, not a slackened one (the hazard the validation
    // exists for is an INFLATED count): only the `delta_start == 0` frame passes,
    // `accumulate` folds its own delta section in, and frame 2 resolves against
    // that. Both replay and the slot drains. This is the same bootstrap
    // `qwp_ws_orphan_drain_replays_both_frames_when_the_first_dict_chunk_is_corrupt`
    // pins for a torn side-file, reached here through the cap-rejection branch.
    let sf_dir = tempfile::TempDir::new().unwrap();
    // Seeded BEFORE the cap guard: phase 1 is a normally-capped client, and its
    // two symbols are what later overflow the shrunken cap.
    seed_orphan_slot_with_two_delta_frames(sf_dir.path());

    let _cap = crate::ingress::TestDictCapGuard::new(1);
    let (port, rx) = spawn_orphan_drain_all_frames_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    // Collect QWP frames in order. A table-less catch-up carries table_count == 0;
    // a replayed DATA frame carries >= 1.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut data_frames = 0usize;
    while Instant::now() < deadline && data_frames < 2 {
        let _ = sender.drive_once().unwrap();
        while let Ok(frame) = rx.try_recv() {
            if frame.len() >= 12 && &frame[..4] == b"QWP1" {
                if u16::from_le_bytes([frame[6], frame[7]]) >= 1 {
                    data_frames += 1;
                }
                frames.push(frame);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }

    let first = frames.first().expect(
        "the drainer must still connect and replay -- an over-cap recovered \
         dictionary must not abort the drain",
    );
    let first_table_count = u16::from_le_bytes([first[6], first[7]]);
    assert!(
        first_table_count >= 1,
        "the rejected entries must be DISCARDED, so the empty mirror emits no \
         catch-up and the DATA frame goes first (table_count >= 1). A table-less \
         catch-up first (table_count == 0) would mean the drain re-registered a \
         dictionary it had just refused to seed. table_count = {first_table_count}"
    );

    assert!(
        data_frames >= 2,
        "both queued frames must replay -- got {data_frames}. One means the drain \
         fell back to dense, terminally rejected its `delta_start == 1` frame, and \
         abandoned the slot behind a `.failed` sentinel"
    );
    assert!(
        !sf_dir.path().join("orphan").join(".failed").exists(),
        "an over-cap side-file is not proven-local unrecoverable: the frames carry \
         the dictionary they need, so the slot must drain rather than be quarantined"
    );
}

#[test]
fn qwp_ws_orphan_drain_replays_both_frames_when_the_first_dict_chunk_is_corrupt() {
    // Regression (live-lock + abandoned data). An orphan slot whose `.symbol-dict`
    // loses its FIRST chunk to a host-crash tear recovers ZERO entries, which
    // looks like the absent / bad-magic side-file case and invites the same dense
    // fallback. On the replay-only path that fallback is not merely wasteful, it
    // strands the slot permanently.
    //
    // Dense leaves the drainer's catch-up mirror disabled (`qwp_ws_orphan::open`
    // seeds it only when the queue reports delta armed), so `guard_dict_not_torn`
    // rejects the `delta_start == 1` frame terminally -- but only AFTER the
    // `delta_start == 0` frame ahead of it has replayed. The terminal store error
    // becomes `OrphanDriveOutcome::RetryLater`, which re-queues the slot WITHOUT
    // marking it failed; the next open re-parses the same zero entries, re-decides
    // dense, and re-strands. The slot never drains and never fails, frames 1..N
    // are never delivered, and the replayed prefix goes out again on every cycle.
    //
    // Armed on the empty dictionary the drain bootstraps itself instead: frame 1
    // passes the guard, `SentDictMirror::accumulate` folds its own delta section
    // in, and frame 2 resolves against that. Both replay. Nothing here can be
    // hurt by arming empty -- replay-only has no producer, so there is no writer
    // that could refill the truncated dictionary with different symbols under the
    // ids the stored frames reference.
    //
    // `replay_only_slot_whose_first_chunk_is_corrupt_keeps_delta_armed` pins the
    // queue-level state; this is the half that proves the slot actually drains.
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot_with_two_delta_frames(sf_dir.path());

    // A host/power crash tears chunk 0: a same-length value flip, so only its
    // stored CRC goes stale. The reader stops there and truncates, recovering
    // nothing -- while the queued frames still reference symbol ids 0 and 1.
    let side_file = sf_dir.path().join("orphan").join(".symbol-dict");
    {
        let mut bytes =
            std::fs::read(&side_file).expect("seed must have written a delta-mode side-file");
        let idx = bytes
            .windows(5)
            .position(|w| w == b"alpha")
            .expect("alpha payload present");
        bytes[idx] = b'X'; // same length ("Xlpha"), different value
        std::fs::write(&side_file, &bytes).unwrap();
    }

    let (port, rx) = spawn_orphan_drain_all_frames_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    // Count replayed DATA frames (table_count >= 1 at bytes 6..8); a table-less
    // catch-up frame carries table_count == 0. With the dense fallback exactly ONE
    // arrives and the drainer then spins on the second forever.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut data_frames = 0usize;
    while Instant::now() < deadline && data_frames < 2 {
        let _ = sender.drive_once().unwrap();
        while let Ok(frame) = rx.try_recv() {
            if frame.len() >= 12
                && &frame[..4] == b"QWP1"
                && u16::from_le_bytes([frame[6], frame[7]]) >= 1
            {
                data_frames += 1;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        data_frames >= 2,
        "both queued frames must replay -- got {data_frames}. One means the orphan \
         slot fell back to dense, terminally rejected its `delta_start == 1` frame, \
         and was re-queued by `RetryLater` to re-open, re-decide dense and re-strand: \
         a live-lock that never drains and never fails"
    );
    assert!(
        !sf_dir.path().join("orphan").join(".failed").exists(),
        "draining a torn-first-chunk slot must keep it recoverable, not fail it"
    );
}

#[test]
fn qwp_ws_manual_orphan_drainer_walks_endpoint_list() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let (port, rx) = spawn_manual_orphan_drain_server();
    drop(bad_listener);
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{bad_port},127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let mut orphan_payload = None;
    for _ in 0..20 {
        let _ = sender.drive_once().unwrap();
        if let Ok(payload) = rx.try_recv() {
            orphan_payload = Some(payload);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        !orphan_payload
            .expect("orphan payload was not replayed")
            .is_empty()
    );
    assert!(!sf_dir.path().join("orphan").join(".failed").exists());
}

#[test]
fn qwp_ws_manual_orphan_drainer_role_reject_tries_next_endpoint() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let (reject_port, reject_handle) = spawn_role_reject_upgrade_server(2, "REPLICA");
    let (port, rx) = spawn_manual_orphan_drain_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{reject_port},127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let mut orphan_payload = None;
    for _ in 0..20 {
        let _ = sender.drive_once().unwrap();
        if let Ok(payload) = rx.try_recv() {
            orphan_payload = Some(payload);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        !orphan_payload
            .expect("orphan payload was not replayed")
            .is_empty()
    );
    assert_eq!(reject_handle.join().unwrap(), 2);
    assert!(!sf_dir.path().join("orphan").join(".failed").exists());
}

#[test]
fn qwp_ws_manual_orphan_drainer_terminal_reject_leaves_slot_recoverable() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let (port, rx) = spawn_manual_orphan_reject_server(QWP_STATUS_PARSE_ERROR);
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let orphan_slot = sf_dir.path().join("orphan");
    let mut orphan_payload = None;
    for _ in 0..20 {
        let _ = sender.drive_once().unwrap();
        if orphan_payload.is_none()
            && let Ok(payload) = rx.try_recv()
        {
            orphan_payload = Some(payload);
        }
        if orphan_payload.is_some() && orphan_slot.join(".last_error").exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        !orphan_payload
            .expect("orphan payload was not replayed")
            .is_empty()
    );
    assert!(!orphan_slot.join(".failed").exists());
    assert!(orphan_slot.join(".last_error").exists());
    assert!(slot_has_sfa_file(&orphan_slot));
}

#[test]
fn qwp_ws_background_orphan_retries_transient_provider_failure() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());
    let orphan_slot = sf_dir.path().join("orphan");
    assert!(slot_has_sfa_file(&orphan_slot));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (foreground_tx, foreground_rx) = mpsc::channel();
    let (failed_tx, failed_rx) = mpsc::channel();
    let (orphan_failed_tx, orphan_failed_rx) = mpsc::channel();
    let (acked_tx, acked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let accept_until = |deadline: Instant| loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "sender did not connect before deadline"
                    );
                    thread::sleep(Duration::from_millis(2));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        };
        let mut foreground = accept_until(Instant::now() + Duration::from_secs(5));
        foreground.set_nonblocking(false).unwrap();
        foreground
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let headers = perform_server_upgrade(&mut foreground).unwrap();
        assert!(
            headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case("Authorization: Bearer bootstrap"))
        );
        foreground_tx.send(()).unwrap();

        // No orphan connection is made until the provider has failed once.
        orphan_failed_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let mut orphan = accept_until(Instant::now() + Duration::from_secs(5));
        orphan.set_nonblocking(false).unwrap();
        orphan
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let headers = perform_server_upgrade(&mut orphan).unwrap();
        assert!(
            headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case("Authorization: Bearer recovered"))
        );
        let (_fin, _opcode, _catch_up) = read_frame(&mut orphan).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut orphan).unwrap();
        write_qwp_ok_response(&mut orphan, FIRST_WIRE_SEQUENCE + 1).unwrap();
        acked_tx.send(payload).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let conf = format!(
        "ws::addr=127.0.0.1:{port};sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=20;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let sender = SenderBuilder::from_conf(&conf)
        .unwrap()
        .qwp_ws_token_provider({
            let calls = Arc::clone(&calls);
            move || match calls.fetch_add(1, Ordering::SeqCst) {
                0 => Ok::<String, crate::Error>("bootstrap".to_string()),
                1 => {
                    failed_tx.send(()).unwrap();
                    orphan_failed_tx.send(()).unwrap();
                    Err(crate::Error::new(
                        ErrorCode::SocketError,
                        "transient orphan provider failure",
                    ))
                }
                _ => Ok("recovered".to_string()),
            }
        })
        .unwrap()
        .build()
        .unwrap();
    foreground_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("foreground upgrade did not complete");
    failed_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("orphan provider was not called");
    let payload = acked_rx
        .recv_timeout(Duration::from_secs(7))
        .expect("orphan did not reconnect and deliver its queued frame");
    assert!(
        qwp_frame_has_tables(&payload),
        "ACK must cover the data frame"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            !slot_has_sfa_file(&orphan_slot) && !orphan_slot.join(".last_error").exists()
        }),
        "orphan SFA or its error breadcrumb remains after ACK"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(!orphan_slot.join(".failed").exists());
    drop(sender);
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn qwp_ws_background_terminal_orphan_releases_worker_for_next_slot() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot_named(sf_dir.path(), "orphan-a");
    seed_orphan_slot_named(sf_dir.path(), "orphan-b");

    let server = spawn_terminal_then_drain_orphan_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{};\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        server.port,
        sf_dir.path().display()
    );
    let sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    assert!(
        !server
            .terminal_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first orphan was not replayed and terminally rejected")
            .is_empty()
    );
    assert!(
        !server
            .drained_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal orphan retained the only worker; next slot was never drained")
            .is_empty()
    );

    let orphan_a = sf_dir.path().join("orphan-a");
    let orphan_b = sf_dir.path().join("orphan-b");
    // The drained slot loses its data before its own breadcrumb (if any) is
    // cleared, so gate on both counts rather than on the data alone.
    wait_until(Duration::from_secs(5), || {
        [&orphan_a, &orphan_b]
            .into_iter()
            .filter(|slot| slot_has_sfa_file(slot))
            .count()
            == 1
            && [&orphan_a, &orphan_b]
                .into_iter()
                .filter(|slot| slot.join(".last_error").exists())
                .count()
                == 1
    });
    let terminal_slots = [&orphan_a, &orphan_b]
        .into_iter()
        .filter(|slot| slot.join(".last_error").exists())
        .count();
    assert_eq!(
        terminal_slots, 1,
        "exactly one orphan must record the terminal error"
    );
    let retained_slots = [&orphan_a, &orphan_b]
        .into_iter()
        .filter(|slot| slot_has_sfa_file(slot))
        .count();
    assert_eq!(
        retained_slots, 1,
        "the terminal slot must retain its data while the next slot fully drains"
    );
    assert_eq!(
        orphan_a.join(".last_error").exists(),
        slot_has_sfa_file(&orphan_a)
    );
    assert_eq!(
        orphan_b.join(".last_error").exists(),
        slot_has_sfa_file(&orphan_b)
    );
    assert!(!orphan_a.join(".failed").exists());
    assert!(!orphan_b.join(".failed").exists());

    drop(sender);
    server.handle.join().unwrap();
}

#[test]
fn qwp_ws_background_role_reject_recycles_wire_and_drains_orphan() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let server = spawn_role_reject_then_drain_orphan_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{};\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;\
         sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        server.port,
        sf_dir.path().display()
    );
    let sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let rejected = server
        .rejected_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("orphan was not replayed to the replica");
    let drained = server
        .drained_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("role-rejected orphan was not retried on a recycled connection");
    assert_eq!(
        rejected, drained,
        "the recycled connection must replay the same frame"
    );

    let orphan_slot = sf_dir.path().join("orphan");
    let last_error = orphan_slot.join(".last_error");
    // The drain step deletes the segment files and only *then* reports `Drained`,
    // which is what clears the breadcrumb -- so a fully drained slot is briefly
    // data-free with a stale `.last_error` still on disk. Wait for both.
    wait_until(Duration::from_secs(5), || {
        !slot_has_sfa_file(&orphan_slot) && !last_error.exists()
    });
    assert!(!slot_has_sfa_file(&orphan_slot));
    assert!(!orphan_slot.join(".failed").exists());
    assert!(
        !last_error.exists(),
        "stale .last_error after drain: {}",
        std::fs::read_to_string(&last_error).unwrap_or_default()
    );

    drop(sender);
    server.handle.join().unwrap();
}

/// Foreground port of Java's `testCloseBlocksAcrossAllReplicaWindowUntilPromotion`:
/// `close_drain` must stay pending across an all-replica window (connect-time
/// 421 role rejects), keep the queued frame, and deliver it exactly once when
/// the endpoint is promoted in place.
#[test]
fn qwp_ws_close_drain_blocks_across_all_replica_window_until_promotion() {
    let server = spawn_replica_window_then_promote_server();
    let conf = format!(
        "ws::addr=127.0.0.1:{};initial_connect_retry=async;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=50;\
         close_flush_timeout_millis=10000;",
        server.port
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let closer = thread::spawn(move || sender.close_drain());

    assert!(
        wait_until(Duration::from_secs(5), || {
            server.reject_count.load(Ordering::Acquire) >= 2
        }),
        "server never produced the all-replica window"
    );
    assert!(
        !closer.is_finished(),
        "close_drain must stay pending for the whole all-replica window"
    );

    server.promoted.store(true, Ordering::Release);
    closer
        .join()
        .unwrap()
        .expect("close_drain must complete cleanly after promotion");

    let delivered = server.handle.join().unwrap();
    assert_eq!(
        delivered.len(),
        1,
        "the queued frame must be delivered exactly once"
    );
    assert_eq!(&delivered[0][0..4], b"QWP1");
}

/// A session-sticky (non-role) terminal on a manually driven orphan must
/// retire the slot for the session -- `drive_once` settles to `false` so the
/// caller can park -- while the undrained data stays recoverable on disk.
#[test]
fn qwp_ws_manual_orphan_terminal_retires_slot_and_lets_caller_park() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut foreground, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut foreground).unwrap();

        let (mut orphan, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut orphan).unwrap();
        let (_fin, _opcode, _catch_up) = read_frame(&mut orphan).unwrap();
        let (_fin, _opcode, payload) = read_frame(&mut orphan).unwrap();
        write_qwp_error_response(
            &mut orphan,
            QWP_STATUS_PARSE_ERROR,
            FIRST_WIRE_SEQUENCE + 1,
            b"bad orphan",
        )
        .unwrap();
        let _ = done_rx.recv_timeout(Duration::from_secs(10));
        payload
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{};qwp_ws_progress=manual;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_frame_rejections=1;poison_min_escalation_window_millis=0;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;\
         sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        port,
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let orphan_slot = sf_dir.path().join("orphan");
    let last_error = orphan_slot.join(".last_error");
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) && !last_error.exists() {
        if !sender.drive_once().unwrap() {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(
        last_error.exists(),
        "session-sticky terminal must leave a breadcrumb"
    );

    let quiesce_started = Instant::now();
    while sender.drive_once().unwrap() {
        assert!(
            quiesce_started.elapsed() < Duration::from_secs(2),
            "drive_once must stop reporting progress once the orphan is terminal"
        );
    }
    for _ in 0..5 {
        assert!(
            !sender.drive_once().unwrap(),
            "a terminal orphan must let the caller park, not spin"
        );
    }
    assert!(
        !orphan_slot.join(".failed").exists(),
        "a session-sticky terminal must not poison the slot"
    );
    assert!(
        slot_has_sfa_file(&orphan_slot),
        "the undrained frame must stay on disk for the next session"
    );

    done_tx.send(()).unwrap();
    let payload = server.join().unwrap();
    assert!(!payload.is_empty());
    drop(sender);
}

#[test]
fn qwp_ws_background_catch_up_allocation_failure_reconnects_and_drains_orphan() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot_named_with_symbol(sf_dir.path(), "orphan", "qdb-test-catch-up-allocation");

    let server = spawn_catch_up_failure_then_drain_orphan_server(None);
    fail_next_catch_up_allocation_for_test();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{};\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;\
         sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        server.port,
        sf_dir.path().display()
    );
    let sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    server
        .retried_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("catch-up allocation failure did not trigger a reconnect");
    assert!(
        !server
            .drained_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("catch-up allocation failure abandoned the orphan slot")
            .is_empty()
    );

    let orphan_slot = sf_dir.path().join("orphan");
    let last_error = orphan_slot.join(".last_error");
    assert!(wait_until(Duration::from_secs(5), || {
        !slot_has_sfa_file(&orphan_slot) && !last_error.exists()
    }));
    assert!(!orphan_slot.join(".failed").exists());

    drop(sender);
    server.handle.join().unwrap();
}

#[test]
fn qwp_ws_background_catch_up_batch_cap_reconnects_and_drains_orphan() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    // A 28-byte advertised cap leaves a one-byte catch-up entry budget. The
    // seeded symbol cannot fit, while the next connection advertises no cap.
    let server = spawn_catch_up_failure_then_drain_orphan_server(Some(28));
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{};\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;\
         reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;\
         sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        server.port,
        sf_dir.path().display()
    );
    let sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    server
        .retried_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("catch-up batch cap did not trigger a reconnect");
    assert!(
        !server
            .drained_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("catch-up BatchTooLarge abandoned the orphan slot")
            .is_empty()
    );

    let orphan_slot = sf_dir.path().join("orphan");
    let last_error = orphan_slot.join(".last_error");
    assert!(wait_until(Duration::from_secs(5), || {
        !slot_has_sfa_file(&orphan_slot) && !last_error.exists()
    }));
    assert!(!orphan_slot.join(".failed").exists());

    drop(sender);
    server.handle.join().unwrap();
}

#[test]
fn qwp_ws_background_orphan_close_is_bounded_and_leaves_orphan_recoverable() {
    let seed_port = spawn_upgrade_only_server();
    let sf_dir = tempfile::TempDir::new().unwrap();
    let seed_conf = format!(
        "ws::addr=127.0.0.1:{seed_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut seed_sender = SenderBuilder::from_conf(&seed_conf)
        .unwrap()
        .build()
        .unwrap();
    let mut seed_buf = seed_sender.new_buffer();
    seed_buf
        .table("orphaned")
        .unwrap()
        .symbol("src", "old")
        .unwrap()
        .column_i64("value", 42)
        .unwrap()
        .at_now()
        .unwrap();

    seed_sender.flush(&mut seed_buf).unwrap();
    drop(seed_sender);
    let orphan_slot = sf_dir.path().join("orphan");
    assert!(slot_has_sfa_file(&orphan_slot));

    let (port, rx, release_stalled_orphan) = spawn_stalled_background_orphan_drain_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();

    let orphan_payload = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!orphan_payload.is_empty());

    let started = Instant::now();
    sender.close_drain().unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "background orphan shutdown took {elapsed:?}"
    );
    assert!(!orphan_slot.join(".failed").exists());

    let _ = release_stalled_orphan.send(());

    // The recovered slot delta-encodes, so it re-registers its dictionary with a
    // catch-up frame before replaying the data frame; use a server that expects
    // both and acks the data frame.
    let (recover_port, recover_rx) = spawn_recovery_mock_server();
    let recover_conf = format!(
        "ws::addr=127.0.0.1:{recover_port};\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let retry_deadline = Instant::now() + Duration::from_secs(5);
    let mut recover_sender = loop {
        match SenderBuilder::from_conf(&recover_conf).unwrap().build() {
            Ok(sender) => break sender,
            Err(err) if Instant::now() < retry_deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("orphan slot was not reusable after close: {err}"),
        }
    };
    recover_sender.close_drain().unwrap();
    let recovered = recover_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(recovered.received_frames.len(), 1);
    assert!(!recovered.received_frames[0].is_empty());
}

#[test]
fn qwp_ws_background_orphan_close_interrupts_stalled_connect() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot(sf_dir.path());

    let (port, orphan_accepted, release_stalled_orphan, server) =
        spawn_stalled_background_orphan_connect_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};auth_timeout=60000;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();
    orphan_accepted
        .recv_timeout(Duration::from_secs(5))
        .unwrap();

    let started = Instant::now();
    sender.close_drain().unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "background orphan shutdown took {elapsed:?}"
    );

    let (recover_port, recover_rx) = spawn_recovery_mock_server();
    let recover_conf = format!(
        "ws::addr=127.0.0.1:{recover_port};\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut recover_sender = reopen_orphan_slot(&recover_conf);
    recover_sender.close_drain().unwrap();
    let recovered = recover_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(recovered.received_frames.len(), 1);

    let _ = release_stalled_orphan.send(());
    server.join().unwrap();
}

#[test]
fn qwp_ws_background_orphan_close_does_not_dial_next_slot() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_orphan_slot_named(sf_dir.path(), "orphan-a");
    seed_orphan_slot_named(sf_dir.path(), "orphan-b");

    let (port, listener_rx, release_stalled_orphan, server) =
        spawn_stalled_first_background_orphan_connect_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};auth_timeout=60000;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();
    let listener = listener_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // The mock parks on the stalled orphan for `ORPHAN_STALL_HOLD`. Without a
    // bound here, a close that waited for that park to expire would still find
    // no second dial and pass.
    let started = Instant::now();
    sender.close_drain().unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "background orphan shutdown took {elapsed:?}"
    );

    // The close bound alone cannot tell an interrupted worker from one the
    // pool detached; the reopen together with the mock's join below can.
    // Which slot stalled depends on unsorted `read_dir` order, so reopen both.
    for slot in ["orphan-a", "orphan-b"] {
        let reopen_port = spawn_upgrade_only_server();
        let reopen_conf = format!(
            "ws::addr=127.0.0.1:{reopen_port};qwp_ws_progress=manual;\
             sf_dir={};sender_id={slot};sf_max_segment_bytes=256;sf_max_total_bytes=1024;",
            sf_dir.path().display()
        );
        drop(reopen_orphan_slot(&reopen_conf));
    }
    assert!(slot_has_sfa_file(&sf_dir.path().join("orphan-a")));
    assert!(slot_has_sfa_file(&sf_dir.path().join("orphan-b")));

    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        listener.accept(),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock
    ));

    let _ = release_stalled_orphan.send(());
    server.join().unwrap();
}

#[test]
fn qwp_ws_background_orphan_close_interrupts_blocked_send() {
    let sf_dir = tempfile::TempDir::new().unwrap();
    seed_large_orphan_slot(sf_dir.path());

    let (port, send_started, release_stalled_orphan, server) =
        spawn_blocked_background_orphan_send_server();
    let drain_conf = format!(
        "ws::addr=127.0.0.1:{port};close_flush_timeout_millis=-1;\
         sf_dir={};sender_id=primary;drain_orphans=on;\
         max_background_drainers=1;sf_max_segment_bytes=16777216;",
        sf_dir.path().display()
    );
    let mut sender = SenderBuilder::from_conf(&drain_conf)
        .unwrap()
        .build()
        .unwrap();
    send_started.recv_timeout(Duration::from_secs(5)).unwrap();

    let started = Instant::now();
    sender.close_drain().unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "background orphan shutdown waited for the socket write timeout: {elapsed:?}"
    );

    let reopen_port = spawn_upgrade_only_server();
    let reopen_conf = format!(
        "ws::addr=127.0.0.1:{reopen_port};qwp_ws_progress=manual;\
         sf_dir={};sender_id=orphan;sf_max_segment_bytes=16777216;",
        sf_dir.path().display()
    );
    drop(reopen_orphan_slot(&reopen_conf));
    assert!(slot_has_sfa_file(&sf_dir.path().join("orphan")));

    let _ = release_stalled_orphan.send(());
    server.join().unwrap();
}

#[test]
fn qwp_ws_subsequent_message_delta_encodes_dictionary_and_reemits_full_schema() {
    // Run two consecutive flushes against a server that processes both. We
    // build a slightly extended mock inline.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();

        for seq in 0u64..2 {
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            tx.send(payload).unwrap();
            let mut ok = vec![0u8];
            ok.extend_from_slice(&seq.to_le_bytes());
            ok.extend_from_slice(&0u16.to_le_bytes());
            write_server_binary_frame(&mut stream, &ok).unwrap();
        }
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "BTC-USD")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    // Second flush reuses the same global symbol. In delta mode it is already
    // registered, so the frame carries no new dictionary entries; on reconnect
    // the driver re-registers the whole dictionary via a catch-up frame instead.
    buf.table("trades")
        .unwrap()
        .symbol("sym", "BTC-USD")
        .unwrap()
        .column_i64("qty", 2)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    assert!(second.len() >= 12);
    let payload = &second[12..];
    // Delta mode: "BTC-USD" is already registered (id 0), so the second frame
    // resumes at the watermark (delta_start = 1) and ships no new symbols
    // (delta_count = 0). The old dense encoder re-shipped the whole dictionary.
    assert_eq!(payload[0], 0x01, "delta_start = 1");
    assert_eq!(payload[1], 0x00, "delta_count = 0");

    // Replay-safe public QWP/WS frames always carry the full inline schema
    // (sym, qty) on every frame (at_now() carries no timestamp column).
    assert_eq!(first_table_column_count(&first), 2);
    assert_eq!(first_table_column_count(&second), 2);
}

/// A publication can fail with the buffer still held: `flush_and_keep` leaves
/// the rows in place, and a failed flush rolls the connection dictionary back
/// so the aborted frame's symbols are freed. The caller's recovery is to rewind
/// to a bookmark taken before the doomed rows and republish.
///
/// The buffer tests compare encoded bytes for a buffer in isolation. What only
/// shows on a live connection is the shared symbol dictionary: it spans frames,
/// so a rewind that left the discarded rows' cells behind would re-intern their
/// symbols on the next flush, and the republished frame's delta dictionary
/// would carry symbols no surviving row references.
#[test]
fn qwp_ws_rewind_after_a_failed_publication_republishes_only_surviving_rows() {
    fn write_row(buf: &mut Buffer, sym: &str, qty: i64) {
        buf.table("trades")
            .unwrap()
            .symbol("sym", sym)
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .at(TimestampNanos::new(1_700_000_000_000_000_000 + qty))
            .unwrap();
    }

    // Two rows whose symbols each weigh most of the cap: together they run
    // past it, alone either fits. A rewind that unwound only the last row
    // would therefore leave a buffer that still publishes, and the
    // dictionary assertions below get to see what it ships.
    fn write_doomed_rows(buf: &mut Buffer) {
        for i in 0..2 {
            let symbol = format!("drop-{i}-{}", "a".repeat(700));
            write_row(buf, symbol.as_str(), 100 + i);
        }
    }

    // The cap sits at the configurable floor: the surviving rows encode well
    // under it, the doomed ones well over, so that flush and only it is
    // rejected.
    let max = 1024;
    let mut probe = Buffer::qwp_ws_with_max_name_len(127);
    write_row(&mut probe, "keep-a", 1);
    write_row(&mut probe, "keep-d", 2);
    let kept_len = qwp_ws_replay_encoded_len(&probe);
    assert!(kept_len < max, "kept_len={kept_len}, max={max}");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request_lines = perform_server_upgrade(&mut stream).unwrap();
        let mut received_frames = Vec::new();
        for seq in FIRST_WIRE_SEQUENCE..FIRST_WIRE_SEQUENCE + 2 {
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            received_frames.push(payload);
            write_qwp_ok_response(&mut stream, seq).unwrap();
        }
        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .max_buf_size(max)
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();

    // Published, and kept: the buffer the bookmark is taken on is not empty.
    write_row(&mut buf, "keep-a", 1);
    sender.flush_and_keep(&buf).unwrap();

    let bookmark = buf.bookmark().unwrap();
    write_doomed_rows(&mut buf);
    let err = sender.flush_and_keep(&buf).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BatchTooLarge, "{err}");
    assert!(
        err.msg().contains("exceeds the per-frame cap"),
        "the doomed flush must fail on the size cap, not another guard: {err}"
    );

    buf.rewind_to_bookmark(bookmark).unwrap();
    write_row(&mut buf, "keep-d", 2);
    sender.flush(&mut buf).unwrap();

    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(result.received_frames.len(), 2);
    let republished = &result.received_frames[1];

    // "keep-a" took id 0 on the first frame, and the doomed flush released the
    // ids it had claimed. So the republished frame resumes at the watermark and
    // ships exactly one new symbol: "keep-d".
    let mut pos = 12;
    assert_eq!(read_varint(republished, &mut pos), 1, "delta_start");
    assert_eq!(read_varint(republished, &mut pos), 1, "delta_count");
    let name_len = read_varint(republished, &mut pos) as usize;
    assert_eq!(&republished[pos..pos + name_len], b"keep-d");
    assert!(
        !republished.windows(5).any(|window| window == b"drop-"),
        "a discarded row's symbol reached the wire"
    );
    assert_eq!(
        first_table_row_count(republished),
        2,
        "kept row + the new one"
    );
}

#[test]
fn qwp_ws_replay_full_schema_used_when_columns_match() {
    // Public QWP/WS now uses the replay-safe encoder. Even when schemas match,
    // every frame carries its full schema so it can be delivered independently.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();
        for seq in 0u64..3 {
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            tx.send(payload).unwrap();
            let mut ok = vec![0u8];
            ok.extend_from_slice(&seq.to_le_bytes());
            ok.extend_from_slice(&0u16.to_le_bytes());
            write_server_binary_frame(&mut stream, &ok).unwrap();
        }
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();

    for qty in 1..=3 {
        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .column_i64("qty", qty)
            .unwrap()
            .column_f64("price", qty as f64 + 0.5)
            .unwrap()
            .at_now()
            .unwrap();
        sender.flush(&mut buf).unwrap();
    }

    let m1 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let m2 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let m3 = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Every frame carries its full inline schema (qty, price) so it can be
    // delivered independently.
    assert_eq!(
        first_table_column_count(&m1),
        2,
        "first message: full schema"
    );
    assert_eq!(
        first_table_column_count(&m2),
        2,
        "second message: full schema"
    );
    assert_eq!(
        first_table_column_count(&m3),
        2,
        "third message: full schema"
    );
}

#[test]
fn qwp_ws_full_schema_re_emitted_when_columns_change() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();
        for seq in 0u64..2 {
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            tx.send(payload).unwrap();
            let mut ok = vec![0u8];
            ok.extend_from_slice(&seq.to_le_bytes());
            ok.extend_from_slice(&0u16.to_le_bytes());
            write_server_binary_frame(&mut stream, &ok).unwrap();
        }
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    // Second message has an extra column → fresh schema id, full mode again.
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 2)
        .unwrap()
        .column_f64("price", 99.9)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let m1 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let m2 = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // First message: qty only. Second message adds price, so its inline schema
    // re-emits with the new, wider column set.
    assert_eq!(first_table_column_count(&m1), 1);
    assert_eq!(
        first_table_column_count(&m2),
        2,
        "different column set must re-emit the full inline schema"
    );
}

// ---------- wire helpers ----------

fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
    let mut shift = 0;
    let mut result: u64 = 0;
    loop {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return result;
        }
        shift += 7;
    }
}

/// Skip past message header + delta dictionary section + first table name.
/// What follows is the table's row count varint, then its column count.
fn first_table_body_pos(frame: &[u8]) -> usize {
    let mut pos = 12; // header
    let _delta_start = read_varint(frame, &mut pos);
    let delta_count = read_varint(frame, &mut pos);
    for _ in 0..delta_count {
        let name_len = read_varint(frame, &mut pos) as usize;
        pos += name_len;
    }
    let name_len = read_varint(frame, &mut pos) as usize;
    pos + name_len
}

/// The inline column count declared in the first table block. The column
/// descriptors ride inline right after this count (no schema-mode byte, no
/// schema id).
fn first_table_column_count(frame: &[u8]) -> u64 {
    let mut pos = first_table_body_pos(frame);
    let _row_count = read_varint(frame, &mut pos);
    read_varint(frame, &mut pos)
}

/// The row count declared in the first table block.
fn first_table_row_count(frame: &[u8]) -> u64 {
    let mut pos = first_table_body_pos(frame);
    read_varint(frame, &mut pos)
}

#[test]
fn qwp_ws_server_error_response_is_surfaced() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (error_tx, error_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();
        let _ = read_frame(&mut stream).unwrap();

        write_qwp_error_response(
            &mut stream,
            QWP_STATUS_PARSE_ERROR,
            FIRST_WIRE_SEQUENCE,
            b"bad column",
        )
        .unwrap();
        // Hold the socket open until the client closes it, so a late second
        // flush cannot race a server-side teardown (the 5s read timeout
        // above bounds the wait).
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_error_handler(move |error| {
            error_tx.send(error.clone()).unwrap();
        })
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    let first_fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert!(buf.is_empty());
    assert_eq!(first_fsn, 0);

    // Bounded pump instead of a sleep: the runner thread ingests the error
    // response and terminalizes the publication in the background, but on a
    // slow machine a fixed sleep can lose that race and the second flush
    // then observes a healthy connection. `qwp_ws_terminal_error` probes the
    // terminal diagnostic without consuming it, so the polls below leave
    // every later assertion (handler callback, `poll_qwp_ws_error`) intact.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while sender.qwp_ws_terminal_error().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "server rejection was not applied within 5s"
        );
        thread::sleep(Duration::from_millis(1));
    }

    buf.table("trades")
        .unwrap()
        .column_i64("qty", 2)
        .unwrap()
        .at_now()
        .unwrap();
    let err = sender.flush(&mut buf).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ServerRejection);
    assert!(
        err.msg().contains("bad column"),
        "expected server error in message, got: {}",
        err.msg()
    );
    assert_eq!(
        err.qwp_ws_rejection().map(|error| error.category),
        Some(QwpWsErrorCategory::ParseError)
    );
    assert!(
        !buf.is_empty(),
        "terminal async error must not clear a newly prepared buffer"
    );

    let callback_error = error_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(callback_error.category, QwpWsErrorCategory::ParseError);
    assert_eq!(callback_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(callback_error.from_fsn, first_fsn);

    let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
    assert_eq!(qwp_error.category, QwpWsErrorCategory::ParseError);
    assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(qwp_error.status, Some(QWP_STATUS_PARSE_ERROR));
    assert_eq!(qwp_error.message.as_deref(), Some("bad column"));
    assert_eq!(qwp_error.message_sequence, Some(FIRST_WIRE_SEQUENCE));
    assert_eq!(qwp_error.from_fsn, first_fsn);
    assert_eq!(qwp_error.to_fsn, first_fsn);
    assert_eq!(sender.poll_qwp_ws_error().unwrap(), None);
    assert_eq!(sender.qwp_ws_errors_dropped().unwrap(), 0);
}

#[test]
fn qwp_ws_schema_rejection_terminalizes_and_notifies_handler() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let (error_tx, error_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let req_bytes = read_request_until_blank(&mut stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();

        let mut received_frames = Vec::new();
        let (_fin, _opcode, first) = read_frame(&mut stream).unwrap();
        received_frames.push(first);
        write_qwp_error_response(
            &mut stream,
            QWP_STATUS_SCHEMA_MISMATCH,
            FIRST_WIRE_SEQUENCE,
            b"bad schema",
        )
        .unwrap();

        tx.send(received_frames).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .qwp_ws_error_handler(move |error| {
            error_tx.send(error.clone()).unwrap();
        })
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    let first_fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert!(buf.is_empty());
    assert_eq!(first_fsn, 0);

    let received_frames = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(received_frames.len(), 1);
    let err = sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ServerRejection);
    assert_eq!(
        err.qwp_ws_rejection().map(|error| error.category),
        Some(QwpWsErrorCategory::SchemaMismatch)
    );
    let qwp_error = sender.poll_qwp_ws_error().unwrap().unwrap();
    assert_eq!(qwp_error.category, QwpWsErrorCategory::SchemaMismatch);
    assert_eq!(qwp_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(qwp_error.status, Some(QWP_STATUS_SCHEMA_MISMATCH));
    assert_eq!(qwp_error.message.as_deref(), Some("bad schema"));
    assert_eq!(qwp_error.message_sequence, Some(FIRST_WIRE_SEQUENCE));
    assert_eq!(qwp_error.from_fsn, first_fsn);
    assert_eq!(qwp_error.to_fsn, first_fsn);
    assert_eq!(sender.poll_qwp_ws_error().unwrap(), None);
    assert_eq!(sender.qwp_ws_errors_dropped().unwrap(), 0);

    let _ = sender.flush(&mut buf);
    let callback_error = error_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(callback_error.category, QwpWsErrorCategory::SchemaMismatch);
    assert_eq!(callback_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(callback_error.from_fsn, first_fsn);
}

#[test]
fn qwp_ws_repeated_head_close_poison_is_pollable_as_protocol_violation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);

        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        write_server_close_frame(&mut stream, 1002, "bad frame").unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .max_frame_rejections(1)
        .unwrap()
        .poison_min_escalation_window(Duration::ZERO)
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert!(buf.is_empty());
    assert_eq!(fsn, 0);

    let frame = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");

    let mut observed = None;
    for _ in 0..500 {
        if let Some(error) = sender.poll_qwp_ws_error().unwrap() {
            observed = Some(error);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let close_error = observed.expect("expected close poison diagnostic");
    assert_eq!(close_error.category, QwpWsErrorCategory::ProtocolViolation);
    assert_eq!(close_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(close_error.status, None);
    assert_eq!(close_error.message_sequence, None);
    assert!(close_error.message.as_deref().is_some_and(|message| {
        message.contains("QWP/WebSocket frame fsn 0 was closed 1 times without ACK progress")
    }));
    assert_eq!(close_error.from_fsn, fsn);
    assert_eq!(close_error.to_fsn, fsn);
    assert_eq!(sender.poll_qwp_ws_error().unwrap(), None);
    assert_eq!(sender.qwp_ws_errors_dropped().unwrap(), 0);

    let err = sender.flush(&mut buf).unwrap_err();
    assert!(
        err.msg().contains("closed 1 times without ACK progress"),
        "expected close poison in empty flush message, got: {}",
        err.msg()
    );
    assert!(
        buf.is_empty(),
        "empty terminal flush must leave buffer empty"
    );

    buf.table("trades").unwrap().column_i64("qty", 2).unwrap();
    let err = sender.flush(&mut buf).unwrap_err();
    assert!(
        err.msg().contains("closed 1 times without ACK progress"),
        "expected close poison to dominate incomplete-row validation, got: {}",
        err.msg()
    );
    assert!(
        !err.msg().contains("Bad call to `flush`"),
        "local buffer validation must not mask close poison: {}",
        err.msg()
    );
    assert!(
        !buf.is_empty(),
        "terminal async error must not clear a newly prepared buffer"
    );

    buf.at_now().unwrap();
    let err = sender.flush(&mut buf).unwrap_err();
    assert!(
        err.msg().contains("closed 1 times without ACK progress"),
        "expected close poison in message, got: {}",
        err.msg()
    );
    assert!(
        !buf.is_empty(),
        "terminal async error must not clear a newly prepared buffer"
    );
    assert!(sender.must_close());
}

#[test]
fn qwp_ws_orderly_close_reconnects_without_poison_strike() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accept_tx, accept_rx) = mpsc::channel();

    thread::spawn(move || {
        for round in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_mock_stream(&mut stream);

            let (_fin, opcode, payload) = read_frame(&mut stream).unwrap();
            assert_eq!(opcode, 0x2);
            accept_tx.send((round, payload)).unwrap();
            if round == 0 {
                write_server_close_frame(&mut stream, 1000, "role change").unwrap();
            } else {
                write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .max_frame_rejections(1)
        .unwrap()
        .poison_min_escalation_window(Duration::ZERO)
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    assert_eq!(fsn, 0);

    let first = accept_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = accept_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first.0, 0);
    assert_eq!(second.0, 1);
    assert_eq!(&first.1[0..4], b"QWP1");
    assert_eq!(first.1, second.1);

    for _ in 0..100 {
        if let Some(error) = sender.poll_qwp_ws_error().unwrap() {
            assert_ne!(error.category, QwpWsErrorCategory::ProtocolViolation);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_paced_recycle_scenario(action: RecycleServerAction) -> usize {
    let run_for = Duration::from_millis(900);
    let (port, handle, connection_count) = spawn_recycling_server(action, run_for);
    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .max_frame_rejections(1000)
        .unwrap()
        .poison_min_escalation_window(Duration::from_secs(60))
        .unwrap()
        .reconnect_initial_backoff(Duration::from_millis(150))
        .unwrap()
        .reconnect_max_backoff(Duration::from_secs(1))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(5))
        .unwrap()
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();

    thread::sleep(run_for);
    // Keep the sender alive until the reconnect that makes the callers'
    // lower bound meaningful has happened; bounded by the server's own 10s
    // hard deadline, after which the count assert fails loudly.
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while connection_count.load(Ordering::Acquire) < 2 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    drop(sender);
    handle.join().unwrap()
}

#[test]
fn qwp_ws_nack_recycles_are_paced_against_healthy_server() {
    let connections = run_paced_recycle_scenario(RecycleServerAction::WriteError);
    assert!(
        (2..=8).contains(&connections),
        "expected paced NACK recycles to make a small number of connections, got {connections}"
    );
}

#[test]
fn qwp_ws_non_orderly_close_recycles_are_paced() {
    let connections = run_paced_recycle_scenario(RecycleServerAction::NonOrderlyClose);
    assert!(
        (2..=8).contains(&connections),
        "expected paced close recycles to make a small number of connections, got {connections}"
    );
}

/// Runs one upgrade against a client that sends whatever `write_request`
/// writes, then closes the connection. Returns what the mock server made of it.
fn upgrade_against_abandoned_client<F>(write_request: F) -> Option<Vec<String>>
where
    F: FnOnce(&mut TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write_request(&mut stream);
    });
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let outcome = try_upgrade_mock_stream(&mut stream).unwrap();
    client.join().unwrap();
    outcome
}

#[test]
fn upgrade_reports_a_client_that_leaves_before_finishing_its_request() {
    // A client that opens a connection and goes away without sending a
    // request. The mock server has to report that back to its accept loop
    // instead of panicking over the missing handshake.
    assert!(upgrade_against_abandoned_client(|_stream| {}).is_none());
    assert!(
        upgrade_against_abandoned_client(|stream| {
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                .unwrap();
        })
        .is_none(),
        "a request that stops before the blank line is unfinished too"
    );
}

#[test]
#[should_panic(expected = "missing Sec-WebSocket-Key")]
fn upgrade_still_rejects_a_finished_request_without_the_ws_key() {
    // Only a client that left in the middle of its request gets a pass. A
    // request that arrives in full but has no key means the client is broken,
    // so the mock server still panics.
    upgrade_against_abandoned_client(|stream| {
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\r\n")
            .unwrap();
    });
}

fn assert_server_protocol_violation<F>(write_bad_response: F, expected_message: &'static str)
where
    F: FnOnce(&mut TcpStream) -> std::io::Result<()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);

        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        write_bad_response(&mut stream).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    let fsn = sender.flush_and_get_fsn(&mut buf).unwrap().unwrap();
    let frame = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");

    let mut observed = None;
    for _ in 0..500 {
        if let Some(error) = sender.poll_qwp_ws_error().unwrap() {
            observed = Some(error);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let protocol_error = observed.expect("expected protocol violation diagnostic");
    assert_eq!(
        protocol_error.category,
        QwpWsErrorCategory::ProtocolViolation
    );
    assert_eq!(protocol_error.applied_policy, QwpWsErrorPolicy::Terminal);
    assert_eq!(protocol_error.status, None);
    assert_eq!(protocol_error.message_sequence, None);
    assert_eq!(protocol_error.message.as_deref(), Some(expected_message));
    assert_eq!(protocol_error.from_fsn, fsn);
    assert_eq!(protocol_error.to_fsn, fsn);

    let err = sender.flush(&mut buf).unwrap_err();
    assert!(
        err.msg().contains(expected_message),
        "expected protocol violation in terminal message, got: {}",
        err.msg()
    );
    assert!(sender.must_close());
}

#[test]
fn qwp_ws_masked_server_frame_is_pollable_as_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_frame(stream, 0x2, b"masked", true),
        "WebSocket server frame must not be masked",
    );
}

#[test]
fn qwp_ws_unknown_opcode_is_pollable_as_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_frame(stream, 0x0B, b"", false),
        "Unknown WebSocket opcode: 0xb",
    );
}

#[test]
fn qwp_ws_text_response_is_pollable_as_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_frame(stream, 0x1, b"not-qwp", false),
        "QWP/WebSocket server response was not a binary frame",
    );
}

#[test]
fn qwp_ws_rsv_bits_set_is_protocol_violation() {
    // FIN=1, RSV1=1, opcode=BINARY (0x2) -> 0xC2. No extensions were
    // negotiated during the upgrade, so any RSV bit is a violation.
    assert_server_protocol_violation(
        |stream| write_raw_ws_frame(stream, 0xC2, b"hello"),
        "WebSocket RSV bits are set but no extensions were negotiated",
    );
}

#[test]
fn qwp_ws_continuation_without_prior_data_is_protocol_violation() {
    // FIN=1, opcode=CONTINUATION (0x0) -> 0x80. The client has nothing
    // to continue, so this is a hard violation.
    assert_server_protocol_violation(
        |stream| write_raw_ws_frame(stream, 0x80, b""),
        "Continuation frame without prior data frame",
    );
}

#[test]
fn qwp_ws_new_data_frame_mid_fragment_is_protocol_violation() {
    // FIN=0 BINARY (0x02) starts a fragmented message; the next frame is
    // another FIN=1 BINARY (0x82) instead of a continuation -> violation.
    assert_server_protocol_violation(
        |stream| {
            write_raw_ws_frame(stream, 0x02, b"frag1")?;
            write_raw_ws_frame(stream, 0x82, b"frag2")
        },
        "Unexpected new data frame mid-message",
    );
}

#[test]
fn qwp_ws_fragmented_control_frame_is_protocol_violation() {
    // FIN=0 CLOSE (0x08). RFC 6455 forbids fragmenting control frames.
    // Payload is the close code so it's a syntactically plausible close.
    assert_server_protocol_violation(
        |stream| write_raw_ws_frame(stream, 0x08, &1000u16.to_be_bytes()),
        "WebSocket control frame must not be fragmented",
    );
}

#[test]
fn qwp_ws_close_frame_with_one_byte_payload_is_protocol_violation() {
    // FIN=1 CLOSE (0x88) with a 1-byte payload. Close payloads must be
    // 0 bytes (no code) or >= 2 bytes (code + optional reason).
    assert_server_protocol_violation(
        |stream| write_raw_ws_frame(stream, 0x88, &[0x00]),
        "WebSocket close frame payload length must be 0 or at least 2 bytes",
    );
}

// RFC 6455 §7.4.1 reserves close code 1004 with no defined meaning. It must
// not appear on the wire.
#[test]
fn qwp_ws_close_code_1004_reserved_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 1004, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 1004",
    );
}

// 1005 is a sentinel meaning "no status code was received" — only legal in
// application APIs, never on the wire.
#[test]
fn qwp_ws_close_code_1005_sentinel_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 1005, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 1005",
    );
}

// 1006 is a sentinel for "abnormal closure" — only legal in application APIs,
// never on the wire.
#[test]
fn qwp_ws_close_code_1006_sentinel_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 1006, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 1006",
    );
}

// 1015 is a sentinel for "TLS handshake failure" — only legal in application
// APIs, never on the wire.
#[test]
fn qwp_ws_close_code_1015_sentinel_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 1015, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 1015",
    );
}

// Close codes below 1000 are unassigned.
#[test]
fn qwp_ws_close_code_below_1000_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 999, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 999",
    );
}

// 1016–2999 are reserved for future protocol-level WebSocket extensions and
// must not appear on the wire today.
#[test]
fn qwp_ws_close_code_reserved_future_range_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 1016, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 1016",
    );
}

// Codes >= 5000 are outside the IANA / framework / private-use ranges.
#[test]
fn qwp_ws_close_code_above_4999_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| write_server_close_frame(stream, 5000, ""),
        "WebSocket close frame uses reserved or out-of-range close code: 5000",
    );
}

// Close reason after the 2-byte code must be valid UTF-8 per RFC 6455 §5.5.1.
// The bytes 0xC3 0x28 are a well-known invalid UTF-8 sequence (overlong /
// incomplete continuation).
#[test]
fn qwp_ws_close_frame_with_invalid_utf8_reason_is_protocol_violation() {
    assert_server_protocol_violation(
        |stream| {
            let mut payload = Vec::new();
            payload.extend_from_slice(&1000u16.to_be_bytes());
            payload.extend_from_slice(&[0xC3, 0x28]);
            write_raw_ws_frame(stream, 0x88, &payload)
        },
        "WebSocket close frame reason is not valid UTF-8",
    );
}

#[test]
fn qwp_ws_high_level_flush_returns_before_ack() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();
    let (ack_tx, ack_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);

        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        ack_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    sender.flush(&mut buf).unwrap();
    assert!(buf.is_empty());
    let frame = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
    ack_tx.send(()).unwrap();
}

#[test]
fn qwp_ws_high_level_flush_and_keep_returns_before_ack_and_preserves_buffer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frame_tx, frame_rx) = mpsc::channel();
    let (ack_tx, ack_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);

        let (_fin, _opcode, payload) = read_frame(&mut stream).unwrap();
        frame_tx.send(payload).unwrap();
        ack_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();

    sender.flush_and_keep(&buf).unwrap();
    assert!(!buf.is_empty());
    let frame = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
    ack_tx.send(()).unwrap();
}

#[test]
fn qwp_ws_high_level_flushes_pipeline_before_ack() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (frames_tx, frames_rx) = mpsc::channel();
    let (ack_tx, ack_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        upgrade_mock_stream(&mut stream);

        let mut frames = Vec::new();
        let (_fin, _opcode, first) = read_frame(&mut stream).unwrap();
        frames.push(first);
        let (_fin, _opcode, second) = read_frame(&mut stream).unwrap();
        frames.push(second);
        frames_tx.send(frames).unwrap();
        ack_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE + 1).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .build()
        .unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    buf.table("trades")
        .unwrap()
        .column_i64("qty", 2)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frames = frames_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|frame| &frame[0..4] == b"QWP1"));
    ack_tx.send(()).unwrap();
}

// ---------- reconnect tests ----------

/// Two-connection mock: accept one upgrade, drop after reading the first
/// frame (simulating mid-stream socket failure), then accept a *second*
/// upgrade on retry, drain the replayed frame, ack it.
fn spawn_dropping_then_recovering_server() -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();

    thread::spawn(move || {
        let do_upgrade = |stream: &mut TcpStream| {
            let req_bytes = read_request_until_blank(stream).unwrap();
            let req = String::from_utf8_lossy(&req_bytes).to_string();
            let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
            let accept = compute_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Version: 1\r\n\
                 \r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
        };

        // First connection: upgrade, read frame, then drop without acking.
        let (mut s1, _) = listener.accept().unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s1.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        do_upgrade(&mut s1);
        let (_fin, _op, payload) = read_frame(&mut s1).unwrap();
        tx.send(payload).unwrap();
        drop(s1);

        // Second connection: upgrade, then read the dictionary catch-up frame
        // (delta mode re-registers the whole dictionary on the fresh connection
        // via a table-less frame at wire seq 0) followed by the replayed data
        // frame at wire seq 1, and ack that data frame.
        let (mut s2, _) = listener.accept().unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s2.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        do_upgrade(&mut s2);
        let (_fin, _op, _catch_up) = read_frame(&mut s2).unwrap();
        let (_fin, _op, payload) = read_frame(&mut s2).unwrap();
        tx.send(payload).unwrap();
        let mut ok = vec![0u8];
        // The catch-up consumed wire seq 0; ack the data frame at wire seq 1.
        ok.extend_from_slice(&(FIRST_WIRE_SEQUENCE + 1).to_le_bytes());
        ok.extend_from_slice(&0u16.to_le_bytes());
        write_server_binary_frame(&mut s2, &ok).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

#[test]
fn qwp_ws_reconnects_and_replays_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let (port, rx) = spawn_dropping_then_recovering_server();
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .reconnect_initial_backoff(Duration::from_millis(20))
            .unwrap()
            .reconnect_max_backoff(Duration::from_millis(50))
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut buf = sender.new_buffer();
        buf.table("trades")
            .unwrap()
            .symbol("sym", "ETH-USD")
            .unwrap()
            .column_i64("qty", 7)
            .unwrap()
            .at_now()
            .unwrap();

        sender.flush_and_get_fsn(&mut buf).unwrap();
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("mode={}: {e}", progress.name()));

        // Both wire dumps should be identical QWP messages — replay re-encodes
        // against fresh state but with the same row, so the bytes match.
        let frame1 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let frame2 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(&frame1[0..4], b"QWP1");
        assert_eq!(frame1, frame2, "mode={}", progress.name());

        let totals = sender.qwp_ws_totals().unwrap();
        assert_eq!(totals.frames_sent, 2, "mode={}", progress.name());
        assert_eq!(totals.frames_replayed, 1, "mode={}", progress.name());
    }
}

/// Parses a table-less symbol-dict catch-up frame into `(delta_start, symbols)`.
/// Header (12) then `delta_start`, `count`, then each `[len][utf8]` symbol.
fn catch_up_symbols(frame: &[u8]) -> (u64, Vec<Vec<u8>>) {
    assert_eq!(&frame[0..4], b"QWP1", "catch-up frame magic");
    assert_eq!(frame[5] & 0x08, 0x08, "catch-up carries the delta flag");
    assert_eq!(
        u16::from_le_bytes([frame[6], frame[7]]),
        0,
        "catch-up frame is table-less"
    );
    let mut pos = 12usize;
    let delta_start = read_varint(frame, &mut pos);
    let count = read_varint(frame, &mut pos);
    let mut symbols = Vec::new();
    for _ in 0..count {
        let len = read_varint(frame, &mut pos) as usize;
        symbols.push(frame[pos..pos + len].to_vec());
        pos += len;
    }
    (delta_start, symbols)
}

/// Drops the first connection unacked, then on reconnect forwards the catch-up
/// frame (wire seq 0) to the test before acking the replayed data frame (seq 1).
fn spawn_reconnect_forwarding_catch_up_server() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        // First connection: read the initial frame, then drop without acking so it
        // stays queued for replay.
        let (mut s1, _) = listener.accept().unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        perform_server_upgrade(&mut s1).unwrap();
        let _ = read_frame(&mut s1);
        drop(s1);

        // Reconnect: forward the catch-up frame (wire seq 0), then ack the replayed
        // data frame (wire seq 1) so the sender's wait completes.
        let (mut s2, _) = listener.accept().unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s2.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        perform_server_upgrade(&mut s2).unwrap();
        let (_fin, _op, catch_up) = read_frame(&mut s2).unwrap();
        tx.send(catch_up).unwrap();
        let (_fin, _op, _data) = read_frame(&mut s2).unwrap();
        write_qwp_ok_response(&mut s2, FIRST_WIRE_SEQUENCE + 1).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    (port, rx)
}

#[test]
fn qwp_ws_reconnect_catch_up_re_registers_the_real_multi_symbol_dictionary() {
    // Guards the encoder<->mirror seam end-to-end: the mirror accumulates the REAL
    // encoder's delta section on every send and, on reconnect, rebuilds it into the
    // catch-up frame. A parser/layout mismatch there would pass the synthetic-bytes
    // unit tests yet corrupt recovery, so assert an integration catch-up carries
    // exactly the multi-symbol dictionary the real encoder produced, in id order.
    let (port, rx) = spawn_reconnect_forwarding_catch_up_server();
    let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .reconnect_initial_backoff(Duration::from_millis(20))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(50))
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Background, builder);

    // Two rows with distinct symbols -> the encoder interns ETH-USD (id 0) and
    // BTC-USD (id 1) into the connection dictionary.
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "BTC-USD")
        .unwrap()
        .column_i64("qty", 8)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush_and_get_fsn(&mut buf).unwrap();
    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(5))
        .unwrap();

    let catch_up = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let (delta_start, symbols) = catch_up_symbols(&catch_up);
    assert_eq!(
        delta_start, 0,
        "catch-up re-registers the dictionary from id 0"
    );
    assert_eq!(
        symbols,
        vec![b"ETH-USD".to_vec(), b"BTC-USD".to_vec()],
        "catch-up re-registers the real encoder-produced dictionary in id order"
    );
}

#[test]
fn qwp_ws_midstream_failure_reconnects_to_next_endpoint() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();

    let first_tx = tx.clone();
    thread::spawn(move || {
        let (mut stream, _) = first_listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        first_tx.send(payload).unwrap();
        drop(stream);
    });

    thread::spawn(move || {
        let (mut stream, _) = second_listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        // Delta mode: the reconnect re-registers the dictionary with a table-less
        // catch-up frame (wire seq 0) before replaying the data frame (wire seq 1).
        let (_fin, _op, _catch_up) = read_frame(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE + 1).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=5000;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame1 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let frame2 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame1[0..4], b"QWP1");
    assert_eq!(frame1, frame2);
}

#[test]
fn qwp_ws_midstream_failure_version_error_on_other_endpoint_stays_retryable() {
    // Rolling-upgrade regression: the sender is connected to endpoint A
    // (durable-ack capable) when A dies mid-stream. The reconnect round only
    // attempts B -- A's attempted-this-round claim is still held from the
    // round it connected in -- and B is a pre-durable-ack server, so the
    // round's only recorded error is a ProtocolVersionError. That partial
    // round must NOT be treated as "the whole fleet is incompatible": the
    // reconnect stays retryable, the next round retries A, and the replayed
    // frame lands there.
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let done = Arc::new(AtomicBool::new(false));
    let (second_port, second_handle) = spawn_no_durable_ack_upgrade_server(Arc::clone(&done));
    let (frame_tx, frame_rx) = mpsc::channel();

    let first_thread = thread::spawn(move || {
        // Connection #1: healthy, then dies after the first data frame.
        let (mut stream, _) = first_listener.accept().unwrap();
        perform_server_upgrade_durable(&mut stream).unwrap();
        let (_fin, _op, _payload) = read_frame(&mut stream).unwrap();
        drop(stream);
        // Connection #2: the endpoint recovered; the replay must land here.
        // Delta mode: catch-up frame (wire seq 0) precedes the data frame.
        let (mut stream, _) = first_listener.accept().unwrap();
        perform_server_upgrade_durable(&mut stream).unwrap();
        let (_fin, _op, _catch_up) = read_frame(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        write_qwp_ok_response_with_table_entries(
            &mut stream,
            FIRST_WIRE_SEQUENCE + 1,
            &[("trades", 10)],
        )
        .unwrap();
        write_qwp_durable_ack_response(&mut stream, &[("trades", 10)]).unwrap();
        frame_tx.send(payload).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         request_durable_ack=on;\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=5000;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    // Durable-ack background flush completes on write, not on ack, so it
    // returns before the mid-stream failure is even detected. The replayed
    // frame arriving on A's second connection is the recovery signal; the
    // old latch instead marked the store terminal and never replayed.
    sender
        .flush(&mut buf)
        .expect("mid-stream reconnect must survive a version error on the other endpoint");
    let replayed = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&replayed[0..4], b"QWP1");
    done.store(true, Ordering::Release);
    first_thread.join().unwrap();
    assert!(
        second_handle.join().unwrap() >= 1,
        "the reconnect round should have dialed the version-erroring endpoint"
    );
}

#[test]
fn qwp_ws_sync_reconnect_retries_failed_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();

    thread::spawn(move || {
        let do_upgrade = |stream: &mut TcpStream| {
            let req_bytes = read_request_until_blank(stream).unwrap();
            let req = String::from_utf8_lossy(&req_bytes).to_string();
            let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
            let accept = compute_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Version: 1\r\n\
                 \r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
        };

        let (mut s1, _) = listener.accept().unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s1.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        do_upgrade(&mut s1);
        let (_fin, _op, payload) = read_frame(&mut s1).unwrap();
        payload_tx.send(payload).unwrap();
        drop(s1);

        let (s2, _) = listener.accept().unwrap();
        event_tx.send("failed_reconnect").unwrap();
        drop(s2);

        let (mut s3, _) = listener.accept().unwrap();
        s3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s3.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        do_upgrade(&mut s3);
        // Delta mode: the reconnect re-registers the dictionary with a table-less
        // catch-up frame (wire seq 0) before replaying the data frame (wire seq 1).
        let (_fin, _op, _catch_up) = read_frame(&mut s3).unwrap();
        let (_fin, _op, payload) = read_frame(&mut s3).unwrap();
        payload_tx.send(payload).unwrap();
        let mut ok = vec![0u8];
        ok.extend_from_slice(&(FIRST_WIRE_SEQUENCE + 1).to_le_bytes());
        ok.extend_from_slice(&0u16.to_le_bytes());
        write_server_binary_frame(&mut s3, &ok).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(5))
        .unwrap()
        .build()
        .unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();

    sender.flush(&mut buf).unwrap();

    assert_eq!(
        event_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "failed_reconnect"
    );
    let frame1 = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let frame2 = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame1[0..4], b"QWP1");
    assert_eq!(frame1, frame2);
}

#[test]
fn qwp_ws_sync_initial_connect_retry_survives_dropped_upgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        first
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = read_request_until_blank(&mut first).unwrap();
        event_tx.send("dropped_initial_upgrade").unwrap();
        drop(first);

        let (mut second, _) = listener.accept().unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        second
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req_bytes = read_request_until_blank(&mut second).unwrap();
        let req = String::from_utf8_lossy(&req_bytes).to_string();
        let key = parse_header(&req, "Sec-WebSocket-Key").unwrap();
        let accept = compute_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        second.write_all(resp.as_bytes()).unwrap();
        let (_fin, _op, payload) = read_frame(&mut second).unwrap();
        payload_tx.send(payload).unwrap();
        let mut ok = vec![0u8];
        ok.extend_from_slice(&FIRST_WIRE_SEQUENCE.to_le_bytes());
        ok.extend_from_slice(&0u16.to_le_bytes());
        write_server_binary_frame(&mut second, &ok).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut sender = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .initial_connect_retry(true)
        .unwrap()
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(5))
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(
        event_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "dropped_initial_upgrade"
    );

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_initial_connect_walks_endpoint_list_in_off_mode() {
    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_port = listener.local_addr().unwrap().port();
    drop(bad_listener);
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!("ws::addr=127.0.0.1:{bad_port},127.0.0.1:{good_port};");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_initial_connect_role_reject_tries_next_endpoint() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = first_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = read_request_until_blank(&mut stream).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 421 Misdirected Request\r\n\
                  Connection: close\r\n\
                  Content-Length: 0\r\n\
                  X-QuestDB-Role: PRIMARY_CATCHUP\r\n\
                  \r\n",
            )
            .unwrap();
    });

    thread::spawn(move || {
        let (mut stream, _) = second_listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!("ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_initial_connect_retryable_status_tries_next_endpoint() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = first_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = read_request_until_blank(&mut stream).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 500 Internal Server Error\r\n\
                  Connection: close\r\n\
                  Content-Length: 0\r\n\
                  \r\n",
            )
            .unwrap();
    });

    thread::spawn(move || {
        let (mut stream, _) = second_listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!("ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_initial_connect_mixed_role_and_transport_prefers_role_mismatch() {
    let (role_port, role_handle) = spawn_role_reject_upgrade_server(1, "PRIMARY_CATCHUP");
    let status_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    status_listener.set_nonblocking(true).unwrap();
    let status_port = status_listener.local_addr().unwrap().port();
    let status_handle = thread::spawn(move || {
        let started = Instant::now();
        let mut attempts = 0usize;
        while attempts < 1 && started.elapsed() < Duration::from_secs(5) {
            match status_listener.accept() {
                Ok((mut stream, _)) => {
                    attempts += 1;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let _ = read_request_until_blank(&mut stream).unwrap();
                    stream
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\n\
                              Connection: close\r\n\
                              Content-Length: 0\r\n\
                              \r\n",
                        )
                        .unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("status listener failed: {err}"),
            }
        }
        attempts
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{role_port},127.0.0.1:{status_port};\
         initial_connect_retry=off;"
    );
    let result = SenderBuilder::from_conf(&conf).unwrap().build();

    assert_eq!(role_handle.join().unwrap(), 1);
    assert_eq!(status_handle.join().unwrap(), 1);

    let err = result.unwrap_err();
    assert_eq!(err.code(), ErrorCode::RoleMismatch);
    assert!(err.msg().contains("role mismatch"), "got: {}", err.msg());
    assert!(err.msg().contains("PRIMARY_CATCHUP"), "got: {}", err.msg());
    assert!(!err.msg().contains("HTTP status 500"), "got: {}", err.msg());
}

#[test]
fn qwp_ws_initial_connect_unsupported_version_tries_next_endpoint() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = first_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = upgrade_mock_stream_with_version(&mut stream, 2);
    });

    thread::spawn(move || {
        let (mut stream, _) = second_listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!("ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_sync_initial_retry_unsupported_version_retries_next_round() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let first_attempts = Arc::new(AtomicUsize::new(0));
    let second_attempts = Arc::new(AtomicUsize::new(0));
    let (payload_tx, payload_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    let first_handle = {
        let first_attempts = Arc::clone(&first_attempts);
        thread::spawn(move || {
            let (mut stream, _) = first_listener.accept().unwrap();
            first_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _ = upgrade_mock_stream_with_version(&mut stream, 2);

            let (mut stream, _) = first_listener.accept().unwrap();
            first_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            perform_server_upgrade(&mut stream).unwrap();
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            payload_tx.send(payload).unwrap();
            write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        })
    };
    let second_handle = {
        let second_attempts = Arc::clone(&second_attempts);
        thread::spawn(move || {
            let (mut stream, _) = second_listener.accept().unwrap();
            second_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _ = upgrade_mock_stream_with_version(&mut stream, 2);
        })
    };

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=2000;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();
    done_tx.send(()).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    first_handle.join().unwrap();
    second_handle.join().unwrap();

    assert_eq!(&frame[0..4], b"QWP1");
    assert_eq!(first_attempts.load(Ordering::Acquire), 2);
    assert_eq!(second_attempts.load(Ordering::Acquire), 1);
}

#[test]
fn qwp_ws_sync_initial_retry_malformed_101_retries_after_round_exhaustion() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let first_attempts = Arc::new(AtomicUsize::new(0));
    let second_attempts = Arc::new(AtomicUsize::new(0));
    let (payload_tx, payload_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    let first_handle = {
        let first_attempts = Arc::clone(&first_attempts);
        thread::spawn(move || {
            let (mut stream, _) = first_listener.accept().unwrap();
            first_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_mock_stream_without_upgrade_header(&mut stream);

            let (mut stream, _) = first_listener.accept().unwrap();
            first_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            perform_server_upgrade(&mut stream).unwrap();
            let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
            payload_tx.send(payload).unwrap();
            write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        })
    };
    let second_handle = {
        let second_attempts = Arc::clone(&second_attempts);
        thread::spawn(move || {
            let (mut stream, _) = second_listener.accept().unwrap();
            second_attempts.fetch_add(1, Ordering::AcqRel);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_mock_stream_without_upgrade_header(&mut stream);
        })
    };

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=1;\
         reconnect_max_backoff_millis=1;\
         reconnect_max_duration_millis=2000;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();
    done_tx.send(()).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    first_handle.join().unwrap();
    second_handle.join().unwrap();

    assert_eq!(&frame[0..4], b"QWP1");
    assert_eq!(first_attempts.load(Ordering::Acquire), 2);
    assert_eq!(second_attempts.load(Ordering::Acquire), 1);
}

#[test]
fn qwp_ws_sync_initial_retry_mixed_role_and_transport_prefers_role_mismatch() {
    let (role_port, role_handle) = spawn_role_reject_upgrade_server(1, "PRIMARY_CATCHUP");
    let status_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    status_listener.set_nonblocking(true).unwrap();
    let status_port = status_listener.local_addr().unwrap().port();
    let status_handle = thread::spawn(move || {
        let started = Instant::now();
        let mut attempts = 0usize;
        while attempts < 1 && started.elapsed() < Duration::from_secs(5) {
            match status_listener.accept() {
                Ok((mut stream, _)) => {
                    attempts += 1;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let _ = read_request_until_blank(&mut stream).unwrap();
                    stream
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\n\
                              Connection: close\r\n\
                              Content-Length: 0\r\n\
                              \r\n",
                        )
                        .unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("status listener failed: {err}"),
            }
        }
        attempts
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{role_port},127.0.0.1:{status_port};\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=10;\
         reconnect_max_duration_millis=1;"
    );
    let result = SenderBuilder::from_conf(&conf).unwrap().build();

    assert_eq!(role_handle.join().unwrap(), 1);
    assert_eq!(status_handle.join().unwrap(), 1);

    let err = result.unwrap_err();
    assert_eq!(err.code(), ErrorCode::RoleMismatch);
    assert!(
        err.msg()
            .contains("QWP/WebSocket initial connect retry budget exhausted"),
        "got: {}",
        err.msg()
    );
    assert!(err.msg().contains("role mismatch"), "got: {}", err.msg());
    assert!(err.msg().contains("PRIMARY_CATCHUP"), "got: {}", err.msg());
    assert!(!err.msg().contains("HTTP status 500"), "got: {}", err.msg());
}

#[test]
fn qwp_ws_initial_connect_durable_ack_mismatch_tries_next_endpoint() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_port = second_listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = first_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = upgrade_mock_stream_with_durable_ack(&mut stream, None);
    });

    thread::spawn(move || {
        let (mut stream, _) = second_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = upgrade_mock_stream_with_durable_ack(&mut stream, Some(MOCK_DURABLE_ON));
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        write_qwp_durable_ack_response(&mut stream, &[]).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         request_durable_ack=on;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_sync_initial_retry_durable_ack_all_role_rejects_retry_until_budget() {
    let (first_port, first_handle) = spawn_role_reject_upgrade_server(1, "REPLICA");
    let (second_port, second_handle) = spawn_role_reject_upgrade_server(1, "REPLICA");

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         request_durable_ack=on;\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=100;\
         reconnect_max_backoff_millis=100;\
         reconnect_max_duration_millis=500;"
    );
    let err = SenderBuilder::from_conf(&conf)
        .unwrap()
        .build()
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::SocketError);
    assert!(
        err.msg()
            .contains("QWP/WebSocket initial connect retry budget exhausted"),
        "got: {}",
        err.msg()
    );
    assert_eq!(first_handle.join().unwrap(), 1);
    assert_eq!(second_handle.join().unwrap(), 1);
}

/// Endpoint that accepts the TCP connection and immediately drops it, so the
/// client's WS upgrade fails with a transient read error. Unlike a closed
/// port, this fails fast on every platform: Windows keeps retransmitting the
/// SYN against a refused port for ~1s, which would eat a whole sub-second
/// retry budget in a single round.
fn spawn_accept_then_drop_server(done: Arc<AtomicBool>) -> (u16, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        let mut attempts = 0usize;
        while !done.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    attempts += 1;
                    drop(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("accept-then-drop listener failed: {err}"),
            }
        }
        attempts
    });

    (port, handle)
}

#[test]
fn qwp_ws_sync_initial_retry_version_error_does_not_mask_transient_endpoint_failure() {
    // Rolling-upgrade shape: the first endpoint upgrades but does not enable
    // durable ACK (ProtocolVersionError, terminal on its own); the second
    // accepts and immediately drops the connection (transient). One
    // endpoint's terminal error must not win the round while another
    // endpoint is only transiently down -- the connect must keep retrying
    // until the budget expires instead of surfacing ProtocolVersionError.
    let done = Arc::new(AtomicBool::new(false));
    let (first_port, first_handle) = spawn_no_durable_ack_upgrade_server(Arc::clone(&done));
    let (second_port, second_handle) = spawn_accept_then_drop_server(Arc::clone(&done));

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         request_durable_ack=on;\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=50;\
         reconnect_max_backoff_millis=50;\
         reconnect_max_duration_millis=300;"
    );
    let err = SenderBuilder::from_conf(&conf)
        .unwrap()
        .build()
        .unwrap_err();
    done.store(true, Ordering::Release);

    assert_eq!(err.code(), ErrorCode::SocketError, "got: {}", err.msg());
    assert!(
        err.msg()
            .contains("QWP/WebSocket initial connect retry budget exhausted"),
        "got: {}",
        err.msg()
    );
    let first_attempts = first_handle.join().unwrap();
    let _ = second_handle.join().unwrap();
    assert!(
        first_attempts >= 2,
        "expected repeated retries against the version-erroring endpoint, got {first_attempts}"
    );
}

#[test]
fn qwp_ws_sync_initial_retry_budget_exhaustion_reports_context() {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let conf = format!(
        "ws::addr=127.0.0.1:{port};\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=10;\
         reconnect_max_backoff_millis=10;\
         reconnect_max_duration_millis=1;"
    );
    let err = SenderBuilder::from_conf(&conf)
        .unwrap()
        .build()
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::SocketError);
    assert!(
        err.msg()
            .contains("QWP/WebSocket initial connect retry budget exhausted"),
        "got: {}",
        err.msg()
    );
    assert!(err.msg().contains("attempts=1"), "got: {}", err.msg());
    assert!(err.msg().contains("elapsed_ms="), "got: {}", err.msg());
    assert!(
        err.msg()
            .contains("last_error=QWP/WebSocket all endpoints unreachable"),
        "got: {}",
        err.msg()
    );
}

#[test]
fn qwp_ws_sync_initial_retry_resets_non_healthy_between_rounds() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    first_listener.set_nonblocking(true).unwrap();
    let first_port = first_listener.local_addr().unwrap().port();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    second_listener.set_nonblocking(true).unwrap();
    let second_port = second_listener.local_addr().unwrap().port();

    let first_attempts = Arc::new(AtomicUsize::new(0));
    let second_attempts = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let (payload_tx, payload_rx) = mpsc::channel();
    let first_attempts_thread = Arc::clone(&first_attempts);
    let done_first_thread = Arc::clone(&done);
    let first_thread = thread::spawn(move || {
        while !done_first_thread.load(Ordering::Acquire) {
            match first_listener.accept() {
                Ok((mut stream, _)) => {
                    let attempt = first_attempts_thread.fetch_add(1, Ordering::AcqRel) + 1;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    if attempt == 1 {
                        let _ = read_request_until_blank(&mut stream).unwrap();
                        stream
                            .write_all(
                                b"HTTP/1.1 421 Misdirected Request\r\n\
                                  Connection: close\r\n\
                                  Content-Length: 0\r\n\
                                  X-QuestDB-Role: REPLICA\r\n\
                                  \r\n",
                            )
                            .unwrap();
                    } else {
                        perform_server_upgrade(&mut stream).unwrap();
                        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
                        payload_tx.send(payload).unwrap();
                        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
                        thread::sleep(Duration::from_millis(50));
                        done_first_thread.store(true, Ordering::Release);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("first listener failed: {err}"),
            }
        }
    });

    let second_attempts_thread = Arc::clone(&second_attempts);
    let done_second_thread = Arc::clone(&done);
    let second_thread = thread::spawn(move || {
        while !done_second_thread.load(Ordering::Acquire) {
            match second_listener.accept() {
                Ok((mut stream, _)) => {
                    second_attempts_thread.fetch_add(1, Ordering::AcqRel);
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let _ = read_request_until_blank(&mut stream).unwrap();
                    stream
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\n\
                              Connection: close\r\n\
                              Content-Length: 0\r\n\
                              \r\n",
                        )
                        .unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("second listener failed: {err}"),
            }
        }
    });

    let conf = format!(
        "ws::addr=127.0.0.1:{first_port},127.0.0.1:{second_port};\
         initial_connect_retry=sync;\
         reconnect_initial_backoff_millis=100;\
         reconnect_max_backoff_millis=100;\
         reconnect_max_duration_millis=5000;"
    );
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
    done.store(true, Ordering::Release);
    first_thread.join().unwrap();
    second_thread.join().unwrap();
    assert_eq!(first_attempts.load(Ordering::Acquire), 2);
    assert_eq!(second_attempts.load(Ordering::Acquire), 1);
}

#[test]
fn qwp_ws_async_initial_connect_background_can_flush() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (payload_tx, payload_rx) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        perform_server_upgrade(&mut stream).unwrap();
        let (_fin, _op, payload) = read_frame(&mut stream).unwrap();
        payload_tx.send(payload).unwrap();
        write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE).unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let conf = format!("ws::addr=127.0.0.1:{port};initial_connect_retry=async;");
    let mut sender = SenderBuilder::from_conf(&conf).unwrap().build().unwrap();

    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .symbol("sym", "ETH-USD")
        .unwrap()
        .column_i64("qty", 7)
        .unwrap()
        .at_now()
        .unwrap();
    sender.flush(&mut buf).unwrap();

    let frame = payload_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&frame[0..4], b"QWP1");
}

#[test]
fn qwp_ws_async_initial_connect_rejects_manual_progress() {
    let conf = "ws::addr=127.0.0.1:1;\
                initial_connect_retry=async;\
                qwp_ws_progress=manual;";
    let err = SenderBuilder::from_conf(conf).unwrap().build().unwrap_err();
    assert!(
        err.msg().contains("initial_connect_retry=async")
            && err.msg().contains("background progress"),
        "got: {}",
        err.msg()
    );
}

#[test]
fn qwp_ws_from_conf_parses_java_reconnect_keys() {
    // Just exercises the parser surface: every new key is accepted. Building
    // would also work but isn't necessary for parser coverage.
    let conf = "ws::addr=localhost:9000;\
                reconnect_max_duration_millis=20000;\
                reconnect_initial_backoff_millis=200;\
                reconnect_max_backoff_millis=2000;\
                initial_connect_retry=on;\
                close_flush_timeout_millis=120000;\
                request_durable_ack=on;\
                durable_ack_keepalive_interval_millis=250;";
    SenderBuilder::from_conf(conf).unwrap();

    let disabled_keepalive = "ws::addr=localhost:9000;durable_ack_keepalive_interval_millis=0;";
    SenderBuilder::from_conf(disabled_keepalive).unwrap();

    let conf_sync = "ws::addr=localhost:9000;initial_connect_retry=sync;";
    SenderBuilder::from_conf(conf_sync).unwrap();

    let conf_false = "ws::addr=localhost:9000;initial_connect_retry=false;";
    SenderBuilder::from_conf(conf_false).unwrap();

    let conf_multi = "ws::addr=localhost:9000, localhost:9001;addr=localhost:9002;";
    SenderBuilder::from_conf(conf_multi).unwrap();

    let zone_ignored = "ws::addr=localhost:9000;zone=dc-amsterdam;";
    SenderBuilder::from_conf(zone_ignored).unwrap();

    #[cfg(feature = "sync-sender-tcp")]
    {
        let tcp_zone = "tcp::addr=localhost:9009;zone=dc-amsterdam;";
        SenderBuilder::from_conf(tcp_zone).unwrap();
    }

    // Java Sender ignores unknown keys; this is parser compatibility, not
    // target-selection support.
    let target_ignored = "ws::addr=localhost:9000;target=primary;";
    SenderBuilder::from_conf(target_ignored).unwrap();

    let duplicate = "ws::addr=localhost:9000,localhost:9000;";
    let err = SenderBuilder::from_conf(duplicate).unwrap_err();
    assert!(err.msg().contains("duplicate"), "got: {}", err.msg());

    let duplicate_effective_port = "ws::addr=localhost:9000,localhost:09000;";
    let err = SenderBuilder::from_conf(duplicate_effective_port).unwrap_err();
    assert!(
        err.msg().contains("duplicate") && err.msg().contains("localhost:9000"),
        "got: {}",
        err.msg()
    );

    let empty_entry = "ws::addr=localhost:9000,,localhost:9001;";
    let err = SenderBuilder::from_conf(empty_entry).unwrap_err();
    assert!(err.msg().contains("empty entry"), "got: {}", err.msg());

    let empty_host = "ws::addr=:9000;";
    let err = SenderBuilder::from_conf(empty_host).unwrap_err();
    assert!(err.msg().contains("empty host"), "got: {}", err.msg());

    let ipv6_multi = "ws::addr=[::1]:9000,[2001:db8::1]:9001, localhost:9002;";
    SenderBuilder::from_conf(ipv6_multi).unwrap();

    let unbracketed_ipv6 = "ws::addr=::1:9000;";
    let err = SenderBuilder::from_conf(unbracketed_ipv6).unwrap_err();
    assert!(err.msg().contains("bracket IPv6"), "got: {}", err.msg());

    let unterminated_bracket = "ws::addr=[::1:9000;";
    let err = SenderBuilder::from_conf(unterminated_bracket).unwrap_err();
    assert!(err.msg().contains("missing ']'"), "got: {}", err.msg());

    let bracket_junk = "ws::addr=[::1]9000;";
    let err = SenderBuilder::from_conf(bracket_junk).unwrap_err();
    assert!(
        err.msg().contains("expected ':port' after ']'"),
        "got: {}",
        err.msg()
    );

    let bracket_empty_host = "ws::addr=[]:9000;";
    let err = SenderBuilder::from_conf(bracket_empty_host).unwrap_err();
    assert!(err.msg().contains("empty host"), "got: {}", err.msg());

    let invalid_port = "ws::addr=localhost:notaport;";
    let err = SenderBuilder::from_conf(invalid_port).unwrap_err();
    assert!(err.msg().contains("invalid port"), "got: {}", err.msg());

    let zero_port = "ws::addr=localhost:0;";
    let err = SenderBuilder::from_conf(zero_port).unwrap_err();
    assert!(err.msg().contains("invalid port"), "got: {}", err.msg());

    #[cfg(feature = "sync-sender-tcp")]
    {
        let repeated_tcp_addr = "tcp::addr=localhost:9009;addr=localhost:9010;";
        let err = SenderBuilder::from_conf(repeated_tcp_addr).unwrap_err();
        assert!(
            err.msg().contains("DuplicateKey") || err.msg().contains("duplicate"),
            "got: {}",
            err.msg()
        );
    }

    let conf_async = "ws::addr=localhost:9000;initial_connect_retry=async;";
    SenderBuilder::from_conf(conf_async).unwrap();

    let bad = "ws::addr=localhost:9000;initial_connect_retry=maybe;";
    let err = SenderBuilder::from_conf(bad).unwrap_err();
    assert!(
        err.msg().contains("initial_connect_retry"),
        "got: {}",
        err.msg()
    );
}

// ---------- X-QWP-Max-Batch-Size handling ----------

pub(crate) fn upgrade_mock_stream_with_max_batch_size(
    stream: &mut TcpStream,
    max_batch_size: Option<usize>,
) -> Vec<String> {
    let req_bytes = read_request_until_blank(stream).unwrap();
    let req = String::from_utf8_lossy(&req_bytes).to_string();
    let request_lines: Vec<String> = req
        .split("\r\n")
        .take_while(|l| !l.is_empty())
        .map(String::from)
        .collect();
    let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
    let accept = compute_accept(&key);
    let batch_size_header = match max_batch_size {
        Some(n) => format!("X-QWP-Max-Batch-Size: {n}\r\n"),
        None => String::new(),
    };
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         X-QWP-Version: 1\r\n\
         {batch_size_header}\
         \r\n"
    );
    stream.write_all(response.as_bytes()).unwrap();
    request_lines
}

fn spawn_max_batch_size_server(max_batch_size: Option<usize>) -> (u16, mpsc::Receiver<MockResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request_lines = upgrade_mock_stream_with_max_batch_size(&mut stream, max_batch_size);
        let mut received_frames = Vec::new();
        if let Ok((_fin, _opcode, payload)) = read_frame(&mut stream) {
            received_frames.push(payload);
            let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE);
        }
        let _ = tx.send(MockResult {
            request_lines,
            received_frames,
        });
        thread::sleep(Duration::from_millis(50));
    });
    (port, rx)
}

pub(crate) fn spawn_max_batch_size_upgrade_only_server(max_batch_size: Option<usize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        upgrade_mock_stream_with_max_batch_size(&mut stream, max_batch_size);
        // Silent but alive until the client closes; see
        // `spawn_upgrade_only_server`.
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
    });
    port
}

fn build_buffer_with_payload_bytes(target_encoded_len: usize) -> Buffer {
    let mut buf = Buffer::qwp_ws_with_max_name_len(127);
    buf.table("t").unwrap();
    let col_name = "v";
    let value_len = target_encoded_len;
    let big_value: String = "x".repeat(value_len);
    buf.column_str(col_name, big_value.as_str())
        .unwrap()
        .at_now()
        .unwrap();
    buf
}

/// How a sender ends its refusal of a buffer that holds one row of table `t`
/// and is too large for a frame of `cap` bytes, with a server that told its
/// frame limit. In either progress mode it names the row that kept the
/// buffer from going out in several frames: the frame of that row takes what
/// the buffer says of its size.
fn one_row_above_frame_cap_refusal(buf: &Buffer, cap: usize, set_by: &str) -> String {
    format!(
        "a row of table 't' needs a frame of {} bytes, and the per-frame cap is {cap} bytes. \
         Make the row smaller, or raise the cap. The cap is set by {set_by}.",
        buf.len()
    )
}

#[test]
fn server_max_batch_size_clamps_flush_below_configured_max_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let server_cap: usize = 512;
        let port = spawn_max_batch_size_upgrade_only_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut buf = build_buffer_with_payload_bytes(server_cap + 200);
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        assert!(
            encoded_len > server_cap,
            "mode={}: encoded_len={encoded_len} must exceed server_cap={server_cap}",
            progress.name()
        );

        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        assert!(
            err.msg().ends_with(&one_row_above_frame_cap_refusal(
                &buf,
                server_cap,
                "the server's advertised X-QWP-Max-Batch-Size"
            )),
            "mode={}: got: {}",
            progress.name(),
            err.msg()
        );
        assert!(
            err.msg().contains(&server_cap.to_string()),
            "mode={}: error should reference server cap {server_cap}, got: {}",
            progress.name(),
            err.msg()
        );
    }
}

#[test]
fn segment_payload_capacity_clamps_flush_below_server_cap_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let server_cap: usize = 100 * 1024;
        let port = spawn_max_batch_size_upgrade_only_server(Some(server_cap));
        let conf = format!(
            "ws::addr=127.0.0.1:{port};qwp_ws_progress={};sf_max_segment_bytes=4096;",
            progress.name()
        );
        let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();

        let (cap, server_cap_known) = sender.effective_frame_cap().unwrap();
        assert!(server_cap_known, "mode={}", progress.name());
        assert!(
            cap < 4096,
            "mode={}: the segment payload capacity must bind, got {cap}",
            progress.name()
        );

        let mut buf = build_buffer_with_payload_bytes(cap + 200);
        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        assert!(
            err.msg().ends_with(&one_row_above_frame_cap_refusal(
                &buf,
                cap,
                "the sf_max_segment_bytes segment payload capacity"
            )),
            "mode={}: got: {}",
            progress.name(),
            err.msg()
        );
        assert!(!buf.is_empty(), "mode={}", progress.name());
    }
}

#[test]
fn effective_frame_cap_reports_the_binding_limit_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let server_cap: usize = 512;
        let port = spawn_max_batch_size_upgrade_only_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let sender = build_qwp_ws_sender_from_builder(progress, builder);
        assert_eq!(
            sender.effective_frame_cap().unwrap(),
            (server_cap, true),
            "mode={}",
            progress.name()
        );

        let port = spawn_max_batch_size_upgrade_only_server(None);
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(2048)
            .unwrap();
        let sender = build_qwp_ws_sender_from_builder(progress, builder);
        assert_eq!(
            sender.effective_frame_cap().unwrap(),
            (2048, false),
            "mode={}",
            progress.name()
        );
    }
}

#[test]
fn server_max_batch_size_allows_flush_when_encoded_fits_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let server_cap: usize = 100 * 1024;
        let (port, rx) = spawn_max_batch_size_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut buf = Buffer::qwp_ws_with_max_name_len(127);
        buf.table("t")
            .unwrap()
            .column_i64("v", 42)
            .unwrap()
            .at_now()
            .unwrap();
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        assert!(
            encoded_len < server_cap,
            "mode={}: encoded_len={encoded_len} must be under server_cap={server_cap}",
            progress.name()
        );

        sender.flush(&mut buf).unwrap();
        if progress == ProgressCase::Manual {
            assert!(sender.drive_once().unwrap());
        }
        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());
    }
}

#[test]
fn absent_server_max_batch_size_falls_back_to_configured_max_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let configured_max: usize = 1024;
        let port = spawn_max_batch_size_upgrade_only_server(None);
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(configured_max)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut buf = build_buffer_with_payload_bytes(configured_max + 200);
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        assert!(
            encoded_len > configured_max,
            "mode={}: encoded_len={encoded_len} must exceed configured_max={configured_max}",
            progress.name()
        );

        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        assert!(
            err.msg().contains(&format!(
                "exceeds the per-frame cap of {configured_max} bytes. \
                 The cap is set by max_buf_size."
            )),
            "mode={}: error should reference configured max {configured_max}, got: {}",
            progress.name(),
            err.msg()
        );
    }
}

#[test]
fn configured_max_wins_when_smaller_than_server_cap_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let configured_max: usize = 1024;
        let server_cap: usize = 16 * 1024 * 1024;
        let port = spawn_max_batch_size_upgrade_only_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(configured_max)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut buf = build_buffer_with_payload_bytes(configured_max + 200);
        let encoded_len = qwp_ws_replay_encoded_len(&buf);
        assert!(
            encoded_len > configured_max,
            "mode={}: encoded_len={encoded_len} must exceed configured_max={configured_max}",
            progress.name()
        );
        assert!(
            encoded_len < server_cap,
            "mode={}: encoded_len={encoded_len} must be under server_cap={server_cap}",
            progress.name()
        );

        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        // With a server that told its frame limit, a sender holds
        // `max_buf_size` against the size of the buffer, in either progress
        // mode.
        let refusal = format!(
            "its size is {len} bytes, and max_buf_size is {configured_max} bytes. \
             Set max_buf_size to at least {len}, or flush more often.",
            len = buf.len()
        );
        assert!(
            err.msg().ends_with(&refusal),
            "mode={}: error should reference configured max {configured_max}, got: {}",
            progress.name(),
            err.msg()
        );
    }
}

#[test]
fn server_cap_prevents_message_too_big_by_rejecting_locally_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let server_cap: usize = 2048;
        let (port, _rx) = spawn_max_batch_size_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let mut small_buf = Buffer::qwp_ws_with_max_name_len(127);
        small_buf
            .table("t")
            .unwrap()
            .column_i64("v", 1)
            .unwrap()
            .at_now()
            .unwrap();
        sender.flush(&mut small_buf).unwrap();
        if progress == ProgressCase::Manual {
            assert!(sender.drive_once().unwrap());
        }

        let mut big_buf = build_buffer_with_payload_bytes(server_cap + 500);
        let encoded_len = qwp_ws_replay_encoded_len(&big_buf);
        assert!(
            encoded_len > server_cap,
            "mode={}: encoded_len={encoded_len} must exceed server_cap={server_cap}",
            progress.name()
        );

        let err = sender.flush(&mut big_buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}: must get local BatchTooLarge, not a server error",
            progress.name()
        );
    }
}

#[test]
fn server_cap_at_exact_boundary_allows_flush_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let mut buf = Buffer::qwp_ws_with_max_name_len(127);
        buf.table("t")
            .unwrap()
            .column_i64("v", 42)
            .unwrap()
            .at_now()
            .unwrap();
        let encoded_len = qwp_ws_replay_encoded_len(&buf);

        let server_cap = encoded_len;
        let (port, rx) = spawn_max_batch_size_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        sender.flush(&mut buf).unwrap();
        if progress == ProgressCase::Manual {
            assert!(sender.drive_once().unwrap());
        }
        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(result.received_frames.len(), 1, "mode={}", progress.name());
        assert_eq!(
            result.received_frames[0].len(),
            encoded_len,
            "mode={}",
            progress.name()
        );
    }
}

#[test]
fn server_cap_one_byte_below_encoded_len_rejects_flush_in_all_progress_modes() {
    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let mut buf = Buffer::qwp_ws_with_max_name_len(127);
        buf.table("t")
            .unwrap()
            .column_i64("v", 42)
            .unwrap()
            .at_now()
            .unwrap();
        let encoded_len = qwp_ws_replay_encoded_len(&buf);

        let server_cap = encoded_len - 1;
        let port = spawn_max_batch_size_upgrade_only_server(Some(server_cap));
        let builder = SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
            .max_buf_size(100 * 1024 * 1024)
            .unwrap();
        let mut sender = build_qwp_ws_sender_from_builder(progress, builder);

        let err = sender.flush(&mut buf).unwrap_err();
        assert_eq!(
            err.code(),
            crate::ErrorCode::BatchTooLarge,
            "mode={}",
            progress.name()
        );
        assert!(
            err.msg().ends_with(&one_row_above_frame_cap_refusal(
                &buf,
                server_cap,
                "the server's advertised X-QWP-Max-Batch-Size"
            )),
            "mode={}: error should reference server cap {server_cap}, got: {}",
            progress.name(),
            err.msg()
        );
    }
}

/// Simulated OIDC callback state for the in-callback ACK-wait tests: one
/// "auth" whose callback is either running or not, and a per-thread marker for
/// the thread it runs on. The provider refuses a token while the callback runs,
/// as a real OIDC auth refuses an acquisition that would need its callback to
/// return first.
struct SimulatedAuthCallback {
    active: Arc<AtomicBool>,
}

thread_local! {
    static IN_SIMULATED_AUTH_CALLBACK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

const SIMULATED_CALLBACK_REFUSAL: &str = "simulated auth callback is running; no token";

impl SimulatedAuthCallback {
    fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
        }
    }

    fn provider(&self) -> crate::token_provider::TokenProvider {
        let isolation = crate::TokenProviderIsolation::with_callback_guards(
            {
                let active = Arc::clone(&self.active);
                move || active.load(Ordering::SeqCst)
            },
            || IN_SIMULATED_AUTH_CALLBACK.with(std::cell::Cell::get),
        );
        let active = Arc::clone(&self.active);
        crate::token_provider::TokenProvider::new_with_isolation(
            move || {
                if active.load(Ordering::SeqCst) {
                    Err(crate::Error::new(
                        crate::ErrorCode::AuthError,
                        SIMULATED_CALLBACK_REFUSAL,
                    ))
                } else {
                    Ok::<_, crate::Error>("tok".to_string())
                }
            },
            isolation,
        )
    }

    /// Enter the callback on the calling thread.
    fn enter(&self) {
        self.active.store(true, Ordering::SeqCst);
        IN_SIMULATED_AUTH_CALLBACK.with(|c| c.set(true));
    }

    fn exit(&self) {
        IN_SIMULATED_AUTH_CALLBACK.with(|c| c.set(false));
        self.active.store(false, Ordering::SeqCst);
    }
}

fn one_row_buffer(sender: &crate::ingress::Sender) -> Buffer {
    let mut buf = sender.new_buffer();
    buf.table("trades")
        .unwrap()
        .column_i64("qty", 1)
        .unwrap()
        .at_now()
        .unwrap();
    buf
}

fn fast_reconnect_builder(port: u16) -> SenderBuilder {
    SenderBuilder::new(Protocol::Ws, "127.0.0.1", port)
        .reconnect_initial_backoff(Duration::from_millis(1))
        .unwrap()
        .reconnect_max_backoff(Duration::from_millis(5))
        .unwrap()
        .reconnect_max_duration(Duration::from_secs(10))
        .unwrap()
}

/// Accept connections forever: the first reads one frame and drops it unacked,
/// every later one reads one frame, acks it and parks.
fn spawn_drop_first_then_ack_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in 0.. {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            thread::spawn(move || {
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                if perform_server_upgrade(&mut stream).is_err() || read_frame(&mut stream).is_err()
                {
                    return;
                }
                if conn == 0 {
                    return; // unacked: forces a reconnect
                }
                let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE);
                let mut sink = [0u8; 256];
                while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
            });
        }
    });
    port
}

fn assert_rejected_promptly(result: crate::Result<()>, started: Instant, label: &str) {
    let elapsed = started.elapsed();
    let err = result.expect_err(label);
    assert!(
        err.msg().contains(SIMULATED_CALLBACK_REFUSAL),
        "{label}: expected the provider's refusal, got: {}",
        err.msg()
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "{label}: the wait spun for {elapsed:?} instead of being rejected"
    );
}

#[test]
fn qwp_ws_manual_progress_wait_inside_auth_callback_is_rejected() {
    // A manual-progress sender has no traffic gate, so its reconnect pulls the
    // token on the thread driving progress -- here, an ACK wait made inside
    // the auth's callback. That pull must be recorded as callback-blocked so
    // the wait is rejected; otherwise it spins until its timeout (forever with
    // none) while the callback it runs in waits on it.
    let auth = SimulatedAuthCallback::new();
    let port = spawn_drop_first_then_ack_server();
    let builder = fast_reconnect_builder(port)
        .qwp_ws_token_provider_object(auth.provider())
        .unwrap();
    let mut sender = build_qwp_ws_sender_from_builder(ProgressCase::Manual, builder);
    let mut buf = one_row_buffer(&sender);
    sender.flush_and_get_fsn(&mut buf).unwrap();

    auth.enter();
    let started = Instant::now();
    let result = sender.wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10));
    auth.exit();
    assert_rejected_promptly(result, started, "in-callback manual wait");

    // The rejected wait kept the frame queued; it drains once the callback
    // has returned.
    sender
        .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10))
        .expect("the frame must drain after the callback returns");
}

#[test]
fn qwp_ws_in_callback_wait_rejects_only_the_blocked_sibling() {
    // Two background senders share one provider (as pooled or option-sharing
    // siblings do). B's reconnect fails inside the callback, so B's in-callback
    // wait is rejected; A is connected and needs no token, so A's wait must
    // complete. A's ACK is held back until after A starts waiting, so its wait
    // loop provably consults the blocked state at least once.
    let auth = SimulatedAuthCallback::new();
    let provider = auth.provider();

    let release_a = Arc::new(AtomicBool::new(false));
    let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    thread::spawn({
        let release_a = Arc::clone(&release_a);
        move || {
            let Ok((mut stream, _)) = listener_a.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            if perform_server_upgrade(&mut stream).is_err() || read_frame(&mut stream).is_err() {
                return;
            }
            while !release_a.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            let _ = write_qwp_ok_response(&mut stream, FIRST_WIRE_SEQUENCE);
            let mut sink = [0u8; 256];
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
        }
    });
    let port_b = spawn_drop_first_then_ack_server();

    let mut a = build_qwp_ws_sender_from_builder(
        ProgressCase::Background,
        fast_reconnect_builder(port_a)
            .qwp_ws_token_provider_object(provider.clone())
            .unwrap(),
    );
    let mut b = build_qwp_ws_sender_from_builder(
        ProgressCase::Background,
        fast_reconnect_builder(port_b)
            .qwp_ws_token_provider_object(provider)
            .unwrap(),
    );

    auth.enter();
    let mut buf_b = one_row_buffer(&b);
    b.flush_and_get_fsn(&mut buf_b).unwrap();
    let started = Instant::now();
    let result_b = b.wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10));
    assert_rejected_promptly(result_b, started, "blocked sibling's in-callback wait");

    let mut buf_a = one_row_buffer(&a);
    a.flush_and_get_fsn(&mut buf_a).unwrap();
    let releaser = thread::spawn({
        let release_a = Arc::clone(&release_a);
        move || {
            thread::sleep(Duration::from_millis(200));
            release_a.store(true, Ordering::SeqCst);
        }
    });
    let result_a = a.wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10));
    auth.exit();
    releaser.join().unwrap();
    result_a.expect("a connected sibling's in-callback wait must not be rejected");

    b.wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10))
        .expect("the blocked sibling's frame must drain after the callback returns");
}

// ---------- a flush in frames with durable acknowledgements ----------

/// A server answers only the last frame of a flush in frames, and its
/// durable acknowledgement names the transactions of that answer. So the
/// flush is confirmed once, whole, at that acknowledgement.
#[test]
fn qwp_ws_flush_in_frames_is_durable_at_the_durable_ack_of_its_last_frame() {
    use crate::ingress::AckLevel;
    use crate::tests::qwp_ws_server_model::buffer_of;

    for progress in [ProgressCase::Background, ProgressCase::Manual] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (allow_ack_tx, allow_ack_rx) = mpsc::channel();
        let (frames_tx, frames_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            // The server tells its frame limit and grants durable
            // acknowledgements.
            let request = read_request_until_blank(&mut stream).unwrap();
            let request = String::from_utf8_lossy(&request).to_string();
            assert_eq!(
                parse_header(&request, "X-QWP-Request-Durable-Ack").as_deref(),
                Some("true")
            );
            let accept = compute_accept(&parse_header(&request, "Sec-WebSocket-Key").unwrap());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QWP-Version: 1\r\n\
                 X-QWP-Max-Batch-Size: 1024\r\n\
                 X-QWP-Durable-Ack: enabled\r\n\
                 \r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();

            // Every frame but the last asks the server to hold its rows,
            // and gets no answer.
            let mut frames = 0u64;
            loop {
                let (_, opcode, payload) = read_frame(&mut stream).unwrap();
                assert_eq!(opcode, 0x2);
                assert_eq!(&payload[0..4], b"QWP1");
                frames += 1;
                if payload[5] & 0x01 == 0 {
                    break;
                }
            }
            frames_tx.send(frames).unwrap();
            write_qwp_ok_response_with_table_entries(
                &mut stream,
                FIRST_WIRE_SEQUENCE + frames - 1,
                &[("durable_rows", 10)],
            )
            .unwrap();
            allow_ack_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            write_qwp_durable_ack_response(&mut stream, &[("durable_rows", 10)]).unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });

        let sf_dir = tempfile::TempDir::new().unwrap();
        let conf = format!(
            "ws::addr=127.0.0.1:{port};qwp_ws_progress={};request_durable_ack=on;\
             sf_dir={};sender_id=durable;",
            progress.name(),
            sf_dir.path().display()
        );
        let mut sender = SenderBuilder::from_conf(conf).unwrap().build().unwrap();
        let large = buffer_of("durable_rows", 0..600);
        let last = sender.flush_and_keep_and_get_fsn(&large).unwrap().unwrap();
        assert!(last > 10, "mode={}: {last}", progress.name());

        // The server has taken the flush and answered its last frame, and
        // the flush is not durable yet.
        let deadline = Instant::now() + Duration::from_secs(5);
        let frames = loop {
            if let Ok(frames) = frames_rx.try_recv() {
                break frames;
            }
            assert!(Instant::now() < deadline, "mode={}", progress.name());
            if matches!(progress, ProgressCase::Manual) {
                sender.drive_once().unwrap();
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        };
        assert_eq!(frames, last + 1, "mode={}", progress.name());
        let err = sender
            .wait(AckLevel::Durable, Duration::from_millis(50))
            .expect_err("the durable acknowledgement is held back");
        assert!(
            err.msg().contains("timed out"),
            "mode={}: {}",
            progress.name(),
            err.msg()
        );
        assert_eq!(
            sender.acked_fsn().unwrap(),
            None,
            "mode={}",
            progress.name()
        );

        allow_ack_tx.send(()).unwrap();
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            sender.acked_fsn().unwrap(),
            Some(last),
            "mode={}",
            progress.name()
        );
        sender.close_drain().unwrap();
        done_tx.send(()).unwrap();
        server.join().unwrap();
    }
}

// ---------- sf_durability=periodic: a new segment whatever the network thread does ----------

/// Flushes `rows` `flushes` times. Each must be queued: a sender with a
/// disk queue takes flushes whatever its server does.
fn assert_every_flush_is_queued(
    sender: &mut crate::ingress::Sender,
    rows: &Buffer,
    flushes: usize,
    when: &str,
) {
    for flush in 0..flushes {
        let started = Instant::now();
        if let Err(err) = sender.flush_and_keep(rows) {
            panic!(
                "{when}: flush {flush} of {flushes} failed after {:?}: {err}",
                started.elapsed()
            );
        }
    }
}

fn sfa_files_of(slot: &Path) -> usize {
    std::fs::read_dir(slot)
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "sfa"))
        .count()
}

/// With `sf_durability=periodic` a segment of the disk queue is synced
/// before the next one is taken. The sender does that itself where it
/// appends, so it does not depend on its network thread, which is busy
/// with reconnecting here.
#[test]
fn periodic_sf_sender_takes_new_segments_while_its_server_is_down() {
    use crate::tests::qwp_ws_server_model::{QwpWsModelServer, buffer_of};

    for manual in [false, true] {
        let when = if manual {
            "driven by its caller"
        } else {
            "in the background"
        };
        let server = QwpWsModelServer::start(1024);
        let sf_dir = tempfile::TempDir::new().unwrap();
        let mode = if manual {
            "qwp_ws_progress=manual;"
        } else {
            ""
        };
        // A segment holds three flushes.
        let mut sender = SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:{};{mode}sf_dir={};sender_id=periodic;\
             sf_durability=periodic;sf_max_segment_bytes=1024;sf_max_total_bytes=1048576;\
             sf_append_deadline_millis=2000;\
             reconnect_initial_backoff_millis=10;reconnect_max_backoff_millis=20;",
            server.port,
            sf_dir.path().display()
        ))
        .unwrap()
        .build()
        .unwrap();
        let rows = buffer_of("periodic_rows", 0..10);
        sender.flush_and_keep(&rows).unwrap();
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(10))
            .unwrap();

        server.go_down();
        // Something to send, so that the sender finds its connection gone.
        sender.flush_and_keep(&rows).unwrap();
        assert!(
            wait_until(Duration::from_secs(10), || {
                if manual {
                    let _ = sender.drive_once();
                }
                sender.qwp_ws_totals().unwrap().reconnect_attempts >= 2
            }),
            "{when}: the sender did not try to reconnect"
        );

        assert_every_flush_is_queued(&mut sender, &rows, 30, when);
        let segments = sfa_files_of(&sf_dir.path().join("periodic"));
        assert!(
            segments >= 10,
            "{when}: 32 flushes took {segments} segment files: the test rotated too little"
        );
        drop(sender);
        drop(server);
    }
}

/// With a server that answers, the sender and its network thread both work
/// on the files of the queue: the one syncs a segment and takes the next,
/// the other syncs when its time comes, frees the segments of confirmed
/// frames and makes spare ones.
#[test]
fn periodic_sf_sender_takes_new_segments_while_its_network_thread_tends_the_queue() {
    use crate::tests::qwp_ws_server_model::{QwpWsModelServer, buffer_of};

    const FLUSHES: usize = 90;
    for manual in [false, true] {
        let when = if manual {
            "driven by its caller"
        } else {
            "in the background"
        };
        let server = QwpWsModelServer::start(1024);
        let sf_dir = tempfile::TempDir::new().unwrap();
        let mode = if manual {
            "qwp_ws_progress=manual;"
        } else {
            ""
        };
        // A segment holds three flushes.
        let mut sender = SenderBuilder::from_conf(format!(
            "ws::addr=127.0.0.1:{};{mode}sf_dir={};sender_id=periodic;\
             sf_durability=periodic;sf_sync_interval_millis=1;\
             sf_max_segment_bytes=1024;sf_max_total_bytes=1048576;",
            server.port,
            sf_dir.path().display()
        ))
        .unwrap()
        .build()
        .unwrap();
        let rows = buffer_of("periodic_rows", 0..10);

        assert_every_flush_is_queued(&mut sender, &rows, FLUSHES, when);
        sender
            .wait(crate::ingress::AckLevel::Ok, Duration::from_secs(30))
            .unwrap_or_else(|err| panic!("{when}: {err}"));
        assert_eq!(
            server.model.table("periodic_rows").unwrap().row_count(),
            10 * FLUSHES,
            "{when}"
        );
        sender.close_drain().unwrap();
        server.finish();
    }
}

/// The same while the network thread sits in a write to a server that has
/// stopped reading.
#[test]
fn periodic_sf_sender_takes_new_segments_while_its_server_does_not_read() {
    const FLUSHES: usize = 60;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        upgrade_mock_stream_with_max_batch_size(&mut stream, Some(1024 * 1024));
        // Reads nothing more, and keeps the connection.
        let _ = stopped.recv_timeout(Duration::from_secs(120));
    });

    let sf_dir = tempfile::TempDir::new().unwrap();
    // A segment holds two flushes.
    let mut sender = SenderBuilder::from_conf(format!(
        "ws::addr=127.0.0.1:{port};sf_dir={};sender_id=periodic;sf_durability=periodic;\
         sf_max_segment_bytes=1048576;sf_max_total_bytes=1073741824;\
         sf_append_deadline_millis=2000;",
        sf_dir.path().display()
    ))
    .unwrap()
    .build()
    .unwrap();
    let mut rows = sender.new_buffer();
    rows.table("periodic_rows")
        .unwrap()
        .column_str("v", "x".repeat(400 * 1024))
        .unwrap()
        .at_now()
        .unwrap();

    assert_every_flush_is_queued(&mut sender, &rows, FLUSHES, "server not reading");
    let sent = sender.qwp_ws_totals().unwrap().frames_sent;
    assert!(
        (sent as usize) < FLUSHES,
        "the server read nothing and took all {sent} frames: the network thread was never \
         held in a write, so the test proved nothing"
    );

    let _ = stop.send(());
    server.join().unwrap();
    drop(sender);
}

#[cfg(feature = "_oidc")]
mod closed_provider_sf;

#[cfg(feature = "_oidc")]
mod oidc_foreground;

mod owned_by;

mod token_provider;
