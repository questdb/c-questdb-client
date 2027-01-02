/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2026 QuestDB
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

//! Loopback TCP + `rustls` TLS 1.3 integration tests for managed QWP write
//! failover on `QuestDb` connection pools (`wss::discovery=...`):
//! - Shared discovery hub (`<= 1` active coordinator watch across concurrent
//!   row/store-and-forward writers, direct column writers, readers, and pooled
//!   orphan drainers)
//! - `sender_pool_min = 1` default parity vs explicit `sender_pool_min=0`
//!   read-only pool and discovery write security invariants
//! - Pooled mid-dial supersede and post-`101` commit fencing via
//!   `hub.shared_client()` in-process watch fan-out (`0` QWP bytes on supersede)
//! - Parked writer Raft-fork rejection (`hub.latched_fork()`) and parked direct
//!   writer invalidation (`matches_hub_primary`) on borrow, replacement borrow,
//!   manual `reap_idle()`, and periodic `5 s` auto-reaper tick
//! - Internal `AckLevel::Durable` default for direct-writer drop commits
//!   (`commit_in_flight_on_drop` -> `sync_capped`) and Arrow/Polars flushes
//! - `close_flush_timeout` honored on `timeout == 0` and drained foreground
//!   queues (`sfa_fully_delivered`), fast blocked-dial wakeup, and `<= 1,000 ms`
//!   hub close alongside outliving handles
//! - Saturating `borrow_*_with_retry` budget clamping (`0` -> 1 attempt;
//!   `u64::MAX` / `Duration::MAX` overflow-safe)

#![cfg(all(feature = "sync-sender-qwp-ws", feature = "sync-reader-qwp-ws"))]

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use questdb::egress::{Endpoint, Reader, ServerRole};
use questdb::ingress::column_sender::Chunk;
use questdb::ingress::{AckLevel, Buffer, ConnectionEvent, ConnectionEventKind, SenderBuilder};
use questdb::{ErrorCode, QuestDb};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use tempfile::TempDir;

const AUTH_A: &str = "11111111-1111-4111-8111-111111111111";
const AUTH_FORK: &str = "99999999-9999-4999-8999-999999999999";
const DB_ID: &str = "33333333-3333-4333-8333-333333333333";
const STORAGE_NS: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const INTENT_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

const QWP_STATUS_OK: u8 = 0x00;
const QWP_STATUS_DURABLE_ACK: u8 = 0x02;
const QWP_STATUS_LOCAL_DURABLE_ACK: u8 = 0x0E;

const QWP_PROTOCOL_VERSION: u8 = 1;
const QWP_HEADER_LEN: usize = 12;
const QWP_MSG_QUERY_REQUEST: u8 = 0x10;
const QWP_MSG_RESULT_END: u8 = 0x12;
const QWP_MSG_SERVER_INFO: u8 = 0x18;

fn node_uuid(id: u32) -> String {
    format!("00000000-0000-4000-8000-{id:012x}")
}

fn tls_fixture_path(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("tls_certs");
    p.push(name);
    p
}

fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "aws-lc-crypto")]
    {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }
    #[cfg(all(not(feature = "aws-lc-crypto"), feature = "ring-crypto"))]
    #[allow(deprecated)]
    {
        Arc::new(rustls::crypto::ring::default_provider())
    }
}

fn load_server_tls13_config() -> Arc<rustls::ServerConfig> {
    let cert_bytes = fs::read(tls_fixture_path("server.crt")).expect("read server.crt");
    let key_bytes = fs::read(tls_fixture_path("server.key")).expect("read server.key");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("parse server.crt");
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse server.key");
    let cfg = rustls::ServerConfig::builder_with_provider(test_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert/key");
    Arc::new(cfg)
}

fn bind_loopback_listener(backlog: i32) -> TcpListener {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .expect("create loopback socket");
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("parse loopback addr");
    sock.bind(&addr.into()).expect("bind loopback");
    sock.listen(backlog).expect("listen loopback");
    let listener: TcpListener = sock.into();
    listener
        .set_nonblocking(false)
        .expect("blocking accept listener");
    listener
}

/// Binds matching IPv4 (`127.0.0.1:<port>`) and IPv6 (`[::1]:<port>`) loopback
/// listeners on the same ephemeral port so `localhost:<port>` dials never stall
/// 1–2 s on `[::1]` SYN retries on Windows. Retries on both `AddrInUse` and
/// `PermissionDenied` (`WSAEACCES` on Windows) without setting `SO_REUSEADDR`.
fn bind_dual_loopback_listeners(backlog: i32) -> (TcpListener, Option<TcpListener>) {
    for _ in 0..32 {
        let v4_sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .expect("create ipv4 loopback socket");
        let v4_addr: SocketAddr = "127.0.0.1:0".parse().expect("parse ipv4 loopback addr");
        if v4_sock.bind(&v4_addr.into()).is_err() {
            continue;
        }
        if v4_sock.listen(backlog).is_err() {
            continue;
        }
        let v4: TcpListener = v4_sock.into();
        v4.set_nonblocking(false).expect("blocking ipv4 listener");
        let port = v4.local_addr().expect("ipv4 local_addr").port();

        let v6_sock = match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => s,
            Err(_) => return (v4, None),
        };
        let _ = v6_sock.set_only_v6(true);
        let v6_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
        match v6_sock.bind(&v6_addr.into()) {
            Ok(()) => {
                if v6_sock.listen(backlog).is_ok() {
                    let v6: TcpListener = v6_sock.into();
                    v6.set_nonblocking(false).expect("blocking ipv6 listener");
                    return (v4, Some(v6));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
            {
                continue;
            }
            Err(_) => return (v4, None),
        }
    }
    (bind_loopback_listener(backlog), None)
}

fn accept_retry_eintr(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept() {
            Ok(pair) => return Ok(pair),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn disc_conf(coord_port: u16, extra: &str) -> String {
    let ca = tls_fixture_path("server_rootCA.pem");
    format!(
        "wss::discovery=localhost:{coord_port};tls_roots={};{extra}",
        ca.display()
    )
}

// ---------------------------------------------------------------------------
// Synchronization helpers
// ---------------------------------------------------------------------------

struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn open(&self) {
        let mut guard = self.open.lock().unwrap_or_else(|p| p.into_inner());
        *guard = true;
        self.cv.notify_all();
    }

    fn wait(&self, timeout: Duration, stop: &AtomicBool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.open.lock().unwrap_or_else(|p| p.into_inner());
        while !*guard && !stop.load(Ordering::Acquire) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|p| p.into_inner());
            guard = next;
        }
        *guard
    }
}

fn notify_all(cv_pair: &(Mutex<()>, Condvar)) {
    let (lock, cv) = cv_pair;
    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
    cv.notify_all();
}

fn wait_atomic_at_least(
    counter: &AtomicUsize,
    cv_pair: &(Mutex<()>, Condvar),
    target: usize,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    let (lock, cv) = cv_pair;
    let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
    while counter.load(Ordering::Acquire) < target {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        let (next, _) = cv
            .wait_timeout(guard, rem)
            .unwrap_or_else(|p| p.into_inner());
        guard = next;
    }
    true
}

fn wait_atomic_eq(
    counter: &AtomicUsize,
    cv_pair: &(Mutex<()>, Condvar),
    target: usize,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    let (lock, cv) = cv_pair;
    let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
    while counter.load(Ordering::Acquire) != target {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        let (next, _) = cv
            .wait_timeout(guard, rem)
            .unwrap_or_else(|p| p.into_inner());
        guard = next;
    }
    true
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

// ---------------------------------------------------------------------------
// Minimal TLS 1.3 / HTTP / RFC 6455 helpers with EINTR retry
// ---------------------------------------------------------------------------

struct ServerTlsStream {
    conn: rustls::ServerConnection,
    tcp: TcpStream,
}

impl ServerTlsStream {
    fn accept(mut tcp: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let _ = tcp.set_nodelay(true);
        let mut conn = rustls::ServerConnection::new(Arc::clone(cfg))
            .map_err(|e| io::Error::other(format!("ServerConnection::new failed: {e}")))?;
        while conn.is_handshaking() {
            match conn.complete_io(&mut tcp) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(Self { conn, tcp })
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_write_timeout(timeout)
    }

    fn drain_writes(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.tcp) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed flushing server TLS writes",
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.tcp.flush()
    }

    fn graceful_shutdown(&mut self) {
        self.conn.send_close_notify();
        let _ = self.drain_writes();
        let _ = self.tcp.shutdown(std::net::Shutdown::Write);
        let _ = self.tcp.set_read_timeout(Some(Duration::from_millis(200)));
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut drain = [0u8; 256];
        while Instant::now() < deadline {
            match self.tcp.read(&mut drain) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}

impl Read for ServerTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match rustls::Stream::new(&mut self.conn, &mut self.tcp).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                res => return res,
            }
        }
    }
}

impl Write for ServerTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match rustls::Stream::new(&mut self.conn, &mut self.tcp).write(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                res => return res,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain_writes()
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before HTTP request end",
            ));
        }
        buf.push(byte[0]);
        if buf.len() > 32 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request exceeded test limit",
            ));
        }
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP request"))
}

fn extract_http_header_ci<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    req.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn send_ws_101<W: Write>(
    stream: &mut W,
    ws_key: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let accept = tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n"
    );
    for &(name, value) in extra_headers {
        resp.push_str(name);
        resp.push_str(": ");
        resp.push_str(value);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

/// Buffered RFC 6455 client frame reader that preserves partial frame bytes
/// across `WouldBlock`/`TimedOut` read timeouts instead of discarding headers.
struct WsFrameReader {
    buf: Vec<u8>,
}

impl WsFrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn try_parse_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        if self.buf.len() < 2 {
            return None;
        }
        let opcode = self.buf[0] & 0x0F;
        let masked = (self.buf[1] & 0x80) != 0;
        let len_code = self.buf[1] & 0x7F;
        let mut pos = 2usize;
        let payload_len = match len_code {
            0..=125 => len_code as usize,
            126 => {
                if self.buf.len() < pos + 2 {
                    return None;
                }
                let n = u16::from_be_bytes([self.buf[pos], self.buf[pos + 1]]) as usize;
                pos += 2;
                n
            }
            127 => {
                if self.buf.len() < pos + 8 {
                    return None;
                }
                let mut ext = [0u8; 8];
                ext.copy_from_slice(&self.buf[pos..pos + 8]);
                pos += 8;
                u64::from_be_bytes(ext) as usize
            }
            _ => unreachable!(),
        };
        let mask_key = if masked {
            if self.buf.len() < pos + 4 {
                return None;
            }
            let m = [
                self.buf[pos],
                self.buf[pos + 1],
                self.buf[pos + 2],
                self.buf[pos + 3],
            ];
            pos += 4;
            Some(m)
        } else {
            None
        };
        if self.buf.len() < pos + payload_len {
            return None;
        }
        let mut payload = self.buf[pos..pos + payload_len].to_vec();
        self.buf.drain(..pos + payload_len);
        if let Some(mask) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Some((opcode, payload))
    }

    fn read_frame<R: Read>(&mut self, stream: &mut R) -> io::Result<(u8, Vec<u8>)> {
        loop {
            if let Some(frame) = self.try_parse_frame() {
                return Ok(frame);
            }
            let mut tmp = [0u8; 1024];
            match stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF while reading WS frame",
                    ));
                }
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn poll_frame<R: Read>(&mut self, stream: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
        loop {
            if let Some(frame) = self.try_parse_frame() {
                return Ok(Some(frame));
            }
            let mut tmp = [0u8; 1024];
            match stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF while reading WS frame",
                    ));
                }
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn write_server_ws_frame<W: Write>(stream: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    stream.write_all(&out)?;
    stream.flush()
}

fn qwp_ok_payload(sequence: u64, tables: &[(&str, i64)]) -> Vec<u8> {
    let mut payload = vec![QWP_STATUS_OK];
    payload.extend_from_slice(&sequence.to_le_bytes());
    payload.extend_from_slice(&(tables.len() as u16).to_le_bytes());
    for (name, seq_txn) in tables {
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&seq_txn.to_le_bytes());
    }
    payload
}

fn qwp_durable_ack_payload(status: u8, tables: &[(&str, i64)]) -> Vec<u8> {
    let mut payload = vec![status];
    payload.extend_from_slice(&(tables.len() as u16).to_le_bytes());
    for (name, seq_txn) in tables {
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&seq_txn.to_le_bytes());
    }
    payload
}

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(r#""{key}":"#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

// ---------------------------------------------------------------------------
// Mock Coordinator Server (`WSS /v1/discovery`, `mc/1`) for Mixed Read/Write
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PrimarySpec {
    node_id: String,
    port: u16,
    epoch: u64,
    generation: u64,
    endpoint_revision: u64,
}

impl PrimarySpec {
    fn new(id: u32, port: u16) -> Self {
        Self {
            node_id: node_uuid(id),
            port,
            epoch: 1,
            generation: 1,
            endpoint_revision: 1,
        }
    }

    fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }
}

#[derive(Clone, Debug)]
struct QueryServerSpec {
    node_id: String,
    role: ServerRole,
    port: u16,
    read_ready: bool,
}

impl QueryServerSpec {
    fn replica(id: u32, port: u16) -> Self {
        Self {
            node_id: node_uuid(id),
            role: ServerRole::Replica,
            port,
            read_ready: true,
        }
    }
}

#[derive(Clone, Debug)]
enum CoordProjection {
    Active(PrimarySpec),
    NoActive {
        database_id: Option<String>,
        reason: String,
    },
    #[cfg(feature = "ffi-support")]
    BindingRefused {
        database_id: Option<String>,
        reason: String,
    },
}

#[derive(Clone, Debug)]
enum CoordWatchEvent {
    Topology {
        prev_index: u64,
        prev_db_id: Option<String>,
        next_index: u64,
        projection: CoordProjection,
        servers: Vec<QueryServerSpec>,
    },
    RaftFork {
        prev_index: u64,
        prev_db_id: Option<String>,
        next_index: u64,
        projection: CoordProjection,
        servers: Vec<QueryServerSpec>,
    },
}

fn binding_canonical_json(authority_id: &str, p: &PrimarySpec) -> String {
    format!(
        r#"{{"active_intent":{{"intent_digest":"{INTENT_DIGEST}","operation_id":"op-1"}},"database_id":"{DB_ID}","endpoint_revision":"{}","epoch":"{}","grant":{{"operation_id":"op-1","order":"1","owner":{{"generation":"{}","node_id":"{}"}}}},"qwp_origin":"wss://127.0.0.1:{}/","scope":{{"authority_id":"{authority_id}","cluster":"prod","storage_namespace":"{STORAGE_NS}"}},"tls_identity":"localhost"}}"#,
        p.endpoint_revision, p.epoch, p.generation, p.node_id, p.port,
    )
}

fn cursor_json_opt(authority_id: &str, db_id: Option<&str>, index: u64) -> String {
    let db = match db_id {
        Some(id) => format!(r#""{id}""#),
        None => "null".to_string(),
    };
    format!(
        r#"{{"authority_id":"{authority_id}","database_id":{db},"index":"{index}","leader_id":"1","term":"1"}}"#
    )
}

fn projection_db_id(proj: &CoordProjection) -> Option<&str> {
    match proj {
        CoordProjection::Active(_) => Some(DB_ID),
        CoordProjection::NoActive { database_id, .. } => database_id.as_deref(),
        #[cfg(feature = "ffi-support")]
        CoordProjection::BindingRefused { database_id, .. } => database_id.as_deref(),
    }
}

fn servers_json(primary: Option<&PrimarySpec>, replicas: &[QueryServerSpec]) -> String {
    let mut out = String::from("[");
    let mut first = true;
    if let Some(p) = primary {
        out.push_str(&format!(
            r#"{{"endpoint_revision":"{}","generation":"{}","node_id":"{}","qwp_origin":"wss://127.0.0.1:{}/","read_ready":false,"role":"primary","tls_identity":"localhost","zone":null}}"#,
            p.endpoint_revision, p.generation, p.node_id, p.port,
        ));
        first = false;
    }
    for s in replicas {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&format!(
            r#"{{"endpoint_revision":"1","generation":"1","node_id":"{}","qwp_origin":"wss://127.0.0.1:{}/","read_ready":{},"role":"{}","tls_identity":"localhost","zone":null}}"#,
            s.node_id,
            s.port,
            s.read_ready,
            s.role.as_str().to_ascii_lowercase(),
        ));
    }
    out.push(']');
    out
}

fn projection_json(
    authority_id: &str,
    proj: &CoordProjection,
    servers: &[QueryServerSpec],
) -> String {
    match proj {
        CoordProjection::Active(p) => {
            let binding = binding_canonical_json(authority_id, p);
            let srvs = servers_json(Some(p), servers);
            format!(r#"{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":{srvs}}}"#)
        }
        CoordProjection::NoActive { reason, .. } => {
            let srvs = servers_json(None, servers);
            format!(
                r#"{{"primary":{{"outcome":"no_active","reason":"{reason}"}},"servers":{srvs}}}"#
            )
        }
        #[cfg(feature = "ffi-support")]
        CoordProjection::BindingRefused { reason, .. } => {
            let srvs = servers_json(None, servers);
            format!(
                r#"{{"primary":{{"outcome":"binding_refused","reason":"{reason}"}},"servers":{srvs}}}"#
            )
        }
    }
}

fn lookup_reply_json(
    request_id: &str,
    index: u64,
    projection: &CoordProjection,
    servers: &[QueryServerSpec],
) -> String {
    let cur = cursor_json_opt(AUTH_A, projection_db_id(projection), index);
    let proj = projection_json(AUTH_A, projection, servers);
    format!(
        r#"{{"cursor":{cur},"format":"mc/1","outcome":"ok","projection":{proj},"reason":"none","request_id":"{request_id}"}}"#
    )
}

fn watch_snapshot_json(
    request_id: &str,
    index: u64,
    projection: &CoordProjection,
    servers: &[QueryServerSpec],
) -> String {
    let cur = cursor_json_opt(AUTH_A, projection_db_id(projection), index);
    let proj = projection_json(AUTH_A, projection, servers);
    format!(
        r#"{{"cursor":{cur},"format":"mc/1","kind":"snapshot","projection":{proj},"request_id":"{request_id}"}}"#
    )
}

fn watch_event_json(ev: &CoordWatchEvent) -> String {
    match ev {
        CoordWatchEvent::Topology {
            prev_index,
            prev_db_id,
            next_index,
            projection,
            servers,
        } => {
            let prev = cursor_json_opt(AUTH_A, prev_db_id.as_deref(), *prev_index);
            let next = cursor_json_opt(AUTH_A, projection_db_id(projection), *next_index);
            let proj = projection_json(AUTH_A, projection, servers);
            format!(
                r#"{{"cursor":{next},"kind":"event","payload":{proj},"previous_cursor":{prev},"stream_id":"stream-1"}}"#
            )
        }
        CoordWatchEvent::RaftFork {
            prev_index,
            prev_db_id,
            next_index,
            projection,
            servers,
        } => {
            let prev = cursor_json_opt(AUTH_A, prev_db_id.as_deref(), *prev_index);
            let next = cursor_json_opt(AUTH_FORK, projection_db_id(projection), *next_index);
            let proj = projection_json(AUTH_FORK, projection, servers);
            format!(
                r#"{{"cursor":{next},"kind":"event","payload":{proj},"previous_cursor":{prev},"stream_id":"stream-1"}}"#
            )
        }
    }
}

struct PoolCoordState {
    index: u64,
    projection: CoordProjection,
    servers: Vec<QueryServerSpec>,
    events: Vec<CoordWatchEvent>,
}

struct MockPoolCoordServer {
    addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    state: Arc<(Mutex<PoolCoordState>, Condvar)>,
    lookup_count: Arc<AtomicUsize>,
    lookup_replied_count: Arc<AtomicUsize>,
    watch_attach_count: Arc<AtomicUsize>,
    active_watches: Arc<AtomicUsize>,
    max_active_watches: Arc<AtomicUsize>,
    #[cfg_attr(not(feature = "ffi-support"), allow(dead_code))]
    events_flushed: Arc<AtomicUsize>,
    notify_cv: Arc<(Mutex<()>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    accept_v6_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockPoolCoordServer {
    fn start(
        initial_index: u64,
        initial_projection: CoordProjection,
        initial_servers: Vec<QueryServerSpec>,
    ) -> Self {
        let (listener, v6_listener) = bind_dual_loopback_listeners(1024);
        let addr = listener.local_addr().expect("coord local_addr");
        let v6_addr = v6_listener
            .as_ref()
            .map(|l| l.local_addr().expect("coord v6 local_addr"));
        let tls_cfg = load_server_tls13_config();
        let state = Arc::new((
            Mutex::new(PoolCoordState {
                index: initial_index,
                projection: initial_projection,
                servers: initial_servers,
                events: Vec::new(),
            }),
            Condvar::new(),
        ));
        let lookup_count = Arc::new(AtomicUsize::new(0));
        let lookup_replied_count = Arc::new(AtomicUsize::new(0));
        let watch_attach_count = Arc::new(AtomicUsize::new(0));
        let active_watches = Arc::new(AtomicUsize::new(0));
        let max_active_watches = Arc::new(AtomicUsize::new(0));
        let events_flushed = Arc::new(AtomicUsize::new(0));
        let notify_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let spawn_accept_loop = |l: TcpListener| {
            let tls_a = Arc::clone(&tls_cfg);
            let state_a = Arc::clone(&state);
            let lookup_a = Arc::clone(&lookup_count);
            let lookup_replied_a = Arc::clone(&lookup_replied_count);
            let watch_attach_a = Arc::clone(&watch_attach_count);
            let active_w_a = Arc::clone(&active_watches);
            let max_w_a = Arc::clone(&max_active_watches);
            let events_flushed_a = Arc::clone(&events_flushed);
            let notify_cv_a = Arc::clone(&notify_cv);
            let stop_a = Arc::clone(&stop);
            let workers_a = Arc::clone(&worker_handles);

            thread::spawn(move || {
                while let Ok((tcp, _)) = accept_retry_eintr(&l) {
                    if stop_a.load(Ordering::Acquire) {
                        break;
                    }
                    let tls = Arc::clone(&tls_a);
                    let st = Arc::clone(&state_a);
                    let lk = Arc::clone(&lookup_a);
                    let lkr = Arc::clone(&lookup_replied_a);
                    let wa = Arc::clone(&watch_attach_a);
                    let aw = Arc::clone(&active_w_a);
                    let mw = Arc::clone(&max_w_a);
                    let ef = Arc::clone(&events_flushed_a);
                    let ncv = Arc::clone(&notify_cv_a);
                    let stp = Arc::clone(&stop_a);
                    let join = thread::spawn(move || {
                        handle_coord_conn(
                            tcp, &tls, &st, &lk, &lkr, &wa, &aw, &mw, &ef, &ncv, &stp,
                        );
                    });
                    workers_a
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(join);
                }
            })
        };

        let accept_handle = Some(spawn_accept_loop(listener));
        let accept_v6_handle = v6_listener.map(spawn_accept_loop);

        Self {
            addr,
            v6_addr,
            state,
            lookup_count,
            lookup_replied_count,
            watch_attach_count,
            active_watches,
            max_active_watches,
            events_flushed,
            notify_cv,
            stop,
            accept_handle,
            accept_v6_handle,
            worker_handles,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn lookup_count(&self) -> usize {
        self.lookup_count.load(Ordering::Acquire)
    }

    fn watch_attach_count(&self) -> usize {
        self.watch_attach_count.load(Ordering::Acquire)
    }

    fn max_active_watches(&self) -> usize {
        self.max_active_watches.load(Ordering::Acquire)
    }

    fn push_watch_event(&self, projection: CoordProjection, servers: Vec<QueryServerSpec>) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev_index = st.index;
        let prev_db_id = projection_db_id(&st.projection).map(str::to_string);
        st.index += 1;
        let next_index = st.index;
        st.projection = projection.clone();
        st.servers = servers.clone();
        st.events.push(CoordWatchEvent::Topology {
            prev_index,
            prev_db_id,
            next_index,
            projection,
            servers,
        });
        cv.notify_all();
    }

    fn push_raft_fork(&self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev_index = st.index;
        let prev_db_id = projection_db_id(&st.projection).map(str::to_string);
        st.index += 1;
        let next_index = st.index;
        let projection = st.projection.clone();
        let servers = st.servers.clone();
        st.events.push(CoordWatchEvent::RaftFork {
            prev_index,
            prev_db_id,
            next_index,
            projection,
            servers,
        });
        cv.notify_all();
    }

    fn wait_for_watches(&self, min_watches: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(
            &self.watch_attach_count,
            &self.notify_cv,
            min_watches,
            timeout,
        )
    }

    fn wait_for_active_watches(&self, expected: usize, timeout: Duration) -> bool {
        wait_atomic_eq(&self.active_watches, &self.notify_cv, expected, timeout)
    }

    #[cfg_attr(not(feature = "ffi-support"), allow(dead_code))]
    fn wait_for_lookups_replied(&self, min_lookups: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(
            &self.lookup_replied_count,
            &self.notify_cv,
            min_lookups,
            timeout,
        )
    }

    #[cfg_attr(not(feature = "ffi-support"), allow(dead_code))]
    fn wait_for_events_flushed(&self, min_events: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.events_flushed, &self.notify_cv, min_events, timeout)
    }
}

impl Drop for MockPoolCoordServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let (lock, cv) = &*self.state;
            let _st = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
        let _ = TcpStream::connect(self.addr);
        if let Some(v6_addr) = self.v6_addr {
            let _ = TcpStream::connect(v6_addr);
        }
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_v6_handle.take() {
            let _ = h.join();
        }
        let workers = std::mem::take(
            &mut *self
                .worker_handles
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        for w in workers {
            let _ = w.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_coord_conn(
    tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    state: &Arc<(Mutex<PoolCoordState>, Condvar)>,
    lookup_count: &Arc<AtomicUsize>,
    lookup_replied_count: &Arc<AtomicUsize>,
    watch_attach_count: &Arc<AtomicUsize>,
    active_watches: &Arc<AtomicUsize>,
    max_active_watches: &Arc<AtomicUsize>,
    events_flushed: &Arc<AtomicUsize>,
    notify_cv: &Arc<(Mutex<()>, Condvar)>,
    stop: &Arc<AtomicBool>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut stream) = ServerTlsStream::accept(tcp, tls_cfg) else {
        return;
    };
    let Ok(req) = read_http_request(&mut stream) else {
        return;
    };
    let Some(ws_key) = extract_http_header_ci(&req, "sec-websocket-key") else {
        return;
    };
    if send_ws_101(&mut stream, ws_key, &[("X-QuestDB-Authority", AUTH_A)]).is_err() {
        return;
    }
    let mut ws_reader = WsFrameReader::new();
    let Ok((opcode, payload)) = ws_reader.read_frame(&mut stream) else {
        return;
    };
    if opcode != 0x1 {
        return;
    }
    let Ok(text) = std::str::from_utf8(&payload) else {
        return;
    };
    let Some(request_id) = extract_json_string_field(text, "request_id") else {
        return;
    };
    let is_watch = text.contains("\"resume_after\":");

    if !is_watch {
        lookup_count.fetch_add(1, Ordering::AcqRel);
        notify_all(notify_cv);
        let (index, projection, servers) = {
            let (lock, _) = &**state;
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            (st.index, st.projection.clone(), st.servers.clone())
        };
        let body = lookup_reply_json(request_id, index, &projection, &servers);
        let _ = write_server_ws_frame(&mut stream, 0x1, body.as_bytes());
        stream.graceful_shutdown();
        lookup_replied_count.fetch_add(1, Ordering::AcqRel);
        notify_all(notify_cv);
        return;
    }

    struct ActiveWatchGuard<'a> {
        active: &'a AtomicUsize,
        notify_cv: &'a (Mutex<()>, Condvar),
    }
    impl Drop for ActiveWatchGuard<'_> {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::AcqRel);
            notify_all(self.notify_cv);
        }
    }

    let (index, projection, servers, mut event_cursor) = {
        let (lock, _) = &**state;
        let st = lock.lock().unwrap_or_else(|p| p.into_inner());
        (
            st.index,
            st.projection.clone(),
            st.servers.clone(),
            st.events.len(),
        )
    };
    let snap = watch_snapshot_json(request_id, index, &projection, &servers);
    watch_attach_count.fetch_add(1, Ordering::AcqRel);
    let now_active = active_watches.fetch_add(1, Ordering::AcqRel) + 1;
    max_active_watches.fetch_max(now_active, Ordering::AcqRel);
    let _guard = ActiveWatchGuard {
        active: active_watches,
        notify_cv,
    };
    if write_server_ws_frame(&mut stream, 0x1, snap.as_bytes()).is_err() {
        return;
    }
    notify_all(notify_cv);

    let _ = stream.set_read_timeout(Some(Duration::from_millis(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    while !stop.load(Ordering::Acquire) {
        let pending = {
            let (lock, _) = &**state;
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if event_cursor < st.events.len() {
                let ev = st.events[event_cursor].clone();
                event_cursor += 1;
                Some(ev)
            } else {
                None
            }
        };

        if let Some(ev) = pending {
            let frame = watch_event_json(&ev);
            if write_server_ws_frame(&mut stream, 0x1, frame.as_bytes()).is_err() {
                return;
            }
            events_flushed.fetch_add(1, Ordering::AcqRel);
            notify_all(notify_cv);
            continue;
        }

        match ws_reader.poll_frame(&mut stream) {
            Ok(Some((0x8, _))) => {
                let _ = write_server_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes());
                stream.graceful_shutdown();
                return;
            }
            Ok(Some((0x9, payload))) => {
                let _ = write_server_ws_frame(&mut stream, 0xA, &payload);
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => return,
        }
    }
}

// ---------------------------------------------------------------------------
// Mock QuestDB Managed Write Server (`WSS /api/v4/write`, Seam 2)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum WriteConnBehavior {
    AcceptAndAck {
        send_ok: bool,
        send_local_durable: bool,
        send_durable: bool,
        durable_gate: Option<Arc<Gate>>,
    },
    StallBeforeTls {
        hold: Duration,
        accepted_gate: Arc<Gate>,
        closed_at: Arc<Mutex<Option<Instant>>>,
    },
    GateBefore101ThenAccept {
        gate: Arc<Gate>,
        upgrade_received_gate: Arc<Gate>,
        sent_101: Arc<AtomicBool>,
        post_101_bytes: Arc<AtomicUsize>,
    },
}

impl WriteConnBehavior {
    fn collect_gates(&self, out: &mut Vec<Arc<Gate>>) {
        match self {
            Self::AcceptAndAck {
                durable_gate: Some(g),
                ..
            } => out.push(Arc::clone(g)),
            Self::StallBeforeTls { accepted_gate, .. } => out.push(Arc::clone(accepted_gate)),
            Self::GateBefore101ThenAccept {
                gate,
                upgrade_received_gate,
                ..
            } => {
                out.push(Arc::clone(gate));
                out.push(Arc::clone(upgrade_received_gate));
            }
            _ => {}
        }
    }
}

impl Default for WriteConnBehavior {
    fn default() -> Self {
        Self::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_gate: None,
        }
    }
}

struct WriteServerState {
    default_behavior: WriteConnBehavior,
    script: VecDeque<WriteConnBehavior>,
    active_gates: Vec<Arc<Gate>>,
}

struct MockQwpWriteServer {
    addr: SocketAddr,
    state: Arc<Mutex<WriteServerState>>,
    connection_count: Arc<AtomicUsize>,
    disconnect_count: Arc<AtomicUsize>,
    frames_received: Arc<AtomicUsize>,
    durable_acks_sent: Arc<AtomicUsize>,
    client_pongs_received: Arc<AtomicUsize>,
    notify_cv: Arc<(Mutex<()>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockQwpWriteServer {
    fn start(default_behavior: WriteConnBehavior) -> Self {
        let listener = bind_loopback_listener(1024);
        let addr = listener.local_addr().expect("write local_addr");
        let tls_cfg = load_server_tls13_config();
        let mut active_gates = Vec::new();
        default_behavior.collect_gates(&mut active_gates);
        let state = Arc::new(Mutex::new(WriteServerState {
            default_behavior,
            script: VecDeque::new(),
            active_gates,
        }));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let disconnect_count = Arc::new(AtomicUsize::new(0));
        let frames_received = Arc::new(AtomicUsize::new(0));
        let durable_acks_sent = Arc::new(AtomicUsize::new(0));
        let client_pongs_received = Arc::new(AtomicUsize::new(0));
        let notify_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let state_a = Arc::clone(&state);
        let conn_a = Arc::clone(&connection_count);
        let disc_a = Arc::clone(&disconnect_count);
        let frames_a = Arc::clone(&frames_received);
        let dacks_a = Arc::clone(&durable_acks_sent);
        let pongs_a = Arc::clone(&client_pongs_received);
        let ncv_a = Arc::clone(&notify_cv);
        let stop_a = Arc::clone(&stop);
        let workers_a = Arc::clone(&worker_handles);

        let accept_handle = thread::spawn(move || {
            while let Ok((tcp, _)) = accept_retry_eintr(&listener) {
                if stop_a.load(Ordering::Acquire) {
                    break;
                }
                let behavior = {
                    let mut st = state_a.lock().unwrap_or_else(|p| p.into_inner());
                    st.script
                        .pop_front()
                        .unwrap_or_else(|| st.default_behavior.clone())
                };
                conn_a.fetch_add(1, Ordering::AcqRel);
                notify_all(&ncv_a);
                let tls = Arc::clone(&tls_cfg);
                let disc = Arc::clone(&disc_a);
                let frames = Arc::clone(&frames_a);
                let dacks = Arc::clone(&dacks_a);
                let pongs = Arc::clone(&pongs_a);
                let ncv = Arc::clone(&ncv_a);
                let stp = Arc::clone(&stop_a);
                let join = thread::spawn(move || {
                    handle_write_conn(
                        tcp, &tls, behavior, &disc, &frames, &dacks, &pongs, &ncv, &stp,
                    );
                });
                workers_a
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(join);
            }
        });

        Self {
            addr,
            state,
            connection_count,
            disconnect_count,
            frames_received,
            durable_acks_sent,
            client_pongs_received,
            notify_cv,
            stop,
            accept_handle: Some(accept_handle),
            worker_handles,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn push_behavior(&self, behavior: WriteConnBehavior) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        behavior.collect_gates(&mut st.active_gates);
        st.script.push_back(behavior);
    }

    fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::Acquire)
    }

    fn disconnect_count(&self) -> usize {
        self.disconnect_count.load(Ordering::Acquire)
    }

    fn frames_received(&self) -> usize {
        self.frames_received.load(Ordering::Acquire)
    }

    fn durable_acks_sent(&self) -> usize {
        self.durable_acks_sent.load(Ordering::Acquire)
    }

    fn wait_for_connections(&self, min_conns: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.connection_count, &self.notify_cv, min_conns, timeout)
    }

    fn wait_for_frames(&self, min_frames: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.frames_received, &self.notify_cv, min_frames, timeout)
    }

    fn wait_for_client_pongs(&self, min_pongs: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(
            &self.client_pongs_received,
            &self.notify_cv,
            min_pongs,
            timeout,
        )
    }
}

impl Drop for MockQwpWriteServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            for g in st.active_gates.drain(..) {
                g.open();
            }
        }
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        let workers = std::mem::take(
            &mut *self
                .worker_handles
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        for w in workers {
            let _ = w.join();
        }
    }
}

struct Post101BytesGuard<'a> {
    counter: &'a AtomicUsize,
    recorded: bool,
}

impl Drop for Post101BytesGuard<'_> {
    fn drop(&mut self) {
        if !self.recorded {
            let _ =
                self.counter
                    .compare_exchange(usize::MAX, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

fn count_post_101_bytes(stream: &mut ServerTlsStream, counter: &AtomicUsize, stop: &AtomicBool) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut total = 0usize;
    let mut buf = [0u8; 256];
    while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                break;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    counter.store(total, Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
fn handle_write_conn(
    mut tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    behavior: WriteConnBehavior,
    disconnect_count: &Arc<AtomicUsize>,
    frames_received: &Arc<AtomicUsize>,
    durable_acks_sent: &Arc<AtomicUsize>,
    client_pongs_received: &Arc<AtomicUsize>,
    notify_cv: &Arc<(Mutex<()>, Condvar)>,
    stop: &Arc<AtomicBool>,
) {
    struct DiscGuard<'a> {
        disc: &'a AtomicUsize,
        notify_cv: &'a (Mutex<()>, Condvar),
    }
    impl Drop for DiscGuard<'_> {
        fn drop(&mut self) {
            self.disc.fetch_add(1, Ordering::AcqRel);
            notify_all(self.notify_cv);
        }
    }
    let _disc = DiscGuard {
        disc: disconnect_count,
        notify_cv,
    };

    if let WriteConnBehavior::StallBeforeTls {
        hold,
        accepted_gate,
        closed_at,
    } = behavior
    {
        accepted_gate.open();
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(25)));
        let deadline = Instant::now() + hold;
        let mut buf = [0u8; 64];
        while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
            match tcp.read(&mut buf) {
                Ok(0) => {
                    *closed_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                    return;
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    *closed_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                    return;
                }
            }
        }
        return;
    }

    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut stream) = ServerTlsStream::accept(tcp, tls_cfg) else {
        return;
    };
    let Ok(req) = read_http_request(&mut stream) else {
        return;
    };
    let Some(ws_key) = extract_http_header_ci(&req, "sec-websocket-key") else {
        return;
    };
    let echoed_binding = extract_http_header_ci(&req, "x-qwp-managed-binding").unwrap_or("");
    let echoed_owned_by = extract_http_header_ci(&req, "x-qwp-owned-by");

    match behavior {
        WriteConnBehavior::StallBeforeTls { .. } => unreachable!(),
        WriteConnBehavior::GateBefore101ThenAccept {
            gate,
            upgrade_received_gate,
            sent_101,
            post_101_bytes,
        } => {
            let mut guard = Post101BytesGuard {
                counter: &post_101_bytes,
                recorded: false,
            };
            upgrade_received_gate.open();
            gate.wait(Duration::from_secs(10), stop);
            if stop.load(Ordering::Acquire) {
                return;
            }
            let mut extra = vec![
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", echoed_binding),
            ];
            if let Some(ob) = echoed_owned_by {
                extra.push(("X-QWP-Owned-By", ob));
            }
            if send_ws_101(&mut stream, ws_key, &extra).is_err() {
                return;
            }
            sent_101.store(true, Ordering::Release);
            count_post_101_bytes(&mut stream, &post_101_bytes, stop);
            guard.recorded = true;
        }
        WriteConnBehavior::AcceptAndAck {
            send_ok,
            send_local_durable,
            send_durable,
            durable_gate,
        } => {
            let mut extra = vec![
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", echoed_binding),
            ];
            if let Some(ob) = echoed_owned_by {
                extra.push(("X-QWP-Owned-By", ob));
            }
            if send_ws_101(&mut stream, ws_key, &extra).is_err() {
                return;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
            let mut ws_reader = WsFrameReader::new();
            let mut wire_seq = 0u64;
            let mut pending_durable: Vec<(String, i64)> = Vec::new();
            while !stop.load(Ordering::Acquire) {
                if send_durable
                    && !pending_durable.is_empty()
                    && durable_gate
                        .as_ref()
                        .is_none_or(|g| *g.open.lock().unwrap_or_else(|p| p.into_inner()))
                {
                    let pairs: Vec<(&str, i64)> = pending_durable
                        .iter()
                        .map(|(t, s)| (t.as_str(), *s))
                        .collect();
                    let ack = qwp_durable_ack_payload(QWP_STATUS_DURABLE_ACK, &pairs);
                    durable_acks_sent.fetch_add(1, Ordering::AcqRel);
                    if write_server_ws_frame(&mut stream, 0x2, &ack).is_err() {
                        durable_acks_sent.fetch_sub(1, Ordering::AcqRel);
                        return;
                    }
                    pending_durable.clear();
                    notify_all(notify_cv);
                }

                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some((0x2, _))) => {
                        frames_received.fetch_add(1, Ordering::AcqRel);
                        notify_all(notify_cv);
                        let seq_txn = (wire_seq + 1) as i64;
                        let tables = [("pool_t", seq_txn)];
                        if send_ok {
                            let ok = qwp_ok_payload(wire_seq, &tables);
                            if write_server_ws_frame(&mut stream, 0x2, &ok).is_err() {
                                return;
                            }
                        }
                        if send_local_durable {
                            let local =
                                qwp_durable_ack_payload(QWP_STATUS_LOCAL_DURABLE_ACK, &tables);
                            if write_server_ws_frame(&mut stream, 0x2, &local).is_err() {
                                return;
                            }
                        }
                        if send_durable && durable_gate.is_some() {
                            // Send a Ping immediately after 0x00 and 0x0E on the same
                            // TCP stream. Observing the client's Pong proves the client's
                            // read loop already decoded and processed both preceding ACKs
                            // without completing the durable wait.
                            if write_server_ws_frame(&mut stream, 0x9, b"ack-sync").is_err() {
                                return;
                            }
                        }
                        wire_seq += 1;
                        if send_durable {
                            if durable_gate.is_none() {
                                let ack = qwp_durable_ack_payload(QWP_STATUS_DURABLE_ACK, &tables);
                                durable_acks_sent.fetch_add(1, Ordering::AcqRel);
                                if write_server_ws_frame(&mut stream, 0x2, &ack).is_err() {
                                    durable_acks_sent.fetch_sub(1, Ordering::AcqRel);
                                    return;
                                }
                                notify_all(notify_cv);
                            } else {
                                pending_durable.push(("pool_t".to_string(), seq_txn));
                            }
                        }
                    }
                    Ok(Some((0x9, ping))) => {
                        let _ = write_server_ws_frame(&mut stream, 0xA, &ping);
                    }
                    Ok(Some((0xA, pong))) => {
                        if pong == b"ack-sync" {
                            client_pongs_received.fetch_add(1, Ordering::AcqRel);
                            notify_all(notify_cv);
                        }
                    }
                    Ok(Some((0x8, _))) => {
                        let _ = write_server_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes());
                        return;
                    }
                    Ok(Some(_)) | Ok(None) => {}
                    Err(_) => return,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mock QuestDB Egress Query Server (`WSS /api/v4/query`)
// ---------------------------------------------------------------------------

fn wrap_qwp1_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(QWP_HEADER_LEN + payload.len());
    frame.extend_from_slice(b"QWP1");
    frame.push(QWP_PROTOCOL_VERSION);
    frame.push(0);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_server_info_payload(role: ServerRole) -> Vec<u8> {
    let mut p = vec![QWP_MSG_SERVER_INFO, role.as_u8()];
    p.extend_from_slice(&1u64.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0i64.to_le_bytes());
    let cluster = b"prod";
    p.extend_from_slice(&(cluster.len() as u16).to_le_bytes());
    p.extend_from_slice(cluster);
    let node = b"qdb-node";
    p.extend_from_slice(&(node.len() as u16).to_le_bytes());
    p.extend_from_slice(node);
    p
}

fn build_result_end_payload(rid: i64) -> Vec<u8> {
    let mut p = vec![QWP_MSG_RESULT_END];
    p.extend_from_slice(&rid.to_le_bytes());
    p.push(0);
    p.push(0);
    p
}

struct MockQwpQueryServer {
    addr: SocketAddr,
    query_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockQwpQueryServer {
    fn serve(role: ServerRole) -> Self {
        let listener = bind_loopback_listener(256);
        let addr = listener.local_addr().expect("query local_addr");
        let tls_cfg = load_server_tls13_config();
        let query_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let qc_a = Arc::clone(&query_count);
        let stop_a = Arc::clone(&stop);
        let workers_a = Arc::clone(&worker_handles);

        let accept_handle = thread::spawn(move || {
            while let Ok((tcp, _)) = accept_retry_eintr(&listener) {
                if stop_a.load(Ordering::Acquire) {
                    break;
                }
                let tls = Arc::clone(&tls_cfg);
                let qc = Arc::clone(&qc_a);
                let stp = Arc::clone(&stop_a);
                let join = thread::spawn(move || {
                    handle_query_conn(tcp, &tls, role, &qc, &stp);
                });
                workers_a
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(join);
            }
        });

        Self {
            addr,
            query_count,
            stop,
            accept_handle: Some(accept_handle),
            worker_handles,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn query_count(&self) -> usize {
        self.query_count.load(Ordering::Acquire)
    }
}

impl Drop for MockQwpQueryServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        let workers = std::mem::take(
            &mut *self
                .worker_handles
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        for w in workers {
            let _ = w.join();
        }
    }
}

fn handle_query_conn(
    tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    role: ServerRole,
    query_count: &Arc<AtomicUsize>,
    stop: &Arc<AtomicBool>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(mut stream) = ServerTlsStream::accept(tcp, tls_cfg) else {
        return;
    };
    let Ok(req) = read_http_request(&mut stream) else {
        return;
    };
    let Some(ws_key) = extract_http_header_ci(&req, "sec-websocket-key") else {
        return;
    };
    if send_ws_101(
        &mut stream,
        ws_key,
        &[("X-QWP-Version", "1"), ("X-QWP-Content-Encoding", "raw")],
    )
    .is_err()
    {
        return;
    }
    let si = wrap_qwp1_frame(&build_server_info_payload(role));
    if write_server_ws_frame(&mut stream, 0x2, &si).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(30)));
    let mut ws_reader = WsFrameReader::new();
    while !stop.load(Ordering::Acquire) {
        match ws_reader.poll_frame(&mut stream) {
            Ok(Some((0x8, _))) => break,
            Ok(Some((0x9, ping))) => {
                let _ = write_server_ws_frame(&mut stream, 0xA, &ping);
            }
            Ok(Some((0x2, payload))) => {
                if payload.len() >= 9 && payload[0] == QWP_MSG_QUERY_REQUEST {
                    let mut rid_bytes = [0u8; 8];
                    rid_bytes.copy_from_slice(&payload[1..9]);
                    let rid = i64::from_le_bytes(rid_bytes);
                    query_count.fetch_add(1, Ordering::AcqRel);
                    let end = wrap_qwp1_frame(&build_result_end_payload(rid));
                    if write_server_ws_frame(&mut stream, 0x2, &end).is_err() {
                        break;
                    }
                }
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared data / seeding helpers
// ---------------------------------------------------------------------------

fn make_row_buffer(db: &QuestDb, val: i64) -> Buffer {
    let mut buf = db.new_buffer();
    buf.table("pool_t")
        .expect("table")
        .column_i64("v", val)
        .expect("column_i64")
        .at_now()
        .expect("at_now");
    buf
}

fn make_chunk(vals: &[i64]) -> Chunk<'_> {
    let mut chunk = Chunk::new("pool_t");
    chunk
        .column_i64("v", vals, None)
        .expect("column_i64")
        .at_now()
        .expect("at_now");
    chunk
}

fn run_one_query(reader: &mut Reader) {
    let mut cursor = reader.execute("SELECT 1").expect("execute SELECT 1");
    assert!(
        cursor.next_batch().expect("drain query").is_none(),
        "mock query returns empty result set"
    );
}

/// Causally confirms that the pool's `SharedDiscoveryHub` has ingested the
/// watch update advertising `expected_query_port` before running an assertion
/// that relies on `hub.latest_snapshot()`.
fn wait_for_hub_snapshot_via_reader(db: &QuestDb, expected_query_port: u16, timeout: Duration) {
    let expected = Endpoint::new("127.0.0.1", expected_query_port);
    let reached = wait_until(timeout, || match db.borrow_reader() {
        Ok(mut r) => {
            let matches = r.current_addr() == &expected;
            if matches {
                run_one_query(&mut r);
            }
            // Never recycle probe readers so subsequent snapshot probes always
            // read the latest hub topology instead of popping an older parked socket.
            r.drop_on_return();
            matches
        }
        Err(_) => false,
    });
    assert!(
        reached,
        "hub snapshot did not converge to query server port {expected_query_port} within {timeout:?}"
    );
}

fn has_sfa_files(slot_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(slot_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sfa"))
    })
}

/// Seeds a real `.sfa` slot on disk with one unacked batch (by dropping the
/// standalone sender before `0x02` arrives) so a pool opening `sf_dir` with
/// `drain_orphans=on` spawns a pooled orphan drainer for `slot_name`.
fn seed_orphan_slot(
    coord_port: u16,
    p_hold: &MockQwpWriteServer,
    sf_dir: &Path,
    slot_name: &str,
) -> PathBuf {
    let frames_before = p_hold.frames_received();
    let conf = disc_conf(
        coord_port,
        &format!(
            "sf_dir={};sender_id={slot_name};drain_orphans=off;close_flush_timeout_millis=150;",
            sf_dir.display()
        ),
    );
    let mut sender = SenderBuilder::from_conf(&conf)
        .expect("seed orphan builder")
        .build()
        .expect("seed orphan connect");
    let mut buf = sender.new_buffer();
    buf.table("pool_t")
        .expect("table")
        .column_i64("v", 99)
        .expect("column_i64")
        .at_now()
        .expect("at_now");
    sender.flush(&mut buf).expect("seed orphan flush");
    assert!(
        p_hold.wait_for_frames(frames_before + 1, Duration::from_secs(5)),
        "seed orphan frame did not reach mock server"
    );
    drop(sender);
    let slot_dir = sf_dir.join(slot_name);
    assert!(
        slot_dir.exists(),
        "seeded orphan slot must remain on disk: {}",
        slot_dir.display()
    );
    slot_dir
}

fn seed_orphan_slot_via_temp_server(sf_dir: &Path, slot_name: &str) -> PathBuf {
    let seed_gate = Gate::new();
    let p_seed = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
        send_ok: true,
        send_local_durable: false,
        send_durable: true,
        durable_gate: Some(Arc::clone(&seed_gate)),
    });
    let seed_coord = MockPoolCoordServer::start(
        1,
        CoordProjection::Active(PrimarySpec::new(9, p_seed.port())),
        vec![],
    );
    let slot_dir = seed_orphan_slot(seed_coord.port(), &p_seed, sf_dir, slot_name);
    drop(seed_coord);
    drop(p_seed);
    slot_dir
}

fn start_hold_durable_server(
    send_local_durable: bool,
) -> (Arc<Gate>, MockQwpWriteServer, MockPoolCoordServer) {
    let durable_gate = Gate::new();
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
        send_ok: true,
        send_local_durable,
        send_durable: true,
        durable_gate: Some(Arc::clone(&durable_gate)),
    });
    let coord = MockPoolCoordServer::start(
        1,
        CoordProjection::Active(PrimarySpec::new(1, p1.port())),
        vec![],
    );
    (durable_gate, p1, coord)
}

// ===========================================================================
// Test 1: Shared hub <= 1 watch across concurrent writers, readers & orphans
// ===========================================================================

#[test]
fn t020_shared_hub_single_watch_concurrent_writers_readers_and_orphans() {
    let sf_dir = TempDir::new().expect("sf_dir");

    // Seed an orphan slot using a temporary hold-durable primary so the pool
    // spawns a pooled orphan drainer when it opens `sf_dir`.
    let orphan_slot = seed_orphan_slot_via_temp_server(sf_dir.path(), "orphan_pool_1");

    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let r1 = MockQwpQueryServer::serve(ServerRole::Replica);
    let coord = MockPoolCoordServer::start(
        1,
        CoordProjection::Active(PrimarySpec::new(1, p1.port())),
        vec![QueryServerSpec::replica(2, r1.port())],
    );

    // Omitted sender_pool_min defaults to 1; drain_orphans=on adopts the seeded
    // orphan slot onto the pool's shared discovery hub.
    let db = Arc::new(
        QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_main;drain_orphans=on;\
                 sender_pool_max=4;query_pool_min=1;query_pool_max=4;pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect mixed discovery pool"),
    );
    assert!(
        coord.wait_for_watches(1, Duration::from_secs(3)),
        "shared hub watch must attach"
    );
    assert_eq!(
        db.dbg_pool_counts().ingress.free,
        1,
        "omitted sender_pool_min must default to 1"
    );
    assert_eq!(db.dbg_pool_counts().reader.free, 1);

    let db_sfa = Arc::clone(&db);
    let t_sfa = thread::spawn(move || {
        for i in 0..4i64 {
            let mut s = db_sfa.borrow_sender().expect("borrow sfa");
            let mut buf = make_row_buffer(&db_sfa, i);
            s.flush_buffer(&mut buf).expect("flush sfa");
            s.wait(AckLevel::Durable, Duration::from_secs(5))
                .expect("wait sfa durable");
        }
    });

    let db_direct = Arc::clone(&db);
    let t_direct = thread::spawn(move || {
        for i in 0..4i64 {
            let mut d = db_direct
                .borrow_direct_column_sender()
                .expect("borrow direct");
            let vals = [i, i + 1];
            let mut chunk = make_chunk(&vals);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("direct flush durable");
        }
    });

    let db_reader = Arc::clone(&db);
    let t_reader = thread::spawn(move || {
        for _ in 0..4 {
            let mut r = db_reader.borrow_reader().expect("borrow reader");
            run_one_query(&mut r);
        }
    });

    #[cfg(feature = "ffi-support")]
    let t_owned = {
        let db_owned = Arc::clone(&db);
        thread::spawn(move || {
            let mut owned_d = questdb::ffi_support::borrow_direct_column_sender_owned(&db_owned)
                .expect("borrow owned direct");
            let mut chunk = make_chunk(&[101, 102]);
            owned_d
                .get_mut()
                .flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("owned direct flush durable");
        })
    };

    t_sfa.join().expect("sfa thread");
    t_direct.join().expect("direct thread");
    t_reader.join().expect("reader thread");
    #[cfg(feature = "ffi-support")]
    t_owned.join().expect("owned thread");

    // Pooled orphan drainer must drain all `.sfa` segments in the seeded slot
    // using the same shared hub without opening a second watch stream.
    assert!(
        wait_until(Duration::from_secs(5), || !has_sfa_files(&orphan_slot)),
        "pooled orphan drainer must finish draining seeded slot"
    );

    assert_eq!(
        coord.watch_attach_count(),
        1,
        "mixed pool must attach at most 1 coordinator watch across all writers, readers, and orphans"
    );
    assert!(
        coord.max_active_watches() <= 1,
        "active coordinator watches must stay <= 1, saw {}",
        coord.max_active_watches()
    );
    assert!(
        p1.frames_received() >= 9,
        "expected >= 9 write frames (4 sfa + 4 direct + >=1 orphan), got {}",
        p1.frames_received()
    );
    assert!(
        r1.query_count() >= 4,
        "expected >= 4 queries, got {}",
        r1.query_count()
    );

    let db = Arc::try_unwrap(db).expect("sole QuestDb owner before close");
    db.close();
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(2)),
        "hub watch must close after db.close()"
    );
}

// ===========================================================================
// Test 2: sender_pool_min = 1 default vs explicit sender_pool_min=0 + guards
// ===========================================================================

#[test]
fn t020_sender_pool_min_default_one_vs_explicit_zero_readonly() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let r1 = MockQwpQueryServer::serve(ServerRole::Replica);

    // Part A: Active primary -> omitted sender_pool_min defaults to 1 and prewarms.
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![QueryServerSpec::replica(2, r1.port())],
        );
        let db = QuestDb::connect(&disc_conf(coord.port(), "pool_reap=manual;"))
            .expect("discovery pool with omitted sender_pool_min opens");
        assert_eq!(db.dbg_pool_counts().ingress.free, 1);
        let mut s = db.borrow_sender().expect("borrow prewarmed sender");
        let mut buf = make_row_buffer(&db, 7);
        s.flush_buffer(&mut buf).expect("flush");
        s.wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
        drop(s);
        db.close();
    }

    // Part B: Replica-only cluster (NoActive) -> explicit sender_pool_min=0 opens
    // a read-only pool cleanly, whereas omitted sender_pool_min fails with
    // DiscoveryUnavailable (not ConfigError).
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![QueryServerSpec::replica(2, r1.port())],
        );

        let err = QuestDb::connect(&disc_conf(coord.port(), "connect_timeout=1500;"))
            .expect_err("omitted sender_pool_min=1 must fail on NoActive");
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(coord.lookup_count() >= 1);

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;connect_timeout=1500;",
        ))
        .expect("explicit sender_pool_min=0 opens read-only pool");
        assert_eq!(db.dbg_pool_counts().ingress.free, 0);
        assert_eq!(db.dbg_pool_counts().reader.free, 1);

        let mut r = db.borrow_reader().expect("borrow reader");
        run_one_query(&mut r);
        drop(r);

        let err = db
            .borrow_sender()
            .expect_err("writer borrow on NoActive fails with DiscoveryUnavailable");
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        db.close();
    }

    // Part C: Discovery write security invariants fail closed with ConfigError
    // and zero coordinator lookups.
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![QueryServerSpec::replica(2, r1.port())],
        );
        for bad_extra in [
            "request_durable_ack=off;",
            "request_durable_ack=local;",
            "request_durable_ack=local,replicated;",
            "qwp_ws_progress=manual;",
            "durable_ack_keepalive_interval_millis=0;",
            "connect_timeout=0;",
            "tls_verify=unsafe_off;",
            "path=/custom;",
        ] {
            let err = QuestDb::connect(&disc_conf(coord.port(), bad_extra))
                .expect_err(&format!("expected ConfigError for {bad_extra}"));
            assert_eq!(
                err.code(),
                ErrorCode::ConfigError,
                "for {bad_extra}: {}",
                err.msg()
            );
        }
        assert_eq!(
            coord.lookup_count(),
            0,
            "config rejections must never dial the coordinator"
        );
    }
}

// ===========================================================================
// Test 3: Pooled mid-dial supersede & post-101 commit check via hub fan-out
// ===========================================================================

#[test]
fn t020_pooled_mid_dial_supersede_and_post_101_commit_fence_via_hub_fanout() {
    // Subcase A: Mid-dial supersede over hub.shared_client() fan-out cancels
    // Attempt #1 to stalled P1 promptly and allows Attempt #2 to succeed on P2.
    {
        let accepted_gate = Gate::new();
        let closed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&accepted_gate),
            closed_at: Arc::clone(&closed_at),
        });
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = Arc::new(
            QuestDb::connect(&disc_conf(
                coord.port(),
                "sender_pool_min=0;query_pool_min=0;connect_timeout=10000;pool_reap=manual;",
            ))
            .expect("connect pool"),
        );
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        let db_w = Arc::clone(&db);
        let worker = thread::spawn(move || {
            let mut d = db_w
                .borrow_direct_column_sender()
                .expect("borrow direct must fail over to P2");
            let mut chunk = make_chunk(&[10, 20]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("flush on P2");
        });

        let stop = AtomicBool::new(false);
        assert!(
            accepted_gate.wait(Duration::from_secs(5), &stop),
            "Attempt #1 must reach stalled P1"
        );

        let t_push = Instant::now();
        coord.push_watch_event(
            CoordProjection::Active(PrimarySpec::new(2, p2.port()).with_epoch(2)),
            vec![],
        );

        assert!(
            wait_until(Duration::from_secs(3), || {
                closed_at
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            }),
            "hub fan-out supersede must close stalled P1 TCP dial"
        );
        let t_closed = closed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("closed_at");
        let cancel_elapsed = t_closed.saturating_duration_since(t_push);
        assert!(
            cancel_elapsed < Duration::from_secs(2),
            "pooled mid-dial supersede must abort promptly, took {cancel_elapsed:?}"
        );

        worker.join().expect("worker join");
        assert_eq!(p2.frames_received(), 1);
        assert_eq!(
            coord.watch_attach_count(),
            1,
            "pooled writer must reuse hub watch via in-process fan-out"
        );
        assert!(coord.max_active_watches() <= 1);

        let db = Arc::try_unwrap(db).expect("sole owner");
        db.close();
    }

    // Subcase B: Hub fan-out supersede during / after HTTP 101 sends 0 QWP
    // bytes to the superseded primary and fails over to P2 deterministically.
    {
        let release_101 = Gate::new();
        let upgrade_received = Gate::new();
        let sent_101 = Arc::new(AtomicBool::new(false));
        let p1_post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));

        let p1 = MockQwpWriteServer::start(WriteConnBehavior::GateBefore101ThenAccept {
            gate: Arc::clone(&release_101),
            upgrade_received_gate: Arc::clone(&upgrade_received),
            sent_101: Arc::clone(&sent_101),
            post_101_bytes: Arc::clone(&p1_post_101_bytes),
        });
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let r1 = MockQwpQueryServer::serve(ServerRole::Replica);
        let r2 = MockQwpQueryServer::serve(ServerRole::Replica);
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![QueryServerSpec::replica(10, r1.port())],
        );

        let db = Arc::new(
            QuestDb::connect(&disc_conf(
                coord.port(),
                "sender_pool_min=0;query_pool_min=0;connect_timeout=10000;pool_reap=manual;",
            ))
            .expect("connect pool"),
        );
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        let db_w = Arc::clone(&db);
        let worker = thread::spawn(move || {
            let mut d = db_w
                .borrow_direct_column_sender()
                .expect("direct borrow must fail over cleanly to P2");
            let mut chunk = make_chunk(&[77]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
        });

        let stop = AtomicBool::new(false);
        assert!(
            upgrade_received.wait(Duration::from_secs(5), &stop),
            "P1 must receive /api/v4/write upgrade"
        );

        // Push epoch 2 (P2 + R2) and synchronize hub snapshot ingestion
        // deterministically via the query reader before releasing P1's 101.
        coord.push_watch_event(
            CoordProjection::Active(PrimarySpec::new(2, p2.port()).with_epoch(2)),
            vec![QueryServerSpec::replica(11, r2.port())],
        );
        wait_for_hub_snapshot_via_reader(&db, r2.port(), Duration::from_secs(3));
        release_101.open();

        worker
            .join()
            .expect("worker join")
            .expect("flush to P2 after supersede");
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 1),
            "P1 connection must close promptly"
        );
        if sent_101.load(Ordering::Acquire) {
            assert!(
                wait_until(Duration::from_secs(3), || {
                    p1_post_101_bytes.load(Ordering::Acquire) != usize::MAX
                }),
                "P1 post-101 byte counter must settle"
            );
            assert_eq!(
                p1_post_101_bytes.load(Ordering::Acquire),
                0,
                "superseded post-101 primary must receive 0 QWP bytes"
            );
        }
        assert_eq!(p2.frames_received(), 1);
        assert_eq!(coord.watch_attach_count(), 1);

        let db = Arc::try_unwrap(db).expect("sole owner");
        db.close();
    }
}

// ===========================================================================
// Test 4: Parked writer Raft-fork rejection for row/SF and direct writers
// ===========================================================================

#[test]
fn t020_parked_writer_raft_fork_rejection_for_sfa_and_direct() {
    // Subcase A: Already-acked parked SFA and direct writers fail closed on Raft fork.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=1;sender_pool_max=2;query_pool_min=0;pool_reap=manual;",
        ))
        .expect("connect pool");
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        // Use and park both an SFA sender and a direct column sender.
        {
            let mut s = db.borrow_sender().expect("borrow sfa");
            let mut buf = make_row_buffer(&db, 1);
            s.flush_buffer(&mut buf).expect("flush sfa");
            s.wait(AckLevel::Durable, Duration::from_secs(5))
                .expect("durable sfa");
        }
        {
            let mut d = db.borrow_direct_column_sender().expect("borrow direct");
            let mut chunk = make_chunk(&[2]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("durable direct");
        }
        assert_eq!(db.dbg_pool_counts().ingress.free, 1);
        assert_eq!(db.dbg_pool_counts().column_direct.free, 1);

        // Trigger Raft history fork -> hub latches fork and closes its watch.
        coord.push_raft_fork();
        assert!(
            coord.wait_for_active_watches(0, Duration::from_secs(3)),
            "hub watch must stop after Raft fork"
        );

        let err = match db.borrow_sender() {
            Ok(_) => panic!("parked SFA borrow must fail closed on hub Raft fork"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError, "{}", err.msg());
        assert!(
            err.is_raft_history_fork(),
            "SFA error must flag Raft fork: {}",
            err.msg()
        );
        assert_eq!(
            db.dbg_pool_counts().ingress.free,
            0,
            "parked SFA sender must be retired on Raft fork"
        );

        let err = match db.borrow_direct_column_sender() {
            Ok(_) => panic!("parked direct borrow must fail closed on hub Raft fork"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError, "{}", err.msg());
        assert!(
            err.is_raft_history_fork(),
            "direct error must flag Raft fork: {}",
            err.msg()
        );
        assert_eq!(
            db.dbg_pool_counts().column_direct.free,
            0,
            "parked direct sender must be retired on Raft fork"
        );
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 2),
            "both parked sockets must close on Raft fork"
        );

        db.close();
    }

    // Subcase B: Un-waited parked SFA senders on a primary holding 0x02 with a
    // large close_flush_timeout (15 s) must abort promptly on Raft fork without
    // stalling N * close_flush_timeout or sending post-fork commits, while
    // preserving unconfirmed .sfa segments on disk (both borrow_sender and reap_idle).
    for use_reap in [false, true] {
        let sf_dir = TempDir::new().expect("sf_dir");
        let (_durable_gate, p1, coord) = start_hold_durable_server(false);
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=fork_unwaited;drain_orphans=off;\
                 sender_pool_min=0;sender_pool_max=2;query_pool_min=0;\
                 close_flush_timeout_millis=15000;pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect pool");
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        // Borrow 2 SFA senders simultaneously, flush un-waited rows on both, and park both.
        {
            let mut s1 = db.borrow_sender().expect("borrow s1");
            let mut s2 = db.borrow_sender().expect("borrow s2");
            let mut buf1 = make_row_buffer(&db, 101);
            let mut buf2 = make_row_buffer(&db, 102);
            s1.flush_buffer(&mut buf1).expect("flush s1");
            s2.flush_buffer(&mut buf2).expect("flush s2");
            assert!(
                p1.wait_for_frames(2, Duration::from_secs(5)),
                "both un-waited frames must reach P1 with 0x02 held"
            );
        }
        assert_eq!(db.dbg_pool_counts().ingress.free, 2);
        let frames_before_fork = p1.frames_received();

        coord.push_raft_fork();
        assert!(
            coord.wait_for_active_watches(0, Duration::from_secs(3)),
            "hub watch must stop after Raft fork"
        );

        let t0 = Instant::now();
        if use_reap {
            let reaped = db.reap_idle();
            assert_eq!(reaped, 2, "reap_idle must evict both un-waited SFA senders");
        } else {
            let err = match db.borrow_sender() {
                Ok(_) => panic!("borrow_sender must fail closed on Raft fork"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::ProtocolError, "{}", err.msg());
            assert!(err.is_raft_history_fork(), "{}", err.msg());
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "Raft-fork SFA retirement (use_reap={use_reap}) must abort promptly instead of stalling 2*15s: {elapsed:?}"
        );
        assert_eq!(db.dbg_pool_counts().ingress.free, 0);
        assert_eq!(
            p1.frames_received(),
            frames_before_fork,
            "Raft-fork retirement must send zero post-fork commits/frames"
        );
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 2),
            "both forked SFA sockets must close promptly"
        );
        for slot in ["fork_unwaited-ingest-0", "fork_unwaited-ingest-1"] {
            assert!(
                has_sfa_files(&sf_dir.path().join(slot)),
                "unconfirmed .sfa segments must remain preserved on disk in {slot}"
            );
        }
        db.close();
    }

    // Subcase C: Checked-out pooled direct column sender holding un-sync'd
    // deferred frames (`in_flight() > 0`) on a primary holding 0x02 must skip
    // drop-time commit on Raft fork, dropping promptly without sending a
    // post-fork commit frame or stalling `close_flush_timeout` / `request_timeout`.
    {
        let (_durable_gate, p1, coord) = start_hold_durable_server(false);
        let events: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let db = QuestDb::connect_with_listener(
            &disc_conf(
                coord.port(),
                "sender_pool_min=0;sender_pool_max=2;query_pool_min=0;\
                 request_timeout=15000;close_flush_timeout_millis=15000;pool_reap=manual;",
            ),
            Arc::new(move |ev: &ConnectionEvent| {
                events_cb
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(ev.clone());
            }),
            64,
        )
        .expect("connect pool with listener");
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        let mut d = db.borrow_direct_column_sender().expect("borrow direct");
        let mut c1 = make_chunk(&[201]);
        let mut c2 = make_chunk(&[202]);
        d.flush(&mut c1).expect("pre-fork flush 1");
        d.flush(&mut c2).expect("pre-fork deferred flush 2");
        assert!(
            p1.wait_for_frames(2, Duration::from_secs(5)),
            "both pre-fork direct frames must reach P1 while 0x02 is held"
        );
        let frames_before_fork = p1.frames_received();

        coord.push_raft_fork();
        assert!(
            coord.wait_for_active_watches(0, Duration::from_secs(3)),
            "hub watch must stop after Raft fork"
        );

        let t0 = Instant::now();
        drop(d);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "post-fork direct sender Drop must abort promptly instead of stalling 15s: {elapsed:?}"
        );
        assert_eq!(
            db.dbg_pool_counts().column_direct.free,
            0,
            "forked direct sender must not be recycled into pool"
        );
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 1),
            "forked direct socket must close promptly"
        );
        assert_eq!(
            p1.frames_received(),
            frames_before_fork,
            "post-fork direct Drop must send zero post-fork commit frames"
        );

        let p1_port = p1.port().to_string();
        assert!(
            wait_until(Duration::from_secs(3), || {
                events
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .any(|ev| {
                        ev.kind == ConnectionEventKind::Disconnected
                            && ev.host.as_deref() == Some("127.0.0.1")
                            && ev.port.as_deref() == Some(p1_port.as_str())
                    })
            }),
            "forked direct Drop must emit Disconnected event"
        );
        db.close();

        let disc_count = events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|ev| {
                ev.kind == ConnectionEventKind::Disconnected
                    && ev.host.as_deref() == Some("127.0.0.1")
                    && ev.port.as_deref() == Some(p1_port.as_str())
            })
            .count();
        assert_eq!(
            disc_count, 1,
            "forked direct Drop must emit Disconnected exactly once"
        );
    }
}

// ===========================================================================
// Test 5: Parked direct-writer invalidation on borrow, replacement & reap
// ===========================================================================

#[test]
fn t020_parked_direct_writer_invalidation_on_borrow_replacement_and_reap() {
    // Part A: Borrow invalidation (`pick_direct_sender`) + replacement borrow
    // invalidation (`pick_replacement_sender`) + manual `reap_idle()`.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let r1 = MockQwpQueryServer::serve(ServerRole::Replica);
        let r2 = MockQwpQueryServer::serve(ServerRole::Replica);
        let r3 = MockQwpQueryServer::serve(ServerRole::Replica);
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![QueryServerSpec::replica(10, r1.port())],
        );

        let events: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let db = QuestDb::connect_with_listener(
            &disc_conf(
                coord.port(),
                "sender_pool_min=0;sender_pool_max=2;query_pool_min=0;query_pool_max=2;\
                 idle_timeout_ms=60000;pool_reap=manual;",
            ),
            Arc::new(move |ev: &ConnectionEvent| {
                events_cb
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(ev.clone());
            }),
            64,
        )
        .expect("connect pool with listener");
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        // Park one direct sender on P1 while P1 stays healthy and idle.
        {
            let mut d = db.borrow_direct_column_sender().expect("borrow on P1");
            let mut chunk = make_chunk(&[1]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("flush P1");
        }
        assert_eq!(db.dbg_pool_counts().column_direct.free, 1);
        assert_eq!(p1.connection_count(), 1);

        // Promote P2 (and switch query replica to R2 for causal snapshot sync).
        coord.push_watch_event(
            CoordProjection::Active(PrimarySpec::new(2, p2.port()).with_epoch(2)),
            vec![QueryServerSpec::replica(11, r2.port())],
        );
        wait_for_hub_snapshot_via_reader(&db, r2.port(), Duration::from_secs(3));

        // Borrow must invalidate parked P1 direct sender, emit Disconnected
        // with discovered ("127.0.0.1", p1.port()), and open fresh P2 sender.
        {
            let mut d = db
                .borrow_direct_column_sender()
                .expect("borrow must invalidate parked P1 and dial P2");
            let mut chunk = make_chunk(&[2]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("flush P2");
        }
        assert_eq!(p2.connection_count(), 1);
        assert_eq!(p2.frames_received(), 1);
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 1),
            "parked P1 direct socket must be closed"
        );
        let p1_port_str = p1.port().to_string();
        assert!(
            wait_until(Duration::from_secs(3), || {
                events
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .any(|ev| {
                        ev.kind == ConnectionEventKind::Disconnected
                            && ev.host.as_deref() == Some("127.0.0.1")
                            && ev.port.as_deref() == Some(p1_port_str.as_str())
                    })
            }),
            "borrow invalidation must emit Disconnected with discovered P1 (host, port)"
        );

        // Now test pick_replacement_sender (`reborrow_from_pool`):
        // Hold d_in_use on P2, borrow + park d_parked on P2, then promote P1
        // at epoch 3 (with R3 for causal sync) and reborrow d_in_use.
        let mut d_in_use = db
            .borrow_direct_column_sender()
            .expect("borrow first P2 sender");
        {
            let mut d_parked = db
                .borrow_direct_column_sender()
                .expect("borrow second P2 sender");
            let mut chunk = make_chunk(&[3]);
            d_parked
                .flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("flush second P2");
        }
        assert_eq!(db.dbg_pool_counts().column_direct.free, 1);
        let p1_conns_before = p1.connection_count();
        let p2_disc_before = p2.disconnect_count();

        coord.push_watch_event(
            CoordProjection::Active(PrimarySpec::new(1, p1.port()).with_epoch(3)),
            vec![QueryServerSpec::replica(12, r3.port())],
        );
        wait_for_hub_snapshot_via_reader(&db, r3.port(), Duration::from_secs(3));

        d_in_use
            .reborrow_from_pool()
            .expect("replacement borrow must evict stale parked P2 and connect P1");
        let mut chunk = make_chunk(&[4]);
        d_in_use
            .flush_and_wait(&mut chunk, AckLevel::Durable)
            .expect("flush replacement P1");
        drop(d_in_use);

        assert_eq!(p1.connection_count(), p1_conns_before + 1);
        assert!(
            wait_until(Duration::from_secs(3), || {
                p2.disconnect_count() >= p2_disc_before + 2
            }),
            "replacement borrow must close both replaced and stale parked P2 sockets"
        );
        let p2_port_str = p2.port().to_string();
        let p2_disconnected_count = || {
            events
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|ev| {
                    ev.kind == ConnectionEventKind::Disconnected
                        && ev.host.as_deref() == Some("127.0.0.1")
                        && ev.port.as_deref() == Some(p2_port_str.as_str())
                })
                .count()
        };
        assert!(
            wait_until(Duration::from_secs(3), || p2_disconnected_count() >= 2),
            "replacement invalidation must emit Disconnected for both parked and replaced P2 sockets, got {}",
            p2_disconnected_count()
        );

        // Now test manual `reap_idle()` on primary withdrawal (NoActive) even
        // though `idle_timeout_ms=60000` has not elapsed.
        assert_eq!(db.dbg_pool_counts().column_direct.free, 1);
        let p1_disc_before_reap = p1.disconnect_count();
        coord.push_watch_event(
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![QueryServerSpec::replica(10, r1.port())],
        );
        wait_for_hub_snapshot_via_reader(&db, r1.port(), Duration::from_secs(3));

        let reaped = db.reap_idle();
        assert!(
            reaped >= 1,
            "manual reap_idle() must evict invalidated parked direct sender immediately, got {reaped}"
        );
        assert_eq!(db.dbg_pool_counts().column_direct.free, 0);
        assert!(
            wait_until(Duration::from_secs(3), || {
                p1.disconnect_count() > p1_disc_before_reap
            }),
            "reap_idle() must close the invalidated parked P1 direct socket"
        );

        db.close();
        assert_eq!(
            p2_disconnected_count(),
            2,
            "P2 must emit exactly 2 Disconnected events (1 parked + 1 replaced, zero duplicates)"
        );
    }

    // Part B: Periodic 5 s auto-reaper tick (`pool_reap=auto;idle_timeout_ms=60000;`)
    // evicts parked direct sender after primary withdrawal without manual reap.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );
        let events: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let db = QuestDb::connect_with_listener(
            &disc_conf(
                coord.port(),
                "sender_pool_min=0;query_pool_min=0;idle_timeout_ms=60000;pool_reap=auto;",
            ),
            Arc::new(move |ev: &ConnectionEvent| {
                events_cb
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(ev.clone());
            }),
            64,
        )
        .expect("connect auto-reap pool");
        assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

        {
            let mut d = db.borrow_direct_column_sender().expect("borrow on P1");
            let mut chunk = make_chunk(&[9]);
            d.flush_and_wait(&mut chunk, AckLevel::Durable)
                .expect("flush P1");
        }
        assert_eq!(db.dbg_pool_counts().column_direct.free, 1);

        coord.push_watch_event(
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![],
        );

        // Reaper tick at default idle_timeout_ms=60000 is max(60s/12, 5s) = 5 s.
        assert!(
            wait_until(Duration::from_secs(12), || {
                db.dbg_pool_counts().column_direct.free == 0 && p1.disconnect_count() >= 1
            }),
            "5 s auto-reaper must evict invalidated parked direct sender"
        );
        let p1_port_str = p1.port().to_string();
        assert!(
            wait_until(Duration::from_secs(2), || {
                events
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .any(|ev| {
                        ev.kind == ConnectionEventKind::Disconnected
                            && ev.host.as_deref() == Some("127.0.0.1")
                            && ev.port.as_deref() == Some(p1_port_str.as_str())
                    })
            }),
            "auto-reaper eviction must emit Disconnected with discovered (host, port)"
        );

        db.close();
    }
}

// ===========================================================================
// Test 6: Default AckLevel::Durable on direct-writer drop commits & Arrow/Polars
// ===========================================================================

#[test]
fn t020_default_durable_ack_direct_drop_commit() {
    // Subcase A: Drop commit waits for 0x02 (Durable), NOT 0x00 or 0x0E,
    // and recycles cleanly once 0x02 arrives.
    {
        let (durable_gate, p1, coord) = start_hold_durable_server(true);
        let db = Arc::new(
            QuestDb::connect(&disc_conf(
                coord.port(),
                "sender_pool_min=0;query_pool_min=0;request_timeout=5000;\
                 close_flush_timeout_millis=4000;pool_reap=manual;",
            ))
            .expect("connect pool"),
        );

        // Explicit LocalDurable wait must be rejected with InvalidApiCall.
        {
            let mut d = db.borrow_direct_column_sender().expect("borrow direct");
            let mut chunk = make_chunk(&[1]);
            let err = d
                .flush_and_wait(&mut chunk, AckLevel::LocalDurable)
                .expect_err("LocalDurable must be rejected in discovery mode");
            assert_eq!(err.code(), ErrorCode::InvalidApiCall, "{}", err.msg());
        }

        let drop_done = Arc::new(AtomicBool::new(false));
        let drop_done_w = Arc::clone(&drop_done);
        let db_w = Arc::clone(&db);
        let worker = thread::spawn(move || {
            let mut d = db_w.borrow_direct_column_sender().expect("borrow direct");
            let mut chunk = make_chunk(&[42]);
            d.flush(&mut chunk).expect("non-blocking publish");
            drop(d); // triggers commit_in_flight_on_drop with AckLevel::Durable
            drop_done_w.store(true, Ordering::Release);
        });

        // Frame 1 = data chunk from d.flush(), Frame 2 = header-only commit
        // frame from drop(d)'s commit_in_flight_on_drop -> sync_capped.
        // Waiting for both ensures drop(d) is parked awaiting 0x02 Durable
        // and P1 coalesces both frames into a single 0x02 ACK on gate open.
        assert!(
            p1.wait_for_frames(2, Duration::from_secs(5)),
            "deferred batch and drop commit frame must reach P1 (which sends 0x00 and 0x0E immediately)"
        );
        assert!(
            p1.wait_for_client_pongs(2, Duration::from_secs(5)),
            "client must process both 0x00/0x0E ACK pairs and echo trailing Pings while still waiting for 0x02"
        );
        assert!(
            !drop_done.load(Ordering::Acquire),
            "direct-writer drop commit must wait for 0x02 Durable, not 0x00 or 0x0E"
        );

        durable_gate.open();
        worker.join().expect("drop worker");
        assert!(drop_done.load(Ordering::Acquire));
        assert_eq!(p1.durable_acks_sent(), 1);
        assert_eq!(
            db.dbg_pool_counts().column_direct.free,
            1,
            "direct sender with confirmed 0x02 must recycle cleanly"
        );

        let db = Arc::try_unwrap(db).expect("sole owner");
        db.close();
    }

    // Subcase B: Drop commit caps wait at min(request_timeout, close_flush_timeout)
    // and never recycles a connection with pending durable targets.
    {
        let (_durable_gate, p1, coord) = start_hold_durable_server(true);
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;request_timeout=8000;\
             close_flush_timeout_millis=400;pool_reap=manual;",
        ))
        .expect("connect pool");

        let mut d = db.borrow_direct_column_sender().expect("borrow direct");
        let mut chunk = make_chunk(&[99]);
        d.flush(&mut chunk).expect("non-blocking publish");
        assert!(p1.wait_for_frames(1, Duration::from_secs(5)));

        let t0 = Instant::now();
        drop(d);
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(3),
            "drop commit must cap by close_flush_timeout (400 ms), not request_timeout (8 s): {elapsed:?}"
        );
        assert_eq!(
            db.dbg_pool_counts().column_direct.free,
            0,
            "direct sender with unconfirmed durable target must NOT recycle"
        );

        db.close();
    }
}

#[cfg(feature = "arrow-ingress")]
#[test]
fn t020_arrow_flush_defaults_to_replicated_durable_ack() {
    use arrow::array::{ArrayRef, Int64Array};
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;

    let (durable_gate, p1, coord) = start_hold_durable_server(true);
    let db = Arc::new(
        QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;request_timeout=5000;pool_reap=manual;",
        ))
        .expect("connect pool"),
    );

    let schema = Arc::new(Schema::new(vec![Field::new("v", DataType::Int64, false)]));
    let col: ArrayRef = Arc::new(Int64Array::from(vec![1i64, 2, 3]));
    let batch = RecordBatch::try_new(schema, vec![col]).expect("RecordBatch");

    let err = db
        .flush_arrow_batch("pool_t", &batch, None, &[], Some(AckLevel::LocalDurable))
        .expect_err("explicit LocalDurable must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall, "{}", err.msg());

    let done = Arc::new(AtomicBool::new(false));
    let done_w = Arc::clone(&done);
    let db_w = Arc::clone(&db);
    let batch_w = batch;
    let worker = thread::spawn(move || {
        db_w.flush_arrow_batch("pool_t", &batch_w, None, &[], None)
            .expect("default Arrow flush must succeed once 0x02 arrives");
        done_w.store(true, Ordering::Release);
    });

    assert!(p1.wait_for_frames(1, Duration::from_secs(5)));
    assert!(
        p1.wait_for_client_pongs(1, Duration::from_secs(5)),
        "client must process 0x00/0x0E and echo trailing Ping while still waiting for 0x02"
    );
    assert!(
        !done.load(Ordering::Acquire),
        "flush_arrow_batch(..., None) must default to AckLevel::Durable (0x02)"
    );

    durable_gate.open();
    worker.join().expect("arrow worker");
    assert!(done.load(Ordering::Acquire));
    assert_eq!(p1.durable_acks_sent(), 1);

    let db = Arc::try_unwrap(db).expect("sole owner");
    db.close();
}

#[cfg(feature = "polars-ingress")]
#[test]
fn t020_polars_flush_defaults_to_replicated_durable_ack() {
    use polars::prelude::{Column, IntoColumn, NamedFrom, PlSmallStr, Series};
    use questdb::ingress::polars::PolarsIngestOptions;

    let (durable_gate, p1, coord) = start_hold_durable_server(true);
    let db = Arc::new(
        QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;request_timeout=5000;pool_reap=manual;",
        ))
        .expect("connect pool"),
    );

    let col: Column = Series::new(PlSmallStr::from("v"), &[10i64, 20, 30]).into_column();
    let df = col.into_frame();

    let done = Arc::new(AtomicBool::new(false));
    let done_w = Arc::clone(&done);
    let db_w = Arc::clone(&db);
    let worker = thread::spawn(move || {
        db_w.flush_polars_dataframe("pool_t", &df, &PolarsIngestOptions::default())
            .expect("default Polars flush must succeed once 0x02 arrives");
        done_w.store(true, Ordering::Release);
    });

    assert!(p1.wait_for_frames(1, Duration::from_secs(5)));
    assert!(
        p1.wait_for_client_pongs(1, Duration::from_secs(5)),
        "client must process 0x00/0x0E and echo trailing Ping while still waiting for 0x02"
    );
    assert!(
        !done.load(Ordering::Acquire),
        "flush_polars_dataframe must default to AckLevel::Durable (0x02)"
    );

    durable_gate.open();
    worker.join().expect("polars worker");
    assert!(done.load(Ordering::Acquire));
    assert_eq!(p1.durable_acks_sent(), 1);

    let db = Arc::try_unwrap(db).expect("sole owner");
    db.close();
}

// ===========================================================================
// Test 7: close_flush_timeout on timeout == 0 & sfa_fully_delivered orphans
// ===========================================================================

#[test]
fn t020_close_flush_timeout_zero_and_sfa_fully_delivered_orphan_teardown() {
    // Part A: close_flush_timeout_millis=0 with stalled foreground dial and
    // stalled pooled orphan drainer wakes BOTH blocked dials promptly, completes
    // db.close() + hub close within <= 1,000 ms, preserves .sfa files, and
    // leaves zero .last_error/.failed.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let slot_dir = seed_orphan_slot_via_temp_server(sf_dir.path(), "orphan_zero_timeout");

        let accepted_gate = Gate::new();
        let closed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let p_stall = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&accepted_gate),
            closed_at: Arc::clone(&closed_at),
        });
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p_stall.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_zero;drain_orphans=on;sender_pool_min=1;\
                 query_pool_min=0;initial_connect_retry=async;connect_timeout=10000;\
                 close_flush_timeout_millis=0;pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect async pool");

        assert!(
            p_stall.wait_for_connections(2, Duration::from_secs(5)),
            "both foreground sender and pooled orphan drainer must dial stalled primary"
        );

        let t0 = Instant::now();
        db.close();
        let close_elapsed = t0.elapsed();
        assert!(
            close_elapsed < Duration::from_secs(3),
            "db.close() with close_flush_timeout=0 must complete promptly, took {close_elapsed:?}"
        );
        assert!(
            wait_until(Duration::from_secs(3), || p_stall.disconnect_count() >= 2),
            "both blocked dial sockets (foreground + orphan) must close promptly on db.close(), got {}",
            p_stall.disconnect_count()
        );
        let t_closed = closed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("closed_at");
        let wakeup = t_closed.saturating_duration_since(t0);
        assert!(
            wakeup < Duration::from_secs(2),
            "blocked dial wakeup must be fast (< 2 s under load), took {wakeup:?}"
        );
        assert!(
            coord.wait_for_active_watches(0, Duration::from_secs(3)),
            "hub watch must close with db.close()"
        );
        assert!(
            has_sfa_files(&slot_dir),
            "Cancelled orphan teardown must preserve unconfirmed .sfa segments on disk"
        );
        assert!(
            !slot_dir.join(".last_error").exists(),
            "Cancelled orphan must exit Stopped with zero .last_error"
        );
        assert!(!slot_dir.join(".failed").exists());
    }

    // Part B1: Foreground queue is already 100% drained (`sfa_fully_delivered`)
    // while owning a stalled orphan drainer with close_flush_timeout_millis=0.
    // Teardown must NOT bypass orphan close!
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let slot_dir = seed_orphan_slot_via_temp_server(sf_dir.path(), "orphan_fg_drained_zero");

        let orphan_accepted = Gate::new();
        let orphan_closed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&orphan_accepted),
            closed_at: Arc::clone(&orphan_closed_at),
        });
        // Connection #1 (foreground prewarmed sender) succeeds immediately;
        // connection #2 (pooled orphan drainer) stalls before TLS.
        p1.push_behavior(WriteConnBehavior::default());

        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_fg_zero;drain_orphans=on;sender_pool_min=1;\
                 query_pool_min=0;connect_timeout=10000;close_flush_timeout_millis=0;\
                 pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect pool");

        // Flush and durably ACK foreground so `sfa_fully_delivered == true`.
        {
            let mut s = db.borrow_sender().expect("borrow fg sender");
            let mut buf = make_row_buffer(&db, 11);
            s.flush_buffer(&mut buf).expect("flush fg");
            s.wait(AckLevel::Durable, Duration::from_secs(5))
                .expect("fg durable");
        }
        let stop = AtomicBool::new(false);
        assert!(
            orphan_accepted.wait(Duration::from_secs(5), &stop),
            "pooled orphan drainer must be blocked mid-dial"
        );

        let t0 = Instant::now();
        db.close();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "drained-foreground pool with stalled orphan and timeout=0 must close fast, took {elapsed:?}"
        );
        assert!(
            wait_until(Duration::from_secs(3), || {
                orphan_closed_at
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            }),
            "stalled orphan dial socket must close promptly on db.close()"
        );
        let orphan_wakeup = orphan_closed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("orphan_closed_at")
            .saturating_duration_since(t0);
        assert!(
            orphan_wakeup < Duration::from_secs(2),
            "stalled orphan dial wakeup must be fast (< 2 s), took {orphan_wakeup:?}"
        );
        assert!(
            wait_until(Duration::from_secs(3), || p1.disconnect_count() >= 2),
            "both foreground and orphan sockets must close on db.close()"
        );
        assert!(
            has_sfa_files(&slot_dir),
            "Cancelled orphan teardown must preserve .sfa segments on disk"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
    }

    // Part B2a: Foreground queue is already 100% drained (`sfa_fully_delivered`)
    // with `close_flush_timeout_millis=400` and a permanently held orphan 0x02.
    // Must stop at ~400 ms (NOT 2,500 ms `OrphanDrainerPool::drop` fallback!).
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let slot_dir =
            seed_orphan_slot_via_temp_server(sf_dir.path(), "orphan_fg_drained_short_cap");

        let orphan_durable_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_gate: Some(Arc::clone(&orphan_durable_gate)),
        });
        p1.push_behavior(WriteConnBehavior::default());

        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_fg_short;drain_orphans=on;sender_pool_min=1;\
                 query_pool_min=0;connect_timeout=5000;close_flush_timeout_millis=400;\
                 pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect pool");

        {
            let mut s = db.borrow_sender().expect("borrow fg sender");
            let mut buf = make_row_buffer(&db, 21);
            s.flush_buffer(&mut buf).expect("flush fg");
            s.wait(AckLevel::Durable, Duration::from_secs(5))
                .expect("fg durable");
        }
        assert!(
            p1.wait_for_frames(2, Duration::from_secs(5)),
            "orphan drainer must transmit its unacked batch before db.close()"
        );

        let t0 = Instant::now();
        db.close();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(250) && elapsed < Duration::from_millis(2_000),
            "drained-foreground pool with close_flush_timeout=400 ms must honor 400 ms (not 2.5 s fallback), took {elapsed:?}"
        );
        assert!(
            has_sfa_files(&slot_dir),
            "unconfirmed orphan .sfa segments must remain preserved on close timeout"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
    }

    // Part B2b: Foreground queue is already 100% drained (`sfa_fully_delivered`)
    // with `close_flush_timeout_millis=5000` (4,500 ms graceful drain after the
    // 500 ms stop reserve) and orphan 0x02 released at 2,800 ms (cleanly past
    // `OrphanDrainerPool::drop`'s 2,500 ms fallback with ~1.7 s CI slack!),
    // proving `db.close()` genuinely honors `close_flush_timeout` instead of
    // falling through to Drop.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let slot_dir = seed_orphan_slot_via_temp_server(sf_dir.path(), "orphan_fg_drained_wait");

        let orphan_durable_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_gate: Some(Arc::clone(&orphan_durable_gate)),
        });
        // Connection #1 (foreground prewarmed sender) ACKs immediately;
        // connection #2 (pooled orphan drainer) waits on `orphan_durable_gate`.
        p1.push_behavior(WriteConnBehavior::default());

        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_fg_wait;drain_orphans=on;sender_pool_min=1;\
                 query_pool_min=0;connect_timeout=5000;close_flush_timeout_millis=6000;\
                 pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect pool");

        {
            let mut s = db.borrow_sender().expect("borrow fg sender");
            let mut buf = make_row_buffer(&db, 22);
            s.flush_buffer(&mut buf).expect("flush fg");
            s.wait(AckLevel::Durable, Duration::from_secs(5))
                .expect("fg durable");
        }
        // Frame 1 = foreground batch; frame 2 = orphan batch awaiting 0x02.
        assert!(
            p1.wait_for_frames(2, Duration::from_secs(5)),
            "orphan drainer must transmit its unacked batch before db.close()"
        );

        struct ReleaserGuard {
            gate: Arc<Gate>,
            handle: Option<thread::JoinHandle<()>>,
        }
        impl Drop for ReleaserGuard {
            fn drop(&mut self) {
                self.gate.open();
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
        }
        let gate_release = Arc::clone(&orphan_durable_gate);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(2_800));
            gate_release.open();
        });
        let _releaser_guard = ReleaserGuard {
            gate: Arc::clone(&orphan_durable_gate),
            handle: Some(releaser),
        };

        db.close();

        // Capture and assert orphan completion immediately upon `db.close()` return
        // (before joining `releaser`) so a premature close return can never be masked
        // by the orphan finishing asynchronously afterwards.
        let sfa_files_after_close = has_sfa_files(&slot_dir);
        let durable_acks_after_close = p1.durable_acks_sent();
        assert!(
            !sfa_files_after_close,
            "close_flush_timeout=6000 ms must wait past 2.5 s fallback for orphan drainer to drain .sfa segments before db.close() returns"
        );
        assert!(
            durable_acks_after_close >= 2,
            "both foreground and orphan batches must receive 0x02 before close returns (got {durable_acks_after_close})"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
    }

    // Part C: Exercise `drain_sfa_before_drop` directly via `drop_on_return()`
    // on an empty-queue sender (`sfa_fully_delivered == true`) owning a stalled
    // orphan drainer for BOTH `close_flush_timeout_millis=0` and `400 ms`.
    for timeout_ms in [0u64, 400u64] {
        let sf_dir = TempDir::new().expect("sf_dir");
        let slot_dir = seed_orphan_slot_via_temp_server(
            sf_dir.path(),
            &format!("orphan_drop_on_return_{timeout_ms}"),
        );

        let orphan_accepted = Gate::new();
        let orphan_closed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&orphan_accepted),
            closed_at: Arc::clone(&orphan_closed_at),
        });
        p1.push_behavior(WriteConnBehavior::default());

        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port())),
            vec![],
        );

        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=pool_dor_{timeout_ms};drain_orphans=on;\
                 sender_pool_min=0;sender_pool_max=1;query_pool_min=0;\
                 connect_timeout=10000;close_flush_timeout_millis={timeout_ms};\
                 pool_reap=manual;",
                sf_dir.path().display()
            ),
        ))
        .expect("connect pool");

        let mut s = db.borrow_sender().expect("borrow fg sender");
        let mut buf = make_row_buffer(&db, 33);
        s.flush_buffer(&mut buf).expect("flush fg");
        s.wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("fg durable");

        let stop = AtomicBool::new(false);
        assert!(
            orphan_accepted.wait(Duration::from_secs(5), &stop),
            "pooled orphan drainer must be blocked mid-dial"
        );

        s.drop_on_return();
        let t0 = Instant::now();
        drop(s);
        let elapsed = t0.elapsed();
        if timeout_ms == 0 {
            assert!(
                elapsed < Duration::from_secs(3),
                "drain_sfa_before_drop (timeout=0) must return promptly, took {elapsed:?}"
            );
        } else {
            assert!(
                elapsed >= Duration::from_millis(250) && elapsed < Duration::from_millis(2_000),
                "drain_sfa_before_drop (timeout=400 ms) must honor 400 ms (not 0 ms or 2.5 s fallback), took {elapsed:?}"
            );
        }
        assert!(
            wait_until(Duration::from_secs(3), || {
                orphan_closed_at
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            }),
            "drain_sfa_before_drop must wake and close stalled orphan socket (timeout={timeout_ms})"
        );
        assert!(
            has_sfa_files(&slot_dir),
            "unconfirmed orphan .sfa segments must remain preserved on disk"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
        db.close();
    }
}

// ===========================================================================
// Test 8 (ffi-support): Hub close <= 1,000 ms with outliving handles & fast
// blocked-dial wakeup
// ===========================================================================

#[cfg(feature = "ffi-support")]
#[test]
fn t020_hub_close_with_outliving_handles_and_blocked_dial_wakeup() {
    use questdb::ffi_support;

    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let r1 = MockQwpQueryServer::serve(ServerRole::Replica);
    let stall_accepted = Gate::new();
    let stall_closed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let p_stall = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
        hold: Duration::from_secs(10),
        accepted_gate: Arc::clone(&stall_accepted),
        closed_at: Arc::clone(&stall_closed_at),
    });

    let coord = MockPoolCoordServer::start(
        1,
        CoordProjection::Active(PrimarySpec::new(1, p1.port())),
        vec![QueryServerSpec::replica(2, r1.port())],
    );

    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;sender_pool_max=4;query_pool_min=0;query_pool_max=2;\
         initial_connect_retry=async;connect_timeout=10000;close_flush_timeout_millis=500;\
         pool_reap=manual;",
    ))
    .expect("connect pool");
    assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

    // Borrow outliving connected direct writer, connected SFA writer, and reader on P1 / R1.
    let mut outliving_direct =
        ffi_support::borrow_direct_column_sender_owned(&db).expect("outliving direct");
    let mut outliving_connected_sfa =
        ffi_support::borrow_sender_owned(&db).expect("outliving connected sfa");
    let mut init_buf = make_row_buffer(&db, 44);
    outliving_connected_sfa
        .get_mut()
        .flush_buffer(&mut init_buf)
        .expect("initial flush on outliving connected sfa");
    outliving_connected_sfa
        .get_mut()
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("initial durable on outliving connected sfa");
    let mut post_close_buf = make_row_buffer(&db, 45);
    let mut outliving_reader = ffi_support::borrow_reader_owned(&db).expect("outliving reader");
    run_one_query(outliving_reader.get_mut());

    // Switch primary to stalled P_stall and borrow an outliving async SFA
    // sender whose background runner blocks mid-dial to P_stall.
    coord.push_watch_event(
        CoordProjection::Active(PrimarySpec::new(3, p_stall.port()).with_epoch(2)),
        vec![QueryServerSpec::replica(2, r1.port())],
    );
    assert!(coord.wait_for_events_flushed(1, Duration::from_secs(2)));

    let mut outliving_stalled_sfa =
        ffi_support::borrow_sender_owned(&db).expect("outliving async sfa");
    let mut outliving_buf = make_row_buffer(&db, 88);
    let stop = AtomicBool::new(false);
    assert!(
        stall_accepted.wait(Duration::from_secs(5), &stop),
        "outliving async SFA sender must block mid-dial to P_stall"
    );

    // Close the pool while all 4 outliving handles stay alive!
    let t_close = Instant::now();
    db.close();
    let close_elapsed = t_close.elapsed();

    assert!(
        close_elapsed < Duration::from_secs(3),
        "hub close alongside outliving handles must finish promptly, took {close_elapsed:?}"
    );
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(3)),
        "shared hub watch must join during db.close()"
    );
    assert!(
        wait_until(Duration::from_secs(3), || {
            stall_closed_at
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
        }),
        "hub shutdown notification must wake blocked dial on outliving SFA handle"
    );
    let t_woken = stall_closed_at
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .expect("stall_closed_at");
    let wakeup = t_woken.saturating_duration_since(t_close);
    assert!(
        wakeup < Duration::from_secs(2),
        "blocked dial wakeup on hub close must be fast (< 2 s under load), took {wakeup:?}"
    );

    // Already-open outliving handles can still finish work on their live streams.
    assert!(outliving_direct.pool_closed());
    let mut chunk = make_chunk(&[55, 66]);
    outliving_direct
        .get_mut()
        .flush_and_wait(&mut chunk, AckLevel::Durable)
        .expect("outliving direct handle finishes on already-open socket");
    run_one_query(outliving_reader.get_mut());

    // Now disconnect P1 after pool close: when the previously-connected
    // outliving SFA handle tries to reconnect via the closed hub, it must
    // fail with ErrorCode::Cancelled (Stage 2 outliving handle contract).
    drop(outliving_direct);
    drop(p1);
    let post_disconnect_res = outliving_connected_sfa
        .get_mut()
        .flush_buffer(&mut post_close_buf)
        .and_then(|()| {
            outliving_connected_sfa
                .get_mut()
                .wait(AckLevel::Durable, Duration::from_secs(3))
        });
    let err = post_disconnect_res
        .expect_err("outliving connected handle reconnecting after db.close() must fail");
    assert_eq!(err.code(), ErrorCode::Cancelled, "{}", err.msg());

    // Outliving stalled SFA handle must surface Cancelled (hub shut down).
    let wait_res = outliving_stalled_sfa
        .get_mut()
        .flush_buffer(&mut outliving_buf)
        .and_then(|()| {
            outliving_stalled_sfa
                .get_mut()
                .wait(AckLevel::Durable, Duration::from_secs(5))
        });
    let err = wait_res.expect_err("outliving stalled SFA handle must observe hub shutdown");
    assert_eq!(err.code(), ErrorCode::Cancelled, "{}", err.msg());

    drop(outliving_connected_sfa);
    drop(outliving_stalled_sfa);
    drop(outliving_reader);
}

// ===========================================================================
// Test 9 (ffi-support): Saturating borrow_*_with_retry budget clamping
// ===========================================================================

#[cfg(feature = "ffi-support")]
#[test]
fn t020_saturating_borrow_with_retry_clamping() {
    use questdb::ffi_support;

    // Part A: budget == Duration::ZERO runs one attempt using connect_timeout
    // with zero outer retry loop (both SFA and direct column writers).
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![],
        );
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;connect_timeout=800;pool_reap=manual;",
        ))
        .expect("connect pool");

        let t0 = Instant::now();
        let err =
            match ffi_support::borrow_direct_column_sender_owned_with_retry(&db, Duration::ZERO) {
                Ok(_) => panic!("expected DiscoveryUnavailable on NoActive"),
                Err(e) => e,
            };
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "zero direct retry budget must run only one connect_timeout attempt: {:?}",
            t0.elapsed()
        );

        let t1 = Instant::now();
        let err = match ffi_support::borrow_sender_owned_with_retry(&db, Duration::ZERO) {
            Ok(_) => panic!("expected DiscoveryUnavailable on NoActive"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(
            t1.elapsed() < Duration::from_secs(4),
            "zero SFA retry budget must run only one connect_timeout attempt: {:?}",
            t1.elapsed()
        );

        db.close();
    }

    // Part B: Extreme durations (`u64::MAX` ms, `Duration::MAX`) saturate
    // safely without overflow — failing fast on terminal BindingRefused AND
    // recovering cleanly when NoActive promotes to Active(P1).
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::BindingRefused {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_refused".to_string(),
            },
            vec![],
        );
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;connect_timeout=1000;pool_reap=manual;",
        ))
        .expect("connect pool");

        for huge in [Duration::from_millis(u64::MAX), Duration::MAX] {
            let err = match ffi_support::borrow_direct_column_sender_owned_with_retry(&db, huge) {
                Ok(_) => panic!("expected DiscoveryRefused"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::DiscoveryRefused, "{}", err.msg());

            let err = match ffi_support::borrow_sender_owned_with_retry(&db, huge) {
                Ok(_) => panic!("expected DiscoveryRefused"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::DiscoveryRefused, "{}", err.msg());
        }
        db.close();
    }

    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = Arc::new(MockPoolCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![],
        ));
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;connect_timeout=2000;pool_reap=manual;",
        ))
        .expect("connect pool");

        let coord_p = Arc::clone(&coord);
        let p1_port = p1.port();
        let promoter = thread::spawn(move || {
            assert!(
                coord_p.wait_for_lookups_replied(1, Duration::from_secs(5)),
                "borrow must receive at least one NoActive lookup reply before promotion"
            );
            coord_p.push_watch_event(
                CoordProjection::Active(PrimarySpec::new(1, p1_port).with_epoch(2)),
                vec![],
            );
        });

        let mut d = ffi_support::borrow_direct_column_sender_owned_with_retry(&db, Duration::MAX)
            .expect("Duration::MAX budget must saturate safely and recover on promotion");
        promoter.join().expect("promoter");
        let mut chunk = make_chunk(&[7]);
        d.get_mut()
            .flush_and_wait(&mut chunk, AckLevel::Durable)
            .expect("flush after election");
        drop(d);
        db.close();
    }

    // Part C: Positive tighter outer budget clamps default 15,000 ms
    // `connect_timeout` on BOTH direct column borrow and SFA borrow
    // (`initial_connect_retry=off` AND `initial_connect_retry=sync` with
    // default 300 s `reconnect_max_duration`).
    {
        let coord = MockPoolCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_pending".to_string(),
            },
            vec![],
        );
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;pool_reap=manual;",
        ))
        .expect("connect pool with default 15 s connect_timeout");

        let t0 = Instant::now();
        let err = match ffi_support::borrow_direct_column_sender_owned_with_retry(
            &db,
            Duration::from_millis(1_200),
        ) {
            Ok(_) => panic!("expected DiscoveryUnavailable when budget expires"),
            Err(e) => e,
        };
        let elapsed = t0.elapsed();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(
            elapsed < Duration::from_secs(5),
            "1200 ms outer direct borrow budget must clamp default 15 s connect_timeout, took {elapsed:?}"
        );

        let t1 = Instant::now();
        let err =
            match ffi_support::borrow_sender_owned_with_retry(&db, Duration::from_millis(1_200)) {
                Ok(_) => panic!("expected DiscoveryUnavailable when SFA budget expires"),
                Err(e) => e,
            };
        let elapsed_sfa = t1.elapsed();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(
            elapsed_sfa < Duration::from_secs(5),
            "1200 ms outer SFA borrow budget (initial_connect_retry=off) must clamp default 15 s connect_timeout, took {elapsed_sfa:?}"
        );
        db.close();

        let sync_db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;initial_connect_retry=sync;pool_reap=manual;",
        ))
        .expect("connect pool with initial_connect_retry=sync");
        let t2 = Instant::now();
        let err = match ffi_support::borrow_sender_owned_with_retry(
            &sync_db,
            Duration::from_millis(1_200),
        ) {
            Ok(_) => panic!("expected DiscoveryUnavailable when sync SFA budget expires"),
            Err(e) => e,
        };
        let elapsed_sync = t2.elapsed();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
        assert!(
            elapsed_sync < Duration::from_secs(5),
            "1200 ms outer SFA borrow budget (initial_connect_retry=sync) must clamp default 300 s reconnect_max_duration, took {elapsed_sync:?}"
        );
        sync_db.close();
    }
}
