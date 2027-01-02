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

//! Public P1/pool loopback TCP + `rustls` TLS 1.3 integration test suite for
//! coordinator discovery (`wss::discovery=...`), dynamic QWP read routing,
//! `SharedDiscoveryHub` pools, and FFI `ReaderWatchStop` teardown.

#![cfg(all(feature = "sync-reader-qwp-ws", feature = "sync-sender-qwp-ws"))]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use questdb::egress::{Endpoint, Reader, ReaderConfig, ServerRole};
use questdb::{ErrorCode, QuestDb};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};

const AUTH_A: &str = "11111111-1111-4111-8111-111111111111";
const AUTH_FORK: &str = "99999999-9999-4999-8999-999999999999";
const DB_ID: &str = "33333333-3333-4333-8333-333333333333";
const STORAGE_NS: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const INTENT_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

const QWP_PROTOCOL_VERSION: u8 = 1;
const QWP_HEADER_LEN: usize = 12;
const QWP_CAP_ZONE: u32 = 0x0000_0001;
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

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    pred()
}

/// Panic-safe, timeout-bounded rendezvous replacing unguarded `std::sync::Barrier`.
/// If any participant panics or times out before arriving, peers wake immediately
/// instead of deadlocking until CI timeout.
struct Rendezvous {
    state: Mutex<(usize, bool)>,
    cv: Condvar,
    expected: usize,
}

struct RendezvousParticipant {
    rv: Arc<Rendezvous>,
    arrived: bool,
}

impl RendezvousParticipant {
    fn wait(mut self, timeout: Duration) -> bool {
        self.arrived = true;
        self.rv.wait(timeout)
    }
}

impl Drop for RendezvousParticipant {
    fn drop(&mut self) {
        if !self.arrived {
            self.rv.abort();
        }
    }
}

impl Rendezvous {
    fn new(expected: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((0, false)),
            cv: Condvar::new(),
            expected,
        })
    }

    fn participant(self: &Arc<Self>) -> RendezvousParticipant {
        RendezvousParticipant {
            rv: Arc::clone(self),
            arrived: false,
        }
    }

    fn abort(&self) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.1 = true;
        self.cv.notify_all();
    }

    fn wait(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.0 += 1;
        if st.0 >= self.expected {
            self.cv.notify_all();
            return !st.1;
        }
        while st.0 < self.expected && !st.1 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                st.1 = true;
                self.cv.notify_all();
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(st, rem)
                .unwrap_or_else(|p| p.into_inner());
            st = next;
        }
        !st.1
    }
}

// ---------------------------------------------------------------------------
// Minimal TLS / HTTP / RFC 6455 helpers for loopback mock servers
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
            conn.complete_io(&mut tcp)?;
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
        rustls::Stream::new(&mut self.conn, &mut self.tcp).read(buf)
    }
}

impl Write for ServerTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        rustls::Stream::new(&mut self.conn, &mut self.tcp).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain_writes()
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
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
        if buf.len() > 16 * 1024 {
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

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(r#""{key}":"#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

// ---------------------------------------------------------------------------
// Loopback TLS 1.3 Mock Coordinator Server (`WSS /v1/discovery`, `mc/1`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ServerSpec {
    node_id: String,
    port: u16,
    is_primary: bool,
    zone: Option<String>,
    read_ready: bool,
    generation: u64,
    endpoint_revision: u64,
}

impl ServerSpec {
    fn primary(id: u32, port: u16, zone: Option<&str>, read_ready: bool) -> Self {
        Self {
            node_id: node_uuid(id),
            port,
            is_primary: true,
            zone: zone.map(str::to_string),
            read_ready,
            generation: 1,
            endpoint_revision: 1,
        }
    }

    fn replica(id: u32, port: u16, zone: Option<&str>, read_ready: bool) -> Self {
        Self {
            node_id: node_uuid(id),
            port,
            is_primary: false,
            zone: zone.map(str::to_string),
            read_ready,
            generation: 1,
            endpoint_revision: 1,
        }
    }
}

#[derive(Clone, Debug)]
enum CoordEvent {
    Topology {
        prev_index: u64,
        next_index: u64,
        servers: Vec<ServerSpec>,
    },
    RaftFork {
        prev_index: u64,
        next_index: u64,
        servers: Vec<ServerSpec>,
    },
}

struct LookupGate {
    released: Mutex<bool>,
    cv: Condvar,
    timeout: Duration,
}

impl LookupGate {
    fn new(timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            released: Mutex::new(false),
            cv: Condvar::new(),
            timeout,
        })
    }

    fn release(&self) {
        let mut released = self.released.lock().unwrap_or_else(|p| p.into_inner());
        *released = true;
        self.cv.notify_all();
    }

    fn wait(&self, stop: &AtomicBool) {
        let deadline = Instant::now() + self.timeout;
        let mut released = self.released.lock().unwrap_or_else(|p| p.into_inner());
        while !*released && !stop.load(Ordering::Acquire) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (next, _) = self
                .cv
                .wait_timeout(released, rem)
                .unwrap_or_else(|p| p.into_inner());
            released = next;
        }
    }
}

struct CoordState {
    index: u64,
    servers: Vec<ServerSpec>,
    unavailable: bool,
    /// Optional one-shot condvar gate popped on the next lookup to hold its reply
    /// deterministically until concurrent test threads reach a synchronization point.
    lookup_gate: Option<Arc<LookupGate>>,
    /// In-flight lookup gates popped by worker threads so `MockCoordServer::drop`
    /// releases them even after `lookup_gate` has been taken.
    active_lookup_gates: Vec<Arc<LookupGate>>,
    /// Optional queue of server lists to swap in on subsequent lookups (each entry
    /// is popped on a lookup, advancing `index`).
    lookup_overrides: std::collections::VecDeque<Vec<ServerSpec>>,
    events: Vec<CoordEvent>,
}

fn cursor_json(authority_id: &str, index: u64) -> String {
    format!(
        r#"{{"authority_id":"{authority_id}","database_id":"{DB_ID}","index":"{index}","leader_id":"1","term":"1"}}"#
    )
}

fn projection_json(authority_id: &str, servers: &[ServerSpec]) -> String {
    let primary_json = if let Some(p) = servers.iter().find(|s| s.is_primary) {
        format!(
            r#"{{"binding":{{"active_intent":{{"intent_digest":"{INTENT_DIGEST}","operation_id":"op-1"}},"database_id":"{DB_ID}","endpoint_revision":"{}","epoch":"1","grant":{{"operation_id":"op-1","order":"1","owner":{{"generation":"{}","node_id":"{}"}}}},"qwp_origin":"wss://127.0.0.1:{}/","scope":{{"authority_id":"{authority_id}","cluster":"prod","storage_namespace":"{STORAGE_NS}"}},"tls_identity":"localhost"}},"outcome":"active"}}"#,
            p.endpoint_revision, p.generation, p.node_id, p.port
        )
    } else {
        r#"{"outcome":"no_active","reason":"none"}"#.to_string()
    };

    let mut srv_items = Vec::with_capacity(servers.len());
    for s in servers {
        let role = if s.is_primary { "primary" } else { "replica" };
        let zone = match &s.zone {
            Some(z) => format!(r#""{z}""#),
            None => "null".to_string(),
        };
        srv_items.push(format!(
            r#"{{"endpoint_revision":"{}","generation":"{}","node_id":"{}","qwp_origin":"wss://127.0.0.1:{}/","read_ready":{},"role":"{role}","tls_identity":"localhost","zone":{zone}}}"#,
            s.endpoint_revision, s.generation, s.node_id, s.port, s.read_ready
        ));
    }
    format!(
        r#"{{"primary":{primary_json},"servers":[{}]}}"#,
        srv_items.join(",")
    )
}

fn lookup_ok_json(request_id: &str, index: u64, servers: &[ServerSpec]) -> String {
    let cursor = cursor_json(AUTH_A, index);
    let proj = projection_json(AUTH_A, servers);
    format!(
        r#"{{"cursor":{cursor},"format":"mc/1","outcome":"ok","projection":{proj},"reason":"none","request_id":"{request_id}"}}"#
    )
}

fn lookup_unavailable_json(request_id: &str) -> String {
    format!(
        r#"{{"cursor":null,"format":"mc/1","outcome":"unavailable","projection":null,"reason":"authority_unavailable","request_id":"{request_id}"}}"#
    )
}

fn watch_snapshot_json(request_id: &str, index: u64, servers: &[ServerSpec]) -> String {
    let cursor = cursor_json(AUTH_A, index);
    let proj = projection_json(AUTH_A, servers);
    format!(
        r#"{{"cursor":{cursor},"format":"mc/1","kind":"snapshot","projection":{proj},"request_id":"{request_id}"}}"#
    )
}

fn watch_event_json(
    authority_id: &str,
    prev_index: u64,
    next_index: u64,
    servers: &[ServerSpec],
) -> String {
    let prev = cursor_json(AUTH_A, prev_index);
    let next = cursor_json(authority_id, next_index);
    let proj = projection_json(authority_id, servers);
    format!(
        r#"{{"cursor":{next},"kind":"event","payload":{proj},"previous_cursor":{prev},"stream_id":"stream-1"}}"#
    )
}

struct MockCoordServer {
    addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    state: Arc<(Mutex<CoordState>, Condvar)>,
    lookup_count: Arc<AtomicUsize>,
    watch_attach_count: Arc<AtomicUsize>,
    active_watches: Arc<AtomicUsize>,
    events_flushed: Arc<AtomicUsize>,
    watch_cv: Arc<(Mutex<()>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_handles: Vec<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockCoordServer {
    fn start(initial_servers: Vec<ServerSpec>) -> Self {
        let (v4_listener, v6_listener) = bind_dual_loopback_listeners(1024);
        let addr = v4_listener.local_addr().expect("coord local_addr");
        let v6_addr = v6_listener.as_ref().and_then(|l| l.local_addr().ok());
        let tls_cfg = load_server_tls13_config();
        let state = Arc::new((
            Mutex::new(CoordState {
                index: 1,
                servers: initial_servers,
                unavailable: false,
                lookup_gate: None,
                active_lookup_gates: Vec::new(),
                lookup_overrides: std::collections::VecDeque::new(),
                events: Vec::new(),
            }),
            Condvar::new(),
        ));
        let lookup_count = Arc::new(AtomicUsize::new(0));
        let watch_attach_count = Arc::new(AtomicUsize::new(0));
        let active_watches = Arc::new(AtomicUsize::new(0));
        let events_flushed = Arc::new(AtomicUsize::new(0));
        let watch_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let spawn_acceptor = |listener: TcpListener| {
            let tls_a = Arc::clone(&tls_cfg);
            let state_a = Arc::clone(&state);
            let lookup_a = Arc::clone(&lookup_count);
            let watch_attach_a = Arc::clone(&watch_attach_count);
            let active_w_a = Arc::clone(&active_watches);
            let events_flushed_a = Arc::clone(&events_flushed);
            let watch_cv_a = Arc::clone(&watch_cv);
            let stop_a = Arc::clone(&stop);
            let workers_a = Arc::clone(&worker_handles);
            thread::spawn(move || {
                while let Ok((tcp, _)) = accept_retry_eintr(&listener) {
                    if stop_a.load(Ordering::Acquire) {
                        break;
                    }
                    let tls = Arc::clone(&tls_a);
                    let st = Arc::clone(&state_a);
                    let lk = Arc::clone(&lookup_a);
                    let wa = Arc::clone(&watch_attach_a);
                    let aw = Arc::clone(&active_w_a);
                    let ef = Arc::clone(&events_flushed_a);
                    let wcv = Arc::clone(&watch_cv_a);
                    let stp = Arc::clone(&stop_a);
                    let join = thread::spawn(move || {
                        handle_coord_conn(tcp, &tls, &st, &lk, &wa, &aw, &ef, &wcv, &stp);
                    });
                    workers_a
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(join);
                }
            })
        };

        let mut accept_handles = Vec::with_capacity(2);
        accept_handles.push(spawn_acceptor(v4_listener));
        if let Some(v6) = v6_listener {
            accept_handles.push(spawn_acceptor(v6));
        }

        Self {
            addr,
            v6_addr,
            state,
            lookup_count,
            watch_attach_count,
            active_watches,
            events_flushed,
            watch_cv,
            stop,
            accept_handles,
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

    fn active_watches(&self) -> usize {
        self.active_watches.load(Ordering::Acquire)
    }

    fn set_unavailable(&self, unavailable: bool) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.unavailable = unavailable;
        cv.notify_all();
    }

    fn set_lookup_gate(&self, gate: Arc<LookupGate>) {
        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.lookup_gate = Some(gate);
    }

    /// Enqueue a server list to serve on the next lookup (call multiple times to
    /// control lookup #1, #2, etc. deterministically).
    fn push_lookup_override(&self, servers: Vec<ServerSpec>) {
        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.lookup_overrides.push_back(servers);
    }

    /// Advance cursor and push a `WatchFrame::Event` to all live watches.
    /// Returns the newly assigned cursor index.
    fn push_topology_update(&self, servers: Vec<ServerSpec>) -> u64 {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev = st.index;
        st.index += 1;
        let next = st.index;
        st.servers = servers.clone();
        st.events.push(CoordEvent::Topology {
            prev_index: prev,
            next_index: next,
            servers,
        });
        cv.notify_all();
        next
    }

    /// Push a conflicting-authority `WatchFrame::Event` to trigger permanent Raft-fork latching.
    fn push_raft_fork(&self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev = st.index;
        st.index += 1;
        let next = st.index;
        let servers = st.servers.clone();
        st.events.push(CoordEvent::RaftFork {
            prev_index: prev,
            next_index: next,
            servers,
        });
        cv.notify_all();
    }

    fn wait_for_lookups(&self, min_lookups: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.watch_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.lookup_count.load(Ordering::Acquire) < min_lookups {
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

    fn wait_for_events_flushed(&self, min_flushed: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.watch_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.events_flushed.load(Ordering::Acquire) < min_flushed {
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

    fn wait_for_watches(&self, min_attaches: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.watch_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.watch_attach_count.load(Ordering::Acquire) < min_attaches {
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

    fn wait_for_active_watches(&self, expected: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.watch_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.active_watches.load(Ordering::Acquire) != expected {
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
}

impl Drop for MockCoordServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let (lock, cv) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(gate) = st.lookup_gate.take() {
                gate.release();
            }
            for gate in st.active_lookup_gates.drain(..) {
                gate.release();
            }
            cv.notify_all();
        }
        let _ = TcpStream::connect(self.addr);
        if let Some(v6_addr) = self.v6_addr {
            let _ = TcpStream::connect(v6_addr);
        }
        for h in self.accept_handles.drain(..) {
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
    state: &Arc<(Mutex<CoordState>, Condvar)>,
    lookup_count: &Arc<AtomicUsize>,
    watch_attach_count: &Arc<AtomicUsize>,
    active_watches: &Arc<AtomicUsize>,
    events_flushed: &Arc<AtomicUsize>,
    watch_cv: &Arc<(Mutex<()>, Condvar)>,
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
        {
            let (lock, cv) = &**watch_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
        let (gate, unavailable, index, servers) = {
            let (lock, _) = &**state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(next_srvs) = st.lookup_overrides.pop_front() {
                st.index += 1;
                st.servers = next_srvs;
            }
            let gate = st.lookup_gate.take();
            if let Some(ref g) = gate {
                st.active_lookup_gates.push(Arc::clone(g));
            }
            (gate, st.unavailable, st.index, st.servers.clone())
        };
        if let Some(gate) = gate {
            gate.wait(stop);
            {
                let (lock, _) = &**state;
                let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
                st.active_lookup_gates.retain(|g| !Arc::ptr_eq(g, &gate));
            }
            if stop.load(Ordering::Acquire) {
                return;
            }
        }
        let body = if unavailable {
            lookup_unavailable_json(request_id)
        } else {
            lookup_ok_json(request_id, index, &servers)
        };
        let _ = write_server_ws_frame(&mut stream, 0x1, body.as_bytes());
        stream.graceful_shutdown();
        return;
    }

    if is_watch {
        struct ActiveWatchGuard<'a> {
            active: &'a AtomicUsize,
            watch_cv: &'a (Mutex<()>, Condvar),
        }
        impl Drop for ActiveWatchGuard<'_> {
            fn drop(&mut self) {
                self.active.fetch_sub(1, Ordering::AcqRel);
                let (lock, cv) = self.watch_cv;
                let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                cv.notify_all();
            }
        }

        let (unavailable, index, servers, mut event_cursor) = {
            let (lock, _) = &**state;
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            (
                st.unavailable,
                st.index,
                st.servers.clone(),
                st.events.len(),
            )
        };
        if unavailable {
            let body = lookup_unavailable_json(request_id);
            let _ = write_server_ws_frame(&mut stream, 0x1, body.as_bytes());
            stream.graceful_shutdown();
            return;
        }
        let snap = watch_snapshot_json(request_id, index, &servers);
        if write_server_ws_frame(&mut stream, 0x1, snap.as_bytes()).is_err() {
            return;
        }

        // Notify watch attachment only after capturing `event_cursor` and flushing
        // the initial snapshot so callers pushing events immediately after
        // `wait_for_watches` never race cursor capture or snapshot delivery.
        watch_attach_count.fetch_add(1, Ordering::AcqRel);
        active_watches.fetch_add(1, Ordering::AcqRel);
        {
            let (lock, cv) = &**watch_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
        let _guard = ActiveWatchGuard {
            active: active_watches,
            watch_cv,
        };

        let _ = stream.set_read_timeout(Some(Duration::from_millis(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        while !stop.load(Ordering::Acquire) {
            let pending: Option<CoordEvent> = {
                let (lock, _) = &**state;
                let st = lock.lock().unwrap_or_else(|p| p.into_inner());
                if st.unavailable {
                    // Close watch cleanly during quorum loss so hub transitions stale.
                    let _ = write_server_ws_frame(&mut stream, 0x8, &1001u16.to_be_bytes());
                    stream.graceful_shutdown();
                    return;
                }
                if event_cursor < st.events.len() {
                    let ev = st.events[event_cursor].clone();
                    event_cursor += 1;
                    Some(ev)
                } else {
                    None
                }
            };

            if let Some(ev) = pending {
                let frame = match ev {
                    CoordEvent::Topology {
                        prev_index,
                        next_index,
                        servers,
                    } => watch_event_json(AUTH_A, prev_index, next_index, &servers),
                    CoordEvent::RaftFork {
                        prev_index,
                        next_index,
                        servers,
                    } => watch_event_json(AUTH_FORK, prev_index, next_index, &servers),
                };
                if write_server_ws_frame(&mut stream, 0x1, frame.as_bytes()).is_err() {
                    return;
                }
                events_flushed.fetch_add(1, Ordering::AcqRel);
                {
                    let (lock, cv) = &**watch_cv;
                    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                    cv.notify_all();
                }
                continue;
            }

            // Poll socket briefly to detect client Close/EOF or Ping promptly
            // while preserving any partial frame bytes across read timeouts.
            match ws_reader.poll_frame(&mut stream) {
                Ok(Some((0x8, _))) => return,
                Ok(Some((0x9, ping_payload))) => {
                    if write_server_ws_frame(&mut stream, 0xA, &ping_payload).is_err() {
                        return;
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(_) => return,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Loopback TLS 1.3 Mock QWP Egress Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum MockQwpBehavior {
    ServeQueries {
        role: ServerRole,
        zone: Option<String>,
    },
    Reject421 {
        role: &'static str,
        zone: Option<String>,
    },
    /// Accept WS, send SERVER_INFO, then close TCP immediately on first QUERY_REQUEST.
    DropOnFirstQuery {
        role: ServerRole,
        zone: Option<String>,
    },
    /// Accept TCP and blackhole (never reply to TLS ClientHello) until server drops.
    Blackhole,
}

fn wrap_qwp1_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(QWP_HEADER_LEN + payload.len());
    frame.extend_from_slice(b"QWP1");
    frame.push(QWP_PROTOCOL_VERSION);
    frame.push(0); // flags
    frame.extend_from_slice(&0u16.to_le_bytes()); // table_count
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_server_info_payload(role: ServerRole, zone: Option<&str>) -> Vec<u8> {
    let caps = if zone.is_some() { QWP_CAP_ZONE } else { 0u32 };
    let mut p = vec![QWP_MSG_SERVER_INFO, role.as_u8()];
    p.extend_from_slice(&1u64.to_le_bytes()); // epoch
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&0i64.to_le_bytes()); // wall_ns
    let cluster = b"prod";
    p.extend_from_slice(&(cluster.len() as u16).to_le_bytes());
    p.extend_from_slice(cluster);
    let node = b"qdb-node";
    p.extend_from_slice(&(node.len() as u16).to_le_bytes());
    p.extend_from_slice(node);
    if let Some(z) = zone {
        p.extend_from_slice(&(z.len() as u16).to_le_bytes());
        p.extend_from_slice(z.as_bytes());
    }
    p
}

fn build_result_end_payload(rid: i64) -> Vec<u8> {
    let mut p = vec![QWP_MSG_RESULT_END];
    p.extend_from_slice(&rid.to_le_bytes());
    p.push(0); // varint final_seq = 0
    p.push(0); // varint total_rows = 0
    p
}

struct MockQwpServer {
    addr: SocketAddr,
    accept_count: Arc<AtomicUsize>,
    reject_421_count: Arc<AtomicUsize>,
    accept_cv: Arc<(Mutex<()>, Condvar)>,
    query_count: Arc<AtomicUsize>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    accept_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockQwpServer {
    fn serve(role: ServerRole, zone: Option<&str>) -> Self {
        Self::start(MockQwpBehavior::ServeQueries {
            role,
            zone: zone.map(str::to_string),
        })
    }

    fn start(behavior: MockQwpBehavior) -> Self {
        let listener = bind_loopback_listener(1024);
        let addr = listener.local_addr().expect("qwp local_addr");
        let tls_cfg = load_server_tls13_config();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let reject_421_count = Arc::new(AtomicUsize::new(0));
        let accept_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let query_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let acc_a = Arc::clone(&accept_count);
        let rej_a = Arc::clone(&reject_421_count);
        let acc_cv_a = Arc::clone(&accept_cv);
        let qry_a = Arc::clone(&query_count);
        let stop_a = Arc::clone(&stop);
        let workers_a = Arc::clone(&worker_handles);

        let accept_handle = thread::spawn(move || {
            while let Ok((tcp, _)) = accept_retry_eintr(&listener) {
                if *stop_a.0.lock().unwrap_or_else(|p| p.into_inner()) {
                    break;
                }
                acc_a.fetch_add(1, Ordering::AcqRel);
                {
                    let (lock, cv) = &*acc_cv_a;
                    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                    cv.notify_all();
                }
                let beh = behavior.clone();
                let tls = Arc::clone(&tls_cfg);
                let rej = Arc::clone(&rej_a);
                let acv = Arc::clone(&acc_cv_a);
                let qry = Arc::clone(&qry_a);
                let stp = Arc::clone(&stop_a);
                let join = thread::spawn(move || {
                    handle_qwp_conn(tcp, &tls, beh, &rej, &acv, &qry, &stp);
                });
                workers_a
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(join);
            }
        });

        Self {
            addr,
            accept_count,
            reject_421_count,
            accept_cv,
            query_count,
            stop,
            accept_handle: Some(accept_handle),
            worker_handles,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn accept_count(&self) -> usize {
        self.accept_count.load(Ordering::Acquire)
    }

    fn wait_for_accepts(&self, min_accepts: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.accept_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.accept_count.load(Ordering::Acquire) < min_accepts {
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

    fn wait_for_421_sent(&self, min_sent: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.accept_cv;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        while self.reject_421_count.load(Ordering::Acquire) < min_sent {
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

    fn query_count(&self) -> usize {
        self.query_count.load(Ordering::Acquire)
    }
}

impl Drop for MockQwpServer {
    fn drop(&mut self) {
        {
            let mut stopped = self.stop.0.lock().unwrap_or_else(|p| p.into_inner());
            *stopped = true;
            self.stop.1.notify_all();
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

fn send_qwp_handshake(
    stream: &mut ServerTlsStream,
    ws_key: &str,
    role: ServerRole,
    zone: Option<&str>,
) -> io::Result<()> {
    send_ws_101(
        stream,
        ws_key,
        &[("X-QWP-Version", "1"), ("X-QWP-Content-Encoding", "raw")],
    )?;
    let si = wrap_qwp1_frame(&build_server_info_payload(role, zone));
    write_server_ws_frame(stream, 0x2, &si)
}

fn handle_qwp_conn(
    tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    behavior: MockQwpBehavior,
    reject_421_count: &Arc<AtomicUsize>,
    accept_cv: &Arc<(Mutex<()>, Condvar)>,
    query_count: &Arc<AtomicUsize>,
    stop: &Arc<(Mutex<bool>, Condvar)>,
) {
    if matches!(behavior, MockQwpBehavior::Blackhole) {
        let mut stopped = stop.0.lock().unwrap_or_else(|p| p.into_inner());
        while !*stopped {
            stopped = stop.1.wait(stopped).unwrap_or_else(|p| p.into_inner());
        }
        drop(tcp);
        return;
    }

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

    match behavior {
        MockQwpBehavior::Blackhole => unreachable!(),
        MockQwpBehavior::Reject421 { role, zone } => {
            let zone_hdr = zone
                .as_deref()
                .map(|z| format!("X-QuestDB-Zone: {z}\r\n"))
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 421 Misdirected Request\r\n\
                 X-QuestDB-Role: {role}\r\n\
                 {zone_hdr}\
                 Content-Length: 0\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            stream.graceful_shutdown();
            reject_421_count.fetch_add(1, Ordering::AcqRel);
            let (lock, cv) = &**accept_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
        MockQwpBehavior::ServeQueries { role, zone } => {
            if send_qwp_handshake(&mut stream, ws_key, role, zone.as_deref()).is_err() {
                return;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let mut ws_reader = WsFrameReader::new();
            while !*stop.0.lock().unwrap_or_else(|p| p.into_inner()) {
                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some((0x8, _))) => break,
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
        MockQwpBehavior::DropOnFirstQuery { role, zone } => {
            if send_qwp_handshake(&mut stream, ws_key, role, zone.as_deref()).is_err() {
                return;
            }
            // Wait for QUERY_REQUEST (polling `stop` every 50 ms so drop never stalls 5 s),
            // then drop immediately without replying.
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let mut ws_reader = WsFrameReader::new();
            while !*stop.0.lock().unwrap_or_else(|p| p.into_inner()) {
                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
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

fn run_one_query(reader: &mut Reader) {
    let mut cursor = reader.execute("SELECT 1").expect("execute SELECT 1");
    assert!(
        cursor.next_batch().expect("drain query").is_none(),
        "mock server returns empty RESULT_END"
    );
}

fn expect_query_err(reader: &mut Reader, sql: &str) -> questdb::Error {
    match reader.execute(sql) {
        Ok(mut c) => match c.next_batch() {
            Ok(_) => panic!("query `{sql}` was expected to fail"),
            Err(e) => e,
        },
        Err(e) => e,
    }
}

fn wait_for_reap_eviction(db: &QuestDb, expected: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut evicted = 0;
    while Instant::now() < deadline {
        evicted += db.reap_idle();
        if evicted >= expected {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        evicted, expected,
        "reap_idle did not evict {expected} parked reader(s) within {timeout:?}"
    );
}

// ===========================================================================
// Scenario 1: 6-level routing lattice, target filtering, and strict zone policy
// ===========================================================================

#[test]
fn routing_6_level_lattice_and_strict_zone_policy() {
    let primary_az1 = MockQwpServer::serve(ServerRole::Primary, Some("az-1"));
    let replica_az2 = MockQwpServer::serve(ServerRole::Replica, Some("az-2"));
    let replica_az1_not_ready = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let replica_az1_ready = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));

    let coord = MockCoordServer::start(vec![
        ServerSpec::primary(1, primary_az1.port(), Some("az-1"), true),
        ServerSpec::replica(2, replica_az2.port(), Some("az-2"), true),
        ServerSpec::replica(3, replica_az1_not_ready.port(), Some("az-1"), false),
        ServerSpec::replica(4, replica_az1_ready.port(), Some("az-1"), true),
    ]);

    // target=any + zone=az-1 prefers read_ready=true, Same zone, Replica > Primary.
    let mut r_any = Reader::from_conf(disc_conf(
        coord.port(),
        "target=any;zone=az-1;zone_policy=prefer;",
    ))
    .expect("target=any connect");
    assert_eq!(
        r_any.current_addr(),
        &Endpoint::new("127.0.0.1", replica_az1_ready.port())
    );
    run_one_query(&mut r_any);
    drop(r_any);

    // target=primary connects strictly to Primary.
    let mut r_prim = Reader::from_conf(disc_conf(
        coord.port(),
        "target=primary;zone=az-2;zone_policy=prefer;",
    ))
    .expect("target=primary connect");
    assert_eq!(
        r_prim.current_addr(),
        &Endpoint::new("127.0.0.1", primary_az1.port())
    );
    run_one_query(&mut r_prim);
    drop(r_prim);

    // zone_policy=strict with unmatched zone fails closed with NoEligibleServer
    // and reports sorted available_zones.
    let err = match Reader::from_conf(disc_conf(
        coord.port(),
        "target=replica;zone=az-99;zone_policy=strict;",
    )) {
        Ok(_) => panic!("strict unmatched zone must fail"),
        Err(e) => e,
    };
    assert_eq!(err.code(), ErrorCode::NoEligibleServer);
    assert!(err.msg().contains("az-1"), "{}", err.msg());
    assert!(err.msg().contains("az-2"), "{}", err.msg());

    // Only Primary present + target=replica fails closed with RoleMismatch.
    let coord_prim_only = MockCoordServer::start(vec![ServerSpec::primary(
        1,
        primary_az1.port(),
        Some("az-1"),
        true,
    )]);
    let err = match Reader::from_conf(disc_conf(coord_prim_only.port(), "target=replica;")) {
        Ok(_) => panic!("target=replica with only primary must fail"),
        Err(e) => e,
    };
    assert_eq!(err.code(), ErrorCode::RoleMismatch);
}

// ===========================================================================
// Scenario 2: HTTP 421 and SERVER_INFO mismatch trigger single-flight refresh
// ===========================================================================

#[test]
fn reject_421_and_server_info_mismatch_single_flight_refresh() {
    let bad_421 = MockQwpServer::start(MockQwpBehavior::Reject421 {
        role: "REPLICA",
        zone: Some("az-1".to_string()),
    });
    let good_primary = MockQwpServer::serve(ServerRole::Primary, Some("az-1"));

    // Start with `good_primary` so prewarm parks 1 reader, attach watch, then push a
    // topology update to `bad_421` and reap the invalidated `good_primary` reader.
    // Reaping proves `hub.state.watch_connected == true` and `latest == [bad_421]`
    // with `free == 0` before spawning the two concurrent borrowers.
    let coord = MockCoordServer::start(vec![ServerSpec::primary(
        1,
        good_primary.port(),
        Some("az-1"),
        true,
    )]);
    let db = Arc::new(
        QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=1;query_pool_max=3;target=primary;pool_reap=manual;",
        ))
        .expect("discovery pool"),
    );
    assert!(
        coord.wait_for_watches(1, Duration::from_secs(3)),
        "hub watch must attach"
    );
    coord.push_topology_update(vec![ServerSpec::primary(
        2,
        bad_421.port(),
        Some("az-1"),
        true,
    )]);
    wait_for_reap_eviction(&db, 1, Duration::from_secs(3));
    assert_eq!(db.dbg_pool_counts().reader.free, 0);

    let accepts_before = bad_421.accept_count();
    let gate = LookupGate::new(Duration::from_secs(3));
    coord.set_lookup_gate(Arc::clone(&gate));
    coord.push_lookup_override(vec![ServerSpec::primary(
        3,
        good_primary.port(),
        Some("az-1"),
        true,
    )]);

    let lookups_before = coord.lookup_count();
    let rendezvous = Rendezvous::new(2);
    let mut handles = Vec::new();
    for _ in 0..2 {
        let db_c = Arc::clone(&db);
        let participant = rendezvous.participant();
        let good_port = good_primary.port();
        handles.push(thread::spawn(move || {
            assert!(
                participant.wait(Duration::from_secs(5)),
                "concurrent reader rendezvous aborted or timed out"
            );
            let mut reader = db_c.borrow_reader().expect("borrow after 421 refresh");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", good_port)
            );
            run_one_query(&mut reader);
        }));
    }
    assert!(
        bad_421.wait_for_accepts(accepts_before + 2, Duration::from_secs(3)),
        "both concurrent readers must dial bad_421"
    );
    assert!(
        bad_421.wait_for_421_sent(2, Duration::from_secs(3)),
        "bad_421 must flush HTTP 421 to both concurrent readers"
    );
    assert!(
        coord.wait_for_lookups(lookups_before + 1, Duration::from_secs(3)),
        "leader thread must issue single-flight lookup"
    );
    // Wait deterministically until both leader and follower are parked in
    // `hub.state.read_refresh` before releasing the gated lookup reply.
    assert!(
        wait_until(Duration::from_secs(3), || {
            db.dbg_read_refresh_waiters() >= 2
        }),
        "follower thread must join in-flight read_refresh before releasing gated lookup (waiters={})",
        db.dbg_read_refresh_waiters()
    );
    gate.release();

    for h in handles {
        h.join().expect("reader thread");
    }
    let lookups_delta = coord.lookup_count() - lookups_before;
    assert_eq!(
        lookups_delta, 1,
        "concurrent 421 refreshes must coalesce into 1 single-flight lookup (got {lookups_delta})"
    );
    assert!(
        bad_421.accept_count() >= accepts_before + 2,
        "both concurrent readers must have dialed bad_421 and received 421"
    );
    drop(db);

    // SERVER_INFO mismatch (accepts 101 but advertises Replica for target=primary)
    // from a confirmed-connected watch snapshot triggers 1 single-flight refresh
    // and lands on good_primary.
    let bad_si = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord_si = MockCoordServer::start(vec![ServerSpec::primary(
        10,
        good_primary.port(),
        Some("az-1"),
        true,
    )]);
    let db_si = QuestDb::connect(&disc_conf(
        coord_si.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;target=primary;pool_reap=manual;",
    ))
    .expect("discovery pool for SERVER_INFO mismatch");
    assert!(coord_si.wait_for_watches(1, Duration::from_secs(3)));
    coord_si.push_topology_update(vec![ServerSpec::primary(
        11,
        bad_si.port(),
        Some("az-1"),
        true,
    )]);
    wait_for_reap_eviction(&db_si, 1, Duration::from_secs(3));
    assert_eq!(db_si.dbg_pool_counts().reader.free, 0);

    let si_accepts_before = bad_si.accept_count();
    coord_si.push_lookup_override(vec![ServerSpec::primary(
        12,
        good_primary.port(),
        Some("az-1"),
        true,
    )]);
    let si_lookups_before = coord_si.lookup_count();
    let mut r = db_si
        .borrow_reader()
        .expect("connect after SERVER_INFO mismatch refresh");
    assert_eq!(
        r.current_addr(),
        &Endpoint::new("127.0.0.1", good_primary.port())
    );
    assert!(bad_si.accept_count() > si_accepts_before);
    run_one_query(&mut r);
    assert_eq!(coord_si.lookup_count() - si_lookups_before, 1);
    drop(r);
    db_si.close();
}

// ===========================================================================
// Scenario 3: Monotonic connect walk past 2 blackholed replicas
// ===========================================================================

#[test]
fn connect_walk_past_two_blackholed_replicas_within_budget() {
    let default_cfg = ReaderConfig::from_conf(disc_conf(19093, "")).expect("default disc config");
    assert_eq!(default_cfg.connect_timeout_ms, 15_000);

    let bh1 = MockQwpServer::start(MockQwpBehavior::Blackhole);
    let bh2 = MockQwpServer::start(MockQwpBehavior::Blackhole);
    let healthy3 = MockQwpServer::serve(ServerRole::Replica, Some("az-2"));

    // Put the two blackholed replicas in the preferred local zone `az-1` so the
    // router MUST walk both blackholed replicas before falling back to `az-2` Replica #3.
    let coord = MockCoordServer::start(vec![
        ServerSpec::replica(1, bh1.port(), Some("az-1"), true),
        ServerSpec::replica(2, bh2.port(), Some("az-1"), true),
        ServerSpec::replica(3, healthy3.port(), Some("az-2"), true),
    ]);

    let t0 = Instant::now();
    let mut reader = Reader::from_conf(disc_conf(
        coord.port(),
        "zone=az-1;zone_policy=prefer;connect_timeout=4000;auth_timeout_ms=1000;",
    ))
    .expect("walk past 2 blackholed replicas to healthy Replica #3");
    let elapsed = t0.elapsed();

    assert_eq!(
        reader.current_addr(),
        &Endpoint::new("127.0.0.1", healthy3.port())
    );
    assert!(bh1.accept_count() >= 1, "blackhole 1 must be dialed");
    assert!(bh2.accept_count() >= 1, "blackhole 2 must be dialed");
    assert!(
        elapsed < Duration::from_millis(5_500),
        "walk exceeded bounded connect budget: {elapsed:?}"
    );
    run_one_query(&mut reader);
}

// ===========================================================================
// Scenario 4: Quorum-loss fallback + stale-snapshot error annotation
// ===========================================================================

#[test]
fn quorum_loss_fallback_and_stale_snapshot_annotation() {
    let r1 = MockQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
        role: ServerRole::Replica,
        zone: Some("az-1".to_string()),
    });
    let r2 = MockQwpServer::serve(ServerRole::Replica, Some("az-2"));

    let coord = MockCoordServer::start(vec![
        ServerSpec::replica(1, r1.port(), Some("az-1"), true),
        ServerSpec::replica(2, r2.port(), Some("az-2"), true),
    ]);

    // Connect initially to preferred local Replica 1 while coordinator is healthy.
    let mut reader = Reader::from_conf(disc_conf(
        coord.port(),
        "zone=az-1;zone_policy=prefer;failover=true;failover_max_duration_ms=2000;\
         failover_backoff_initial_ms=10;failover_backoff_max_ms=50;",
    ))
    .expect("initial connect");
    assert_eq!(
        reader.current_addr(),
        &Endpoint::new("127.0.0.1", r1.port())
    );

    // Coordinator loses quorum. Mid-query failure on r1 refreshes (capped to half
    // failover budget), falls back to cached snapshot, and succeeds on r2.
    coord.set_unavailable(true);
    run_one_query(&mut reader);
    assert_eq!(
        reader.current_addr(),
        &Endpoint::new("127.0.0.1", r2.port())
    );

    // Now shut down both replicas while coordinator is in quorum loss so total
    // data-plane failure occurs on reconnect and annotates the error with
    // stale-snapshot context.
    let mut reader2 = {
        coord.set_unavailable(false);
        let r = Reader::from_conf(disc_conf(
            coord.port(),
            "zone=az-1;zone_policy=prefer;failover=true;failover_max_attempts=2;\
             failover_max_duration_ms=1000;failover_backoff_initial_ms=10;\
             failover_backoff_max_ms=20;connect_timeout=800;",
        ))
        .expect("connect reader2");
        coord.set_unavailable(true);
        r
    };
    drop(r1);
    drop(r2);
    let err = expect_query_err(&mut reader2, "SELECT 1");
    assert!(
        err.msg().contains("stale discovery snapshot"),
        "expected stale-snapshot annotation, got {:?}: {}",
        err.code(),
        err.msg()
    );

    // Cold start with no prior snapshot during quorum loss fails closed immediately
    // with DiscoveryUnavailable.
    let cold_err = match Reader::from_conf(disc_conf(coord.port(), "connect_timeout=1500;")) {
        Ok(_) => panic!("cold start under quorum loss must fail"),
        Err(e) => e,
    };
    assert_eq!(cold_err.code(), ErrorCode::DiscoveryUnavailable);
}

// ===========================================================================
// Scenario 5: <= 1 watch per pool and 0 extra reconnect lookups
// ===========================================================================

#[test]
fn pool_shares_at_most_one_watch_and_zero_reconnect_lookups() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let r2 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));

    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;query_pool_min=2;query_pool_max=4;pool_reap=manual;",
    ))
    .expect("open discovery pool");

    assert!(
        coord.wait_for_watches(1, Duration::from_secs(3)),
        "pool hub must attach single watch"
    );
    assert_eq!(coord.watch_attach_count(), 1);
    assert_eq!(coord.active_watches(), 1);

    // Borrow 4 concurrent readers and run queries.
    let mut readers = Vec::new();
    for _ in 0..4 {
        let mut r = db.borrow_reader().expect("borrow reader");
        assert_eq!(r.current_addr(), &Endpoint::new("127.0.0.1", r1.port()));
        run_one_query(&mut r);
        readers.push(r);
    }
    let lookups_before_drain = coord.lookup_count();

    // Push topology update via the single watch: r1 drains (read_ready=false) and r2 joins ready.
    coord.push_topology_update(vec![
        ServerSpec::replica(1, r1.port(), Some("az-1"), false),
        ServerSpec::replica(2, r2.port(), Some("az-1"), true),
    ]);

    // Wait briefly until watch event is received and re-run queries across all 4 readers.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        run_one_query(&mut readers[0]);
        if readers[0].current_addr() == &Endpoint::new("127.0.0.1", r2.port()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "reader 0 did not migrate to r2 via hub watch"
        );
        thread::sleep(Duration::from_millis(20));
    }
    for r in &mut readers[1..] {
        run_one_query(r);
        assert_eq!(r.current_addr(), &Endpoint::new("127.0.0.1", r2.port()));
    }

    assert_eq!(
        coord.lookup_count(),
        lookups_before_drain,
        "pooled readers must reconnect from hub watch snapshot with 0 extra lookups"
    );
    assert_eq!(
        coord.watch_attach_count(),
        1,
        "pool must maintain <= 1 coordinator watch"
    );

    drop(readers);
    db.close();
}

// ===========================================================================
// Scenario 6: sender_pool_min = 1 default parity vs explicit sender_pool_min=0
// ===========================================================================

#[test]
fn pool_sender_pool_min_default_parity_vs_explicit_zero_open() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    // Omitted sender_pool_min defaults to 1 and is permitted in discovery mode.
    // On a replica-only coordinator (NoActive primary), prewarming dials the
    // coordinator and fails with DiscoveryUnavailable instead of ConfigError.
    let err = QuestDb::connect(&disc_conf(coord.port(), "connect_timeout=1500;")).unwrap_err();
    assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
    assert!(
        coord.lookup_count() >= 1,
        "omitted sender_pool_min must attempt primary lookup instead of rejecting with ConfigError"
    );

    // Explicit sender_pool_min=1 behaves identically (dials coordinator, no ConfigError).
    let lookups_before = coord.lookup_count();
    let err = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=1;connect_timeout=1500;",
    ))
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
    assert!(coord.lookup_count() > lookups_before);

    // Explicit sender_pool_min=0 opens a read-only pool cleanly even without an
    // active primary, prewarms readers, and lets writer borrows attempt discovery.
    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;connect_timeout=1500;",
    ))
    .expect("discovery pool with sender_pool_min=0 opens");
    assert_eq!(db.dbg_pool_counts().ingress.free, 0);
    assert_eq!(db.dbg_pool_counts().reader.free, 1);

    let err = db.borrow_sender().unwrap_err();
    assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
    let err = db.borrow_direct_column_sender().unwrap_err();
    assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());

    let mut r = db.borrow_reader().expect("borrow reader");
    run_one_query(&mut r);
    drop(r);
    db.close();
}

// ===========================================================================
// Scenario 7: Manual and periodic 5 s draining-reader reaping without thrash
// ===========================================================================

#[test]
fn manual_and_periodic_draining_reader_reaping_without_sole_server_thrash() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let r2 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));

    // Part A: manual reaping + sole-server non-thrash guarantee.
    let coord_manual =
        MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);
    let db_manual = QuestDb::connect(&disc_conf(
        coord_manual.port(),
        "sender_pool_min=0;query_pool_min=2;query_pool_max=2;idle_timeout_ms=60000;pool_reap=manual;",
    ))
    .expect("manual discovery pool");
    assert!(coord_manual.wait_for_watches(1, Duration::from_secs(3)));
    assert_eq!(db_manual.dbg_pool_counts().reader.free, 2);

    // Sole server drops read_ready=false -> must NOT thrash parked readers.
    let pushed_index = coord_manual.push_topology_update(vec![ServerSpec::replica(
        1,
        r1.port(),
        Some("az-1"),
        false,
    )]);
    assert!(
        wait_until(Duration::from_secs(3), || {
            db_manual
                .dbg_discovery_snapshot_index()
                .is_some_and(|idx| idx >= pushed_index)
        }),
        "hub must apply read_ready=false snapshot index {pushed_index} (latest={:?})",
        db_manual.dbg_discovery_snapshot_index()
    );
    assert_eq!(
        db_manual.reap_idle(),
        0,
        "reap_idle must not evict parked readers on a sole non-ready server"
    );
    assert_eq!(db_manual.dbg_pool_counts().reader.free, 2);

    // Add a healthy read_ready=true replacement -> reap_idle evicts both draining
    // parked readers ignoring idle_timeout_ms=60000 and query_pool_min=2.
    coord_manual.push_topology_update(vec![
        ServerSpec::replica(1, r1.port(), Some("az-1"), false),
        ServerSpec::replica(2, r2.port(), Some("az-1"), true),
    ]);
    wait_for_reap_eviction(&db_manual, 2, Duration::from_secs(3));
    assert_eq!(db_manual.dbg_pool_counts().reader.free, 0);

    let lookups_before = coord_manual.lookup_count();
    let fresh = db_manual.borrow_reader().expect("borrow fresh on r2");
    assert_eq!(fresh.current_addr(), &Endpoint::new("127.0.0.1", r2.port()));
    assert_eq!(coord_manual.lookup_count(), lookups_before);
    drop(fresh);
    db_manual.close();

    // Part B: periodic 5 s background reaper (`pool_reap=auto`, default 60 s idle timeout).
    let coord_auto =
        MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);
    let db_auto = QuestDb::connect(&disc_conf(
        coord_auto.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;idle_timeout_ms=60000;pool_reap=auto;",
    ))
    .expect("auto-reap discovery pool");
    assert!(coord_auto.wait_for_watches(1, Duration::from_secs(3)));
    assert_eq!(db_auto.dbg_pool_counts().reader.free, 1);

    coord_auto.push_topology_update(vec![
        ServerSpec::replica(1, r1.port(), Some("az-1"), false),
        ServerSpec::replica(2, r2.port(), Some("az-1"), true),
    ]);

    // Real 5 s periodic reaper tick evicts the draining parked reader automatically.
    let auto_deadline = Instant::now() + Duration::from_secs(12);
    while db_auto.dbg_pool_counts().reader.free > 0 {
        assert!(
            Instant::now() < auto_deadline,
            "periodic 5 s reaper did not evict draining parked reader within 12 s"
        );
        thread::sleep(Duration::from_millis(50));
    }
    db_auto.close();
}

// ===========================================================================
// Scenario 8: Latched hub Raft fork rejects borrows and connected queries
// ===========================================================================

#[test]
fn latched_hub_raft_fork_rejects_borrows_and_connected_queries() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;",
    ))
    .expect("discovery pool");
    assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

    let mut connected = db.borrow_reader().expect("borrow connected reader");
    run_one_query(&mut connected);

    // Push Raft history fork via watch -> hub latches fork and stops watch.
    coord.push_raft_fork();
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(3)),
        "hub watch must stop after Raft fork"
    );

    // Assert connected query fails closed on the latched hub Raft fork.
    let err = expect_query_err(&mut connected, "SELECT 1");
    assert_eq!(err.code(), ErrorCode::ProtocolError);
    assert!(
        err.is_raft_history_fork(),
        "error must flag Raft fork: {}",
        err.msg()
    );

    // Subsequent borrows also fail closed with Raft-fork ProtocolError.
    let borrow_err = db.borrow_reader().unwrap_err();
    assert_eq!(borrow_err.code(), ErrorCode::ProtocolError);
    assert!(
        borrow_err.is_raft_history_fork(),
        "borrow error must flag Raft fork: {}",
        borrow_err.msg()
    );

    // Returning the forked reader drops it instead of recycling into `free`.
    drop(connected);
    assert_eq!(db.dbg_pool_counts().reader.free, 0);
    db.close();
}

// ===========================================================================
// Scenario 9: Two-stage close with outliving handles bounded to <= 1,000 ms
// ===========================================================================

#[test]
fn two_stage_pool_close_bounds_watch_join_under_1s() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;",
    ))
    .expect("discovery pool");
    assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

    let t0 = Instant::now();
    db.close();
    let elapsed = t0.elapsed();
    assert!(
        elapsed <= Duration::from_millis(2_000),
        "pool close exceeded 2,000 ms bound: {elapsed:?}"
    );
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(2)),
        "pool close must terminate coordinator watch"
    );
}

#[cfg(feature = "ffi-support")]
#[test]
fn two_stage_pool_close_with_outliving_owned_reader() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    let db = QuestDb::connect(&disc_conf(
        coord.port(),
        "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;",
    ))
    .expect("discovery pool");
    assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

    let mut owned = questdb::ffi_support::borrow_reader_owned(&db).expect("borrow owned reader");
    assert_eq!(
        owned.get().current_addr(),
        &Endpoint::new("127.0.0.1", r1.port())
    );

    // Stage 1: close pool while owned handle outlives it -> completes in <= 1,000 ms
    // and terminates the hub's single watch stream immediately.
    let t0 = Instant::now();
    db.close();
    let close_elapsed = t0.elapsed();
    assert!(
        close_elapsed <= Duration::from_millis(2_000),
        "two-stage pool close exceeded 2,000 ms: {close_elapsed:?}"
    );
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(2)),
        "Stage 1 close must stop coordinator watch even with outliving handle"
    );

    // Stage 2: already-open socket on outliving handle still finishes queries.
    run_one_query(owned.get_mut());

    // Once its open socket dies, mid-query failover stops immediately (Cancelled
    // does not override the original mid-query SocketError trigger), and any
    // subsequent reconnect attempt returns Cancelled directly from the closed hub.
    drop(r1);
    let mid_err = expect_query_err(owned.get_mut(), "SELECT 2");
    assert!(
        matches!(
            mid_err.code(),
            ErrorCode::SocketError | ErrorCode::Cancelled
        ),
        "unexpected mid-query error after socket drop: {:?}: {}",
        mid_err.code(),
        mid_err.msg()
    );
    let reconnect_err = expect_query_err(owned.get_mut(), "SELECT 3");
    assert_eq!(
        reconnect_err.code(),
        ErrorCode::Cancelled,
        "reconnect after hub close must fail with Cancelled, got {:?}: {}",
        reconnect_err.code(),
        reconnect_err.msg()
    );
    drop(owned);
}

// ===========================================================================
// Scenario 10: 200 concurrent 1-shot standalone CLI queries (0 watches, fast close)
// ===========================================================================

#[test]
fn concurrent_200_one_shot_standalone_cli_queries_zero_watches_fast_close() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);
    let conf = Arc::new(disc_conf(coord.port(), ""));

    const WORKERS: usize = 4;
    const QUERIES_PER_WORKER: usize = 50;
    const TOTAL: usize = WORKERS * QUERIES_PER_WORKER;

    let close_durations = Arc::new(Mutex::new(Vec::with_capacity(TOTAL)));
    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let conf_c = Arc::clone(&conf);
        let durs_c = Arc::clone(&close_durations);
        handles.push(thread::spawn(move || {
            let mut local_durs = Vec::with_capacity(QUERIES_PER_WORKER);
            for _ in 0..QUERIES_PER_WORKER {
                let mut reader = Reader::from_conf(conf_c.as_str()).expect("1-shot reader");
                run_one_query(&mut reader);
                let t0 = Instant::now();
                drop(reader);
                local_durs.push(t0.elapsed());
            }
            durs_c
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extend(local_durs);
        }));
    }

    for h in handles {
        h.join().expect("1-shot worker");
    }

    assert_eq!(r1.query_count(), TOTAL);
    assert_eq!(
        coord.watch_attach_count(),
        0,
        "200 1-shot standalone queries must open 0 coordinator watches"
    );
    assert_eq!(coord.active_watches(), 0);

    let mut durs = close_durations.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(durs.len(), TOTAL);
    durs.sort();
    let median = durs[TOTAL / 2];
    assert!(
        median < Duration::from_millis(150),
        "median 1-shot standalone close exceeded 150 ms: {median:?}"
    );
}

// ===========================================================================
// Scenario 11: Standalone lazy 2nd-query watch attachment
// ===========================================================================

#[test]
fn standalone_lazy_second_query_attaches_watch() {
    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    // Part A: Short-lived 2-query session closing before 1,000 ms attach_delay opens 0 watches
    // and drops cleanly without waiting for the full 1,000 ms delay.
    {
        let mut short_reader = Reader::from_conf(disc_conf(coord.port(), "")).expect("connect");
        run_one_query(&mut short_reader);
        assert_eq!(coord.watch_attach_count(), 0);
        run_one_query(&mut short_reader);
        let t0 = Instant::now();
        drop(short_reader);
        let close_elapsed = t0.elapsed();
        assert!(
            close_elapsed < Duration::from_millis(750),
            "delayed watch drop must cancel immediately without sleeping attach_delay: {close_elapsed:?}"
        );
        assert_eq!(
            coord.watch_attach_count(),
            0,
            "fast 2-query session closed before 1,000 ms attach_delay must open 0 watches"
        );
    }

    // Part B: Long-lived standalone reader does NOT attach a watch after query #1
    // (even past the 1,000 ms attach_delay), and attaches lazily after query #2.
    let mut reader = Reader::from_conf(disc_conf(coord.port(), "")).expect("connect");
    run_one_query(&mut reader);
    assert!(
        !coord.wait_for_watches(1, Duration::from_millis(1_150)),
        "1st query on standalone reader must not attach a watch even past attach_delay"
    );
    assert_eq!(coord.watch_attach_count(), 0);
    run_one_query(&mut reader);
    assert!(
        coord.wait_for_watches(1, Duration::from_secs(3)),
        "2nd query on standalone reader must lazily attach coordinator watch after attach_delay"
    );
    assert_eq!(coord.active_watches(), 1);
    drop(reader);
    assert!(
        coord.wait_for_active_watches(0, Duration::from_secs(2)),
        "dropping standalone reader must close its lazily attached watch"
    );
}

// ===========================================================================
// Scenario 12: Active discovered host/port accessors & failover callbacks
// ===========================================================================

#[test]
fn active_discovered_host_port_accessors() {
    let r1 = MockQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
        role: ServerRole::Replica,
        zone: Some("az-1".to_string()),
    });
    let r2 = MockQwpServer::serve(ServerRole::Replica, Some("az-2"));
    let coord = MockCoordServer::start(vec![
        ServerSpec::replica(1, r1.port(), Some("az-1"), true),
        ServerSpec::replica(2, r2.port(), Some("az-2"), true),
    ]);

    let conf = disc_conf(
        coord.port(),
        "zone=az-1;zone_policy=prefer;failover=true;failover_backoff_initial_ms=10;",
    );
    let parsed_cfg = ReaderConfig::from_conf(&conf).expect("parse discovery config");
    assert!(parsed_cfg.is_discovery());
    assert!(parsed_cfg.addrs().is_empty());
    assert_eq!(
        parsed_cfg.discovery_addrs(),
        &[format!("localhost:{}", coord.port())]
    );
    assert_eq!(parsed_cfg.url(), "");

    let mut reader = Reader::from_config(&parsed_cfg).expect("connect discovery reader");
    assert_eq!(
        reader.current_addr(),
        &Endpoint::new("127.0.0.1", r1.port())
    );

    let reset_events = Arc::new(Mutex::new(Vec::new()));
    let reset_c = Arc::clone(&reset_events);
    let progress_events = Arc::new(Mutex::new(Vec::new()));
    let progress_c = Arc::clone(&progress_events);

    {
        let mut cursor = reader
            .prepare("SELECT 1")
            .on_failover_reset(move |ev| {
                reset_c
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push((ev.failed_addr.clone(), ev.new_addr.clone()));
            })
            .on_failover_progress(move |ev| {
                progress_c
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push((ev.failed_addr.clone(), ev.new_addr.clone()));
            })
            .execute()
            .expect("execute query");
        assert_eq!(
            cursor.current_addr(),
            &Endpoint::new("127.0.0.1", r1.port())
        );
        assert!(cursor.next_batch().expect("failover to r2").is_none());
        assert_eq!(
            cursor.current_addr(),
            &Endpoint::new("127.0.0.1", r2.port())
        );
    }

    assert_eq!(
        reader.current_addr(),
        &Endpoint::new("127.0.0.1", r2.port())
    );
    let resets = reset_events.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(resets.len(), 1);
    assert_eq!(
        resets[0],
        (
            Endpoint::new("127.0.0.1", r1.port()),
            Endpoint::new("127.0.0.1", r2.port())
        )
    );
    let progresses = progress_events.lock().unwrap_or_else(|p| p.into_inner());
    assert!(!progresses.is_empty());
    assert!(
        progresses
            .iter()
            .any(|(failed, _)| failed == &Endpoint::new("127.0.0.1", r1.port()))
    );
}

// ===========================================================================
// Scenario 13: ReaderWatchStop active-cursor close (`#[cfg(feature = "ffi-support")]`)
// ===========================================================================

#[cfg(feature = "ffi-support")]
#[test]
fn ffi_support_reader_watch_stop_active_cursor_close() {
    use questdb::ffi_support::{
        ReaderWatchStop, standalone_reader_watch_stop, warn_reader_closed_with_active_cursor,
    };

    // Noop handle is safe to abort repeatedly.
    ReaderWatchStop::noop().abort();

    let r1 = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, r1.port(), Some("az-1"), true)]);

    // Part A: Abort running lazy watch while a cursor is actively borrowing `&mut Reader`.
    {
        let mut reader = Reader::from_conf(disc_conf(coord.port(), "")).expect("connect");
        let watch_stop = standalone_reader_watch_stop(&reader);
        let stats = Arc::clone(reader.stats());

        run_one_query(&mut reader);
        run_one_query(&mut reader);
        assert!(
            coord.wait_for_watches(1, Duration::from_secs(3)),
            "lazy watch must attach after 2nd query"
        );
        assert_eq!(coord.active_watches(), 1);

        // Open an active cursor (simulating FFI `qwp_reader_close` while cursor is live).
        let cursor = reader.execute("SELECT 3").expect("active cursor");
        watch_stop.abort();
        warn_reader_closed_with_active_cursor(stats.bytes_received.load(Ordering::Relaxed));

        assert!(
            coord.wait_for_active_watches(0, Duration::from_secs(2)),
            "ReaderWatchStop::abort() must stop active standalone watch even while cursor is live"
        );
        drop(cursor);
    }

    // Part B: Aborting pre-allocated watch_stop before 2nd query prevents any future lazy watch.
    {
        let attaches_before = coord.watch_attach_count();
        let mut reader = Reader::from_conf(disc_conf(coord.port(), "")).expect("connect");
        let watch_stop = standalone_reader_watch_stop(&reader);
        watch_stop.abort();

        run_one_query(&mut reader);
        run_one_query(&mut reader);
        thread::sleep(Duration::from_millis(1_150));
        assert_eq!(
            coord.watch_attach_count(),
            attaches_before,
            "aborted watch_stop must prevent future lazy watch spawns"
        );
    }

    // Part C: Pooled reader returns noop ReaderWatchStop and does NOT stop the hub watch.
    {
        let db = QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=1;query_pool_max=2;pool_reap=manual;",
        ))
        .expect("discovery pool");
        assert!(coord.wait_for_active_watches(1, Duration::from_secs(3)));

        let borrowed = db.borrow_reader().expect("borrow pooled reader");
        let pooled_stop = standalone_reader_watch_stop(&borrowed);
        pooled_stop.abort();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            coord.active_watches(),
            1,
            "pooled reader ReaderWatchStop must be noop and leave hub watch running"
        );
        drop(borrowed);
        db.close();
    }
}

// ===========================================================================
// Scenario 14: Exhaustion diagnostic tracks `connecting` slots and recovers cleanly
// ===========================================================================

#[test]
fn reader_pool_exhaustion_reports_connecting_slots_and_recovers() {
    let mut bh = Some(MockQwpServer::start(MockQwpBehavior::Blackhole));
    let healthy = MockQwpServer::serve(ServerRole::Replica, Some("az-1"));
    let bh_port = bh.as_ref().expect("blackhole").port();
    let coord = MockCoordServer::start(vec![ServerSpec::replica(1, bh_port, Some("az-1"), true)]);

    let db = Arc::new(
        QuestDb::connect(&disc_conf(
            coord.port(),
            "sender_pool_min=0;query_pool_min=0;query_pool_max=1;\
             acquire_timeout_ms=100;connect_timeout=3000;lazy_connect=true;pool_reap=manual;",
        ))
        .expect("discovery pool"),
    );
    assert!(coord.wait_for_watches(1, Duration::from_secs(3)));

    // Thread 1 claims the sole slot (`in_use=1, connecting=1`) and stalls on the blackhole.
    let db_c = Arc::clone(&db);
    let t1 = thread::spawn(move || db_c.borrow_reader().map(|_| ()));
    assert!(
        bh.as_ref()
            .expect("blackhole")
            .wait_for_accepts(1, Duration::from_secs(3)),
        "blackhole must accept thread 1's connect"
    );

    // Thread 2 (main) hits pool exhaustion while thread 1 is still connecting.
    let err = db.borrow_reader().unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidApiCall);
    assert!(
        err.msg()
            .contains("1 readers are currently in use (1 connecting)"),
        "exhaustion diagnostic must report 1 connecting slot: {}",
        err.msg()
    );

    // Dropping the blackhole closes the stalled TCP socket so thread 1 fails promptly
    // and `ReaderInUseSlot::drop` releases both `in_use` and `connecting`.
    drop(bh.take());
    assert!(
        t1.join().expect("t1 join").is_err(),
        "stalled connect on dropped blackhole must fail"
    );
    assert_eq!(db.dbg_pool_counts().reader.in_use, 0);
    assert_eq!(db.dbg_pool_counts().reader.free, 0);

    // Switch topology to `healthy`, borrow 1 live reader (`commit()` clears `connecting`),
    // and verify exhaustion now reports `(0 connecting)`.
    coord.push_topology_update(vec![ServerSpec::replica(
        2,
        healthy.port(),
        Some("az-1"),
        true,
    )]);
    assert!(coord.wait_for_events_flushed(1, Duration::from_secs(3)));

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut held = loop {
        match db.borrow_reader() {
            Ok(r) => break r,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => panic!("failed to borrow healthy reader after recovery: {e}"),
        }
    };
    assert_eq!(
        held.current_addr(),
        &Endpoint::new("127.0.0.1", healthy.port())
    );
    run_one_query(&mut held);

    let err_live = db.borrow_reader().unwrap_err();
    assert_eq!(err_live.code(), ErrorCode::InvalidApiCall);
    assert!(
        err_live
            .msg()
            .contains("1 readers are currently in use (0 connecting)"),
        "exhaustion diagnostic after commit must report 0 connecting slots: {}",
        err_live.msg()
    );
    drop(held);
    drop(db);
}
