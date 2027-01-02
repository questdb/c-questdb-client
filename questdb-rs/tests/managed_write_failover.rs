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

//! Loopback TCP + `rustls` TLS 1.3 integration tests for standalone managed
//! QWP write failover (`wss::discovery=...`):
//! - Write fencing, delayed watch attachment, election and crash recovery
//! - Seam 2 `/api/v4/write` HTTP upgrade, SAN verification, TLS CA reload,
//!   non-101 classification, `401`/`403` token refresh, and `0x02`-only pruning
//! - Quorum-loss live-socket survival and fail-closed reconnect without cached fallback,
//!   direct-column monotonic `request_timeout` and close capping, immediate
//!   `0x0C` socket drop, orphan `.sfa` preservation and `close_flush_timeout`

#![cfg(feature = "sync-sender-qwp-ws")]

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use questdb::ErrorCode;
use questdb::ingress::{AckLevel, Buffer, ConnectionEvent, ConnectionEventKind, SenderBuilder};
use questdb::token_provider::BearerTokenProvider;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use tempfile::TempDir;

const AUTH_A: &str = "11111111-1111-4111-8111-111111111111";
const DB_ID: &str = "33333333-3333-4333-8333-333333333333";
const DB_ID_2: &str = "44444444-4444-4444-8444-444444444444";
const STORAGE_NS: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const STORAGE_NS_2: &str =
    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const INTENT_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

const QWP_STATUS_OK: u8 = 0x00;
const QWP_STATUS_DURABLE_ACK: u8 = 0x02;
const QWP_STATUS_NOT_WRITABLE: u8 = 0x0C;
const QWP_STATUS_LOCAL_DURABLE_ACK: u8 = 0x0E;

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

fn load_server_tls13_config(request_optional_client_cert: bool) -> Arc<rustls::ServerConfig> {
    let cert_bytes = fs::read(tls_fixture_path("server.crt")).expect("read server.crt");
    let key_bytes = fs::read(tls_fixture_path("server.key")).expect("read server.key");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("parse server.crt");
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse server.key");

    let builder = rustls::ServerConfig::builder_with_provider(test_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 protocol versions");

    let cfg = if request_optional_client_cert {
        let ca_bytes = fs::read(tls_fixture_path("server_rootCA.pem")).expect("read rootCA");
        let mut root_store = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
            root_store
                .add(cert.expect("parse rootCA cert"))
                .expect("add rootCA cert");
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            test_crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .expect("optional client verifier");
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .expect("server cert/key with optional client auth")
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert/key")
    };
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
// Synchronization gate helper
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

fn parse_http_headers(req: &str) -> Vec<(String, String)> {
    req.lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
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

fn qwp_error_payload(status: u8, sequence: u64, msg: &str) -> Vec<u8> {
    let mut payload = vec![status];
    payload.extend_from_slice(&sequence.to_le_bytes());
    payload.extend_from_slice(&(msg.len() as u16).to_le_bytes());
    payload.extend_from_slice(msg.as_bytes());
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
// Mock Coordinator Server (`WSS /v1/discovery`, `mc/1`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PrimarySpec {
    node_id: String,
    port: u16,
    epoch: u64,
    generation: u64,
    endpoint_revision: u64,
    tls_identity: String,
    db_id: String,
    storage_ns: String,
}

impl PrimarySpec {
    fn new(id: u32, port: u16) -> Self {
        Self {
            node_id: node_uuid(id),
            port,
            epoch: 1,
            generation: 1,
            endpoint_revision: 1,
            tls_identity: "localhost".to_string(),
            db_id: DB_ID.to_string(),
            storage_ns: STORAGE_NS.to_string(),
        }
    }

    fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }

    fn with_tls_identity(mut self, tls_identity: impl Into<String>) -> Self {
        self.tls_identity = tls_identity.into();
        self
    }

    fn with_scope(mut self, db_id: &str, storage_ns: &str) -> Self {
        self.db_id = db_id.to_string();
        self.storage_ns = storage_ns.to_string();
        self
    }
}

#[derive(Clone, Debug)]
enum CoordProjection {
    Active(PrimarySpec),
    NoActive {
        database_id: Option<String>,
        reason: String,
    },
    BindingRefused {
        database_id: Option<String>,
        reason: String,
    },
}

#[derive(Clone, Debug)]
enum CoordLookupReply {
    Ok {
        index: u64,
        projection: CoordProjection,
    },
    Unavailable,
}

#[derive(Clone, Debug)]
struct CoordWatchEvent {
    prev_index: u64,
    prev_db_id: Option<String>,
    next_index: u64,
    projection: CoordProjection,
}

fn binding_canonical_json(authority_id: &str, p: &PrimarySpec) -> String {
    format!(
        r#"{{"active_intent":{{"intent_digest":"{INTENT_DIGEST}","operation_id":"op-1"}},"database_id":"{}","endpoint_revision":"{}","epoch":"{}","grant":{{"operation_id":"op-1","order":"1","owner":{{"generation":"{}","node_id":"{}"}}}},"qwp_origin":"wss://127.0.0.1:{}/","scope":{{"authority_id":"{authority_id}","cluster":"prod","storage_namespace":"{}"}},"tls_identity":"{}"}}"#,
        p.db_id,
        p.endpoint_revision,
        p.epoch,
        p.generation,
        p.node_id,
        p.port,
        p.storage_ns,
        p.tls_identity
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
        CoordProjection::Active(p) => Some(p.db_id.as_str()),
        CoordProjection::NoActive { database_id, .. }
        | CoordProjection::BindingRefused { database_id, .. } => database_id.as_deref(),
    }
}

fn projection_json(authority_id: &str, proj: &CoordProjection) -> String {
    match proj {
        CoordProjection::Active(p) => {
            let binding = binding_canonical_json(authority_id, p);
            format!(
                r#"{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{{"endpoint_revision":"{}","generation":"{}","node_id":"{}","qwp_origin":"wss://127.0.0.1:{}/","read_ready":true,"role":"primary","tls_identity":"{}","zone":null}}]}}"#,
                p.endpoint_revision, p.generation, p.node_id, p.port, p.tls_identity
            )
        }
        CoordProjection::NoActive { reason, .. } => {
            format!(r#"{{"primary":{{"outcome":"no_active","reason":"{reason}"}},"servers":[]}}"#)
        }
        CoordProjection::BindingRefused { reason, .. } => {
            format!(
                r#"{{"primary":{{"outcome":"binding_refused","reason":"{reason}"}},"servers":[]}}"#
            )
        }
    }
}

fn lookup_reply_json(request_id: &str, reply: &CoordLookupReply) -> String {
    match reply {
        CoordLookupReply::Ok { index, projection } => {
            let cur = cursor_json_opt(AUTH_A, projection_db_id(projection), *index);
            let proj = projection_json(AUTH_A, projection);
            format!(
                r#"{{"cursor":{cur},"format":"mc/1","outcome":"ok","projection":{proj},"reason":"none","request_id":"{request_id}"}}"#
            )
        }
        CoordLookupReply::Unavailable => {
            format!(
                r#"{{"cursor":null,"format":"mc/1","outcome":"unavailable","projection":null,"reason":"authority_unavailable","request_id":"{request_id}"}}"#
            )
        }
    }
}

fn watch_snapshot_json(request_id: &str, index: u64, projection: &CoordProjection) -> String {
    let cur = cursor_json_opt(AUTH_A, projection_db_id(projection), index);
    let proj = projection_json(AUTH_A, projection);
    format!(
        r#"{{"cursor":{cur},"format":"mc/1","kind":"snapshot","projection":{proj},"request_id":"{request_id}"}}"#
    )
}

fn watch_event_json(ev: &CoordWatchEvent) -> String {
    let prev = cursor_json_opt(AUTH_A, ev.prev_db_id.as_deref(), ev.prev_index);
    let next = cursor_json_opt(AUTH_A, projection_db_id(&ev.projection), ev.next_index);
    let proj = projection_json(AUTH_A, &ev.projection);
    format!(
        r#"{{"cursor":{next},"kind":"event","payload":{proj},"previous_cursor":{prev},"stream_id":"stream-1"}}"#
    )
}

struct CoordState {
    index: u64,
    projection: CoordProjection,
    unavailable: bool,
    lookup_script: VecDeque<CoordLookupReply>,
    events: Vec<CoordWatchEvent>,
    recorded_http_headers: Vec<Vec<(String, String)>>,
}

struct MockWriteCoordServer {
    addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    state: Arc<(Mutex<CoordState>, Condvar)>,
    lookup_count: Arc<AtomicUsize>,
    watch_attach_count: Arc<AtomicUsize>,
    active_watches: Arc<AtomicUsize>,
    events_flushed: Arc<AtomicUsize>,
    notify_cv: Arc<(Mutex<()>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    accept_v6_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockWriteCoordServer {
    fn start(initial_index: u64, initial_projection: CoordProjection) -> Self {
        let (listener, v6_listener) = bind_dual_loopback_listeners(1024);
        let addr = listener.local_addr().expect("coord local_addr");
        let v6_addr = v6_listener
            .as_ref()
            .map(|l| l.local_addr().expect("coord v6 local_addr"));
        let tls_cfg = load_server_tls13_config(false);
        let state = Arc::new((
            Mutex::new(CoordState {
                index: initial_index,
                projection: initial_projection,
                unavailable: false,
                lookup_script: VecDeque::new(),
                events: Vec::new(),
                recorded_http_headers: Vec::new(),
            }),
            Condvar::new(),
        ));
        let lookup_count = Arc::new(AtomicUsize::new(0));
        let watch_attach_count = Arc::new(AtomicUsize::new(0));
        let active_watches = Arc::new(AtomicUsize::new(0));
        let events_flushed = Arc::new(AtomicUsize::new(0));
        let notify_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let spawn_accept_loop = |l: TcpListener| {
            let tls_a = Arc::clone(&tls_cfg);
            let state_a = Arc::clone(&state);
            let lookup_a = Arc::clone(&lookup_count);
            let watch_attach_a = Arc::clone(&watch_attach_count);
            let active_w_a = Arc::clone(&active_watches);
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
                    let wa = Arc::clone(&watch_attach_a);
                    let aw = Arc::clone(&active_w_a);
                    let ef = Arc::clone(&events_flushed_a);
                    let ncv = Arc::clone(&notify_cv_a);
                    let stp = Arc::clone(&stop_a);
                    let join = thread::spawn(move || {
                        handle_coord_conn(tcp, &tls, &st, &lk, &wa, &aw, &ef, &ncv, &stp);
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
            watch_attach_count,
            active_watches,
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

    fn active_watches(&self) -> usize {
        self.active_watches.load(Ordering::Acquire)
    }

    fn set_unavailable(&self, unavailable: bool) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.unavailable = unavailable;
        cv.notify_all();
    }

    fn set_projection(&self, projection: CoordProjection) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.index += 1;
        st.projection = projection;
        cv.notify_all();
    }

    fn push_lookup_reply(&self, reply: CoordLookupReply) {
        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.lookup_script.push_back(reply);
    }

    fn push_watch_event(&self, projection: CoordProjection) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev_index = st.index;
        let prev_db_id = projection_db_id(&st.projection).map(str::to_string);
        st.index += 1;
        let next_index = st.index;
        st.projection = projection.clone();
        st.events.push(CoordWatchEvent {
            prev_index,
            prev_db_id,
            next_index,
            projection,
        });
        cv.notify_all();
    }

    fn recorded_http_headers(&self) -> Vec<Vec<(String, String)>> {
        let (lock, _) = &*self.state;
        lock.lock()
            .unwrap_or_else(|p| p.into_inner())
            .recorded_http_headers
            .clone()
    }

    fn wait_for_lookups(&self, min_lookups: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.lookup_count, &self.notify_cv, min_lookups, timeout)
    }

    fn wait_for_watches(&self, min_watches: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(
            &self.watch_attach_count,
            &self.notify_cv,
            min_watches,
            timeout,
        )
    }

    fn wait_for_events_flushed(&self, min_events: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.events_flushed, &self.notify_cv, min_events, timeout)
    }
}

impl Drop for MockWriteCoordServer {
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

#[allow(clippy::too_many_arguments)]
fn handle_coord_conn(
    tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    state: &Arc<(Mutex<CoordState>, Condvar)>,
    lookup_count: &Arc<AtomicUsize>,
    watch_attach_count: &Arc<AtomicUsize>,
    active_watches: &Arc<AtomicUsize>,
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
    let headers = parse_http_headers(&req);
    {
        let (lock, _) = &**state;
        lock.lock()
            .unwrap_or_else(|p| p.into_inner())
            .recorded_http_headers
            .push(headers);
    }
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
            let (lock, cv) = &**notify_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
        let reply = {
            let (lock, _) = &**state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(scripted) = st.lookup_script.pop_front() {
                scripted
            } else if st.unavailable {
                CoordLookupReply::Unavailable
            } else {
                CoordLookupReply::Ok {
                    index: st.index,
                    projection: st.projection.clone(),
                }
            }
        };
        let body = lookup_reply_json(request_id, &reply);
        let _ = write_server_ws_frame(&mut stream, 0x1, body.as_bytes());
        stream.graceful_shutdown();
        return;
    }

    struct ActiveWatchGuard<'a> {
        active: &'a AtomicUsize,
        notify_cv: &'a (Mutex<()>, Condvar),
    }
    impl Drop for ActiveWatchGuard<'_> {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::AcqRel);
            let (lock, cv) = self.notify_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
    }

    let (unavailable, index, projection, mut event_cursor) = {
        let (lock, _) = &**state;
        let st = lock.lock().unwrap_or_else(|p| p.into_inner());
        (
            st.unavailable,
            st.index,
            st.projection.clone(),
            st.events.len(),
        )
    };
    if unavailable {
        let body = lookup_reply_json(request_id, &CoordLookupReply::Unavailable);
        let _ = write_server_ws_frame(&mut stream, 0x1, body.as_bytes());
        stream.graceful_shutdown();
        return;
    }
    let snap = watch_snapshot_json(request_id, index, &projection);
    if write_server_ws_frame(&mut stream, 0x1, snap.as_bytes()).is_err() {
        return;
    }

    watch_attach_count.fetch_add(1, Ordering::AcqRel);
    active_watches.fetch_add(1, Ordering::AcqRel);
    {
        let (lock, cv) = &**notify_cv;
        let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
        cv.notify_all();
    }
    let _guard = ActiveWatchGuard {
        active: active_watches,
        notify_cv,
    };

    let _ = stream.set_read_timeout(Some(Duration::from_millis(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    while !stop.load(Ordering::Acquire) {
        let pending = {
            let (lock, _) = &**state;
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if st.unavailable {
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
            let frame = watch_event_json(&ev);
            if write_server_ws_frame(&mut stream, 0x1, frame.as_bytes()).is_err() {
                return;
            }
            events_flushed.fetch_add(1, Ordering::AcqRel);
            {
                let (lock, cv) = &**notify_cv;
                let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                cv.notify_all();
            }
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
        durable_delay: Duration,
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
        post_101_bytes: Arc<AtomicUsize>,
    },
    AbruptCloseOnAccept,
    SlowlorisUpgrade {
        byte_interval: Duration,
        total_bytes: usize,
    },
    RejectHttp {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
    },
    Hostile101 {
        override_binding: Option<String>,
        override_owned_by: Option<Option<String>>,
        post_101_bytes: Arc<AtomicUsize>,
    },
    NotWritableOnFirstFrame {
        sent_at: Arc<Mutex<Option<Instant>>>,
        eof_at: Arc<Mutex<Option<Instant>>>,
    },
    #[cfg(feature = "ffi-support")]
    PingChatterHoldDurable {
        ping_interval: Duration,
        hold_max: Duration,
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
            durable_delay: Duration::ZERO,
            durable_gate: None,
        }
    }
}

struct WriteServerState {
    default_behavior: WriteConnBehavior,
    script: VecDeque<WriteConnBehavior>,
    active_gates: Vec<Arc<Gate>>,
    recorded_headers: Vec<Vec<(String, String)>>,
    client_certs_seen: usize,
}

struct MockQwpWriteServer {
    addr: SocketAddr,
    state: Arc<Mutex<WriteServerState>>,
    connection_count: Arc<AtomicUsize>,
    disconnect_count: Arc<AtomicUsize>,
    frames_received: Arc<AtomicUsize>,
    durable_acks_sent: Arc<AtomicUsize>,
    notify_cv: Arc<(Mutex<()>, Condvar)>,
    stop: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockQwpWriteServer {
    fn start(default_behavior: WriteConnBehavior) -> Self {
        Self::start_with_options(default_behavior, false)
    }

    fn start_with_options(
        default_behavior: WriteConnBehavior,
        request_optional_client_cert: bool,
    ) -> Self {
        let listener = bind_loopback_listener(1024);
        let addr = listener.local_addr().expect("write local_addr");
        let tls_cfg = load_server_tls13_config(request_optional_client_cert);
        let mut active_gates = Vec::new();
        default_behavior.collect_gates(&mut active_gates);
        let state = Arc::new(Mutex::new(WriteServerState {
            default_behavior,
            script: VecDeque::new(),
            active_gates,
            recorded_headers: Vec::new(),
            client_certs_seen: 0,
        }));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let disconnect_count = Arc::new(AtomicUsize::new(0));
        let frames_received = Arc::new(AtomicUsize::new(0));
        let durable_acks_sent = Arc::new(AtomicUsize::new(0));
        let notify_cv = Arc::new((Mutex::new(()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let state_a = Arc::clone(&state);
        let conn_a = Arc::clone(&connection_count);
        let disc_a = Arc::clone(&disconnect_count);
        let frames_a = Arc::clone(&frames_received);
        let dacks_a = Arc::clone(&durable_acks_sent);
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
                {
                    let (lock, cv) = &*ncv_a;
                    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                    cv.notify_all();
                }
                let tls = Arc::clone(&tls_cfg);
                let st = Arc::clone(&state_a);
                let disc = Arc::clone(&disc_a);
                let frames = Arc::clone(&frames_a);
                let dacks = Arc::clone(&dacks_a);
                let ncv = Arc::clone(&ncv_a);
                let stp = Arc::clone(&stop_a);
                let join = thread::spawn(move || {
                    handle_write_conn(tcp, &tls, behavior, &st, &disc, &frames, &dacks, &ncv, &stp);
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

    fn client_certs_seen(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .client_certs_seen
    }

    fn recorded_headers(&self) -> Vec<Vec<(String, String)>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recorded_headers
            .clone()
    }

    fn wait_for_frames(&self, min_frames: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.frames_received, &self.notify_cv, min_frames, timeout)
    }

    fn wait_for_connections(&self, min_conns: usize, timeout: Duration) -> bool {
        wait_atomic_at_least(&self.connection_count, &self.notify_cv, min_conns, timeout)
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

/// Ensures a `post_101_bytes` counter initialized to `usize::MAX` never stays
/// stuck at the sentinel when a peer closes before or during `send_ws_101`.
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

#[allow(clippy::too_many_arguments)]
fn handle_write_conn(
    mut tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    behavior: WriteConnBehavior,
    state: &Arc<Mutex<WriteServerState>>,
    disconnect_count: &Arc<AtomicUsize>,
    frames_received: &Arc<AtomicUsize>,
    durable_acks_sent: &Arc<AtomicUsize>,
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
            let (lock, cv) = self.notify_cv;
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            cv.notify_all();
        }
    }

    match behavior {
        WriteConnBehavior::AbruptCloseOnAccept => {
            drop(tcp);
            return;
        }
        WriteConnBehavior::StallBeforeTls {
            hold,
            accepted_gate,
            closed_at,
        } => {
            accepted_gate.open();
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(25)));
            let deadline = Instant::now() + hold;
            let mut buf = [0u8; 64];
            // Wait until the client closes TCP (EOF / reset) or hold expires.
            while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
                match tcp.read(&mut buf) {
                    Ok(0) => {
                        *closed_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                        return;
                    }
                    Ok(_) => {
                        // Ignore client TLS ClientHello bytes without replying.
                    }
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
        _ => {}
    }

    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut stream) = ServerTlsStream::accept(tcp, tls_cfg) else {
        return;
    };
    if let Some(certs) = stream.conn.peer_certificates()
        && !certs.is_empty()
    {
        state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .client_certs_seen += certs.len();
    }
    let Ok(req) = read_http_request(&mut stream) else {
        return;
    };
    let headers = parse_http_headers(&req);
    state
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .recorded_headers
        .push(headers);

    let Some(ws_key) = extract_http_header_ci(&req, "sec-websocket-key") else {
        return;
    };
    let echoed_binding = extract_http_header_ci(&req, "x-qwp-managed-binding").unwrap_or("");
    let echoed_owned_by = extract_http_header_ci(&req, "x-qwp-owned-by");

    match behavior {
        WriteConnBehavior::SlowlorisUpgrade {
            byte_interval,
            total_bytes,
        } => {
            let wire = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n";
            for i in 0..total_bytes.min(wire.len()) {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                if stream.write_all(&wire[i..=i]).is_err() || stream.flush().is_err() {
                    return;
                }
                thread::sleep(byte_interval);
            }
        }
        WriteConnBehavior::RejectHttp {
            status,
            reason,
            headers,
        } => {
            let mut resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n");
            for (k, v) in headers {
                resp.push_str(&k);
                resp.push_str(": ");
                resp.push_str(&v);
                resp.push_str("\r\n");
            }
            resp.push_str("\r\n");
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            stream.graceful_shutdown();
        }
        WriteConnBehavior::Hostile101 {
            override_binding,
            override_owned_by,
            post_101_bytes,
        } => {
            let mut guard = Post101BytesGuard {
                counter: &post_101_bytes,
                recorded: false,
            };
            let mut extra: Vec<(&str, String)> = vec![
                ("X-QWP-Managed-Format", "mc/1".to_string()),
                ("X-QWP-Durable-Ack", "enabled".to_string()),
            ];
            let binding = override_binding.unwrap_or_else(|| echoed_binding.to_string());
            extra.push(("X-QWP-Managed-Binding", binding));
            match override_owned_by {
                Some(Some(val)) => extra.push(("X-QWP-Owned-By", val)),
                Some(None) => {}
                None => {
                    if let Some(ob) = echoed_owned_by {
                        extra.push(("X-QWP-Owned-By", ob.to_string()));
                    }
                }
            }
            let extra_refs: Vec<(&str, &str)> =
                extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
            if send_ws_101(&mut stream, ws_key, &extra_refs).is_err() {
                return;
            }
            count_post_101_bytes(&mut stream, &post_101_bytes, stop);
            guard.recorded = true;
        }
        WriteConnBehavior::GateBefore101ThenAccept {
            gate,
            upgrade_received_gate,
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
            count_post_101_bytes(&mut stream, &post_101_bytes, stop);
            guard.recorded = true;
        }
        WriteConnBehavior::NotWritableOnFirstFrame { sent_at, eof_at } => {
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
            let _disc = DiscGuard {
                disc: disconnect_count,
                notify_cv,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
            let mut ws_reader = WsFrameReader::new();
            while !stop.load(Ordering::Acquire) {
                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some((0x2, _))) => {
                        frames_received.fetch_add(1, Ordering::AcqRel);
                        notify_all(notify_cv);
                        let err_payload =
                            qwp_error_payload(QWP_STATUS_NOT_WRITABLE, 0, "primary demoted");
                        if write_server_ws_frame(&mut stream, 0x2, &err_payload).is_err() {
                            return;
                        }
                        *sent_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                        // Measure when client actually closes the socket after receiving 0x0C,
                        // ignoring local read timeouts and EINTR.
                        let wait_deadline = Instant::now() + Duration::from_secs(5);
                        let mut buf = [0u8; 32];
                        while Instant::now() < wait_deadline && !stop.load(Ordering::Acquire) {
                            match stream.read(&mut buf) {
                                Ok(0) => {
                                    *eof_at.lock().unwrap_or_else(|p| p.into_inner()) =
                                        Some(Instant::now());
                                    return;
                                }
                                Ok(_) => {}
                                Err(e)
                                    if e.kind() == io::ErrorKind::WouldBlock
                                        || e.kind() == io::ErrorKind::TimedOut
                                        || e.kind() == io::ErrorKind::Interrupted => {}
                                Err(_) => {
                                    *eof_at.lock().unwrap_or_else(|p| p.into_inner()) =
                                        Some(Instant::now());
                                    return;
                                }
                            }
                        }
                        return;
                    }
                    Ok(Some((0x9, p))) => {
                        let _ = write_server_ws_frame(&mut stream, 0xA, &p);
                    }
                    Ok(Some((0x8, _))) => return,
                    Ok(Some(_)) | Ok(None) => {}
                    Err(_) => return,
                }
            }
        }
        #[cfg(feature = "ffi-support")]
        WriteConnBehavior::PingChatterHoldDurable {
            ping_interval,
            hold_max,
        } => {
            let extra = [
                ("X-QWP-Managed-Format", "mc/1"),
                ("X-QWP-Durable-Ack", "enabled"),
                ("X-QWP-Managed-Binding", echoed_binding),
            ];
            if send_ws_101(&mut stream, ws_key, &extra).is_err() {
                return;
            }
            let _disc = DiscGuard {
                disc: disconnect_count,
                notify_cv,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
            let mut ws_reader = WsFrameReader::new();
            let mut wire_seq = 0u64;
            let mut started_chatter: Option<Instant> = None;
            let mut last_ping = Instant::now();
            while !stop.load(Ordering::Acquire) {
                if let Some(t0) = started_chatter {
                    if t0.elapsed() >= hold_max {
                        return;
                    }
                    if last_ping.elapsed() >= ping_interval {
                        if write_server_ws_frame(&mut stream, 0x9, b"hb").is_err() {
                            return;
                        }
                        last_ping = Instant::now();
                    }
                }
                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some((0x2, _))) => {
                        frames_received.fetch_add(1, Ordering::AcqRel);
                        notify_all(notify_cv);
                        let txn = (wire_seq as i64) + 1;
                        let ok = qwp_ok_payload(wire_seq, &[("tbl", txn)]);
                        wire_seq += 1;
                        if write_server_ws_frame(&mut stream, 0x2, &ok).is_err() {
                            return;
                        }
                        if started_chatter.is_none() {
                            started_chatter = Some(Instant::now());
                            last_ping = Instant::now();
                        }
                    }
                    Ok(Some((0x9, p))) => {
                        let _ = write_server_ws_frame(&mut stream, 0xA, &p);
                    }
                    Ok(Some((0xA, _))) => {}
                    Ok(Some((0x8, _))) => return,
                    Ok(Some(_)) | Ok(None) => {}
                    Err(_) => return,
                }
            }
        }
        WriteConnBehavior::AcceptAndAck {
            send_ok,
            send_local_durable,
            send_durable,
            durable_delay,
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
            let _disc = DiscGuard {
                disc: disconnect_count,
                notify_cv,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
            let mut ws_reader = WsFrameReader::new();
            let mut wire_seq = 0u64;
            let mut pending_durable: Vec<(Instant, i64)> = Vec::new();
            while !stop.load(Ordering::Acquire) {
                // Deliver any ready durable ACKs (checking both delay and optional gate).
                if send_durable && !pending_durable.is_empty() {
                    let gate_ready = durable_gate
                        .as_ref()
                        .is_none_or(|g| *g.open.lock().unwrap_or_else(|p| p.into_inner()));
                    if gate_ready {
                        let now = Instant::now();
                        let mut ready_txn: Option<i64> = None;
                        pending_durable.retain(|(ready_at, txn)| {
                            if now >= *ready_at {
                                ready_txn = Some(ready_txn.map_or(*txn, |m| m.max(*txn)));
                                false
                            } else {
                                true
                            }
                        });
                        if let Some(txn) = ready_txn {
                            let ack =
                                qwp_durable_ack_payload(QWP_STATUS_DURABLE_ACK, &[("tbl", txn)]);
                            if write_server_ws_frame(&mut stream, 0x2, &ack).is_err() {
                                return;
                            }
                            durable_acks_sent.fetch_add(1, Ordering::AcqRel);
                            notify_all(notify_cv);
                        }
                    }
                }

                match ws_reader.poll_frame(&mut stream) {
                    Ok(Some((0x2, _))) => {
                        frames_received.fetch_add(1, Ordering::AcqRel);
                        notify_all(notify_cv);
                        let txn = (wire_seq as i64) + 1;
                        if send_ok {
                            let ok = qwp_ok_payload(wire_seq, &[("tbl", txn)]);
                            if write_server_ws_frame(&mut stream, 0x2, &ok).is_err() {
                                return;
                            }
                        }
                        if send_local_durable {
                            let local = qwp_durable_ack_payload(
                                QWP_STATUS_LOCAL_DURABLE_ACK,
                                &[("tbl", txn)],
                            );
                            if write_server_ws_frame(&mut stream, 0x2, &local).is_err() {
                                return;
                            }
                        }
                        if send_durable {
                            if durable_delay.is_zero() && durable_gate.is_none() {
                                let ack = qwp_durable_ack_payload(
                                    QWP_STATUS_DURABLE_ACK,
                                    &[("tbl", txn)],
                                );
                                if write_server_ws_frame(&mut stream, 0x2, &ack).is_err() {
                                    return;
                                }
                                durable_acks_sent.fetch_add(1, Ordering::AcqRel);
                                notify_all(notify_cv);
                            } else {
                                pending_durable.push((Instant::now() + durable_delay, txn));
                            }
                        }
                        wire_seq += 1;
                    }
                    Ok(Some((0x9, p))) => {
                        if write_server_ws_frame(&mut stream, 0xA, &p).is_err() {
                            return;
                        }
                    }
                    Ok(Some((0xA, _))) => {}
                    Ok(Some((0x8, _))) => {
                        let _ = write_server_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes());
                        return;
                    }
                    Ok(Some(_)) | Ok(None) => {}
                    Err(_) => return,
                }
            }
        }
        WriteConnBehavior::StallBeforeTls { .. } | WriteConnBehavior::AbruptCloseOnAccept => {
            unreachable!()
        }
    }
}

fn count_post_101_bytes(
    stream: &mut ServerTlsStream,
    counter: &Arc<AtomicUsize>,
    stop: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut total = 0usize;
    let mut buf = [0u8; 256];
    while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = if cur == usize::MAX {
            total
        } else {
            cur.saturating_add(total)
        };
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

fn notify_all(cv_pair: &(Mutex<()>, Condvar)) {
    let (lock, cv) = cv_pair;
    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
    cv.notify_all();
}

fn make_row_buffer(sender: &questdb::ingress::Sender, table: &str, val: i64) -> Buffer {
    let mut buf = sender.new_buffer();
    buf.table(table)
        .expect("table")
        .column_i64("v", val)
        .expect("column_i64")
        .at_now()
        .expect("at_now");
    buf
}

fn seed_orphan_slot(
    coord_port: u16,
    p1: &MockQwpWriteServer,
    sf_dir: &Path,
    slot_name: &str,
) -> PathBuf {
    let frames_before = p1.frames_received();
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
    let mut buf = make_row_buffer(&sender, "orphan_tbl", 42);
    sender.flush(&mut buf).expect("seed orphan flush");
    assert!(
        p1.wait_for_frames(frames_before + 1, Duration::from_secs(5)),
        "seed orphan frame did not reach mock server"
    );
    // Drop without 0x02 durable ACK so the slot retains its unacked segment on disk.
    drop(sender);
    let slot_dir = sf_dir.join(slot_name);
    assert!(
        slot_dir.exists(),
        "seeded orphan slot must remain on disk: {}",
        slot_dir.display()
    );
    slot_dir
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

fn wait_for_file_with_prefix(path: &Path, prefix: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(content) = fs::read_to_string(path)
            && content.starts_with(prefix)
        {
            return Some(content);
        }
        if Instant::now() >= deadline {
            return fs::read_to_string(path)
                .ok()
                .filter(|c| c.starts_with(prefix));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

// ===========================================================================
// Fencing, Delayed Watch, Election & Crash Recovery
// ===========================================================================

#[test]
fn t007_lookup_only_authorization_and_binding_refused_fail_fast() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());

    // Part A: BindingRefused fails fast with DiscoveryRefused (1 lookup, 0 QWP dials).
    {
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::BindingRefused {
                database_id: Some(DB_ID.to_string()),
                reason: "catchup_refused".to_string(),
            },
        );
        let t0 = Instant::now();
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=8000;"))
            .expect("builder")
            .build()
            .expect_err("BindingRefused must fail fast");
        let elapsed = t0.elapsed();
        assert_eq!(
            err.code(),
            ErrorCode::DiscoveryRefused,
            "msg: {}",
            err.msg()
        );
        assert_eq!(
            coord.lookup_count(),
            1,
            "BindingRefused must not retry lookups"
        );
        assert_eq!(p1.connection_count(), 0);
        assert!(
            elapsed < Duration::from_secs(3),
            "BindingRefused did not fail fast: {elapsed:?}"
        );
    }

    // Part B: Quorum loss (`unavailable`) fails closed with DiscoveryUnavailable and 0 QWP dials.
    {
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        coord.set_unavailable(true);
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=800;"))
            .expect("builder")
            .build()
            .expect_err("quorum loss must fail closed");
        assert_eq!(
            err.code(),
            ErrorCode::DiscoveryUnavailable,
            "msg: {}",
            err.msg()
        );
        assert_eq!(
            p1.connection_count(),
            0,
            "quorum loss must never dial a cached primary"
        );
    }
}

#[test]
fn t007_mid_tcp_supersede_and_withdrawal_cancel_and_retry_attempt_2() {
    // Part A: Mid-TCP supersede (`Active(P1)` -> `Active(P2)`) cancels stalled P1
    // after the 1,000 ms delayed watch attaches, and Attempt #2 succeeds on P2.
    {
        let accepted_gate = Gate::new();
        let closed_at = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&accepted_gate),
            closed_at: Arc::clone(&closed_at),
        });
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let conf = disc_conf(coord.port(), "connect_timeout=10000;");
        let connect_thread =
            thread::spawn(move || SenderBuilder::from_conf(&conf).expect("builder").build());

        let stop = AtomicBool::new(false);
        assert!(
            accepted_gate.wait(Duration::from_secs(5), &stop),
            "Attempt #1 must dial P1"
        );
        assert!(
            coord.wait_for_watches(1, Duration::from_secs(5)),
            "stalled > 1,000 ms standalone connect must attach coordinator watch"
        );
        let t_supersede = Instant::now();
        coord.push_watch_event(CoordProjection::Active(
            PrimarySpec::new(2, p2.port()).with_epoch(2),
        ));
        assert!(
            coord.wait_for_events_flushed(1, Duration::from_secs(2)),
            "watch supersede event must flush"
        );

        let mut sender = connect_thread
            .join()
            .expect("connect thread")
            .expect("Attempt #2 must succeed on P2 after mid-TCP supersede");
        assert!(
            wait_until(Duration::from_secs(2), || {
                closed_at
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            }),
            "stalled P1 socket must observe client EOF after mid-TCP supersede"
        );
        let t_closed = closed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("stalled P1 closed_at timestamp");
        let cancel_elapsed = t_closed.saturating_duration_since(t_supersede);
        assert!(
            cancel_elapsed < Duration::from_secs(2),
            "mid-TCP supersede cancellation took too long: {cancel_elapsed:?}"
        );
        assert!(
            t_supersede.elapsed() < Duration::from_secs(6),
            "retry #2 should complete well before 10s stall"
        );
        assert!(
            coord.lookup_count() >= 2,
            "Attempt #2 must run fresh lookup"
        );
        assert_eq!(
            p1.frames_received(),
            0,
            "stalled P1 must receive 0 QWP bytes"
        );

        let mut buf = make_row_buffer(&sender, "supersede_t", 1);
        sender.flush(&mut buf).expect("flush to P2");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack from P2");
        assert_eq!(p2.frames_received(), 1);
    }

    // Part B: Mid-TCP withdrawal (`NoActive`) cancels stalled P1, then Attempt #2 recovers to P2.
    {
        let accepted_gate = Gate::new();
        let closed_at = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&accepted_gate),
            closed_at: Arc::clone(&closed_at),
        });
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let conf = disc_conf(coord.port(), "connect_timeout=10000;");
        let connect_thread =
            thread::spawn(move || SenderBuilder::from_conf(&conf).expect("builder").build());

        let stop = AtomicBool::new(false);
        assert!(accepted_gate.wait(Duration::from_secs(5), &stop));
        assert!(coord.wait_for_watches(1, Duration::from_secs(5)));

        // Queue Attempt #2's fresh lookup to see P2 elected after withdrawal.
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 3,
            projection: CoordProjection::Active(PrimarySpec::new(2, p2.port()).with_epoch(2)),
        });
        let t_withdraw = Instant::now();
        coord.push_watch_event(CoordProjection::NoActive {
            database_id: Some(DB_ID.to_string()),
            reason: "boot_pending".to_string(),
        });
        assert!(coord.wait_for_events_flushed(1, Duration::from_secs(2)));

        let mut sender = connect_thread
            .join()
            .expect("connect thread")
            .expect("Attempt #2 must recover to P2 after withdrawal");
        assert!(
            wait_until(Duration::from_secs(2), || {
                closed_at
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
            }),
            "stalled P1 socket must observe client EOF after mid-TCP withdrawal"
        );
        let t_closed = closed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("stalled P1 closed_at timestamp");
        let cancel_elapsed = t_closed.saturating_duration_since(t_withdraw);
        assert!(
            cancel_elapsed < Duration::from_secs(2),
            "mid-TCP withdrawal cancellation took too long: {cancel_elapsed:?}"
        );
        assert!(
            t_withdraw.elapsed() < Duration::from_secs(6),
            "withdrawal retry #2 should complete well before 10s stall"
        );
        assert!(
            coord.lookup_count() >= 2,
            "Attempt #2 after withdrawal must run fresh lookup"
        );
        let mut buf = make_row_buffer(&sender, "withdraw_t", 2);
        sender.flush(&mut buf).expect("flush to P2");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack from P2");
        assert_eq!(p1.frames_received(), 0);
        assert_eq!(p2.frames_received(), 1);
    }
}

#[test]
fn t007_post_101_commit_race_sends_zero_qwp_bytes() {
    // Race HTTP 101 release directly against watch supersede with zero
    // artificial head start on round 0. If the OS schedules HTTP 101 and
    // commit_before_write strictly before the watch thread observes the event,
    // P1 is legitimately committed (not yet superseded); drop and re-run a
    // tight race round so we deterministically verify a supersede-wins round.
    let mut verified_supersede = false;
    for &delay_ms in &[0u64, 15, 50, 150, 350] {
        let release_101 = Gate::new();
        let upgrade_received = Gate::new();
        let p1_post_101_bytes = Arc::new(AtomicUsize::new(usize::MAX));

        let p1 = MockQwpWriteServer::start(WriteConnBehavior::GateBefore101ThenAccept {
            gate: Arc::clone(&release_101),
            upgrade_received_gate: Arc::clone(&upgrade_received),
            post_101_bytes: Arc::clone(&p1_post_101_bytes),
        });
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let conf = disc_conf(coord.port(), "connect_timeout=10000;");
        let connect_thread =
            thread::spawn(move || SenderBuilder::from_conf(&conf).expect("builder").build());

        let stop = AtomicBool::new(false);
        assert!(
            upgrade_received.wait(Duration::from_secs(5), &stop),
            "P1 must receive /api/v4/write upgrade request"
        );
        assert!(
            coord.wait_for_watches(1, Duration::from_secs(5)),
            "watch must attach while P1 holds 101"
        );

        // Supersede P1 via watch right as P1 sends HTTP 101.
        coord.push_watch_event(CoordProjection::Active(
            PrimarySpec::new(2, p2.port()).with_epoch(2),
        ));
        assert!(coord.wait_for_events_flushed(1, Duration::from_secs(2)));
        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        release_101.open();

        let mut sender = connect_thread
            .join()
            .expect("connect thread")
            .expect("connect must succeed on P2 (or pre-supersede P1)");

        if p2.connection_count() == 0 {
            // P1 committed before the watch thread observed the supersede event.
            drop(sender);
            continue;
        }

        let mut buf = make_row_buffer(&sender, "post_101_t", 7);
        sender.flush(&mut buf).expect("flush to P2");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack from P2");

        assert!(
            wait_until(Duration::from_secs(3), || {
                p1_post_101_bytes.load(Ordering::Acquire) != usize::MAX
            }),
            "P1 connection must close promptly"
        );
        assert_eq!(
            p1_post_101_bytes.load(Ordering::Acquire),
            0,
            "superseded post-101 primary must receive 0 QWP bytes"
        );
        assert_eq!(p2.frames_received(), 1);
        verified_supersede = true;
        break;
    }
    assert!(
        verified_supersede,
        "expected watch supersede to reject P1 and fail over to P2 within 5 race rounds"
    );
}

#[test]
fn t007_out_of_order_pre_bind_no_active_and_matching_active() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    // Attempt #1 fails with retriable 409 so Attempt #2 and #3 run against the same fencer.
    p1.push_behavior(WriteConnBehavior::RejectHttp {
        status: 409,
        reason: "Conflict",
        headers: vec![("X-QuestDB-Error-Code".to_string(), "superseded".to_string())],
    });

    let spec1 = PrimarySpec::new(1, p1.port());
    let coord = MockWriteCoordServer::start(10, CoordProjection::Active(spec1.clone()));
    // Lookup #1: index=10, Active(P1) -> advances high_water to index=10, hits 409 on P1.
    coord.push_lookup_reply(CoordLookupReply::Ok {
        index: 10,
        projection: CoordProjection::Active(spec1.clone()),
    });
    // Lookup #2: out-of-order pre-bind (index=5, database_id=null, NoActive) -> valid
    // historical prefix, MUST retry as DiscoveryUnavailable instead of Raft-fork ProtocolError.
    coord.push_lookup_reply(CoordLookupReply::Ok {
        index: 5,
        projection: CoordProjection::NoActive {
            database_id: None,
            reason: "boot_pending".to_string(),
        },
    });
    // Lookup #3: out-of-order (index=8, database_id=DB_ID, Active(P1)) matching high_water binding
    // -> MUST be permitted and connect to P1.
    coord.push_lookup_reply(CoordLookupReply::Ok {
        index: 8,
        projection: CoordProjection::Active(spec1),
    });

    let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=8000;"))
        .expect("builder")
        .build()
        .expect("out-of-order pre-bind NoActive + matching Active must succeed");
    assert_eq!(coord.lookup_count(), 3);
    let mut buf = make_row_buffer(&sender, "ooo_t", 9);
    sender.flush(&mut buf).expect("flush");
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("durable ack");
    assert_eq!(p1.frames_received(), 1);
}

#[test]
fn t007_concurrent_200_fast_standalone_connects_zero_watches_fast_close() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
    let conf = Arc::new(disc_conf(coord.port(), "connect_timeout=10000;"));

    const WORKERS: usize = 4;
    const CONNECTS_PER_WORKER: usize = 50;
    const TOTAL: usize = WORKERS * CONNECTS_PER_WORKER;

    let close_durations = Arc::new(Mutex::new(Vec::with_capacity(TOTAL)));
    let mut handles = Vec::with_capacity(WORKERS);
    for w in 0..WORKERS {
        let conf_c = Arc::clone(&conf);
        let durs_c = Arc::clone(&close_durations);
        handles.push(thread::spawn(move || {
            let mut local_durs = Vec::with_capacity(CONNECTS_PER_WORKER);
            for i in 0..CONNECTS_PER_WORKER {
                let mut sender = SenderBuilder::from_conf(conf_c.as_str())
                    .expect("builder")
                    .build()
                    .expect("fast standalone managed connect");
                let mut buf = make_row_buffer(&sender, "fast_200", (w * 100 + i) as i64);
                sender.flush(&mut buf).expect("flush");
                sender
                    .wait(AckLevel::Durable, Duration::from_secs(5))
                    .expect("durable ack");
                let t0 = Instant::now();
                drop(sender);
                local_durs.push(t0.elapsed());
            }
            durs_c
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extend(local_durs);
        }));
    }

    for h in handles {
        h.join().expect("fast connect worker");
    }

    assert_eq!(p1.frames_received(), TOTAL);
    assert_eq!(
        coord.watch_attach_count(),
        0,
        "200 fast standalone connects (< 1,000 ms) must open 0 coordinator watches"
    );
    assert_eq!(coord.active_watches(), 0);

    let mut durs = close_durations.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(durs.len(), TOTAL);
    durs.sort();
    let median = durs[TOTAL / 2];
    assert!(
        median < Duration::from_millis(250),
        "median standalone close unexpectedly slow: {median:?}"
    );
}

#[test]
fn t007_election_and_abrupt_primary_crash_recovery_within_clamped_budget() {
    // Part A: 2 s election recovery under default 15 s connect_timeout.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "boot_pending".to_string(),
            },
        );
        let p1_port = p1.port();
        let coord_port = coord.port();
        let conf = disc_conf(coord_port, ""); // Default connect_timeout = 15,000 ms.
        let connect_thread =
            thread::spawn(move || SenderBuilder::from_conf(&conf).expect("builder").build());

        assert!(coord.wait_for_lookups(2, Duration::from_secs(5)));
        thread::sleep(Duration::from_millis(1_800));
        coord.set_projection(CoordProjection::Active(PrimarySpec::new(1, p1_port)));

        let mut sender = connect_thread
            .join()
            .expect("election thread")
            .expect("2 s election must recover within default 15 s budget");
        let mut buf = make_row_buffer(&sender, "elect_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
        assert_eq!(p1.frames_received(), 1);
    }

    // Part B: Abrupt primary crash on initial connect recovers to new primary P2.
    {
        let p1_dead = MockQwpWriteServer::start(WriteConnBehavior::AbruptCloseOnAccept);
        let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1_dead.port())),
        );
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 1,
            projection: CoordProjection::Active(PrimarySpec::new(1, p1_dead.port())),
        });
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 2,
            projection: CoordProjection::Active(PrimarySpec::new(2, p2.port()).with_epoch(2)),
        });

        let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=8000;"))
            .expect("builder")
            .build()
            .expect("abrupt primary crash on initial connect must recover to P2");
        assert!(p1_dead.connection_count() >= 1);
        let mut buf = make_row_buffer(&sender, "crash_t", 2);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
        assert_eq!(p2.frames_received(), 1);
    }

    // Part C: Explicit tighter connect_timeout clamps the default 15 s budget.
    {
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: Some(DB_ID.to_string()),
                reason: "boot_pending".to_string(),
            },
        );
        let t0 = Instant::now();
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=800;"))
            .expect("builder")
            .build()
            .expect_err("tight connect_timeout must fail closed");
        let elapsed = t0.elapsed();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);
        assert!(
            elapsed < Duration::from_secs(5),
            "connect_timeout=800 did not clamp 15 s default: {elapsed:?}"
        );
    }
}

// ===========================================================================
// Upgrade, SAN, TLS, Non-101 Classification, Auth & Durable ACKs
// ===========================================================================

#[test]
fn t011_san_mismatch_tls_error_zero_qwp_bytes() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    // server.crt has SAN=DNS:localhost; advertise a mismatched binding.tls_identity.
    let coord = MockWriteCoordServer::start(
        1,
        CoordProjection::Active(
            PrimarySpec::new(1, p1.port()).with_tls_identity("wrong-primary.internal"),
        ),
    );
    let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
        .expect("builder")
        .build()
        .expect_err("SAN mismatch must fail with TlsError");
    assert_eq!(err.code(), ErrorCode::TlsError, "msg: {}", err.msg());
    assert!(!err.is_raft_history_fork());
    assert!(
        coord.lookup_count() >= 1,
        "coordinator lookup must succeed before data-plane SAN verification"
    );
    assert!(
        p1.connection_count() >= 1,
        "SAN mismatch must occur during data-plane TLS handshake to P1"
    );
    assert!(
        p1.recorded_headers().is_empty(),
        "SAN mismatch must abort TLS handshake before any HTTP upgrade request"
    );
    assert_eq!(
        p1.frames_received(),
        0,
        "SAN mismatch must send 0 QWP bytes"
    );
}

#[test]
fn t011_reverse_tls13_certificate_request_sends_zero_client_certs() {
    let temp = TempDir::new().expect("tempdir");
    let cert_path = temp.path().join("client.crt");
    let key_path = temp.path().join("client.key");
    let ca_path = temp.path().join("coord_ca.pem");
    fs::write(
        &cert_path,
        fs::read(tls_fixture_path("server.crt")).expect("read cert"),
    )
    .expect("write cert");
    fs::write(
        &key_path,
        fs::read(tls_fixture_path("server.key")).expect("read key"),
    )
    .expect("write key");
    fs::write(
        &ca_path,
        fs::read(tls_fixture_path("server_rootCA.pem")).expect("read ca"),
    )
    .expect("write ca");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }

    // QuestDB mock primary actively sends a TLS 1.3 CertificateRequest during handshake.
    let p1 = MockQwpWriteServer::start_with_options(WriteConnBehavior::default(), true);
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));

    // Omit `tls_roots` so data plane falls back to `discovery_tls_roots`, while
    // coordinator mTLS credentials (`discovery_tls_cert` + `discovery_tls_key`) are configured.
    let conf = format!(
        "wss::discovery=localhost:{};discovery_tls_roots={};discovery_tls_cert={};discovery_tls_key={};connect_timeout=5000;",
        coord.port(),
        ca_path.display(),
        cert_path.display(),
        key_path.display()
    );
    let mut sender = SenderBuilder::from_conf(&conf)
        .expect("builder")
        .build()
        .expect("connect with discovery_tls_roots fallback");
    let mut buf = make_row_buffer(&sender, "no_client_cert_t", 1);
    sender.flush(&mut buf).expect("flush");
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("durable ack");

    assert_eq!(
        p1.client_certs_seen(),
        0,
        "/api/v4/write must send zero client certificates even when server sends CertificateRequest"
    );
    let write_reqs = p1.recorded_headers();
    assert!(!write_reqs.is_empty());
    let first_req = &write_reqs[0];
    assert!(
        first_req
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-qwp-managed-format") && v == "mc/1"),
        "missing X-QWP-Managed-Format: mc/1"
    );
    assert!(
        first_req
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-qwp-request-durable-ack") && v == "true"),
        "missing X-QWP-Request-Durable-Ack: true"
    );
    assert!(
        first_req
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-qwp-managed-binding")),
        "missing X-QWP-Managed-Binding"
    );
    assert!(
        !first_req.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("x-questdb-identity")
                || k.eq_ignore_ascii_case("x-questdb-authority")
        }),
        "/api/v4/write must never send coordinator identity/authority headers"
    );
}

#[test]
fn t011_corrupt_tls_roots_fallback_retains_last_working_ca() {
    let temp = TempDir::new().expect("tempdir");
    let dp_ca_path = temp.path().join("dp_ca.pem");
    let coord_ca_path = temp.path().join("coord_ca.pem");
    let ca_bytes = fs::read(tls_fixture_path("server_rootCA.pem")).expect("read rootCA");
    fs::write(&dp_ca_path, &ca_bytes).expect("write dp_ca");
    fs::write(&coord_ca_path, &ca_bytes).expect("write coord_ca");

    let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));

    let conf = format!(
        "wss::discovery=localhost:{};tls_roots={};discovery_tls_roots={};connect_timeout=5000;",
        coord.port(),
        dp_ca_path.display(),
        coord_ca_path.display()
    );
    let mut sender = SenderBuilder::from_conf(&conf)
        .expect("builder")
        .build()
        .expect("initial connect");

    // First flush succeeds on P1.
    let mut buf1 = make_row_buffer(&sender, "ca_fallback_t", 1);
    sender.flush(&mut buf1).expect("flush 1");
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("durable ack 1");
    assert_eq!(p1.frames_received(), 1);

    // Corrupt data-plane tls_roots on disk before failover reconnect.
    fs::write(&dp_ca_path, b"not-a-valid-pem-ca-bundle").expect("corrupt dp_ca");

    // Switch coordinator to P2 and drop P1 so the writer reconnects through TlsRootsReloader.
    coord.set_projection(CoordProjection::Active(
        PrimarySpec::new(2, p2.port()).with_epoch(2),
    ));
    drop(p1);

    let mut buf2 = make_row_buffer(&sender, "ca_fallback_t", 2);
    sender.flush(&mut buf2).expect("flush 2");
    sender
        .wait(AckLevel::Durable, Duration::from_secs(8))
        .expect("reconnect must retain last working CA after corrupt tls_roots rotation");
    assert!(p2.frames_received() >= 1);
}

#[test]
fn t011_slowloris_upgrade_bounded_by_auth_timeout() {
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::SlowlorisUpgrade {
        byte_interval: Duration::from_millis(250),
        total_bytes: 40,
    });
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
    let t0 = Instant::now();
    // auth_timeout=400 bounds each slowloris upgrade read inside connect_timeout=3000.
    let err = SenderBuilder::from_conf(disc_conf(
        coord.port(),
        "connect_timeout=3000;auth_timeout=400;",
    ))
    .expect("builder")
    .build()
    .expect_err("slowloris upgrade must time out");
    let elapsed = t0.elapsed();
    assert!(
        matches!(
            err.code(),
            ErrorCode::ConnectTimeout | ErrorCode::SocketError
        ),
        "unexpected error code {:?}: {}",
        err.code(),
        err.msg()
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "slowloris upgrade exceeded bounded budget: {elapsed:?}"
    );
    assert!(
        p1.connection_count() >= 2,
        "expected auth_timeout=400 to abort slowloris attempt #1 and retry within 3000 ms, saw {} conns",
        p1.connection_count()
    );
}

#[test]
fn t011_hostile_101_echoes_and_owned_by_validation() {
    // Part A: Modified binding on 101 reports exact mismatch_field ("epoch"), sends 0 QWP bytes,
    // and is retriable (retried cleanly to valid 101 on Attempt #2).
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let bad_binding_json =
            binding_canonical_json(AUTH_A, &PrimarySpec::new(1, p1.port()).with_epoch(99));
        let bad_binding_b64 = Base64UrlUnpadded::encode_string(bad_binding_json.as_bytes());
        let post_bytes = Arc::new(AtomicUsize::new(usize::MAX));
        p1.push_behavior(WriteConnBehavior::Hostile101 {
            override_binding: Some(bad_binding_b64.clone()),
            override_owned_by: None,
            post_101_bytes: Arc::clone(&post_bytes),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=8000;"))
            .expect("builder")
            .build()
            .expect("retriable hostile 101 must recover on Attempt #2");
        assert!(wait_until(Duration::from_secs(2), || {
            post_bytes.load(Ordering::Acquire) != usize::MAX
        }));
        assert_eq!(post_bytes.load(Ordering::Acquire), 0);
        assert_eq!(p1.connection_count(), 2);
        let mut buf = make_row_buffer(&sender, "hostile_101_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");

        // Verify exact mismatch_field when every attempt returns the modified binding.
        let p_bad_post_bytes = Arc::new(AtomicUsize::new(usize::MAX));
        let p_bad = MockQwpWriteServer::start(WriteConnBehavior::Hostile101 {
            override_binding: Some(bad_binding_b64),
            override_owned_by: None,
            post_101_bytes: Arc::clone(&p_bad_post_bytes),
        });
        let coord_bad = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p_bad.port())),
        );
        let err = SenderBuilder::from_conf(disc_conf(coord_bad.port(), "connect_timeout=1500;"))
            .expect("builder")
            .build()
            .expect_err("persistent binding mismatch must fail");
        assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused);
        let refusal = err
            .managed_handshake_refusal()
            .expect("structured refusal present");
        assert!(refusal.is_retriable());
        assert_eq!(refusal.status_code(), Some(101));
        assert_eq!(refusal.mismatch_field(), Some("epoch"));
        assert!(wait_until(Duration::from_secs(2), || {
            p_bad_post_bytes.load(Ordering::Acquire) != usize::MAX
        }));
        assert_eq!(
            p_bad_post_bytes.load(Ordering::Acquire),
            0,
            "persistent binding mismatch must send 0 QWP bytes"
        );
    }

    // Part B: X-QWP-Owned-By validation when owned_by= is configured.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let b1 = Arc::new(AtomicUsize::new(usize::MAX));
        let b2 = Arc::new(AtomicUsize::new(usize::MAX));
        // Attempt #1: missing X-QWP-Owned-By.
        p1.push_behavior(WriteConnBehavior::Hostile101 {
            override_binding: None,
            override_owned_by: Some(None),
            post_101_bytes: Arc::clone(&b1),
        });
        // Attempt #2: mismatched X-QWP-Owned-By.
        p1.push_behavior(WriteConnBehavior::Hostile101 {
            override_binding: None,
            override_owned_by: Some(Some("wrong-owner".to_string())),
            post_101_bytes: Arc::clone(&b2),
        });
        // Attempt #3: default behavior echoes X-QWP-Owned-By verbatim -> succeeds.
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let mut sender = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            "owned_by=team-alpha;connect_timeout=8000;",
        ))
        .expect("builder")
        .build()
        .expect("valid owned_by echo on Attempt #3 must succeed");
        assert!(wait_until(Duration::from_secs(2), || {
            b1.load(Ordering::Acquire) != usize::MAX && b2.load(Ordering::Acquire) != usize::MAX
        }));
        assert_eq!(b1.load(Ordering::Acquire), 0);
        assert_eq!(b2.load(Ordering::Acquire), 0);
        assert_eq!(p1.connection_count(), 3);
        let mut buf = make_row_buffer(&sender, "owned_by_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
    }
}

#[test]
fn t011_non_101_classification_500_503_unsupported_config_vs_429() {
    // 503 + unsupported_configuration -> non-retriable fail fast (1 lookup).
    for status in [500u16, 503u16] {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::RejectHttp {
            status,
            reason: "Server Error",
            headers: vec![(
                "X-QuestDB-Error-Code".to_string(),
                "unsupported_configuration".to_string(),
            )],
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .build()
            .expect_err("unsupported_configuration must fail fast");
        assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused);
        let refusal = err
            .managed_handshake_refusal()
            .expect("managed_handshake_refusal");
        assert!(
            !refusal.is_retriable(),
            "{status} unsupported_configuration must be non-retriable"
        );
        assert_eq!(refusal.status_code(), Some(status));
        assert_eq!(refusal.error_code(), Some("unsupported_configuration"));
        assert_eq!(
            coord.lookup_count(),
            1,
            "non-retriable {status} unsupported_configuration must not retry"
        );
    }

    // 429 Too Many Requests (without unsupported_configuration) -> retriable, succeeds on Attempt #2.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        p1.push_behavior(WriteConnBehavior::RejectHttp {
            status: 429,
            reason: "Too Many Requests",
            headers: vec![("X-QuestDB-Error-Code".to_string(), "overloaded".to_string())],
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=8000;"))
            .expect("builder")
            .build()
            .expect("429 without unsupported_configuration must be retriable");
        assert_eq!(coord.lookup_count(), 2);
        let mut buf = make_row_buffer(&sender, "retry_429_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
    }

    // Persistent 429 exhausts budget with retriable=true, status=Some(429).
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::RejectHttp {
            status: 429,
            reason: "Too Many Requests",
            headers: Vec::new(),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=1500;"))
            .expect("builder")
            .build()
            .expect_err("persistent 429 must fail at budget");
        assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused);
        let refusal = err.managed_handshake_refusal().expect("refusal");
        assert!(refusal.is_retriable());
        assert_eq!(refusal.status_code(), Some(429));
    }
}

#[test]
fn t011_401_403_token_provider_refresh_and_zero_auth_on_coordinator() {
    struct RotatingProvider {
        current: Mutex<String>,
        rejected_count: AtomicUsize,
    }
    impl BearerTokenProvider for RotatingProvider {
        fn token(&self) -> questdb::Result<String> {
            Ok(self
                .current
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone())
        }

        fn on_rejected(&self, rejected_token: &str, http_status: u16) {
            assert_eq!(http_status, 401);
            assert_eq!(rejected_token, "stale-token-1");
            self.rejected_count.fetch_add(1, Ordering::AcqRel);
            *self.current.lock().unwrap_or_else(|p| p.into_inner()) = "fresh-token-2".to_string();
        }
    }

    // Part A: 401 triggers BearerTokenProvider refresh, retries with fresh token, and
    // NEVER sends Authorization or X-QWP-* headers to coordinator :9093.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        p1.push_behavior(WriteConnBehavior::RejectHttp {
            status: 401,
            reason: "Unauthorized",
            headers: vec![(
                "WWW-Authenticate".to_string(),
                r#"Bearer error="invalid_token""#.to_string(),
            )],
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let provider = Arc::new(RotatingProvider {
            current: Mutex::new("stale-token-1".to_string()),
            rejected_count: AtomicUsize::new(0),
        });
        struct ArcProvider(Arc<RotatingProvider>);
        impl BearerTokenProvider for ArcProvider {
            fn token(&self) -> questdb::Result<String> {
                self.0.token()
            }
            fn on_rejected(&self, token: &str, http_status: u16) {
                self.0.on_rejected(token, http_status);
            }
        }

        let mut sender = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            "owned_by=team-auth;connect_timeout=8000;",
        ))
        .expect("builder")
        .qwp_ws_token_provider(ArcProvider(Arc::clone(&provider)))
        .expect("attach token provider")
        .build()
        .expect("401 refresh must succeed on Attempt #2");

        assert_eq!(provider.rejected_count.load(Ordering::Acquire), 1);
        let mut buf = make_row_buffer(&sender, "auth_refresh_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");

        let write_headers = p1.recorded_headers();
        assert_eq!(write_headers.len(), 2);
        assert!(write_headers[0].iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization") && v == "Bearer stale-token-1"
        }));
        assert!(write_headers[1].iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization") && v == "Bearer fresh-token-2"
        }));

        // Verify coordinator :9093 received ZERO Authorization and ZERO X-QWP-* headers.
        let coord_reqs = coord.recorded_http_headers();
        assert!(!coord_reqs.is_empty());
        for req_hdrs in &coord_reqs {
            for (k, _) in req_hdrs {
                assert!(
                    !k.eq_ignore_ascii_case("authorization"),
                    "coordinator :9093 must never receive Authorization header"
                );
                assert!(
                    !k.to_ascii_lowercase().starts_with("x-qwp-"),
                    "coordinator :9093 must never receive data-plane header: {k}"
                );
            }
        }
    }

    // Part B: 403 Forbidden fails fast with AuthError (never classified as ManagedHandshakeRefused).
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::RejectHttp {
            status: 403,
            reason: "Forbidden",
            headers: Vec::new(),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let err = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            "token=static-tok;connect_timeout=5000;",
        ))
        .expect("builder")
        .build()
        .expect_err("403 must fail with AuthError");
        assert_eq!(err.code(), ErrorCode::AuthError, "msg: {}", err.msg());
        assert_eq!(coord.lookup_count(), 1);
    }
}

#[test]
fn t011_durable_ack_0x02_only_pruning_and_local_durable_rejected() {
    let durable_gate = Gate::new();
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
        send_ok: true,
        send_local_durable: true, // Send 0x0E right after 0x00, BEFORE 0x02!
        send_durable: true,
        durable_delay: Duration::ZERO,
        durable_gate: Some(Arc::clone(&durable_gate)),
    });
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
    let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
        .expect("builder")
        .build()
        .expect("connect");

    // LocalDurable wait is rejected with InvalidApiCall in discovery mode.
    let err = sender
        .wait(AckLevel::LocalDurable, Duration::from_millis(500))
        .expect_err("LocalDurable must be rejected in discovery mode");
    assert_eq!(err.code(), ErrorCode::InvalidApiCall, "msg: {}", err.msg());

    let mut buf = make_row_buffer(&sender, "durable_only_t", 10);
    let fsn = sender
        .flush_and_get_fsn(&mut buf)
        .expect("flush")
        .expect("fsn");

    // 0x00 advances AckLevel::Ok.
    sender
        .wait(AckLevel::Ok, Duration::from_secs(5))
        .expect("0x00 must satisfy AckLevel::Ok");
    // Give the runner time to process the 0x0E LocalDurable frame sent right after 0x00.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        sender
            .completed_fsn(AckLevel::Durable)
            .expect("completed_fsn"),
        None,
        "0x00 and 0x0E must NOT prune or satisfy replicated AckLevel::Durable"
    );
    let wait_err = sender
        .wait(AckLevel::Durable, Duration::from_millis(150))
        .expect_err("wait(Durable) must time out before 0x02 arrives");
    assert_eq!(wait_err.code(), ErrorCode::FailoverRetry);

    // Release 0x02 replicated durable ACK -> now Durable completes!
    durable_gate.open();
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("0x02 must satisfy AckLevel::Durable");
    assert_eq!(
        sender
            .completed_fsn(AckLevel::Durable)
            .expect("completed_fsn"),
        Some(fsn)
    );
}

// ===========================================================================
// Quorum Loss, 0x0C Drop, Direct Column & Orphans
// ===========================================================================

#[test]
fn t016_live_sf_socket_survives_quorum_loss_d40() {
    let durable_gate = Gate::new();
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
        send_ok: true,
        send_local_durable: false,
        send_durable: true,
        durable_delay: Duration::ZERO,
        durable_gate: Some(Arc::clone(&durable_gate)),
    });
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
    let events: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);

    // Short stale_after (300ms), keepalive (200ms), and request_timeout (500ms)
    // let us exceed all three windows by multiple multiples during quorum loss.
    let mut sender = SenderBuilder::from_conf(disc_conf(
        coord.port(),
        "discovery_stale_after_ms=300;durable_ack_keepalive_interval_millis=200;request_timeout=500;",
    ))
    .expect("builder")
    .connection_listener(
        Arc::new(move |ev: &ConnectionEvent| {
            events_cb
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(ev.clone());
        }),
        64,
    )
    .expect("listener")
    .build()
    .expect("connect");

    let mut buf = make_row_buffer(&sender, "d40_t", 1);
    sender.flush(&mut buf).expect("flush");
    sender
        .wait(AckLevel::Ok, Duration::from_secs(5))
        .expect("0x00 ok");

    // Coordinator loses quorum for 1,200 ms (> 4x stale_after, > 2x request_timeout).
    coord.set_unavailable(true);
    thread::sleep(Duration::from_millis(1_200));

    assert_eq!(
        p1.connection_count(),
        1,
        "live SF socket must stay open during quorum loss without reconnecting"
    );
    assert_eq!(
        p1.disconnect_count(),
        0,
        "live SF socket must not be dropped during quorum loss"
    );
    assert_eq!(
        sender
            .completed_fsn(AckLevel::Durable)
            .expect("completed_fsn"),
        None
    );

    // Quorum returns and P1 sends 0x02 on the exact same live socket.
    coord.set_unavailable(false);
    durable_gate.open();
    sender
        .wait(AckLevel::Durable, Duration::from_secs(5))
        .expect("0x02 arrives on surviving live socket");
    assert_eq!(p1.connection_count(), 1);
    assert_eq!(coord.lookup_count(), 1);

    let recorded = events.lock().unwrap_or_else(|p| p.into_inner());
    assert!(
        !recorded
            .iter()
            .any(|e| e.kind == ConnectionEventKind::Disconnected),
        "live SF socket must emit zero Disconnected events during quorum loss"
    );
}

#[test]
fn t016_quorum_loss_reconnect_refuses_cached_write_route_and_0x0c_drops_immediately() {
    let sent_at = Arc::new(Mutex::new(None));
    let eof_at = Arc::new(Mutex::new(None));
    let p1 = MockQwpWriteServer::start(WriteConnBehavior::NotWritableOnFirstFrame {
        sent_at: Arc::clone(&sent_at),
        eof_at: Arc::clone(&eof_at),
    });
    let p2 = MockQwpWriteServer::start(WriteConnBehavior::default());
    let coord =
        MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
    let events: Arc<Mutex<Vec<ConnectionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);

    // Configure connect_timeout and reconnect_initial_backoff strictly above the
    // 1,500 ms drop_delay assertion bound so sleeping before closing would fail.
    let mut sender = SenderBuilder::from_conf(disc_conf(
        coord.port(),
        "connect_timeout=1000;reconnect_initial_backoff_millis=3000;reconnect_max_backoff_millis=3000;",
    ))
    .expect("builder")
        .connection_listener(
            Arc::new(move |ev: &ConnectionEvent| {
                events_cb
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(ev.clone());
            }),
            128,
        )
        .expect("listener")
        .build()
        .expect("connect to P1");

    // Put coordinator into quorum loss BEFORE flushing so after P1 sends 0x0C,
    // reconnect sleeps/retries on DiscoveryUnavailable and must NOT re-dial P1.
    coord.set_unavailable(true);
    let mut buf = make_row_buffer(&sender, "not_writable_t", 42);
    sender.flush(&mut buf).expect("flush queued");

    // Wait for P1 to send 0x0C and observe immediate client socket EOF before reconnect sleep.
    assert!(
        wait_until(Duration::from_secs(5), || {
            eof_at.lock().unwrap_or_else(|p| p.into_inner()).is_some()
        }),
        "client must drop demoted 0x0C socket immediately before reconnect sleep"
    );
    let t_sent = sent_at
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .expect("0x0C sent timestamp");
    let t_eof = eof_at
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .expect("EOF timestamp");
    let drop_delay = t_eof.saturating_duration_since(t_sent);
    assert!(
        drop_delay < Duration::from_millis(1_500),
        "0x0C socket drop took too long (expected immediate pre-sleep drop): {drop_delay:?}"
    );

    // Wait for reconnect to fail closed with DiscoveryUnavailable while coordinator is
    // in quorum loss (emitting EndpointAttemptFailed with empty host/port).
    assert!(
        wait_until(Duration::from_secs(5), || {
            let evs = events.lock().unwrap_or_else(|p| p.into_inner());
            evs.iter()
                .any(|e| e.kind == ConnectionEventKind::Disconnected)
                && evs.iter().any(|e| {
                    e.kind == ConnectionEventKind::EndpointAttemptFailed
                        && e.cause_code == Some(ErrorCode::DiscoveryUnavailable)
                })
        }),
        "missing expected quorum-loss events; saw: {:?}",
        *events.lock().unwrap_or_else(|p| p.into_inner())
    );
    assert!(
        coord.lookup_count() >= 2,
        "reconnect must poll fresh coordinator lookups"
    );
    assert_eq!(
        p1.connection_count(),
        1,
        "quorum-loss reconnect must never reuse cached P1 address"
    );

    // Restore quorum with P2 -> retained row replays and reaches 0x02 durable ACK.
    coord.set_projection(CoordProjection::Active(
        PrimarySpec::new(2, p2.port()).with_epoch(2),
    ));
    coord.set_unavailable(false);
    sender
        .wait(AckLevel::Durable, Duration::from_secs(8))
        .expect("retained row must replay to P2 after quorum returns");
    assert!(p2.frames_received() >= 1);

    let p1_port_str = p1.port().to_string();
    let recorded = events.lock().unwrap_or_else(|p| p.into_inner());
    assert!(
        recorded.iter().any(|e| {
            e.kind == ConnectionEventKind::Disconnected
                && e.host.as_deref() == Some("127.0.0.1")
                && e.port.as_deref() == Some(p1_port_str.as_str())
        }),
        "Disconnected must carry discovered P1 (host, port)"
    );
    assert!(
        recorded.iter().any(|e| {
            e.kind == ConnectionEventKind::EndpointAttemptFailed
                && e.cause_code == Some(ErrorCode::DiscoveryUnavailable)
                && matches!(e.host.as_deref(), None | Some(""))
                && matches!(e.port.as_deref(), None | Some(""))
        }),
        "pre-dial DiscoveryUnavailable must emit empty/None host/port"
    );
}

#[cfg(feature = "ffi-support")]
#[test]
fn t016_direct_column_monotonic_timeout_close_cap_and_0x0c() {
    use questdb::ffi_support::OwnedDirectColumnSender;
    use questdb::ingress::column_sender::Chunk;

    // Part A: Continuous Ping/Pong chatter must NOT reset monotonic request_timeout;
    // LocalDurable is rejected; pending durable targets latch must_close (never recycled).
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::PingChatterHoldDurable {
            ping_interval: Duration::from_millis(80),
            hold_max: Duration::from_secs(8),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let conf = disc_conf(
            coord.port(),
            "request_timeout=600;durable_ack_keepalive_interval_millis=200;",
        );
        let mut sender = OwnedDirectColumnSender::from_conf(&conf).expect("direct connect");
        assert!(
            !sender.must_close(),
            "fresh healthy direct discovery sender must be recyclable"
        );

        // LocalDurable rejected with InvalidApiCall.
        let local_err = sender
            .get_mut()
            .sync(AckLevel::LocalDurable)
            .expect_err("LocalDurable must fail on direct discovery sender");
        assert_eq!(local_err.code(), ErrorCode::InvalidApiCall);

        let mut chunk = Chunk::new("direct_t");
        chunk
            .column_i64("v", &[1, 2, 3], None)
            .expect("column_i64")
            .at_now()
            .expect("at_now");
        sender
            .get_mut()
            .flush_and_wait(&mut chunk, AckLevel::Ok)
            .expect("Ok ack from primary while 0x02 is still held");
        assert!(
            sender.must_close(),
            "healthy direct discovery connection with pending durable targets must never be recycled"
        );

        let t0 = Instant::now();
        let err = sender
            .get_mut()
            .sync(AckLevel::Durable)
            .expect_err("monotonic request_timeout must fire despite continuous Ping chatter");
        let elapsed = t0.elapsed();
        assert_eq!(err.code(), ErrorCode::FailoverRetry, "msg: {}", err.msg());
        assert!(
            elapsed >= Duration::from_millis(450) && elapsed < Duration::from_secs(3),
            "monotonic request_timeout=600 elapsed out of range: {elapsed:?}"
        );
        assert!(
            sender.must_close(),
            "timed-out direct connection must stay marked must_close"
        );
    }

    // Part B: Drop commit wait is capped by min(request_timeout, close_flush_timeout).
    {
        let hold_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&hold_gate)),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let conf = disc_conf(
            coord.port(),
            "request_timeout=6000;close_flush_timeout_millis=500;durable_ack_keepalive_interval_millis=200;",
        );
        let mut sender = OwnedDirectColumnSender::from_conf(&conf).expect("direct connect");
        let mut chunk = Chunk::new("direct_cap_t");
        chunk
            .column_i64("v", &[10], None)
            .expect("column_i64")
            .at_now()
            .expect("at_now");
        sender.get_mut().flush(&mut chunk).expect("deferred flush");

        let t0 = Instant::now();
        drop(sender);
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(3),
            "drop commit must wait up to close_flush_timeout=500 rather than returning immediately or waiting request_timeout=6000: {elapsed:?}"
        );
        assert!(
            p1.wait_for_frames(2, Duration::from_secs(2)),
            "drop-time commit frame did not reach mock primary"
        );
        assert!(
            p1.frames_received() >= 2,
            "commit_in_flight_on_drop must send a commit frame (saw {} frames)",
            p1.frames_received()
        );
    }

    // Part C: 0x0C on direct column writer returns FailoverRetry, latches must_close,
    // and drops the demoted socket immediately before the sender handle itself is dropped.
    {
        let sent_at = Arc::new(Mutex::new(None));
        let eof_at = Arc::new(Mutex::new(None));
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::NotWritableOnFirstFrame {
            sent_at: Arc::clone(&sent_at),
            eof_at: Arc::clone(&eof_at),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let mut sender =
            OwnedDirectColumnSender::from_conf(&disc_conf(coord.port(), "request_timeout=3000;"))
                .expect("direct connect");
        let mut chunk = Chunk::new("direct_0x0c_t");
        chunk
            .column_i64("v", &[7], None)
            .expect("column_i64")
            .at_now()
            .expect("at_now");
        let err = sender
            .get_mut()
            .flush_and_wait(&mut chunk, AckLevel::Durable)
            .expect_err("0x0C must fail with FailoverRetry");
        assert_eq!(err.code(), ErrorCode::FailoverRetry, "msg: {}", err.msg());
        assert!(sender.must_close());
        assert!(
            wait_until(Duration::from_secs(5), || {
                eof_at.lock().unwrap_or_else(|p| p.into_inner()).is_some()
            }),
            "direct column sender must drop demoted 0x0C socket immediately while handle is still alive"
        );
        let t_sent = sent_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("0x0C sent timestamp");
        let t_eof = eof_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect("direct column 0x0C EOF timestamp");
        let drop_delay = t_eof.saturating_duration_since(t_sent);
        assert!(
            drop_delay < Duration::from_secs(2),
            "direct column 0x0C socket drop took too long: {drop_delay:?}"
        );
        drop(sender);
    }
}

#[test]
fn t016_orphan_preservation_cancel_tls_reload_symlink_and_close_flush_timeout() {
    // Subcase A: BindingRefused -> [terminal, preserved] in hardened .last_error with zero .failed.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let hold_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&hold_gate)),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let slot_dir = seed_orphan_slot(coord.port(), &p1, sf_dir.path(), "orphan_terminal");

        coord.set_projection(CoordProjection::BindingRefused {
            database_id: Some(DB_ID.to_string()),
            reason: "catchup_refused".to_string(),
        });
        let _drainer = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=main_term;drain_orphans=on;initial_connect_retry=async;connect_timeout=1000;",
                sf_dir.path().display()
            ),
        ))
        .expect("builder")
        .build()
        .expect("async drainer start");

        let last_err_path = slot_dir.join(".last_error");
        let content = wait_for_file_with_prefix(
            &last_err_path,
            "[terminal, preserved] ",
            Duration::from_secs(5),
        )
        .expect("orphan terminal failure must write [terminal, preserved] .last_error");
        assert!(content.len() <= 1_024);
        assert!(
            content
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b) || b == b'\n')
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&last_err_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, ".last_error must have 0o600 permissions");
        }
        assert!(
            !slot_dir.join(".failed").exists(),
            "remote/policy DiscoveryRefused must NEVER write .failed"
        );
    }

    // Subcase B: Cancelled -> Stopped with zero .last_error and zero .failed.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let hold_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&hold_gate)),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let slot_dir = seed_orphan_slot(coord.port(), &p1, sf_dir.path(), "orphan_cancel");

        let stall_gate = Gate::new();
        let p_stall = MockQwpWriteServer::start(WriteConnBehavior::StallBeforeTls {
            hold: Duration::from_secs(10),
            accepted_gate: Arc::clone(&stall_gate),
            closed_at: Arc::new(Mutex::new(None)),
        });
        coord.set_projection(CoordProjection::Active(
            PrimarySpec::new(2, p_stall.port()).with_epoch(2),
        ));

        let mut drainer = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=main_cancel;drain_orphans=on;initial_connect_retry=async;close_flush_timeout_millis=150;connect_timeout=10000;",
                sf_dir.path().display()
            ),
        ))
        .expect("builder")
        .build()
        .expect("async drainer start");

        assert!(
            p_stall.wait_for_connections(2, Duration::from_secs(5)),
            "both main async writer and orphan drainer must dial stalled primary"
        );
        let t0 = Instant::now();
        let _ = drainer.close_drain();
        drop(drainer);
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "closing sender with stalled orphan must cancel promptly: {:?}",
            t0.elapsed()
        );
        assert!(
            !slot_dir.join(".last_error").exists(),
            "Cancelled orphan must exit Stopped with zero .last_error"
        );
        assert!(!slot_dir.join(".failed").exists());
    }

    // Subcase C: Symlinked .last_error is refused on Unix (decoy target stays untouched).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sf_dir = TempDir::new().expect("sf_dir");
        let decoy_dir = TempDir::new().expect("decoy_dir");
        let decoy_file = decoy_dir.path().join("victim.txt");
        fs::write(&decoy_file, "untouched").expect("write decoy");

        let hold_gate = Gate::new();
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&hold_gate)),
        });
        let coord =
            MockWriteCoordServer::start(1, CoordProjection::Active(PrimarySpec::new(1, p1.port())));
        let slot_dir = seed_orphan_slot(coord.port(), &p1, sf_dir.path(), "orphan_symlink");
        symlink(&decoy_file, slot_dir.join(".last_error")).expect("plant symlink");

        coord.set_projection(CoordProjection::BindingRefused {
            database_id: Some(DB_ID.to_string()),
            reason: "catchup_refused".to_string(),
        });
        let lookups_before = coord.lookup_count();
        let mut drainer = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=main_sym;drain_orphans=on;initial_connect_retry=async;connect_timeout=1000;close_flush_timeout_millis=5000;",
                sf_dir.path().display()
            ),
        ))
        .expect("builder")
        .build()
        .expect("async drainer");

        assert!(coord.wait_for_lookups(lookups_before + 2, Duration::from_secs(5)));
        // `close_drain()` waits gracefully for the orphan worker thread to finish handling
        // `BindingRefused`, attempt `record_last_error` on the symlink, and exit naturally.
        let close_t0 = Instant::now();
        let _ = drainer.close_drain();
        drop(drainer);
        assert!(
            close_t0.elapsed() < Duration::from_secs(4),
            "orphan worker should finish BindingRefused and exit naturally before 5 s close timeout: {:?}",
            close_t0.elapsed()
        );
        assert_eq!(
            fs::read_to_string(&decoy_file).expect("read decoy"),
            "untouched",
            "hardened .last_error write must refuse symlinks"
        );
        assert!(!slot_dir.join(".failed").exists());
    }

    // Subcase D: Orphan TlsError records [retry_later] (no .failed) and recovers after CA reload.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let ca_dir = TempDir::new().expect("ca_dir");
        let good_ca = fs::read(tls_fixture_path("server_rootCA.pem")).expect("read rootCA");
        let coord_ca = ca_dir.path().join("coord_ca.pem");
        let dp_ca = ca_dir.path().join("dp_ca.pem");
        fs::write(&coord_ca, &good_ca).expect("write coord_ca");
        fs::write(&dp_ca, &good_ca).expect("write dp_ca");

        let hold_gate = Gate::new();
        let p_seed = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&hold_gate)),
        });
        let p_live = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p_seed.port())),
        );
        let slot_dir = seed_orphan_slot(coord.port(), &p_seed, sf_dir.path(), "orphan_tls");

        // Switch primary to healthy p_live, and point data-plane tls_roots at a
        // syntactically valid non-CA PEM cert (`server.crt`) so TlsRootsReloader
        // loads it cleanly at startup while TLS verification against p_live fails
        // with data-plane TlsError until rotated to `server_rootCA.pem`.
        coord.set_projection(CoordProjection::Active(
            PrimarySpec::new(2, p_live.port()).with_epoch(2),
        ));
        let wrong_ca = fs::read(tls_fixture_path("server.crt")).expect("read server.crt");
        fs::write(&dp_ca, &wrong_ca).expect("write non-matching dp_ca");

        let conf = format!(
            "wss::discovery=localhost:{};tls_roots={};discovery_tls_roots={};sf_dir={};sender_id=main_tls;drain_orphans=on;initial_connect_retry=async;connect_timeout=1000;",
            coord.port(),
            dp_ca.display(),
            coord_ca.display(),
            sf_dir.path().display()
        );
        let _drainer = SenderBuilder::from_conf(&conf)
            .expect("builder")
            .build()
            .expect("async drainer");

        let last_err_path = slot_dir.join(".last_error");
        let content =
            wait_for_file_with_prefix(&last_err_path, "[retry_later] ", Duration::from_secs(5))
                .expect("orphan TlsError must write [retry_later] .last_error");
        assert!(content.starts_with("[retry_later] "));
        assert!(!slot_dir.join(".failed").exists());

        // Restore valid data-plane CA -> orphan reloads CA, drains row to p_live,
        // and clears .last_error upon reaching Drained.
        fs::write(&dp_ca, &good_ca).expect("restore dp_ca");
        assert!(
            wait_until(Duration::from_secs(8), || {
                p_live.durable_acks_sent() >= 1 && !last_err_path.exists()
            }),
            "orphan must recover via CA reload, deliver row for 0x02 ACK, and clear .last_error"
        );
        assert!(p_live.frames_received() >= 1);
        assert!(!slot_dir.join(".failed").exists());
    }

    // Subcase E: Standalone drain_orphans=on;close_flush_timeout_millis=60000; honors
    // close_flush_timeout beyond the old hardcoded 2,500 ms cap.
    {
        let sf_dir = TempDir::new().expect("sf_dir");
        let seed_gate = Gate::new();
        let p_seed = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&seed_gate)),
        });
        // P_slow holds 0x02 behind `slow_gate`, opened strictly after `t0` below
        // (> old 2,500 ms cap, < 60,000 ms close_flush_timeout) so any pre-t0 stall
        // cannot shrink the measured `close_drain` duration.
        let slow_gate = Gate::new();
        let p_slow = MockQwpWriteServer::start(WriteConnBehavior::AcceptAndAck {
            send_ok: true,
            send_local_durable: false,
            send_durable: true,
            durable_delay: Duration::ZERO,
            durable_gate: Some(Arc::clone(&slow_gate)),
        });
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p_seed.port())),
        );
        let slot_dir = seed_orphan_slot(coord.port(), &p_seed, sf_dir.path(), "orphan_60s");

        coord.set_projection(CoordProjection::Active(
            PrimarySpec::new(2, p_slow.port()).with_epoch(2),
        ));
        let mut sender = SenderBuilder::from_conf(disc_conf(
            coord.port(),
            &format!(
                "sf_dir={};sender_id=main_60s;drain_orphans=on;close_flush_timeout_millis=60000;",
                sf_dir.path().display()
            ),
        ))
        .expect("builder")
        .build()
        .expect("connect main_60s");

        // Wait for orphan drainer to connect and send the queued frame to p_slow.
        assert!(
            p_slow.wait_for_frames(1, Duration::from_secs(5)),
            "orphan drainer must transmit queued row to p_slow"
        );
        let t0 = Instant::now();
        let gate_release = Arc::clone(&slow_gate);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(3_000));
            gate_release.open();
        });
        sender.close_drain().expect("close_drain");
        let close_elapsed = t0.elapsed();
        releaser.join().expect("releaser");
        assert!(
            close_elapsed >= Duration::from_millis(2_600),
            "close_drain must honor close_flush_timeout=60000 beyond old 2.5 s cap: {close_elapsed:?}"
        );
        assert!(
            close_elapsed < Duration::from_secs(12),
            "close_drain took too long after 3.0 s durable ACK: {close_elapsed:?}"
        );
        assert!(
            p_slow.durable_acks_sent() >= 1,
            "orphan drainer must have received 0x02 durable ACK before close_drain returned"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
    }
}

// ===========================================================================
// Standalone Rust SenderBuilder Programmatic Scope Pins
// ===========================================================================

#[test]
fn t017_scope_pins_validation_and_non_discovery_config_errors() {
    // Setting either pin without discovery mode fails closed with ConfigError.
    let err = SenderBuilder::from_conf("wss::addr=localhost:9000;")
        .expect("static builder")
        .managed_database_id(DB_ID)
        .expect_err("managed_database_id without discovery must fail");
    assert_eq!(err.code(), ErrorCode::ConfigError);
    assert!(!err.msg().contains(DB_ID));

    let err = SenderBuilder::from_conf("wss::addr=localhost:9000;")
        .expect("static builder")
        .managed_storage_namespace(STORAGE_NS)
        .expect_err("managed_storage_namespace without discovery must fail");
    assert_eq!(err.code(), ErrorCode::ConfigError);
    assert!(!err.msg().contains(STORAGE_NS));

    // Invalid database IDs (including QuestDB LONG_NULL sentinel and uppercase) fail with ConfigError.
    let bad_db_ids = [
        "80000000-0000-0000-8000-000000000000", // QuestDB LONG_NULL sentinel
        "33333333-3333-4333-8333-33333333333A", // uppercase hex
        "not-a-uuid-secret-123",
        "",
    ];
    for bad in bad_db_ids {
        let err = SenderBuilder::from_conf("wss::discovery=localhost:9093;")
            .expect("discovery builder")
            .managed_database_id(bad)
            .expect_err("invalid managed_database_id must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError, "case: {bad}");
        if !bad.is_empty() {
            assert!(
                !err.msg().contains(bad),
                "ConfigError must not echo invalid managed_database_id"
            );
        }
    }

    // Invalid storage namespaces (including all-zero sentinel, missing prefix, uppercase) fail.
    let all_zero_ns = format!("sha256:{}", "0".repeat(64));
    let uppercase_ns = format!("sha256:{}", "A".repeat(64));
    let bad_namespaces = [
        all_zero_ns.as_str(),
        uppercase_ns.as_str(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "sha256:deadbeef",
        "",
    ];
    for bad in bad_namespaces {
        let err = SenderBuilder::from_conf("wss::discovery=localhost:9093;")
            .expect("discovery builder")
            .managed_storage_namespace(bad)
            .expect_err("invalid managed_storage_namespace must fail");
        assert_eq!(err.code(), ErrorCode::ConfigError, "case: {bad}");
        if !bad.is_empty() {
            assert!(
                !err.msg().contains(bad),
                "ConfigError must not echo invalid managed_storage_namespace"
            );
        }
    }

    // Valid pins attach cleanly, allow idempotent re-specification, reject conflicting
    // re-specification, and redact raw values in Debug output.
    let builder = SenderBuilder::from_conf("wss::discovery=localhost:9093;")
        .expect("discovery builder")
        .managed_database_id(DB_ID)
        .expect("pin db_id")
        .managed_database_id(DB_ID)
        .expect("idempotent db_id")
        .managed_storage_namespace(STORAGE_NS)
        .expect("pin storage_ns")
        .managed_storage_namespace(STORAGE_NS)
        .expect("idempotent storage_ns");
    let dbg = format!("{builder:?}");
    assert!(!dbg.contains(DB_ID), "Debug leaked managed_database_id");
    assert!(
        !dbg.contains(STORAGE_NS),
        "Debug leaked managed_storage_namespace"
    );

    let err = builder
        .clone()
        .managed_database_id(DB_ID_2)
        .expect_err("conflicting managed_database_id must fail");
    assert_eq!(err.code(), ErrorCode::ConfigError);
    let err = builder
        .managed_storage_namespace(STORAGE_NS_2)
        .expect_err("conflicting managed_storage_namespace must fail");
    assert_eq!(err.code(), ErrorCode::ConfigError);
}

#[test]
fn t017_standalone_row_sf_scope_pins_pre_bind_retry_and_raft_fork() {
    // Part A: Upfront scope pins retry pre-bind NoActive (database_id=null) and succeed
    // once matching Active(DB_ID, STORAGE_NS) arrives.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: None,
                reason: "boot_pending".to_string(),
            },
        );
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 1,
            projection: CoordProjection::NoActive {
                database_id: None,
                reason: "boot_pending".to_string(),
            },
        });
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 2,
            projection: CoordProjection::Active(
                PrimarySpec::new(1, p1.port()).with_scope(DB_ID, STORAGE_NS),
            ),
        });

        let mut sender = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id")
            .managed_storage_namespace(STORAGE_NS)
            .expect("pin ns")
            .build()
            .expect("pre-bind NoActive must retry and match pinned scope");
        assert_eq!(coord.lookup_count(), 2);
        let mut buf = make_row_buffer(&sender, "pin_ok_t", 1);
        sender.flush(&mut buf).expect("flush");
        sender
            .wait(AckLevel::Durable, Duration::from_secs(5))
            .expect("durable ack");
        assert_eq!(p1.frames_received(), 1);
    }

    // Part B: Active(DB_ID_2) fails closed with Raft-fork ProtocolError and 0 QWP dials.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port()).with_scope(DB_ID_2, STORAGE_NS)),
        );
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id")
            .build()
            .expect_err("mismatched database_id must fail closed");
        assert_eq!(err.code(), ErrorCode::ProtocolError, "msg: {}", err.msg());
        assert!(
            err.is_raft_history_fork(),
            "database_id mismatch must be marked as Raft fork: {}",
            err.msg()
        );
        assert_eq!(coord.lookup_count(), 1);
        assert_eq!(p1.connection_count(), 0);
    }

    // Part C: Active(DB_ID, STORAGE_NS_2) fails closed with Raft-fork ProtocolError and 0 QWP dials.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port()).with_scope(DB_ID, STORAGE_NS_2)),
        );
        let err = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id")
            .managed_storage_namespace(STORAGE_NS)
            .expect("pin ns")
            .build()
            .expect_err("mismatched storage_namespace must fail closed");
        assert_eq!(err.code(), ErrorCode::ProtocolError, "msg: {}", err.msg());
        assert!(
            err.is_raft_history_fork(),
            "storage_namespace mismatch must be marked as Raft fork: {}",
            err.msg()
        );
        assert_eq!(coord.lookup_count(), 1);
        assert_eq!(p1.connection_count(), 0);
    }
}

#[cfg(feature = "ffi-support")]
#[test]
fn t017_direct_column_scope_pins_pre_bind_retry_and_raft_fork() {
    use questdb::ffi_support::OwnedDirectColumnSender;
    use questdb::ingress::column_sender::Chunk;

    // Part A: Pre-bind NoActive retries cleanly and matching scope connects and flushes.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::NoActive {
                database_id: None,
                reason: "boot_pending".to_string(),
            },
        );
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 1,
            projection: CoordProjection::NoActive {
                database_id: None,
                reason: "boot_pending".to_string(),
            },
        });
        coord.push_lookup_reply(CoordLookupReply::Ok {
            index: 2,
            projection: CoordProjection::Active(
                PrimarySpec::new(1, p1.port()).with_scope(DB_ID, STORAGE_NS),
            ),
        });

        let builder = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id")
            .managed_storage_namespace(STORAGE_NS)
            .expect("pin ns");
        let mut sender = OwnedDirectColumnSender::from_builder(&builder)
            .expect("direct sender must retry pre-bind NoActive and match pinned scope");
        assert_eq!(coord.lookup_count(), 2);

        let mut chunk = Chunk::new("direct_pin_t");
        chunk
            .column_i64("v", &[1, 2], None)
            .expect("column_i64")
            .at_now()
            .expect("at_now");
        sender
            .get_mut()
            .flush_and_wait(&mut chunk, AckLevel::Durable)
            .expect("direct flush_and_wait");
        assert_eq!(p1.frames_received(), 1);
    }

    // Part B: Active(DB_ID_2) fails closed on direct column sender with Raft-fork ProtocolError.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port()).with_scope(DB_ID_2, STORAGE_NS)),
        );
        let builder = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id");
        let err = match OwnedDirectColumnSender::from_builder(&builder) {
            Ok(_) => panic!("mismatched database_id on direct sender must fail closed"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError, "msg: {}", err.msg());
        assert!(err.is_raft_history_fork());
        assert_eq!(coord.lookup_count(), 1);
        assert_eq!(p1.connection_count(), 0);
    }

    // Part C: Active(DB_ID, STORAGE_NS_2) fails closed on direct column sender with Raft-fork ProtocolError.
    {
        let p1 = MockQwpWriteServer::start(WriteConnBehavior::default());
        let coord = MockWriteCoordServer::start(
            1,
            CoordProjection::Active(PrimarySpec::new(1, p1.port()).with_scope(DB_ID, STORAGE_NS_2)),
        );
        let builder = SenderBuilder::from_conf(disc_conf(coord.port(), "connect_timeout=5000;"))
            .expect("builder")
            .managed_database_id(DB_ID)
            .expect("pin db_id")
            .managed_storage_namespace(STORAGE_NS)
            .expect("pin ns");
        let err = match OwnedDirectColumnSender::from_builder(&builder) {
            Ok(_) => panic!("mismatched storage_namespace on direct sender must fail closed"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ProtocolError, "msg: {}", err.msg());
        assert!(err.is_raft_history_fork());
        assert_eq!(coord.lookup_count(), 1);
        assert_eq!(p1.connection_count(), 0);
    }
}
