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

//! Real loopback TCP + `rustls` TLS 1.3 security, protocol, and resilience tests for
//! coordinator discovery (`WSS /v1/discovery`, `mc/1`).

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::client::CoordinatorDiscoveryClient;
use crate::discovery::dns::{
    DnsPlane, MAX_COORDINATOR_DNS_WORKERS, MAX_DATA_PLANE_DNS_WORKERS, dial_qwp_origin,
    order_dns_answers, resolve_host_port,
};
use crate::discovery::json::{JsonValue, get_object, get_opt_object, get_str, parse_json_bytes};
use crate::discovery::os_wait::connect_tcp_abortable;
use crate::discovery::seam::{
    DialTarget, DiscoveryClient, TestRendezvous, WatchListener, WatchNotification,
};
use crate::discovery::tls::CoordinatorTlsReloader;
use crate::discovery::types::{
    CoordinatorEndpoint, Cursor, DEFAULT_DISCOVERY_LOOKUP_TIMEOUT, DEFAULT_DISCOVERY_STALE_AFTER,
    DEFAULT_WATCH_ATTACH_TIMEOUT, DEFAULT_WATCH_PONG_TIMEOUT, DiscoveryConfig, DiscoveryOutcome,
    DiscoveryTlsPaths, ParsedQwpOrigin, ReasonCode, ScopePins, TlsPeerName, WireErrorCode,
    ZonePolicy, is_valid_lowercase_uuid,
};
use crate::discovery::ws_transport::{WsConnectError, WsRecvError, connect_discovery_ws};
use crate::error::ErrorCode;
use crate::ingress::CertificateAuthority;
use crate::ws::crypto::compute_accept;
use crate::ws::mask::apply_mask;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const AUTH_A: &str = "11111111-1111-4111-8111-111111111111";
const AUTH_B: &str = "22222222-2222-4222-8222-222222222222";
const DB_ID: &str = "33333333-3333-4333-8333-333333333333";
const NODE_PRIMARY: &str = "44444444-4444-4444-8444-444444444444";
const NODE_REPLICA: &str = "55555555-5555-4555-8555-555555555555";
const STORAGE_NS: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const INTENT_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

// ---------------------------------------------------------------------------
// TLS fixture loaders and reusable loopback TLS 1.3 mock coordinator server
// ---------------------------------------------------------------------------

fn tls_fixture_path(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("tls_certs");
    p.push(name);
    p
}

fn load_server_certs_and_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert_bytes = fs::read(tls_fixture_path("server.crt")).expect("read server.crt");
    let key_bytes = fs::read(tls_fixture_path("server.key")).expect("read server.key");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("parse server.crt");
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse server.key");
    (certs, key)
}

fn server_config_tls13() -> Arc<rustls::ServerConfig> {
    let (certs, key) = load_server_certs_and_key();
    let cfg = rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server protocol config")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert/key");
    Arc::new(cfg)
}

fn server_config_tls12_only() -> Arc<rustls::ServerConfig> {
    let (certs, key) = load_server_certs_and_key();
    let cfg = rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 server protocol config")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert/key");
    Arc::new(cfg)
}

fn server_config_tls13_mtls() -> Arc<rustls::ServerConfig> {
    let (certs, key) = load_server_certs_and_key();
    let ca_bytes = fs::read(tls_fixture_path("server_rootCA.pem")).expect("read server_rootCA.pem");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(cert.expect("parse CA cert")).expect("add CA");
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::tls_crypto::provider())
            .build()
            .expect("client cert verifier");
    let cfg = rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 mTLS server protocol config")
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .expect("server cert/key");
    Arc::new(cfg)
}

fn loopback_endpoint(port: u16) -> CoordinatorEndpoint {
    CoordinatorEndpoint {
        raw_addr: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".to_string(),
        port,
        tls_peer_name: TlsPeerName::parse("localhost").expect("localhost tls peer name"),
        normalized_key: format!("127.0.0.1:{port}"),
    }
}

fn discovery_config(endpoints: Vec<CoordinatorEndpoint>) -> DiscoveryConfig {
    DiscoveryConfig {
        coordinators: endpoints,
        cluster: Some("prod".to_string()),
        authority_id: Some(AUTH_A.to_string()),
        scope_pins: ScopePins::default(),
        tls: DiscoveryTlsPaths {
            roots: Some(tls_fixture_path("server_rootCA.pem")),
            cert: None,
            key: None,
            identity: None,
        },
        fallback_ca: CertificateAuthority::PemFile,
        stale_after: DEFAULT_DISCOVERY_STALE_AFTER,
        lookup_timeout: DEFAULT_DISCOVERY_LOOKUP_TIMEOUT,
        watch_attach_timeout: DEFAULT_WATCH_ATTACH_TIMEOUT,
        watch_pong_timeout: DEFAULT_WATCH_PONG_TIMEOUT,
        zone: None,
        zone_policy: ZonePolicy::Prefer,
    }
}

struct ServerTlsStream {
    conn: rustls::ServerConnection,
    tcp: TcpStream,
}

impl ServerTlsStream {
    fn accept(mut tcp: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let _ = tcp.set_nodelay(true);
        let mut conn = rustls::ServerConnection::new(Arc::clone(cfg))
            .map_err(|e| io::Error::other(format!("rustls ServerConnection::new failed: {e}")))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok(Self { conn, tcp })
    }

    fn drain_writes(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            let n = self.conn.write_tls(&mut self.tcp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed flushing server TLS writes",
                ));
            }
        }
        self.tcp.flush()
    }

    /// Sends TLS `close_notify`, shuts down the write half, and briefly drains until peer EOF so
    /// Windows/macOS never emit a TCP RST that wipes buffered response bytes on the client.
    fn graceful_close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.drain_writes();
        let _ = self.tcp.shutdown(std::net::Shutdown::Write);
        let _ = self.tcp.set_read_timeout(Some(Duration::from_millis(200)));
        let mut drain = [0u8; 256];
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            match self.tcp.read(&mut drain) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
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

#[derive(Debug, Clone)]
struct ParsedHttpRequest {
    request_line: String,
    headers: Vec<(String, String)>,
}

impl ParsedHttpRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> io::Result<ParsedHttpRequest> {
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
    let text = std::str::from_utf8(&buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP request"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(ParsedHttpRequest {
        request_line,
        headers,
    })
}

fn send_ws_101<W: Write>(
    stream: &mut W,
    ws_key: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let accept = compute_accept(ws_key);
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

fn read_client_ws_frame<R: Read>(stream: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7F;
    let payload_len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            u64::from_be_bytes(ext) as usize
        }
        _ => unreachable!(),
    };
    let mask_key = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m)?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload)?;
    if let Some(mask) = mask_key {
        apply_mask(&mut payload, mask, 0);
    }
    Ok((opcode, payload))
}

fn write_server_ws_frame<W: Write>(
    stream: &mut W,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    let b0 = if fin { 0x80 } else { 0x00 } | (opcode & 0x0F);
    out.push(b0);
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

fn extract_request_id(payload: &[u8]) -> String {
    let val = parse_json_bytes(payload).expect("valid client mc/1 JSON");
    let JsonValue::Object(ref obj) = val else {
        panic!("expected envelope JSON object");
    };
    get_str(obj, "request_id")
        .expect("client request_id")
        .to_string()
}

fn extract_resume_after_index(payload: &[u8]) -> Option<String> {
    let val = parse_json_bytes(payload).expect("valid client watch subscribe JSON");
    let JsonValue::Object(ref obj) = val else {
        panic!("expected envelope JSON object");
    };
    let req = get_object(obj, "payload").expect("payload obj");
    get_opt_object(req, "resume_after")
        .expect("resume_after field")
        .map(|cursor_obj| {
            get_str(cursor_obj, "index")
                .expect("resume_after.index")
                .to_string()
        })
}

/// Binds `127.0.0.1:<port>` and (when IPv6 loopback is available) `[::1]:<port>` on the same
/// ephemeral port so `localhost:<port>` dials never stall on Windows `[::1]` SYN retries.
fn bind_dual_loopback() -> (TcpListener, Option<TcpListener>) {
    for _ in 0..64 {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind 127.0.0.1:0");
        let port = v4.local_addr().expect("v4 local_addr").port();
        let sock6 = match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) {
            Ok(s) => s,
            Err(_) => return (v4, None),
        };
        let _ = sock6.set_only_v6(true);
        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        match sock6.bind(&addr6.into()) {
            Ok(()) => match sock6.listen(128) {
                Ok(()) => return (v4, Some(TcpListener::from(sock6))),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(_) => return (v4, None),
            },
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
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind 127.0.0.1:0 fallback");
    (v4, None)
}

/// Reusable dual-stack loopback TCP server running a user handler per accepted connection.
///
/// Signals shutdown and wakes `accept()` on `Drop` so every test tears down cleanly in `< 5 ms`.
struct MockCoordServer {
    addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    conn_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    accept_handles: Vec<thread::JoinHandle<()>>,
    worker_handles: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl MockCoordServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream) + Send + Sync + 'static,
    {
        let (v4_listener, v6_listener) = bind_dual_loopback();
        let addr = v4_listener.local_addr().expect("mock server local_addr");
        let v6_addr = v6_listener.as_ref().and_then(|l| l.local_addr().ok());
        let conn_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_handles = Arc::new(Mutex::new(Vec::new()));

        let handler = Arc::new(handler);
        let mut accept_handles = Vec::with_capacity(2);

        for listener in std::iter::once(v4_listener).chain(v6_listener) {
            let handler_a = Arc::clone(&handler);
            let conn_count_a = Arc::clone(&conn_count);
            let stop_a = Arc::clone(&stop);
            let workers_a = Arc::clone(&worker_handles);
            accept_handles.push(thread::spawn(move || {
                while let Ok((stream, _)) = listener.accept() {
                    if stop_a.load(Ordering::Acquire) {
                        break;
                    }
                    let id = conn_count_a.fetch_add(1, Ordering::AcqRel);
                    let h = Arc::clone(&handler_a);
                    let join = thread::spawn(move || {
                        h(id, stream);
                    });
                    workers_a
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(join);
                }
            }));
        }

        Self {
            addr,
            v6_addr,
            conn_count,
            stop,
            accept_handles,
            worker_handles,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn endpoint(&self) -> CoordinatorEndpoint {
        loopback_endpoint(self.port())
    }

    fn conn_count(&self) -> usize {
        self.conn_count.load(Ordering::Acquire)
    }
}

impl Drop for MockCoordServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(v6) = self.v6_addr {
            let _ = TcpStream::connect(v6);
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

// ---------------------------------------------------------------------------
// Golden mc/1 JSON builders
// ---------------------------------------------------------------------------

fn cursor_json(
    authority_id: &str,
    db_id: Option<&str>,
    term: u64,
    leader: u64,
    index: u64,
) -> String {
    let db_val = match db_id {
        Some(id) => format!(r#""{id}""#),
        None => "null".to_string(),
    };
    format!(
        r#"{{"authority_id":"{authority_id}","database_id":{db_val},"index":"{index}","leader_id":"{leader}","term":"{term}"}}"#
    )
}

fn active_projection_json(authority_id: &str, cluster: &str, data_port: u16, epoch: u64) -> String {
    format!(
        r#"{{"primary":{{"binding":{{"active_intent":{{"intent_digest":"{INTENT_DIGEST}","operation_id":"op-1"}},"database_id":"{DB_ID}","endpoint_revision":"1","epoch":"{epoch}","grant":{{"operation_id":"op-1","order":"1","owner":{{"generation":"1","node_id":"{NODE_PRIMARY}"}}}},"qwp_origin":"wss://127.0.0.1:{data_port}/read/v1","scope":{{"authority_id":"{authority_id}","cluster":"{cluster}","storage_namespace":"{STORAGE_NS}"}},"tls_identity":"localhost"}},"outcome":"active"}},"servers":[{{"endpoint_revision":"1","generation":"1","node_id":"{NODE_PRIMARY}","qwp_origin":"wss://127.0.0.1:{data_port}/read/v1","read_ready":true,"role":"primary","tls_identity":"localhost","zone":"az-1"}},{{"endpoint_revision":"1","generation":"1","node_id":"{NODE_REPLICA}","qwp_origin":"wss://127.0.0.1:{data_port}/read/v1","read_ready":true,"role":"replica","tls_identity":"localhost","zone":"az-2"}}]}}"#
    )
}

fn lookup_ok_json(
    request_id: &str,
    authority_id: &str,
    cluster: &str,
    index: u64,
    data_port: u16,
) -> String {
    let cursor = cursor_json(authority_id, Some(DB_ID), 1, 1, index);
    let proj = active_projection_json(authority_id, cluster, data_port, 1);
    format!(
        r#"{{"cursor":{cursor},"format":"mc/1","outcome":"ok","projection":{proj},"reason":"none","request_id":"{request_id}"}}"#
    )
}

fn watch_snapshot_json(
    request_id: &str,
    authority_id: &str,
    cluster: &str,
    index: u64,
    data_port: u16,
) -> String {
    let cursor = cursor_json(authority_id, Some(DB_ID), 1, 1, index);
    let proj = active_projection_json(authority_id, cluster, data_port, 1);
    format!(
        r#"{{"cursor":{cursor},"format":"mc/1","kind":"snapshot","projection":{proj},"request_id":"{request_id}"}}"#
    )
}

fn watch_event_json(
    stream_id: &str,
    authority_id: &str,
    cluster: &str,
    prev_index: u64,
    next_index: u64,
    data_port: u16,
) -> String {
    let prev = cursor_json(authority_id, Some(DB_ID), 1, 1, prev_index);
    let next = cursor_json(authority_id, Some(DB_ID), 1, 1, next_index);
    let proj = active_projection_json(authority_id, cluster, data_port, 1);
    format!(
        r#"{{"cursor":{next},"kind":"event","payload":{proj},"previous_cursor":{prev},"stream_id":"{stream_id}"}}"#
    )
}

fn wire_error_json(request_id: Option<&str>, code: &str, retry_after_ms: Option<u32>) -> String {
    let req = match request_id {
        Some(r) => format!(r#""{r}""#),
        None => "null".to_string(),
    };
    let retry = match retry_after_ms {
        Some(ms) => ms.to_string(),
        None => "null".to_string(),
    };
    format!(
        r#"{{"error":{{"code":"{code}","operation_id":null,"retry_after_ms":{retry}}},"format":"mc/1","request_id":{req}}}"#
    )
}

fn make_cursor(
    authority_id: &str,
    db_id: Option<&str>,
    term: u64,
    leader_id: u64,
    index: u64,
) -> Cursor {
    Cursor {
        authority_id: authority_id.to_string(),
        database_id: db_id.map(str::to_string),
        term: NonZeroU64::new(term).unwrap(),
        leader_id,
        index: NonZeroU64::new(index).unwrap(),
    }
}

/// Thread-safe latch for deterministic coordination between test driver and mock server threads.
struct Signal {
    state: Mutex<bool>,
    cv: Condvar,
}

impl Signal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn set(&self) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, rem)
                .unwrap_or_else(|p| p.into_inner());
            g = next;
        }
        true
    }
}

struct RecordingListener {
    events: Mutex<Vec<WatchNotification>>,
    cv: Condvar,
}

impl RecordingListener {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            cv: Condvar::new(),
        })
    }

    fn wait_until<F>(&self, timeout: Duration, mut pred: F) -> bool
    where
        F: FnMut(&[WatchNotification]) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        while !pred(&g) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, rem)
                .unwrap_or_else(|p| p.into_inner());
            g = next;
        }
        true
    }

    fn snapshot_indices(&self) -> Vec<u64> {
        let g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        g.iter()
            .filter_map(|ev| match ev {
                WatchNotification::Snapshot(s) => Some(s.cursor.index.get()),
                _ => None,
            })
            .collect()
    }

    fn has_raft_fork(&self) -> bool {
        let g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        g.iter()
            .any(|ev| matches!(ev, WatchNotification::RaftFork(_)))
    }

    fn has_non_fork_protocol_error(&self) -> bool {
        let g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        g.iter().any(|ev| match ev {
            WatchNotification::NonForkProtocolError(e) => {
                e.code() == ErrorCode::ProtocolError
                    && e.is_discovery_protocol_error()
                    && !e.is_raft_history_fork()
            }
            _ => false,
        })
    }

    fn has_resnapshotting_disconnect(&self) -> bool {
        let g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        g.iter().any(|ev| {
            matches!(
                ev,
                WatchNotification::ConnectivityChanged {
                    connected: false,
                    resnapshotting: true
                }
            )
        })
    }
}

impl WatchListener for RecordingListener {
    fn on_notification(&self, event: WatchNotification) {
        let mut g = self.events.lock().unwrap_or_else(|p| p.into_inner());
        g.push(event);
        self.cv.notify_all();
    }
}

fn serve_ok_lookup(
    tcp: TcpStream,
    tls_cfg: &Arc<rustls::ServerConfig>,
    authority_id: &str,
    index: u64,
) {
    let Ok(mut tls) = ServerTlsStream::accept(tcp, tls_cfg) else {
        return;
    };
    let Ok(req) = read_http_request(&mut tls) else {
        return;
    };
    let Some(ws_key) = req.header_ci("Sec-WebSocket-Key") else {
        return;
    };
    if send_ws_101(&mut tls, ws_key, &[("X-QuestDB-Authority", authority_id)]).is_err() {
        return;
    }
    let Ok((opcode, payload)) = read_client_ws_frame(&mut tls) else {
        return;
    };
    if opcode != 0x1 {
        return;
    }
    let req_id = extract_request_id(&payload);
    let reply = lookup_ok_json(&req_id, authority_id, "prod", index, 9009);
    let _ = write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes());
    let _ = write_server_ws_frame(&mut tls, true, 0x8, &1000u16.to_be_bytes());
    tls.graceful_close();
}

fn write_restricted_key_file(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

// ---------------------------------------------------------------------------
// Security & Protocol Loopback Tests
// ---------------------------------------------------------------------------

#[test]
fn t018_allowlisted_headers_one_way_mtls_multi_connection_101_and_zero_data_plane_creds() {
    let allowlist: HashSet<&'static str> = [
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "x-request-id",
        "x-questdb-authority",
        "x-questdb-identity",
    ]
    .into_iter()
    .collect();

    // Part 1: One-way TLS TOFU -> lookup #1 omits X-QuestDB-Authority & X-QuestDB-Identity;
    // lookup #2 sends X-QuestDB-Authority; server responds with split multi-Connection headers.
    let tls_cfg = server_config_tls13();
    let captured_headers: Arc<Mutex<Vec<ParsedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_payload_rids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let captured_headers = Arc::clone(&captured_headers);
        let captured_payload_rids = Arc::clone(&captured_payload_rids);
        move |conn_idx, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP request");
            let ws_key = req
                .header_ci("Sec-WebSocket-Key")
                .expect("Sec-WebSocket-Key")
                .to_string();
            captured_headers.lock().unwrap().push(req);

            // Spread Upgrade token across multiple Connection headers per RFC 9110.
            let accept = compute_accept(&ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: keep-alive\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QuestDB-Authority: {AUTH_A}\r\n\r\n"
            );
            tls.write_all(resp.as_bytes()).expect("write 101");
            tls.flush().expect("flush 101");

            let (opcode, payload) = read_client_ws_frame(&mut tls).expect("read lookup frame");
            assert_eq!(opcode, 0x1, "client must send Text frame");
            let rid = extract_request_id(&payload);
            captured_payload_rids.lock().unwrap().push(rid.clone());

            let reply = lookup_ok_json(&rid, AUTH_A, "prod", (conn_idx as u64) + 1, 9009);
            write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes()).expect("send reply");
            tls.graceful_close();
        }
    });

    let mut cfg = discovery_config(vec![srv.endpoint()]);
    cfg.authority_id = None; // TOFU mode
    let client = CoordinatorDiscoveryClient::new(cfg).expect("create TOFU client");
    let abort = LookupAbortHandle::new();

    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
        other => panic!("expected Ok on TOFU lookup #1, got {other:?}"),
    }
    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.index.get(), 2),
        other => panic!("expected Ok on lookup #2, got {other:?}"),
    }

    let reqs = captured_headers.lock().unwrap().clone();
    let payload_rids = captured_payload_rids.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(payload_rids.len(), 2);

    for (i, req) in reqs.iter().enumerate() {
        assert_eq!(req.request_line, "GET /v1/discovery HTTP/1.1");
        for (name, _) in &req.headers {
            let lower = name.to_ascii_lowercase();
            assert!(
                allowlist.contains(lower.as_str()),
                "non-allowlisted header leaked to :9093: {name}"
            );
            assert!(
                !lower.starts_with("x-qwp-") && lower != "authorization",
                "QuestDB data-plane header leaked to :9093: {name}"
            );
        }
        assert_eq!(
            req.header_ci("Host"),
            Some(format!("127.0.0.1:{}", srv.port()).as_str())
        );
        assert_eq!(req.header_ci("Upgrade"), Some("websocket"));
        assert_eq!(req.header_ci("Connection"), Some("Upgrade"));
        assert_eq!(req.header_ci("Sec-WebSocket-Version"), Some("13"));
        let x_rid = req.header_ci("X-Request-ID").expect("X-Request-ID header");
        assert!(
            is_valid_lowercase_uuid(x_rid),
            "invalid X-Request-ID: {x_rid}"
        );
        assert_ne!(
            x_rid, payload_rids[i],
            "HTTP X-Request-ID must be distinct from JSON payload request_id"
        );
        assert!(
            req.header_ci("X-QuestDB-Identity").is_none(),
            "one-way TLS must not emit X-QuestDB-Identity"
        );
    }
    assert!(
        reqs[0].header_ci("X-QuestDB-Authority").is_none(),
        "initial TOFU lookup must not emit X-QuestDB-Authority"
    );
    assert_eq!(
        reqs[1].header_ci("X-QuestDB-Authority"),
        Some(AUTH_A),
        "post-TOFU lookup must emit pinned X-QuestDB-Authority"
    );

    // Part 2: mTLS mode against a TLS 1.3 server requiring client certificates.
    let mtls_cfg = server_config_tls13_mtls();
    let mtls_headers: Arc<Mutex<Option<ParsedHttpRequest>>> = Arc::new(Mutex::new(None));
    let mtls_saw_client_cert = Arc::new(AtomicBool::new(false));
    let mtls_srv = MockCoordServer::start({
        let mtls_cfg = Arc::clone(&mtls_cfg);
        let mtls_headers = Arc::clone(&mtls_headers);
        let mtls_saw_client_cert = Arc::clone(&mtls_saw_client_cert);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &mtls_cfg).expect("mTLS accept");
            let has_peer_cert = tls
                .conn
                .peer_certificates()
                .is_some_and(|certs| !certs.is_empty());
            mtls_saw_client_cert.store(has_peer_cert, Ordering::Release);
            let req = read_http_request(&mut tls).expect("read mTLS HTTP request");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            *mtls_headers.lock().unwrap() = Some(req);
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
            let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
            let rid = extract_request_id(&payload);
            let reply = lookup_ok_json(&rid, AUTH_A, "prod", 1, 9009);
            write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes()).unwrap();
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("client.key");
    write_restricted_key_file(
        &key_path,
        &fs::read(tls_fixture_path("server.key")).unwrap(),
    );

    let mut cfg = discovery_config(vec![mtls_srv.endpoint()]);
    cfg.tls.cert = Some(tls_fixture_path("server.crt"));
    cfg.tls.key = Some(key_path);
    cfg.tls.identity = Some("LOCALHOST".to_string()); // exact leaf DNS SAN spelling -> "localhost"

    let mtls_client = CoordinatorDiscoveryClient::new(cfg).expect("mTLS client");
    match mtls_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
        other => panic!("expected Ok on mTLS lookup, got {other:?}"),
    }

    assert!(mtls_saw_client_cert.load(Ordering::Acquire));
    let req = mtls_headers
        .lock()
        .unwrap()
        .clone()
        .expect("captured mTLS request");
    assert_eq!(req.header_ci("X-QuestDB-Identity"), Some("localhost"));
    assert_eq!(req.header_ci("X-QuestDB-Authority"), Some(AUTH_A));
    for (name, _) in &req.headers {
        assert!(
            allowlist.contains(name.to_ascii_lowercase().as_str()),
            "non-allowlisted header in mTLS mode: {name}"
        );
    }
}

#[test]
fn t018_rejects_tls12_only_coordinator_with_zero_http_bytes() {
    let tls12_cfg = server_config_tls12_only();
    let http_bytes_seen = Arc::new(AtomicUsize::new(0));

    let srv = MockCoordServer::start({
        let tls12_cfg = Arc::clone(&tls12_cfg);
        let http_bytes_seen = Arc::clone(&http_bytes_seen);
        move |_, tcp| {
            if let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls12_cfg) {
                let mut buf = [0u8; 64];
                if let Ok(n) = tls.read(&mut buf) {
                    http_bytes_seen.fetch_add(n, Ordering::AcqRel);
                }
            }
        }
    });

    let client = CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()]))
        .expect("create client");
    let abort = LookupAbortHandle::new();

    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Tls(err) => {
            assert_eq!(err.code(), ErrorCode::TlsError);
            assert!(
                err.is_coordinator_tls_error(),
                "TLS 1.2 rejection must carry coordinator_tls_error provenance"
            );
        }
        other => panic!("expected DiscoveryOutcome::Tls for TLS 1.2 server, got {other:?}"),
    }
    assert_eq!(
        http_bytes_seen.load(Ordering::Acquire),
        0,
        "client must send zero HTTP bytes to a TLS 1.2-only coordinator"
    );
}

#[test]
fn t018_sslkeylogfile_never_written_for_coordinator_tls13() {
    // Child execution path: runs with SSLKEYLOGFILE set in its clean process environment.
    if std::env::var_os("QDB_TEST_SSLKEYLOG_CHILD").is_some() {
        let tls_cfg = server_config_tls13();
        let srv = MockCoordServer::start({
            let tls_cfg = Arc::clone(&tls_cfg);
            move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 1)
        });
        let cfg = discovery_config(vec![srv.endpoint()]);
        let reloader = CoordinatorTlsReloader::new(cfg.tls.clone(), cfg.fallback_ca)
            .expect("coordinator TLS reloader");
        let abort = LookupAbortHandle::new();
        let bundle = reloader
            .refresh(Instant::now() + Duration::from_secs(2), &abort)
            .expect("refresh bundle");
        for label in [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
        ] {
            assert!(
                !bundle.client_config.key_log.will_log(label),
                "coordinator TLS config must never enable SSLKEYLOGFILE for {label}"
            );
        }
        let client = CoordinatorDiscoveryClient::new(cfg).expect("create client");
        match client.lookup_fresh(Duration::from_secs(5), &abort) {
            DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
            other => panic!("expected Ok in SSLKEYLOGFILE child, got {other:?}"),
        }
        return;
    }

    // Parent execution path: spawn isolated child process with SSLKEYLOGFILE set (zero unsafe).
    let dir = tempfile::tempdir().expect("tempdir");
    let keylog_path = dir.path().join("coord.keylog");
    let exe = std::env::current_exe().expect("current_exe");
    let output = Command::new(exe)
        .arg("--exact")
        .arg("discovery::loopback_tests::t018_sslkeylogfile_never_written_for_coordinator_tls13")
        .arg("--nocapture")
        .env("QDB_TEST_SSLKEYLOG_CHILD", "1")
        .env("SSLKEYLOGFILE", &keylog_path)
        .output()
        .expect("spawn SSLKEYLOGFILE child test");
    assert!(
        output.status.success(),
        "SSLKEYLOGFILE child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let written_bytes = fs::metadata(&keylog_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        written_bytes, 0,
        "coordinator TLS 1.3 handshake must write 0 bytes to SSLKEYLOGFILE"
    );
}

#[test]
fn t018_post_quantum_kx_offered_on_aws_lc_and_classical_works_on_ring() {
    const X25519_MLKEM768_CODE_POINT: u16 = 0x11ec;
    let tls_cfg = server_config_tls13();
    let negotiated_group: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));

    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let negotiated_group = Arc::clone(&negotiated_group);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS 1.3 accept");
            let code_point = tls
                .conn
                .negotiated_key_exchange_group()
                .map(|g| u16::from(g.name()));
            *negotiated_group.lock().unwrap() = code_point;
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
            let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
            let rid = extract_request_id(&payload);
            let reply = lookup_ok_json(&rid, AUTH_A, "prod", 1, 9009);
            write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes()).unwrap();
        }
    });

    let client = CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()]))
        .expect("create client");
    let abort = LookupAbortHandle::new();
    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(_) => {}
        other => panic!("expected Ok, got {other:?}"),
    }

    let group = negotiated_group
        .lock()
        .unwrap()
        .expect("negotiated key exchange group");

    #[cfg(feature = "aws-lc-crypto")]
    assert_eq!(
        group, X25519_MLKEM768_CODE_POINT,
        "aws-lc-crypto discovery client must negotiate X25519MLKEM768 post-quantum KX"
    );

    #[cfg(feature = "ring-crypto")]
    assert_ne!(
        group, X25519_MLKEM768_CODE_POINT,
        "ring-crypto discovery client falls back cleanly to classical KX"
    );
}

#[test]
fn t018_rejects_3xx_redirect_and_hostile_101_with_zero_data_plane_dials() {
    let tls_cfg = server_config_tls13();

    // Dummy data-plane listener proving rejected coordinator responses trigger 0 data-plane dials.
    let data_plane = MockCoordServer::start(|_, _tcp| {});

    // 1. HTTP 3xx redirect on whichever voter is tried first must abort the ENTIRE multi-voter
    // lookup immediately without touching the second voter or following the redirect target.
    let redirect_target = format!("wss://127.0.0.1:{}/v1/discovery", data_plane.port());
    let redirect_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let redirect_target = redirect_target.clone();
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let _ = read_http_request(&mut tls);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_target}\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let redirect_srv_2 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let _ = read_http_request(&mut tls);
            let resp =
                format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {redirect_target}\r\n\r\n");
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });

    let redirect_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        redirect_srv.endpoint(),
        redirect_srv_2.endpoint(),
    ]))
    .expect("redirect client");
    let abort = LookupAbortHandle::new();
    match redirect_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }
        other => panic!("expected non-fork ProtocolError on 3xx redirect, got {other:?}"),
    }
    assert_eq!(
        redirect_srv.conn_count() + redirect_srv_2.conn_count(),
        1,
        "3xx redirect must abort the entire multi-voter lookup without trying the second voter"
    );

    // 2. Hostile 101 variants: forbidden headers, bad accept, duplicate/invalid X-QuestDB-Authority.
    let hostile_101_cases: &[(&str, &str)] = &[
        (
            "forbidden_extensions",
            "Sec-WebSocket-Extensions: permessage-deflate\r\n",
        ),
        ("forbidden_content_length", "Content-Length: 0\r\n"),
        (
            "duplicate_authority",
            "X-QuestDB-Authority: 11111111-1111-4111-8111-111111111111\r\n\
             X-QuestDB-Authority: 11111111-1111-4111-8111-111111111111\r\n",
        ),
        (
            "invalid_authority_uuid",
            "X-QuestDB-Authority: NOT-A-UUID\r\n",
        ),
    ];

    for &(case_name, bad_header) in hostile_101_cases {
        let srv = MockCoordServer::start({
            let tls_cfg = Arc::clone(&tls_cfg);
            let bad_header = bad_header.to_string();
            move |_, tcp| {
                let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
                let req = read_http_request(&mut tls).expect("read HTTP");
                let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap();
                let accept = compute_accept(ws_key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     {bad_header}\r\n"
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
                tls.graceful_close();
            }
        });

        let client = CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()]))
            .expect("client");
        match client.lookup_fresh(Duration::from_secs(5), &abort) {
            DiscoveryOutcome::Protocol(err) => {
                assert_eq!(err.code(), ErrorCode::ProtocolError, "case={case_name}");
                assert!(err.is_discovery_protocol_error(), "case={case_name}");
                assert!(!err.is_raft_history_fork(), "case={case_name}");
            }
            other => panic!("expected non-fork ProtocolError for {case_name}, got {other:?}"),
        }
        assert_eq!(srv.conn_count(), 1, "case={case_name} must not retry");
    }

    // Wrong Sec-WebSocket-Accept.
    let bad_accept_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let _ = read_http_request(&mut tls);
            let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let client = CoordinatorDiscoveryClient::new(discovery_config(vec![bad_accept_srv.endpoint()]))
        .expect("client");
    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }
        other => panic!("expected non-fork ProtocolError on bad accept, got {other:?}"),
    }
    assert_eq!(data_plane.conn_count(), 0);
}

#[test]
fn t018_rejects_hostile_rfc6455_framing_and_accepts_fragmented_mc1_over_tls13() {
    let tls_cfg = server_config_tls13();
    let abort = LookupAbortHandle::new();

    // Hostile RFC 6455 raw server frame sequences.
    let hostile_frames: Vec<(&str, Vec<u8>)> = vec![
        ("binary_opcode", vec![0x82, 0x02, b'{', b'}']),
        ("masked_server_frame", vec![0x81, 0x82, 1, 2, 3, 4, 0, 0]),
        ("nonzero_rsv1", vec![0xC1, 0x02, b'{', b'}']),
        (
            "32bit_length_truncation_probe",
            vec![0x81, 0x7F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05],
        ),
        ("invalid_1byte_close", vec![0x88, 0x01, 0x03]),
        ("forbidden_close_1005", vec![0x88, 0x02, 0x03, 0xED]),
    ];

    for (name, raw_bytes) in hostile_frames {
        let srv = MockCoordServer::start({
            let tls_cfg = Arc::clone(&tls_cfg);
            move |_, tcp| {
                let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
                let req = read_http_request(&mut tls).expect("read HTTP");
                let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
                send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
                let _ = read_client_ws_frame(&mut tls);
                let _ = tls.write_all(&raw_bytes);
                let _ = tls.flush();
                tls.graceful_close();
            }
        });
        let client = CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()]))
            .expect("client");
        match client.lookup_fresh(Duration::from_secs(5), &abort) {
            DiscoveryOutcome::Protocol(err) => {
                assert_eq!(err.code(), ErrorCode::ProtocolError, "case={name}");
                assert!(err.is_discovery_protocol_error(), "case={name}");
                assert!(!err.is_raft_history_fork(), "case={name}");
            }
            other => panic!("expected non-fork ProtocolError for {name}, got {other:?}"),
        }
    }

    // > 64 interleaved Ping frames mid-fragmentation must fail closed on the 65th Ping.
    let ping_flood_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
            let _ = read_client_ws_frame(&mut tls);
            // Open fragmented Text message (FIN=0).
            if write_server_ws_frame(&mut tls, false, 0x1, b"{\"format\":").is_err() {
                return;
            }
            for i in 0..65u8 {
                if write_server_ws_frame(&mut tls, true, 0x9, &[i]).is_err() {
                    return;
                }
                // Drain client Pong for the first 64 Pings so send buffers never stall.
                if i < 64 {
                    let _ = read_client_ws_frame(&mut tls);
                }
            }
        }
    });
    let flood_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![ping_flood_srv.endpoint()]))
            .expect("flood client");
    match flood_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }
        other => panic!("expected non-fork ProtocolError on 65 interleaved Pings, got {other:?}"),
    }

    // Positive check: fragmented mc/1 JSON across 3 continuation frames + 2 interleaved Pings succeeds.
    let pongs_received = Arc::new(AtomicUsize::new(0));
    let frag_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let pongs_received = Arc::clone(&pongs_received);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
            let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
            let rid = extract_request_id(&payload);
            let full = lookup_ok_json(&rid, AUTH_A, "prod", 1, 9009);
            let bytes = full.as_bytes();
            let split1 = bytes.len() / 3;
            let split2 = (bytes.len() * 2) / 3;

            write_server_ws_frame(&mut tls, false, 0x1, &bytes[..split1]).unwrap();
            write_server_ws_frame(&mut tls, true, 0x9, b"p1").unwrap();
            let (op1, pong1) = read_client_ws_frame(&mut tls).unwrap();
            assert_eq!(op1, 0xA);
            assert_eq!(pong1, b"p1");
            pongs_received.fetch_add(1, Ordering::AcqRel);

            write_server_ws_frame(&mut tls, false, 0x0, &bytes[split1..split2]).unwrap();
            write_server_ws_frame(&mut tls, true, 0x9, b"p2").unwrap();
            let (op2, pong2) = read_client_ws_frame(&mut tls).unwrap();
            assert_eq!(op2, 0xA);
            assert_eq!(pong2, b"p2");
            pongs_received.fetch_add(1, Ordering::AcqRel);

            write_server_ws_frame(&mut tls, true, 0x0, &bytes[split2..]).unwrap();
        }
    });
    let frag_client = CoordinatorDiscoveryClient::new(discovery_config(vec![frag_srv.endpoint()]))
        .expect("frag client");
    match frag_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
        other => panic!("expected Ok on fragmented mc/1 reply, got {other:?}"),
    }
    assert_eq!(pongs_received.load(Ordering::Acquire), 2);
}

#[test]
fn t018_rejects_hostile_mc1_payloads_with_zero_data_plane_dials() {
    let tls_cfg = server_config_tls13();
    let abort = LookupAbortHandle::new();
    let data_plane = MockCoordServer::start(|_, _tcp| {});
    let dp_port = data_plane.port();

    type PayloadBuilder = Box<dyn Fn(&str) -> String + Send + Sync>;
    let builders: Vec<(&str, PayloadBuilder)> = vec![
        (
            "unknown_field",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replacen(r#""format":"mc/1""#, r#""extra":1,"format":"mc/1""#, 1)
            }),
        ),
        (
            "duplicate_key_after_unicode_unescape",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replacen(
                    r#""format":"mc/1""#,
                    r#""format":"mc/1","\u0066ormat":"mc/1""#,
                    1,
                )
            }),
        ),
        (
            "mismatched_request_id",
            Box::new(move |_| {
                lookup_ok_json(
                    "99999999-9999-4999-8999-999999999999",
                    AUTH_A,
                    "prod",
                    1,
                    dp_port,
                )
            }),
        ),
        (
            "prefixed_intent_digest",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replace(INTENT_DIGEST, &format!("sha256:{INTENT_DIGEST}"))
            }),
        ),
        (
            "unsafe_qwp_origin_dotdot",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replace("/read/v1", "/../escape")
            }),
        ),
        (
            "unsafe_qwp_origin_plaintext_ws",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replace("wss://", "ws://")
            }),
        ),
        (
            "duplicate_node_id_coherence",
            Box::new(move |rid| {
                let valid = lookup_ok_json(rid, AUTH_A, "prod", 1, dp_port);
                valid.replace(NODE_REPLICA, NODE_PRIMARY)
            }),
        ),
    ];

    for (case_name, make_payload) in builders {
        let make_payload = Arc::new(make_payload);
        let srv = MockCoordServer::start({
            let tls_cfg = Arc::clone(&tls_cfg);
            let make_payload = Arc::clone(&make_payload);
            move |_, tcp| {
                let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
                let req = read_http_request(&mut tls).expect("read HTTP");
                let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
                send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
                let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
                let rid = extract_request_id(&payload);
                let bad_json = make_payload(&rid);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, bad_json.as_bytes());
                tls.graceful_close();
            }
        });

        let client = CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()]))
            .expect("client");
        match client.lookup_fresh(Duration::from_secs(5), &abort) {
            DiscoveryOutcome::Protocol(err) => {
                assert_eq!(err.code(), ErrorCode::ProtocolError, "case={case_name}");
                assert!(err.is_discovery_protocol_error(), "case={case_name}");
                assert!(!err.is_raft_history_fork(), "case={case_name}");
            }
            other => panic!("expected non-fork ProtocolError for {case_name}, got {other:?}"),
        }
        assert_eq!(srv.conn_count(), 1, "case={case_name} must not retry");
    }

    assert_eq!(
        data_plane.conn_count(),
        0,
        "rejected hostile mc/1 payloads must trigger 0 data-plane dials"
    );
}

#[test]
fn t018_atomic_concurrent_tofu_pinning_across_racing_callers() {
    let tls_cfg = server_config_tls13();
    let race_barrier = TestRendezvous::new(2);
    let _race_guard = race_barrier.abort_guard();
    let third_req_authority: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let race_barrier = Arc::clone(&race_barrier);
        let third_req_authority = Arc::clone(&third_req_authority);
        move |conn_idx, tcp| {
            let _conn_guard = if conn_idx < 2 {
                Some(race_barrier.abort_guard())
            } else {
                None
            };
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();

            if conn_idx < 2 {
                let auth = if conn_idx == 0 { AUTH_A } else { AUTH_B };
                send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", auth)]).unwrap();
                let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
                let rid = extract_request_id(&payload);
                // Synchronize both racing callers right before sending divergent authorities.
                race_barrier.wait();
                let reply = lookup_ok_json(&rid, auth, "prod", 1, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes());
                tls.graceful_close();
            } else {
                let echoed = req.header_ci("X-QuestDB-Authority").map(str::to_string);
                *third_req_authority.lock().unwrap() = echoed.clone();
                let auth = echoed.as_deref().unwrap_or(AUTH_A);
                send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", auth)]).unwrap();
                let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
                let rid = extract_request_id(&payload);
                let reply = lookup_ok_json(&rid, auth, "prod", 2, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes());
                tls.graceful_close();
            }
        }
    });

    let mut cfg = discovery_config(vec![srv.endpoint()]);
    cfg.authority_id = None; // TOFU
    let client = Arc::new(CoordinatorDiscoveryClient::new(cfg).expect("TOFU client"));

    let c1 = Arc::clone(&client);
    let c2 = Arc::clone(&client);
    let h1 =
        thread::spawn(move || c1.lookup_fresh(Duration::from_secs(5), &LookupAbortHandle::new()));
    let h2 =
        thread::spawn(move || c2.lookup_fresh(Duration::from_secs(5), &LookupAbortHandle::new()));

    let r1 = h1.join().expect("join caller 1");
    let r2 = h2.join().expect("join caller 2");

    let mut winners = Vec::new();
    let mut forks = 0usize;
    for res in [r1, r2] {
        match res {
            DiscoveryOutcome::Ok(snap) => winners.push(snap.cursor.authority_id.clone()),
            DiscoveryOutcome::Protocol(err) => {
                assert_eq!(err.code(), ErrorCode::ProtocolError);
                assert!(
                    err.is_raft_history_fork(),
                    "losing TOFU racer must see Raft fork"
                );
                assert!(err.is_discovery_protocol_error());
                forks += 1;
            }
            other => panic!("unexpected concurrent TOFU outcome: {other:?}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent TOFU caller must win"
    );
    assert_eq!(
        forks, 1,
        "exactly one concurrent TOFU caller must fail with Raft fork"
    );

    let pinned = client
        .pinned_scope()
        .authority_id
        .expect("pinned authority");
    assert_eq!(pinned, winners[0]);

    // Follow-up lookup must transmit the atomically pinned X-QuestDB-Authority header.
    match client.lookup_fresh(Duration::from_secs(5), &LookupAbortHandle::new()) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, pinned),
        other => panic!("expected Ok on follow-up lookup, got {other:?}"),
    }
    assert_eq!(
        third_req_authority.lock().unwrap().as_deref(),
        Some(pinned.as_str())
    );
}

#[test]
fn t018_101_authority_mismatch_rejected_as_raft_fork() {
    let tls_cfg = server_config_tls13();
    let abort = LookupAbortHandle::new();

    // Case A: Upfront discovery_authority = AUTH_A, server echoes 101 X-QuestDB-Authority = AUTH_B.
    let frames_seen = Arc::new(AtomicUsize::new(0));
    let srv_upfront = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let frames_seen = Arc::clone(&frames_seen);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_B)]).unwrap();
            if let Ok((op, _)) = read_client_ws_frame(&mut tls)
                && op == 0x1
            {
                frames_seen.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    let client_upfront =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv_upfront.endpoint()]))
            .expect("upfront client");
    match client_upfront.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_raft_history_fork());
            assert!(err.is_discovery_protocol_error());
        }
        other => panic!("expected Raft-fork ProtocolError on upfront 101 mismatch, got {other:?}"),
    }
    assert_eq!(
        frames_seen.load(Ordering::Acquire),
        0,
        "client must not send lookup payload after 101 X-QuestDB-Authority mismatch"
    );

    // Case B: TOFU mode, server echoes 101 X-QuestDB-Authority = AUTH_B but returns cursor AUTH_A.
    let srv_tofu = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_B)]).unwrap();
            let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
            let rid = extract_request_id(&payload);
            let reply = lookup_ok_json(&rid, AUTH_A, "prod", 1, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, reply.as_bytes());
            tls.graceful_close();
        }
    });

    let mut cfg = discovery_config(vec![srv_tofu.endpoint()]);
    cfg.authority_id = None;
    let client_tofu = CoordinatorDiscoveryClient::new(cfg).expect("TOFU client");
    match client_tofu.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_raft_history_fork());
            assert!(err.is_discovery_protocol_error());
        }
        other => {
            panic!("expected Raft-fork ProtocolError on TOFU 101/cursor mismatch, got {other:?}")
        }
    }
    assert!(
        client_tofu.pinned_scope().authority_id.is_none(),
        "rejected TOFU reply must leave authority pin unset"
    );
}

#[test]
fn t018_resumed_watch_attach_replay_c_now_gt_after_without_false_fork() {
    let tls_cfg = server_config_tls13();
    let seen_resume_index: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let done_signal = Signal::new();

    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let seen_resume_index = Arc::clone(&seen_resume_index);
        let done_signal = Arc::clone(&done_signal);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS accept");
            let req = read_http_request(&mut tls).expect("read HTTP");
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).unwrap();
            let (_, payload) = read_client_ws_frame(&mut tls).unwrap();
            let rid = extract_request_id(&payload);
            *seen_resume_index.lock().unwrap() = extract_resume_after_index(&payload);

            // Attach Snapshot at C_now = 7 > after (5), followed by replayed events 5->6, 6->7, and live 7->8.
            let snap7 = watch_snapshot_json(&rid, AUTH_A, "prod", 7, 9009);
            let ev6 = watch_event_json("stream-replay", AUTH_A, "prod", 5, 6, 9009);
            let ev7 = watch_event_json("stream-replay", AUTH_A, "prod", 6, 7, 9009);
            let ev8 = watch_event_json("stream-replay", AUTH_A, "prod", 7, 8, 9009);
            write_server_ws_frame(&mut tls, true, 0x1, snap7.as_bytes()).unwrap();
            write_server_ws_frame(&mut tls, true, 0x1, ev6.as_bytes()).unwrap();
            write_server_ws_frame(&mut tls, true, 0x1, ev7.as_bytes()).unwrap();
            write_server_ws_frame(&mut tls, true, 0x1, ev8.as_bytes()).unwrap();
            let _ = done_signal.wait_timeout(Duration::from_secs(5));
        }
    });

    let client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()])).expect("client");
    let listener = RecordingListener::new();
    let after = make_cursor(AUTH_A, Some(DB_ID), 1, 1, 5);
    let mut handle = client
        .watch(
            Some(after),
            Duration::ZERO,
            Arc::clone(&listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start resumed watch");

    let reached_8 = listener.wait_until(Duration::from_secs(5), |events| {
        events
            .iter()
            .any(|ev| matches!(ev, WatchNotification::Snapshot(s) if s.cursor.index.get() == 8))
    });
    done_signal.set();
    handle.stop_and_join(Duration::from_millis(500));

    assert!(
        reached_8,
        "resumed watch must advance cleanly through replay to live index 8"
    );
    assert_eq!(seen_resume_index.lock().unwrap().as_deref(), Some("5"));
    assert_eq!(listener.snapshot_indices(), vec![7, 6, 7, 8]);
    assert!(
        !listener.has_raft_fork(),
        "resumed replay must never trigger a false Raft fork"
    );
    assert!(!listener.has_non_fork_protocol_error());
}

#[cfg(unix)]
#[test]
fn t018_unix_broken_pipe_sigpipe_protection() {
    let tls_cfg = server_config_tls13();
    let reset_sent = Signal::new();

    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let reset_sent = Arc::clone(&reset_sent);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            if conn_idx > 0 {
                // Stop retry loop promptly after conn 0 exercised the RST/EPIPE path.
                let body = wire_error_json(None, "authority_unavailable", Some(10_000));
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
                tls.graceful_close();
                return;
            }
            let Some(ws_key) = req.header_ci("Sec-WebSocket-Key") else {
                return;
            };
            if send_ws_101(&mut tls, ws_key, &[("X-QuestDB-Authority", AUTH_A)]).is_err() {
                return;
            }
            // Send an abrupt TCP RST right after 101 so subsequent client writes hit EPIPE/ECONNRESET.
            let sock = socket2::SockRef::from(&tls.tcp);
            let _ = sock.set_linger(Some(Duration::ZERO));
            drop(tls);
            reset_sent.set();
        }
    });

    let mut cfg = discovery_config(vec![srv.endpoint()]);
    cfg.lookup_timeout = Duration::from_secs(5);
    let client = CoordinatorDiscoveryClient::new(cfg).expect("client");
    let abort = LookupAbortHandle::new();

    match client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Unavailable { .. } => {}
        other => panic!("expected clean Unavailable on peer RST/broken pipe, got {other:?}"),
    }
    assert!(reset_sent.wait_timeout(Duration::from_secs(2)));

    // Also verify raw NoSigpipeTcp writes on a peer-reset socket return an io::Error without SIGPIPE.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind reset listener");
    let addr = listener.local_addr().unwrap();
    let connected = Signal::new();
    let connected_t = Arc::clone(&connected);
    let peer_done = Signal::new();
    let peer_done_t = Arc::clone(&peer_done);
    let acceptor = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        assert!(
            connected_t.wait_timeout(Duration::from_secs(5)),
            "client did not complete connect_tcp_abortable before peer RST"
        );
        let sock_ref = socket2::SockRef::from(&sock);
        let _ = sock_ref.set_linger(Some(Duration::ZERO));
        drop(sock);
        peer_done_t.set();
    });

    let mut tcp = connect_tcp_abortable(addr, Instant::now() + Duration::from_secs(2), &abort)
        .expect("connect");
    connected.set();
    assert!(peer_done.wait_timeout(Duration::from_secs(2)));
    let payload = [0xABu8; 4096];
    let mut saw_write_err = false;
    let write_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < write_deadline {
        if let Err(e) = tcp.write_all(&payload) {
            assert!(
                matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ),
                "unexpected error kind on reset socket: {e:?}"
            );
            saw_write_err = true;
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    acceptor.join().unwrap();
    assert!(
        saw_write_err,
        "writing to reset socket must return EPIPE/ECONNRESET without SIGPIPE"
    );
}

// ---------------------------------------------------------------------------
// Resilience Loopback Tests
// ---------------------------------------------------------------------------

#[test]
fn t025_random_start_voter_distribution_and_sequential_roll_forward() {
    let endpoints: Vec<CoordinatorEndpoint> =
        (0..4).map(|i| loopback_endpoint(19000 + i)).collect();
    let mut starts = HashSet::new();
    for _ in 0..64 {
        let c = CoordinatorDiscoveryClient::new(discovery_config(endpoints.clone()))
            .expect("create client");
        starts.insert(c.start_voter_index());
    }
    assert!(
        starts.len() >= 2,
        "CSPRNG starting voter index must vary across clients, saw only {starts:?}"
    );

    // 3 real loopback TLS 1.3 coordinators: 3 consecutive lookups roll forward sequentially across all 3.
    let tls_cfg = server_config_tls13();
    let hit_order: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let servers: Vec<MockCoordServer> = (0..3)
        .map(|idx| {
            let tls_cfg = Arc::clone(&tls_cfg);
            let hit_order = Arc::clone(&hit_order);
            MockCoordServer::start(move |_, tcp| {
                hit_order.lock().unwrap().push(idx);
                serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 1);
            })
        })
        .collect();

    let eps: Vec<CoordinatorEndpoint> = servers.iter().map(MockCoordServer::endpoint).collect();
    let client = CoordinatorDiscoveryClient::new(discovery_config(eps)).expect("client");
    let start = client.start_voter_index();
    let abort = LookupAbortHandle::new();

    for _ in 0..3 {
        match client.lookup_fresh(Duration::from_secs(5), &abort) {
            DiscoveryOutcome::Ok(_) => {}
            other => panic!("expected Ok on rolling lookup, got {other:?}"),
        }
    }

    let expected = vec![start, (start + 1) % 3, (start + 2) % 3];
    assert_eq!(*hit_order.lock().unwrap(), expected);
}

#[test]
fn t025_skewed_70_ipv6_2_ipv4_multi_ip_dial_and_zero_dns_addresses() {
    let tls_cfg = server_config_tls13();
    let srv1 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 1)
    });
    let srv2 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 2)
    });

    // Build 70 unreachable IPv6 addresses + 2 reachable IPv4 loopback coordinators.
    let mut raw: Vec<SocketAddr> = (1..=70u16)
        .map(|n| {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)),
                9093,
            )
        })
        .collect();
    raw.push(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        srv1.port(),
    ));
    raw.push(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        srv2.port(),
    ));

    let mut offset = 0usize;
    let ordered_0 = order_dns_answers(raw.clone(), &mut offset).expect("interleaved round 0");
    assert_eq!(ordered_0.len(), 64);
    assert!(ordered_0[0].is_ipv6());
    assert_eq!(
        ordered_0[1],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv1.port())
    );

    // Rotate once: IPv4 is still candidate #2 and rotates from srv1 to srv2.
    let ordered_1 = order_dns_answers(raw, &mut offset).expect("interleaved round 1");
    assert_eq!(ordered_1.len(), 64);
    assert!(ordered_1[0].is_ipv6());
    assert_eq!(
        ordered_1[1],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv2.port())
    );

    // Real dial through candidate #0 (unreachable IPv6) -> candidate #1 (reachable IPv4 loopback).
    let abort = LookupAbortHandle::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut dialed_addr = None;
    for (idx, &addr) in ordered_0[..2].iter().enumerate() {
        let per_candidate_budget = if idx == 0 {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(2)
        };
        if let Ok(sock) = connect_tcp_abortable(addr, Instant::now() + per_candidate_budget, &abort)
        {
            dialed_addr = Some(addr);
            drop(sock);
            break;
        }
    }
    assert_eq!(
        dialed_addr,
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            srv1.port()
        )),
        "skewed 70-IPv6 / 2-IPv4 list must reach IPv4 on candidate #2"
    );
    assert!(Instant::now() < deadline);

    // 0 DNS addresses returns CouldNotResolveAddr, and an unresolvable coordinator fails cleanly.
    let mut off_empty = 0usize;
    let err = order_dns_answers(Vec::<SocketAddr>::new(), &mut off_empty).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CouldNotResolveAddr);

    let nxdomain_ep = CoordinatorEndpoint::parse("nonexistent-coord-t025.invalid:9093")
        .expect("parse invalid domain");
    let mut nx_cfg = discovery_config(vec![nxdomain_ep]);
    nx_cfg.lookup_timeout = Duration::from_secs(2);
    let nx_client = CoordinatorDiscoveryClient::new(nx_cfg).expect("nx client");
    match nx_client.lookup_fresh(Duration::from_secs(2), &abort) {
        DiscoveryOutcome::Unavailable { .. } => {}
        other => panic!("expected Unavailable on unresolvable coordinator, got {other:?}"),
    }
}

#[test]
fn t025_20_hanging_qwp_origin_dns_isolated_from_coordinator_dns_and_ip_literals() {
    assert_eq!(MAX_COORDINATOR_DNS_WORKERS, 16);
    assert_eq!(MAX_DATA_PLANE_DNS_WORKERS, 16);

    let tls_cfg = server_config_tls13();
    let coord_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 1)
    });
    let data_srv = MockCoordServer::start(|_, mut tcp| {
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 1];
        let _ = tcp.read(&mut buf);
    });

    // Deterministically occupy ALL 16 production data-plane DNS worker slots via
    // `gate_for(DnsPlane::DataPlane)` so isolation is tested under guaranteed saturation
    // rather than racing OS `.invalid` lookups that may return NXDOMAIN immediately.
    let _saturated_dp_permits = crate::discovery::dns::acquire_production_dns_permits_for_test(
        DnsPlane::DataPlane,
        crate::discovery::dns::MAX_DATA_PLANE_DNS_WORKERS,
    );
    assert_eq!(
        crate::discovery::dns::production_dns_active_workers_for_test(DnsPlane::DataPlane),
        crate::discovery::dns::MAX_DATA_PLANE_DNS_WORKERS,
        "all 16 production data-plane DNS slots must be occupied during isolation checks"
    );

    // Confirm a 17th data-plane DNS lookup genuinely blocks on the saturated production gate
    // and wakes promptly on abort.
    let dp_waiter_abort = LookupAbortHandle::new();
    let dp_waiter_abort_w = dp_waiter_abort.clone();
    let dp_waiter = thread::spawn(move || {
        let mut off = 0usize;
        resolve_host_port(
            DnsPlane::DataPlane,
            "saturated-check.example.invalid",
            9009,
            &mut off,
            Instant::now() + Duration::from_secs(10),
            &dp_waiter_abort_w,
        )
    });
    dp_waiter_abort.abort();
    let dp_waiter_err = dp_waiter
        .join()
        .expect("dp waiter join")
        .expect_err("saturated data-plane DNS lookup must abort");
    assert_eq!(dp_waiter_err.code(), ErrorCode::Cancelled);

    // 1. Coordinator IP-literal lookup succeeds immediately (bypasses DNS).
    let coord_abort = LookupAbortHandle::new();
    let ip_client = CoordinatorDiscoveryClient::new(discovery_config(vec![coord_srv.endpoint()]))
        .expect("ip client");
    match ip_client.lookup_fresh(Duration::from_secs(5), &coord_abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
        other => panic!("expected coordinator IP-literal lookup Ok, got {other:?}"),
    }

    // 2. Coordinator DNS plane (`localhost:<port>`) lookup succeeds without data-plane starvation.
    let mut coord_off = 0usize;
    let resolved_localhost = resolve_host_port(
        DnsPlane::Coordinator,
        "localhost",
        coord_srv.port(),
        &mut coord_off,
        Instant::now() + Duration::from_secs(5),
        &coord_abort,
    )
    .expect("coordinator DNS resolution for localhost must not starve");
    assert!(!resolved_localhost.is_empty());

    let dns_ep = CoordinatorEndpoint::parse(&format!("localhost:{}", coord_srv.port()))
        .expect("parse localhost endpoint");
    let dns_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![dns_ep])).expect("dns client");
    match dns_client.lookup_fresh(Duration::from_secs(5), &coord_abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.authority_id, AUTH_A),
        other => panic!("expected coordinator DNS lookup Ok, got {other:?}"),
    }

    // 3. Data-plane IP-literal dial also bypasses the saturated data-plane DNS worker pool.
    let ip_origin = ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{}/read/v1", data_srv.port()))
        .expect("parse IP literal origin");
    let tls_id = TlsPeerName::parse("localhost").expect("tls id");
    let mut dp_ip_off = 0usize;
    let dialed = dial_qwp_origin(
        DialTarget {
            origin: &ip_origin,
            tls_identity: &tls_id,
        },
        &mut dp_ip_off,
        Instant::now() + Duration::from_secs(2),
        &coord_abort,
    )
    .expect("data-plane IP literal must bypass DNS worker cap");
    assert_eq!(dialed.peer_addr.port(), data_srv.port());
    drop(dialed);

    assert_eq!(
        crate::discovery::dns::production_dns_active_workers_for_test(DnsPlane::DataPlane),
        crate::discovery::dns::MAX_DATA_PLANE_DNS_WORKERS,
        "all 16 production data-plane DNS slots must stay occupied throughout isolation checks"
    );
    drop(_saturated_dp_permits);
}

#[test]
fn t025_prompt_abort_wakeup_across_dns_dial_tls_http_ws_and_watch() {
    let tls_cfg = server_config_tls13();

    // 1. Pre-aborted DNS and dial wake immediately with Cancelled.
    let pre_aborted = LookupAbortHandle::new();
    pre_aborted.abort();
    let t0 = Instant::now();
    let mut off = 0usize;
    let dns_err = resolve_host_port(
        DnsPlane::Coordinator,
        "localhost",
        9093,
        &mut off,
        Instant::now() + Duration::from_secs(10),
        &pre_aborted,
    )
    .unwrap_err();
    assert_eq!(dns_err.code(), ErrorCode::Cancelled);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "pre-aborted DNS took {:?}",
        t0.elapsed()
    );

    match connect_tcp_abortable(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9093),
        Instant::now() + Duration::from_secs(10),
        &pre_aborted,
    ) {
        Ok(_) => panic!("expected Cancelled on pre-aborted dial"),
        Err(dial_err) => assert_eq!(dial_err.code(), ErrorCode::Cancelled),
    }

    // 2. Abort during TLS handshake against a silent peer holding socket for 10 s.
    let tls_entered = Signal::new();
    let tls_release = Signal::new();
    let tls_hung_srv = MockCoordServer::start({
        let tls_entered = Arc::clone(&tls_entered);
        let tls_release = Arc::clone(&tls_release);
        move |_, mut tcp| {
            let mut b = [0u8; 1];
            let _ = tcp.read(&mut b);
            tls_entered.set();
            let _ = tls_release.wait_timeout(Duration::from_secs(10));
        }
    });
    let abort_tls = LookupAbortHandle::new();
    let tls_client = Arc::new(
        CoordinatorDiscoveryClient::new(discovery_config(vec![tls_hung_srv.endpoint()]))
            .expect("tls hung client"),
    );
    let h_tls = {
        let c = Arc::clone(&tls_client);
        let a = abort_tls.clone();
        thread::spawn(move || c.lookup_fresh(Duration::from_secs(10), &a))
    };
    assert!(tls_entered.wait_timeout(Duration::from_secs(3)));
    let t_tls = Instant::now();
    abort_tls.abort();
    let res_tls = h_tls.join().expect("join tls abort");
    let elapsed_tls = t_tls.elapsed();
    tls_release.set();
    assert!(
        matches!(res_tls, DiscoveryOutcome::Cancelled(_)),
        "got {res_tls:?}"
    );
    assert!(
        elapsed_tls < Duration::from_secs(2),
        "TLS handshake abort took {elapsed_tls:?}"
    );

    // 3. Abort during HTTP 101 upgrade against a silent TLS 1.3 peer.
    let http_entered = Signal::new();
    let http_release = Signal::new();
    let http_hung_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let http_entered = Arc::clone(&http_entered);
        let http_release = Arc::clone(&http_release);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let _ = read_http_request(&mut tls);
            http_entered.set();
            let _ = http_release.wait_timeout(Duration::from_secs(10));
        }
    });
    let abort_http = LookupAbortHandle::new();
    let http_client = Arc::new(
        CoordinatorDiscoveryClient::new(discovery_config(vec![http_hung_srv.endpoint()]))
            .expect("http hung client"),
    );
    let h_http = {
        let c = Arc::clone(&http_client);
        let a = abort_http.clone();
        thread::spawn(move || c.lookup_fresh(Duration::from_secs(10), &a))
    };
    assert!(http_entered.wait_timeout(Duration::from_secs(3)));
    let t_http = Instant::now();
    abort_http.abort();
    let res_http = h_http.join().expect("join http abort");
    let elapsed_http = t_http.elapsed();
    http_release.set();
    assert!(
        matches!(res_http, DiscoveryOutcome::Cancelled(_)),
        "got {res_http:?}"
    );
    assert!(
        elapsed_http < Duration::from_secs(2),
        "HTTP upgrade abort took {elapsed_http:?}"
    );

    // 4. Abort during WS lookup reply against a silent post-101 peer.
    let ws_entered = Signal::new();
    let ws_release = Signal::new();
    let ws_hung_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let ws_entered = Arc::clone(&ws_entered);
        let ws_release = Arc::clone(&ws_release);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let _ = read_client_ws_frame(&mut tls);
            ws_entered.set();
            let _ = ws_release.wait_timeout(Duration::from_secs(10));
        }
    });
    let abort_ws = LookupAbortHandle::new();
    let ws_client = Arc::new(
        CoordinatorDiscoveryClient::new(discovery_config(vec![ws_hung_srv.endpoint()]))
            .expect("ws hung client"),
    );
    let h_ws = {
        let c = Arc::clone(&ws_client);
        let a = abort_ws.clone();
        thread::spawn(move || c.lookup_fresh(Duration::from_secs(10), &a))
    };
    assert!(ws_entered.wait_timeout(Duration::from_secs(3)));
    let t_ws = Instant::now();
    abort_ws.abort();
    let res_ws = h_ws.join().expect("join ws abort");
    let elapsed_ws = t_ws.elapsed();
    ws_release.set();
    assert!(
        matches!(res_ws, DiscoveryOutcome::Cancelled(_)),
        "got {res_ws:?}"
    );
    assert!(
        elapsed_ws < Duration::from_secs(2),
        "WS lookup reply abort took {elapsed_ws:?}"
    );

    // 5. Abort an active silent watch promptly via parent_stop / stop_and_join.
    let watch_release = Signal::new();
    let watch_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let watch_release = Arc::clone(&watch_release);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            let snap = watch_snapshot_json(&rid, AUTH_A, "prod", 1, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, snap.as_bytes());
            let _ = watch_release.wait_timeout(Duration::from_secs(10));
        }
    });
    let watch_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![watch_srv.endpoint()]))
            .expect("watch client");
    let listener = RecordingListener::new();
    let parent_stop = LookupAbortHandle::new();
    let mut handle = watch_client
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&listener) as Arc<dyn WatchListener>,
            Some(parent_stop.clone()),
        )
        .expect("start watch");
    assert!(listener.wait_until(Duration::from_secs(3), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(_)))
    }));
    let t_watch = Instant::now();
    parent_stop.abort();
    handle.stop_and_join(Duration::from_secs(2));
    let elapsed_watch = t_watch.elapsed();
    watch_release.set();
    assert!(
        elapsed_watch < Duration::from_secs(2),
        "active watch abort took {elapsed_watch:?}"
    );
}

#[test]
fn t025_slowloris_error_body_deadline_and_zero_window_write_timeout() {
    let tls_cfg = server_config_tls13();

    // 1. Slowloris 503 with Content-Length: 65536 dribbling 1 byte every 50 ms.
    let slowloris_stop = Signal::new();
    let slowloris_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let slowloris_stop = Arc::clone(&slowloris_stop);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            if read_http_request(&mut tls).is_err() {
                return;
            }
            let hdr = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 65536\r\n\r\n";
            if tls.write_all(hdr.as_bytes()).is_err() || tls.flush().is_err() {
                return;
            }
            for _ in 0..60 {
                if slowloris_stop.wait_timeout(Duration::from_millis(50)) {
                    break;
                }
                if tls.write_all(b"x").is_err() || tls.flush().is_err() {
                    break;
                }
            }
        }
    });

    let cfg = discovery_config(vec![slowloris_srv.endpoint()]);
    let reloader =
        CoordinatorTlsReloader::new(cfg.tls.clone(), cfg.fallback_ca).expect("tls reloader");
    let abort = LookupAbortHandle::new();
    let bundle = reloader
        .refresh(Instant::now() + Duration::from_secs(2), &abort)
        .expect("refresh bundle");
    let mut off = 0usize;
    let t0 = Instant::now();
    let conn_err = match connect_discovery_ws(
        &slowloris_srv.endpoint(),
        &bundle,
        Some(AUTH_A),
        &mut off,
        Instant::now() + Duration::from_millis(600),
        &abort,
    ) {
        Ok(_) => panic!("slowloris 503 must not succeed"),
        Err(e) => e,
    };
    let slowloris_elapsed = t0.elapsed();
    slowloris_stop.set();
    assert!(
        matches!(
            conn_err,
            WsConnectError::HttpStatus { ref reject, .. }
                if reject.status == 503 && reject.body.len() < 65_536
        ),
        "slowloris 503 must stop at monotonic deadline while preserving HTTP 503 status, got {conn_err:?}"
    );
    assert!(
        slowloris_elapsed < Duration::from_secs(3),
        "slowloris timeout took too long: {slowloris_elapsed:?}"
    );

    // 2. Zero-window write timeout: server completes 101 then stops reading completely.
    let zero_win_release = Signal::new();
    let zero_win_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let zero_win_release = Arc::clone(&zero_win_release);
        move |_, tcp| {
            let sock_ref = socket2::SockRef::from(&tcp);
            let _ = sock_ref.set_recv_buffer_size(4096);
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            // Never read again so the kernel TCP receive window drops to 0.
            let _ = zero_win_release.wait_timeout(Duration::from_secs(10));
        }
    });

    let mut conn = connect_discovery_ws(
        &zero_win_srv.endpoint(),
        &bundle,
        Some(AUTH_A),
        &mut off,
        Instant::now() + Duration::from_secs(5),
        &abort,
    )
    .expect("connect zero-window peer");

    let write_deadline = Instant::now() + Duration::from_millis(500);
    conn.set_deadline(write_deadline);
    let chunk = "A".repeat(16 * 1024);
    let t_write = Instant::now();
    let mut saw_timeout = false;
    for _ in 0..512 {
        match conn.send_text(&chunk) {
            Ok(()) => {}
            Err(WsRecvError::TimedOut) => {
                saw_timeout = true;
                break;
            }
            Err(other) => {
                panic!("expected WsRecvError::TimedOut on zero-window write, got {other:?}")
            }
        }
    }
    let write_elapsed = t_write.elapsed();
    zero_win_release.set();
    assert!(
        saw_timeout,
        "writes against a non-reading peer must hit monotonic write timeout"
    );
    assert!(
        write_elapsed < Duration::from_secs(3),
        "zero-window write timeout took too long: {write_elapsed:?}"
    );
}

#[test]
fn t025_multi_voter_recovery_retry_after_and_exhaustion_ranking() {
    let tls_cfg = server_config_tls13();
    let tls12_cfg = server_config_tls12_only();
    let abort = LookupAbortHandle::new();

    // Part A: 6-voter round-1 recovery across 5 distinct fault classes + 1 healthy voter.
    let v_json_503 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let body = wire_error_json(None, "authority_unavailable", Some(10_000));
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let v_html_503 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let body = "<html><body>503 Proxy Unavailable</body></html>";
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 10\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let v_429 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let resp =
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 10\r\nContent-Length: 0\r\n\r\n";
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let v_403 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let v_tls12 = MockCoordServer::start({
        let tls12_cfg = Arc::clone(&tls12_cfg);
        move |_, tcp| {
            let _ = ServerTlsStream::accept(tcp, &tls12_cfg);
        }
    });
    let v_healthy = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 7)
    });

    let multi_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        v_json_503.endpoint(),
        v_html_503.endpoint(),
        v_429.endpoint(),
        v_403.endpoint(),
        v_tls12.endpoint(),
        v_healthy.endpoint(),
    ]))
    .expect("multi-voter client")
    .with_start_voter_index(0);
    let t0 = Instant::now();
    match multi_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.index.get(), 7),
        other => panic!("expected round-1 multi-voter recovery Ok, got {other:?}"),
    }
    assert_eq!(v_json_503.conn_count(), 1, "JSON 503 voter must be visited");
    assert_eq!(v_html_503.conn_count(), 1, "HTML 503 voter must be visited");
    assert_eq!(v_429.conn_count(), 1, "HTTP 429 voter must be visited");
    assert_eq!(v_403.conn_count(), 1, "HTTP 403 voter must be visited");
    assert_eq!(v_tls12.conn_count(), 1, "TLS 1.2 voter must be visited");
    assert_eq!(v_healthy.conn_count(), 1, "healthy voter must be visited");
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "round-1 walk across untried voters must not sleep for retry_after_ms=10000, took {:?}",
        t0.elapsed()
    );

    // Part B: 2 voters both fail in round 1 with retry_after_ms=60 and 3000, then succeed in round 2
    // after sleeping min(60, 3000) = 60 ms.
    let make_round2_voter = |hint_ms: u32| {
        let tls_cfg = Arc::clone(&tls_cfg);
        MockCoordServer::start(move |conn_idx, tcp| {
            if conn_idx == 0 {
                let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
                let _ = read_http_request(&mut tls);
                let body = wire_error_json(None, "authority_unavailable", Some(hint_ms));
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
                tls.graceful_close();
            } else {
                serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 9);
            }
        })
    };
    let r2_a = make_round2_voter(60);
    let r2_b = make_round2_voter(3_000);
    let r2_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![r2_a.endpoint(), r2_b.endpoint()]))
            .expect("round-2 client");
    let t_r2 = Instant::now();
    match r2_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.index.get(), 9),
        other => panic!("expected round-2 recovery Ok, got {other:?}"),
    }
    assert!(
        t_r2.elapsed() >= Duration::from_millis(50)
            && t_r2.elapsed() < Duration::from_millis(2_500),
        "expected min(retry_after_ms) round-2 delay (~60 ms, well below 3000 ms), got {:?}",
        t_r2.elapsed()
    );

    // Part C: remaining <= delay early stop returns Unavailable immediately without sleeping.
    let v_big_hint = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let body = wire_error_json(None, "authority_unavailable", Some(10_000));
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let mut big_hint_cfg = discovery_config(vec![v_big_hint.endpoint()]);
    big_hint_cfg.lookup_timeout = Duration::from_secs(5);
    let big_hint_client = CoordinatorDiscoveryClient::new(big_hint_cfg).expect("big hint client");
    let t_stop = Instant::now();
    match big_hint_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Unavailable {
            reason,
            quorum_unavailable,
            ..
        } => {
            assert_eq!(reason, ReasonCode::AuthorityUnavailable);
            assert!(quorum_unavailable);
        }
        other => panic!("expected early-stop Unavailable, got {other:?}"),
    }
    assert!(
        t_stop.elapsed() < Duration::from_secs(3),
        "remaining <= delay must stop without sleeping full budget, took {:?}",
        t_stop.elapsed()
    );
    assert_eq!(v_big_hint.conn_count(), 1);

    // Part D: Exhaustion ranking Unavailable > Refused > TlsError.
    let rank_unavail = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |conn_idx, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            // Round 1 returns 40 ms so client retries round 2; round 2 returns 10_000 ms so
            // client deterministically stops early after proving retryable-only round-2 retry.
            let hint_ms = if conn_idx == 0 { 40 } else { 10_000 };
            let body = wire_error_json(None, "authority_unavailable", Some(hint_ms));
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let rank_refused = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| {
            let mut tls = ServerTlsStream::accept(tcp, &tls_cfg).expect("TLS");
            let _ = read_http_request(&mut tls);
            let body = wire_error_json(None, "authority_mismatch", None);
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.graceful_close();
        }
    });
    let rank_tls = MockCoordServer::start({
        let tls12_cfg = Arc::clone(&tls12_cfg);
        move |_, tcp| {
            let _ = ServerTlsStream::accept(tcp, &tls12_cfg);
        }
    });

    // D1: Unavailable + Refused + TlsError -> Unavailable (and Refused/TlsError skipped after round 1).
    let mut d1_cfg = discovery_config(vec![
        rank_unavail.endpoint(),
        rank_refused.endpoint(),
        rank_tls.endpoint(),
    ]);
    d1_cfg.lookup_timeout = Duration::from_secs(5);
    let d1_client = CoordinatorDiscoveryClient::new(d1_cfg).expect("d1 client");
    match d1_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Unavailable {
            reason,
            quorum_unavailable,
            ..
        } => {
            assert_eq!(reason, ReasonCode::AuthorityUnavailable);
            assert!(quorum_unavailable);
        }
        other => panic!("expected Unavailable ranking over Refused+TlsError, got {other:?}"),
    }
    assert_eq!(
        rank_refused.conn_count(),
        1,
        "refused voter must not be retried"
    );
    assert_eq!(
        rank_tls.conn_count(),
        1,
        "TLS-failed voter must not be retried"
    );
    assert!(
        rank_unavail.conn_count() >= 2,
        "retryable voter must be retried across rounds"
    );

    // D2: Refused + TlsError -> Refused immediately without sleeping for 5 s timeout.
    let d2_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        rank_refused.endpoint(),
        rank_tls.endpoint(),
    ]))
    .expect("d2 client");
    let t_d2 = Instant::now();
    match d2_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Refused {
            error_code,
            http_status,
            detail,
            ..
        } => {
            assert_eq!(error_code, Some(WireErrorCode::AuthorityMismatch));
            assert_eq!(http_status, Some(409));
            assert!(detail.contains("409 authority mismatch"), "detail={detail}");
        }
        other => panic!("expected Refused ranking over TlsError, got {other:?}"),
    }
    assert!(
        t_d2.elapsed() < Duration::from_secs(3),
        "Refused+TlsError exhaustion must not sleep, took {:?}",
        t_d2.elapsed()
    );

    // D3: TlsError only -> Tls immediately.
    let d3_client = CoordinatorDiscoveryClient::new(discovery_config(vec![rank_tls.endpoint()]))
        .expect("d3 client");
    match d3_client.lookup_fresh(Duration::from_secs(3), &abort) {
        DiscoveryOutcome::Tls(err) => {
            assert_eq!(err.code(), ErrorCode::TlsError);
            assert!(err.is_coordinator_tls_error());
        }
        other => panic!("expected Tls on TLS-only failure, got {other:?}"),
    }
}

#[test]
fn t025_watch_1001_resnapshot_non_fork_protocol_error_and_refusal_recovery() {
    let tls_cfg = server_config_tls13();

    // 1. WS Close 1001 Going Away preserves resume_after and recovers cleanly.
    let conn1_resume: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let release_1001 = Signal::new();
    let srv_1001 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let conn1_resume = Arc::clone(&conn1_resume);
        let release_1001 = Arc::clone(&release_1001);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            if conn_idx == 0 {
                let snap3 = watch_snapshot_json(&rid, AUTH_A, "prod", 3, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap3.as_bytes());
                let _ = write_server_ws_frame(&mut tls, true, 0x8, &1001u16.to_be_bytes());
                tls.graceful_close();
            } else {
                *conn1_resume.lock().unwrap() = extract_resume_after_index(&payload);
                let snap3 = watch_snapshot_json(&rid, AUTH_A, "prod", 3, 9009);
                let ev4 = watch_event_json("s-1001", AUTH_A, "prod", 3, 4, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap3.as_bytes());
                let _ = write_server_ws_frame(&mut tls, true, 0x1, ev4.as_bytes());
                let _ = release_1001.wait_timeout(Duration::from_secs(5));
            }
        }
    });
    let client_1001 =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv_1001.endpoint()])).expect("1001");
    let listener_1001 = RecordingListener::new();
    let mut h_1001 = client_1001
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&listener_1001) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start 1001 watch");
    let got_4 = listener_1001.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 4))
    });
    release_1001.set();
    h_1001.stop_and_join(Duration::from_millis(500));
    assert!(got_4, "watch must recover after WS 1001 Going Away");
    assert_eq!(conn1_resume.lock().unwrap().as_deref(), Some("3"));

    // 2. resnapshot_required (mid-stream and on attach) resets resume_after to null and recovers.
    let resnap_resumes: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let release_resnap = Signal::new();
    let srv_resnap = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let resnap_resumes = Arc::clone(&resnap_resumes);
        let release_resnap = Arc::clone(&release_resnap);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            resnap_resumes
                .lock()
                .unwrap()
                .push(extract_resume_after_index(&payload));

            match conn_idx {
                0 => {
                    let snap5 = watch_snapshot_json(&rid, AUTH_A, "prod", 5, 9009);
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, snap5.as_bytes());
                    let resnap = r#"{"kind":"resnapshot_required","reason":"history_missing"}"#;
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, resnap.as_bytes());
                    tls.graceful_close();
                }
                1 => {
                    // Bare resnapshot_required directly on watch attach.
                    let resnap = r#"{"kind":"resnapshot_required","reason":"catchup_pending"}"#;
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, resnap.as_bytes());
                    tls.graceful_close();
                }
                _ => {
                    let snap6 = watch_snapshot_json(&rid, AUTH_A, "prod", 6, 9009);
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, snap6.as_bytes());
                    let _ = release_resnap.wait_timeout(Duration::from_secs(5));
                }
            }
        }
    });
    let client_resnap =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv_resnap.endpoint()]))
            .expect("resnap");
    let listener_resnap = RecordingListener::new();
    let mut h_resnap = client_resnap
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&listener_resnap) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start resnap watch");
    let got_6 = listener_resnap.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 6))
    });
    release_resnap.set();
    h_resnap.stop_and_join(Duration::from_millis(500));
    assert!(
        got_6,
        "watch must recover after mid-stream and attach resnapshot_required"
    );
    assert!(listener_resnap.has_resnapshotting_disconnect());
    assert!(!listener_resnap.has_raft_fork());
    assert_eq!(*resnap_resumes.lock().unwrap(), vec![None, None, None]);

    // 3. Non-fork ProtocolError (WS Close 1009) surfaces NonForkProtocolError without RaftFork,
    // resets resume_after, and recovers on reconnect.
    let proto_resume: Arc<Mutex<Option<String>>> =
        Arc::new(Mutex::new(Some("sentinel".to_string())));
    let release_proto = Signal::new();
    let srv_proto = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let proto_resume = Arc::clone(&proto_resume);
        let release_proto = Arc::clone(&release_proto);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            if conn_idx == 0 {
                let snap2 = watch_snapshot_json(&rid, AUTH_A, "prod", 2, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap2.as_bytes());
                let _ = write_server_ws_frame(&mut tls, true, 0x8, &1009u16.to_be_bytes());
                tls.graceful_close();
            } else {
                *proto_resume.lock().unwrap() = extract_resume_after_index(&payload);
                let snap3 = watch_snapshot_json(&rid, AUTH_A, "prod", 3, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap3.as_bytes());
                let _ = release_proto.wait_timeout(Duration::from_secs(5));
            }
        }
    });
    let client_proto =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv_proto.endpoint()]))
            .expect("proto");
    let listener_proto = RecordingListener::new();
    let mut h_proto = client_proto
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&listener_proto) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start proto watch");
    let got_3 = listener_proto.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 3))
    });
    release_proto.set();
    h_proto.stop_and_join(Duration::from_millis(500));
    assert!(got_3, "watch must recover after non-fork ProtocolError");
    assert!(listener_proto.has_non_fork_protocol_error());
    assert!(!listener_proto.has_raft_fork());
    assert_eq!(*proto_resume.lock().unwrap(), None);

    // 4. Watch-attach refusals (HTTP 403 then WireErrorReply not_authorized) recover on reconnect.
    let release_refusal = Signal::new();
    let srv_refusal = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let release_refusal = Arc::clone(&release_refusal);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            match conn_idx {
                0 => {
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                    tls.graceful_close();
                }
                1 => {
                    let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
                    let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
                    let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                        return;
                    };
                    let rid = extract_request_id(&payload);
                    let err_reply = wire_error_json(Some(&rid), "not_authorized", None);
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, err_reply.as_bytes());
                    tls.graceful_close();
                }
                _ => {
                    let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
                    let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
                    let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                        return;
                    };
                    let rid = extract_request_id(&payload);
                    let snap1 = watch_snapshot_json(&rid, AUTH_A, "prod", 1, 9009);
                    let _ = write_server_ws_frame(&mut tls, true, 0x1, snap1.as_bytes());
                    let _ = release_refusal.wait_timeout(Duration::from_secs(5));
                }
            }
        }
    });
    let client_refusal =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv_refusal.endpoint()]))
            .expect("refusal");
    let listener_refusal = RecordingListener::new();
    let mut h_refusal = client_refusal
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&listener_refusal) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start refusal watch");
    let got_1 = listener_refusal.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 1))
    });
    release_refusal.set();
    h_refusal.stop_and_join(Duration::from_millis(500));
    assert!(
        got_1,
        "watch must recover after HTTP 403 and WireErrorReply refusals"
    );
    assert!(srv_refusal.conn_count() >= 3);
}

#[test]
fn t025_watch_idle_ping_pong_nat_eviction_and_wrong_pong_rejection() {
    let tls_cfg = server_config_tls13();

    // Part A: Wrong Pong payload must NEVER reset the Pong deadline; the server answers EVERY
    // client Ping on conn_idx == 0 with a mismatched Pong so a regression that accepts wrong Pongs
    // stays stuck on conn_idx == 0 forever and fails deterministically.
    let seen_ping_payload: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let pings_on_conn0 = Arc::new(AtomicUsize::new(0));
    let conn1_resume: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let release_nat = Signal::new();

    let srv_nat = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let seen_ping_payload = Arc::clone(&seen_ping_payload);
        let pings_on_conn0 = Arc::clone(&pings_on_conn0);
        let conn1_resume = Arc::clone(&conn1_resume);
        let release_nat = Arc::clone(&release_nat);
        move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);

            if conn_idx == 0 {
                let snap10 = watch_snapshot_json(&rid, AUTH_A, "prod", 10, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap10.as_bytes());
                let _ = tls.tcp.set_read_timeout(Some(Duration::from_secs(5)));
                // Continuously answer every Ping with a WRONG Pong payload until the client
                // evicts the connection on watch_pong_timeout and sends Close / disconnects.
                while let Ok((op, frame_payload)) = read_client_ws_frame(&mut tls) {
                    if op == 0x9 {
                        let count = pings_on_conn0.fetch_add(1, Ordering::AcqRel);
                        if count == 0 {
                            *seen_ping_payload.lock().unwrap() = Some(frame_payload);
                        }
                        let wrong_pong = [0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0];
                        if write_server_ws_frame(&mut tls, true, 0xA, &wrong_pong).is_err() {
                            break;
                        }
                    } else if op == 0x8 {
                        break;
                    }
                }
            } else {
                *conn1_resume.lock().unwrap() = extract_resume_after_index(&payload);
                let snap10 = watch_snapshot_json(&rid, AUTH_A, "prod", 10, 9009);
                let ev11 = watch_event_json("s-nat", AUTH_A, "prod", 10, 11, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap10.as_bytes());
                let _ = write_server_ws_frame(&mut tls, true, 0x1, ev11.as_bytes());
                let _ = release_nat.wait_timeout(Duration::from_secs(5));
            }
        }
    });

    let mut nat_cfg = discovery_config(vec![srv_nat.endpoint()]);
    nat_cfg.watch_pong_timeout = Duration::from_millis(80);
    let nat_client = CoordinatorDiscoveryClient::new(nat_cfg)
        .expect("nat client")
        .with_watch_ping_interval(Duration::from_millis(50));
    let nat_listener = RecordingListener::new();

    let t0 = Instant::now();
    let mut h_nat = nat_client
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&nat_listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start nat watch");
    let recovered = nat_listener.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 11))
    });
    let nat_elapsed = t0.elapsed();
    release_nat.set();
    h_nat.stop_and_join(Duration::from_secs(2));

    assert!(
        recovered,
        "wrong-Pong must not reset Pong deadline; watch must evict and reconnect"
    );
    assert_eq!(
        pings_on_conn0.load(Ordering::Acquire),
        1,
        "client must evict conn 0 after the first Ping times out instead of accepting wrong Pongs"
    );
    assert_eq!(
        *seen_ping_payload.lock().unwrap(),
        Some(1u64.to_be_bytes().to_vec()),
        "first idle Ping must carry monotonic counter 1"
    );
    assert_eq!(conn1_resume.lock().unwrap().as_deref(), Some("10"));
    assert!(
        nat_elapsed < Duration::from_secs(5),
        "fast-timing wrong-Pong eviction test took too long: {nat_elapsed:?}"
    );

    // Part B: Matching Pongs keep a healthy quiet watch alive on a single connection.
    let ping_seq: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let release_ok = Signal::new();
    let srv_ok = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let ping_seq = Arc::clone(&ping_seq);
        let release_ok = Arc::clone(&release_ok);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            let snap10 = watch_snapshot_json(&rid, AUTH_A, "prod", 10, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, snap10.as_bytes());

            // Echo two consecutive idle Pings with matching Pongs, then push live event 11.
            for _ in 0..2 {
                let Ok((op, ping_payload)) = read_client_ws_frame(&mut tls) else {
                    return;
                };
                if op != 0x9 {
                    return;
                }
                ping_seq.lock().unwrap().push(ping_payload.clone());
                let _ = write_server_ws_frame(&mut tls, true, 0xA, &ping_payload);
            }
            let ev11 = watch_event_json("s-ok", AUTH_A, "prod", 10, 11, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, ev11.as_bytes());
            let _ = release_ok.wait_timeout(Duration::from_secs(5));
        }
    });

    let mut ok_cfg = discovery_config(vec![srv_ok.endpoint()]);
    ok_cfg.watch_pong_timeout = Duration::from_secs(3);
    let ok_client = CoordinatorDiscoveryClient::new(ok_cfg)
        .expect("ok ping client")
        .with_watch_ping_interval(Duration::from_millis(40));
    let ok_listener = RecordingListener::new();
    let mut h_ok = ok_client
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&ok_listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start ok watch");
    let got_11 = ok_listener.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 11))
    });
    release_ok.set();
    h_ok.stop_and_join(Duration::from_secs(2));

    assert!(
        got_11,
        "healthy quiet watch must stay alive across matching Ping/Pong cycles"
    );
    assert_eq!(srv_ok.conn_count(), 1, "healthy watch must not reconnect");
    assert_eq!(
        *ping_seq.lock().unwrap(),
        vec![1u64.to_be_bytes().to_vec(), 2u64.to_be_bytes().to_vec()]
    );
}

#[test]
fn t025_fast_delayed_watch_join_opens_zero_coordinator_watches() {
    let tls_cfg = server_config_tls13();
    let srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 1)
    });

    let client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![srv.endpoint()])).expect("client");
    let listener = RecordingListener::new();

    let mut handle = client
        .watch(
            None,
            Duration::from_secs(10),
            Arc::clone(&listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start delayed watch");

    let t0 = Instant::now();
    handle.stop_and_join(Duration::from_secs(2));
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "delayed watch cancel must join well before 10 s attach_delay, took {elapsed:?}"
    );
    assert_eq!(
        srv.conn_count(),
        0,
        "delayed watch cancelled before attach_delay must open 0 coordinator connections"
    );
}

#[test]
fn t025_zero_window_send_close_best_effort_and_watch_fork_teardown_are_bounded() {
    let tls_cfg = server_config_tls13();

    // Part A: Deterministically saturate TCP send buffer against a zero-window peer, then arm a
    // 15 s active-watch deadline and prove `send_close_best_effort` completes under its tight cap
    // (<= 250 ms) instead of stalling for 15 s.
    let zero_win_release = Signal::new();
    let zero_win_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let zero_win_release = Arc::clone(&zero_win_release);
        move |_, tcp| {
            let sock_ref = socket2::SockRef::from(&tcp);
            let _ = sock_ref.set_recv_buffer_size(4096);
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            // Stop reading completely so the peer TCP receive window stays at zero.
            let _ = zero_win_release.wait_timeout(Duration::from_secs(10));
        }
    });

    let cfg = discovery_config(vec![zero_win_srv.endpoint()]);
    let reloader =
        CoordinatorTlsReloader::new(cfg.tls.clone(), cfg.fallback_ca).expect("tls reloader");
    let abort = LookupAbortHandle::new();
    let bundle = reloader
        .refresh(Instant::now() + Duration::from_secs(2), &abort)
        .expect("refresh bundle");
    let mut off = 0usize;
    let mut conn = connect_discovery_ws(
        &zero_win_srv.endpoint(),
        &bundle,
        Some(AUTH_A),
        &mut off,
        Instant::now() + Duration::from_secs(5),
        &abort,
    )
    .expect("connect zero-window peer");

    // Fill the kernel send buffer until a write deterministically hits TimedOut on POLLOUT,
    // refreshing a 500 ms per-chunk deadline so OS scheduling stalls cannot trigger false early timeout.
    let chunk = "Z".repeat(16 * 1024);
    let mut saturated = false;
    for _ in 0..512 {
        conn.set_deadline(Instant::now() + Duration::from_millis(500));
        match conn.send_text(&chunk) {
            Ok(()) => {}
            Err(WsRecvError::TimedOut) => {
                saturated = true;
                break;
            }
            Err(other) => {
                panic!("expected WsRecvError::TimedOut while saturating send buffer, got {other:?}")
            }
        }
    }
    assert!(
        saturated,
        "must deterministically saturate TCP send buffer before testing send_close_best_effort"
    );

    // Arm a 15 s watch-idle deadline; `send_close_best_effort` must cap itself to <= 50 ms.
    conn.set_deadline(Instant::now() + Duration::from_secs(15));
    let t_close = Instant::now();
    conn.send_close_best_effort(Some(1002));
    let close_elapsed = t_close.elapsed();
    assert!(
        close_elapsed >= Duration::from_millis(30) && close_elapsed < Duration::from_secs(2),
        "zero-window send_close_best_effort must hit tight ~50 ms cap without stalling 15 s, took {close_elapsed:?}"
    );

    // When the active deadline is already expired, send_close_best_effort must not extend it.
    conn.set_deadline(Instant::now() - Duration::from_millis(1));
    let t_expired = Instant::now();
    conn.send_close_best_effort(Some(1000));
    let expired_elapsed = t_expired.elapsed();
    assert!(
        expired_elapsed < Duration::from_secs(1),
        "expired deadline send_close_best_effort must return immediately, took {expired_elapsed:?}"
    );
    drop(conn);
    zero_win_release.set();

    // Verify a healthy reading peer still receives the RFC 6455 Close(1002) frame cleanly.
    let observed_close = Arc::new(Mutex::new(None));
    let close_seen = Signal::new();
    let healthy_close_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let observed_close = Arc::clone(&observed_close);
        let close_seen = Arc::clone(&close_seen);
        move |_, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            if let Ok(frame) = read_client_ws_frame(&mut tls) {
                *observed_close.lock().unwrap() = Some(frame);
                close_seen.set();
            }
        }
    });
    let mut healthy_conn = connect_discovery_ws(
        &healthy_close_srv.endpoint(),
        &bundle,
        Some(AUTH_A),
        &mut off,
        Instant::now() + Duration::from_secs(5),
        &abort,
    )
    .expect("connect healthy close peer");
    healthy_conn.send_close_best_effort(Some(1002));
    assert!(
        close_seen.wait_timeout(Duration::from_secs(2)),
        "healthy peer must receive best-effort Close frame"
    );
    assert_eq!(
        *observed_close.lock().unwrap(),
        Some((0x8, 1002u16.to_be_bytes().to_vec()))
    );
    drop(healthy_conn);

    // Part B: End-to-end watch FatalRaftFork & NonForkProtocolError with default 15 s idle ping
    // interval and non-reading peer complete well below 250 ms teardown budget.
    let fork_release = Signal::new();
    let fork_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let fork_release = Arc::clone(&fork_release);
        move |_, tcp| {
            let sock_ref = socket2::SockRef::from(&tcp);
            let _ = sock_ref.set_recv_buffer_size(4096);
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            let snap10 = watch_snapshot_json(&rid, AUTH_A, "prod", 10, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, snap10.as_bytes());
            // Stop reading and immediately emit a Raft-fork event (mismatched authority_id).
            let fork_ev = watch_event_json("s-fork", AUTH_B, "prod", 10, 11, 9009);
            let _ = write_server_ws_frame(&mut tls, true, 0x1, fork_ev.as_bytes());
            let _ = fork_release.wait_timeout(Duration::from_secs(5));
        }
    });

    let fork_client = CoordinatorDiscoveryClient::new(discovery_config(vec![fork_srv.endpoint()]))
        .expect("fork watch client");
    let fork_listener = RecordingListener::new();
    let t_fork = Instant::now();
    let mut fork_handle = fork_client
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&fork_listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start fork watch");
    let saw_fork = fork_listener.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::RaftFork(_)))
    });
    let t_join = Instant::now();
    fork_handle.stop_and_join(Duration::from_secs(2));
    let join_elapsed = t_join.elapsed();
    let total_fork_elapsed = t_fork.elapsed();
    fork_release.set();

    assert!(saw_fork, "watch must surface FatalRaftFork immediately");
    assert!(
        join_elapsed < Duration::from_secs(2),
        "watch teardown after FatalRaftFork must complete promptly, took {join_elapsed:?}"
    );
    assert!(
        total_fork_elapsed < Duration::from_secs(5),
        "FatalRaftFork end-to-end propagation must stay well below 15 s ping interval, took {total_fork_elapsed:?}"
    );

    // NonForkProtocolError (raw Binary frame) with default 15 s ping interval surfaces promptly
    // and reconnects cleanly.
    let proto_release = Signal::new();
    let proto_srv = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        let proto_release = Arc::clone(&proto_release);
        move |conn_idx, tcp| {
            let sock_ref = socket2::SockRef::from(&tcp);
            let _ = sock_ref.set_recv_buffer_size(4096);
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            let _ = send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]);
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            if conn_idx == 0 {
                let snap1 = watch_snapshot_json(&rid, AUTH_A, "prod", 1, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap1.as_bytes());
                // Send forbidden Binary frame and stop reading.
                let _ = tls.write_all(&[0x82, 0x02, b'{', b'}']);
                let _ = tls.flush();
                let _ = proto_release.wait_timeout(Duration::from_secs(5));
            } else {
                let snap2 = watch_snapshot_json(&rid, AUTH_A, "prod", 2, 9009);
                let _ = write_server_ws_frame(&mut tls, true, 0x1, snap2.as_bytes());
                let _ = proto_release.wait_timeout(Duration::from_secs(5));
            }
        }
    });

    let proto_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![proto_srv.endpoint()]))
            .expect("proto watch client");
    let proto_listener = RecordingListener::new();
    let t_proto = Instant::now();
    let mut proto_handle = proto_client
        .watch(
            None,
            Duration::ZERO,
            Arc::clone(&proto_listener) as Arc<dyn WatchListener>,
            None,
        )
        .expect("start proto watch");
    let saw_recovery = proto_listener.wait_until(Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, WatchNotification::Snapshot(s) if s.cursor.index.get() == 2))
    });
    let proto_elapsed = t_proto.elapsed();
    proto_release.set();
    proto_handle.stop_and_join(Duration::from_secs(2));

    assert!(
        saw_recovery,
        "watch must recover after Binary ProtocolError"
    );
    assert!(proto_listener.has_non_fork_protocol_error());
    assert!(!proto_listener.has_raft_fork());
    assert!(
        proto_elapsed < Duration::from_secs(5),
        "NonForkProtocolError recovery must stay well below 15 s ping interval, took {proto_elapsed:?}"
    );
}

#[test]
fn t025_post_101_ws_lookup_outcomes_and_error_classification() {
    let tls_cfg = server_config_tls13();
    let abort = LookupAbortHandle::new();

    // Helper: accept TLS 1.3 + HTTP 101 + read lookup request and pass (conn_idx, tls, request_id) to body.
    fn spawn_post_101<F>(tls_cfg: &Arc<rustls::ServerConfig>, f: F) -> MockCoordServer
    where
        F: Fn(usize, &mut ServerTlsStream, String) + Send + Sync + 'static,
    {
        let tls_cfg = Arc::clone(tls_cfg);
        MockCoordServer::start(move |conn_idx, tcp| {
            let Ok(mut tls) = ServerTlsStream::accept(tcp, &tls_cfg) else {
                return;
            };
            let Ok(req) = read_http_request(&mut tls) else {
                return;
            };
            let ws_key = req.header_ci("Sec-WebSocket-Key").unwrap().to_string();
            if send_ws_101(&mut tls, &ws_key, &[("X-QuestDB-Authority", AUTH_A)]).is_err() {
                return;
            }
            let Ok((_, payload)) = read_client_ws_frame(&mut tls) else {
                return;
            };
            let rid = extract_request_id(&payload);
            f(conn_idx, &mut tls, rid);
            tls.graceful_close();
        })
    }

    // Part A: Pinned multi-voter round-1 recovery exercising every retryable and per-endpoint
    // refused post-101 WS outcome before succeeding on voter 6.
    let v_ws_unavail = spawn_post_101(&tls_cfg, |_, tls, rid| {
        let body = format!(
            r#"{{"cursor":null,"format":"mc/1","outcome":"unavailable","projection":null,"reason":"authority_unavailable","request_id":"{rid}"}}"#
        );
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_ws_err_retryable = spawn_post_101(&tls_cfg, |_, tls, _| {
        let body = wire_error_json(None, "authority_unavailable", Some(10_000));
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_ws_close_1001 = spawn_post_101(&tls_cfg, |_, tls, _| {
        let _ = write_server_ws_frame(tls, true, 0x8, &1001u16.to_be_bytes());
    });
    let v_ws_refused_outcome = spawn_post_101(&tls_cfg, |_, tls, rid| {
        let body = format!(
            r#"{{"cursor":null,"format":"mc/1","outcome":"refused","projection":null,"reason":"unsupported_configuration","request_id":"{rid}"}}"#
        );
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_ws_err_persistence = spawn_post_101(&tls_cfg, |_, tls, rid| {
        let body = wire_error_json(Some(&rid), "persistence_failed", None);
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_ws_close_1008 = spawn_post_101(&tls_cfg, |_, tls, _| {
        let _ = write_server_ws_frame(tls, true, 0x8, &1008u16.to_be_bytes());
    });
    let v_healthy = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 12)
    });

    let recovery_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        v_ws_unavail.endpoint(),
        v_ws_err_retryable.endpoint(),
        v_ws_close_1001.endpoint(),
        v_ws_refused_outcome.endpoint(),
        v_ws_err_persistence.endpoint(),
        v_ws_close_1008.endpoint(),
        v_healthy.endpoint(),
    ]))
    .expect("post-101 recovery client")
    .with_start_voter_index(0);

    let t0 = Instant::now();
    match recovery_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.index.get(), 12),
        other => panic!("expected post-101 multi-voter recovery Ok, got {other:?}"),
    }
    assert_eq!(v_ws_unavail.conn_count(), 1);
    assert_eq!(v_ws_err_retryable.conn_count(), 1);
    assert_eq!(v_ws_close_1001.conn_count(), 1);
    assert_eq!(v_ws_refused_outcome.conn_count(), 1);
    assert_eq!(v_ws_err_persistence.conn_count(), 1);
    assert_eq!(v_ws_close_1008.conn_count(), 1);
    assert_eq!(v_healthy.conn_count(), 1);
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "round-1 post-101 recovery must not sleep for retry_after_ms=10000, took {:?}",
        t0.elapsed()
    );

    // Part B1: Post-101 WS WireErrorReply `retry_after_ms` honors min(60, 3000) before round 2.
    let ws_r2_a = spawn_post_101(&tls_cfg, |conn_idx, tls, rid| {
        if conn_idx == 0 {
            let body = wire_error_json(None, "authority_unavailable", Some(60));
            let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
        } else {
            let body = lookup_ok_json(&rid, AUTH_A, "prod", 13, 9009);
            let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
        }
    });
    let ws_r2_b = spawn_post_101(&tls_cfg, |conn_idx, tls, rid| {
        if conn_idx == 0 {
            let body = wire_error_json(None, "authority_unavailable", Some(3_000));
            let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
        } else {
            let body = lookup_ok_json(&rid, AUTH_A, "prod", 13, 9009);
            let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
        }
    });
    let ws_r2_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        ws_r2_a.endpoint(),
        ws_r2_b.endpoint(),
    ]))
    .expect("ws round-2 client")
    .with_start_voter_index(0);
    let t_r2 = Instant::now();
    match ws_r2_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Ok(snap) => assert_eq!(snap.cursor.index.get(), 13),
        other => panic!("expected round-2 WS WireErrorReply recovery Ok, got {other:?}"),
    }
    assert!(
        t_r2.elapsed() >= Duration::from_millis(50)
            && t_r2.elapsed() < Duration::from_millis(2_500),
        "expected ~60 ms min WS retry_after_ms round-2 delay (well below 3000 ms), got {:?}",
        t_r2.elapsed()
    );

    // Part B2: Non-retryable WS persistence_failed + WS Close 1008 refuse without retrying.
    let v_refuse_pf = spawn_post_101(&tls_cfg, |_, tls, rid| {
        let body = wire_error_json(Some(&rid), "persistence_failed", None);
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_refuse_1008 = spawn_post_101(&tls_cfg, |_, tls, _| {
        let _ = write_server_ws_frame(tls, true, 0x8, &1008u16.to_be_bytes());
    });
    let refuse_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        v_refuse_pf.endpoint(),
        v_refuse_1008.endpoint(),
    ]))
    .expect("ws refusal client")
    .with_start_voter_index(0);
    let t_refuse = Instant::now();
    match refuse_client.lookup_fresh(Duration::from_secs(5), &abort) {
        DiscoveryOutcome::Refused {
            error_code,
            reason,
            http_status,
            ..
        } => {
            assert_eq!(error_code, Some(WireErrorCode::PersistenceFailed));
            assert_eq!(reason, ReasonCode::PersistenceFailed);
            assert_eq!(http_status, None);
        }
        other => panic!("expected Refused on WS persistence_failed + 1008, got {other:?}"),
    }
    assert_eq!(v_refuse_pf.conn_count(), 1);
    assert_eq!(v_refuse_1008.conn_count(), 1);
    assert!(
        t_refuse.elapsed() < Duration::from_secs(3),
        "WS refusal exhaustion must not sleep, took {:?}",
        t_refuse.elapsed()
    );

    // Part B3: WS WireErrorReply authority_mismatch produces refusal with mismatch diagnostic.
    let v_ws_auth_mismatch = spawn_post_101(&tls_cfg, |_, tls, rid| {
        let body = wire_error_json(Some(&rid), "authority_mismatch", None);
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let mismatch_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![v_ws_auth_mismatch.endpoint()]))
            .expect("ws mismatch client");
    match mismatch_client.lookup_fresh(Duration::from_secs(3), &abort) {
        DiscoveryOutcome::Refused {
            error_code,
            http_status,
            detail,
            ..
        } => {
            assert_eq!(error_code, Some(WireErrorCode::AuthorityMismatch));
            assert_eq!(http_status, None);
            assert!(detail.contains("authority mismatch"), "detail={detail}");
        }
        other => panic!("expected Refused on WS authority_mismatch, got {other:?}"),
    }
    assert_eq!(v_ws_auth_mismatch.conn_count(), 1);

    // Part B4: WS Close 1008 alone produces Refused.
    let v_only_1008 = spawn_post_101(&tls_cfg, |_, tls, _| {
        let _ = write_server_ws_frame(tls, true, 0x8, &1008u16.to_be_bytes());
    });
    let only_1008_client =
        CoordinatorDiscoveryClient::new(discovery_config(vec![v_only_1008.endpoint()]))
            .expect("ws 1008 client");
    match only_1008_client.lookup_fresh(Duration::from_secs(3), &abort) {
        DiscoveryOutcome::Refused {
            error_code,
            http_status,
            detail,
            ..
        } => {
            assert_eq!(error_code, None);
            assert_eq!(http_status, None);
            assert!(detail.contains("1008"), "detail={detail}");
        }
        other => panic!("expected Refused on WS Close 1008, got {other:?}"),
    }
    assert_eq!(v_only_1008.conn_count(), 1);

    // Part C1: Post-101 WS Close 1009 aborts the ENTIRE multi-voter lookup as non-fork ProtocolError.
    let v_close_1009 = spawn_post_101(&tls_cfg, |_, tls, _| {
        let _ = write_server_ws_frame(tls, true, 0x8, &1009u16.to_be_bytes());
    });
    let v_untouched_1009 = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 99)
    });
    let close_1009_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        v_close_1009.endpoint(),
        v_untouched_1009.endpoint(),
    ]))
    .expect("ws 1009 client")
    .with_start_voter_index(0);
    match close_1009_client.lookup_fresh(Duration::from_secs(3), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }
        other => panic!("expected non-fork ProtocolError on WS Close 1009, got {other:?}"),
    }
    assert_eq!(v_close_1009.conn_count(), 1);
    assert_eq!(
        v_untouched_1009.conn_count(),
        0,
        "WS Close 1009 must abort multi-voter lookup without trying subsequent voters"
    );

    // Part C2: Post-101 unexpected `request_id` aborts the ENTIRE multi-voter lookup as non-fork ProtocolError.
    let v_bad_rid = spawn_post_101(&tls_cfg, |_, tls, _| {
        let wrong_rid = "99999999-9999-4999-8999-999999999999";
        let body = lookup_ok_json(wrong_rid, AUTH_A, "prod", 14, 9009);
        let _ = write_server_ws_frame(tls, true, 0x1, body.as_bytes());
    });
    let v_untouched_rid = MockCoordServer::start({
        let tls_cfg = Arc::clone(&tls_cfg);
        move |_, tcp| serve_ok_lookup(tcp, &tls_cfg, AUTH_A, 99)
    });
    let bad_rid_client = CoordinatorDiscoveryClient::new(discovery_config(vec![
        v_bad_rid.endpoint(),
        v_untouched_rid.endpoint(),
    ]))
    .expect("bad request_id client")
    .with_start_voter_index(0);
    match bad_rid_client.lookup_fresh(Duration::from_secs(3), &abort) {
        DiscoveryOutcome::Protocol(err) => {
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_discovery_protocol_error());
            assert!(!err.is_raft_history_fork());
        }
        other => panic!("expected non-fork ProtocolError on unexpected request_id, got {other:?}"),
    }
    assert_eq!(v_bad_rid.conn_count(), 1);
    assert_eq!(
        v_untouched_rid.conn_count(),
        0,
        "unexpected request_id must abort multi-voter lookup without trying subsequent voters"
    );
}
