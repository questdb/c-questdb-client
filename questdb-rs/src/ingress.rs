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

#![cfg_attr(feature = "_sync-sender", doc = include_str!("ingress/mod.md"))]
#![cfg_attr(
    not(feature = "_sync-sender"),
    doc = "Shared data types used by the egress reader. Enable a `sync-sender-*` \
           feature to expose the sender APIs and their full module documentation."
)]

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) use self::conf::QwpWsManagedSlotExclusion;
pub use self::ndarr::{ArrayElement, NdArrayView};
pub use self::timestamp::*;
use crate::error::Result;
#[cfg(feature = "_sync-sender")]
use crate::error::{self, fmt};
#[cfg(feature = "_sync-sender")]
use crate::ingress::conf::ConfigSetting;
#[cfg(feature = "_sync-sender")]
use core::time::Duration;
#[cfg(feature = "_sync-sender")]
use std::collections::HashMap;
#[cfg(feature = "_sender-qwp-ws")]
use std::collections::HashSet;
#[cfg(feature = "_sync-sender")]
use std::fmt::Write;
use std::fmt::{Debug, Display, Formatter};

#[cfg(feature = "_sync-sender")]
use std::ops::Deref;
#[cfg(feature = "_sender-qwp-ws")]
use std::path::Path;
#[cfg(feature = "_sync-sender")]
use std::path::PathBuf;
#[cfg(feature = "_sync-sender")]
use std::str::FromStr;

// `pub(crate)` so the `oidc` module can reuse `configure_tls` / `TlsSettings`
// for its IdP HTTPS calls (see `oidc::http`). The items themselves stay
// `pub(crate)`, so this widens visibility only within the crate.
#[cfg(feature = "_sync-sender")]
pub(crate) mod tls;

#[cfg(all(feature = "_sender-tcp", feature = "aws-lc-crypto"))]
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

#[cfg(all(feature = "_sender-tcp", feature = "ring-crypto"))]
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};

#[cfg(feature = "_sync-sender")]
mod conf;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) use conf::{DurableAckTiers, saturating_deadline};

#[cfg(feature = "_sender-qwp-ws")]
pub mod conn_events;
#[cfg(feature = "_sender-qwp-ws")]
pub use conn_events::{
    ConnectionEvent, ConnectionEventDispatcher, ConnectionEventKind, ConnectionListener,
};

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod rejection_events;

pub(crate) mod ndarr;

mod timestamp;

mod buffer;
pub use buffer::*;

#[cfg(feature = "_sync-sender")]
pub(crate) mod sender;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) use sender::QwpWsRoleReject;
#[cfg(all(
    feature = "sync-sender-qwp-ws",
    any(test, feature = "polars-ingress", feature = "polars-egress")
))]
pub(crate) use sender::ReconnectPolicy;
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) use sender::ReconnectReason;
#[cfg(feature = "_sync-sender")]
pub use sender::*;
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) use sender::{reconnect_backoff_step, reconnect_error_is_foreground_terminal};

mod decimal;
pub use decimal::DecimalView;

#[cfg(feature = "sync-sender-qwp-ws")]
pub mod column_sender;

/// Acknowledgement level shared by the column-major and row-major QWP/WebSocket
/// senders' `wait` / `sync` APIs.
#[cfg(feature = "sync-sender-qwp-ws")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AckLevel {
    /// Wait for the server to accept every published frame.
    #[default]
    Ok,
    /// Wait until the frames reached replication storage, so they survive the
    /// loss of the server. This level requires QuestDB Enterprise and
    /// `request_durable_ack=on`, `replicated`, or `local,replicated`;
    /// `local,replicated` also needs a server running
    /// `cairo.commit.mode=adaptive`.
    Durable,
    /// Wait until the server flushed the frames to its own disk, so they
    /// survive a server power loss but not the loss of that disk. This level
    /// requires a server running `cairo.commit.mode=adaptive` and
    /// `request_durable_ack=local`. With `local,replicated` the sender trims
    /// on the replicated acknowledgement, so wait for [`Self::Durable`].
    LocalDurable,
}

/// Precision of a timestamp column, selecting the QWP wire type used by
/// [`Chunk::column_ts`](crate::ingress::column_sender::Chunk::column_ts):
/// [`TimestampUnit::Micros`] maps to `TIMESTAMP` and [`TimestampUnit::Nanos`]
/// to `TIMESTAMP_NANOS`. Column values are Unix-epoch integers in the chosen
/// unit.
#[cfg(feature = "sync-sender-qwp-ws")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampUnit {
    /// Microseconds since the Unix epoch (QWP wire type `TIMESTAMP`).
    Micros,
    /// Nanoseconds since the Unix epoch (QWP wire type `TIMESTAMP_NANOS`).
    Nanos,
}

#[cfg(feature = "polars-ingress")]
pub mod polars;

const MAX_NAME_LEN_DEFAULT: usize = 127;

/// The maximum allowed dimensions for arrays.
pub const MAX_ARRAY_DIMS: usize = 32;
pub const MAX_ARRAY_BUFFER_SIZE: usize = 512 * 1024 * 1024; // 512MiB
pub const MAX_ARRAY_DIM_LEN: usize = 0x0FFF_FFFF; // 1 << 28 - 1

/// Maximum element count of a single ndarray row payload (`prod(shape)`).
/// Bounds the per-row reservation (`leaf_count * 8` bytes) well below
/// `isize::MAX` so allocator-OOM cannot abort the host under
/// `panic = "abort"`. Enforced on both the FFI and pure-Rust entry
/// points to keep the contract uniform across API surfaces.
pub const MAX_NDARRAY_LEAF_ELEMS: usize = 1 << 24;

pub(crate) const ARRAY_BINARY_FORMAT_TYPE: u8 = 14;
pub(crate) const DOUBLE_BINARY_FORMAT_TYPE: u8 = 16;
pub const DECIMAL_BINARY_FORMAT_TYPE: u8 = 23;

/// Transport-scoped protocol version identifier used by the ingestion APIs.
///
/// Interpret this value together with the transport protocol.
/// The same version number may correspond to different wire formats or feature
/// sets on different transports.
#[derive(Debug, Copy, Clone, PartialEq, PartialOrd)]
pub enum ProtocolVersion {
    /// Version 1.
    V1 = 1,

    /// Version 2.
    V2 = 2,

    /// Version 3.
    V3 = 3,
}

/// List of supported ILP protocol versions, in order of preference (highest to lowest).
#[cfg(feature = "_sender-http")]
const SUPPORTED_PROTOCOL_VERSIONS: [ProtocolVersion; 3] = [
    ProtocolVersion::V3,
    ProtocolVersion::V2,
    ProtocolVersion::V1,
];

impl Display for ProtocolVersion {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolVersion::V1 => write!(f, "v1"),
            ProtocolVersion::V2 => write!(f, "v2"),
            ProtocolVersion::V3 => write!(f, "v3"),
        }
    }
}

#[cfg(feature = "_sender-tcp")]
fn map_io_to_socket_err(prefix: &str, io_err: std::io::Error) -> error::Error {
    fmt!(SocketError, "{}{}", prefix, io_err)
}

/// Possible sources of the root certificates used to validate the server's TLS
/// certificate.
#[derive(PartialEq, Debug, Clone, Copy)]
pub enum CertificateAuthority {
    /// Use the root certificates provided by the
    /// [`webpki-roots`](https://crates.io/crates/webpki-roots) crate.
    #[cfg(feature = "tls-webpki-certs")]
    WebpkiRoots,

    /// Use the root certificates provided by the OS
    #[cfg(feature = "tls-native-certs")]
    OsRoots,

    /// Combine the root certificates provided by the OS and the `webpki-roots` crate.
    #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
    WebpkiAndOsRoots,

    /// Use the root certificates provided in a PEM-encoded file.
    PemFile,
}

/// A `u16` port number or `String` port service name as is registered with
/// `/etc/services` or equivalent.
///
/// ```
/// use questdb::ingress::Port;
/// use std::convert::Into;
///
/// let service: Port = 9009.into();
/// ```
///
/// or
///
/// ```
/// use questdb::ingress::Port;
/// use std::convert::Into;
///
/// // Assuming the service name is registered.
/// let service: Port = "qdb_ilp".into();  // or with a String too.
/// ```
#[cfg(feature = "_sync-sender")]
pub struct Port(String);

#[cfg(feature = "_sync-sender")]
impl From<String> for Port {
    fn from(s: String) -> Self {
        Port(s)
    }
}

#[cfg(feature = "_sync-sender")]
impl From<&str> for Port {
    fn from(s: &str) -> Self {
        Port(s.to_owned())
    }
}

#[cfg(feature = "_sync-sender")]
impl From<u16> for Port {
    fn from(p: u16) -> Self {
        Port(p.to_string())
    }
}

#[cfg(feature = "_sync-sender")]
fn validate_auto_flush_params(params: &HashMap<String, String>, redact: bool) -> Result<()> {
    if let Some(auto_flush) = params.get("auto_flush")
        && auto_flush.as_str() != "off"
    {
        if redact {
            return Err(error::fmt!(
                ConfigError,
                "Invalid auto_flush value. This client does not \
                support auto-flush, so the only accepted value is 'off'"
            ));
        }
        return Err(error::fmt!(
            ConfigError,
            "Invalid auto_flush value '{auto_flush}'. This client does not \
            support auto-flush, so the only accepted value is 'off'"
        ));
    }

    for &param in ["auto_flush_rows", "auto_flush_bytes", "auto_flush_interval"].iter() {
        if params.contains_key(param) {
            return Err(error::fmt!(
                ConfigError,
                "Invalid configuration parameter {:?}. This client does not support auto-flush",
                param
            ));
        }
    }
    Ok(())
}

/// Protocol used to communicate with the QuestDB server.
///
/// `#[non_exhaustive]` so new wire protocols can be added without breaking
/// exhaustive matches in downstream code (the surface already covers ILP/TCP,
/// ILP/HTTP, QWP/UDP, and QWP/WS, and is expected to grow).
#[derive(PartialEq, Debug, Clone, Copy)]
#[non_exhaustive]
#[cfg(feature = "_sync-sender")]
pub enum Protocol {
    #[cfg(feature = "_sender-tcp")]
    /// ILP over TCP (streaming).
    Tcp,

    #[cfg(feature = "_sender-tcp")]
    /// TCP + TLS
    Tcps,

    #[cfg(feature = "_sender-http")]
    /// ILP over HTTP (request-response)
    /// Version 1 is compatible with the InfluxDB Line Protocol.
    Http,

    #[cfg(feature = "_sender-http")]
    /// HTTP + TLS
    Https,

    #[cfg(feature = "_sender-qwp-udp")]
    /// Quest Wire Protocol over UDP datagrams (IPv4-only).
    Udp,

    #[cfg(feature = "_sender-qwp-ws")]
    /// Quest Wire Protocol over WebSocket (RFC 6455).
    Ws,

    #[cfg(feature = "_sender-qwp-ws")]
    /// Quest Wire Protocol over WebSocket Secure (TLS).
    Wss,
}

#[cfg(feature = "_sync-sender")]
impl Display for Protocol {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::result::Result<(), std::fmt::Error> {
        f.write_str(self.schema())
    }
}

#[cfg(feature = "_sync-sender")]
impl Protocol {
    fn default_port(&self) -> &str {
        match *self {
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp | Protocol::Tcps => "9009",
            #[cfg(feature = "_sender-http")]
            Protocol::Http | Protocol::Https => "9000",
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => "9007",
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws | Protocol::Wss => "9000",
        }
    }

    fn tls_enabled(&self) -> bool {
        match *self {
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp => false,
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcps => true,
            #[cfg(feature = "_sender-http")]
            Protocol::Http => false,
            #[cfg(feature = "_sender-http")]
            Protocol::Https => true,
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => false,
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws => false,
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Wss => true,
        }
    }

    #[cfg(feature = "_sender-tcp")]
    fn is_tcpx(&self) -> bool {
        match self {
            Protocol::Tcp | Protocol::Tcps => true,
            #[cfg(feature = "_sender-http")]
            Protocol::Http | Protocol::Https => false,
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => false,
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws | Protocol::Wss => false,
        }
    }

    #[cfg(feature = "_sender-http")]
    fn is_httpx(&self) -> bool {
        match self {
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp | Protocol::Tcps => false,
            Protocol::Http | Protocol::Https => true,
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => false,
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws | Protocol::Wss => false,
        }
    }

    #[cfg(feature = "_sender-qwp-udp")]
    fn is_qwp_udp(&self) -> bool {
        matches!(self, Protocol::Udp)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn is_qwp_ws(&self) -> bool {
        matches!(self, Protocol::Ws | Protocol::Wss)
    }

    /// True if the protocol authenticates via HTTP-style headers
    /// (basic / bearer-token), i.e. ILP/HTTP or QWP/WebSocket.
    #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    fn accepts_http_auth(&self) -> bool {
        let mut accepts = false;
        #[cfg(feature = "_sender-http")]
        if self.is_httpx() {
            accepts = true;
        }
        #[cfg(feature = "_sender-qwp-ws")]
        if self.is_qwp_ws() {
            accepts = true;
        }
        accepts
    }

    fn schema(&self) -> &str {
        match *self {
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp => "tcp",
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcps => "tcps",
            #[cfg(feature = "_sender-http")]
            Protocol::Http => "http",
            #[cfg(feature = "_sender-http")]
            Protocol::Https => "https",
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => "udp",
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws => "ws",
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Wss => "wss",
        }
    }

    fn from_schema(schema: &str) -> Result<Self> {
        #[cfg(feature = "_sender-tcp")]
        if schema.eq_ignore_ascii_case("tcp") {
            return Ok(Protocol::Tcp);
        }
        #[cfg(feature = "_sender-tcp")]
        if schema.eq_ignore_ascii_case("tcps") {
            return Ok(Protocol::Tcps);
        }
        #[cfg(feature = "_sender-http")]
        if schema.eq_ignore_ascii_case("http") {
            return Ok(Protocol::Http);
        }
        #[cfg(feature = "_sender-http")]
        if schema.eq_ignore_ascii_case("https") {
            return Ok(Protocol::Https);
        }
        #[cfg(feature = "_sender-qwp-udp")]
        if schema.eq_ignore_ascii_case("udp") {
            return Ok(Protocol::Udp);
        }
        #[cfg(feature = "_sender-qwp-udp")]
        if schema.eq_ignore_ascii_case("udps") {
            return Err(error::fmt!(ConfigError, "TLS is not supported for UDP."));
        }
        #[cfg(feature = "_sender-qwp-ws")]
        if schema.eq_ignore_ascii_case("ws") {
            return Ok(Protocol::Ws);
        }
        #[cfg(feature = "_sender-qwp-ws")]
        if schema.eq_ignore_ascii_case("wss") {
            return Ok(Protocol::Wss);
        }
        Err(error::fmt!(ConfigError, "Unsupported protocol: {}", schema))
    }
}

#[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
pub(crate) struct QwpWsAddrScan {
    pub(crate) addr_values: Vec<String>,
    pub(crate) sanitized_conf: String,
}

/// Resolved, reusable ingredients for opening QWP/WebSocket connections to a
/// rotating set of endpoints. Built once by
/// [`SenderBuilder::build_qwp_ws_connector`] and held by the ingestion pool,
/// which drives it through a
/// shared [`sender::qwp_ws::QwpWsHostHealthTracker`] so every borrow lands on
/// a live, writable endpoint (skipping unhealthy / role-rejecting ones)
/// without re-parsing the connect string.
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct QwpWsConnector {
    host: String,
    port: String,
    endpoints: std::sync::Arc<[conf::QwpWsEndpoint]>,
    is_discovery: bool,
    discovery_config: Option<crate::discovery::config::ParsedDiscoveryConfig>,
    tls_roots_password: Option<zeroize::Zeroizing<String>>,
    use_tls: bool,
    tls_settings: Option<tls::TlsSettings>,
    qwp_ws: conf::QwpWsConfig,
    auth_header: Option<zeroize::Zeroizing<String>>,
    max_buf_size: usize,
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl Debug for QwpWsConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QwpWsConnector")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("endpoint_count", &self.endpoints.len())
            .field("is_discovery", &self.is_discovery)
            .field("use_tls", &self.use_tls)
            .field("tls_settings_set", &self.tls_settings.is_some())
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "<redacted>"),
            )
            .field("max_buf_size", &self.max_buf_size)
            .finish()
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
impl QwpWsConnector {
    /// Returns `true` when this connector was built from a `wss::discovery=...`
    /// configuration.
    // Consumed by the discovery-aware pool lifecycle in downstream pool wiring.
    #[allow(dead_code)]
    pub(crate) fn is_discovery(&self) -> bool {
        self.is_discovery
    }

    /// Number of configured endpoints — the pool sizes its shared health
    /// tracker to this.
    pub(crate) fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Endpoint at `idx`, for event narration. `None` when out of range.
    pub(crate) fn endpoint(&self, idx: usize) -> Option<&conf::QwpWsEndpoint> {
        self.endpoints.get(idx)
    }

    pub(crate) fn max_buf_size(&self) -> usize {
        self.max_buf_size
    }

    pub(crate) fn request_durable_ack(&self) -> conf::DurableAckTiers {
        *self.qwp_ws.request_durable_ack
    }

    pub(crate) fn sender_id(&self) -> &str {
        self.qwp_ws.sender_id.as_str()
    }

    pub(crate) fn sf_dir(&self) -> Option<&Path> {
        self.qwp_ws.sf_dir.as_deref()
    }

    /// Per-call request timeout parsed from the connect string. The direct
    /// column backend arms this as the socket read/write timeout; the
    /// store-and-forward backend uses it as the no-progress deadline in its
    /// `sync` poll loop so a silent-but-alive peer cannot block the caller
    /// forever.
    pub(crate) fn request_timeout(&self) -> Duration {
        *self.qwp_ws.request_timeout
    }

    /// Bound on how long the store-and-forward ingestion pool waits for a
    /// connection's background runner to deliver its queued frames before the
    /// connection is dropped (pool close / shutdown return). `Duration::ZERO`
    /// disables the wait. Parsed from `close_flush_timeout_millis`.
    pub(crate) fn close_flush_timeout(&self) -> Duration {
        *self.qwp_ws.close_flush_timeout
    }

    /// Reconnect backoff budget parsed from the connect string's
    /// `reconnect_*` keys. Only the retry-capable borrow paths consume it
    /// (the polars `reborrow_with_retry` and the FFI owned `*_with_retry`
    /// entry points); keep it compiled (so the `ReconnectPolicy` re-export it
    /// returns stays live) but quiet the dead-code lint when neither is built.
    #[cfg(feature = "sync-sender-qwp-ws")]
    #[cfg_attr(
        not(any(
            feature = "polars-ingress",
            feature = "polars-egress",
            feature = "ffi-support"
        )),
        allow(dead_code)
    )]
    pub(crate) fn reconnect_policy(&self) -> sender::ReconnectPolicy {
        sender::ReconnectPolicy::bounded(
            *self.qwp_ws.reconnect_max_duration,
            *self.qwp_ws.reconnect_initial_backoff,
            *self.qwp_ws.reconnect_max_backoff,
        )
    }

    /// Pool path: drive the connect round against the *shared* health tracker
    /// behind `health`, locking it only per tracker operation. The health lock
    /// is **never** held across
    /// the blocking TCP/TLS/WS-upgrade handshake, so concurrent cold-start
    /// borrows no longer serialize end-to-end and dead-sender returns that
    /// need the same lock are not stalled behind one slow / black-holed
    /// connect.
    pub(crate) fn connect_round_pooled(
        &self,
        health: &std::sync::Mutex<sender::qwp_ws::QwpWsHostHealthTracker>,
        events: Option<&conn_events::ConnectionEventSource>,
    ) -> Result<RawQwpWsRoundStream> {
        if self.is_discovery {
            return Err(crate::discovery::config::discovery_write_not_supported_error());
        }
        self.connect_round_with(sender::qwp_ws::LockedQwpWsHealth::new(health), events)
    }

    fn connect_round_with<A: sender::qwp_ws::QwpWsHealthAccess>(
        &self,
        health: A,
        events: Option<&conn_events::ConnectionEventSource>,
    ) -> Result<RawQwpWsRoundStream> {
        let mut previous_idx = None;
        let connected = sender::qwp_ws::connect_qwp_ws_endpoint_round(
            &self.endpoints,
            health,
            &mut previous_idx,
            None,
            self.use_tls,
            self.tls_settings.clone(),
            sender::qwp_ws::QwpWsConnectKind::Foreground,
            &self.qwp_ws,
            self.auth_header.as_deref().map(String::as_str),
            events,
            None,
        )?;
        // The per-frame cap is the negotiated one: the configured
        // max_buf_size clamped to the server's advertised
        // X-QWP-Max-Batch-Size (0 = not advertised). A direct connection
        // has no store-and-forward queue, so no segment cap applies.
        let max_buf_size = if connected.server_max_batch_size > 0 {
            self.max_buf_size.min(connected.server_max_batch_size)
        } else {
            self.max_buf_size
        };
        let raw = RawQwpWsRoundStream {
            endpoint_idx: connected.endpoint_idx,
            stream: connected.stream,
            leftover: connected.leftover,
            max_buf_size,
            request_timeout: *self.qwp_ws.request_timeout,
            durable_ack_tiers: *self.qwp_ws.request_durable_ack,
            durable_ack_keepalive_interval: *self.qwp_ws.durable_ack_keepalive_interval,
            discovered_endpoint: None,
            bound_binding: None,
            is_discovery: false,
            close_flush_timeout: Duration::ZERO,
        };
        if let Some(events) = events
            && let Some(endpoint) = self.endpoints.get(raw.endpoint_idx)
        {
            // Publish success only after the negotiated stream state,
            // including the server frame cap, has been committed locally.
            events.connect_succeeded(&endpoint.host, &endpoint.port);
        }
        Ok(raw)
    }

    /// Standalone direct-column path: opens one fenced managed primary stream
    /// using a temporary coordinator discovery client (with the 1,000 ms
    /// delayed watch attach) and data-plane CA roots reloader.
    #[cfg_attr(not(feature = "ffi-support"), allow(dead_code))]
    pub(crate) fn connect_round_managed_standalone(
        &self,
        events: Option<&conn_events::ConnectionEventSource>,
    ) -> Result<RawQwpWsRoundStream> {
        let Some(parsed) = self.discovery_config.clone() else {
            return Err(error::fmt!(
                ConfigError,
                "managed discovery connect requires a 'wss::discovery=...' configuration"
            ));
        };
        let inputs = build_standalone_managed_inputs(parsed, self.tls_roots_password.clone())?;
        let root_abort = crate::discovery::LookupAbortHandle::new();
        let effective_events = events.or(self.qwp_ws.conn_events.as_deref());
        let res = self.connect_round_managed_with(
            &inputs.client,
            &inputs.roots,
            inputs.attach_delay,
            effective_events,
            &root_abort,
            None,
        );
        inputs.client.close();
        res
    }

    /// Pooled direct-column path: opens one fenced managed primary stream over
    /// the pool's shared discovery client (`hub.shared_client()`) and
    /// data-plane CA roots reloader, optionally bounded by an outer retry or
    /// borrow budget.
    // Consumed by pooled discovery direct-column borrows in `db.rs`.
    #[allow(dead_code)]
    pub(crate) fn connect_round_managed_pooled(
        &self,
        inputs: &sender::qwp_ws::ManagedQwpWsInputs,
        events: Option<&conn_events::ConnectionEventSource>,
        root_abort: &crate::discovery::LookupAbortHandle,
        outer_budget: Option<Duration>,
    ) -> Result<RawQwpWsRoundStream> {
        self.connect_round_managed_with(
            &inputs.client,
            &inputs.roots,
            inputs.attach_delay,
            events,
            root_abort,
            outer_budget,
        )
    }

    fn connect_round_managed_with(
        &self,
        client: &std::sync::Arc<dyn crate::discovery::DiscoveryClient>,
        roots: &crate::discovery::tls::TlsRootsReloader,
        attach_delay: Duration,
        events: Option<&conn_events::ConnectionEventSource>,
        root_abort: &crate::discovery::LookupAbortHandle,
        outer_budget: Option<Duration>,
    ) -> Result<RawQwpWsRoundStream> {
        if !self.is_discovery {
            return Err(error::fmt!(
                ConfigError,
                "managed discovery connect requires a 'wss::discovery=...' configuration"
            ));
        }
        let normalized_qwp_ws = self.qwp_ws.normalized_for_discovery()?;
        let fencer = sender::qwp_ws_managed_fencer::ManagedConnectFencer::new();
        let attempt_abort_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut addr_offset = 0usize;
        let connected = sender::qwp_ws::connect_managed_write_round(
            client,
            &fencer,
            roots,
            attach_delay,
            &attempt_abort_slot,
            &mut addr_offset,
            sender::qwp_ws::QwpWsConnectKind::Foreground,
            &normalized_qwp_ws,
            self.auth_header.as_deref().map(String::as_str),
            events,
            None,
            root_abort,
            outer_budget,
        )?;
        let max_buf_size = if connected.server_max_batch_size > 0 {
            self.max_buf_size.min(connected.server_max_batch_size)
        } else {
            self.max_buf_size
        };
        let endpoint_host = connected.endpoint_host;
        let endpoint_port = connected.endpoint_port;
        if let Some(events) = events {
            // Publish success only after the negotiated stream state,
            // including the server frame cap, has been committed locally.
            events.connect_succeeded(&endpoint_host, &endpoint_port);
        }
        Ok(RawQwpWsRoundStream {
            endpoint_idx: 0,
            stream: connected.stream,
            leftover: connected.leftover,
            max_buf_size,
            request_timeout: *normalized_qwp_ws.request_timeout,
            durable_ack_tiers: *normalized_qwp_ws.request_durable_ack,
            durable_ack_keepalive_interval: *normalized_qwp_ws.durable_ack_keepalive_interval,
            discovered_endpoint: Some((endpoint_host, endpoint_port)),
            bound_binding: Some(connected.binding),
            is_discovery: true,
            close_flush_timeout: *normalized_qwp_ws.close_flush_timeout,
        })
    }

    /// Pooled store-and-forward path: starts one background managed writer and
    /// its orphan drainer pool over the pool's shared discovery client and
    /// data-plane CA roots reloader.
    // Consumed by pooled discovery store-and-forward writers in `db.rs`.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect_sfa_managed_background_with_pool_slot(
        &self,
        inputs: sender::qwp_ws::ManagedQwpWsInputs,
        sender_id: Option<&str>,
        managed_exclusions: &[conf::QwpWsManagedSlotExclusion],
        extra_orphan_slots: &[PathBuf],
        conn_events: std::sync::Arc<conn_events::ConnectionEventSource>,
        rejection_sink: std::sync::Arc<rejection_events::RejectionEventSource>,
        force_async_initial_connect: bool,
        pool_abort: Option<&crate::discovery::abort::LookupAbortHandle>,
        outer_budget: Option<Duration>,
    ) -> Result<sender::qwp_ws::SyncQwpWsHandlerState> {
        if !self.is_discovery {
            return Err(error::fmt!(
                ConfigError,
                "managed discovery connect requires a 'wss::discovery=...' configuration"
            ));
        }
        let mut qwp_ws = self.qwp_ws.normalized_for_discovery()?;
        if force_async_initial_connect {
            qwp_ws.force_async_initial_connect();
        }
        qwp_ws.conn_events = Some(conn_events);
        qwp_ws.rejection_sink = Some(rejection_sink);
        configure_qwp_ws_pool_slot(
            &mut qwp_ws,
            sender_id,
            managed_exclusions,
            extra_orphan_slots,
        )?;
        sender::qwp_ws::connect_managed_qwp_ws_background_state(
            inputs,
            &qwp_ws,
            self.auth_header.clone(),
            pool_abort,
            outer_budget,
        )
    }

    pub(crate) fn connect_sfa_background_with_pool_slot(
        &self,
        sender_id: Option<&str>,
        managed_exclusions: &[conf::QwpWsManagedSlotExclusion],
        extra_orphan_slots: &[PathBuf],
        conn_events: std::sync::Arc<conn_events::ConnectionEventSource>,
        rejection_sink: std::sync::Arc<rejection_events::RejectionEventSource>,
        force_async_initial_connect: bool,
    ) -> Result<sender::qwp_ws::SyncQwpWsHandlerState> {
        if self.is_discovery {
            return Err(crate::discovery::config::discovery_write_not_supported_error());
        }
        let mut qwp_ws = self.qwp_ws.clone();
        // Reconnect-to-sync promotion applies only to standalone
        // `SenderBuilder::build()`; pools honor only an explicitly set mode.
        // Recovery pre-opens still override that mode for this one connect.
        if force_async_initial_connect {
            qwp_ws.force_async_initial_connect();
        }
        // The pool's shared sources exist (handlers already attached, or
        // permanently defaulted) before connect-time recovery senders are
        // pre-opened, so every runner narrates through them from its first
        // connect.
        qwp_ws.conn_events = Some(conn_events);
        qwp_ws.rejection_sink = Some(rejection_sink);
        configure_qwp_ws_pool_slot(
            &mut qwp_ws,
            sender_id,
            managed_exclusions,
            extra_orphan_slots,
        )?;
        sender::qwp_ws::connect_qwp_ws_background_state(
            self.host.as_str(),
            self.port.as_str(),
            self.use_tls,
            self.tls_settings.clone(),
            &qwp_ws,
            self.auth_header.clone(),
        )
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn configure_qwp_ws_pool_slot(
    qwp_ws: &mut conf::QwpWsConfig,
    sender_id: Option<&str>,
    managed_exclusions: &[conf::QwpWsManagedSlotExclusion],
    extra_orphan_slots: &[PathBuf],
) -> Result<()> {
    if let Some(sender_id) = sender_id {
        if !conf::is_valid_qwp_ws_sender_id(sender_id) {
            return Err(error::fmt!(
                ConfigError,
                "invalid pool-managed sender_id [value={sender_id}, allowed-chars=[A-Za-z0-9_-]]"
            ));
        }
        qwp_ws.sender_id = ConfigSetting::new_specified(sender_id.to_owned());
    }
    qwp_ws.orphan_exclude_managed_slots = managed_exclusions.to_vec();
    qwp_ws.orphan_extra_slots = extra_orphan_slots.to_vec();
    qwp_ws.pool_managed_slot = sender_id.is_some();
    Ok(())
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn build_standalone_managed_inputs(
    parsed: crate::discovery::config::ParsedDiscoveryConfig,
    tls_roots_password: Option<zeroize::Zeroizing<String>>,
) -> Result<sender::qwp_ws::ManagedQwpWsInputs> {
    let roots = std::sync::Arc::new(crate::discovery::tls::TlsRootsReloader::new(
        parsed.data_plane_roots,
        tls_roots_password,
        parsed.data_plane_ca,
    )?);
    let client: std::sync::Arc<dyn crate::discovery::DiscoveryClient> = std::sync::Arc::new(
        crate::discovery::CoordinatorDiscoveryClient::new(parsed.discovery)?,
    );
    Ok(sender::qwp_ws::ManagedQwpWsInputs {
        client,
        roots,
        attach_delay: sender::qwp_ws::QWP_WS_DISCOVERY_WATCH_ATTACH_DELAY,
    })
}

/// One connection opened by `QwpWsConnector::connect_round_pooled` or a managed
/// discovery round, tagged with endpoint/binding metadata for pool lifecycle
/// tracking and direct-column drop-time commit capping.
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) struct RawQwpWsRoundStream {
    pub(crate) endpoint_idx: usize,
    pub(crate) stream: sender::qwp_ws::WsStream,
    pub(crate) leftover: Vec<u8>,
    pub(crate) max_buf_size: usize,
    pub(crate) request_timeout: Duration,
    pub(crate) durable_ack_tiers: conf::DurableAckTiers,
    pub(crate) durable_ack_keepalive_interval: Duration,
    pub(crate) discovered_endpoint: Option<(String, String)>,
    pub(crate) bound_binding: Option<std::sync::Arc<crate::discovery::Binding>>,
    pub(crate) is_discovery: bool,
    pub(crate) close_flush_timeout: Duration,
}

/// Pre-scan a raw connect string for repeated `addr=...` params. Returns the
/// full list of addr values and a sanitized conf with duplicate `addr=` params
/// removed (the first one is kept so the downstream `questdb_confstr` parser
/// still sees a value).
///
/// Triggered when the schema is one of `ws` or `wss`; for
/// any other schema (or a malformed conf), returns `None` and the caller
/// should fall back to the standard `params.get("addr")` flow.
#[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
pub(crate) fn scan_qwp_ws_addr_params(conf: &str) -> Result<Option<QwpWsAddrScan>> {
    let Some((service, params)) = conf.split_once("::") else {
        return Ok(None);
    };
    if !service.eq_ignore_ascii_case("ws") && !service.eq_ignore_ascii_case("wss") {
        return Ok(None);
    }

    let mut addr_values = Vec::new();
    let mut sanitized_conf = String::with_capacity(conf.len());
    sanitized_conf.push_str(service);
    sanitized_conf.push_str("::");

    let params_offset = service.len() + 2;
    let mut pos = 0usize;
    while pos < params.len() {
        let param_start = pos;
        let Some(eq_rel) = params[pos..].find('=') else {
            return Ok(None);
        };
        let key_start = pos;
        let key_end = pos + eq_rel;
        let key = &params[key_start..key_end];
        pos = key_end + 1;

        let mut value = String::new();
        while pos < params.len() {
            let rest = &params[pos..];
            let mut chars = rest.char_indices();
            let (_, ch) = chars.next().expect("pos is within params");
            if ch == ';' {
                let next_pos = pos + ch.len_utf8();
                if params[next_pos..].starts_with(';') {
                    value.push(';');
                    pos = next_pos + 1;
                    continue;
                }
                pos = next_pos;
                break;
            }
            value.push(ch);
            pos += ch.len_utf8();
        }

        let param_end = pos;
        if key.eq_ignore_ascii_case("addr") {
            if addr_values.is_empty() {
                sanitized_conf
                    .push_str(&conf[params_offset + param_start..params_offset + param_end]);
            }
            addr_values.push(value);
        } else {
            sanitized_conf.push_str(&conf[params_offset + param_start..params_offset + param_end]);
        }
    }

    Ok(Some(QwpWsAddrScan {
        addr_values,
        sanitized_conf,
    }))
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_qwp_ws_endpoints(
    addr_values: &[String],
    default_port: &str,
) -> Result<Vec<conf::QwpWsEndpoint>> {
    let mut endpoints = Vec::new();
    let mut seen = HashSet::new();
    for addr in addr_values {
        for raw_entry in addr.split(',') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr list: empty entry"
                ));
            }
            let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
                let (host, after) = rest.split_once(']').ok_or_else(|| {
                    error::fmt!(
                        ConfigError,
                        "invalid QWP/WebSocket addr entry {:?}: missing ']'",
                        entry
                    )
                })?;
                let port = match after.strip_prefix(':') {
                    Some(port) => port.trim(),
                    None if after.is_empty() => default_port,
                    None => {
                        return Err(error::fmt!(
                            ConfigError,
                            "invalid QWP/WebSocket addr entry {:?}: \
                             expected ':port' after ']'",
                            entry
                        ));
                    }
                };
                (host.trim(), port)
            } else if entry.matches(':').count() > 1 {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr entry {:?}: bracket IPv6 \
                     addresses, e.g. [::1]:9000",
                    entry
                ));
            } else {
                match entry.split_once(':') {
                    Some((host, port)) => (host.trim(), port.trim()),
                    None => (entry, default_port),
                }
            };
            if host.is_empty() {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr entry {:?}: empty host",
                    entry
                ));
            }
            if port.is_empty() {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr entry {:?}: empty port",
                    entry
                ));
            }
            let parsed_port = port.parse::<u16>().map_err(|_| {
                error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr entry {:?}: invalid port {:?}",
                    entry,
                    port
                )
            })?;
            if parsed_port == 0 {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid QWP/WebSocket addr entry {:?}: invalid port {:?}",
                    entry,
                    port
                ));
            }
            let normalized_port = parsed_port.to_string();
            let key = (host.to_string(), normalized_port.clone());
            if !seen.insert(key.clone()) {
                return Err(error::fmt!(
                    ConfigError,
                    "duplicate QWP/WebSocket addr endpoint {}:{}",
                    host,
                    normalized_port
                ));
            }
            endpoints.push(conf::QwpWsEndpoint::new(key.0, key.1));
        }
    }
    if endpoints.is_empty() {
        return Err(error::fmt!(
            ConfigError,
            "Missing \"addr\" parameter in config string"
        ));
    }
    Ok(endpoints)
}

/// Accumulates parameters for a new `Sender` instance.
///
/// You can also create the builder from a config string.
///
/// ```no_run
/// # use questdb::Result;
/// use questdb::ingress::SenderBuilder;
///
/// # fn main() -> Result<()> {
/// let mut sender = SenderBuilder::from_conf("https::addr=localhost:9000;")?.build()?;
/// # Ok(())
/// # }
/// ```
///
/// Or create it from the `QDB_CLIENT_CONF` environment variable.
///
/// ```no_run
/// # use questdb::Result;
/// use questdb::ingress::SenderBuilder;
///
/// # fn main() -> Result<()> {
/// // export QDB_CLIENT_CONF="https::addr=localhost:9000;"
/// let mut sender = SenderBuilder::from_env()?.build()?;
/// # Ok(())
/// # }
/// ```
///
/// The `SenderBuilder` can also be built programmatically.
/// The minimum required parameters are the protocol, host, and port.
///
/// ```no_run
/// # use questdb::Result;
/// use questdb::ingress::SenderBuilder;
/// use questdb::ingress::Protocol;
///
/// # fn main() -> Result<()> {
/// # #[cfg(feature = "sync-sender-http")] {
/// let mut sender = SenderBuilder::new(Protocol::Http, "localhost", 9000).build()?;
/// # }
/// # #[cfg(all(not(feature = "sync-sender-http"), feature = "sync-sender-tcp"))] {
/// let mut sender = SenderBuilder::new(Protocol::Tcp, "localhost", 9009).build()?;
/// # }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
#[cfg(feature = "_sync-sender")]
pub struct SenderBuilder {
    protocol: Protocol,
    host: ConfigSetting<String>,
    port: ConfigSetting<String>,
    net_interface: ConfigSetting<Option<String>>,
    init_buf_size: ConfigSetting<usize>,
    max_buf_size: ConfigSetting<usize>,
    max_name_len: ConfigSetting<usize>,
    auth_timeout: ConfigSetting<Duration>,
    username: ConfigSetting<conf::ZeroizedOptionString>,
    password: ConfigSetting<conf::ZeroizedOptionString>,
    token: ConfigSetting<conf::ZeroizedOptionString>,

    #[cfg(feature = "_sender-tcp")]
    token_x: ConfigSetting<conf::ZeroizedOptionString>,

    #[cfg(feature = "_sender-tcp")]
    token_y: ConfigSetting<conf::ZeroizedOptionString>,

    protocol_version: ConfigSetting<Option<ProtocolVersion>>,

    #[cfg(feature = "insecure-skip-verify")]
    tls_verify: ConfigSetting<bool>,

    tls_ca: ConfigSetting<CertificateAuthority>,
    tls_roots: ConfigSetting<Option<PathBuf>>,

    /// Password unlocking a JKS / PKCS#12 keystore named by
    /// `tls_roots`. QWP/WebSocket only — other transports keep PEM
    /// as the sole `tls_roots` format.
    #[cfg(feature = "_sender-qwp-ws")]
    tls_roots_password: ConfigSetting<conf::ZeroizedOptionString>,

    #[cfg(feature = "_sender-http")]
    http: Option<conf::HttpConfig>,

    /// Per-request Bearer-token source for ILP/HTTP; mutually exclusive with
    /// `username`/`password`/`token`. See [`SenderBuilder::http_token_provider`].
    #[cfg(feature = "_sender-http")]
    http_token_provider: Option<crate::token_provider::TokenProvider>,

    #[cfg(feature = "_sender-qwp-udp")]
    qwp_udp: Option<conf::QwpUdpConfig>,

    #[cfg(feature = "_sender-qwp-ws")]
    qwp_ws: Option<conf::QwpWsConfig>,

    #[cfg(feature = "_sender-qwp-ws")]
    qwp_ws_error_handler: QwpWsErrorHandler,

    /// Validated coordinator discovery config when built from `wss::discovery=...`.
    #[cfg(feature = "_sender-qwp-ws")]
    discovery: Option<crate::discovery::DiscoveryConfig>,

    /// Explicit `discovery_tls_roots` path preserved separately from resolved
    /// fallback so programmatic mutations re-enforce split-CA rules accurately.
    #[cfg(feature = "_sender-qwp-ws")]
    discovery_tls_roots_explicit: Option<PathBuf>,

    /// True if connect string included a verbatim `auth=` key (used for the
    /// once-per-process `trust_boundary_webpki_auth` check).
    #[cfg(feature = "_sender-qwp-ws")]
    discovery_has_auth_key: bool,
}

#[cfg(feature = "_sync-sender")]
impl Debug for SenderBuilder {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("SenderBuilder");
        s.field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("net_interface", &self.net_interface)
            .field("init_buf_size", &self.init_buf_size)
            .field("max_buf_size", &self.max_buf_size)
            .field("max_name_len", &self.max_name_len)
            .field("auth_timeout", &self.auth_timeout)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("token", &self.token);
        #[cfg(feature = "_sender-tcp")]
        s.field("token_x", &self.token_x)
            .field("token_y", &self.token_y);
        s.field("protocol_version", &self.protocol_version);
        #[cfg(feature = "insecure-skip-verify")]
        s.field("tls_verify", &self.tls_verify);
        s.field("tls_ca", &self.tls_ca)
            .field("tls_roots", &self.tls_roots.as_ref().map(|_| "<redacted>"));
        #[cfg(feature = "_sender-qwp-ws")]
        s.field("tls_roots_password", &self.tls_roots_password);
        #[cfg(feature = "_sender-http")]
        s.field("http", &self.http).field(
            "http_token_provider_set",
            &self.http_token_provider.is_some(),
        );
        #[cfg(feature = "_sender-qwp-udp")]
        s.field("qwp_udp", &self.qwp_udp);
        #[cfg(feature = "_sender-qwp-ws")]
        s.field("qwp_ws", &self.qwp_ws)
            .field("discovery", &self.discovery)
            .field(
                "discovery_tls_roots_explicit",
                &self
                    .discovery_tls_roots_explicit
                    .as_ref()
                    .map(|_| "<redacted>"),
            );
        s.finish()
    }
}

#[cfg(feature = "_sync-sender")]
impl SenderBuilder {
    /// Create a new `SenderBuilder` instance from the configuration string.
    ///
    /// The format of the string is: `"http::addr=host:port;key=value;...;"`.
    ///
    /// Instead of `"http"`, you can also specify `"https"`, `"tcp"`, `"tcps"`,
    /// `"udp"`, and the QWP/WebSocket schemes `"ws"` / `"wss"` when the
    /// corresponding sender features are enabled.
    ///
    /// We recommend HTTP for most cases because it provides more features, like
    /// reporting errors to the client and supporting transaction control. TCP can
    /// sometimes be faster in higher-latency networks, but misses a number of
    /// features.
    ///
    /// Many accepted keys match one-for-one with the methods on `SenderBuilder`.
    /// For example, this is a valid configuration string:
    ///
    /// "https::addr=host:port;username=alice;password=secret;"
    ///
    /// and there are matching methods [SenderBuilder::username] and
    /// [SenderBuilder::password]. The value of `addr=` is supplied directly to the
    /// `SenderBuilder` constructor, so there's no matching method for that.
    ///
    /// Some QWP/WebSocket configuration keys are accepted only through the
    /// configuration string, primarily for compatibility with Java-style
    /// configuration names and settings without a public Rust builder method.
    /// These include `sf_dir`, `sender_id`, `sf_max_segment_bytes`,
    /// `sf_max_total_bytes`, `sf_durability`, `sf_sync_interval_millis`,
    /// `sf_append_deadline_millis`, `auth_timeout_ms`, `close_flush_timeout_millis`,
    /// `request_durable_ack`,
    /// `durable_ack_keepalive_interval_millis`, `drain_orphans`,
    /// `max_background_drainers`, and `error_inbox_capacity`.
    ///
    /// `sf_max_segment_bytes` defaults to 4 MiB. Smaller disk-backed segments
    /// release acknowledged space more granularly, but rotate more often and
    /// therefore increase crash-consistency synchronization and file-operation
    /// overhead. When `sf_max_total_bytes` is unset it defaults per sender to
    /// the larger of 128 MiB and five segments without `sf_dir` (the in-memory
    /// split-commit valve needs that headroom), and to the larger of 10 GiB
    /// and two segments with `sf_dir`; a large `sf_max_segment_bytes` therefore
    /// raises the in-memory budget. A sender with `sf_dir` that flushes row
    /// buffers of tens of MiB is several times faster with segments of 64 MiB:
    /// see "With `sf_dir`" in the
    /// [Library considerations](https://github.com/questdb/c-questdb-client/blob/main/doc/CONSIDERATIONS.md#with-sf_dir).
    ///
    /// You can also load the configuration from an environment variable. See
    /// [`SenderBuilder::from_env`].
    ///
    /// Once you have a `SenderBuilder` instance, you can further customize it
    /// before calling [`SenderBuilder::build`], but you can't change any settings
    /// that are already set in the config string.
    ///
    /// Coordinator discovery strings (`"wss::discovery=host:port;..."`) are
    /// validated without opening TLS root files synchronously; TLS verification
    /// and replicated durable acknowledgements are mandatory, and
    /// [`SenderBuilder::build`] opens a fenced managed QWP/WebSocket primary
    /// connection via coordinator discovery.
    pub fn from_conf<T: AsRef<str>>(conf: T) -> Result<Self> {
        let conf = conf.as_ref();
        #[cfg(feature = "_discovery")]
        let is_discovery = crate::discovery::config::precheck_discovery_conf_str(conf)?;
        #[cfg(not(feature = "_discovery"))]
        let is_discovery = false;

        #[cfg(feature = "_sender-qwp-ws")]
        let qwp_ws_addr_scan = if is_discovery {
            None
        } else {
            scan_qwp_ws_addr_params(conf)?
        };
        #[cfg(feature = "_sender-qwp-ws")]
        let conf_to_parse = qwp_ws_addr_scan
            .as_ref()
            .map(|scan| scan.sanitized_conf.as_str())
            .unwrap_or(conf);
        #[cfg(not(feature = "_sender-qwp-ws"))]
        let conf_to_parse = conf;

        let conf = questdb_confstr::parse_conf_str(conf_to_parse).map_err(|e| {
            #[cfg(feature = "_discovery")]
            {
                crate::discovery::config::redact_conf_parse_error(is_discovery, e)
            }
            #[cfg(not(feature = "_discovery"))]
            {
                error::fmt!(ConfigError, "Config parse error: {}", e)
            }
        })?;
        let service = conf.service();
        let params = conf.params();

        let protocol = Protocol::from_schema(service)?;
        #[cfg(feature = "_sender-qwp-ws")]
        let conf_is_qwp_ws = protocol.is_qwp_ws();

        let mut builder = if is_discovery {
            #[cfg(feature = "_sender-qwp-ws")]
            {
                SenderBuilder::new(protocol, "", "")
            }
            #[cfg(not(feature = "_sender-qwp-ws"))]
            {
                return Err(error::fmt!(
                    ConfigError,
                    "Unsupported protocol: {}",
                    service
                ));
            }
        } else {
            let Some(addr) = params.get("addr") else {
                return Err(error::fmt!(
                    ConfigError,
                    "Missing \"addr\" parameter in config string"
                ));
            };
            #[cfg(feature = "_sender-qwp-ws")]
            let qwp_ws_endpoints = if protocol.is_qwp_ws() {
                let addr_values = qwp_ws_addr_scan
                    .as_ref()
                    .map(|scan| scan.addr_values.as_slice())
                    .unwrap_or_else(|| std::slice::from_ref(addr));
                Some(parse_qwp_ws_endpoints(
                    addr_values,
                    protocol.default_port(),
                )?)
            } else {
                None
            };
            let (host, port) = {
                #[cfg(feature = "_sender-qwp-ws")]
                if let Some(endpoints) = qwp_ws_endpoints.as_ref() {
                    let first = endpoints.first().ok_or_else(|| {
                        error::fmt!(ConfigError, "Missing \"addr\" parameter in config string")
                    })?;
                    (first.host.as_str(), first.port.as_str())
                } else {
                    match addr.split_once(':') {
                        Some((h, p)) => (h, p),
                        None => (addr.as_str(), protocol.default_port()),
                    }
                }

                #[cfg(not(feature = "_sender-qwp-ws"))]
                {
                    match addr.split_once(':') {
                        Some((h, p)) => (h, p),
                        None => (addr.as_str(), protocol.default_port()),
                    }
                }
            };
            #[cfg(feature = "_sender-qwp-ws")]
            let mut b = SenderBuilder::new(protocol, host, port);
            #[cfg(not(feature = "_sender-qwp-ws"))]
            let b = SenderBuilder::new(protocol, host, port);
            #[cfg(feature = "_sender-qwp-ws")]
            if let Some(endpoints) = qwp_ws_endpoints {
                b = b.qwp_ws_endpoints(endpoints)?;
            }
            b
        };

        validate_auto_flush_params(params, is_discovery)?;

        // Connect-string keys valid on a `ws::` / `wss::` string that are not
        // matched by an arm below: `addr` (consumed before this loop), the
        // auto-flush keys (validated by `validate_auto_flush_params`), the
        // egress query-client keys (a single connect string drives both the
        // sender and the `QwpQueryClient`), and the ingestion-pool keys
        // (`pool_*`, consumed by `QuestDb::connect` before it opens each
        // per-slot `SenderBuilder::from_conf` connection). Any other key on a
        // QWP/WebSocket connect string is rejected as unknown. Keys added to
        // any of these directions MUST be reflected here or a shared connect
        // string breaks.
        #[cfg(feature = "_sender-qwp-ws")]
        const QWP_WS_PORTABLE_CONFIG_KEYS: &[&str] = &[
            "addr",
            "auth",
            "auto_flush",
            "auto_flush_bytes",
            "auto_flush_interval",
            "auto_flush_rows",
            "buffer_pool_size",
            "client_id",
            "compression",
            "compression_level",
            "discovery",
            "discovery_authority",
            "discovery_cluster",
            "discovery_identity",
            "discovery_stale_after_ms",
            "discovery_tls_cert",
            "discovery_tls_key",
            "discovery_tls_roots",
            "failover",
            "failover_backoff_initial_ms",
            "failover_backoff_max_ms",
            "failover_max_attempts",
            "failover_max_duration_ms",
            "max_batch_rows",
            "max_version",
            "on_internal_error",
            "on_parse_error",
            "on_schema_error",
            "on_security_error",
            "on_server_error",
            "on_write_error",
            "path",
            "acquire_timeout_ms",
            "idle_timeout_ms",
            "lazy_connect",
            "pool_reap",
            "query_pool_max",
            "query_pool_min",
            "query_timeout_ms",
            "sender_pool_max",
            "sender_pool_min",
            "target",
            "zone",
            "zone_policy",
        ];

        #[cfg(feature = "_sender-qwp-ws")]
        let mut discovery_tls_verify_off = false;
        #[cfg(feature = "_sender-qwp-ws")]
        let mut discovery_explicit_tls_ca: Option<CertificateAuthority> = None;
        #[cfg(feature = "_sender-qwp-ws")]
        let mut discovery_has_auth_key = false;

        for (key, val) in params.iter().map(|(k, v)| (k.as_str(), v.as_str())) {
            // Reserved for connect-string token providers, which this client
            // does not implement: rejected on every schema, so a string that
            // asked for a credential never connects without it.
            if let Some(err) = crate::reserved_token_provider_key_error(key) {
                return Err(err);
            }
            builder = match key {
                "username" => builder.username(val)?,
                "password" => builder.password(val)?,
                "token" => builder.token(val)?,
                "token_x" => builder.token_x(val)?,
                "token_y" => builder.token_y(val)?,
                "bind_interface" => builder.bind_interface(val)?,
                #[cfg(feature = "_sender-qwp-udp")]
                "max_datagram_size" => {
                    builder.max_datagram_size(parse_conf_value_redacted(key, val, is_discovery)?)?
                }
                #[cfg(feature = "_sender-qwp-udp")]
                "multicast_ttl" => {
                    builder.multicast_ttl(parse_conf_value_redacted(key, val, is_discovery)?)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "qwp_ws_progress" => {
                    let progress = parse_qwp_ws_progress_value_redacted(val, is_discovery)?;
                    if is_discovery {
                        conf::validate_discovery_progress(progress)?;
                    }
                    builder.qwp_ws_progress(progress)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_dir" => builder.store_and_forward_dir(PathBuf::from(val))?,
                #[cfg(feature = "_sender-qwp-ws")]
                "sender_id" => builder.sender_id_redacted(val, is_discovery)?,
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_max_segment_bytes" => builder.store_and_forward_max_bytes(
                    parse_size_conf_value_redacted(key, val, is_discovery)?,
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_max_total_bytes" => builder.store_and_forward_max_total_bytes(
                    parse_size_conf_value_redacted(key, val, is_discovery)?,
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_durability" => builder.store_and_forward_durability(
                    parse_sf_durability_value_redacted(val, is_discovery)?,
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_sync_interval_millis" => {
                    builder.store_and_forward_sync_interval_millis_redacted(val, is_discovery)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "sf_append_deadline_millis" => builder.store_and_forward_append_deadline(
                    Duration::from_millis(parse_conf_value_redacted(key, val, is_discovery)?),
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "reconnect_max_duration_millis" => builder.reconnect_max_duration(
                    Duration::from_millis(parse_conf_value_redacted(key, val, is_discovery)?),
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "reconnect_initial_backoff_millis" => builder.reconnect_initial_backoff(
                    Duration::from_millis(parse_conf_value_redacted(key, val, is_discovery)?),
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "reconnect_max_backoff_millis" => builder.reconnect_max_backoff(
                    Duration::from_millis(parse_conf_value_redacted(key, val, is_discovery)?),
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "initial_connect_retry" => builder.qwp_ws_initial_connect_mode(
                    parse_initial_connect_retry_value_redacted(val, is_discovery)?,
                )?,
                #[cfg(feature = "_sender-qwp-ws")]
                "auth_timeout_ms" => {
                    if is_discovery {
                        let d = crate::discovery::config::parse_discovery_positive_duration_ms(
                            key, val, None,
                        )?;
                        builder.auth_timeout(d)?
                    } else {
                        builder.qwp_ws_auth_timeout_millis(val)?
                    }
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "connect_timeout" => {
                    if is_discovery {
                        let d = crate::discovery::config::parse_discovery_positive_duration_ms(
                            key, val, None,
                        )?;
                        builder.qwp_ws_connect_timeout_duration(d)?
                    } else {
                        builder.qwp_ws_connect_timeout_millis(val)?
                    }
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "close_flush_timeout_millis" => {
                    builder.close_flush_timeout_millis_redacted(val, is_discovery)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "request_durable_ack" => builder.request_durable_ack_redacted(val, is_discovery)?,
                // Not feature-gated: a build without QWP/WebSocket must still
                // refuse it rather than ignore it like an unknown ILP key, or
                // the tables would be created without the owner asked for.
                "owned_by" => builder.owned_by(val)?,
                #[cfg(feature = "_sender-qwp-ws")]
                "durable_ack_keepalive_interval_millis" => {
                    builder.durable_ack_keepalive_interval_millis_redacted(val, is_discovery)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "drain_orphans" => builder.drain_orphans_redacted(val, is_discovery)?,
                #[cfg(feature = "_sender-qwp-ws")]
                "max_background_drainers" => {
                    builder.max_background_drainers_redacted(val, is_discovery)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "error_inbox_capacity" => {
                    builder.error_inbox_capacity_redacted(val, is_discovery)?
                }
                #[cfg(feature = "_sender-qwp-ws")]
                "max_frame_rejections" => builder
                    .max_frame_rejections(parse_conf_value_redacted(key, val, is_discovery)?)?,
                #[cfg(feature = "_sender-qwp-ws")]
                "poison_min_escalation_window_millis" => builder.poison_min_escalation_window(
                    Duration::from_millis(parse_conf_value_redacted(key, val, is_discovery)?),
                )?,
                "protocol_version" => match val {
                    "1" => builder.protocol_version(ProtocolVersion::V1)?,
                    "2" => builder.protocol_version(ProtocolVersion::V2)?,
                    "3" => builder.protocol_version(ProtocolVersion::V3)?,
                    "auto" => builder,
                    invalid => {
                        if is_discovery {
                            return Err(error::fmt!(
                                ConfigError,
                                "invalid \"protocol_version\" [allowed-values=[auto, 1, 2, 3]]"
                            ));
                        }
                        return Err(error::fmt!(
                            ConfigError,
                            "invalid \"protocol_version\" [value={invalid}, allowed-values=[auto, 1, 2, 3]]"
                        ));
                    }
                },
                "max_name_len" => {
                    builder.max_name_len(parse_conf_value_redacted(key, val, is_discovery)?)?
                }

                "init_buf_size" => {
                    builder.init_buf_size(parse_conf_value_redacted(key, val, is_discovery)?)?
                }

                "max_buf_size" => {
                    builder.max_buf_size(parse_conf_value_redacted(key, val, is_discovery)?)?
                }

                "auth_timeout" => {
                    #[cfg(feature = "_discovery")]
                    if is_discovery {
                        let d = crate::discovery::config::parse_discovery_positive_duration_ms(
                            key, val, None,
                        )?;
                        builder.auth_timeout(d)?
                    } else {
                        builder.auth_timeout(Duration::from_millis(parse_conf_value(key, val)?))?
                    }
                    #[cfg(not(feature = "_discovery"))]
                    {
                        builder.auth_timeout(Duration::from_millis(parse_conf_value(key, val)?))?
                    }
                }

                "tls_verify" => {
                    let verify = match val {
                        "on" => true,
                        "unsafe_off" => false,
                        _ => {
                            return Err(fmt!(
                                ConfigError,
                                r##"Config parameter "tls_verify" must be either "on" or "unsafe_off".'"##,
                            ));
                        }
                    };

                    #[cfg(feature = "_sender-qwp-ws")]
                    if is_discovery {
                        if !verify {
                            discovery_tls_verify_off = true;
                        }
                        builder
                    } else {
                        #[cfg(not(feature = "insecure-skip-verify"))]
                        {
                            if !verify {
                                return Err(fmt!(
                                    ConfigError,
                                    r##"The "insecure-skip-verify" feature is not enabled, so "tls_verify=unsafe_off" is not supported"##,
                                ));
                            }
                            builder
                        }

                        #[cfg(feature = "insecure-skip-verify")]
                        builder.tls_verify(verify)?
                    }

                    #[cfg(not(feature = "_sender-qwp-ws"))]
                    {
                        #[cfg(not(feature = "insecure-skip-verify"))]
                        {
                            if !verify {
                                return Err(fmt!(
                                    ConfigError,
                                    r##"The "insecure-skip-verify" feature is not enabled, so "tls_verify=unsafe_off" is not supported"##,
                                ));
                            }
                            builder
                        }

                        #[cfg(feature = "insecure-skip-verify")]
                        builder.tls_verify(verify)?
                    }
                }

                "tls_ca" => {
                    let ca = {
                        #[cfg(feature = "_discovery")]
                        {
                            crate::discovery::config::parse_tls_ca_value(val, is_discovery)?
                        }
                        #[cfg(not(feature = "_discovery"))]
                        {
                            match val {
                                #[cfg(feature = "tls-webpki-certs")]
                                "webpki_roots" => CertificateAuthority::WebpkiRoots,

                                #[cfg(not(feature = "tls-webpki-certs"))]
                                "webpki_roots" => {
                                    return Err(error::fmt!(
                                        ConfigError,
                                        "Config parameter \"tls_ca=webpki_roots\" requires the \"tls-webpki-certs\" feature"
                                    ));
                                }

                                #[cfg(feature = "tls-native-certs")]
                                "os_roots" => CertificateAuthority::OsRoots,

                                #[cfg(not(feature = "tls-native-certs"))]
                                "os_roots" => {
                                    return Err(error::fmt!(
                                        ConfigError,
                                        "Config parameter \"tls_ca=os_roots\" requires the \"tls-native-certs\" feature"
                                    ));
                                }

                                #[cfg(all(
                                    feature = "tls-webpki-certs",
                                    feature = "tls-native-certs"
                                ))]
                                "webpki_and_os_roots" => CertificateAuthority::WebpkiAndOsRoots,

                                #[cfg(not(all(
                                    feature = "tls-webpki-certs",
                                    feature = "tls-native-certs"
                                )))]
                                "webpki_and_os_roots" => {
                                    return Err(error::fmt!(
                                        ConfigError,
                                        "Config parameter \"tls_ca=webpki_and_os_roots\" requires both the \"tls-webpki-certs\" and \"tls-native-certs\" features"
                                    ));
                                }

                                "pem_file" => CertificateAuthority::PemFile,

                                _ => {
                                    return Err(error::fmt!(
                                        ConfigError,
                                        "Invalid value {val:?} for \"tls_ca\""
                                    ));
                                }
                            }
                        }
                    };
                    #[cfg(feature = "_sender-qwp-ws")]
                    if is_discovery {
                        discovery_explicit_tls_ca = Some(ca);
                    }
                    builder.tls_ca(ca)?
                }

                "tls_roots" => {
                    #[cfg(feature = "_sender-qwp-ws")]
                    if is_discovery {
                        let path = PathBuf::from(val);
                        crate::discovery::config::validate_tls_path_redacted(&path, "tls_roots")?;
                        builder.tls_roots.set_specified("tls_roots", Some(path))?;
                        builder
                    } else {
                        let path = PathBuf::from_str(val).map_err(|e| {
                            error::fmt!(
                                ConfigError,
                                "Invalid path {:?} for \"tls_roots\": {}",
                                val,
                                e
                            )
                        })?;
                        builder.tls_roots(path)?
                    }
                    #[cfg(not(feature = "_sender-qwp-ws"))]
                    {
                        let path = PathBuf::from_str(val).map_err(|e| {
                            error::fmt!(
                                ConfigError,
                                "Invalid path {:?} for \"tls_roots\": {}",
                                val,
                                e
                            )
                        })?;
                        builder.tls_roots(path)?
                    }
                }

                "tls_roots_password" => {
                    #[cfg(feature = "_sender-qwp-ws")]
                    {
                        builder.tls_roots_password(val)?
                    }
                    #[cfg(not(feature = "_sender-qwp-ws"))]
                    {
                        return Err(error::fmt!(
                            ConfigError,
                            "\"tls_roots_password\" is only supported for QWP/WebSocket \
                             (ws / wss). ILP/TCP and ILP/HTTP transports read \
                             unencrypted PEM via rustls."
                        ));
                    }
                }

                "zone_policy" => {
                    #[cfg(feature = "_discovery")]
                    {
                        let policy =
                            crate::discovery::config::parse_zone_policy(val, is_discovery)?;
                        if !is_discovery && policy == crate::discovery::ZonePolicy::Strict {
                            return Err(error::fmt!(
                                ConfigError,
                                "'zone_policy=strict' requires 'wss::discovery=...' and cannot be used with static 'addr=...'"
                            ));
                        }
                        builder
                    }
                    #[cfg(not(feature = "_discovery"))]
                    {
                        match val {
                            "prefer" => builder,
                            "strict" => {
                                return Err(error::fmt!(
                                    ConfigError,
                                    "'zone_policy=strict' requires 'wss::discovery=...' and cannot be used with static 'addr=...'"
                                ));
                            }
                            _ => {
                                return Err(error::fmt!(
                                    ConfigError,
                                    "Invalid value {val:?} for \"zone_policy\" (expected \"prefer\" or \"strict\")"
                                ));
                            }
                        }
                    }
                }

                #[cfg(feature = "_sender-qwp-ws")]
                "auth" if is_discovery => {
                    discovery_has_auth_key = true;
                    builder
                }

                #[cfg(feature = "sync-sender-http")]
                "request_min_throughput" => builder
                    .request_min_throughput(parse_conf_value_redacted(key, val, is_discovery)?)?,

                #[cfg(any(feature = "sync-sender-http", feature = "_sender-qwp-ws"))]
                "request_timeout" => {
                    #[cfg(feature = "_discovery")]
                    let duration = if is_discovery {
                        crate::discovery::config::parse_discovery_positive_duration_ms(
                            key, val, None,
                        )?
                    } else {
                        Duration::from_millis(parse_conf_value(key, val)?)
                    };
                    #[cfg(not(feature = "_discovery"))]
                    let duration = Duration::from_millis(parse_conf_value(key, val)?);
                    builder.request_timeout(duration)?
                }

                #[cfg(feature = "sync-sender-http")]
                "retry_timeout" => builder.retry_timeout(Duration::from_millis(
                    parse_conf_value_redacted(key, val, is_discovery)?,
                ))?,
                #[cfg(feature = "sync-sender-http")]
                "retry_max_backoff_millis" => builder.retry_max_backoff(Duration::from_millis(
                    parse_conf_value_redacted(key, val, is_discovery)?,
                ))?,

                // QWP/WebSocket follows the connect-string spec: a key that is
                // neither matched above nor portable (QWP_WS_PORTABLE_CONFIG_KEYS)
                // is a typo or unsupported option and is rejected. Legacy ILP
                // transports keep ignoring unknown keys -- a parameter added to
                // one ILP client must not force a lock-step release of the others.
                #[cfg(feature = "_sender-qwp-ws")]
                other if conf_is_qwp_ws && !QWP_WS_PORTABLE_CONFIG_KEYS.contains(&other) => {
                    if is_discovery {
                        return Err(error::fmt!(ConfigError, "Unknown discovery config key"));
                    }
                    return Err(error::fmt!(ConfigError, "Unknown config key \"{}\"", other));
                }
                // Non-discovery sender builds must still fail closed on `discovery`
                // and `discovery_*` keys rather than silently dropping them.
                #[cfg(not(feature = "_discovery"))]
                other
                    if other.eq_ignore_ascii_case("discovery")
                        || other
                            .as_bytes()
                            .get(..10)
                            .is_some_and(|p| p.eq_ignore_ascii_case(b"discovery_")) =>
                {
                    return Err(error::fmt!(
                        ConfigError,
                        "coordinator discovery parameters require QWP/WebSocket ('sync-sender-qwp-ws') and cannot be combined with static 'addr=...'"
                    ));
                }
                _ => builder,
            };
        }

        #[cfg(feature = "_sender-qwp-ws")]
        if is_discovery {
            let discovery_tls_roots = params.get("discovery_tls_roots").map(PathBuf::from);
            let discovery_tls_cert = params.get("discovery_tls_cert").map(PathBuf::from);
            let discovery_tls_key = params.get("discovery_tls_key").map(PathBuf::from);

            let raw = crate::discovery::config::RawDiscoveryParams {
                discovery: params.get("discovery").map(String::as_str),
                cluster: params.get("discovery_cluster").map(String::as_str),
                authority: params.get("discovery_authority").map(String::as_str),
                tls_roots: builder.tls_roots.deref().as_deref(),
                tls_roots_password_set: builder.tls_roots_password.deref().is_some(),
                discovery_tls_roots: discovery_tls_roots.as_deref(),
                discovery_tls_cert: discovery_tls_cert.as_deref(),
                discovery_tls_key: discovery_tls_key.as_deref(),
                discovery_identity: params.get("discovery_identity").map(String::as_str),
                explicit_tls_ca: discovery_explicit_tls_ca,
                stale_after_ms: params.get("discovery_stale_after_ms").map(String::as_str),
                zone: params.get("zone").map(String::as_str),
                zone_policy: params.get("zone_policy").map(String::as_str),
                tls_verify_off: discovery_tls_verify_off,
                path_set: params.contains_key("path"),
                addr_set: params.contains_key("addr"),
                scope_pins: crate::discovery::ScopePins::default(),
            };
            let parsed = crate::discovery::config::build_discovery_config(&raw)?;
            if builder.tls_roots.is_specified() && !builder.tls_ca.is_specified() {
                builder
                    .tls_ca
                    .set_specified("tls_ca", CertificateAuthority::PemFile)?;
            }
            builder.discovery = Some(parsed.discovery);
            builder.discovery_tls_roots_explicit = discovery_tls_roots;
            builder.discovery_has_auth_key = discovery_has_auth_key;
            if let Some(qwp_ws) = builder.qwp_ws.as_mut() {
                *qwp_ws = qwp_ws.normalized_for_discovery()?;
            }
        }

        Ok(builder)
    }

    /// Create a new `SenderBuilder` instance from the configuration from the
    /// configuration stored in the `QDB_CLIENT_CONF` environment variable.
    ///
    /// The format of the string is the same as for [`SenderBuilder::from_conf`].
    pub fn from_env() -> Result<Self> {
        let conf = zeroize::Zeroizing::new(std::env::var("QDB_CLIENT_CONF").map_err(|_| {
            error::fmt!(ConfigError, "Environment variable QDB_CLIENT_CONF not set.")
        })?);
        Self::from_conf(conf.as_str())
    }

    /// Create a new `SenderBuilder` instance with the provided QuestDB
    /// server and port, using ILP over the specified protocol.
    ///
    /// ```no_run
    /// # use questdb::Result;
    /// use questdb::ingress::{Protocol, SenderBuilder};
    ///
    /// # fn main() -> Result<()> {
    /// # #[cfg(feature = "sync-sender-tcp")] {
    /// let mut sender = SenderBuilder::new(
    ///     Protocol::Tcp, "localhost", 9009).build()?;
    /// # }
    /// # #[cfg(all(not(feature = "sync-sender-tcp"), feature = "sync-sender-http"))] {
    /// let mut sender = SenderBuilder::new(
    ///     Protocol::Http, "localhost", 9000).build()?;
    /// # }
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<H: Into<String>, P: Into<Port>>(protocol: Protocol, host: H, port: P) -> Self {
        let host = host.into();
        let port: Port = port.into();
        let port = port.0;

        #[cfg(feature = "tls-webpki-certs")]
        let tls_ca = CertificateAuthority::WebpkiRoots;

        #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
        let tls_ca = CertificateAuthority::OsRoots;

        #[cfg(not(any(feature = "tls-webpki-certs", feature = "tls-native-certs")))]
        let tls_ca = CertificateAuthority::PemFile;

        Self {
            protocol,
            host: ConfigSetting::new_specified(host),
            port: ConfigSetting::new_specified(port),
            net_interface: ConfigSetting::new_default(None),
            init_buf_size: ConfigSetting::new_default(64 * 1024),
            max_buf_size: ConfigSetting::new_default(100 * 1024 * 1024),
            max_name_len: ConfigSetting::new_default(MAX_NAME_LEN_DEFAULT),
            auth_timeout: ConfigSetting::new_default(Duration::from_secs(15)),
            username: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),
            password: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),
            token: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),

            #[cfg(feature = "_sender-tcp")]
            token_x: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),

            #[cfg(feature = "_sender-tcp")]
            token_y: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),

            protocol_version: ConfigSetting::new_default(None),

            #[cfg(feature = "insecure-skip-verify")]
            tls_verify: ConfigSetting::new_default(true),

            tls_ca: ConfigSetting::new_default(tls_ca),
            tls_roots: ConfigSetting::new_default(None),

            #[cfg(feature = "_sender-qwp-ws")]
            tls_roots_password: ConfigSetting::new_default(conf::ZeroizedOptionString::none()),

            #[cfg(feature = "sync-sender-http")]
            http: if protocol.is_httpx() {
                Some(conf::HttpConfig::default())
            } else {
                None
            },

            #[cfg(feature = "_sender-http")]
            http_token_provider: None,

            #[cfg(feature = "_sender-qwp-udp")]
            qwp_udp: if protocol.is_qwp_udp() {
                Some(conf::QwpUdpConfig::default())
            } else {
                None
            },

            #[cfg(feature = "_sender-qwp-ws")]
            qwp_ws: if protocol.is_qwp_ws() {
                Some(conf::QwpWsConfig::default())
            } else {
                None
            },

            #[cfg(feature = "_sender-qwp-ws")]
            qwp_ws_error_handler: QwpWsErrorHandler::log_default(),

            #[cfg(feature = "_sender-qwp-ws")]
            discovery: None,

            #[cfg(feature = "_sender-qwp-ws")]
            discovery_tls_roots_explicit: None,

            #[cfg(feature = "_sender-qwp-ws")]
            discovery_has_auth_key: false,
        }
    }

    /// Returns `true` when this builder was configured for coordinator discovery.
    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn is_discovery(&self) -> bool {
        self.discovery.is_some()
    }

    #[cfg(all(not(feature = "_sender-qwp-ws"), feature = "insecure-skip-verify"))]
    fn is_discovery(&self) -> bool {
        false
    }

    /// Re-validates and resolves the effective coordinator discovery config
    /// (including any programmatic TLS or timeout mutations applied after `from_conf`).
    ///
    /// Returns `Ok(None)` when this builder is in static `addr=` mode.
    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn resolve_discovery_config(
        &self,
    ) -> Result<Option<crate::discovery::config::ParsedDiscoveryConfig>> {
        if self.discovery.is_none() {
            return Ok(None);
        }
        self.validate_discovery_final().map(Some)
    }

    /// Re-validates every discovery security invariant at final build/connect boundaries,
    /// including any programmatic mutations applied after `from_conf`.
    #[cfg(feature = "_sender-qwp-ws")]
    fn validate_discovery_final(&self) -> Result<crate::discovery::config::ParsedDiscoveryConfig> {
        let Some(ref base) = self.discovery else {
            return Err(error::fmt!(
                ConfigError,
                "discovery configuration is missing"
            ));
        };
        if !matches!(self.protocol, Protocol::Wss) {
            return Err(error::fmt!(
                ConfigError,
                "coordinator discovery requires the 'wss' scheme"
            ));
        }
        #[cfg(feature = "insecure-skip-verify")]
        if !*self.tls_verify {
            return Err(error::fmt!(
                ConfigError,
                "'tls_verify=unsafe_off' is forbidden in discovery mode; TLS certificate verification is mandatory"
            ));
        }
        let explicit_tls_ca = self.tls_ca.is_specified().then_some(*self.tls_ca);
        let resolved_tls = crate::discovery::config::resolve_discovery_tls(
            self.tls_roots.deref().as_deref(),
            self.tls_roots_password.deref().is_some(),
            self.discovery_tls_roots_explicit.as_deref(),
            explicit_tls_ca,
        )?;
        let mut discovery = base.clone();
        discovery.tls.roots = resolved_tls.coordinator_roots;
        discovery.fallback_ca = resolved_tls.coordinator_fallback_ca;
        discovery.validate()?;

        if let Some(qwp_ws) = self.qwp_ws.as_ref() {
            qwp_ws.validate_for_discovery()?;
        }

        let has_questdb_auth = self.discovery_has_auth_key
            || self.username.is_specified()
            || self.password.is_specified()
            || self.token.is_specified()
            || self.has_token_provider_auth();
        crate::discovery::config::maybe_warn_trust_boundary_webpki_auth(
            resolved_tls.data_plane_ca,
            has_questdb_auth,
        );

        Ok(crate::discovery::config::ParsedDiscoveryConfig {
            discovery,
            data_plane_roots: resolved_tls.data_plane_roots,
            data_plane_ca: resolved_tls.data_plane_ca,
        })
    }

    /// Install a producer-thread handler for structured QWP/WebSocket server
    /// diagnostics.
    ///
    /// The handler runs synchronously from sender API calls such as `flush`.
    /// It must not call methods on the same sender.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn qwp_ws_error_handler<F>(mut self, handler: F) -> Result<Self>
    where
        F: Fn(&QwpWsSenderError) + Send + Sync + 'static,
    {
        self.qwp_ws_error_handler = QwpWsErrorHandler::new(handler);
        Ok(self)
    }

    /// Select local outbound interface.
    ///
    /// This may be relevant if your machine has multiple network interfaces.
    ///
    /// The default is `"0.0.0.0"`.
    pub fn bind_interface<I: Into<String>>(self, addr: I) -> Result<Self> {
        #[cfg(any(feature = "_sender-tcp", feature = "_sender-qwp-udp"))]
        {
            let mut builder = self;
            builder.ensure_supports_bind_interface("bind_interface")?;
            builder
                .net_interface
                .set_specified("bind_interface", Some(validate_value(addr.into())?))?;
            Ok(builder)
        }

        #[cfg(not(any(feature = "_sender-tcp", feature = "_sender-qwp-udp")))]
        {
            let _ = addr;
            Err(error::fmt!(
                ConfigError,
                "The \"bind_interface\" setting can only be used with the TCP protocol."
            ))
        }
    }

    /// Set the username for authentication.
    ///
    /// For TCP, this is the `kid` part of the ECDSA key set.
    /// The other fields are [`token`](SenderBuilder::token), [`token_x`](SenderBuilder::token_x),
    /// and [`token_y`](SenderBuilder::token_y).
    ///
    /// For HTTP, this is a part of basic authentication.
    /// See also: [`password`](SenderBuilder::password).
    pub fn username(mut self, username: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("username")?;
        self.username.set_specified(
            "username",
            conf::ZeroizedOptionString::some(validate_value(username)?.to_owned()),
        )?;
        Ok(self)
    }

    /// Set the password for basic HTTP authentication.
    /// See also: [`username`](SenderBuilder::username).
    pub fn password(mut self, password: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("password")?;
        self.password.set_specified(
            "password",
            conf::ZeroizedOptionString::some(validate_value(password)?.to_owned()),
        )?;
        Ok(self)
    }

    /// Set the bearer-token authentication parameter for HTTP or
    /// QWP/WebSocket, which requires QuestDB Enterprise, or set the ECDSA
    /// private key for TCP authentication.
    pub fn token(mut self, token: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("token")?;
        self.token.set_specified(
            "token",
            conf::ZeroizedOptionString::some(validate_value(token)?.to_owned()),
        )?;
        Ok(self)
    }

    /// Supply a fresh HTTP Bearer token for every flush from a
    /// [`BearerTokenProvider`](crate::token_provider::BearerTokenProvider): a
    /// closure, a
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider),
    /// or a type of your own.
    ///
    /// Unlike [`token`](Self::token), which captures a fixed token once, the
    /// provider is called on each flush, so a long-lived sender keeps working as
    /// the token silently refreshes / rotates. Pass
    /// `OidcDeviceAuth::token` here after an
    /// explicit sign-in:
    ///
    /// ```no_run
    /// # #[cfg(feature = "oidc")] {
    /// use std::sync::Arc;
    /// use questdb::oidc::OidcDeviceAuth;
    /// use questdb::ingress::{Protocol, SenderBuilder};
    ///
    /// # fn run() -> questdb::Result<()> {
    /// let auth = Arc::new(OidcDeviceAuth::from_questdb("https://questdb.example.com:9000").build()?);
    /// auth.sign_in()?;
    /// let sender = SenderBuilder::new(Protocol::Https, "questdb.example.com", 9000)
    ///     .http_token_provider({ let auth = Arc::clone(&auth); move || auth.token() })?
    ///     .build()?;
    /// # let _ = sender; Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// The returned token is sent as `Authorization: Bearer <token>`; a token
    /// with a non-printable-ASCII character (a header-injection vector) is
    /// rejected at flush time. A provider acquisition or validation failure fails
    /// that flush as a retryable [`SocketError`](crate::ErrorCode::SocketError) —
    /// the same classification the QWP/WebSocket sender and reader apply — because
    /// the callback may recover on the next flush; the buffer is left intact for a
    /// retry. Before it fails, the flush resolves the provider again with backoff
    /// until its [`retry_timeout`](Self::retry_timeout) expires -- after a
    /// transient `OidcDeviceAuth` refresh failure (`OidcErrorKind::Network`), for
    /// example -- but not after a failure the provider classified permanent with
    /// [`Error::token_unavailable`](crate::Error::token_unavailable), an OIDC
    /// `InteractionRequired` that is not `acquisition_busy`, or one of the
    /// terminal failures that follow. The exceptions are the failures that can
    /// never recover inside this process, which keep their terminal code: an
    /// [`InvalidApiCall`](crate::ErrorCode::InvalidApiCall) from the closure
    /// (carried as `ConfigError`) and, from an
    /// `oidc::OidcDeviceAuth` provider, a closed provider
    /// (`OidcErrorKind::Cancelled`, `AuthError`) or a
    /// misconfiguration (`OidcErrorKind::Config`,
    /// `ConfigError`). In unwind-enabled builds a callback panic is contained and treated
    /// as such a retryable failure (a `panic = "abort"` build cannot contain
    /// panics). A server rejection of a successfully acquired token is a separate
    /// terminal authentication error, after one exception per flush: a request
    /// answered with HTTP 401 resolves the provider again and is replayed if
    /// the token changed, when the 401's `WWW-Authenticate` Bearer challenge
    /// names no error, or `invalid_token` -- a new token cannot fix any other,
    /// such as `insufficient_scope`. `OidcDeviceAuth::token` answers that
    /// re-resolution with a refreshed token when the server rejected its cached
    /// one before it expired, at most once every 30 seconds. Mutually exclusive
    /// with [`username`](Self::username) / [`password`](Self::password) /
    /// [`token`](Self::token); ILP/HTTP only.
    ///
    /// One builder takes one provider: attaching a second one, through this
    /// method or [`bearer_token_provider`](Self::bearer_token_provider), fails
    /// with [`ConfigError`](crate::ErrorCode::ConfigError) instead of replacing
    /// the first. A
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// that was already closed is refused with the permanent error its
    /// [`token`](crate::token_provider::RefreshingTokenProvider::token) returns.
    ///
    /// **Use [`Protocol::Https`].** The token is a
    /// bearer credential for QuestDB; over
    /// [`Protocol::Http`] to a non-loopback host it
    /// is sent in cleartext and can be captured in transit — plaintext http is
    /// meant only for a loopback server during local development.
    ///
    /// The provider runs **synchronously on the flush path**, so it must not
    /// block indefinitely. `OidcDeviceAuth::token`
    /// returns a cached token or performs a silent refresh, but never starts an
    /// interactive device flow. If no usable cached/persisted token or refresh
    /// token is available, the flush fails as the retryable `SocketError` above,
    /// with the OIDC `InteractionRequired` kind preserved for inspection. Call
    /// `OidcDeviceAuth::sign_in` on a
    /// suitable UI thread before flushing, and request the `offline_access` scope
    /// so unattended senders can refresh without another explicit sign-in.
    ///
    /// Resolution happens **before the first request**, and with
    /// `OidcDeviceAuth` it can wait behind a refresh already running on another
    /// thread for up to six times the configured OIDC
    /// `OidcDeviceAuthBuilder::timeout` — three minutes
    /// at the 30s default, twelve at the 120s maximum. Neither
    /// [`request_timeout`](Self::request_timeout) nor
    /// [`retry_timeout`](Self::retry_timeout) bounds that wait, so size the OIDC
    /// timeout for the longest stall a flush may absorb.
    #[cfg(feature = "_sender-http")]
    pub fn http_token_provider<P>(mut self, provider: P) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        if !self.protocol.is_httpx() {
            return Err(fmt!(
                ConfigError,
                "\"http_token_provider\" is only supported for ILP over HTTP."
            ));
        }
        if self.username.is_specified() || self.password.is_specified() || self.token.is_specified()
        {
            return Err(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
            ));
        }
        if self.http_token_provider.is_some() {
            return Err(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_ALREADY_ATTACHED
            ));
        }
        let provider = crate::token_provider::TokenProvider::new(provider);
        if let Some(err) = provider.attach_error() {
            return Err(err);
        }
        self.http_token_provider = Some(provider);
        Ok(self)
    }

    /// Supply a fresh Bearer token on every QWP/WebSocket (re)connect from a
    /// [`BearerTokenProvider`](crate::token_provider::BearerTokenProvider): a
    /// closure (e.g. `OidcDeviceAuth::token`), a
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider),
    /// or a type of your own.
    ///
    /// Unlike [`token`](Self::token), which captures a fixed token once, the
    /// provider is called once at each connect/reconnect endpoint walk. That
    /// value is reused across endpoint failover; after one handshake 401 it is
    /// resolved once more and the same endpoint is replayed only if it changed,
    /// when the 401's `WWW-Authenticate` Bearer challenge names no error, or
    /// `invalid_token` -- a new token cannot fix any other, such as
    /// `insufficient_scope`. `OidcDeviceAuth::token` answers that
    /// re-resolution with a refreshed token when the server rejected its cached
    /// one before it expired, at most once every 30 seconds.
    /// Thus a long-lived sender keeps working as the token rotates. The returned token
    /// is sent as the `Authorization: Bearer <token>` handshake header; a token
    /// with a non-printable-ASCII character (a header-injection vector) is
    /// rejected, which counts as a provider error. A provider error fails that
    /// connection attempt and is retried by the reconnect loop because the
    /// callback may recover on its next invocation;
    /// already accepted store-and-forward frames remain queued. The exception is a
    /// connect the caller waits for -- the synchronous initial connect
    /// (`initial_connect_retry=sync`) or a pool borrow with retry -- which
    /// retries only a failure the provider classified retryable with
    /// [`Error::token_unavailable`](crate::Error::token_unavailable), or an OIDC
    /// acquisition busy on another thread. Any other provider failure ends it at
    /// once. An `OidcDeviceAuth` classifies none of its failures that way, so
    /// every other OIDC failure ends it: an `InteractionRequired` -- nobody has
    /// signed in, and the waiting caller is the one that would have to -- and a
    /// transient refresh failure (`OidcErrorKind::Network`, such as an
    /// identity-provider 5xx) alike, as in the Java client. To ride out an
    /// identity-provider outage at startup, retry the build or the borrow.
    /// Before that one re-resolution after a 401, the sender calls the
    /// provider's `on_rejected` with the rejected token.
    ///
    /// A server's rejection of a successfully acquired token -- HTTP 401 or 403
    /// on the WebSocket upgrade -- is terminal only before the sender's first
    /// connection and for a connect the caller waits for: the sender fails to
    /// start, or the pool borrow fails. Once the sender has connected, it keeps
    /// reconnecting with capped backoff, keeps its unacknowledged data, and
    /// reports each rejected round as a [`ConnectionEventKind::AuthFailed`]
    /// event: an identity-provider or signing-key outage makes a server reject
    /// a valid credential for a while. Close the sender to give up instead.
    ///
    /// In unwind-enabled builds, a callback panic is contained and treated
    /// as a retryable provider failure; a process built with `panic = "abort"`
    /// cannot contain panics, so providers must not rely on this as their normal
    /// error path. Runner-owned acquisition is isolated so sender shutdown can
    /// release its store-and-forward slot even if the callback blocks; in that
    /// case the in-flight callback may outlive the sender until it returns and
    /// must own everything it accesses. Mutually exclusive with
    /// [`username`](Self::username) / [`password`](Self::password) /
    /// [`token`](Self::token); QWP/WebSocket only.
    /// `OidcDeviceAuth::token` never launches an interactive device flow from a
    /// connect or reconnect thread; it returns `InteractionRequired` if explicit
    /// sign-in is needed.
    ///
    /// With manual progress ([`QwpWsProgress::Manual`]) a reconnect pulls the
    /// token on the thread that drives progress, inside `drive_once`, `wait`,
    /// `close_drain` or a `flush` that waits for queue space, and those calls
    /// check their deadlines only between attempts: a provider that blocks
    /// delays them past their deadlines. A
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// does not wait there for a token it does not hold: the attempt fails at
    /// once while the provider's refresher keeps fetching, and a later attempt
    /// pulls again.
    ///
    /// One builder takes one provider: attaching a second one, through this
    /// method or [`bearer_token_provider`](Self::bearer_token_provider), fails
    /// with [`ConfigError`](crate::ErrorCode::ConfigError) instead of replacing
    /// the first. A
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// that was already closed is refused with the permanent error its
    /// [`token`](crate::token_provider::RefreshingTokenProvider::token) returns.
    ///
    /// **Use [`Protocol::Wss`]** (TLS): the
    /// token is a bearer credential, sent in cleartext over plain
    /// [`Protocol::Ws`] to a non-loopback host.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn qwp_ws_token_provider<P>(self, provider: P) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        self.qwp_ws_token_provider_object(crate::token_provider::TokenProvider::new(provider))
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn qwp_ws_token_provider_object(
        mut self,
        provider: crate::token_provider::TokenProvider,
    ) -> Result<Self> {
        if self.qwp_ws.is_none() {
            return Err(fmt!(
                ConfigError,
                "\"qwp_ws_token_provider\" is only supported for QWP over WebSocket."
            ));
        }
        if self.username.is_specified() || self.password.is_specified() || self.token.is_specified()
        {
            return Err(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
            ));
        }
        if self
            .qwp_ws
            .as_ref()
            .is_some_and(|qwp_ws| qwp_ws.token_provider.is_some())
        {
            return Err(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_ALREADY_ATTACHED
            ));
        }
        if let Some(err) = provider.attach_error() {
            return Err(err);
        }
        self.qwp_ws.as_mut().unwrap().token_provider = Some(provider);
        Ok(self)
    }

    /// Supply a rotating Bearer-token provider for either ILP/HTTP(S) or
    /// QWP/WebSocket. This protocol-neutral counterpart of
    /// [`http_token_provider`](Self::http_token_provider) and
    /// [`qwp_ws_token_provider`](Self::qwp_ws_token_provider) is useful to
    /// language bindings that attach one shared authentication object without
    /// reimplementing protocol dispatch.
    ///
    /// TCP and QWP/UDP do not support Bearer authentication and are rejected.
    ///
    /// # Retry classification
    ///
    /// Background reconnects treat every provider failure as **retryable**: the
    /// provider is caller-controlled and may succeed on its next invocation, and
    /// a QWP store-and-forward sender must not abandon accepted frames because
    /// one refresh attempt failed. `AuthError` and `ConfigError` returned from
    /// the provider are reclassified to a retryable `SocketError` for that
    /// reason.
    ///
    /// A connect the caller waits for (the synchronous initial connect, or a
    /// pool borrow with retry) retries only a failure the provider classified
    /// retryable with
    /// [`Error::token_unavailable`](crate::Error::token_unavailable), and ends
    /// at once on any other (spec D6, D8). A
    /// [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// classifies its failures itself.
    ///
    /// To signal a failure that retrying can never clear, return
    /// [`ErrorCode::InvalidApiCall`](crate::ErrorCode::InvalidApiCall): it is
    /// carried out as a terminal `ConfigError`, so the reconnect loop stops and
    /// reports it. Without it a permanently broken provider reconnects forever
    /// -- `next_after_retryable_terminal` starts a fresh budget each round --
    /// spawning a worker per attempt and never surfacing the cause.
    ///
    /// An error from an `oidc::OidcDeviceAuth` (for
    /// example `move || auth.token()`) is classified by its OIDC kind instead
    /// of its code. Two kinds are **terminal** and are not reclassified:
    /// `OidcErrorKind::Cancelled` (the provider was
    /// closed; stays `AuthError`) and
    /// `OidcErrorKind::Config` (stays `ConfigError`).
    /// Closing the provider therefore stops the reconnect loop and terminalizes
    /// a store-and-forward sender's publication store. Every other OIDC kind,
    /// including `InteractionRequired`, stays retryable for the background
    /// reconnect loop, and an ILP/HTTP flush resolves the token again after a
    /// `Network` failure or a busy acquisition until its
    /// [`retry_timeout`](Self::retry_timeout) expires. A connect the caller
    /// waits for (the synchronous initial connect, or a pool borrow with retry)
    /// instead fails immediately on every OIDC failure except an
    /// `InteractionRequired` that is `acquisition_busy`: an `OidcDeviceAuth`
    /// classifies none of its failures with
    /// [`Error::token_unavailable`](crate::Error::token_unavailable), so a
    /// transient refresh failure (`OidcErrorKind::Network`) ends that connect
    /// just as a missing sign-in does, as in the Java client.
    ///
    /// A closed `RefreshingTokenProvider` is terminal, like a closed OIDC
    /// provider, and one that is already closed is refused here with that
    /// same permanent error. One builder takes one provider: attaching a
    /// second one, through any of the provider methods, fails with
    /// [`ConfigError`](crate::ErrorCode::ConfigError) instead of replacing the
    /// first.
    #[cfg(all(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    pub fn bearer_token_provider<P>(self, provider: P) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        self.bearer_token_provider_with_isolation(
            provider,
            crate::TokenProviderIsolation::default(),
        )
    }

    /// Binding-only form that lets every QWP attachment of one authentication
    /// object share its isolated-acquisition single flight.
    #[cfg(all(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    #[doc(hidden)]
    pub fn bearer_token_provider_with_isolation<P>(
        self,
        provider: P,
        isolation: crate::TokenProviderIsolation,
    ) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        match self.protocol {
            // HTTP acquisition is synchronous and does not consume isolated
            // QWP workers, so no isolation cell is needed on this branch.
            Protocol::Http | Protocol::Https => self.http_token_provider(provider),
            Protocol::Ws | Protocol::Wss => self.qwp_ws_token_provider_object(
                crate::token_provider::TokenProvider::new_with_isolation(provider, isolation),
            ),
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp | Protocol::Tcps => Err(fmt!(
                ConfigError,
                "Bearer token providers are supported only for ILP/HTTP(S) and QWP/WebSocket."
            )),
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => Err(fmt!(
                ConfigError,
                "Bearer token providers are supported only for ILP/HTTP(S) and QWP/WebSocket."
            )),
        }
    }

    /// Set the ECDSA public key X for TCP authentication.
    pub fn token_x(self, token_x: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("token_x")?;
        #[cfg(feature = "_sender-tcp")]
        {
            let mut builder = self;
            builder.token_x.set_specified(
                "token_x",
                conf::ZeroizedOptionString::some(validate_value(token_x)?.to_owned()),
            )?;
            Ok(builder)
        }

        #[cfg(not(feature = "_sender-tcp"))]
        {
            let _ = token_x;
            Err(error::fmt!(
                ConfigError,
                "cannot specify \"token_x\": ECDSA authentication is only available with ILP/TCP and not available with ILP/HTTP."
            ))
        }
    }

    /// Set the ECDSA public key Y for TCP authentication.
    pub fn token_y(self, token_y: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("token_y")?;
        #[cfg(feature = "_sender-tcp")]
        {
            let mut builder = self;
            builder.token_y.set_specified(
                "token_y",
                conf::ZeroizedOptionString::some(validate_value(token_y)?.to_owned()),
            )?;
            Ok(builder)
        }

        #[cfg(not(feature = "_sender-tcp"))]
        {
            let _ = token_y;
            Err(error::fmt!(
                ConfigError,
                "cannot specify \"token_y\": ECDSA authentication is only available with ILP/TCP and not available with ILP/HTTP."
            ))
        }
    }

    /// Sets the protocol version for ILP transports.
    /// - HTTP transport automatically negotiates the protocol version by default(unset, **Strong Recommended**).
    ///   You can explicitly configure the protocol version to avoid the slight latency cost at connection time.
    /// - TCP transport does not negotiate the protocol version and uses [`ProtocolVersion::V1`] by
    ///   default. You must explicitly set [`ProtocolVersion::V2`] in order to ingest
    ///   arrays.
    /// - QWP/UDP does not support explicit `protocol_version` configuration.
    ///
    /// **Note**: QuestDB server version 9.0.0 or later is required for [`ProtocolVersion::V2`] support.
    pub fn protocol_version(mut self, protocol_version: ProtocolVersion) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("protocol_version")?;
        self.protocol_version
            .set_specified("protocol_version", Some(protocol_version))?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-udp")]
    /// Set the maximum datagram size in bytes for QWP/UDP transport.
    ///
    /// `value` must be between 1 and 65,507 bytes, inclusive. The upper bound
    /// is the UDP/IPv4 payload limit, not a recommended operating size. The
    /// default is 1,400 bytes, leaving room for IPv4 and UDP headers under a
    /// common 1,500-byte Ethernet MTU. If you raise this value, keep it within
    /// the effective UDP payload budget for the path MTU. Oversized IPv4
    /// packets may be fragmented when fragmentation is allowed, or dropped when
    /// it is not; fragmented UDP is fragile because losing any fragment loses
    /// the whole datagram.
    pub fn max_datagram_size(mut self, value: usize) -> Result<Self> {
        if value == 0 {
            return Err(error::fmt!(
                ConfigError,
                "\"max_datagram_size\" must be greater than 0."
            ));
        }
        if value > 65507 {
            return Err(error::fmt!(
                ConfigError,
                "\"max_datagram_size\" must not exceed 65507 (UDP/IPv4 limit)."
            ));
        }
        let Some(qwp_udp) = &mut self.qwp_udp else {
            return Err(error::fmt!(
                ConfigError,
                "The \"max_datagram_size\" setting is only supported for QWP/UDP."
            ));
        };
        qwp_udp
            .max_datagram_size
            .set_specified("max_datagram_size", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-udp")]
    /// Set the multicast TTL for QWP/UDP transport. The default is 1.
    ///
    /// Use a value greater than 0 when sending to a multicast address. A value
    /// of 0 prevents multicast datagrams from leaving the local host.
    pub fn multicast_ttl(mut self, value: u32) -> Result<Self> {
        if value > 255 {
            return Err(error::fmt!(
                ConfigError,
                "\"multicast_ttl\" must be between 0 and 255."
            ));
        }
        let Some(qwp_udp) = &mut self.qwp_udp else {
            return Err(error::fmt!(
                ConfigError,
                "The \"multicast_ttl\" setting is only supported for QWP/UDP."
            ));
        };
        qwp_udp
            .multicast_ttl
            .set_specified("multicast_ttl", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Register a connection lifecycle listener: one
    /// [`ConnectionEvent`] per
    /// connection-state transition of this sender's QWP/WebSocket
    /// connection (initial connect, per-endpoint attempt failures,
    /// disconnect, reconnect/failover, credential rejections).
    /// Delivered on a dedicated dispatcher thread through a bounded inbox
    /// (`inbox_capacity`; `0` selects the default of 64) with a
    /// drop-oldest overflow policy. At most one listener per sender.
    pub fn connection_listener(
        mut self,
        listener: crate::ingress::ConnectionListener,
        inbox_capacity: usize,
    ) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"connection_listener\" setting is only supported for QWP/WebSocket."
            ));
        };
        if qwp_ws.conn_events.is_some() {
            return Err(error::fmt!(
                ConfigError,
                "A connection listener is already registered on this builder."
            ));
        }
        qwp_ws.conn_events = Some(std::sync::Arc::new(
            conn_events::ConnectionEventSource::new(listener, inbox_capacity),
        ));
        Ok(self)
    }

    /// Keep the asynchronous dispatcher alive while a test inspects an event
    /// from a failed build (which otherwise drops the builder and its queue).
    #[cfg(all(test, feature = "sync-sender-qwp-ws"))]
    pub(crate) fn connection_event_source_for_test(
        &self,
    ) -> Option<std::sync::Arc<conn_events::ConnectionEventSource>> {
        self.qwp_ws.as_ref()?.conn_events.clone()
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Control whether QWP/WebSocket progress is driven by a background thread
    /// or manually by the caller. The default is [`QwpWsProgress::Background`],
    /// matching the Java sender.
    ///
    /// Passing [`QwpWsProgress::Manual`] on a `wss::discovery=...` builder
    /// returns a [`ConfigError`](crate::ErrorCode::ConfigError) because
    /// discovery-managed senders require background progress.
    pub fn qwp_ws_progress(mut self, progress: QwpWsProgress) -> Result<Self> {
        if self.is_discovery() {
            conf::validate_discovery_progress(progress)?;
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"qwp_ws_progress\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws.progress.set_specified("qwp_ws_progress", progress)?;
        Ok(self)
    }

    /// Name the owner of the tables and columns this sender auto-creates, the
    /// way the `OWNED BY` clause of `CREATE TABLE` and `ALTER TABLE ... ADD
    /// COLUMN` does in SQL: the server grants them to this user, group or
    /// service account instead of the authenticated principal. The principal
    /// may name itself or one of its groups. The built-in admin may name any
    /// existing user, group or service account except an external user. An
    /// external user authenticated with OIDC cannot own tables or columns and
    /// must name one of its groups for auto-creation.
    ///
    /// The owner is sent on the WebSocket upgrade of every connection,
    /// reconnects, failovers and orphan drainers included, and checked
    /// there. A server that refuses it rejects the upgrade with HTTP 403: an
    /// [`AuthError`](crate::ErrorCode::AuthError) whose message carries the
    /// server's reason. If a server does not confirm the owner, the client
    /// rejects that upgrade with a
    /// [`ProtocolVersionError`](crate::ErrorCode::ProtocolVersionError) rather
    /// than write without the owner. A multi-host round fails with that code
    /// only if every configured endpoint answers without a confirmation the
    /// sender requires: the owner's, or that of a durable ACK requested with
    /// `request_durable_ack`. A 401 or 403 from any endpoint ends the round
    /// with an [`AuthError`](crate::ErrorCode::AuthError), which is terminal
    /// before the sender's first connection and for a pool borrow; once
    /// connected, a store-and-forward sender keeps retrying it. If acquiring a
    /// replacement credential after a 401 fails, the round ends with the token
    /// provider's error instead, ordinarily a
    /// [`SocketError`](crate::ErrorCode::SocketError) (see
    /// [`ConnectionEventKind::CredentialUnavailable`]). Otherwise the round's
    /// error is retryable: a role or transport error from another endpoint,
    /// or, when a reconnect or pool borrow tried only part of the list, a
    /// [`SocketError`](crate::ErrorCode::SocketError) naming the last
    /// endpoint it tried and the missing confirmation. Requires QuestDB
    /// Enterprise with access control.
    ///
    /// Connect-string key: `owned_by`. Only supported for QWP/WebSocket.
    pub fn owned_by(self, owner: &str) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-ws")]
        {
            let mut builder = self;
            let Some(qwp_ws) = &mut builder.qwp_ws else {
                return Err(error::fmt!(
                    ConfigError,
                    "The \"owned_by\" setting is only supported for QWP/WebSocket."
                ));
            };
            let owner = validate_value(owner)?;
            if owner.trim().is_empty() {
                return Err(error::fmt!(
                    ConfigError,
                    "\"owned_by\" cannot be empty or blank."
                ));
            }
            qwp_ws
                .owned_by
                .set_specified("owned_by", Some(owner.to_owned()))?;
            Ok(builder)
        }

        #[cfg(not(feature = "_sender-qwp-ws"))]
        {
            let _ = (self, owner);
            Err(error::fmt!(
                ConfigError,
                "The \"owned_by\" setting is only supported for QWP/WebSocket."
            ))
        }
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_dir(mut self, dir: PathBuf) -> Result<Self> {
        if dir.as_os_str().is_empty() {
            return Err(error::fmt!(ConfigError, "\"sf_dir\" cannot be empty."));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_dir\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws.sf_dir.set_specified("sf_dir", Some(dir))?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn sender_id_redacted(mut self, sender_id: &str, redact: bool) -> Result<Self> {
        let sender_id = validate_value(sender_id)?;
        if !conf::is_valid_qwp_ws_sender_id(sender_id) {
            if redact {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid sender_id [allowed-chars=[A-Za-z0-9_-]]"
                ));
            }
            return Err(error::fmt!(
                ConfigError,
                "invalid sender_id [value={sender_id}, allowed-chars=[A-Za-z0-9_-]]"
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sender_id\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .sender_id
            .set_specified("sender_id", sender_id.to_owned())?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_max_bytes(mut self, value: u64) -> Result<Self> {
        if value == 0 {
            return Err(error::fmt!(
                ConfigError,
                "\"sf_max_segment_bytes\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_max_segment_bytes\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .sf_max_segment_bytes
            .set_specified("sf_max_segment_bytes", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_max_total_bytes(mut self, value: u64) -> Result<Self> {
        if value == 0 {
            return Err(error::fmt!(
                ConfigError,
                "\"sf_max_total_bytes\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_max_total_bytes\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .sf_max_total_bytes
            .set_specified("sf_max_total_bytes", Some(value))?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_durability(mut self, durability: conf::SfDurability) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_durability\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .sf_durability
            .set_specified("sf_durability", durability)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_sync_interval_millis_redacted(
        mut self,
        value: &str,
        redact: bool,
    ) -> Result<Self> {
        const MAX_MILLIS: i64 = i64::MAX / 1_000_000;

        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_sync_interval_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        let millis: i64 = parse_conf_value_redacted("sf_sync_interval_millis", value, redact)?;
        if millis <= 0 {
            return Err(error::fmt!(
                ConfigError,
                "\"sf_sync_interval_millis\" must be greater than 0."
            ));
        }
        if millis > MAX_MILLIS {
            return Err(error::fmt!(
                ConfigError,
                "\"sf_sync_interval_millis\" must be at most {MAX_MILLIS}."
            ));
        }
        qwp_ws.sf_sync_interval.set_specified(
            "sf_sync_interval_millis",
            Some(Duration::from_millis(millis as u64)),
        )?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn store_and_forward_append_deadline(mut self, value: Duration) -> Result<Self> {
        if value.is_zero() {
            return Err(error::fmt!(
                ConfigError,
                "\"sf_append_deadline_millis\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"sf_append_deadline_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .sf_append_deadline
            .set_specified("sf_append_deadline_millis", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Per-outage reconnect retry budget. Default 300s.
    pub fn reconnect_max_duration(mut self, value: Duration) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"reconnect_max_duration_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .reconnect_max_duration
            .set_specified("reconnect_max_duration_millis", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Maximum rejects of any in-flight frame, or server close frames,
    /// tolerated without ACK progress before the sender treats the stream as
    /// poisoned. Default 4, matching the Java QWP/WebSocket sender.
    pub fn max_frame_rejections(mut self, value: usize) -> Result<Self> {
        if value == 0 {
            return Err(error::fmt!(
                ConfigError,
                "\"max_frame_rejections\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"max_frame_rejections\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .max_frame_rejections
            .set_specified("max_frame_rejections", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Minimum dwell before repeated rejects of any in-flight frame, or server
    /// close frames, can escalate to a poison-frame protocol violation.
    /// Default 5s.
    /// Set to zero to escalate immediately at `max_frame_rejections`.
    pub fn poison_min_escalation_window(mut self, value: Duration) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"poison_min_escalation_window_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .poison_min_escalation_window
            .set_specified("poison_min_escalation_window_millis", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Initial reconnect backoff. Default 100ms.
    pub fn reconnect_initial_backoff(mut self, value: Duration) -> Result<Self> {
        if value.is_zero() {
            return Err(error::fmt!(
                ConfigError,
                "\"reconnect_initial_backoff_millis\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"reconnect_initial_backoff_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .reconnect_initial_backoff
            .set_specified("reconnect_initial_backoff_millis", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Cap on the reconnect backoff the retry loop doubles toward; the actual
    /// per-attempt delay is this value jittered to ~[half, 1.5x]. Default 5s.
    pub fn reconnect_max_backoff(mut self, value: Duration) -> Result<Self> {
        if value.is_zero() {
            return Err(error::fmt!(
                ConfigError,
                "\"reconnect_max_backoff_millis\" must be greater than 0."
            ));
        }
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"reconnect_max_backoff_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .reconnect_max_backoff
            .set_specified("reconnect_max_backoff_millis", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_endpoints(mut self, endpoints: Vec<conf::QwpWsEndpoint>) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "QWP/WebSocket endpoint lists are only supported for QWP/WebSocket."
            ));
        };
        qwp_ws.endpoints.set_specified("addr", endpoints)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_initial_connect_mode(mut self, mode: conf::QwpWsInitialConnectMode) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"initial_connect_retry\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws
            .initial_connect_retry
            .set_specified("initial_connect_retry", mode)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    /// Retry the initial connection using the reconnect policy. Default false.
    ///
    /// The mode also governs the pool ([`crate::QuestDb::connect`]): the
    /// eager warm-minimum pre-open and every pool borrow that opens a new
    /// connection honor it, defaulting to fail-fast `off`. A `lazy_connect`
    /// pool always connects in the background and rejects an explicit
    /// blocking mode. Reconnect-to-sync promotion applies only to standalone
    /// [`SenderBuilder::build`]; pools honor only an explicitly set mode.
    pub fn initial_connect_retry(mut self, value: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"initial_connect_retry\" setting is only supported for QWP/WebSocket."
            ));
        };
        qwp_ws.initial_connect_retry.set_specified(
            "initial_connect_retry",
            if value {
                conf::QwpWsInitialConnectMode::Sync
            } else {
                conf::QwpWsInitialConnectMode::Off
            },
        )?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_auth_timeout_millis(mut self, value: &str) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"auth_timeout_ms\" setting is only supported for QWP/WebSocket."
            ));
        };
        let millis: i64 = parse_conf_value("auth_timeout_ms", value)?;
        if millis <= 0 {
            return Err(error::fmt!(
                ConfigError,
                "auth_timeout_ms must be > 0: {}",
                millis
            ));
        }
        qwp_ws
            .auth_timeout
            .set_specified("auth_timeout_ms", Duration::from_millis(millis as u64))?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_connect_timeout_duration(mut self, value: Duration) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"connect_timeout\" setting is only supported for QWP/WebSocket."
            ));
        };
        if value.is_zero() {
            return Err(error::fmt!(ConfigError, "connect_timeout must be > 0"));
        }
        qwp_ws
            .connect_timeout
            .set_specified("connect_timeout", Some(value))?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn qwp_ws_connect_timeout_millis(mut self, value: &str) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"connect_timeout\" setting is only supported for QWP/WebSocket."
            ));
        };
        let millis: i64 = parse_conf_value("connect_timeout", value)?;
        if millis <= 0 {
            return Err(error::fmt!(
                ConfigError,
                "connect_timeout must be > 0: {}",
                millis
            ));
        }
        qwp_ws.connect_timeout.set_specified(
            "connect_timeout",
            Some(Duration::from_millis(millis as u64)),
        )?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn close_flush_timeout_millis_redacted(mut self, value: &str, redact: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"close_flush_timeout_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        let millis: i64 = parse_conf_value_redacted("close_flush_timeout_millis", value, redact)?;
        let timeout = if millis <= 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(millis as u64)
        };
        qwp_ws
            .close_flush_timeout
            .set_specified("close_flush_timeout_millis", timeout)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn request_durable_ack_redacted(mut self, value: &str, is_discovery: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"request_durable_ack\" setting is only supported for QWP/WebSocket."
            ));
        };
        let tiers = conf::DurableAckTiers::parse_conf_redacted(value, is_discovery)?;
        let tiers = if is_discovery {
            conf::DurableAckTiers::normalize_for_discovery(Some(tiers))?
        } else {
            tiers
        };
        qwp_ws
            .request_durable_ack
            .set_specified("request_durable_ack", tiers)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn drain_orphans_redacted(mut self, value: &str, redact: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"drain_orphans\" setting is only supported for QWP/WebSocket."
            ));
        };
        if value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("false") {
            qwp_ws.drain_orphans.set_specified("drain_orphans", false)?;
            return Ok(self);
        }
        if value.eq_ignore_ascii_case("on") || value.eq_ignore_ascii_case("true") {
            qwp_ws.drain_orphans.set_specified("drain_orphans", true)?;
            return Ok(self);
        }

        if redact {
            return Err(error::fmt!(
                ConfigError,
                "invalid drain_orphans [allowed-values=[on, off, true, false]]"
            ));
        }
        Err(error::fmt!(
            ConfigError,
            "invalid drain_orphans [value={value}, allowed-values=[on, off, true, false]]"
        ))
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn durable_ack_keepalive_interval_millis_redacted(
        mut self,
        value: &str,
        is_discovery: bool,
    ) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"durable_ack_keepalive_interval_millis\" setting is only supported for QWP/WebSocket."
            ));
        };
        let interval = if is_discovery {
            crate::discovery::config::parse_discovery_positive_duration_ms(
                "durable_ack_keepalive_interval_millis",
                value,
                None,
            )?
        } else {
            let millis: i64 =
                parse_conf_value_redacted("durable_ack_keepalive_interval_millis", value, false)?;
            if millis <= 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(millis as u64)
            }
        };
        qwp_ws
            .durable_ack_keepalive_interval
            .set_specified("durable_ack_keepalive_interval_millis", interval)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn max_background_drainers_redacted(mut self, value: &str, redact: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"max_background_drainers\" setting is only supported for QWP/WebSocket."
            ));
        };
        let value: i32 = parse_conf_value_redacted("max_background_drainers", value, redact)?;
        if value < 0 {
            return Err(error::fmt!(
                ConfigError,
                "max_background_drainers must be >= 0: {value}"
            ));
        }
        qwp_ws
            .max_background_drainers
            .set_specified("max_background_drainers", value as usize)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-ws")]
    fn error_inbox_capacity_redacted(mut self, value: &str, redact: bool) -> Result<Self> {
        let Some(qwp_ws) = &mut self.qwp_ws else {
            return Err(error::fmt!(
                ConfigError,
                "The \"error_inbox_capacity\" setting is only supported for QWP/WebSocket."
            ));
        };
        let value: usize = parse_conf_value_redacted("error_inbox_capacity", value, redact)?;
        if value < conf::QWP_WS_MIN_ERROR_INBOX_CAPACITY {
            return Err(error::fmt!(
                ConfigError,
                "error_inbox_capacity must be >= {}: {value}",
                conf::QWP_WS_MIN_ERROR_INBOX_CAPACITY
            ));
        }
        qwp_ws
            .error_inbox_capacity
            .set_specified("error_inbox_capacity", value)?;
        Ok(self)
    }

    /// Configure how long to wait for messages from the QuestDB server during
    /// the TLS handshake and authentication process. For QWP/WebSocket this
    /// bounds only the HTTP upgrade response read. The default is 15 seconds.
    pub fn auth_timeout(mut self, value: Duration) -> Result<Self> {
        #[cfg(feature = "_sender-qwp-udp")]
        self.reject_if_qwp_udp("auth_timeout")?;
        #[cfg(feature = "_sender-qwp-ws")]
        if let Some(qwp_ws) = &mut self.qwp_ws {
            if value.is_zero() {
                return Err(error::fmt!(
                    ConfigError,
                    "\"auth_timeout\" must be greater than 0."
                ));
            }
            qwp_ws.auth_timeout.set_specified("auth_timeout", value)?;
            return Ok(self);
        }
        self.auth_timeout.set_specified("auth_timeout", value)?;
        Ok(self)
    }

    #[cfg(feature = "_sender-qwp-udp")]
    fn reject_if_qwp_udp(&self, setting: &str) -> Result<()> {
        if self.protocol.is_qwp_udp() {
            return Err(error::fmt!(
                ConfigError,
                "The \"{setting}\" setting is not supported for QWP/UDP."
            ));
        }
        Ok(())
    }

    /// Ensure that TLS is enabled for the protocol.
    pub fn ensure_tls_enabled(&self, property: &str) -> Result<()> {
        if !self.protocol.tls_enabled() {
            return Err(error::fmt!(
                ConfigError,
                "Cannot set {property:?}: TLS is not supported for protocol {}",
                self.protocol
            ));
        }
        Ok(())
    }

    /// Set to `false` to disable TLS certificate verification.
    /// This should only be used for debugging purposes as it reduces security.
    ///
    /// For testing, consider specifying a path to a `.pem` file instead via
    /// the [`tls_roots`](SenderBuilder::tls_roots) method.
    ///
    /// Passing `false` on a `wss::discovery=...` builder always returns a
    /// [`ConfigError`](crate::ErrorCode::ConfigError) because TLS certificate
    /// verification is mandatory in discovery mode.
    #[cfg(feature = "insecure-skip-verify")]
    pub fn tls_verify(mut self, verify: bool) -> Result<Self> {
        self.ensure_tls_enabled("tls_verify")?;
        if self.is_discovery() && !verify {
            return Err(error::fmt!(
                ConfigError,
                "'tls_verify=unsafe_off' is forbidden in discovery mode; TLS certificate verification is mandatory"
            ));
        }
        self.tls_verify.set_specified("tls_verify", verify)?;
        Ok(self)
    }

    /// Specify where to find the root certificate used to validate the
    /// server's TLS certificate.
    pub fn tls_ca(mut self, ca: CertificateAuthority) -> Result<Self> {
        self.ensure_tls_enabled("tls_ca")?;
        self.tls_ca.set_specified("tls_ca", ca)?;
        Ok(self)
    }

    /// Set the path to a custom root certificate `.pem` file.
    /// This is used to validate the server's certificate during the TLS handshake.
    ///
    /// On QWP/WebSocket (`ws::` / `wss::`) the same path key
    /// also accepts a JKS or PKCS#12 keystore — see
    /// [`tls_roots_password`](SenderBuilder::tls_roots_password) for
    /// the unlock password.
    ///
    /// See notes on how to test with [self-signed
    /// certificates](https://github.com/questdb/c-questdb-client/tree/main/tls_certs).
    pub fn tls_roots<P: Into<PathBuf>>(self, path: P) -> Result<Self> {
        let mut builder = self.tls_ca(CertificateAuthority::PemFile)?;
        let path = path.into();
        #[cfg(feature = "_sender-qwp-ws")]
        if builder.is_discovery() {
            // In discovery mode, bypass blocking File::open here and defer bounded
            // regular-file reads (<= 8 MiB) to TlsRootsReloader.
            crate::discovery::config::validate_tls_path_redacted(&path, "tls_roots")?;
            builder.tls_roots.set_specified("tls_roots", Some(path))?;
            return Ok(builder);
        }
        // Attempt to read the file here to catch any issues early.
        let _file = std::fs::File::open(&path).map_err(|io_err| {
            error::fmt!(
                ConfigError,
                "Could not open root certificate file from path {:?}: {}",
                path,
                io_err
            )
        })?;
        builder.tls_roots.set_specified("tls_roots", Some(path))?;
        Ok(builder)
    }

    /// Set the password unlocking the JKS / PKCS#12 keystore named by
    /// [`tls_roots`](SenderBuilder::tls_roots). QWP/WebSocket only —
    /// other transports keep PEM as the sole `tls_roots` format.
    ///
    /// With this set, the `tls_roots` file is read as a Java
    /// KeyStore (auto-detected: JKS magic `0xFEEDFEED`, or PKCS#12
    /// ASN.1 SEQUENCE) and trusted-certificate entries become the
    /// rustls root store. Mirrors the Java reference client's
    /// `tls_roots_password` connect-string key.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn tls_roots_password<S: Into<String>>(mut self, password: S) -> Result<Self> {
        if !self.protocol.is_qwp_ws() {
            return Err(error::fmt!(
                ConfigError,
                "\"tls_roots_password\" is only supported for QWP/WebSocket \
                 (ws / wss). ILP/TCP and ILP/HTTP transports read \
                 unencrypted PEM via rustls."
            ));
        }
        self.ensure_tls_enabled("tls_roots_password")?;
        self.tls_roots_password.set_specified(
            "tls_roots_password",
            conf::ZeroizedOptionString::some(password.into()),
        )?;
        Ok(self)
    }

    /// Pin the expected QuestDB managed database UUID (`36`-character lowercase
    /// hyphenated UUID, rejecting QuestDB's `LONG_NULL` sentinel) for
    /// coordinator discovery mode (`wss::discovery=...`).
    ///
    /// Joins the immutable cluster pin set alongside `discovery_authority` and
    /// `discovery_cluster` for both standalone row/store-and-forward senders
    /// and standalone direct column senders. Any non-null mismatch fails closed
    /// with a Raft-fork `ProtocolError`, while pre-bind `NoActive` responses
    /// remain retryable. Setting this pin outside discovery mode fails with
    /// `ConfigError`.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn managed_database_id(mut self, value: impl AsRef<str>) -> Result<Self> {
        let Some(ref mut discovery) = self.discovery else {
            return Err(error::fmt!(
                ConfigError,
                "\"managed_database_id\" is only supported in coordinator discovery mode ('wss::discovery=...')."
            ));
        };
        let value = value.as_ref();
        crate::discovery::types::validate_database_id(value).map_err(|_| {
            error::fmt!(
                ConfigError,
                "\"managed_database_id\" must be a valid non-null 36-character lowercase UUID."
            )
        })?;
        match discovery.scope_pins.managed_database_id.as_deref() {
            Some(existing) if existing != value => {
                return Err(error::fmt!(
                    ConfigError,
                    "\"managed_database_id\" is already specified."
                ));
            }
            Some(_) => {}
            None => discovery.scope_pins.managed_database_id = Some(value.to_owned()),
        }
        Ok(self)
    }

    /// Pin the expected QuestDB managed storage namespace
    /// (`sha256:<64 lowercase hex>`, rejecting the unbound all-zero sentinel)
    /// for coordinator discovery mode (`wss::discovery=...`).
    ///
    /// Joins the immutable cluster pin set alongside `discovery_authority` and
    /// `discovery_cluster` for both standalone row/store-and-forward senders
    /// and standalone direct column senders. Any non-null mismatch fails closed
    /// with a Raft-fork `ProtocolError`, while pre-bind `NoActive` responses
    /// remain retryable. Setting this pin outside discovery mode fails with
    /// `ConfigError`.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn managed_storage_namespace(mut self, value: impl AsRef<str>) -> Result<Self> {
        let Some(ref mut discovery) = self.discovery else {
            return Err(error::fmt!(
                ConfigError,
                "\"managed_storage_namespace\" is only supported in coordinator discovery mode ('wss::discovery=...')."
            ));
        };
        let value = value.as_ref();
        crate::discovery::types::validate_storage_namespace(value).map_err(|_| {
            error::fmt!(
                ConfigError,
                "\"managed_storage_namespace\" must match 'sha256:<64 lowercase hex>' and not be all zeros."
            )
        })?;
        match discovery.scope_pins.managed_storage_namespace.as_deref() {
            Some(existing) if existing != value => {
                return Err(error::fmt!(
                    ConfigError,
                    "\"managed_storage_namespace\" is already specified."
                ));
            }
            Some(_) => {}
            None => discovery.scope_pins.managed_storage_namespace = Some(value.to_owned()),
        }
        Ok(self)
    }

    /// The initial buffered size that the client will pre-allocate for new
    /// [`Buffer`] instances returned by [`Sender::new_buffer`].
    /// The default is 64 KiB.
    ///
    /// For ILP / HTTP this pre-allocates the underlying byte vector to this
    /// size; the buffer then grows up to [`Self::max_buf_size`].
    /// For QWP/WebSocket the value is accepted and cross-validated against
    /// `max_buf_size`, but no flat byte buffer exists to pre-allocate
    /// — the columnar buffer allocates per-table on first row.
    /// For QWP/UDP the value is accepted but has no effect: datagrams are
    /// bounded by `max_datagram_size`.
    pub fn init_buf_size(mut self, value: usize) -> Result<Self> {
        let min = 1024;
        if value < min {
            return Err(error::fmt!(
                ConfigError,
                "\"init_buf_size\" must be at least {min} bytes."
            ));
        }
        self.init_buf_size.set_specified("init_buf_size", value)?;
        Ok(self)
    }

    /// The maximum buffered size that the client will flush to the server.
    /// The default is 100 MiB.
    ///
    /// For ILP this applies to the exact pending byte length. For QWP/UDP this
    /// applies to the buffer size hint exposed by [`Buffer::len`]. For
    /// QWP/WebSocket this applies to the encoded replay message size: a buffer
    /// whose message fits one frame is never refused for its size. A buffer
    /// that needs several frames, which a sender whose server advertised its
    /// frame limit sends, is held against it by the size hint exposed by
    /// [`Buffer::len`], which counts more than the frames take for symbols.
    pub fn max_buf_size(mut self, value: usize) -> Result<Self> {
        let min = 1024;
        if value < min {
            return Err(error::fmt!(
                ConfigError,
                "max_buf_size\" must be at least {min} bytes."
            ));
        }
        self.max_buf_size.set_specified("max_buf_size", value)?;
        Ok(self)
    }

    /// The maximum length of a table or column name in bytes.
    /// Matches the `cairo.max.file.name.length` setting in the server.
    /// The default is 127 bytes.
    /// If running over HTTP and protocol version 2 is auto-negotiated, this
    /// value is picked up from the server.
    pub fn max_name_len(mut self, value: usize) -> Result<Self> {
        if value < 16 {
            return Err(error::fmt!(
                ConfigError,
                "max_name_len must be at least 16 bytes."
            ));
        }
        self.max_name_len.set_specified("max_name_len", value)?;
        Ok(self)
    }

    // Only consumed by the QWP/WebSocket-gated pool builder in `db.rs`.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub(crate) fn configured_max_name_len(&self) -> usize {
        *self.max_name_len
    }

    #[cfg(feature = "sync-sender-http")]
    /// Set the cumulative duration spent in retries.
    /// The value is in milliseconds, and the default is 10 seconds.
    pub fn retry_timeout(mut self, value: Duration) -> Result<Self> {
        if let Some(http) = &mut self.http {
            http.retry_timeout.set_specified("retry_timeout", value)?;
        } else {
            return Err(error::fmt!(
                ConfigError,
                "retry_timeout is supported only in ILP over HTTP."
            ));
        }
        Ok(self)
    }

    #[cfg(feature = "sync-sender-http")]
    /// Cap on per-attempt backoff in the HTTP retry loop.
    ///
    /// The retry loop starts at 10 ms, doubles each attempt with ±5 ms
    /// jitter, and is bounded by this value (default: 1 second; minimum
    /// 10 ms — a cap below the initial interval is incoherent). Total
    /// retry budget is independently capped by
    /// [`SenderBuilder::retry_timeout`]; this knob shapes how aggressively
    /// the loop hits the server while waiting out a transient failure.
    ///
    /// Mirrors Java's `LineSenderBuilder.maxBackoffMillis(int)`.
    pub fn retry_max_backoff(mut self, value: Duration) -> Result<Self> {
        if value < Duration::from_millis(10) {
            return Err(error::fmt!(
                ConfigError,
                "\"retry_max_backoff_millis\" must be at least 10."
            ));
        }
        if let Some(http) = &mut self.http {
            http.retry_max_backoff
                .set_specified("retry_max_backoff_millis", value)?;
        } else {
            return Err(error::fmt!(
                ConfigError,
                "retry_max_backoff_millis is supported only in ILP over HTTP."
            ));
        }
        Ok(self)
    }

    #[cfg(feature = "sync-sender-http")]
    /// Set the minimum acceptable throughput while sending a buffer to the server.
    /// The sender will divide the payload size by this number to determine for how
    /// long to keep sending the payload before timing out.
    /// The value is in bytes per second, and the default is 100 KiB/s.
    /// The timeout calculated from minimum throughput is adedd to the value of
    /// [`request_timeout`](SenderBuilder::request_timeout) to get the total timeout
    /// value.
    /// A value of 0 disables this feature, so it's similar to setting "infinite"
    /// minimum throughput. The total timeout will then be equal to `request_timeout`.
    pub fn request_min_throughput(mut self, value: u64) -> Result<Self> {
        if let Some(http) = &mut self.http {
            http.request_min_throughput
                .set_specified("request_min_throughput", value)?;
        } else {
            return Err(error::fmt!(
                ConfigError,
                "\"request_min_throughput\" is supported only in ILP over HTTP."
            ));
        }
        Ok(self)
    }

    #[cfg(any(feature = "sync-sender-http", feature = "_sender-qwp-ws"))]
    /// Set the request timeout.
    ///
    /// For ILP over HTTP this is the additional time to wait on top of the
    /// budget calculated from `request_min_throughput` (default: 10 seconds).
    /// For QWP over WebSocket (`ws::` / `wss::`) this sets the per-request
    /// socket and sync timeout (default: 30 seconds).
    pub fn request_timeout(mut self, value: Duration) -> Result<Self> {
        if value.is_zero() {
            return Err(error::fmt!(
                ConfigError,
                "\"request_timeout\" must be greater than 0."
            ));
        }
        #[cfg(feature = "sync-sender-http")]
        if let Some(http) = &mut self.http {
            http.request_timeout
                .set_specified("request_timeout", value)?;
            return Ok(self);
        }
        #[cfg(feature = "_sender-qwp-ws")]
        if let Some(qwp_ws) = &mut self.qwp_ws {
            qwp_ws
                .request_timeout
                .set_specified("request_timeout", value)?;
            return Ok(self);
        }
        Err(error::fmt!(
            ConfigError,
            "\"request_timeout\" is supported only in ILP over HTTP and QWP over WebSocket."
        ))
    }

    #[cfg(feature = "sync-sender-http")]
    /// Internal API, do not use.
    /// This is exposed exclusively for the Python client.
    /// We (QuestDB) use this to help us debug which client is being used if we encounter issues.
    #[doc(hidden)]
    pub fn user_agent(mut self, value: &str) -> Result<Self> {
        let value = validate_value(value)?;
        if let Some(http) = &mut self.http {
            http.user_agent = value.to_string();
        }
        Ok(self)
    }

    fn build_auth(&self) -> Result<Option<conf::AuthParams>> {
        // Report the precise conflict when a token provider is combined with any
        // username/password/token — whichever was set first — before the match
        // below, where a half-specified basic auth (e.g. a username with no
        // password) would otherwise hit an "incomplete parameters" arm and hide
        // the real cause.
        let fixed_credential_set = self.username.is_specified()
            || self.password.is_specified()
            || self.token.is_specified();
        #[cfg(feature = "_sender-http")]
        {
            if self.http_token_provider.is_some() && fixed_credential_set {
                return Err(error::fmt!(
                    ConfigError,
                    "{}",
                    crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
                ));
            }
        }
        // The QWP/WebSocket provider needs the same pre-check. Without it a
        // provider combined with a half-specified basic auth -- a username and
        // no password -- fell through to the match below and reported the
        // missing password, sending the caller to fix the wrong thing:
        // supplying it then produced a different error from the conflict check
        // further downstream.
        #[cfg(feature = "_sender-qwp-ws")]
        {
            if self
                .qwp_ws
                .as_ref()
                .is_some_and(|qwp_ws| qwp_ws.token_provider.is_some())
                && fixed_credential_set
            {
                return Err(error::fmt!(
                    ConfigError,
                    "{}",
                    crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
                ));
            }
        }
        let _ = fixed_credential_set;
        match (
            self.protocol,
            self.username.deref().as_deref(),
            self.password.deref().as_deref(),
            self.token.deref().as_deref(),
            #[cfg(feature = "_sender-tcp")]
            self.token_x.deref().as_deref(),
            #[cfg(not(feature = "_sender-tcp"))]
            None::<&str>,
            #[cfg(feature = "_sender-tcp")]
            self.token_y.deref().as_deref(),
            #[cfg(not(feature = "_sender-tcp"))]
            None::<&str>,
        ) {
            (_, None, None, None, None, None) => Ok(None),

            #[cfg(feature = "_sender-tcp")]
            (protocol, Some(username), None, Some(token), Some(token_x), Some(token_y))
                if protocol.is_tcpx() =>
            {
                Ok(Some(conf::AuthParams::Ecdsa(conf::EcdsaAuthParams {
                    key_id: conf::SecretString::from(username),
                    priv_key: conf::SecretString::from(token),
                    pub_key_x: conf::SecretString::from(token_x),
                    pub_key_y: conf::SecretString::from(token_y),
                })))
            }

            #[cfg(feature = "_sender-tcp")]
            (protocol, Some(_username), Some(_password), None, None, None)
                if protocol.is_tcpx() =>
            {
                Err(error::fmt!(
                    ConfigError,
                    r##"The "basic_auth" setting can only be used with the ILP/HTTP protocol."##,
                ))
            }

            #[cfg(feature = "_sender-tcp")]
            (protocol, None, None, Some(_token), None, None) if protocol.is_tcpx() => {
                Err(error::fmt!(
                    ConfigError,
                    "Token authentication only be used with the ILP/HTTP protocol."
                ))
            }

            #[cfg(feature = "_sender-tcp")]
            (protocol, _username, None, _token, _token_x, _token_y) if protocol.is_tcpx() => {
                Err(error::fmt!(
                    ConfigError,
                    r##"Incomplete ECDSA authentication parameters. Specify either all or none of: "username", "token", "token_x", "token_y"."##,
                ))
            }
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            (protocol, Some(username), Some(password), None, None, None)
                if protocol.accepts_http_auth() =>
            {
                Ok(Some(conf::AuthParams::Basic(conf::BasicAuthParams {
                    username: conf::SecretString::from(username),
                    password: conf::SecretString::from(password),
                })))
            }
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            (protocol, Some(_username), None, None, None, None) if protocol.accepts_http_auth() => {
                Err(error::fmt!(
                    ConfigError,
                    r##"Basic authentication parameter "username" is present, but "password" is missing."##,
                ))
            }
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            (protocol, None, Some(_password), None, None, None) if protocol.accepts_http_auth() => {
                Err(error::fmt!(
                    ConfigError,
                    r##"Basic authentication parameter "password" is present, but "username" is missing."##,
                ))
            }
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            (protocol, None, None, Some(token), None, None) if protocol.accepts_http_auth() => {
                Ok(Some(conf::AuthParams::Token(conf::TokenAuthParams {
                    token: conf::SecretString::from(token),
                })))
            }
            #[cfg(feature = "_sender-http")]
            (protocol, Some(_username), None, Some(_token), Some(_token_x), Some(_token_y))
                if protocol.is_httpx() =>
            {
                Err(error::fmt!(
                    ConfigError,
                    "ECDSA authentication is only available with ILP/TCP and not available with ILP/HTTP."
                ))
            }
            #[cfg(feature = "_sender-http")]
            (protocol, _username, _password, _token, None, None) if protocol.is_httpx() => {
                Err(error::fmt!(
                    ConfigError,
                    r##"Inconsistent HTTP authentication parameters. Specify either "username" and "password", or just "token"."##,
                ))
            }
            _ => Err(error::fmt!(
                ConfigError,
                r##"Incomplete authentication parameters. Check "username", "password", "token", "token_x" and "token_y" parameters are set correctly."##,
            )),
        }
    }

    /// Whether this builder has protocol-appropriate dynamic authentication.
    /// Static authentication is returned separately by [`Self::build_auth`].
    fn has_token_provider_auth(&self) -> bool {
        match self.protocol {
            #[cfg(feature = "_sender-http")]
            Protocol::Http | Protocol::Https => self.http_token_provider.is_some(),
            #[cfg(feature = "_sender-qwp-ws")]
            Protocol::Ws | Protocol::Wss => self
                .qwp_ws
                .as_ref()
                .is_some_and(|qwp_ws| qwp_ws.token_provider.is_some()),
            #[cfg(feature = "_sender-tcp")]
            Protocol::Tcp | Protocol::Tcps => false,
            #[cfg(feature = "_sender-qwp-udp")]
            Protocol::Udp => false,
        }
    }

    #[cfg(feature = "_sync-sender")]
    /// Build the sender.
    ///
    /// In the case of TCP, this synchronously establishes the TCP connection, and
    /// returns once the connection is fully established. If the connection
    /// requires authentication or TLS, these will also be completed before
    /// returning.
    pub fn build(&self) -> Result<Sender> {
        // Fail fast on misconfigured buffer sizes before opening any sockets.
        // Only enforce the init-vs-max relationship when the user explicitly
        // set init_buf_size; a defaulted init_buf_size silently clamps to
        // max_buf_size below.
        if self.init_buf_size.is_specified() && *self.init_buf_size > *self.max_buf_size {
            return Err(error::fmt!(
                ConfigError,
                "init_buf_size ({}) cannot exceed max_buf_size ({})",
                *self.init_buf_size,
                *self.max_buf_size
            ));
        }

        #[cfg(feature = "sync-sender-qwp-ws")]
        let parsed_discovery = self.resolve_discovery_config()?;
        #[cfg(feature = "sync-sender-qwp-ws")]
        let is_discovery = parsed_discovery.is_some();
        #[cfg(not(feature = "sync-sender-qwp-ws"))]
        let is_discovery = false;

        let mut descr = if is_discovery {
            "Sender[discovery,".to_owned()
        } else {
            format!("Sender[host={:?},port={:?},", self.host, self.port)
        };

        if self.protocol.tls_enabled() {
            write!(descr, "tls=enabled,").unwrap();
        } else {
            write!(descr, "tls=disabled,").unwrap();
        }

        #[cfg(feature = "insecure-skip-verify")]
        let tls_verify = *self.tls_verify;

        #[cfg(feature = "_sender-qwp-ws")]
        let tls_roots_password = self.tls_roots_password.deref().as_deref();
        #[cfg(not(feature = "_sender-qwp-ws"))]
        let tls_roots_password: Option<&str> = None;

        #[allow(unused_variables)]
        let tls_settings = if is_discovery {
            None
        } else {
            // Pair validation: the password unlocks the keystore at
            // `tls_roots`. Without `tls_roots`, the password names no
            // file, so the trust source falls back to the default — not
            // what the caller asked for. Java enforces the same pairing.
            if tls_roots_password.is_some() && self.tls_roots.deref().is_none() {
                return Err(error::fmt!(
                    ConfigError,
                    "\"tls_roots_password\" requires \"tls_roots\" \
                     (the password unlocks the keystore at that path)"
                ));
            }

            tls::TlsSettings::build(
                self.protocol.tls_enabled(),
                #[cfg(feature = "insecure-skip-verify")]
                tls_verify,
                *self.tls_ca,
                self.tls_roots.deref().as_deref(),
                tls_roots_password,
            )?
        };

        let auth = self.build_auth()?;
        // Spec §9: without TLS, an application-supplied provider's every
        // token crosses the network in cleartext.
        #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
        if self.has_token_provider_auth() && !self.protocol.tls_enabled() {
            crate::token_provider::warn_once_if_cleartext(self.protocol.schema());
        }

        let handler = match self.protocol {
            #[cfg(feature = "sync-sender-tcp")]
            Protocol::Tcp | Protocol::Tcps => connect_tcp(
                self.host.as_str(),
                self.port.as_str(),
                self.net_interface.deref().as_deref(),
                *self.auth_timeout,
                tls_settings,
                &auth,
            )?,
            #[cfg(feature = "sync-sender-http")]
            Protocol::Http | Protocol::Https => {
                use ureq::unversioned::transport::Connector;
                use ureq::unversioned::transport::TcpConnector;
                if self.net_interface.is_some() {
                    // See: https://github.com/algesten/ureq/issues/692
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "net_interface is not supported for ILP over HTTP."
                    ));
                }

                let http_config = self.http.as_ref().unwrap();
                let user_agent = http_config.user_agent.as_str();
                let connector = TcpConnector::default();

                let agent_builder = ureq::Agent::config_builder()
                    .user_agent(user_agent)
                    .no_delay(true);

                let tls_config = match tls_settings {
                    Some(tls_settings) => Some(tls::configure_tls(tls_settings)?),
                    None => None,
                };

                let connector = connector.chain(TlsConnector::new(tls_config));

                if self.http_token_provider.is_some() && auth.is_some() {
                    return Err(fmt!(
                        ConfigError,
                        "{}",
                        crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
                    ));
                }
                let auth = match auth {
                    Some(conf::AuthParams::Basic(ref auth)) => {
                        HttpAuth::Static(auth.to_header_string())
                    }
                    Some(conf::AuthParams::Token(ref auth)) => {
                        HttpAuth::Static(auth.to_header_string()?)
                    }

                    #[cfg(feature = "sync-sender-tcp")]
                    Some(conf::AuthParams::Ecdsa(_)) => {
                        return Err(fmt!(
                            AuthError,
                            "ECDSA authentication is not supported for ILP over HTTP. \
                            Please use basic or token authentication instead."
                        ));
                    }
                    None => match self.http_token_provider {
                        Some(ref provider) => HttpAuth::provider(provider.clone()),
                        None => HttpAuth::None,
                    },
                };
                let agent_builder = agent_builder
                    .timeout_connect(Some(*http_config.request_timeout.deref()))
                    .http_status_as_error(false);
                let agent = ureq::Agent::with_parts(
                    agent_builder.build(),
                    connector,
                    ureq::unversioned::resolver::DefaultResolver::default(),
                );
                let proto = self.protocol.schema();
                let url = format!(
                    "{}://{}:{}/write",
                    proto,
                    self.host.deref(),
                    self.port.deref()
                );
                SyncProtocolHandler::SyncHttp(SyncHttpHandlerState {
                    agent,
                    url,
                    auth,
                    config: self.http.as_ref().unwrap().clone(),
                })
            }
            #[cfg(feature = "sync-sender-qwp-udp")]
            Protocol::Udp => {
                let Some(qwp_udp) = self.qwp_udp.as_ref() else {
                    return Err(error::fmt!(
                        ConfigError,
                        "QWP/UDP configuration is missing."
                    ));
                };
                connect_qwp_udp(
                    self.host.as_str(),
                    self.port.as_str(),
                    self.net_interface.deref().as_deref(),
                    qwp_udp,
                )?
            }
            #[cfg(feature = "sync-sender-qwp-ws")]
            Protocol::Ws | Protocol::Wss => {
                if self.net_interface.is_some() {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "net_interface is not supported for QWP over WebSocket."
                    ));
                }
                let Some(qwp_ws) = self.qwp_ws.as_ref() else {
                    return Err(error::fmt!(
                        ConfigError,
                        "QWP/WebSocket configuration is missing."
                    ));
                };
                // Resolve reconnect-implies-initial-retry only for this
                // standalone build. The builder retains the user's explicit
                // choice (or lack of one), so pool connector builds never see
                // this effective mode.
                let actual_initial_connect_retry = qwp_ws.resolve_initial_connect_retry();
                let mut qwp_ws = qwp_ws.clone();
                qwp_ws.initial_connect_retry =
                    ConfigSetting::Specified(actual_initial_connect_retry);
                let qwp_ws = &qwp_ws;
                reject_unsupported_qwp_ws_sf_config(qwp_ws)?;
                reject_qwp_ws_token_provider_auth_conflict(qwp_ws, &auth)?;
                let basic_auth = qwp_ws_auth_header(&auth)?;
                if let Some(parsed) = parsed_discovery {
                    let qwp_ws = qwp_ws.normalized_for_discovery()?;
                    let tls_roots_password = self
                        .tls_roots_password
                        .deref()
                        .as_deref()
                        .map(|pw| zeroize::Zeroizing::new(pw.to_owned()));
                    let inputs = build_standalone_managed_inputs(parsed, tls_roots_password)?;
                    sender::qwp_ws::connect_managed_qwp_ws(inputs, &qwp_ws, basic_auth)?
                } else if *qwp_ws.progress == QwpWsProgress::Manual {
                    if *qwp_ws.initial_connect_retry == conf::QwpWsInitialConnectMode::Async {
                        return Err(error::fmt!(
                            ConfigError,
                            "initial_connect_retry=async requires QWP/WebSocket background progress; use qwp_ws_progress=background or initial_connect_retry=sync"
                        ));
                    }
                    SyncProtocolHandler::ManualQwpWs(Box::new(open_manual_qwp_ws(
                        self.host.as_str(),
                        self.port.as_str(),
                        matches!(self.protocol, Protocol::Wss),
                        tls_settings,
                        qwp_ws,
                        basic_auth,
                    )?))
                } else {
                    connect_qwp_ws(
                        self.host.as_str(),
                        self.port.as_str(),
                        matches!(self.protocol, Protocol::Wss),
                        tls_settings,
                        qwp_ws,
                        basic_auth,
                    )?
                }
            }
        };

        #[allow(unused_mut)]
        let mut max_name_len = *self.max_name_len;

        let protocol_version = match self.protocol_version.deref() {
            Some(v) => *v,
            None => match self.protocol {
                #[cfg(feature = "sync-sender-tcp")]
                Protocol::Tcp | Protocol::Tcps => ProtocolVersion::V1,
                #[cfg(feature = "sync-sender-http")]
                Protocol::Http | Protocol::Https => {
                    #[allow(irrefutable_let_patterns)]
                    if let SyncProtocolHandler::SyncHttp(http_state) = &handler {
                        let settings_url = &format!(
                            "{}://{}:{}/settings",
                            self.protocol.schema(),
                            self.host.deref(),
                            self.port.deref()
                        );
                        let (protocol_versions, server_max_name_len) =
                            read_server_settings(http_state, settings_url, max_name_len)?;
                        max_name_len = server_max_name_len;
                        SUPPORTED_PROTOCOL_VERSIONS
                            .iter()
                            .find(|version| protocol_versions.contains(version))
                            .copied()
                            .ok_or_else(|| {
                                fmt!(
                                    ProtocolVersionError,
                                    "Server does not support any of the client protocol versions: {:?}",
                                    SUPPORTED_PROTOCOL_VERSIONS
                                )
                            })?
                    } else {
                        unreachable!("HTTP handler should be used for HTTP protocol");
                    }
                }
                #[cfg(feature = "sync-sender-qwp-udp")]
                Protocol::Udp => ProtocolVersion::V1,
                #[cfg(feature = "sync-sender-qwp-ws")]
                Protocol::Ws | Protocol::Wss => ProtocolVersion::V1,
            },
        };

        if auth.is_some() || self.has_token_provider_auth() {
            descr.push_str("auth=on]");
        } else {
            descr.push_str("auth=off]");
        }

        // Defaulted init_buf_size clamps to max_buf_size when the cap is
        // smaller. The explicit-init-too-big check fires at the top of
        // build(); reaching here means init_buf_size is in range.
        let effective_init_buf_size = (*self.init_buf_size).min(*self.max_buf_size);

        let sender = Sender::new(
            descr,
            handler,
            effective_init_buf_size,
            *self.max_buf_size,
            self.protocol,
            protocol_version,
            max_name_len,
            #[cfg(feature = "_sender-qwp-ws")]
            self.qwp_ws_error_handler.clone(),
            #[cfg(feature = "_sender-qwp-ws")]
            self.qwp_ws
                .as_ref()
                .and_then(|qwp_ws| qwp_ws.conn_events.clone()),
        );

        Ok(sender)
    }

    /// Resolve the QWP/WebSocket connect ingredients used by
    /// [`Self::build_qwp_ws_connector`]: validate the protocol / buffer / TLS
    /// settings, build the TLS config and auth header, and clone the
    /// SF-vetted `QwpWsConfig`.
    #[cfg(feature = "sync-sender-qwp-ws")]
    #[allow(clippy::type_complexity)]
    fn resolve_qwp_ws_ingredients(
        &self,
    ) -> Result<(
        bool,
        Option<tls::TlsSettings>,
        conf::QwpWsConfig,
        Option<zeroize::Zeroizing<String>>,
    )> {
        if self.init_buf_size.is_specified() && *self.init_buf_size > *self.max_buf_size {
            return Err(error::fmt!(
                ConfigError,
                "init_buf_size ({}) cannot exceed max_buf_size ({})",
                *self.init_buf_size,
                *self.max_buf_size
            ));
        }

        if !matches!(self.protocol, Protocol::Ws | Protocol::Wss) {
            return Err(error::fmt!(
                ConfigError,
                "Column-sender requires a QWP/WebSocket connect string \
                 (got protocol {:?})",
                self.protocol
            ));
        }
        if self.net_interface.is_some() {
            return Err(error::fmt!(
                InvalidApiCall,
                "net_interface is not supported for QWP over WebSocket."
            ));
        }
        let Some(qwp_ws) = self.qwp_ws.as_ref() else {
            return Err(error::fmt!(
                ConfigError,
                "QWP/WebSocket configuration is missing."
            ));
        };

        #[cfg(feature = "insecure-skip-verify")]
        let tls_verify = *self.tls_verify;
        let tls_roots_password = self.tls_roots_password.deref().as_deref();

        let (tls_settings, qwp_ws) = if self.resolve_discovery_config()?.is_some() {
            // Re-enforce all discovery TLS/split-CA and write invariants without
            // blocking File::open or TlsSettings::build; data-plane CA loading
            // is delegated to TlsRootsReloader.
            (None, qwp_ws.normalized_for_discovery()?)
        } else {
            if tls_roots_password.is_some() && self.tls_roots.deref().is_none() {
                return Err(error::fmt!(
                    ConfigError,
                    "\"tls_roots_password\" requires \"tls_roots\" \
                     (the password unlocks the keystore at that path)"
                ));
            }

            let settings = tls::TlsSettings::build(
                self.protocol.tls_enabled(),
                #[cfg(feature = "insecure-skip-verify")]
                tls_verify,
                *self.tls_ca,
                self.tls_roots.deref().as_deref(),
                tls_roots_password,
            )?;
            (settings, qwp_ws.clone())
        };

        let auth = self.build_auth()?;
        reject_qwp_ws_token_provider_auth_conflict(&qwp_ws, &auth)?;
        let auth_header = qwp_ws_auth_header(&auth)?;
        if qwp_ws.token_provider.is_some() && !self.protocol.tls_enabled() {
            crate::token_provider::warn_once_if_cleartext(self.protocol.schema());
        }
        reject_unsupported_qwp_ws_sf_config(&qwp_ws)?;
        if *qwp_ws.progress == QwpWsProgress::Manual
            && *qwp_ws.initial_connect_retry == conf::QwpWsInitialConnectMode::Async
        {
            return Err(error::fmt!(
                ConfigError,
                "initial_connect_retry=async requires QWP/WebSocket background progress; use qwp_ws_progress=background or initial_connect_retry=sync"
            ));
        }

        let use_tls = matches!(self.protocol, Protocol::Wss);
        Ok((use_tls, tls_settings, qwp_ws, auth_header))
    }

    /// Force the pool connector's baked-in initial connect mode to background.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub(crate) fn force_async_initial_connect(&mut self) {
        if let Some(qwp_ws) = self.qwp_ws.as_mut() {
            qwp_ws.force_async_initial_connect();
        }
    }

    /// Build a reusable [`QwpWsConnector`] capturing the full configured
    /// endpoint list — the pooled QWP ingress path's entry point into the
    /// network. The pool drives it through a shared health tracker so each
    /// connect rotates across endpoints, skips unhealthy ones, and follows
    /// the writable primary on a role reject; the resulting `WsStream` does
    /// its own synchronous frame I/O and does not use the standalone
    /// [`Sender`]'s replay encoder or transaction ownership.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub(crate) fn build_qwp_ws_connector(&self) -> Result<QwpWsConnector> {
        let (use_tls, tls_settings, qwp_ws, auth_header) = self.resolve_qwp_ws_ingredients()?;
        let discovery_config = self.resolve_discovery_config()?;
        let is_discovery = discovery_config.is_some();
        let tls_roots_password = if is_discovery {
            self.tls_roots_password
                .deref()
                .as_deref()
                .map(|pw| zeroize::Zeroizing::new(pw.to_owned()))
        } else {
            None
        };
        let endpoints = if is_discovery {
            std::sync::Arc::from([])
        } else {
            sender::qwp_ws::qwp_ws_configured_endpoints(
                self.host.as_str(),
                self.port.as_str(),
                &qwp_ws,
            )
        };
        Ok(QwpWsConnector {
            host: self.host.to_string(),
            port: self.port.to_string(),
            endpoints,
            is_discovery,
            discovery_config,
            tls_roots_password,
            use_tls,
            tls_settings,
            qwp_ws,
            auth_header,
            max_buf_size: *self.max_buf_size,
        })
    }

    #[cfg(any(feature = "_sender-tcp", feature = "_sender-qwp-udp"))]
    fn ensure_supports_bind_interface(&self, param_name: &str) -> Result<()> {
        #[cfg(feature = "_sender-tcp")]
        if self.protocol.is_tcpx() {
            return Ok(());
        }

        #[cfg(feature = "_sender-qwp-udp")]
        if self.protocol.is_qwp_udp() {
            return Ok(());
        }

        #[cfg(feature = "_sender-qwp-udp")]
        let supported = "TCP or QWP/UDP";
        #[cfg(not(feature = "_sender-qwp-udp"))]
        let supported = "TCP";

        Err(fmt!(
            ConfigError,
            "The {param_name:?} setting can only be used with the {supported} protocol."
        ))
    }
}

/// When parsing from config, we exclude certain characters.
/// Here we repeat the same validation logic for consistency.
#[cfg(feature = "_sync-sender")]
fn validate_value<T: AsRef<str>>(value: T) -> Result<T> {
    let str_ref = value.as_ref();
    for (p, c) in str_ref.chars().enumerate() {
        if matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}') {
            return Err(error::fmt!(
                ConfigError,
                "Invalid character {c:?} at position {p}"
            ));
        }
    }
    Ok(value)
}

#[cfg(feature = "_sync-sender")]
fn parse_conf_value<T>(param_name: &str, str_value: &str) -> Result<T>
where
    T: FromStr,
    T::Err: std::fmt::Debug,
{
    str_value.parse().map_err(|e| {
        fmt!(
            ConfigError,
            "Could not parse {param_name:?} to number: {e:?}"
        )
    })
}

#[cfg(feature = "_sync-sender")]
fn parse_conf_value_redacted<T>(param_name: &str, str_value: &str, redact: bool) -> Result<T>
where
    T: FromStr,
    T::Err: std::fmt::Debug,
{
    if redact {
        str_value.parse().map_err(|_| {
            fmt!(
                ConfigError,
                "Could not parse {param_name:?} as a valid number"
            )
        })
    } else {
        parse_conf_value(param_name, str_value)
    }
}

/// `true` when the ingress parser recognizes `str_value` as an
/// `initial_connect_retry` mode that blocks or fails fast at startup.
/// The pool's `lazy_connect` conflict check derives from the parser so the
/// two cannot drift when a mode is added.
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) fn initial_connect_retry_value_is_blocking(str_value: &str) -> bool {
    matches!(
        parse_initial_connect_retry_value(str_value),
        Ok(mode) if mode != conf::QwpWsInitialConnectMode::Async
    )
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_initial_connect_retry_value(str_value: &str) -> Result<conf::QwpWsInitialConnectMode> {
    parse_initial_connect_retry_value_redacted(str_value, false)
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_initial_connect_retry_value_redacted(
    str_value: &str,
    redact: bool,
) -> Result<conf::QwpWsInitialConnectMode> {
    if str_value.eq_ignore_ascii_case("on") || str_value.eq_ignore_ascii_case("true") {
        return Ok(conf::QwpWsInitialConnectMode::Sync);
    }
    if str_value.eq_ignore_ascii_case("sync") {
        return Ok(conf::QwpWsInitialConnectMode::Sync);
    }
    if str_value.eq_ignore_ascii_case("off") || str_value.eq_ignore_ascii_case("false") {
        return Ok(conf::QwpWsInitialConnectMode::Off);
    }
    if str_value.eq_ignore_ascii_case("async") {
        return Ok(conf::QwpWsInitialConnectMode::Async);
    }
    if redact {
        return Err(error::fmt!(
            ConfigError,
            "invalid initial_connect_retry [allowed-values=[on, off, true, false, sync, async]]"
        ));
    }
    Err(error::fmt!(
        ConfigError,
        "invalid initial_connect_retry [value={str_value}, allowed-values=[on, off, true, false, sync, async]]"
    ))
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_size_conf_value_redacted(param_name: &str, str_value: &str, redact: bool) -> Result<u64> {
    let invalid_err = || {
        if redact {
            error::fmt!(ConfigError, "invalid {param_name}")
        } else {
            error::fmt!(ConfigError, "invalid {param_name} [value={str_value}]")
        }
    };
    let mut end = str_value.len();
    if end == 0 {
        return Err(invalid_err());
    }

    let bytes = str_value.as_bytes();
    if matches!(bytes[end - 1], b'b' | b'B') {
        end -= 1;
    }

    let multiplier = if end > 0 {
        match bytes[end - 1] {
            b'k' | b'K' => {
                end -= 1;
                1024
            }
            b'm' | b'M' => {
                end -= 1;
                1024 * 1024
            }
            b'g' | b'G' => {
                end -= 1;
                1024 * 1024 * 1024
            }
            b't' | b'T' => {
                end -= 1;
                1024_u64 * 1024 * 1024 * 1024
            }
            _ => 1,
        }
    } else {
        1
    };

    if end == 0 {
        return Err(invalid_err());
    }

    let digits = &str_value[..end];
    let value = digits.parse::<u64>().map_err(|_| invalid_err())?;
    value.checked_mul(multiplier).ok_or_else(|| {
        if redact {
            error::fmt!(ConfigError, "{param_name} overflows u64")
        } else {
            error::fmt!(
                ConfigError,
                "{param_name} overflows u64 [value={str_value}]"
            )
        }
    })
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_sf_durability_value_redacted(str_value: &str, redact: bool) -> Result<conf::SfDurability> {
    if str_value.eq_ignore_ascii_case("memory") {
        return Ok(conf::SfDurability::Memory);
    }
    if str_value.eq_ignore_ascii_case("periodic") {
        return Ok(conf::SfDurability::Periodic);
    }
    if str_value.eq_ignore_ascii_case("flush") {
        return Ok(conf::SfDurability::Flush);
    }
    if str_value.eq_ignore_ascii_case("append") {
        return Ok(conf::SfDurability::Append);
    }
    if redact {
        return Err(error::fmt!(
            ConfigError,
            "invalid sf_durability [allowed-values=[memory, periodic, flush, append]]"
        ));
    }
    Err(error::fmt!(
        ConfigError,
        "invalid sf_durability [value={str_value}, allowed-values=[memory, periodic, flush, append]]"
    ))
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_qwp_ws_progress_value_redacted(str_value: &str, redact: bool) -> Result<QwpWsProgress> {
    if str_value.eq_ignore_ascii_case("background") {
        return Ok(QwpWsProgress::Background);
    }
    if str_value.eq_ignore_ascii_case("manual") {
        return Ok(QwpWsProgress::Manual);
    }
    if redact {
        return Err(error::fmt!(
            ConfigError,
            "invalid qwp_ws_progress [allowed-values=[background, manual]]"
        ));
    }
    Err(error::fmt!(
        ConfigError,
        "invalid qwp_ws_progress [value={str_value}, allowed-values=[background, manual]]"
    ))
}

#[cfg(feature = "_sender-qwp-ws")]
fn reject_unsupported_qwp_ws_sf_config(qwp_ws: &conf::QwpWsConfig) -> Result<()> {
    if matches!(
        *qwp_ws.sf_durability,
        conf::SfDurability::Flush | conf::SfDurability::Append
    ) {
        let durability = qwp_ws.sf_durability.as_conf_value();
        return Err(error::fmt!(
            ConfigError,
            "sf_durability={durability} is not yet supported (use sf_durability=memory or periodic)"
        ));
    }
    if *qwp_ws.sf_durability == conf::SfDurability::Periodic && qwp_ws.sf_dir.is_none() {
        return Err(error::fmt!(
            ConfigError,
            "sf_durability=periodic requires sf_dir"
        ));
    }
    if qwp_ws.sf_sync_interval.is_specified()
        && *qwp_ws.sf_durability != conf::SfDurability::Periodic
    {
        return Err(error::fmt!(
            ConfigError,
            "sf_sync_interval_millis requires sf_durability=periodic"
        ));
    }

    Ok(())
}

#[cfg(feature = "_sender-qwp-ws")]
fn reject_qwp_ws_token_provider_auth_conflict(
    qwp_ws: &conf::QwpWsConfig,
    auth: &Option<conf::AuthParams>,
) -> Result<()> {
    if qwp_ws.token_provider.is_some() && auth.is_some() {
        return Err(fmt!(
            ConfigError,
            "{}",
            crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
        ));
    }
    Ok(())
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn qwp_ws_auth_header(
    auth: &Option<conf::AuthParams>,
) -> Result<Option<zeroize::Zeroizing<String>>> {
    match auth {
        Some(conf::AuthParams::Basic(b)) => Ok(Some(zeroize::Zeroizing::new(b.to_header_string()))),
        Some(conf::AuthParams::Token(t)) => {
            Ok(Some(zeroize::Zeroizing::new(t.to_header_string()?)))
        }
        #[cfg(feature = "_sender-tcp")]
        Some(conf::AuthParams::Ecdsa(_)) => Err(error::fmt!(
            AuthError,
            "ECDSA authentication is not supported for QWP/WebSocket. \
             Use basic or token authentication instead."
        )),
        None => Ok(None),
    }
}

#[cfg(feature = "_sender-tcp")]
fn b64_decode(descr: &'static str, buf: &str) -> Result<Vec<u8>> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(buf).map_err(|b64_err| {
        fmt!(
            AuthError,
            "Misconfigured ILP authentication keys. Could not decode {}: {}. \
            Hint: Check the keys for a possible typo.",
            descr,
            b64_err
        )
    })
}

#[cfg(feature = "_sender-tcp")]
fn parse_public_key(pub_key_x: &str, pub_key_y: &str) -> Result<Vec<u8>> {
    let mut pub_key_x = b64_decode("public key x", pub_key_x)?;
    let mut pub_key_y = b64_decode("public key y", pub_key_y)?;

    // SEC 1 Uncompressed Octet-String-to-Elliptic-Curve-Point Encoding
    let mut encoded = Vec::new();
    encoded.push(4u8); // 0x04 magic byte that identifies this as uncompressed.
    let pub_key_x_ken = pub_key_x.len();
    if pub_key_x_ken > 32 {
        return Err(fmt!(
            AuthError,
            "Misconfigured ILP authentication keys. Public key x is too long. \
            Hint: Check the keys for a possible typo."
        ));
    }
    let pub_key_y_len = pub_key_y.len();
    if pub_key_y_len > 32 {
        return Err(fmt!(
            AuthError,
            "Misconfigured ILP authentication keys. Public key y is too long. \
            Hint: Check the keys for a possible typo."
        ));
    }
    encoded.resize((32 - pub_key_x_ken) + 1, 0u8);
    encoded.append(&mut pub_key_x);
    encoded.resize((32 - pub_key_y_len) + 1 + 32, 0u8);
    encoded.append(&mut pub_key_y);
    Ok(encoded)
}

#[cfg(feature = "_sender-tcp")]
fn parse_key_pair(auth: &conf::EcdsaAuthParams) -> Result<EcdsaKeyPair> {
    let private_key = zeroize::Zeroizing::new(b64_decode(
        "private authentication key",
        auth.priv_key.as_str(),
    )?);
    let public_key = parse_public_key(auth.pub_key_x.as_str(), auth.pub_key_y.as_str())?;

    #[cfg(feature = "aws-lc-crypto")]
    let res = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &private_key[..],
        &public_key[..],
    );

    #[cfg(feature = "ring-crypto")]
    let res = {
        let system_random = SystemRandom::new();
        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &private_key[..],
            &public_key[..],
            &system_random,
        )
    };

    res.map_err(|key_rejected| {
        fmt!(
            AuthError,
            "Misconfigured ILP authentication keys: {}. Hint: Check the keys for a possible typo.",
            key_rejected
        )
    })
}

struct DebugBytes<'a>(pub &'a [u8]);

impl Debug for DebugBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "b\"")?;

        for &byte in self.0 {
            match byte {
                // Printable ASCII characters (except backslash and quote)
                0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E => {
                    write!(f, "{}", byte as char)?;
                }
                // Common escape sequences
                b'\n' => write!(f, "\\n")?,
                b'\r' => write!(f, "\\r")?,
                b'\t' => write!(f, "\\t")?,
                b'\\' => write!(f, "\\\\")?,
                b'"' => write!(f, "\\\"")?,
                b'\0' => write!(f, "\\0")?,
                // Non-printable bytes as hex escapes
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }

        write!(f, "\"")
    }
}

#[cfg(all(test, feature = "_sync-sender"))]
mod tests;

#[cfg(all(test, feature = "sync-sender-qwp-ws"))]
mod discovery_write_tests {
    use super::*;
    use crate::ErrorCode;
    use crate::discovery::{
        Cursor, DiscoveryClient, DiscoveryOutcome, LookupAbortHandle, ObservedScopePins,
        ReasonCode, WatchHandle, WatchListener,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SECRET: &str = "SUPER_SECRET_WRITE_TOKEN_876543";
    const SECRET_PATH: &str = "/nonexistent/secret/write_dir/ca.pem";

    struct StubDiscoveryClient {
        outcome: fn() -> DiscoveryOutcome,
        lookup_calls: AtomicUsize,
        watch_calls: AtomicUsize,
    }

    impl StubDiscoveryClient {
        fn new(outcome: fn() -> DiscoveryOutcome) -> Self {
            Self {
                outcome,
                lookup_calls: AtomicUsize::new(0),
                watch_calls: AtomicUsize::new(0),
            }
        }
    }

    impl DiscoveryClient for StubDiscoveryClient {
        fn lookup_fresh(&self, _timeout: Duration, _abort: &LookupAbortHandle) -> DiscoveryOutcome {
            self.lookup_calls.fetch_add(1, Ordering::SeqCst);
            (self.outcome)()
        }

        fn watch(
            &self,
            _after_cursor: Option<Cursor>,
            _attach_delay: Duration,
            _listener: Arc<dyn WatchListener>,
            _parent_stop: Option<LookupAbortHandle>,
        ) -> Result<WatchHandle> {
            self.watch_calls.fetch_add(1, Ordering::SeqCst);
            Ok(WatchHandle::noop())
        }

        fn pinned_scope(&self) -> ObservedScopePins {
            ObservedScopePins::default()
        }

        fn close(&self) {}
    }

    fn assert_config_err_redacted<T>(res: Result<T>, context: &str) {
        let err = match res {
            Ok(_) => panic!("expected ConfigError for {context}"),
            Err(err) => err,
        };
        assert_eq!(
            err.code(),
            ErrorCode::ConfigError,
            "{context}: {}",
            err.msg()
        );
        assert!(
            !err.msg().contains(SECRET),
            "{context}: error leaked secret: {}",
            err.msg()
        );
        assert!(
            !err.msg().contains(SECRET_PATH),
            "{context}: error leaked path: {}",
            err.msg()
        );
    }

    fn test_ca_pem_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("tls_certs")
            .join("server_rootCA.pem")
    }

    fn unused_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        port
    }

    #[test]
    fn discovery_durable_ack_normalization_and_rejection() {
        // Omitted, "on", and "replicated" all normalize to LegacyReplicated ("true"/"enabled").
        for extra in [
            "",
            "request_durable_ack=on;",
            "request_durable_ack=replicated;",
        ] {
            let conf = format!("wss::discovery=coord1:9093;{extra}");
            let builder = SenderBuilder::from_conf(&conf).expect(&conf);
            let connector = builder.build_qwp_ws_connector().expect(&conf);
            assert_eq!(
                connector.request_durable_ack(),
                conf::DurableAckTiers::LegacyReplicated,
                "{conf}"
            );
            assert_eq!(
                connector.request_durable_ack().request_header_value(),
                Some("true")
            );
            assert_eq!(
                connector.request_durable_ack().confirmation_value(),
                Some("enabled")
            );
        }

        // "off", "local", "local,replicated", "replicated,local", and malformed values fail closed.
        for bad in [
            "request_durable_ack=off;",
            "request_durable_ack=local;",
            "request_durable_ack=local,replicated;",
            "request_durable_ack=replicated,local;",
            &format!("request_durable_ack=offtoken={SECRET};"),
        ] {
            let conf = format!("wss::discovery=coord1:9093;{bad}");
            assert_config_err_redacted(SenderBuilder::from_conf(&conf), &conf);
        }
    }

    #[test]
    fn discovery_keepalive_progress_and_timeout_guards() {
        // Default connect_timeout in discovery mode is 15,000 ms; static mode keeps None.
        let disc_default = SenderBuilder::from_conf("wss::discovery=coord1:9093;").unwrap();
        assert_eq!(
            *disc_default.qwp_ws.as_ref().unwrap().connect_timeout,
            Some(conf::QWP_WS_DISCOVERY_DEFAULT_CONNECT_TIMEOUT)
        );
        let disc_custom =
            SenderBuilder::from_conf("wss::discovery=coord1:9093;connect_timeout=4500;").unwrap();
        assert_eq!(
            *disc_custom.qwp_ws.as_ref().unwrap().connect_timeout,
            Some(Duration::from_millis(4_500))
        );
        let static_default = SenderBuilder::from_conf("ws::addr=localhost:9000;").unwrap();
        assert_eq!(
            *static_default.qwp_ws.as_ref().unwrap().connect_timeout,
            None
        );
        assert_eq!(
            *static_default.qwp_ws.as_ref().unwrap().request_durable_ack,
            conf::DurableAckTiers::Off
        );

        // Zero or invalid keepalive/timeouts and manual progress fail closed without leaking secrets.
        for bad in [
            "durable_ack_keepalive_interval_millis=0;",
            "durable_ack_keepalive_interval_millis=-10;",
            &format!("durable_ack_keepalive_interval_millis=0{SECRET};"),
            "qwp_ws_progress=manual;",
            &format!("qwp_ws_progress=manual{SECRET};"),
            "connect_timeout=0;",
            "auth_timeout=0;",
            "auth_timeout_ms=0;",
            "request_timeout=0;",
        ] {
            let conf = format!("wss::discovery=coord1:9093;{bad}");
            assert_config_err_redacted(SenderBuilder::from_conf(&conf), &conf);
        }

        // Saturating huge keepalive interval does not panic or overflow.
        let huge = SenderBuilder::from_conf(
            "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=999999999999999999999999;",
        )
        .expect("huge keepalive should saturate");
        assert_eq!(
            *huge.qwp_ws.as_ref().unwrap().durable_ack_keepalive_interval,
            Duration::from_millis(u64::MAX)
        );

        // Programmatic Manual progress on discovery builder fails closed; Background succeeds.
        let err = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
            .unwrap()
            .qwp_ws_progress(QwpWsProgress::Manual)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            SenderBuilder::from_conf("wss::discovery=coord1:9093;")
                .unwrap()
                .qwp_ws_progress(QwpWsProgress::Background)
                .is_ok()
        );

        // Programmatic zero auth_timeout and request_timeout fail closed.
        let err = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
            .unwrap()
            .auth_timeout(Duration::ZERO)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
            .unwrap()
            .request_timeout(Duration::ZERO)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // Static mode keeps allowing manual progress and zero keepalive interval.
        let static_manual = SenderBuilder::from_conf(
            "ws::addr=localhost:9000;qwp_ws_progress=manual;durable_ack_keepalive_interval_millis=0;",
        )
        .expect("static manual and zero keepalive stay allowed");
        assert_eq!(
            *static_manual.qwp_ws.as_ref().unwrap().progress,
            QwpWsProgress::Manual
        );
        assert_eq!(
            *static_manual
                .qwp_ws
                .as_ref()
                .unwrap()
                .durable_ack_keepalive_interval,
            Duration::ZERO
        );
    }

    #[test]
    fn discovery_security_invariants_and_roots_password_pairing() {
        // Plaintext scheme, custom path, combined addr, and tls_verify=unsafe_off fail closed.
        for bad in [
            format!("ws::discovery=coord1:9093;token={SECRET};"),
            format!("wss::discovery=coord1:9093;path=/custom;token={SECRET};"),
            format!("wss::discovery=coord1:9093;addr=localhost:9000;token={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_verify=unsafe_off;token={SECRET};"),
            // tls_roots_password without both explicit root paths fails closed.
            format!("wss::discovery=coord1:9093;tls_roots_password={SECRET};"),
            format!(
                "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
            ),
            format!(
                "wss::discovery=coord1:9093;discovery_tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
            ),
        ] {
            assert_config_err_redacted(SenderBuilder::from_conf(&bad), &bad);
        }

        // Programmatic tls_roots_password with only tls_roots (no discovery_tls_roots) fails closed
        // at final build/connect boundaries without leaking secrets or paths.
        let only_dp = SenderBuilder::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};"
        ))
        .unwrap()
        .tls_roots_password(SECRET)
        .unwrap();
        assert_config_err_redacted(only_dp.resolve_discovery_config(), "only_dp resolve");
        assert_config_err_redacted(only_dp.build_qwp_ws_connector(), "only_dp connector");
        assert_config_err_redacted(only_dp.build(), "only_dp build");

        // Pairing tls_roots_password with BOTH explicit tls_roots and discovery_tls_roots succeeds
        // at builder and connector construction, and Debug redacts password/paths.
        let paired = SenderBuilder::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};discovery_tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
        ))
        .expect("paired roots + password");
        let connector = paired
            .build_qwp_ws_connector()
            .expect("paired roots + password connector");
        let dbg = format!("{connector:?}");
        assert!(
            !dbg.contains(SECRET),
            "connector Debug leaked secret: {dbg}"
        );
        assert!(
            !dbg.contains(SECRET_PATH),
            "connector Debug leaked path: {dbg}"
        );

        #[cfg(feature = "insecure-skip-verify")]
        {
            let err = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
                .unwrap()
                .tls_verify(false)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }
    }

    #[test]
    fn standalone_sender_builder_build_lifts_feature_001_guard() {
        // Non-existent tls_roots fails at TlsRootsReloader::new with redacted TlsError,
        // proving Feature 001's ConfigError write guard is lifted.
        let missing_roots = SenderBuilder::from_conf(format!(
            "wss::discovery=127.0.0.1:1;tls_roots={SECRET_PATH};token={SECRET};"
        ))
        .unwrap();
        let err = missing_roots.build().unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError, "{}", err.msg());
        assert!(!err.msg().contains(SECRET_PATH), "{}", err.msg());
        assert!(!err.msg().contains(SECRET), "{}", err.msg());

        // Valid CA file + unreachable coordinator port attempts managed lookup and returns
        // DiscoveryUnavailable within connect_timeout.
        let port = unused_loopback_port();
        let ca = test_ca_pem_path();
        let builder = SenderBuilder::from_conf(format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};connect_timeout=200;",
            ca.display()
        ))
        .unwrap();
        let err = builder.build().unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable, "{}", err.msg());
    }

    #[test]
    fn connector_managed_methods_enforce_mode_and_wire_discovery_client() {
        let ca = test_ca_pem_path();
        let roots = Arc::new(
            crate::discovery::tls::TlsRootsReloader::new(
                Some(ca.clone()),
                None,
                CertificateAuthority::PemFile,
            )
            .expect("test CA roots"),
        );

        // Managed connector methods fail closed on a static connector.
        let static_conn = SenderBuilder::from_conf("ws::addr=127.0.0.1:9000;")
            .unwrap()
            .build_qwp_ws_connector()
            .unwrap();
        let stub_refused = Arc::new(StubDiscoveryClient::new(|| DiscoveryOutcome::Refused {
            error_code: None,
            reason: ReasonCode::IdentityConflict,
            http_status: Some(403),
            detail: "denied".to_owned(),
        }));
        let inputs = sender::qwp_ws::ManagedQwpWsInputs {
            client: Arc::clone(&stub_refused) as Arc<dyn DiscoveryClient>,
            roots: Arc::clone(&roots),
            attach_delay: sender::qwp_ws::QWP_WS_DISCOVERY_WATCH_ATTACH_DELAY,
        };
        let abort = LookupAbortHandle::new();
        assert_eq!(
            static_conn
                .connect_round_managed_standalone(None)
                .err()
                .expect("static standalone managed connect must fail")
                .code(),
            ErrorCode::ConfigError
        );
        assert_eq!(
            static_conn
                .connect_round_managed_pooled(&inputs, None, &abort, None)
                .err()
                .expect("static pooled managed connect must fail")
                .code(),
            ErrorCode::ConfigError
        );
        let conn_events = Arc::new(conn_events::ConnectionEventSource::disabled());
        let rejection_sink = Arc::new(rejection_events::RejectionEventSource::logging_default());
        assert_eq!(
            static_conn
                .connect_sfa_managed_background_with_pool_slot(
                    inputs.clone(),
                    None,
                    &[],
                    &[],
                    Arc::clone(&conn_events),
                    Arc::clone(&rejection_sink),
                    false,
                    Some(&abort),
                    None,
                )
                .err()
                .expect("static sfa managed connect must fail")
                .code(),
            ErrorCode::ConfigError
        );
        assert_eq!(stub_refused.lookup_calls.load(Ordering::SeqCst), 0);

        // Discovery connector wires ManagedQwpWsInputs through both pooled round and pooled SFA paths.
        let disc_conn = SenderBuilder::from_conf(format!(
            "wss::discovery=127.0.0.1:9093;tls_roots={};connect_timeout=500;",
            ca.display()
        ))
        .unwrap()
        .build_qwp_ws_connector()
        .unwrap();
        assert!(disc_conn.is_discovery());
        assert_eq!(disc_conn.endpoint_count(), 0);
        assert_eq!(
            disc_conn.request_durable_ack(),
            conf::DurableAckTiers::LegacyReplicated
        );

        let err = disc_conn
            .connect_round_managed_pooled(&inputs, None, &abort, None)
            .err()
            .expect("refused lookup must fail fast");
        assert_eq!(err.code(), ErrorCode::DiscoveryRefused);
        assert_eq!(stub_refused.lookup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stub_refused.watch_calls.load(Ordering::SeqCst), 1);

        let err = disc_conn
            .connect_sfa_managed_background_with_pool_slot(
                inputs,
                Some("pool-slot-0"),
                &[],
                &[],
                conn_events,
                rejection_sink,
                false,
                Some(&abort),
                None,
            )
            .err()
            .expect("refused lookup must fail fast on sync pooled SFA connect");
        assert_eq!(err.code(), ErrorCode::DiscoveryRefused);
        assert_eq!(stub_refused.lookup_calls.load(Ordering::SeqCst), 2);
    }
}

#[cfg(all(test, feature = "_sync-sender", not(feature = "_discovery")))]
mod non_discovery_conf_tests {
    use super::*;
    use crate::ErrorCode;

    #[test]
    fn non_discovery_sender_builds_reject_discovery_and_zone_policy_strict() {
        let secret = "ULTRA_SECRET_TOKEN_987654";
        #[cfg(feature = "_sender-tcp")]
        let base_scheme = "tcps::addr=localhost:9009;";
        #[cfg(all(not(feature = "_sender-tcp"), feature = "_sender-http"))]
        let base_scheme = "https::addr=localhost:9000;";
        #[cfg(all(
            not(feature = "_sender-tcp"),
            not(feature = "_sender-http"),
            feature = "_sender-qwp-udp"
        ))]
        let base_scheme = "udp::addr=localhost:9009;";

        for suffix in [
            format!("discovery=coord1:9093;token={secret};"),
            format!("DISCOVERY=coord1:9093;token={secret};"),
            format!("discovery_cluster=prod;token={secret};"),
            format!("DISCOVERY_AUTHORITY={secret};"),
            format!("zone=az-1;zone_policy=strict;token={secret};"),
        ] {
            let conf = format!("{base_scheme}{suffix}");
            let err = SenderBuilder::from_conf(&conf)
                .expect_err(&format!("expected ConfigError for {conf:?}"));
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                !err.msg().contains(secret),
                "error leaked secret: {}",
                err.msg()
            );
        }
    }
}
