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

//! Reader configuration.
//!
//! Connect-string format mirrors the ingress sender's:
//!
//! ```text
//! ws::addr=host:port;key=value;key=value;...
//! wss::addr=host:port;...       # static TLS
//! wss::discovery=coord:9093;... # coordinator discovery (TLS required)
//! ```
//!
//! Recognised keys (defaults shown in parentheses):
//!
//! | Key                | Notes                                                    |
//! |--------------------|----------------------------------------------------------|
//! | `addr`             | required in static mode; `host:port` or `host` (mutually exclusive with `discovery`) |
//! | `discovery`        | required in discovery mode (`wss::`); coordinator `host:port` seed(s) |
//! | `discovery_cluster`| optional cluster scope pin for coordinator discovery     |
//! | `discovery_authority`| optional authority UUID pin for coordinator discovery  |
//! | `discovery_tls_roots`| optional CA bundle/truststore for coordinator TLS (`:9093`) |
//! | `discovery_tls_cert`| optional client certificate path for coordinator mTLS   |
//! | `discovery_tls_key`| optional client private key path for coordinator mTLS    |
//! | `discovery_identity`| optional coordinator identity header (`X-QuestDB-Identity`) |
//! | `discovery_stale_after_ms`| coordinator watch staleness threshold in ms (`30000`) |
//! | `path`             | static endpoint path (`/read/v1`); forbidden in discovery mode |
//! | `max_version`      | QWP version to advertise (`1`)                           |
//! | `compression`      | `raw` / `zstd` / `auto` — `zstd`/`auto` require the `sync-reader-zstd` feature (`raw`) |
//! | `compression_level`| `zstd` level advertised in `X-QWP-Accept-Encoding` as `zstd;level=N`; `[1,22]`, default `1` (server clamps to `[1,9]`); ignored when `compression=raw` |
//! | `max_batch_rows`   | sent only when non-zero (`0` = server default)           |
//! | `client_id`        | optional; sent only when set                             |
//! | `target`           | `any`/`primary`/`replica` (default `any`)                |
//! | `zone`             | optional client zone identifier (e.g. `eu-west-1a`)      |
//! | `zone_policy`      | `prefer` (default) or `strict` (`strict` requires `wss::discovery=...` and non-empty `zone`) |
//! | `connect_timeout`  | TCP connect budget in ms in static mode (`0` = OS default); full monotonic connect-walk budget in discovery mode (`15000`, must be `> 0`) |
//! | `auth_timeout_ms`  | per-host WS upgrade response read timeout in ms (`15000`)|
//! | `failover`         | `true`/`false` — mid-query reconnect on transport failure (`true`) |
//! | `failover_max_attempts`        | total Execute attempts, including the initial attempt (`8`, must be `>= 1`); ignored when `failover=off` |
//! | `failover_backoff_initial_ms`  | first post-failure sleep (`50`; `0` disables sleeps); ignored when `failover=off` |
//! | `failover_backoff_max_ms`      | max backoff between attempts (`1000`); ignored when `failover=off` |
//! | `failover_max_duration_ms`     | wall-clock failover budget per `Execute()` in ms (`30000`; `0` = unbounded); ignored when `failover=off` |
//! | `username`         | basic auth                                               |
//! | `password`         | basic auth                                               |
//! | `token`            | OIDC access token or QuestDB REST token — sent as `Bearer <token>` |
//! | `auth`             | verbatim Authorization value                             |
//! | `tls_verify`       | `on`/`unsafe_off` (`on`; `unsafe_off` is forbidden in discovery mode) |
//! | `tls_ca`           | `webpki_roots` / `os_roots` / `webpki_and_os_roots` / `pem_file` (depends on enabled features) |
//! | `tls_roots`        | path to a PEM bundle, JKS keystore, or PKCS#12 keystore (also implies `tls_ca=pem_file`) |
//! | `tls_roots_password` | password unlocking the `tls_roots` keystore (JKS / PKCS#12) |
//!
//! `tls_roots_password` switches the `tls_roots` file format: with
//! no password, the file is read as an (unencrypted) PEM bundle —
//! rustls' native input. With a password set, the file is read as a
//! Java KeyStore — JKS magic `0xFEEDFEED` or PKCS#12 ASN.1
//! SEQUENCE — and trusted-certificate entries are extracted, matching
//! the Java reference client's `tls_roots` / `tls_roots_password`
//! pair.

use std::path::PathBuf;
use std::str::FromStr;

use zeroize::Zeroize;

use crate::discovery::config::{
    RawDiscoveryParams, build_discovery_config, normalize_discovery_zone,
    parse_discovery_positive_duration_ms, parse_tls_ca_value, parse_zone_policy,
    precheck_discovery_conf_str, redact_conf_parse_error, validate_tls_path_redacted,
};
pub use crate::discovery::types::ZonePolicy;
use crate::discovery::{DiscoveryConfig, ScopePins, validate_outbound_http_header};
use crate::egress::auth::AuthMode;
use crate::error::{Result, fmt};
use crate::ingress::CertificateAuthority;

/// Default connect walk timeout in milliseconds for coordinator discovery mode.
pub(crate) const DEFAULT_DISCOVERY_CONNECT_TIMEOUT_MS: u64 = 15_000;

/// Default endpoint path (mirrors the Java client).
pub const DEFAULT_PATH: &str = "/read/v1";

/// Highest QWP version this client can speak.
///
/// QWP runs at a single version, so this is exactly the wire-frame
/// [`PROTOCOL_VERSION`]: the value advertised in the `X-QWP-Max-Version`
/// handshake header must equal the version byte
/// [`FrameHeader::parse`](crate::egress::wire::FrameHeader::parse) accepts,
/// or the handshake would settle on a version that every subsequent frame
/// then fails to parse. Defined in terms of the wire constant so bumping
/// the protocol version moves both together.
///
/// [`PROTOCOL_VERSION`]: crate::egress::wire::PROTOCOL_VERSION
pub const HIGHEST_KNOWN_VERSION: u8 = crate::egress::wire::PROTOCOL_VERSION;

/// Default WS port (matches QuestDB HTTP / ILP-HTTP convention).
/// Default `query_timeout_ms`: `0`, i.e. no client-supplied per-query
/// timeout, so each query runs under the server-wide `query.timeout`.
/// Matches the Java client's `query_timeout_ms` default.
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 0;

const DEFAULT_PLAIN_PORT: &str = "9000";
const DEFAULT_TLS_PORT: &str = "9000";

/// Compression negotiation vocabulary.
///
/// Drives the `X-QWP-Accept-Encoding` header the client sends on the
/// WebSocket upgrade ([`Self::header_token`] returns the wire token).
/// The server picks one codec from the advertised set and echoes its
/// choice back in `X-QWP-Content-Encoding`; subsequent `RESULT_BATCH`
/// frames are tagged with `FLAG_ZSTD` (or not) accordingly.
///
/// All three variants are usable end-to-end when the client is built
/// with the `sync-reader-zstd` feature (which `almost-all-features`
/// turns on by default). Without that feature, `Zstd` / `Auto` still
/// compile but the decoder rejects any `FLAG_ZSTD` batch the server
/// sends back with [`ErrorCode::UnsupportedServer`] — surface the
/// error to the operator rather than silently mis-decoding a
/// compressed payload as raw wire bytes.
///
/// [`ErrorCode::UnsupportedServer`]: crate::ErrorCode::UnsupportedServer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Compression {
    /// Advertise `raw` only — every `RESULT_BATCH` body is
    /// uncompressed wire bytes. Works on every client build (no
    /// `sync-reader-zstd` dependency).
    Raw,
    /// Advertise `zstd` only — the server must send compressed
    /// batches and the client must be built with the
    /// `sync-reader-zstd` feature to decode them.
    Zstd,
    /// Advertise both `zstd,raw` — the server picks. The decoder
    /// handles either path. If the client was built without the
    /// `sync-reader-zstd` feature and the server still selects
    /// `zstd`, the decoder rejects the first `FLAG_ZSTD` batch with
    /// `UnsupportedServer`; the operator's recovery is to enable the
    /// feature or pin `Compression::Raw`.
    Auto,
}

impl Compression {
    /// Wire value for the `X-QWP-Accept-Encoding` header. Wire-egress.md
    /// §3: `zstd` carries an optional `level=N` hint that the server
    /// clamps to `[1, 9]`; `raw` has no parameters. `Auto` advertises
    /// `zstd;level=N,raw` (first match wins, per spec). `level` is
    /// ignored for `Raw`.
    pub fn accept_encoding(self, level: u8) -> String {
        match self {
            Compression::Raw => "raw".to_string(),
            Compression::Zstd => format!("zstd;level={}", level),
            Compression::Auto => format!("zstd;level={},raw", level),
        }
    }

    /// Bare codec token without the `level=` parameter — useful for
    /// diagnostics and the (now-rare) callers that want to log just
    /// "raw" / "zstd" / "zstd,raw". The on-wire value the client
    /// actually advertises is built by [`Self::accept_encoding`].
    pub fn header_token(self) -> &'static str {
        match self {
            Compression::Raw => "raw",
            Compression::Zstd => "zstd",
            Compression::Auto => "zstd,raw",
        }
    }
}

/// Server-routing target hint. Drives both connect-time endpoint walking
/// and mid-query failover endpoint selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Target {
    /// Accept any endpoint, regardless of role. The default.
    Any,
    /// Connect only to endpoints whose `SERVER_INFO.role` is
    /// `PRIMARY`, `PRIMARY_CATCHUP`, or `STANDALONE` (single-node
    /// OSS counts as PRIMARY per the Java reference). Suitable for
    /// followers that must observe a writer's perspective.
    Primary,
    /// Connect only to endpoints whose `SERVER_INFO.role` is
    /// `REPLICA`. Suitable for read-scaling clients that prefer
    /// followers and tolerate replication lag.
    Replica,
}

/// A `host:port` endpoint as parsed from a connect string. Used in
/// the [`ReaderConfig::addrs`] list and surfaced to user code via
/// [`crate::egress::FailoverResetEvent`] and [`crate::egress::Reader::current_addr`].
///
/// Named struct (rather than a `(String, u16)` tuple) so callers can
/// write `ev.failed_addr.host` / `ep.port` instead of the opaque `.0`
/// / `.1` accessors. Cheap to clone (small `String` plus `u16`); the
/// few hot paths that build many of these per failover go through
/// the underlying `Vec<Endpoint>` directly to avoid extra clones.
///
/// `#[non_exhaustive]` so future fields (e.g. a TLS-SNI override or a
/// resolved-`SocketAddr` cache) can be added without breaking
/// downstream struct-literal construction or exhaustive destructuring.
/// Use [`Endpoint::new`] to construct from external code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Endpoint {
    /// Host portion of the endpoint. Stored verbatim from the
    /// connect string — no DNS resolution. For IPv6 literals this
    /// is the bare address (`"::1"`), not the bracketed form;
    /// [`Display`](std::fmt::Display) re-introduces brackets when
    /// the host contains a `:`.
    pub host: String,
    /// TCP port. The connect-string parser defaults this to `9000`
    /// for both `ws://` and `wss://` schemes if the address omits
    /// `:<port>`.
    pub port: u16,
}

impl Endpoint {
    /// Construct an endpoint from any string-like host and a port.
    ///
    /// The host is taken verbatim — no DNS resolution. For IPv6
    /// literals pass the bare address (`"::1"`), not the bracketed form
    /// (`"[::1]"`); [`Display`](std::fmt::Display) re-introduces brackets
    /// when formatting any host that contains `:`. The connect-string
    /// parser strips brackets in the same way, so an `addr=[::1]:9000`
    /// entry stores `host = "::1"`.
    pub fn new<S: Into<String>>(host: S, port: u16) -> Self {
        Endpoint {
            host: host.into(),
            port,
        }
    }
}

/// Format as `host:port`. Hosts that contain a `:` (IPv6 literals)
/// are bracketed — `[::1]:9000` — so the output round-trips
/// unambiguously through the standard authority-component grammar
/// (RFC 3986 §3.2.2). Hostnames, IPv4 literals, and any host without
/// a colon format unbracketed for the common case.
impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

// ---------------------------------------------------------------------------
// Default failover knobs. Match the Java `QwpQueryClient` reference
// (`DEFAULT_FAILOVER_*` constants) so connect strings behave the same
// in either client.
// ---------------------------------------------------------------------------

/// Failover-on by default: a connect string that doesn't say
/// `failover=off` retries transport-class failures across the
/// configured `addr=` list.
pub const DEFAULT_FAILOVER_ENABLED: bool = true;

/// Default cap on the number of `connect_endpoint` attempts per
/// `Execute()`-driven failover round before the cursor surfaces a
/// terminal error. Capped by [`MAX_FAILOVER_MAX_ATTEMPTS`].
pub const DEFAULT_FAILOVER_MAX_ATTEMPTS: u32 = 8;

/// Default initial backoff (milliseconds) before the first
/// failover retry. Per failover.md §3.1 the actual sleep is drawn
/// uniformly from `[0, base)` (full jitter); this value is the
/// `base` for attempt 1. Capped by [`MAX_FAILOVER_BACKOFF_MAX_MS`].
pub const DEFAULT_FAILOVER_BACKOFF_INITIAL_MS: u64 = 50;

/// Default upper bound (milliseconds) on the per-attempt backoff
/// `base` after exponential growth. Beyond this the schedule
/// saturates rather than doubling further. Capped by
/// [`MAX_FAILOVER_BACKOFF_MAX_MS`].
pub const DEFAULT_FAILOVER_BACKOFF_MAX_MS: u64 = 1_000;

/// Hard upper bound on `failover_max_attempts`. Defensive: at the
/// minute-scale this is far past where extending the retry budget
/// stops being useful, and combined with [`MAX_ADDRS`] it bounds the
/// worst-case dial count and wall-clock the failover cycle can
/// consume. With `walk_via_tracker` doing at most
/// `addr_count × 2` picks per outer attempt (the round-attempted
/// walk plus one fall-through reset walk per failover.md §11.9.3),
/// the dial ceiling per `next_batch` is
/// `(MAX_FAILOVER_MAX_ATTEMPTS + 1) × MAX_ADDRS × 2 ≈ 2.1M`. Java
/// doesn't cap explicitly; this cap is well above any realistic
/// config.
pub const MAX_FAILOVER_MAX_ATTEMPTS: u32 = 1024;

/// Hard upper bound on the parsed address-list length. Real connect
/// strings target a single cluster (a handful of endpoints); this
/// cap exists so the host-health tracker's per-host state arrays
/// (state × zone × host classification bits) and the
/// `walk_via_tracker` dial budget per outer failover attempt stay
/// bounded by a constant rather than user input. Combined with
/// [`MAX_FAILOVER_MAX_ATTEMPTS`] it pins the worst-case behaviour of
/// the whole failover cycle — see that constant's docstring for the
/// arithmetic.
pub const MAX_ADDRS: usize = 1024;

/// Hard upper bound on `failover_backoff_max_ms`. Caps a misconfigured
/// connect string from issuing multi-hour `thread::sleep` calls
/// during a failover storm. One hour is far past any operationally
/// useful backoff — beyond this, the user wants application-level
/// circuit breaking, not transport-level retry.
pub const MAX_FAILOVER_BACKOFF_MAX_MS: u64 = 60 * 60 * 1_000;

/// Default per-host upper bound on the **HTTP upgrade response read**
/// during connect, in milliseconds. Failover.md §1.1 default. Catches
/// the "TCP accepts but the server never replies" blackhole that the
/// OS connect timeout misses. Does NOT cover TCP connect or TLS
/// handshake (those use the OS default).
pub const DEFAULT_AUTH_TIMEOUT_MS: u64 = 15_000;

/// Hard upper bound on `auth_timeout_ms`. One hour is far past any
/// realistic upgrade-response wait; beyond it the user is using the
/// knob for something other than its documented purpose.
pub const MAX_AUTH_TIMEOUT_MS: u64 = 60 * 60 * 1_000;

/// Default per-host upper bound on the **post-upgrade `SERVER_INFO`
/// frame read**, in milliseconds. Failover.md §1.1 calls for a
/// separate hard-coded 5 s budget on this frame alone (distinct from
/// `auth_timeout_ms`, which covers only the HTTP upgrade response).
/// Matches the Java reference's `DEFAULT_SERVER_INFO_TIMEOUT_MS`.
///
/// The frame is short (≤ ~64 KiB), and the server is supposed to
/// write it into the same kernel send buffer as the upgrade response,
/// so on a healthy connection the frame is already in the client's
/// recv buffer by the time this wait starts.
pub const DEFAULT_SERVER_INFO_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound on `server_info_timeout_ms`. Same hour cap as
/// `auth_timeout_ms` — beyond it the user is misusing the knob.
pub const MAX_SERVER_INFO_TIMEOUT_MS: u64 = 60 * 60 * 1_000;

/// Default wall-clock budget per `Execute()`-driven failover round,
/// in milliseconds. Failover.md §11.9.1 / §7. `0` means unbounded.
pub const DEFAULT_FAILOVER_MAX_DURATION_MS: u64 = 30_000;

/// Hard upper bound on `failover_max_duration_ms`. Same hour cap as
/// `failover_backoff_max_ms` — beyond it the user wants application
/// circuit breaking, not transport retry.
pub const MAX_FAILOVER_MAX_DURATION_MS: u64 = 60 * 60 * 1_000;

/// Hard upper bound on `connect_timeout` (the per-endpoint TCP dial
/// budget), in milliseconds. Same 1-hour cap as the other timeouts;
/// beyond it the user wants application-level circuit breaking, not a
/// single dial that pins a thread for an hour.
pub const MAX_CONNECT_TIMEOUT_MS: u64 = 60 * 60 * 1_000;

/// Default `zstd` compression level advertised in `X-QWP-Accept-Encoding`
/// as `zstd;level=N`.
///
/// This controls the **server-side** encoder: the server honors the
/// client's requested level when emitting response batches, clamping
/// anything outside `[1, 9]` into that range (so e.g. level 22 lands
/// as 9 on the wire). Client-side decode cost is essentially
/// level-independent, so the trade-off is server CPU per batch vs.
/// payload size on the wire.
///
/// We **diverge from the Java reference** (`compression_level=N`,
/// default 3) and ship `1` here: level 1 cuts per-batch encoder CPU
/// substantially with only a modest hit to compression ratio, which is
/// the better default for the QuestDB workloads we care about. Users who
/// care more about bytes-on-wire can opt back in with
/// `compression_level=3` (or anything up to 9 on the effective range).
pub const DEFAULT_COMPRESSION_LEVEL: u8 = 1;

/// Minimum accepted `compression_level`. Matches zstd's documented range
/// and the Java reference. `0` is rejected because the spec uses absence
/// (not zero) to mean "server default".
pub const MIN_COMPRESSION_LEVEL: u8 = 1;

/// Maximum accepted `compression_level`. zstd's documented maximum and
/// the Java reference upper bound. The server still clamps to `[1, 9]`
/// per wire-egress.md §3 — anything higher is a user-side hint that the
/// server is free to ignore.
pub const MAX_COMPRESSION_LEVEL: u8 = 22;

/// TLS verification policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVerify {
    On,
    /// Insecure-skip-verify; only honoured when the `insecure-skip-verify`
    /// crate feature is enabled.
    UnsafeOff,
}

/// Fully validated reader configuration.
///
/// Marked `#[non_exhaustive]` so future config knobs (and there will
/// be more — the failover/auth/TLS surfaces are still maturing) can
/// be added without breaking downstream code that pattern-matches
/// or struct-literals this type. Construct via [`Self::from_conf`].
///
/// # Validate-before-use contract
///
/// The non-`addrs` fields are deliberately `pub` so callers can tweak a
/// parsed config before handing it to
/// [`Reader::from_config`](crate::egress::Reader::from_config) (e.g. raise
/// `failover_max_attempts` for a slow-network test, swap in a different
/// `client_id`). `#[non_exhaustive]` blocks struct-literal construction
/// outside this crate but **does not** block field mutation, so a caller
/// can set `failover_backoff_max_ms = u64::MAX` after parse and bypass
/// the parse-time hard caps.
///
/// The invariant is therefore: **every code path that reads these fields
/// must run against a `ReaderConfig` that has passed [`Self::validate`]
/// since its last mutation.** `Reader::from_config` calls `validate` once,
/// defensively, before opening any socket — relying on that is the
/// supported path. If you mutate fields after `Reader::from_config` has
/// returned (or share an `&mut ReaderConfig` across threads in a way
/// that's hard to reason about), call `validate()` again yourself before
/// re-using the config.
///
/// `addrs` is `pub(crate)` to keep external code from mutating the
/// address list once a `Reader` is built around an `Arc<ReaderConfig>`
/// snapshot; read-only access is via [`Self::addrs`].
///
/// `Debug` redacts credential fields and discovery TLS paths as `"<redacted>"`.
/// Call [`Self::zeroize_secrets`] to scrub credentials before dropping (this
/// type intentionally does not implement `Drop` to preserve questdb-rs 7.x
/// destructuring compatibility).
#[derive(Clone)]
#[non_exhaustive]
pub struct ReaderConfig {
    /// Endpoints to walk on connect, in order. The Reader tries each
    /// until one accepts the WS handshake and advertises a role matching
    /// `target`.
    ///
    /// Crate-private to keep external code from mutating the address
    /// list after a `Reader` has been built around an `Arc<ReaderConfig>`
    /// snapshot. Read-only access is via [`Self::addrs`].
    pub(crate) addrs: Vec<Endpoint>,
    pub tls: bool,
    pub path: String,
    pub max_version: u8,
    pub compression: Compression,
    /// `zstd;level=N` hint advertised in `X-QWP-Accept-Encoding` when
    /// [`compression`](Self::compression) is `Zstd` or `Auto`. Ignored
    /// for `Raw`. Range `[MIN_COMPRESSION_LEVEL, MAX_COMPRESSION_LEVEL]`;
    /// the server clamps to `[1, 9]` per wire-egress.md §3. Default
    /// [`DEFAULT_COMPRESSION_LEVEL`] (= 1).
    pub compression_level: u8,
    pub max_batch_rows: u64,
    pub client_id: Option<String>,
    pub target: Target,
    /// Mid-query failover. When `true` and the transport fails after a
    /// `QUERY_REQUEST` has been submitted, the cursor reconnects to the
    /// next endpoint (rotating, skipping the failed one first), replays
    /// the query with a fresh `request_id`, and resumes from `batch_seq=0`
    /// on the new connection. The user-side handler must reset any
    /// accumulated rows when notified via the
    /// [`ReaderQuery::on_failover_reset`](crate::egress::ReaderQuery::on_failover_reset)
    /// callback.
    ///
    /// When `false`, the `failover_*` tunables below are accepted by
    /// the parser (so configs aren't rejected on a partial enable/disable
    /// flip) but have no effect — transport failures surface immediately.
    pub failover: bool,
    /// Cap on total `Execute()` attempts for one query (default `8`):
    /// the initial attempt plus at most `failover_max_attempts - 1`
    /// reconnect/replay rounds. Must be `>= 1`. Ignored when
    /// [`failover`](Self::failover) is `false`.
    pub failover_max_attempts: u32,
    /// First post-failure sleep, in milliseconds. `0` disables
    /// failover sleeps entirely.
    /// Ignored when [`failover`](Self::failover) is `false`.
    pub failover_backoff_initial_ms: u64,
    /// Maximum (capped) backoff between failover attempts, in milliseconds.
    /// Ignored when [`failover`](Self::failover) is `false`.
    pub failover_backoff_max_ms: u64,
    /// Wall-clock budget per `Execute()`, in milliseconds. `0` means
    /// unbounded. Bounds failover eligibility, not total Execute
    /// wall-clock — a single `WalkTracker` round can run up to
    /// `host_count × auth_timeout_ms` after the deadline check passes.
    /// Failover.md §11.9.1 / §7.
    ///
    /// Ignored when [`failover`](Self::failover) is `false`.
    pub failover_max_duration_ms: u64,
    /// Per-host upper bound on the WS upgrade-response read, in
    /// milliseconds. Bounds the "TCP accepts but server never replies"
    /// blackhole that the OS connect timeout misses. Does NOT cover TCP
    /// connect, TLS handshake, or the post-upgrade `SERVER_INFO` frame
    /// read (those use the OS default / [`Self::server_info_timeout_ms`]
    /// respectively). Failover.md §1.1.
    pub auth_timeout_ms: u64,
    /// Per-host upper bound on the post-upgrade `SERVER_INFO` (`0x18`)
    /// frame read, in milliseconds. Bounds the case where the server
    /// accepts the WS upgrade (HTTP 101) but never sends the
    /// `SERVER_INFO` binary frame — without this, the connect would
    /// stall indefinitely after `auth_timeout_ms` has already passed.
    /// Failover.md §1.1 specifies a separate 5 s budget; the knob is
    /// programmatic-only (not a connect-string key) so it tracks the
    /// Java reference's `withServerInfoTimeout` surface.
    pub server_info_timeout_ms: u64,
    /// Connect budget in milliseconds. Connect-string key: `connect_timeout`.
    ///
    /// - **Static `addr=` mode:** per-endpoint TCP connect (dial) budget. `0`
    ///   (the default) means no client-imposed connect timeout (OS default).
    ///   When `> 0`, each dial is a `TcpStream::connect_timeout` bounded by
    ///   this value (per resolved address); exceeding it surfaces
    ///   [`crate::ErrorCode::ConnectTimeout`] and, under failover, advances to
    ///   the next endpoint. Does NOT bound name resolution, the TLS handshake,
    ///   the WS upgrade (see `auth_timeout_ms`), or the `SERVER_INFO` read
    ///   (see `server_info_timeout_ms`).
    /// - **Coordinator discovery mode (`wss::discovery=...`):** defaults to
    ///   `15_000` ms (`0` is rejected) and bounds the entire monotonic connect
    ///   walk end to end, including coordinator lookup/refresh, DNS
    ///   resolution, TCP connect, TLS handshake, WS upgrade (clamped by
    ///   `auth_timeout_ms`), and the `SERVER_INFO` read (clamped by
    ///   `server_info_timeout_ms`).
    pub connect_timeout_ms: u64,
    /// Default per-query timeout in milliseconds, applied to every query
    /// this reader runs unless the query overrides it with
    /// [`ReaderQuery::timeout`](crate::egress::ReaderQuery::timeout). `0`
    /// (the default) means no client timeout: each query runs under the
    /// server-wide `query.timeout`.
    ///
    /// A non-zero value requires a server advertising `CAP_QUERY_TIMEOUT`;
    /// against an older server every query is refused before anything is
    /// sent, with [`crate::ErrorCode::UnsupportedServer`], rather than
    /// silently running under the server default. The server applies no
    /// ceiling, so this may legitimately exceed `query.timeout` — which is
    /// the point for long transforms. Connect-string key: `query_timeout_ms`.
    pub query_timeout_ms: u64,
    /// Client's zone identifier — opaque case-insensitive string (e.g.
    /// `eu-west-1a`, `dc-amsterdam`). When set, the host-health tracker
    /// prefers endpoints whose server-advertised `zone_id` matches
    /// (`SERVER_INFO.zone_id` gated on `CAP_ZONE`, or `X-QuestDB-Zone`
    /// header on a `421` reject). `None` collapses every host's zone tier
    /// to `Same` (zone-blind selection). `target=primary` likewise
    /// collapses tiers to `Same` regardless of this value — writers
    /// follow the master across zones. Failover.md §1.1 / §2.
    pub zone: Option<String>,
    /// Zone selection policy for coordinator discovery (`Prefer` or `Strict`).
    ///
    /// `Prefer` is accepted on static `addr=` configs as a no-op. `Strict`
    /// requires coordinator discovery (`wss::discovery=...`) and a non-empty
    /// `zone`.
    pub zone_policy: ZonePolicy,
    pub auth: AuthMode,
    /// A rotating Bearer-token source pulled once per initial/reconnect endpoint
    /// walk (e.g. from `oidc::OidcDeviceAuth`). Mutually exclusive with
    /// [`auth`](Self::auth); set via [`token_provider`](Self::token_provider) and
    /// never from a conf string.
    pub(crate) token_provider: Option<crate::token_provider::TokenProvider>,
    pub tls_verify: TlsVerify,
    pub tls_ca: CertificateAuthority,
    pub tls_roots: Option<PathBuf>,
    /// Password unlocking the `tls_roots` keystore.
    ///
    /// When set, `tls_roots` is interpreted as a JKS or PKCS#12
    /// keystore (auto-detected by magic) rather than a PEM bundle.
    /// Trusted-certificate entries are extracted into the rustls
    /// root store; private-key entries are ignored — this is a
    /// trust store, not a client-identity store. Mirrors the Java
    /// reference's `KeyStore.getInstance(...).load(stream, pwd)`
    /// flow.
    pub tls_roots_password: Option<String>,
    /// Validated coordinator discovery configuration when constructed from
    /// `wss::discovery=...`. `None` in static `addr=` mode.
    pub(crate) discovery: Option<DiscoveryConfig>,
    /// Original coordinator `host:port` entries for [`Self::discovery_addrs`].
    /// Empty in static `addr=` mode.
    pub(crate) discovery_addrs: Vec<String>,
    /// Explicit `discovery_tls_roots` path from the connect string (distinct
    /// from any fallback to `tls_roots`), retained so [`Self::validate`] can
    /// reject programmatic `tls_roots_password` mutations lacking both explicit
    /// root paths.
    pub(crate) discovery_tls_roots_explicit: Option<PathBuf>,
    /// True when `from_conf` populated `tls_roots` by falling back to
    /// `discovery_tls_roots` because `tls_roots` was omitted.
    pub(crate) discovery_tls_roots_fallback_used: bool,
}

impl std::fmt::Debug for ReaderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("ReaderConfig");
        s.field("addrs", &self.addrs)
            .field("tls", &self.tls)
            .field("path", &self.path)
            .field("max_version", &self.max_version)
            .field("compression", &self.compression)
            .field("compression_level", &self.compression_level)
            .field("max_batch_rows", &self.max_batch_rows)
            .field("client_id", &self.client_id)
            .field("target", &self.target)
            .field("failover", &self.failover)
            .field("failover_max_attempts", &self.failover_max_attempts)
            .field(
                "failover_backoff_initial_ms",
                &self.failover_backoff_initial_ms,
            )
            .field("failover_backoff_max_ms", &self.failover_backoff_max_ms)
            .field("failover_max_duration_ms", &self.failover_max_duration_ms)
            .field("auth_timeout_ms", &self.auth_timeout_ms)
            .field("server_info_timeout_ms", &self.server_info_timeout_ms)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("query_timeout_ms", &self.query_timeout_ms)
            .field("zone", &self.zone)
            .field("zone_policy", &self.zone_policy)
            .field("auth", &self.auth)
            .field(
                "token_provider",
                &self.token_provider.as_ref().map(|_| "<token_provider>"),
            )
            .field("tls_verify", &self.tls_verify)
            .field("tls_ca", &self.tls_ca);
        if self.is_discovery() {
            s.field("tls_roots", &self.tls_roots.as_ref().map(|_| "<redacted>"));
        } else {
            s.field("tls_roots", &self.tls_roots);
        }
        s.field(
            "tls_roots_password",
            &self.tls_roots_password.as_ref().map(|_| "<redacted>"),
        )
        .field("discovery", &self.discovery)
        .finish()
    }
}

/// Connect-string keys that the Rust ingress sender
/// (`crate::ingress::SenderBuilder::from_conf`) recognizes but the
/// egress reader has no use for. Silently accepted so a single connect
/// string can be shared between a sender and a reader process; new
/// ingress keys MUST be added here or the cross-role portability
/// guarantee drifts.
///
/// Shared keys (`addr`, `username`, `password`, `token`, `tls_verify`,
/// `tls_ca`, `tls_roots`, `tls_roots_password`, `auth_timeout_ms`,
/// `zone`) are NOT listed here — both parsers have explicit arms.
pub(crate) const INGRESS_ONLY_CONFIG_KEYS: &[&str] = &[
    // ILP TCP auth
    "token_x",
    "token_y",
    // ILP transport
    "bind_interface",
    // ILP UDP
    "max_datagram_size",
    "multicast_ttl",
    // ILP auto-flush (sender accumulates rows; reader is pull-based)
    "auto_flush",
    "auto_flush_rows",
    "auto_flush_bytes",
    "auto_flush_interval",
    // ILP buffer sizing & wire-protocol selection
    "init_buf_size",
    "max_buf_size",
    "max_name_len",
    "protocol_version",
    // ILP HTTP transport
    "request_min_throughput",
    "request_timeout",
    "retry_timeout",
    "retry_max_backoff_millis",
    // Generic auth timeout (Duration in millis; distinct from the
    // shared `auth_timeout_ms` which is QWP-WS-specific on ingress).
    "auth_timeout",
    // QWP-WS pacing
    "qwp_ws_progress",
    "max_frame_rejections",
    "poison_min_escalation_window_millis",
    // QWP-WS store-and-forward
    "sf_dir",
    "sender_id",
    "sf_max_segment_bytes",
    "sf_max_total_bytes",
    "sf_durability",
    "sf_sync_interval_millis",
    "sf_append_deadline_millis",
    // QWP-WS reconnect / connect retry
    "reconnect_max_duration_millis",
    "reconnect_initial_backoff_millis",
    "reconnect_max_backoff_millis",
    "initial_connect_retry",
    // QWP-WS lifecycle / observability
    "close_flush_timeout_millis",
    "request_durable_ack",
    "durable_ack_keepalive_interval_millis",
    "drain_orphans",
    "max_background_drainers",
    "error_inbox_capacity",
    // QWP-WS owner of the tables and columns the sender auto-creates
    "owned_by",
    // Connection-pool knobs owned by `questdb_db` (the column-sender
    // pool). The reader doesn't pool itself — `questdb_db` pools
    // readers on the reader's behalf — but a Client that holds both
    // a sender and a reader pool is configured by one conf-string,
    // so the reader's parser accepts and ignores these.
    "sender_pool_min",
    "sender_pool_max",
    "query_pool_min",
    "query_pool_max",
    "acquire_timeout_ms",
    "idle_timeout_ms",
    "lazy_connect",
    "pool_reap",
];

impl ReaderConfig {
    /// Construct from a connect-string.
    pub fn from_conf<T: AsRef<str>>(conf: T) -> Result<Self> {
        let conf_str = conf.as_ref();

        // Pre-detect coordinator discovery BEFORE `questdb_confstr` or key parsing
        // so discovery mode redacts raw values/paths on every `ConfigError` while
        // keeping static `addr=` behavior and length limits completely unchanged.
        let is_discovery = precheck_discovery_conf_str(conf_str)?;

        // Pre-scan the raw conf to collect every `addr=...` param in static mode.
        // This accepts both the comma-separated form (`addr=h1,h2,...`) and the
        // repeated-key form (`addr=h1;addr=h2;...`), matching the ingress
        // multi-host parser. The sanitized conf string has duplicate
        // `addr=` params removed so the standard `questdb_confstr` parser
        // doesn't see them twice.
        let addr_scan = if is_discovery {
            None
        } else {
            crate::ingress::scan_qwp_ws_addr_params(conf_str)
                .map_err(|e| fmt!(ConfigError, "{}", e.msg()))?
        };
        let conf_to_parse = addr_scan
            .as_ref()
            .map(|s| s.sanitized_conf.as_str())
            .unwrap_or(conf_str);

        let conf = questdb_confstr::parse_conf_str(conf_to_parse)
            .map_err(|e| redact_conf_parse_error(is_discovery, e))?;
        let scheme = conf.service();
        let tls = if is_discovery {
            if !scheme.eq_ignore_ascii_case("wss") {
                return Err(fmt!(
                    ConfigError,
                    "coordinator discovery requires the 'wss' scheme"
                ));
            }
            true
        } else {
            match scheme {
                "ws" => false,
                "wss" => true,
                other => {
                    return Err(fmt!(
                        ConfigError,
                        "Unknown scheme \"{}\" — expected \"ws\" or \"wss\"",
                        other
                    ));
                }
            }
        };
        let params = conf.params();

        let addrs: Vec<Endpoint> = if is_discovery {
            Vec::new()
        } else {
            // Required: addr (single `host[:port]`, comma-separated list, or
            // repeated-key form). `addr_scan.is_some()` is guaranteed because
            // the scheme passed the ws/wss check above, but fall back to a
            // single `params.get("addr")` lookup defensively.
            let addr_values: Vec<&str> = match &addr_scan {
                Some(s) if !s.addr_values.is_empty() => {
                    s.addr_values.iter().map(String::as_str).collect()
                }
                _ => {
                    let addr = params.get("addr").ok_or_else(|| {
                        fmt!(ConfigError, "Missing \"addr\" parameter in config string")
                    })?;
                    vec![addr.as_str()]
                }
            };

            let default_port = if tls {
                DEFAULT_TLS_PORT
            } else {
                DEFAULT_PLAIN_PORT
            };
            let mut addrs: Vec<Endpoint> = Vec::new();
            let mut i: usize = 0;
            for addr in addr_values {
                for entry in addr.split(',').map(str::trim) {
                    if entry.is_empty() {
                        return Err(fmt!(ConfigError, "Empty entry {} in \"addr\" list", i));
                    }
                    // IPv6 literals must be bracketed per RFC 3986 §3.2.2 to
                    // disambiguate the authority's port colon from the address's
                    // own colons. Strip the brackets here so the canonical stored
                    // form is bare; `Endpoint::Display` re-introduces them when
                    // formatting any host that contains `:`. Without this the
                    // brackets get re-applied on top of the stored ones,
                    // producing `ws://[[::1]]:9000/...` and a URL parse error.
                    let (host, port_str) = if let Some(rest) = entry.strip_prefix('[') {
                        let close = rest.find(']').ok_or_else(|| {
                            fmt!(
                                ConfigError,
                                "Bracketed addr entry {} missing closing ']': {:?}",
                                i,
                                entry
                            )
                        })?;
                        let host = rest[..close].to_string();
                        let after = &rest[close + 1..];
                        let port_str = if after.is_empty() {
                            default_port.to_string()
                        } else if let Some(p) = after.strip_prefix(':') {
                            p.to_string()
                        } else {
                            return Err(fmt!(
                                ConfigError,
                                "Unexpected characters after ']' in addr entry {}: {:?}",
                                i,
                                entry
                            ));
                        };
                        (host, port_str)
                    } else {
                        // Reject unbracketed multi-colon entries. `rsplit_once(':')`
                        // would otherwise treat `::1` as host=`::`, port=`1` and
                        // `2001:db8::1` as host=`2001:db8:`, port=`1` — surprising
                        // misparses for users who omit the required brackets on an
                        // IPv6 literal.
                        if entry.bytes().filter(|&b| b == b':').count() > 1 {
                            return Err(fmt!(
                                ConfigError,
                                "addr entry {} contains multiple ':' — IPv6 literals \
                             must be bracketed (e.g. [::1]:9000): {:?}",
                                i,
                                entry
                            ));
                        }
                        match entry.rsplit_once(':') {
                            Some((h, p)) => (h.to_string(), p.to_string()),
                            None => (entry.to_string(), default_port.to_string()),
                        }
                    };
                    if host.is_empty() {
                        return Err(fmt!(
                            ConfigError,
                            "Empty host in \"addr\" entry {}: {:?}",
                            i,
                            entry
                        ));
                    }
                    let port: u16 = port_str.parse().map_err(|_| {
                        fmt!(
                            ConfigError,
                            "Invalid port in \"addr\" entry {}: {:?}",
                            i,
                            entry
                        )
                    })?;
                    // Port 0 is the "ephemeral pick" sentinel for *listeners*;
                    // for an outbound connect target it's meaningless. The
                    // kernel rejects it as `EADDRNOTAVAIL` / `ECONNREFUSED`,
                    // which the egress code would surface as a `SocketError`
                    // — but with a confusing message ("connection refused")
                    // that hides the actual misconfiguration. Reject at parse
                    // so the diagnostic names the real cause.
                    if port == 0 {
                        return Err(fmt!(
                            ConfigError,
                            "Port 0 is not a valid connect target in \"addr\" entry {}: {:?}",
                            i,
                            entry
                        ));
                    }
                    addrs.push(Endpoint { host, port });
                    i += 1;
                }
            }
            if addrs.is_empty() {
                return Err(fmt!(ConfigError, "\"addr\" parameter is empty"));
            }
            if addrs.len() > MAX_ADDRS {
                return Err(fmt!(
                    ConfigError,
                    "\"addr\" list length {} exceeds the hard cap of {}",
                    addrs.len(),
                    MAX_ADDRS
                ));
            }
            addrs
        };

        // Optional / typed
        let mut path: String = DEFAULT_PATH.to_string();
        let mut max_version: u8 = HIGHEST_KNOWN_VERSION;
        let mut compression = Compression::Raw;
        let mut compression_level: u8 = DEFAULT_COMPRESSION_LEVEL;
        let mut max_batch_rows: u64 = 0;
        let mut client_id: Option<String> = None;
        let mut target = Target::Any;
        let mut failover = DEFAULT_FAILOVER_ENABLED;
        let mut failover_max_attempts: u32 = DEFAULT_FAILOVER_MAX_ATTEMPTS;
        let mut failover_backoff_initial_ms: u64 = DEFAULT_FAILOVER_BACKOFF_INITIAL_MS;
        let mut failover_backoff_max_ms: u64 = DEFAULT_FAILOVER_BACKOFF_MAX_MS;
        let mut failover_max_duration_ms: u64 = DEFAULT_FAILOVER_MAX_DURATION_MS;
        let mut auth_timeout_ms: u64 = DEFAULT_AUTH_TIMEOUT_MS;
        let server_info_timeout_ms: u64 = DEFAULT_SERVER_INFO_TIMEOUT_MS;
        let mut connect_timeout_ms: u64 = if is_discovery {
            DEFAULT_DISCOVERY_CONNECT_TIMEOUT_MS
        } else {
            0
        };
        let mut query_timeout_ms: u64 = DEFAULT_QUERY_TIMEOUT_MS;
        let mut zone: Option<String> = None;
        let mut zone_policy = ZonePolicy::Prefer;
        let mut discovery_zone_raw: Option<&str> = None;
        let mut discovery_zone_policy_raw: Option<&str> = None;
        let mut tls_verify = TlsVerify::On;
        let mut tls_ca = default_tls_ca();
        let mut tls_ca_explicit = false;
        let mut explicit_tls_ca: Option<CertificateAuthority> = None;
        let mut tls_roots: Option<PathBuf> = None;
        let mut tls_roots_password: Option<&str> = None;

        let mut username: Option<&str> = None;
        let mut password: Option<&str> = None;
        let mut token: Option<&str> = None;
        let mut auth_verbatim: Option<&str> = None;

        for (key, val) in params.iter() {
            let key = key.as_str();
            let val = val.as_str();
            // Reserved for connect-string token providers, which this client
            // does not implement.
            if let Some(err) = crate::reserved_token_provider_key_error(key) {
                return Err(err);
            }
            match key {
                "addr" => {} // already consumed (or rejected in precheck for discovery)
                "discovery"
                | "discovery_cluster"
                | "discovery_authority"
                | "discovery_tls_roots"
                | "discovery_tls_cert"
                | "discovery_tls_key"
                | "discovery_identity"
                | "discovery_stale_after_ms"
                    if is_discovery => {} // validated together by `build_discovery_config` below
                "path" => {
                    if !val.starts_with('/') {
                        return Err(fmt!(
                            ConfigError,
                            "\"path\" must start with '/' (got {:?})",
                            val
                        ));
                    }
                    path = val.to_string();
                }
                "max_version" => {
                    let v: u8 = parse_value_redacted("max_version", val, is_discovery)?;
                    if !(1..=HIGHEST_KNOWN_VERSION).contains(&v) {
                        return Err(fmt!(
                            ConfigError,
                            "\"max_version\" must be in 1..={} (got {})",
                            HIGHEST_KNOWN_VERSION,
                            v
                        ));
                    }
                    max_version = v;
                }
                "compression" => {
                    compression = match val {
                        "raw" => Compression::Raw,
                        "zstd" => Compression::Zstd,
                        "auto" => Compression::Auto,
                        _ if is_discovery => {
                            return Err(fmt!(
                                ConfigError,
                                "invalid value for 'compression' (expected raw, zstd, or auto)"
                            ));
                        }
                        other => {
                            return Err(fmt!(
                                ConfigError,
                                "\"compression\" must be one of raw|zstd|auto (got {:?})",
                                other
                            ));
                        }
                    };
                }
                "compression_level" => {
                    let v: u8 = parse_value_redacted("compression_level", val, is_discovery)?;
                    if !(MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL).contains(&v) {
                        return Err(fmt!(
                            ConfigError,
                            "\"compression_level\" must be in {}..={} (got {})",
                            MIN_COMPRESSION_LEVEL,
                            MAX_COMPRESSION_LEVEL,
                            v
                        ));
                    }
                    compression_level = v;
                }
                "max_batch_rows" => {
                    max_batch_rows = parse_value_redacted("max_batch_rows", val, is_discovery)?;
                }
                "client_id" => {
                    if is_discovery {
                        validate_outbound_http_header("X-QWP-Client-Id", val)?;
                    } else {
                        reject_crlf("client_id", val)?;
                    }
                    client_id = Some(val.to_string());
                }
                "target" => {
                    target = match val {
                        "any" => Target::Any,
                        "primary" => Target::Primary,
                        "replica" => Target::Replica,
                        _ if is_discovery => {
                            return Err(fmt!(
                                ConfigError,
                                "invalid value for 'target' (expected any, primary, or replica)"
                            ));
                        }
                        other => {
                            return Err(fmt!(
                                ConfigError,
                                "\"target\" must be one of any|primary|replica (got {:?})",
                                other
                            ));
                        }
                    };
                }
                "username" => username = Some(val),
                "password" => password = Some(val),
                "token" => token = Some(val),
                "auth" => auth_verbatim = Some(val),
                "tls_verify" => {
                    tls_verify = match val {
                        "on" => TlsVerify::On,
                        "unsafe_off" => TlsVerify::UnsafeOff,
                        _ if is_discovery => {
                            return Err(fmt!(
                                ConfigError,
                                "invalid value for 'tls_verify' (expected 'on' or 'unsafe_off')"
                            ));
                        }
                        other => {
                            return Err(fmt!(
                                ConfigError,
                                "\"tls_verify\" must be \"on\" or \"unsafe_off\" (got {:?})",
                                other
                            ));
                        }
                    };
                }
                "tls_ca" => {
                    tls_ca = parse_tls_ca_value(val, is_discovery)?;
                    tls_ca_explicit = true;
                    explicit_tls_ca = Some(tls_ca);
                }
                "tls_roots" => {
                    if is_discovery {
                        let path = PathBuf::from(val);
                        validate_tls_path_redacted(&path, "tls_roots")?;
                        tls_roots = Some(path);
                    } else {
                        let path = PathBuf::from_str(val).map_err(|e| {
                            fmt!(
                                ConfigError,
                                "Invalid path for \"tls_roots\" ({:?}): {}",
                                val,
                                e
                            )
                        })?;
                        tls_roots = Some(path);
                    }
                }
                "tls_roots_password" => {
                    tls_roots_password = Some(val);
                }

                "failover" => {
                    failover = parse_bool_redacted("failover", val, is_discovery)?;
                }
                "failover_max_attempts" => {
                    failover_max_attempts =
                        parse_value_redacted("failover_max_attempts", val, is_discovery)?;
                }
                "failover_backoff_initial_ms" => {
                    failover_backoff_initial_ms =
                        parse_value_redacted("failover_backoff_initial_ms", val, is_discovery)?;
                }
                "failover_backoff_max_ms" => {
                    failover_backoff_max_ms =
                        parse_value_redacted("failover_backoff_max_ms", val, is_discovery)?;
                }
                "failover_max_duration_ms" => {
                    failover_max_duration_ms =
                        parse_value_redacted("failover_max_duration_ms", val, is_discovery)?;
                }
                "auth_timeout_ms" => {
                    if is_discovery {
                        let d = parse_discovery_positive_duration_ms("auth_timeout_ms", val, None)?;
                        auth_timeout_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
                    } else {
                        auth_timeout_ms = parse_value("auth_timeout_ms", val)?;
                    }
                }
                "connect_timeout" => {
                    if is_discovery {
                        let d = parse_discovery_positive_duration_ms("connect_timeout", val, None)?;
                        connect_timeout_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
                    } else {
                        connect_timeout_ms = parse_value("connect_timeout", val)?;
                    }
                }
                "auth_timeout" if is_discovery => {
                    let _ = parse_discovery_positive_duration_ms("auth_timeout", val, None)?;
                }
                "request_timeout" if is_discovery => {
                    let _ = parse_discovery_positive_duration_ms("request_timeout", val, None)?;
                }
                "query_timeout_ms" => {
                    query_timeout_ms = parse_value_redacted("query_timeout_ms", val, is_discovery)?;
                }
                "zone" => {
                    if is_discovery {
                        discovery_zone_raw = Some(val);
                    } else {
                        // Empty / whitespace-only is treated as unset
                        // (zone-blind). Reject CR/LF — these are headers /
                        // log values and embedding control bytes risks
                        // injection downstream.
                        reject_crlf("zone", val)?;
                        let trimmed = val.trim();
                        zone = if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_string())
                        };
                    }
                }
                "zone_policy" => {
                    zone_policy = parse_zone_policy(val, is_discovery)?;
                    if is_discovery {
                        discovery_zone_policy_raw = Some(val);
                    } else if zone_policy == ZonePolicy::Strict {
                        return Err(fmt!(
                            ConfigError,
                            "'zone_policy=strict' requires 'wss::discovery=...' and cannot be used with static 'addr=...'"
                        ));
                    }
                }

                // Per-category server-error policy knobs reserved by the
                // QWP spec (see java-questdb-client
                // design/qwp-cursor-error-api.md). Parsed but ignored so
                // the same connect string works against clients that have
                // already wired the policy resolver; the egress reader's
                // ingest-side error model is independent.
                "on_server_error" | "on_schema_error" | "on_parse_error" | "on_internal_error"
                | "on_security_error" | "on_write_error" => {}

                // Java sizes a decoded-batch pool that buffers between
                // its I/O thread and the user's `onBatch` callback. The
                // Rust egress is synchronous and pull-based (`next_batch`
                // reads inline into the cursor's own scratch), so there
                // is no pool to size. Accept the key without inspecting
                // the value so a connect string tuned for the Java
                // client still parses here.
                "buffer_pool_size" => {}

                // Connect-string portability: keys recognized by the
                // Rust ingress sender but meaningless to the egress
                // reader. See the comment on `INGRESS_ONLY_CONFIG_KEYS`
                // for the rationale and the canonical list. Truly
                // unknown keys (typos) still hit the error branch
                // below, so the typo-detection safety net is intact.
                other if INGRESS_ONLY_CONFIG_KEYS.contains(&other) => {}

                _ if is_discovery => {
                    return Err(fmt!(ConfigError, "Unknown discovery config key"));
                }
                other => {
                    return Err(fmt!(ConfigError, "Unknown config key \"{}\"", other));
                }
            }
        }

        // zstd / auto require the sync-reader-zstd feature.
        #[cfg(not(feature = "sync-reader-zstd"))]
        {
            if !matches!(compression, Compression::Raw) {
                let user_token = match compression {
                    Compression::Raw => "raw",
                    Compression::Zstd => "zstd",
                    Compression::Auto => "auto",
                };
                return Err(fmt!(
                    ConfigError,
                    "\"compression={}\" requires the `sync-reader-zstd` crate feature; \
                     either enable it or use \"raw\"",
                    user_token
                ));
            }
        }

        let (
            discovery,
            discovery_addrs,
            discovery_tls_roots_explicit,
            discovery_tls_roots_fallback_used,
        ) = if is_discovery {
            let raw_discovery_tls_roots = params.get("discovery_tls_roots").map(PathBuf::from);
            let raw_discovery_tls_cert = params.get("discovery_tls_cert").map(PathBuf::from);
            let raw_discovery_tls_key = params.get("discovery_tls_key").map(PathBuf::from);
            let tls_roots_was_explicit = tls_roots.is_some();

            let raw = RawDiscoveryParams {
                discovery: params.get("discovery").map(String::as_str),
                cluster: params.get("discovery_cluster").map(String::as_str),
                authority: params.get("discovery_authority").map(String::as_str),
                tls_roots: tls_roots.as_deref(),
                tls_roots_password_set: tls_roots_password.is_some(),
                discovery_tls_roots: raw_discovery_tls_roots.as_deref(),
                discovery_tls_cert: raw_discovery_tls_cert.as_deref(),
                discovery_tls_key: raw_discovery_tls_key.as_deref(),
                discovery_identity: params.get("discovery_identity").map(String::as_str),
                explicit_tls_ca,
                stale_after_ms: params.get("discovery_stale_after_ms").map(String::as_str),
                zone: discovery_zone_raw,
                zone_policy: discovery_zone_policy_raw,
                tls_verify_off: matches!(tls_verify, TlsVerify::UnsafeOff),
                path_set: params.contains_key("path"),
                addr_set: params.contains_key("addr"),
                scope_pins: ScopePins::default(),
            };
            let parsed = build_discovery_config(&raw)?;
            let fallback_used = !tls_roots_was_explicit && parsed.data_plane_roots.is_some();
            tls_roots = parsed.data_plane_roots;
            tls_ca = parsed.data_plane_ca;
            zone = parsed.discovery.zone.clone();
            zone_policy = parsed.discovery.zone_policy;
            let coord_addrs = parsed
                .discovery
                .coordinators
                .iter()
                .map(|c| c.raw_addr.clone())
                .collect();
            (
                Some(parsed.discovery),
                coord_addrs,
                raw_discovery_tls_roots,
                fallback_used,
            )
        } else {
            // The `tls_verify=unsafe_off` feature-gate check is enforced by
            // `validate()` (called below) so a post-parse mutation of
            // `cfg.tls_verify = TlsVerify::UnsafeOff` is also rejected —
            // without that, the runtime would silently downgrade to the
            // default verifier and the caller's explicit "off" intent would
            // be lost.

            // tls_* knobs only make sense with TLS scheme.
            if !tls && (tls_roots.is_some() || tls_ca_explicit || tls_roots_password.is_some()) {
                return Err(fmt!(
                    ConfigError,
                    "TLS-related keys require the \"wss\" scheme"
                ));
            }

            // `tls_roots_password` only makes sense paired with `tls_roots`
            // (the password unlocks the file named there). Java enforces
            // the same pairing — see `QwpQueryClient.java`'s
            // "tls_roots and tls_roots_password must be provided together"
            // check.
            if tls_roots_password.is_some() && tls_roots.is_none() {
                return Err(fmt!(
                    ConfigError,
                    "\"tls_roots_password\" requires \"tls_roots\" \
                     (the password unlocks the keystore at that path)"
                ));
            }

            // `tls_roots=<path>` implies `tls_ca=pem_file` unless the caller
            // also explicitly set a different `tls_ca` (in which case we error
            // because the combination is contradictory).
            if tls_roots.is_some() {
                if tls_ca_explicit && tls_ca != CertificateAuthority::PemFile {
                    return Err(fmt!(
                        ConfigError,
                        "\"tls_roots\" requires \"tls_ca=pem_file\" (or omit \"tls_ca\")"
                    ));
                }
                tls_ca = CertificateAuthority::PemFile;
            }
            (None, Vec::new(), None, false)
        };

        let auth = AuthMode::from_parts(username, password, token, auth_verbatim)?;

        let mut cfg = ReaderConfig {
            addrs,
            tls,
            path,
            max_version,
            compression,
            compression_level,
            max_batch_rows,
            client_id,
            target,
            failover,
            failover_max_attempts,
            failover_backoff_initial_ms,
            failover_backoff_max_ms,
            failover_max_duration_ms,
            auth_timeout_ms,
            server_info_timeout_ms,
            connect_timeout_ms,
            query_timeout_ms,
            zone,
            zone_policy,
            auth,
            token_provider: None,
            tls_verify,
            tls_ca,
            tls_roots,
            tls_roots_password: tls_roots_password.map(str::to_string),
            discovery,
            discovery_addrs,
            discovery_tls_roots_explicit,
            discovery_tls_roots_fallback_used,
        };
        if let Err(err) = cfg.validate() {
            cfg.zeroize_secrets();
            return Err(err);
        }
        Ok(cfg)
    }

    /// Supply a fresh Bearer token on every (re)connect via a callback (e.g.
    /// `OidcDeviceAuth::token`).
    ///
    /// Mutually exclusive with the static `username`/`password`/`token` auth set in
    /// the config string — combining them is a configuration error rather than a
    /// silent override, mirroring
    /// [`SenderBuilder::qwp_ws_token_provider`](crate::ingress::SenderBuilder::qwp_ws_token_provider).
    /// So is attaching a second provider: one configuration takes one provider.
    /// A [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// that was already closed is refused with the permanent error its
    /// [`token`](crate::token_provider::RefreshingTokenProvider::token) returns.
    ///
    /// The provider is called once before each initial-connect or reconnect
    /// endpoint walk, so a long-lived reader keeps working as the token silently
    /// refreshes / rotates. The acquired token is reused for every endpoint tried
    /// within that walk; after one handshake 401 it is resolved once more and
    /// the same endpoint is replayed only if the value changed, when the 401's
    /// `WWW-Authenticate` Bearer challenge names no error, or `invalid_token`
    /// -- a new token cannot fix any other, such as `insufficient_scope`.
    /// `OidcDeviceAuth::token` answers that re-resolution with a refreshed
    /// token when the server rejected its cached one before it expired, at most
    /// once every 30 seconds. A later reconnect round pulls a fresh one. The token is sent as the `Authorization: Bearer <token>` handshake header; a token with
    /// a non-printable-ASCII character (a header-injection vector) is rejected,
    /// and a provider error fails that walk before DNS or TCP work. Provider
    /// acquisition failures are retryable because the callback may recover on its
    /// next invocation; a server rejection of an acquired token fails the
    /// operation. If a mid-query failover gives up on either, the reader's next
    /// `execute()` reconnects.
    /// In unwind-enabled builds, a callback panic is contained and treated as a
    /// retryable provider failure; `panic = "abort"` builds cannot contain panics.
    /// `OidcDeviceAuth::token` may load or silently refresh a credential, but
    /// never launches an interactive device flow on the connect/reconnect thread;
    /// it returns `InteractionRequired` when explicit sign-in is needed.
    /// Use TLS (`wss://`) so the bearer credential isn't sent in cleartext.
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "oidc", feature = "sync-reader-qwp-ws"))] {
    /// # use std::sync::Arc;
    /// # use questdb::oidc::OidcDeviceAuth;
    /// # use questdb::egress::{Reader, ReaderConfig};
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let auth = Arc::new(OidcDeviceAuth::from_questdb("https://questdb.example.com:9000").build()?);
    /// auth.sign_in()?;
    /// let cfg = ReaderConfig::from_conf("wss::addr=questdb.example.com:9000;")?
    ///     .token_provider({ let auth = Arc::clone(&auth); move || auth.token() })?;
    /// let reader = Reader::from_config(&cfg)?;
    /// # let _ = reader; Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// # Retry classification
    ///
    /// Every provider failure is treated as **retryable** by default: the
    /// closure is caller-controlled and may succeed on its next invocation, and
    /// a QWP store-and-forward sender must not abandon accepted frames because
    /// one refresh attempt failed. `AuthError` and `ConfigError` returned from
    /// the closure are reclassified to a retryable `SocketError` for that
    /// reason.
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
    /// a reader's failover walk. Every other OIDC kind,
    /// including `InteractionRequired`, stays retryable.
    ///
    /// On initial connect the provider is resolved synchronously on the caller
    /// thread. During a mid-query failover it runs on the provider's bounded,
    /// single-flight isolation worker so `next_batch` can stop waiting when the
    /// Execute-wide `failover_max_duration_ms` deadline expires.
    pub fn token_provider<P>(self, provider: P) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        self.token_provider_object(crate::token_provider::TokenProvider::new(provider))
    }

    /// Binding-only form that preserves one authentication object's QWP
    /// isolated-acquisition identity across independently configured clients.
    #[doc(hidden)]
    pub fn token_provider_with_isolation<P>(
        self,
        provider: P,
        isolation: crate::TokenProviderIsolation,
    ) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        self.token_provider_object(crate::token_provider::TokenProvider::new_with_isolation(
            provider, isolation,
        ))
    }

    pub(crate) fn token_provider_object(
        mut self,
        provider: crate::token_provider::TokenProvider,
    ) -> Result<Self> {
        self.attach_token_provider_in_place(provider)?;
        Ok(self)
    }

    fn attach_token_provider_in_place(
        &mut self,
        provider: crate::token_provider::TokenProvider,
    ) -> Result<()> {
        let attach_err = if !matches!(self.auth, AuthMode::None) {
            Some(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
            ))
        } else if self.token_provider.is_some() {
            Some(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_ALREADY_ATTACHED
            ))
        } else {
            provider.attach_error()
        };
        if let Some(err) = attach_err {
            self.zeroize_secrets();
            return Err(err);
        }
        self.token_provider = Some(provider);
        Ok(())
    }

    /// Re-run the cap and consistency checks that `from_conf` enforces.
    ///
    /// This is the enforcement half of the validate-before-use contract
    /// documented on [`ReaderConfig`] itself: `pub` fields keep the
    /// config ergonomic to tweak post-parse, and `validate()` is what
    /// any reader of those fields can rely on to have run since the
    /// last mutation. `Reader::from_config` calls this defensively
    /// before opening any socket; call it explicitly after mutating
    /// a config you intend to re-use through another entry point.
    pub fn validate(&self) -> Result<()> {
        if let Some(discovery) = self.discovery.as_ref() {
            if !self.addrs.is_empty() {
                return Err(fmt!(
                    ConfigError,
                    "cannot combine 'discovery' and static 'addr' endpoints"
                ));
            }
            if !self.tls {
                return Err(fmt!(
                    ConfigError,
                    "coordinator discovery requires TLS ('tls = true')"
                ));
            }
            if matches!(self.tls_verify, TlsVerify::UnsafeOff) {
                return Err(fmt!(
                    ConfigError,
                    "'tls_verify=unsafe_off' is forbidden in discovery mode; TLS certificate verification is mandatory"
                ));
            }
            if self.path != DEFAULT_PATH {
                return Err(fmt!(
                    ConfigError,
                    "'path' cannot be customized in discovery mode; server QWP paths are supplied by the coordinator"
                ));
            }
            if self.connect_timeout_ms == 0 {
                return Err(fmt!(
                    ConfigError,
                    "'connect_timeout' must be greater than 0 in discovery mode"
                ));
            }
            if let Some(id) = &self.client_id {
                validate_outbound_http_header("X-QWP-Client-Id", id)?;
            }
            let _ = normalize_discovery_zone(self.zone.as_deref(), self.zone_policy)?;
            if self.tls_roots_password.is_some() {
                if self.tls_roots.is_none()
                    || self.discovery_tls_roots_explicit.is_none()
                    || (self.discovery_tls_roots_fallback_used
                        && self.tls_roots == self.discovery_tls_roots_explicit)
                {
                    return Err(fmt!(
                        ConfigError,
                        "'tls_roots_password' in discovery mode requires both explicit 'tls_roots' and explicit 'discovery_tls_roots'"
                    ));
                }
                if self.tls_ca != CertificateAuthority::PemFile {
                    return Err(fmt!(
                        ConfigError,
                        "'tls_roots_password' requires 'tls_ca=pem_file'"
                    ));
                }
            }
            if let Some(roots) = self.tls_roots.as_deref() {
                validate_tls_path_redacted(roots, "tls_roots")?;
                if self.tls_ca != CertificateAuthority::PemFile {
                    return Err(fmt!(
                        ConfigError,
                        "'tls_roots' cannot be combined with a non-'pem_file' 'tls_ca'"
                    ));
                }
            } else if self.tls_ca == CertificateAuthority::PemFile {
                return Err(fmt!(
                    ConfigError,
                    "'tls_ca=pem_file' requires 'tls_roots' or 'discovery_tls_roots'"
                ));
            }
            discovery.validate()?;
        } else {
            if self.addrs.is_empty() {
                return Err(fmt!(ConfigError, "\"addr\" parameter is empty"));
            }
            if self.addrs.len() > MAX_ADDRS {
                return Err(fmt!(
                    ConfigError,
                    "\"addr\" list length {} exceeds the hard cap of {}",
                    self.addrs.len(),
                    MAX_ADDRS
                ));
            }
            if self.zone_policy == ZonePolicy::Strict {
                return Err(fmt!(
                    ConfigError,
                    "'zone_policy=strict' requires 'wss::discovery=...' and cannot be used with static 'addr=...'"
                ));
            }
            if let Some(id) = &self.client_id {
                reject_crlf("client_id", id)?;
            }
            if let Some(z) = &self.zone {
                reject_crlf("zone", z)?;
            }
            // tls_verify=unsafe_off needs the crate feature. Re-checked
            // here so a post-parse mutation of `cfg.tls_verify =
            // TlsVerify::UnsafeOff` is rejected too — the TLS builder
            // silently downgrades to the default verifier when the feature
            // is off (runtime is safe), so without this check the caller's
            // explicit "off" intent would be lost without diagnostic.
            #[cfg(not(feature = "insecure-skip-verify"))]
            if matches!(self.tls_verify, TlsVerify::UnsafeOff) {
                return Err(fmt!(
                    ConfigError,
                    "\"tls_verify=unsafe_off\" requires the \"insecure-skip-verify\" crate feature"
                ));
            }
        }
        if !(1..=HIGHEST_KNOWN_VERSION).contains(&self.max_version) {
            return Err(fmt!(
                ConfigError,
                "\"max_version\" must be in 1..={} (got {})",
                HIGHEST_KNOWN_VERSION,
                self.max_version
            ));
        }
        if !(MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL).contains(&self.compression_level) {
            return Err(fmt!(
                ConfigError,
                "\"compression_level\" must be in {}..={} (got {})",
                MIN_COMPRESSION_LEVEL,
                MAX_COMPRESSION_LEVEL,
                self.compression_level
            ));
        }
        if self.failover_max_attempts == 0 {
            return Err(fmt!(
                ConfigError,
                "\"failover_max_attempts\" must be >= 1 (use \"failover=off\" to disable failover entirely)"
            ));
        }
        if self.failover_max_attempts > MAX_FAILOVER_MAX_ATTEMPTS {
            return Err(fmt!(
                ConfigError,
                "\"failover_max_attempts\" {} exceeds the hard cap of {}",
                self.failover_max_attempts,
                MAX_FAILOVER_MAX_ATTEMPTS
            ));
        }
        if self.failover_backoff_max_ms < self.failover_backoff_initial_ms {
            return Err(fmt!(
                ConfigError,
                "\"failover_backoff_max_ms\" ({}) must be >= \"failover_backoff_initial_ms\" ({})",
                self.failover_backoff_max_ms,
                self.failover_backoff_initial_ms
            ));
        }
        if self.failover_backoff_max_ms > MAX_FAILOVER_BACKOFF_MAX_MS {
            return Err(fmt!(
                ConfigError,
                "\"failover_backoff_max_ms\" {} exceeds the hard cap of {} (1 hour)",
                self.failover_backoff_max_ms,
                MAX_FAILOVER_BACKOFF_MAX_MS
            ));
        }
        // `failover_max_duration_ms = 0` is the documented "unbounded"
        // sentinel — don't reject it. Cap the upper bound the same way
        // we cap `failover_backoff_max_ms` so a misconfigured value can't
        // pin a thread waiting on failover for days.
        if self.failover_max_duration_ms > MAX_FAILOVER_MAX_DURATION_MS {
            return Err(fmt!(
                ConfigError,
                "\"failover_max_duration_ms\" {} exceeds the hard cap of {} (1 hour)",
                self.failover_max_duration_ms,
                MAX_FAILOVER_MAX_DURATION_MS
            ));
        }
        if self.auth_timeout_ms == 0 {
            return Err(fmt!(
                ConfigError,
                "\"auth_timeout_ms\" must be > 0 (no sentinel for \"unbounded\" — \
                 set a value high enough for your slowest peer's upgrade response)"
            ));
        }
        if self.auth_timeout_ms > MAX_AUTH_TIMEOUT_MS {
            return Err(fmt!(
                ConfigError,
                "\"auth_timeout_ms\" {} exceeds the hard cap of {} (1 hour)",
                self.auth_timeout_ms,
                MAX_AUTH_TIMEOUT_MS
            ));
        }
        if self.server_info_timeout_ms == 0 {
            return Err(fmt!(ConfigError, "\"server_info_timeout_ms\" must be > 0"));
        }
        if self.server_info_timeout_ms > MAX_SERVER_INFO_TIMEOUT_MS {
            return Err(fmt!(
                ConfigError,
                "\"server_info_timeout_ms\" {} exceeds the hard cap of {} (1 hour)",
                self.server_info_timeout_ms,
                MAX_SERVER_INFO_TIMEOUT_MS
            ));
        }
        // `connect_timeout = 0` is the documented "OS default" sentinel in
        // static mode (rejected above in discovery mode). Cap the upper bound
        // so a typo can't pin a dialing thread for an hour.
        if self.connect_timeout_ms > MAX_CONNECT_TIMEOUT_MS {
            return Err(fmt!(
                ConfigError,
                "\"connect_timeout\" {} exceeds the hard cap of {} (1 hour)",
                self.connect_timeout_ms,
                MAX_CONNECT_TIMEOUT_MS
            ));
        }
        self.auth.validate()?;
        if self.token_provider.is_some() && !matches!(&self.auth, AuthMode::None) {
            return Err(fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
            ));
        }
        Ok(())
    }

    /// Returns `true` when this configuration uses coordinator discovery
    /// (`wss::discovery=...`) rather than static `addr=` endpoints.
    pub fn is_discovery(&self) -> bool {
        self.discovery.is_some()
    }

    /// Returns the configured coordinator `host:port` endpoints in discovery
    /// mode, or an empty slice in static `addr=` mode.
    pub fn discovery_addrs(&self) -> &[String] {
        &self.discovery_addrs
    }

    /// Scrub credential buffers (`auth`, `tls_roots_password`, and any
    /// discovery mTLS identity) in place using `zeroize`.
    pub fn zeroize_secrets(&mut self) {
        self.auth.zeroize_secrets();
        if let Some(pwd) = self.tls_roots_password.as_mut() {
            pwd.zeroize();
        }
        if let Some(disc) = self.discovery.as_mut()
            && let Some(id) = disc.tls.identity.as_mut()
        {
            id.zeroize();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn discovery_config(&self) -> Option<&DiscoveryConfig> {
        self.discovery.as_ref()
    }

    #[allow(dead_code)]
    pub(crate) fn has_questdb_auth(&self) -> bool {
        !matches!(self.auth, AuthMode::None) || self.token_provider.is_some()
    }

    pub(crate) fn failover_reconnect_rounds(&self) -> u32 {
        self.failover_max_attempts.saturating_sub(1)
    }

    /// Read-only view of the parsed endpoint list. The list is populated
    /// by [`from_conf`](Self::from_conf) and frozen for the lifetime of
    /// the config — this getter is the only public access path. Returns
    /// an empty slice in coordinator discovery mode.
    pub fn addrs(&self) -> &[Endpoint] {
        &self.addrs
    }

    /// Build the URL for the WebSocket upgrade against the endpoint at
    /// `idx` in [`addrs`](Self::addrs). Returns an empty string when `idx`
    /// is out of range (including in coordinator discovery mode where
    /// [`addrs`](Self::addrs) is empty).
    pub fn url_for(&self, idx: usize) -> String {
        let Some(ep) = self.addrs.get(idx) else {
            return String::new();
        };
        let scheme = if self.tls { "wss" } else { "ws" };
        // `{ep}` formats as `host:port` (or `[host]:port` for IPv6
        // literals), giving an unambiguous URL authority component.
        format!("{}://{}{}", scheme, ep, self.path)
    }

    /// First endpoint URL — convenience for single-addr configs. Returns an
    /// empty string in coordinator discovery mode.
    pub fn url(&self) -> String {
        self.url_for(0)
    }

    /// Build the negotiation headers as `(name, value)` pairs in the order
    /// the Java reference client emits them. Authorization is appended last
    /// when an auth mode is set.
    ///
    /// Most callers want [`Reader::from_config`](crate::egress::Reader::from_config)
    /// instead; this is exposed for inspecting the handshake the reader will
    /// send.
    ///
    /// # Secrets and side effects
    ///
    /// The `Authorization` value is the live credential: a Basic or Bearer
    /// header for static credentials, or `Bearer <token>` resolved from the
    /// configured [`token_provider`](Self::token_provider). Redact it before
    /// logging the result. With a token provider this call also runs the
    /// provider synchronously on the calling thread, so it can block, and an
    /// OIDC provider may perform a silent refresh and update its token store.
    /// The reader resolves its own token on every connect; the value returned
    /// here is not the one it sends.
    ///
    /// # Compatibility
    ///
    /// This returned a bare `Vec` before rotating token providers existed.
    /// Resolving a provider can fail, so it now returns [`Result`]; a config
    /// with no token provider never returns `Err`. Add `?` (or `.unwrap()` on a
    /// static-credential config) at the callsite.
    pub fn upgrade_headers(&self) -> Result<Vec<(&'static str, String)>> {
        self.upgrade_headers_with(|provider| provider.bearer_header())
    }

    /// Failover-only form: run a synchronous provider on the shared isolated
    /// worker and abandon the wait once the Execute-wide deadline expires.
    /// The provider itself may finish later, but single-flight isolation and
    /// the process-wide worker cap prevent reconnect rounds from accumulating
    /// one blocked thread apiece.
    pub(crate) fn upgrade_headers_until(
        &self,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<(&'static str, String)>> {
        self.upgrade_headers_with(|provider| provider.bearer_header_isolated_until(cancelled))
    }

    fn upgrade_headers_with(
        &self,
        resolve_provider: impl FnOnce(&crate::token_provider::TokenProvider) -> Result<String>,
    ) -> Result<Vec<(&'static str, String)>> {
        let mut headers = Vec::with_capacity(8);
        headers.push(("X-QWP-Max-Version", self.max_version.to_string()));
        if let Some(id) = &self.client_id {
            headers.push(("X-QWP-Client-Id", id.clone()));
        }
        // Always emit accept-encoding so the server knows what we'll handle;
        // raw-only today still benefits from being explicit. `level=N` is
        // only meaningful for zstd/auto; `Compression::accept_encoding`
        // drops it for `Raw`.
        headers.push((
            "X-QWP-Accept-Encoding",
            self.compression.accept_encoding(self.compression_level),
        ));
        if self.max_batch_rows > 0 {
            headers.push(("X-QWP-Max-Batch-Rows", self.max_batch_rows.to_string()));
        }
        // A rotating token provider (e.g. OIDC), pulled fresh here once per
        // endpoint walk, overrides any static basic/token auth. `bearer_header`
        // classifies provider acquisition/validation failures as retryable when
        // the callback can recover on its next invocation. An InvalidApiCall
        // from the callback denotes a contract violation and is re-coded to a
        // terminal ConfigError (`classify_provider_error`), so the reconnect
        // walk stops and reports it.
        // Server authentication rejection remains a separate terminal AuthError
        // produced by the handshake after header construction succeeds.
        if let Some(provider) = &self.token_provider {
            let header = resolve_provider(provider)?;
            headers.push(("Authorization", header));
        } else if let Some(v) = self.auth.header_value() {
            headers.push(("Authorization", v));
        }
        Ok(headers)
    }
}

/// Default `tls_ca` mirrors the ingress sender: prefer webpki roots if
/// the bundled-certs feature is on, fall back to OS roots, and finally
/// to `pem_file` (which forces the user to supply `tls_roots`). Keeps
/// `wss://` working out of the box on the common feature combos.
fn default_tls_ca() -> CertificateAuthority {
    #[cfg(feature = "tls-webpki-certs")]
    {
        CertificateAuthority::WebpkiRoots
    }
    #[cfg(all(not(feature = "tls-webpki-certs"), feature = "tls-native-certs"))]
    {
        CertificateAuthority::OsRoots
    }
    #[cfg(not(any(feature = "tls-webpki-certs", feature = "tls-native-certs")))]
    {
        CertificateAuthority::PemFile
    }
}

fn parse_value<T>(name: &str, raw: &str) -> Result<T>
where
    T: FromStr,
{
    raw.parse::<T>()
        .map_err(|_| fmt!(ConfigError, "Could not parse \"{}\" value: {:?}", name, raw))
}

fn parse_value_redacted<T>(name: &str, raw: &str, redact: bool) -> Result<T>
where
    T: FromStr,
{
    if redact {
        raw.parse::<T>()
            .map_err(|_| fmt!(ConfigError, "invalid value for '{name}'"))
    } else {
        parse_value(name, raw)
    }
}

fn parse_bool_redacted(name: &str, raw: &str, redact: bool) -> Result<bool> {
    match raw {
        "true" | "on" | "yes" | "1" => Ok(true),
        "false" | "off" | "no" | "0" => Ok(false),
        _ if redact => Err(fmt!(ConfigError, "invalid boolean value for '{name}'")),
        _ => Err(fmt!(
            ConfigError,
            "\"{}\" must be a boolean (got {:?})",
            name,
            raw
        )),
    }
}

/// Reject a CR (0x0D) or LF (0x0A) in `val`. Used by parse-time
/// handling of `client_id` and `zone` and re-applied by `validate()`
/// so that post-parse field mutation (the `pub` fields on
/// `ReaderConfig` allow it) can't smuggle CRLF into the WS upgrade
/// headers — header injection would otherwise be a one-liner from a
/// caller who built a config programmatically and then assigned a
/// hostile value.
fn reject_crlf(name: &str, val: &str) -> Result<()> {
    if val.contains('\n') || val.contains('\r') {
        return Err(fmt!(ConfigError, "\"{}\" must not contain CR or LF", name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn minimal_plain_conf() {
        let c = ReaderConfig::from_conf("ws::addr=localhost:9000").unwrap();
        assert_eq!(c.addrs.len(), 1);
        assert_eq!(c.addrs[0], Endpoint::new("localhost", 9000));
        assert!(!c.tls);
        assert_eq!(c.path, DEFAULT_PATH);
        assert_eq!(c.max_version, HIGHEST_KNOWN_VERSION);
        assert_eq!(c.compression, Compression::Raw);
        assert_eq!(c.url(), "ws://localhost:9000/read/v1");
    }

    #[test]
    fn tls_scheme_changes_url() {
        let c = ReaderConfig::from_conf("wss::addr=h:8443").unwrap();
        assert!(c.tls);
        assert_eq!(c.url(), "wss://h:8443/read/v1");
    }

    #[test]
    fn ws_scheme_is_plain() {
        let c = ReaderConfig::from_conf("ws::addr=localhost:9000").unwrap();
        assert!(!c.tls);
        assert_eq!(c.url(), "ws://localhost:9000/read/v1");
    }

    #[test]
    fn wss_scheme_is_tls() {
        let c = ReaderConfig::from_conf("wss::addr=h:8443").unwrap();
        assert!(c.tls);
        assert_eq!(c.url(), "wss://h:8443/read/v1");
    }

    #[test]
    fn unknown_scheme_rejected() {
        let err = ReaderConfig::from_conf("http::addr=h:1").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn missing_addr_rejected() {
        let err = ReaderConfig::from_conf("ws::path=/read/v1").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn unknown_key_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;mystery=x").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn basic_auth_in_conf() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;username=admin;password=quest").unwrap();
        assert_eq!(
            c.auth.header_value(),
            Some("Basic YWRtaW46cXVlc3Q=".to_string())
        );
    }

    #[test]
    fn bearer_in_conf() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;token=tok").unwrap();
        assert_eq!(c.auth.header_value(), Some("Bearer tok".to_string()));
    }

    #[test]
    fn auth_modes_mutually_exclusive() {
        let err =
            ReaderConfig::from_conf("ws::addr=h:1;username=u;password=p;token=t").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[cfg(not(feature = "sync-reader-zstd"))]
    #[test]
    fn compression_zstd_rejected_without_feature() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;compression=zstd").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = ReaderConfig::from_conf("ws::addr=h:1;compression=auto").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn compression_zstd_accepted_with_feature() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;compression=zstd").unwrap();
        assert_eq!(c.compression, Compression::Zstd);
        let c = ReaderConfig::from_conf("ws::addr=h:1;compression=auto").unwrap();
        assert_eq!(c.compression, Compression::Auto);
    }

    #[test]
    fn invalid_compression_value() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;compression=xyz").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn compression_level_default_is_one() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(c.compression_level, DEFAULT_COMPRESSION_LEVEL);
        assert_eq!(c.compression_level, 1);
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn compression_level_parses_and_is_emitted() {
        let c =
            ReaderConfig::from_conf("ws::addr=h:1;compression=zstd;compression_level=9").unwrap();
        assert_eq!(c.compression_level, 9);
        let headers = c.upgrade_headers().unwrap();
        let accept = headers
            .iter()
            .find(|(n, _)| *n == "X-QWP-Accept-Encoding")
            .expect("accept-encoding header present");
        assert_eq!(accept.1, "zstd;level=9");
    }

    #[cfg(feature = "sync-reader-zstd")]
    #[test]
    fn compression_level_emitted_for_auto() {
        let c =
            ReaderConfig::from_conf("ws::addr=h:1;compression=auto;compression_level=7").unwrap();
        let headers = c.upgrade_headers().unwrap();
        let accept = headers
            .iter()
            .find(|(n, _)| *n == "X-QWP-Accept-Encoding")
            .expect("accept-encoding header present");
        // First match wins per wire-egress.md §3 — zstd before raw.
        assert_eq!(accept.1, "zstd;level=7,raw");
    }

    #[test]
    fn compression_level_ignored_for_raw() {
        // Setting `compression_level` against `compression=raw` is harmless
        // (the spec says `level=N` only applies to zstd). The header value
        // collapses to the bare `raw` token.
        let c = ReaderConfig::from_conf("ws::addr=h:1;compression_level=15").unwrap();
        let headers = c.upgrade_headers().unwrap();
        let accept = headers
            .iter()
            .find(|(n, _)| *n == "X-QWP-Accept-Encoding")
            .expect("accept-encoding header present");
        assert_eq!(accept.1, "raw");
    }

    #[test]
    fn compression_level_out_of_range_rejected() {
        for bad in ["0", "23", "100"] {
            let err = ReaderConfig::from_conf(format!("ws::addr=h:1;compression_level={}", bad))
                .unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::ConfigError,
                "compression_level={} must be rejected",
                bad
            );
        }
    }

    #[test]
    fn compression_level_accepts_full_range() {
        for ok in [
            MIN_COMPRESSION_LEVEL,
            DEFAULT_COMPRESSION_LEVEL,
            MAX_COMPRESSION_LEVEL,
        ] {
            let c = ReaderConfig::from_conf(format!("ws::addr=h:1;compression_level={}", ok))
                .expect("level in-range");
            assert_eq!(c.compression_level, ok);
        }
    }

    #[test]
    fn target_parses() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;target=primary").unwrap();
        assert_eq!(c.target, Target::Primary);
    }

    #[test]
    fn multi_addr_parses() {
        let c = ReaderConfig::from_conf("ws::addr=h1:9000,h2:9001,h3,h4:9999;").unwrap();
        assert_eq!(c.addrs.len(), 4);
        assert_eq!(c.addrs[0], Endpoint::new("h1", 9000));
        assert_eq!(c.addrs[1], Endpoint::new("h2", 9001));
        assert_eq!(c.addrs[2], Endpoint::new("h3", 9000)); // default port
        assert_eq!(c.addrs[3], Endpoint::new("h4", 9999));
    }

    #[test]
    fn empty_addr_entry_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h1:9000,,h2:9001;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn target_invalid_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;target=leader").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn upgrade_headers_default() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        let h = c.upgrade_headers().unwrap();
        // Always emit max_version + accept-encoding; nothing else by default.
        assert_eq!(h.len(), 2);
        assert_eq!(h[0], ("X-QWP-Max-Version", "1".to_string()));
        assert_eq!(h[1], ("X-QWP-Accept-Encoding", "raw".to_string()));
    }

    #[test]
    fn upgrade_headers_full_set() {
        let c = ReaderConfig::from_conf(
            "ws::addr=h:1;client_id=app1;max_batch_rows=1000;username=u;password=p",
        )
        .unwrap();
        let h = c.upgrade_headers().unwrap();
        let names: Vec<_> = h.iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"X-QWP-Max-Version"));
        assert!(names.contains(&"X-QWP-Client-Id"));
        assert!(names.contains(&"X-QWP-Accept-Encoding"));
        assert!(names.contains(&"X-QWP-Max-Batch-Rows"));
        assert!(names.contains(&"Authorization"));
        assert!(!names.contains(&"X-QWP-Request-Durable-Ack"));

        // max_batch_rows omitted when 0.
        let c = ReaderConfig::from_conf("ws::addr=h:1;max_batch_rows=0").unwrap();
        let h = c.upgrade_headers().unwrap();
        assert!(h.iter().all(|(n, _)| *n != "X-QWP-Max-Batch-Rows"));
    }

    #[test]
    fn token_provider_rejects_static_auth() {
        // Combining a rotating provider with static auth from the config string is
        // a configuration error (mirrors the sender), not a silent override.
        let err = ReaderConfig::from_conf("wss::addr=h:1;username=u;password=p")
            .unwrap()
            .token_provider(|| Ok::<_, crate::Error>("tok".to_string()))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn validate_rejects_static_auth_added_after_token_provider() {
        // `auth` is public, so the validate-before-use contract must catch static
        // auth assigned after the provider setter has already accepted the config.
        let mut c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| Ok::<_, crate::Error>("tok".to_string()))
            .unwrap();
        c.auth = AuthMode::Bearer {
            token: "static".to_string(),
        };
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("token_provider"));
    }

    #[test]
    fn token_provider_pulled_fresh_each_header_resolution() {
        // Without static auth the provider is accepted and pulled fresh for each
        // endpoint walk's header resolution, so a rotated token reaches the next
        // reconnect walk.
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider({
                let counter = std::sync::Arc::clone(&counter);
                move || {
                    let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, crate::Error>(format!("tok-{n}"))
                }
            })
            .unwrap();
        let h = c.upgrade_headers().unwrap();
        let auth = h.iter().find(|(n, _)| *n == "Authorization").unwrap();
        assert_eq!(auth.1, "Bearer tok-0");
        // Re-invoked for the next endpoint walk.
        let h = c.upgrade_headers().unwrap();
        let auth = h.iter().find(|(n, _)| *n == "Authorization").unwrap();
        assert_eq!(auth.1, "Bearer tok-1");
    }

    #[test]
    fn token_provider_control_char_rejected() {
        // A CR/LF token (a header-injection vector) fails the handshake build.
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| Ok::<_, crate::Error>("bad\r\ntoken".to_string()))
            .unwrap();
        let err = c.upgrade_headers().unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
    }

    #[test]
    fn token_provider_error_is_retryable() {
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| {
                Err::<String, _>(crate::Error::new(crate::ErrorCode::AuthError, "no token"))
            })
            .unwrap();
        let err = c.upgrade_headers().unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
    }

    #[test]
    fn token_provider_transient_error_stays_failover_eligible() {
        // A transient provider error (SocketError, e.g. an OIDC silent-refresh
        // network blip) must stay a SocketError — which the reader's failover
        // treats as retry-eligible — instead of being force-mapped to a terminal
        // AuthError that would kill a long-lived reader on a momentary blip.
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| {
                Err::<String, _>(crate::Error::new(crate::ErrorCode::SocketError, "blip"))
            })
            .unwrap();
        let err = c.upgrade_headers().unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);

        // A non-socket provider error is still acquisition-local: the callback can
        // recover on a later invocation, so failover must poll it again too.
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| {
                Err::<String, _>(crate::Error::new(crate::ErrorCode::ConfigError, "bad"))
            })
            .unwrap();
        let err = c.upgrade_headers().unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn upgrade_header_classification_preserves_oidc_detail() {
        let c = ReaderConfig::from_conf("wss::addr=h:1")
            .unwrap()
            .token_provider(|| {
                Err::<String, _>(crate::oidc::OidcError::interaction_required("sign in"))
            })
            .unwrap();

        let err = c.upgrade_headers().unwrap_err();
        assert_eq!(err.code(), ErrorCode::SocketError);
        assert_eq!(
            err.oidc_error().map(crate::oidc::OidcError::kind),
            Some(crate::oidc::OidcErrorKind::InteractionRequired)
        );
    }

    #[test]
    fn path_must_start_with_slash() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;path=read/v1").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn default_port_when_omitted() {
        let c = ReaderConfig::from_conf("ws::addr=localhost").unwrap();
        assert_eq!(c.addrs[0].port, 9000);
    }

    #[test]
    fn invalid_port_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:notaport").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn port_zero_rejected() {
        // Port 0 means "let the OS pick" for *listeners*; for an
        // outbound connect target it's nonsense. Parse-time rejection
        // gives a precise diagnostic instead of a downstream
        // EADDRNOTAVAIL / ECONNREFUSED with a misleading message.
        let err = ReaderConfig::from_conf("ws::addr=h:0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("Port 0"),
            "diagnostic must name the offending value; got: {}",
            err.msg()
        );
        // Reject when port 0 is one of several entries, too —
        // partial-zero lists shouldn't slip past.
        let err = ReaderConfig::from_conf("ws::addr=a:9000,b:0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        // And in the IPv6-bracketed path (which funnels through the
        // same `port_str.parse()` site).
        let err = ReaderConfig::from_conf("ws::addr=[::1]:0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn tls_keys_with_plain_scheme_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;tls_roots=/tmp/x").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = ReaderConfig::from_conf("ws::addr=h:1;tls_ca=pem_file").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    // `tls_verify=unsafe_off` is gated by the `insecure-skip-verify`
    // crate feature. The feature gate has to be enforced by `validate()`
    // (not just at parse time) because the field is `pub`: a caller can
    // build a clean config via `from_conf` and then assign
    // `cfg.tls_verify = TlsVerify::UnsafeOff` directly. The TLS builder
    // silently downgrades to the default verifier when the feature is
    // off, so without the validate-time check the caller's explicit
    // "off" intent would be lost without diagnostic.
    #[cfg(not(feature = "insecure-skip-verify"))]
    #[test]
    fn validate_rejects_unsafe_off_when_feature_disabled() {
        // Parse-time rejection: the existing behaviour, still in place.
        let err = ReaderConfig::from_conf("wss::addr=h:1;tls_verify=unsafe_off").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("insecure-skip-verify"),
            "msg: {}",
            err.msg()
        );

        // Post-parse mutation: builds a clean config first, then flips
        // the field. Without the re-check in `validate()` this path
        // would pass silently.
        let mut cfg = ReaderConfig::from_conf("wss::addr=h:1").unwrap();
        assert_eq!(cfg.tls_verify, TlsVerify::On);
        cfg.tls_verify = TlsVerify::UnsafeOff;
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("insecure-skip-verify"),
            "msg: {}",
            err.msg()
        );
    }

    #[cfg(feature = "insecure-skip-verify")]
    #[test]
    fn validate_accepts_unsafe_off_when_feature_enabled() {
        // Mirror of `validate_rejects_unsafe_off_when_feature_disabled`
        // — pins that the feature gate only fires in the off direction.
        let cfg = ReaderConfig::from_conf("wss::addr=h:1;tls_verify=unsafe_off").unwrap();
        assert_eq!(cfg.tls_verify, TlsVerify::UnsafeOff);
        cfg.validate()
            .expect("unsafe_off must pass validate when feature is on");
    }

    #[test]
    fn tls_roots_password_without_tls_roots_rejected() {
        // The password unlocks the keystore at `tls_roots`. Setting
        // the password without naming the file is meaningless and
        // would silently fall back to the default trust source —
        // not what the caller asked for.
        let err = ReaderConfig::from_conf("wss::addr=h:1;tls_roots_password=secret").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("tls_roots_password") && err.msg().contains("tls_roots"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn tls_roots_password_without_tls_scheme_rejected() {
        // `ws::` is plaintext — no TLS to configure. Reject all TLS
        // knobs (`tls_roots`, `tls_roots_password`, etc.) the same
        // way, with the same scheme-mismatch diagnostic.
        let err =
            ReaderConfig::from_conf("ws::addr=h:1;tls_roots=/tmp/r;tls_roots_password=secret")
                .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn tls_roots_password_with_tls_roots_accepted() {
        let c = ReaderConfig::from_conf(
            "wss::addr=h:1;tls_roots=/path/to/store.jks;tls_roots_password=secret",
        )
        .unwrap();
        assert_eq!(c.tls_ca, CertificateAuthority::PemFile);
        assert_eq!(c.tls_roots_password.as_deref(), Some("secret"));
    }

    #[test]
    fn tls_roots_implies_pem_file_ca() {
        let c = ReaderConfig::from_conf("wss::addr=h:1;tls_roots=/path/to/roots.pem").unwrap();
        assert_eq!(c.tls_ca, CertificateAuthority::PemFile);
        assert_eq!(
            c.tls_roots.as_deref(),
            Some(std::path::Path::new("/path/to/roots.pem"))
        );
    }

    #[test]
    fn tls_roots_with_conflicting_ca_rejected() {
        #[cfg(feature = "tls-webpki-certs")]
        {
            let err = ReaderConfig::from_conf("wss::addr=h:1;tls_ca=webpki_roots;tls_roots=/tmp/x")
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }
    }

    #[test]
    fn tls_ca_pem_file_explicit() {
        let c =
            ReaderConfig::from_conf("wss::addr=h:1;tls_ca=pem_file;tls_roots=/tmp/r.pem").unwrap();
        assert_eq!(c.tls_ca, CertificateAuthority::PemFile);
    }

    #[test]
    fn tls_ca_invalid_value_rejected() {
        let err = ReaderConfig::from_conf("wss::addr=h:1;tls_ca=mystery").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[cfg(feature = "tls-webpki-certs")]
    #[test]
    fn tls_ca_webpki_roots_default() {
        let c = ReaderConfig::from_conf("wss::addr=h:1").unwrap();
        assert_eq!(c.tls_ca, CertificateAuthority::WebpkiRoots);
        assert_eq!(c.tls_roots, None);
    }

    #[test]
    fn durable_ack_key_rejected() {
        // `durable_ack` is an ingress-spec carryover with no egress
        // semantic — the key was removed from the egress connect string
        // (spec §3 lists exactly four C->S headers; the corresponding
        // X-QWP-Request-Durable-Ack header was also removed). A connect
        // string still carrying the key now fails parsing rather than
        // being silently honoured.
        let err = ReaderConfig::from_conf("ws::addr=h:1;durable_ack=true").unwrap_err();
        assert!(
            err.msg().to_lowercase().contains("durable_ack")
                || err.msg().to_lowercase().contains("unknown")
        );
    }

    #[test]
    fn failover_defaults() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert!(c.failover);
        assert_eq!(c.failover_max_attempts, DEFAULT_FAILOVER_MAX_ATTEMPTS);
        assert_eq!(
            c.failover_backoff_initial_ms,
            DEFAULT_FAILOVER_BACKOFF_INITIAL_MS
        );
        assert_eq!(c.failover_backoff_max_ms, DEFAULT_FAILOVER_BACKOFF_MAX_MS);
    }

    #[test]
    fn failover_keys_parsed() {
        let c = ReaderConfig::from_conf(
            "ws::addr=h:1;failover=off;failover_max_attempts=3;failover_backoff_initial_ms=100;failover_backoff_max_ms=2000",
        )
        .unwrap();
        assert!(!c.failover);
        assert_eq!(c.failover_max_attempts, 3);
        assert_eq!(c.failover_backoff_initial_ms, 100);
        assert_eq!(c.failover_backoff_max_ms, 2000);
    }

    #[test]
    fn failover_backoff_initial_zero_disables_sleep() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;failover_backoff_initial_ms=0").unwrap();
        assert_eq!(c.failover_backoff_initial_ms, 0);
        assert_eq!(c.failover_backoff_max_ms, DEFAULT_FAILOVER_BACKOFF_MAX_MS);
    }

    #[test]
    fn failover_backoff_max_below_initial_rejected() {
        let err = ReaderConfig::from_conf(
            "ws::addr=h:1;failover_backoff_initial_ms=500;failover_backoff_max_ms=100",
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn failover_invalid_attempts_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;failover_max_attempts=abc").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn failover_max_attempts_above_cap_rejected() {
        let conf = format!(
            "ws::addr=h:1;failover_max_attempts={}",
            MAX_FAILOVER_MAX_ATTEMPTS + 1
        );
        let err = ReaderConfig::from_conf(&conf).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("exceeds the hard cap"));
    }

    #[test]
    fn failover_max_attempts_at_cap_accepted() {
        let conf = format!(
            "ws::addr=h:1;failover_max_attempts={}",
            MAX_FAILOVER_MAX_ATTEMPTS
        );
        let c = ReaderConfig::from_conf(&conf).unwrap();
        assert_eq!(c.failover_max_attempts, MAX_FAILOVER_MAX_ATTEMPTS);
    }

    #[test]
    fn failover_backoff_max_above_cap_rejected() {
        // N6 regression guard: a misconfigured `failover_backoff_max_ms`
        // beyond `MAX_FAILOVER_BACKOFF_MAX_MS` (1 hour) must be
        // rejected at parse time so a failover storm can't burn
        // multi-hour `thread::sleep` calls inside the cursor.
        let conf = format!(
            "ws::addr=h:1;failover_backoff_initial_ms=1;failover_backoff_max_ms={}",
            MAX_FAILOVER_BACKOFF_MAX_MS + 1
        );
        let err = ReaderConfig::from_conf(&conf).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("exceeds the hard cap"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn failover_backoff_max_at_cap_accepted() {
        let conf = format!(
            "ws::addr=h:1;failover_backoff_initial_ms=1;failover_backoff_max_ms={}",
            MAX_FAILOVER_BACKOFF_MAX_MS
        );
        let c = ReaderConfig::from_conf(&conf).unwrap();
        assert_eq!(c.failover_backoff_max_ms, MAX_FAILOVER_BACKOFF_MAX_MS);
    }

    // --- zone / auth_timeout_ms / failover_max_duration_ms (failover.md §1.1, §11.9.1) ---

    #[test]
    fn zone_unset_is_none_by_default() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(c.zone, None);
    }

    #[test]
    fn zone_parses() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;zone=eu-west-1a").unwrap();
        assert_eq!(c.zone.as_deref(), Some("eu-west-1a"));
    }

    #[test]
    fn zone_empty_or_whitespace_normalises_to_none() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;zone=").unwrap();
        assert_eq!(c.zone, None, "empty value collapses to unset");
        let c = ReaderConfig::from_conf("ws::addr=h:1;zone=   ").unwrap();
        assert_eq!(c.zone, None, "whitespace-only collapses to unset");
    }

    #[test]
    fn zone_trims_value() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;zone=  eu-west-1a  ").unwrap();
        assert_eq!(c.zone.as_deref(), Some("eu-west-1a"));
    }

    #[test]
    fn zone_rejects_cr_lf() {
        // CRLF in a zone value would smuggle into log lines and any
        // header that re-serialises it. Reject up front.
        let err = ReaderConfig::from_conf("ws::addr=h:1;zone=eu\nwest").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = ReaderConfig::from_conf("ws::addr=h:1;zone=eu\rwest").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn auth_timeout_defaults_to_15s() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(c.auth_timeout_ms, DEFAULT_AUTH_TIMEOUT_MS);
        assert_eq!(DEFAULT_AUTH_TIMEOUT_MS, 15_000);
    }

    #[test]
    fn auth_timeout_parses() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;auth_timeout_ms=3000").unwrap();
        assert_eq!(c.auth_timeout_ms, 3_000);
    }

    #[test]
    fn auth_timeout_zero_rejected() {
        // No "unbounded" sentinel — 0 is misconfiguration. Pinning a
        // thread waiting on a single peer indefinitely is what we're
        // trying to *avoid* with this knob.
        let err = ReaderConfig::from_conf("ws::addr=h:1;auth_timeout_ms=0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("auth_timeout_ms"), "msg: {}", err.msg());
    }

    #[test]
    fn auth_timeout_above_cap_rejected() {
        let conf = format!("ws::addr=h:1;auth_timeout_ms={}", MAX_AUTH_TIMEOUT_MS + 1);
        let err = ReaderConfig::from_conf(&conf).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("exceeds the hard cap"));
    }

    #[test]
    fn auth_timeout_at_cap_accepted() {
        let conf = format!("ws::addr=h:1;auth_timeout_ms={}", MAX_AUTH_TIMEOUT_MS);
        let c = ReaderConfig::from_conf(&conf).unwrap();
        assert_eq!(c.auth_timeout_ms, MAX_AUTH_TIMEOUT_MS);
    }

    #[test]
    fn connect_timeout_defaults_to_os_default() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(
            c.connect_timeout_ms, 0,
            "default is the OS-default dial (0)"
        );
    }

    #[test]
    fn connect_timeout_parses_from_connect_string() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;connect_timeout=250").unwrap();
        assert_eq!(c.connect_timeout_ms, 250);
    }

    #[test]
    fn connect_timeout_zero_is_os_default() {
        // `0` is the documented sentinel for "no client connect timeout";
        // must not be rejected.
        let c = ReaderConfig::from_conf("ws::addr=h:1;connect_timeout=0").unwrap();
        assert_eq!(c.connect_timeout_ms, 0);
    }

    #[test]
    fn connect_timeout_at_cap_accepted() {
        let conf = format!("ws::addr=h:1;connect_timeout={}", MAX_CONNECT_TIMEOUT_MS);
        let c = ReaderConfig::from_conf(&conf).unwrap();
        assert_eq!(c.connect_timeout_ms, MAX_CONNECT_TIMEOUT_MS);
    }

    #[test]
    fn connect_timeout_above_cap_rejected() {
        let conf = format!(
            "ws::addr=h:1;connect_timeout={}",
            MAX_CONNECT_TIMEOUT_MS + 1
        );
        let err = ReaderConfig::from_conf(&conf).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("connect_timeout"), "msg: {}", err.msg());
    }

    // --- query_timeout_ms (per-query timeout default) ---

    #[test]
    fn query_timeout_defaults_to_none() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(
            c.query_timeout_ms, 0,
            "default must leave queries under the server-wide query.timeout"
        );
        assert_eq!(DEFAULT_QUERY_TIMEOUT_MS, 0);
    }

    #[test]
    fn query_timeout_parses_from_connect_string() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;query_timeout_ms=600000").unwrap();
        assert_eq!(c.query_timeout_ms, 600_000);
    }

    #[test]
    fn query_timeout_zero_is_no_timeout() {
        // `0` is the documented sentinel for "send no timeout_ms". The
        // server rejects a zero on the wire, so the client must express
        // "none" by omitting the field, never by sending 0.
        let c = ReaderConfig::from_conf("ws::addr=h:1;query_timeout_ms=0").unwrap();
        assert_eq!(c.query_timeout_ms, 0);
    }

    #[test]
    fn query_timeout_has_no_ceiling() {
        // Deliberate: the server applies no ceiling either, and a dbt-style
        // transform legitimately wants longer than `query.timeout`. A cap
        // here would silently cut such a query short.
        let c = ReaderConfig::from_conf("ws::addr=h:1;query_timeout_ms=86400000").unwrap();
        assert_eq!(c.query_timeout_ms, 86_400_000);
    }

    #[test]
    fn query_timeout_non_numeric_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=h:1;query_timeout_ms=soon").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("query_timeout_ms"),
            "msg must name the key: {}",
            err.msg()
        );
    }

    #[test]
    fn query_timeout_negative_rejected() {
        // The field is an unsigned varint on the wire; a negative value is
        // a `STATUS_PARSE_ERROR` at the server, so reject it at parse time.
        let err = ReaderConfig::from_conf("ws::addr=h:1;query_timeout_ms=-1").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn failover_max_duration_defaults_to_30s() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(c.failover_max_duration_ms, DEFAULT_FAILOVER_MAX_DURATION_MS);
        assert_eq!(DEFAULT_FAILOVER_MAX_DURATION_MS, 30_000);
    }

    #[test]
    fn failover_max_duration_parses() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;failover_max_duration_ms=60000").unwrap();
        assert_eq!(c.failover_max_duration_ms, 60_000);
    }

    #[test]
    fn failover_max_duration_zero_is_unbounded() {
        // `0` is the documented sentinel for "no wall-clock cap" per
        // wire-egress.md §11.9.1. Must not be rejected.
        let c = ReaderConfig::from_conf("ws::addr=h:1;failover_max_duration_ms=0").unwrap();
        assert_eq!(c.failover_max_duration_ms, 0);
    }

    #[test]
    fn failover_max_duration_above_cap_rejected() {
        let conf = format!(
            "ws::addr=h:1;failover_max_duration_ms={}",
            MAX_FAILOVER_MAX_DURATION_MS + 1
        );
        let err = ReaderConfig::from_conf(&conf).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("exceeds the hard cap"));
    }

    // --- server_info_timeout_ms (programmatic-only; not parsed from connect-string) ---

    #[test]
    fn server_info_timeout_defaults_to_5s() {
        let c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        assert_eq!(c.server_info_timeout_ms, DEFAULT_SERVER_INFO_TIMEOUT_MS);
        assert_eq!(DEFAULT_SERVER_INFO_TIMEOUT_MS, 5_000);
    }

    #[test]
    fn server_info_timeout_is_not_parsed_from_connect_string() {
        // Java parity: `withServerInfoTimeout` is programmatic-only. The
        // connect-string key MUST be rejected (covered by the generic
        // "unknown config key" branch) so a user typo doesn't get
        // silently ignored.
        let err = ReaderConfig::from_conf("ws::addr=h:1;server_info_timeout_ms=1000").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("Unknown config key"),
            "msg: {}",
            err.msg()
        );
    }

    // --- reserved per-category server-error policy keys ---
    //
    // Java parity (design/qwp-cursor-error-api.md): `on_server_error`,
    // `on_schema_error`, `on_parse_error`, `on_internal_error`,
    // `on_security_error`, `on_write_error` are reserved so the same
    // connect string can be shared between language clients regardless
    // of which side has wired the policy resolver. The reader parser
    // accepts the keys without inspecting the values.

    const RESERVED_ON_ERROR_KEYS: &[&str] = &[
        "on_server_error",
        "on_schema_error",
        "on_parse_error",
        "on_internal_error",
        "on_security_error",
        "on_write_error",
    ];

    #[test]
    fn reserved_on_error_policy_keys_all_together_are_accepted_silently() {
        let conf = "ws::addr=h:1\
            ;on_server_error=halt\
            ;on_schema_error=drop\
            ;on_parse_error=halt\
            ;on_internal_error=halt\
            ;on_security_error=halt\
            ;on_write_error=drop";
        let c = ReaderConfig::from_conf(conf).unwrap();
        assert_eq!(c.addrs.len(), 1);
        assert_eq!(c.addrs[0].host, "h");
        assert_eq!(c.addrs[0].port, 1);
    }

    #[test]
    fn reserved_on_error_policy_keys_each_accepted_individually() {
        for key in RESERVED_ON_ERROR_KEYS {
            let conf = format!("ws::addr=h:1;{key}=halt");
            ReaderConfig::from_conf(&conf)
                .unwrap_or_else(|e| panic!("expected {key:?} to parse, got {}", e.msg()));
        }
    }

    #[test]
    fn reserved_on_error_policy_keys_accept_any_value_without_validation() {
        // The spec value alphabet is `halt|drop` (plus `auto` for the
        // global `on_server_error`), but the reader does not validate
        // because validation would defeat the cross-language
        // forward-compat purpose: a newer client may use values this
        // reader has never heard of (e.g. `dlq`) and we must still
        // accept the connect string.
        for key in RESERVED_ON_ERROR_KEYS {
            for val in ["halt", "drop", "auto", "anything", ""] {
                let conf = format!("ws::addr=h:1;{key}={val}");
                ReaderConfig::from_conf(&conf)
                    .unwrap_or_else(|e| panic!("expected {key}={val:?} to parse, got {}", e.msg()));
            }
        }
    }

    #[test]
    fn reserved_on_error_policy_keys_do_not_swallow_other_settings() {
        // Make sure adding the reserved keys does not interfere with
        // the surrounding parser state (e.g. by accidentally consuming
        // the next key/value pair).
        let conf = "ws::addr=h:1;on_schema_error=drop;target=primary;zone=eu-1";
        let c = ReaderConfig::from_conf(conf).unwrap();
        assert_eq!(c.target, Target::Primary);
        assert_eq!(c.zone.as_deref(), Some("eu-1"));
    }

    #[test]
    fn reserved_on_error_policy_keys_typo_still_rejected() {
        // Guard against accidentally widening the match to a prefix:
        // a near-miss must still hit the "unknown config key" branch.
        for typo in [
            "on_server_err",
            "on_schema_errors",
            "on_parse",
            "On_Write_Error",
        ] {
            let conf = format!("ws::addr=h:1;{typo}=halt");
            let err = ReaderConfig::from_conf(&conf)
                .err()
                .unwrap_or_else(|| panic!("expected {typo:?} to be rejected"));
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                err.msg().contains("Unknown config key"),
                "typo {typo:?}: msg: {}",
                err.msg()
            );
        }
    }

    // --- reserved `buffer_pool_size` key ---
    //
    // Java parity (QwpQueryClient.java:505-512): sizes the I/O thread's
    // decoded-batch pool. Rust egress is sync/pull-based and has no
    // such pool, so the key is accepted without inspecting the value
    // (see comment in `from_conf`).

    #[test]
    fn reserved_buffer_pool_size_accepts_any_value_without_validation() {
        // Spec range is `>= 1`, but a stricter reader would defeat the
        // forward-compat purpose: refuse nothing the Java side would
        // accept, and refuse nothing it would reject either (the
        // ignored knob is the user's contract).
        for val in ["1", "4", "1024", "0", "-1", "not-a-number", ""] {
            let conf = format!("ws::addr=h:1;buffer_pool_size={val}");
            ReaderConfig::from_conf(&conf).unwrap_or_else(|e| {
                panic!(
                    "expected buffer_pool_size={val:?} to parse, got {}",
                    e.msg()
                )
            });
        }
    }

    #[test]
    fn reserved_buffer_pool_size_does_not_swallow_other_settings() {
        let conf = "ws::addr=h:1;buffer_pool_size=8;target=replica;zone=us-2";
        let c = ReaderConfig::from_conf(conf).unwrap();
        assert_eq!(c.target, Target::Replica);
        assert_eq!(c.zone.as_deref(), Some("us-2"));
    }

    // --- cross-role connect-string portability ---

    #[test]
    fn egress_silently_accepts_every_ingress_only_key() {
        // A connect string tuned for the ingress sender (or written
        // for both roles in a multi-role app) must parse on the egress
        // reader. We do not inspect values — the egress role doesn't
        // care what the sender will eventually do with them.
        for key in INGRESS_ONLY_CONFIG_KEYS {
            for val in ["1", "off", "anything", ""] {
                let conf = format!("ws::addr=h:1;{key}={val}");
                ReaderConfig::from_conf(&conf).unwrap_or_else(|e| {
                    panic!(
                        "expected egress to silently accept ingress-only \
                         key {key}={val:?}, got {}",
                        e.msg()
                    )
                });
            }
        }
    }

    #[test]
    fn egress_silently_accepts_owned_by() {
        // A sender names the owner of the tables it auto-creates with
        // `owned_by`. A reader creates none, so it ignores the key, and a
        // `QuestDb` pool's connect string still opens readers. Pinned on its
        // own: the test above walks `INGRESS_ONLY_CONFIG_KEYS`, so it cannot
        // notice the key dropping out of that list.
        let c = ReaderConfig::from_conf("ws::addr=h:9000;owned_by=team_a;target=primary").unwrap();
        assert_eq!(c.target, Target::Primary);
    }

    #[test]
    fn egress_rejects_removed_in_flight_keys() {
        // `in_flight_window` and `max_in_flight` are not configuration keys
        // anywhere in the client, so the cross-role tolerance above does not
        // extend to them: the egress reader rejects them as unknown, exactly
        // like the ingress sender. Keeping them out of
        // `INGRESS_ONLY_CONFIG_KEYS` is what this test pins down.
        for key in ["in_flight_window", "max_in_flight"] {
            let conf = format!("ws::addr=h:1;{key}=8");
            let err = ReaderConfig::from_conf(&conf).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError, "key: {key}");
            assert!(
                err.msg().contains(&format!("Unknown config key \"{key}\"")),
                "key: {key}, msg: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn egress_accepts_full_ingress_connect_string_unchanged() {
        // End-to-end portability smoke test: a representative
        // ingress-flavoured connect string with multiple ingress-only
        // keys interleaved with shared ones parses cleanly on the
        // egress reader without losing the shared knobs along the way.
        let conf = "ws::addr=h:9000\
            ;username=u;password=p\
            ;init_buf_size=65536;max_buf_size=1048576;max_name_len=127\
            ;auto_flush=off;auto_flush_rows=1000\
            ;protocol_version=2\
            ;tls_verify=on\
            ;target=primary;zone=eu-west-1a";
        let c = ReaderConfig::from_conf(conf).unwrap();
        assert_eq!(c.addrs.len(), 1);
        assert_eq!(c.addrs[0], Endpoint::new("h", 9000));
        assert_eq!(c.target, Target::Primary);
        assert_eq!(c.zone.as_deref(), Some("eu-west-1a"));
        // Shared auth knobs survive the ingress-only key mixture.
        assert!(matches!(c.auth, AuthMode::Basic { .. }));
    }

    #[test]
    fn reserved_buffer_pool_size_typo_still_rejected() {
        for typo in [
            "buffer_pool",
            "buffer_pool_sizes",
            "Buffer_Pool_Size",
            "buffer_size",
        ] {
            let conf = format!("ws::addr=h:1;{typo}=4");
            let err = ReaderConfig::from_conf(&conf)
                .err()
                .unwrap_or_else(|| panic!("expected {typo:?} to be rejected"));
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                err.msg().contains("Unknown config key"),
                "typo {typo:?}: msg: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn server_info_timeout_zero_rejected_by_validate() {
        // Programmatic mutation past the default — `validate()` is the
        // safety net before `Reader::from_config` opens any socket.
        let mut c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        c.server_info_timeout_ms = 0;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("server_info_timeout_ms"));
    }

    #[test]
    fn server_info_timeout_above_cap_rejected_by_validate() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        c.server_info_timeout_ms = MAX_SERVER_INFO_TIMEOUT_MS + 1;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("exceeds the hard cap"));
    }

    #[test]
    fn server_info_timeout_at_cap_accepted() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:1").unwrap();
        c.server_info_timeout_ms = MAX_SERVER_INFO_TIMEOUT_MS;
        c.validate().unwrap();
    }

    #[test]
    fn addrs_above_cap_rejected() {
        // N5 regression guard: enforce `MAX_ADDRS` so the
        // address-rotation arithmetic in
        // `Reader::reconnect_with_failover` is provably free of usize
        // overflow on 32-bit targets.
        let mut addr = String::from("ws::addr=");
        for i in 0..(MAX_ADDRS + 1) {
            if i > 0 {
                addr.push(',');
            }
            addr.push_str(&format!("h{}:9000", i));
        }
        let err = ReaderConfig::from_conf(&addr).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("exceeds the hard cap"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn failover_max_attempts_zero_rejected() {
        // Matches Java QwpQueryClient.java:401 — `failover_max_attempts must be >= 1`.
        // Users who want failover entirely off should set `failover=off`.
        let err = ReaderConfig::from_conf("ws::addr=h:1;failover_max_attempts=0").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("failover_max_attempts"),
            "msg: {}",
            err.msg()
        );
    }

    #[test]
    fn failover_max_attempts_counts_initial_execute_attempt() {
        let c = ReaderConfig::from_conf("ws::addr=h:1;failover_max_attempts=1").unwrap();
        assert_eq!(c.failover_reconnect_rounds(), 0);

        let c = ReaderConfig::from_conf("ws::addr=h:1;failover_max_attempts=8").unwrap();
        assert_eq!(c.failover_reconnect_rounds(), 7);
    }

    #[test]
    fn endpoint_display_common_cases() {
        // Hostnames and IPv4 literals format unbracketed — `host:port`
        // is the path users will actually see in connect strings,
        // logs, and `FailoverResetEvent` output. This is the contract the
        // failover doctest and example rely on.
        assert_eq!(
            Endpoint::new("localhost", 9000).to_string(),
            "localhost:9000"
        );
        assert_eq!(Endpoint::new("db-a", 9000).to_string(), "db-a:9000");
        assert_eq!(
            Endpoint::new("127.0.0.1", 9000).to_string(),
            "127.0.0.1:9000"
        );
        // Round-trip into a connect string parser: an Endpoint
        // formatted via Display must parse back into an
        // equal-by-value Endpoint, which keeps log lines and
        // diagnostic output safe to feed back into a new connect
        // string without quoting/escaping bookkeeping.
        let ep = Endpoint::new("example.com", 1234);
        let conf = format!("ws::addr={}", ep);
        let parsed = ReaderConfig::from_conf(&conf).expect("parse round-trip");
        assert_eq!(parsed.addrs(), &[ep]);
    }

    #[test]
    fn endpoint_display_ipv6_brackets() {
        // IPv6 literals contain `:` and would otherwise produce an
        // ambiguous `host:port` collision. Bracketing follows
        // RFC 3986 §3.2.2 (`IP-literal`).
        assert_eq!(Endpoint::new("::1", 9000).to_string(), "[::1]:9000");
        assert_eq!(
            Endpoint::new("2001:db8::1", 443).to_string(),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn ipv6_addr_parses_with_explicit_port() {
        let c = ReaderConfig::from_conf("ws::addr=[::1]:9000").unwrap();
        assert_eq!(c.addrs.len(), 1);
        // Stored host is bare; brackets re-applied only by Display.
        assert_eq!(c.addrs[0], Endpoint::new("::1", 9000));
        assert_eq!(c.url_for(0), "ws://[::1]:9000/read/v1");
    }

    #[test]
    fn ipv6_addr_default_port() {
        let c = ReaderConfig::from_conf("ws::addr=[2001:db8::1]").unwrap();
        assert_eq!(c.addrs[0], Endpoint::new("2001:db8::1", 9000));
        assert_eq!(c.url_for(0), "ws://[2001:db8::1]:9000/read/v1");
    }

    #[test]
    fn ipv6_addr_in_multi_addr_list() {
        let c = ReaderConfig::from_conf("ws::addr=[::1]:9000,h2:9001,[2001:db8::5]").unwrap();
        assert_eq!(c.addrs.len(), 3);
        assert_eq!(c.addrs[0], Endpoint::new("::1", 9000));
        assert_eq!(c.addrs[1], Endpoint::new("h2", 9001));
        assert_eq!(c.addrs[2], Endpoint::new("2001:db8::5", 9000));
    }

    #[test]
    fn ipv6_addr_missing_close_bracket_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=[::1:9000").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn ipv6_addr_garbage_after_bracket_rejected() {
        let err = ReaderConfig::from_conf("ws::addr=[::1]junk").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn unbracketed_ipv6_rejected() {
        for bad in [
            "ws::addr=::1",
            "ws::addr=::1:9000",
            "ws::addr=2001:db8::1",
            "ws::addr=fe80::1%eth0",
            "ws::addr=h1:9000,::1:9001",
        ] {
            let err = ReaderConfig::from_conf(bad).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::ConfigError,
                "expected reject for {bad:?}"
            );
            let msg = err.msg();
            assert!(
                msg.contains("multiple ':'") || msg.contains("bracketed"),
                "expected diagnostic to mention bracketing, got {msg:?}"
            );
        }
    }

    #[test]
    fn single_colon_host_port_still_accepted() {
        let c = ReaderConfig::from_conf("ws::addr=h1:9000").unwrap();
        assert_eq!(c.addrs[0], Endpoint::new("h1", 9000));
    }

    #[test]
    fn url_for_uses_endpoint_display() {
        // `url_for` was migrated to format via `{ep}`. Lock the
        // common-case URL string so the migration didn't introduce
        // a regression for the predominant non-IPv6 path users see.
        let c = ReaderConfig::from_conf("ws::addr=db-a:9000;path=/exec").unwrap();
        assert_eq!(c.url_for(0), "ws://db-a:9000/exec");
    }

    #[test]
    fn validate_accepts_parsed_default_config() {
        let c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.validate().expect("a freshly-parsed config must validate");
    }

    #[test]
    fn validate_rejects_post_parse_backoff_overflow() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.failover_backoff_max_ms = u64::MAX;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("failover_backoff_max_ms"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn validate_rejects_post_parse_max_attempts_overflow() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.failover_max_attempts = MAX_FAILOVER_MAX_ATTEMPTS + 1;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn validate_rejects_post_parse_max_attempts_zero() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.failover_max_attempts = 0;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn validate_accepts_post_parse_backoff_zero_initial() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.failover_backoff_initial_ms = 0;
        c.validate().unwrap();
    }

    #[test]
    fn validate_rejects_post_parse_backoff_inversion() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.failover_backoff_initial_ms = 1000;
        c.failover_backoff_max_ms = 50;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn validate_rejects_post_parse_max_version_out_of_range() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.max_version = 0;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        c.max_version = HIGHEST_KNOWN_VERSION + 1;
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    // ---------------------------------------------------------------
    // Post-parse string-field mutation: the parse-time CRLF /
    // control-byte guards must be re-applied by `validate()` so that
    // a hostile or careless caller can't bypass them by mutating the
    // `pub` fields after a clean `from_conf`. The threat is HTTP
    // header injection into the WS upgrade.
    // ---------------------------------------------------------------

    #[test]
    fn validate_rejects_post_parse_client_id_with_crlf() {
        // Clean parse, then mutate to inject a CRLF + a forged
        // Authorization line into the X-QuestDB-Client-Id header.
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.client_id = Some("foo\r\nAuthorization: Bearer attacker".into());
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("client_id"),
            "error message must name the offending field; got: {}",
            err.msg()
        );
        // Bare LF and bare CR both rejected.
        c.client_id = Some("foo\nbar".into());
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);
        c.client_id = Some("foo\rbar".into());
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);
    }

    #[test]
    fn validate_rejects_post_parse_zone_with_crlf() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.zone = Some("eu-west-1a\r\nX-Injected: 1".into());
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("zone"));
    }

    #[test]
    fn validate_rejects_post_parse_verbatim_auth_with_control_bytes() {
        // Verbatim is the highest-risk variant: the value flows
        // unchanged into the `Authorization` header. The parse-time
        // `reject_control_bytes` lives in `AuthMode::from_parts`; the
        // `pub` `auth` field on ReaderConfig lets a caller skip that
        // path entirely.
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.auth = AuthMode::Verbatim {
            value: "Bearer xx\r\nX-Injected: 1".into(),
        };
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
        // Bare LF likewise.
        c.auth = AuthMode::Verbatim {
            value: "Bearer\nyy".into(),
        };
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::AuthError);
    }

    #[test]
    fn validate_rejects_post_parse_bearer_token_with_control_bytes() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.auth = AuthMode::Bearer {
            token: "abc\r\ndef".into(),
        };
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }

    #[test]
    fn validate_rejects_post_parse_basic_auth_with_control_bytes() {
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.auth = AuthMode::Basic {
            username: "user\nfoo".into(),
            password: "pw".into(),
        };
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::AuthError);
        c.auth = AuthMode::Basic {
            username: "user".into(),
            password: "pw\r\nX-Injected: 1".into(),
        };
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::AuthError);
    }

    #[test]
    fn validate_rejects_post_parse_basic_username_with_colon() {
        // The colon-in-username check ships in `from_parts` because
        // the server splits credentials on the first ':'. The same
        // hazard re-emerges if the caller assigns a Basic AuthMode
        // directly to the parsed config.
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.auth = AuthMode::Basic {
            username: "admin:override".into(),
            password: "real".into(),
        };
        let err = c.validate().unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }

    #[test]
    fn validate_accepts_post_parse_clean_string_fields() {
        // Sanity counterpart: clean string fields after a clean parse
        // must still pass — the new validate hooks must not be
        // overzealous.
        let mut c = ReaderConfig::from_conf("ws::addr=h:9000").unwrap();
        c.client_id = Some("benign-id".into());
        c.zone = Some("eu-west-1a".into());
        c.auth = AuthMode::Bearer {
            token: "benign.token.value".into(),
        };
        c.validate().expect("clean string fields must validate");
    }

    #[test]
    fn addr_comma_list_collects_all_endpoints() {
        let c = ReaderConfig::from_conf("ws::addr=h1:9000,h2:9001,h3:9002").unwrap();
        assert_eq!(
            c.addrs,
            vec![
                Endpoint::new("h1", 9000),
                Endpoint::new("h2", 9001),
                Endpoint::new("h3", 9002),
            ]
        );
    }

    #[test]
    fn addr_repeated_key_collects_all_endpoints() {
        // Matches ingress: `addr=h1;addr=h2;...` must accumulate identically
        // to the comma form.
        let c = ReaderConfig::from_conf("ws::addr=h1:9000;addr=h2:9001;addr=h3:9002;").unwrap();
        assert_eq!(
            c.addrs,
            vec![
                Endpoint::new("h1", 9000),
                Endpoint::new("h2", 9001),
                Endpoint::new("h3", 9002),
            ]
        );
    }

    #[test]
    fn addr_mixed_comma_and_repeated_key_collects_all_endpoints() {
        // The two forms must compose: a repeated key whose value is itself
        // a comma list flattens left-to-right.
        let c = ReaderConfig::from_conf("ws::addr=h1:9000,h2:9001;addr=h3:9002,h4:9003;").unwrap();
        assert_eq!(
            c.addrs,
            vec![
                Endpoint::new("h1", 9000),
                Endpoint::new("h2", 9001),
                Endpoint::new("h3", 9002),
                Endpoint::new("h4", 9003),
            ]
        );
    }

    #[test]
    fn addr_repeated_key_rejects_empty_entry() {
        // Empty entries inside an addr= value must error per the
        // single-list contract.
        let err = ReaderConfig::from_conf("ws::addr=h1:9000;addr=,;addr=h2:9001;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("Empty entry"),
            "unexpected msg: {}",
            err.msg()
        );
    }

    #[test]
    fn addr_repeated_key_propagates_invalid_port() {
        // Diagnostic must still name the offending entry by its global
        // index across all addr= values, not per-value.
        let err = ReaderConfig::from_conf("ws::addr=h1:9000;addr=h2:notaport;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg().contains("Invalid port in \"addr\" entry 1"),
            "unexpected msg: {}",
            err.msg()
        );
    }

    // --- Coordinator discovery configuration tests ---

    #[test]
    fn discovery_conf_valid_defaults_and_non_panicking_accessors() {
        let conf = "wss::discovery=coord1.internal:9093,[::1]:9093;\
                    tls_roots=/ca/qdb.pem;\
                    zone=AZ-1;\
                    zone_policy=strict;\
                    request_timeout=30000;";
        let cfg = ReaderConfig::from_conf(conf).expect("valid discovery config");
        assert!(cfg.is_discovery());
        assert!(cfg.tls);
        assert!(cfg.addrs().is_empty());
        assert_eq!(cfg.url(), "");
        assert_eq!(cfg.url_for(0), "");
        assert_eq!(cfg.url_for(42), "");
        assert_eq!(
            cfg.discovery_addrs(),
            &["coord1.internal:9093".to_string(), "[::1]:9093".to_string()]
        );
        assert_eq!(cfg.connect_timeout_ms, DEFAULT_DISCOVERY_CONNECT_TIMEOUT_MS);
        assert_eq!(cfg.zone.as_deref(), Some("AZ-1"));
        assert_eq!(cfg.zone_policy, ZonePolicy::Strict);
        assert_eq!(cfg.tls_ca, CertificateAuthority::PemFile);
        assert_eq!(
            cfg.tls_roots.as_deref(),
            Some(std::path::Path::new("/ca/qdb.pem"))
        );
        let disc = cfg.discovery_config().expect("discovery config present");
        assert_eq!(
            disc.tls.roots.as_deref(),
            Some(std::path::Path::new("/ca/qdb.pem"))
        );
    }

    #[test]
    fn static_url_for_out_of_range_never_panics_and_zone_policy_prefer_noop() {
        let cfg = ReaderConfig::from_conf("ws::addr=localhost:9000;zone=;zone_policy=prefer;")
            .expect("static with zone_policy=prefer");
        assert!(!cfg.is_discovery());
        assert!(cfg.discovery_addrs().is_empty());
        assert_eq!(cfg.zone_policy, ZonePolicy::Prefer);
        assert_eq!(cfg.url(), "ws://localhost:9000/read/v1");
        assert_eq!(cfg.url_for(0), "ws://localhost:9000/read/v1");
        assert_eq!(cfg.url_for(1), "");
        assert_eq!(cfg.url_for(usize::MAX), "");
    }

    #[test]
    fn discovery_split_ca_and_pem_file_precedence() {
        // discovery_tls_roots fills data-plane tls_roots when tls_ca is omitted or pem_file.
        for suffix in ["", "tls_ca=pem_file;"] {
            let conf =
                format!("wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;{suffix}");
            let cfg = ReaderConfig::from_conf(&conf).expect("discovery_tls_roots fallback");
            assert_eq!(cfg.tls_ca, CertificateAuthority::PemFile);
            assert_eq!(
                cfg.tls_roots.as_deref(),
                Some(std::path::Path::new("/ca/coord.pem"))
            );
        }

        // tls_ca=pem_file with neither tls_roots nor discovery_tls_roots fails closed.
        let err =
            ReaderConfig::from_conf("wss::discovery=coord1:9093;tls_ca=pem_file;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // Explicit non-pem_file tls_ca stays on data plane while coordinator uses discovery_tls_roots.
        #[cfg(feature = "tls-webpki-certs")]
        {
            let cfg = ReaderConfig::from_conf(
                "wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;tls_ca=webpki_roots;",
            )
            .expect("split CA with webpki_roots");
            assert_eq!(cfg.tls_ca, CertificateAuthority::WebpkiRoots);
            assert!(cfg.tls_roots.is_none());
            assert_eq!(
                cfg.discovery_config().unwrap().tls.roots.as_deref(),
                Some(std::path::Path::new("/ca/coord.pem"))
            );
        }

        #[cfg(feature = "tls-native-certs")]
        {
            let cfg = ReaderConfig::from_conf(
                "wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;tls_ca=os_roots;",
            )
            .expect("split CA with os_roots");
            assert_eq!(cfg.tls_ca, CertificateAuthority::OsRoots);
            assert!(cfg.tls_roots.is_none());
        }

        // tls_roots_password requires both explicit tls_roots and explicit discovery_tls_roots.
        let err = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;tls_roots=/ca/qdb.jks;tls_roots_password=secret;",
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(!err.msg().contains("secret"), "{}", err.msg());
        assert!(!err.msg().contains("/ca/qdb.jks"), "{}", err.msg());

        let cfg = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;tls_roots=/ca/qdb.jks;tls_roots_password=secret;\
             discovery_tls_roots=/ca/coord.pem;",
        )
        .expect("explicit split CA with keystore password");
        assert_eq!(cfg.tls_ca, CertificateAuthority::PemFile);
        assert_eq!(
            cfg.tls_roots.as_deref(),
            Some(std::path::Path::new("/ca/qdb.jks"))
        );
        assert_eq!(
            cfg.discovery_config().unwrap().tls.roots.as_deref(),
            Some(std::path::Path::new("/ca/coord.pem"))
        );
    }

    #[test]
    fn discovery_rejects_invalid_keys_and_redacts_secrets() {
        const SECRET: &str = "TOP_SECRET_CRED_99481";
        const SECRET_PATH: &str = "/private/tenant-secret/roots.pem";

        let bad_cases = [
            format!("ws::discovery=coord1:9093;token={SECRET};"),
            format!("wss::discovery=coord1:9093;addr=h:9000;token={SECRET};"),
            format!("wss::discovery=coord1:9093;path=/read/v1;token={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_verify=unsafe_off;token={SECRET};"),
            format!("wss::discovery=coord1:9093;zone_policy=strict;token={SECRET};"),
            format!("wss::discovery=coord1:9093;zone=   ;zone_policy=strict;token={SECRET};"),
            "ws::addr=h:9000;zone=az-1;zone_policy=strict;".to_string(),
            format!("wss::discovery=coord1:9093;connect_timeout=0;token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout=0;token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout_ms=0;token={SECRET};"),
            format!("wss::discovery=coord1:9093;request_timeout=0;token={SECRET};"),
            format!("wss::discovery=coord1:9093;discovery_stale_after_ms=0;token={SECRET};"),
            // Missing-semicolon secret mergers across discovery & reader keys.
            format!("wss::discovery=coord1:9093token={SECRET};"),
            format!("wss::discovery=coord1:9093;connect_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout_ms=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;request_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_ca=invalid_{SECRET};"),
            format!("wss::discovery=coord1:9093;tls_verify=on_token={SECRET};"),
            format!("wss::discovery=coord1:9093;target=any_token={SECRET};"),
            format!("wss::discovery=coord1:9093;compression=raw_token={SECRET};"),
            format!("wss::discovery=coord1:9093;failover=true_token={SECRET};"),
            format!("wss::discovery=coord1:9093;zone_policy=prefer_token={SECRET};"),
            format!("wss::discovery=coord1:9093;max_version=1_token={SECRET};"),
            format!("wss::discovery=coord1:9093;unknown_key_{SECRET}=1;"),
            format!(
                "wss::discovery=coord1:9093;tls_roots=-----BEGIN CERTIFICATE-----{SECRET_PATH};"
            ),
            format!(
                "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
            ),
        ];

        for conf in bad_cases {
            let err = ReaderConfig::from_conf(&conf)
                .expect_err(&format!("expected ConfigError for: {conf}"));
            assert_eq!(err.code(), ErrorCode::ConfigError, "conf={conf}");
            assert!(
                !err.msg().contains(SECRET),
                "secret leaked in error for {conf}: {}",
                err.msg()
            );
            assert!(
                !err.msg().contains(SECRET_PATH),
                "secret path leaked in error for {conf}: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn discovery_validate_re_enforces_security_invariants_after_mutation() {
        let base = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;tls_roots=/ca/qdb.pem;zone=az-1;zone_policy=prefer;",
        )
        .expect("base discovery config");

        let mut c = base.clone();
        c.tls = false;
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.tls_verify = TlsVerify::UnsafeOff;
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.path = "/custom".to_string();
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.connect_timeout_ms = 0;
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.client_id = Some("bad\x01client".to_string());
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.zone = Some("bad zone".to_string());
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.zone = Some("a".repeat(65));
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.zone = None;
        c.zone_policy = ZonePolicy::Strict;
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        let mut c = base.clone();
        c.zone = Some("   ".to_string());
        c.zone_policy = ZonePolicy::Strict;
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        // Mutating tls_roots_password without explicit discovery_tls_roots must fail.
        let mut c = base.clone();
        c.tls_roots_password = Some("pw".to_string());
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        // Mutating tls_roots_password when tls_roots came only from discovery_tls_roots fallback must fail.
        let mut c_fallback = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;",
        )
        .expect("fallback discovery config");
        c_fallback.tls_roots_password = Some("pw".to_string());
        assert_eq!(
            c_fallback.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // Mutating addrs on a discovery config must fail.
        let mut c = base.clone();
        c.addrs.push(Endpoint::new("static.host", 9000));
        assert_eq!(c.validate().unwrap_err().code(), ErrorCode::ConfigError);

        // Mutating zone_policy=Strict on a static config must fail.
        let mut static_cfg = ReaderConfig::from_conf("ws::addr=h:9000;zone=az-1;").unwrap();
        static_cfg.zone_policy = ZonePolicy::Strict;
        assert_eq!(
            static_cfg.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );
    }

    #[test]
    fn debug_redacts_secrets_and_zeroize_secrets_scrubs_config() {
        let mut cfg = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;\
             tls_roots=/secret/qdb.jks;\
             tls_roots_password=SUPER_KEYSTORE_PW;\
             discovery_tls_roots=/secret/coord-ca.pem;\
             discovery_tls_cert=/secret/client.crt;\
             discovery_tls_key=/secret/client.key;\
             discovery_identity=spiffe://secret.example/node-1;\
             username=secret_user;\
             password=SUPER_BASIC_PW;",
        )
        .expect("valid discovery config");

        let dbg = format!("{cfg:?}");
        for secret in [
            "SUPER_KEYSTORE_PW",
            "SUPER_BASIC_PW",
            "secret_user",
            "/secret/qdb.jks",
            "/secret/coord-ca.pem",
            "/secret/client.crt",
            "/secret/client.key",
            "spiffe://secret.example/node-1",
        ] {
            assert!(
                !dbg.contains(secret),
                "secret {secret} leaked in Debug: {dbg}"
            );
        }
        assert!(
            dbg.contains("<redacted>"),
            "Debug missing <redacted>: {dbg}"
        );

        cfg.zeroize_secrets();
        assert_eq!(cfg.tls_roots_password.as_deref(), Some(""));
        assert!(cfg.is_discovery());
        assert_eq!(
            cfg.discovery_config().unwrap().tls.identity.as_deref(),
            Some("")
        );
    }

    #[test]
    fn token_provider_object_zeroizes_secrets_on_error_paths() {
        use crate::token_provider::{ExpiringToken, RefreshingTokenProvider, TokenProvider};

        let make_provider = || TokenProvider::new(|| Ok::<_, crate::Error>("fresh".to_string()));
        let make_closed_provider = || {
            let p = RefreshingTokenProvider::builder(|| {
                Ok::<_, crate::Error>(ExpiringToken::new(
                    "fresh".to_string(),
                    std::time::SystemTime::now() + std::time::Duration::from_secs(60),
                ))
            })
            .manual()
            .build()
            .expect("build manual refreshing provider");
            p.close();
            p
        };

        // 1. Static auth conflict scrubs auth, tls_roots_password, and discovery_identity.
        let mut static_conflict_cfg = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;\
             tls_roots=/secret/qdb.jks;\
             tls_roots_password=SUPER_KEYSTORE_PW;\
             discovery_tls_roots=/secret/coord-ca.pem;\
             discovery_tls_cert=/secret/client.crt;\
             discovery_tls_key=/secret/client.key;\
             discovery_identity=spiffe://secret.example/node-1;\
             auth=Bearer STATIC_BEARER_SECRET;",
        )
        .expect("valid discovery config with static auth");
        let err = static_conflict_cfg
            .attach_token_provider_in_place(make_provider())
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg()
                .contains(crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH),
            "{}",
            err.msg()
        );
        match &static_conflict_cfg.auth {
            AuthMode::Verbatim { value } => assert!(value.is_empty()),
            other => panic!("expected scrubbed Verbatim auth, got {other:?}"),
        }
        assert_eq!(static_conflict_cfg.tls_roots_password.as_deref(), Some(""));
        assert_eq!(
            static_conflict_cfg
                .discovery_config()
                .unwrap()
                .tls
                .identity
                .as_deref(),
            Some("")
        );

        // 2. Duplicate provider scrubs tls_roots_password and discovery_identity.
        let mut duplicate_cfg = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;\
             tls_roots=/secret/qdb.jks;\
             tls_roots_password=SUPER_KEYSTORE_PW;\
             discovery_tls_roots=/secret/coord-ca.pem;\
             discovery_tls_cert=/secret/client.crt;\
             discovery_tls_key=/secret/client.key;\
             discovery_identity=spiffe://secret.example/node-2;",
        )
        .expect("valid discovery config");
        duplicate_cfg
            .attach_token_provider_in_place(make_provider())
            .expect("first attach succeeds");
        assert_eq!(
            duplicate_cfg.tls_roots_password.as_deref(),
            Some("SUPER_KEYSTORE_PW")
        );
        let err = duplicate_cfg
            .attach_token_provider_in_place(make_provider())
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            err.msg()
                .contains(crate::token_provider::PROVIDER_ALREADY_ATTACHED),
            "{}",
            err.msg()
        );
        assert_eq!(duplicate_cfg.tls_roots_password.as_deref(), Some(""));
        assert_eq!(
            duplicate_cfg
                .discovery_config()
                .unwrap()
                .tls
                .identity
                .as_deref(),
            Some("")
        );

        // 3. Closed token provider scrubs tls_roots_password and discovery_identity.
        let mut closed_cfg = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;\
             tls_roots=/secret/qdb.jks;\
             tls_roots_password=SUPER_KEYSTORE_PW;\
             discovery_tls_roots=/secret/coord-ca.pem;\
             discovery_tls_cert=/secret/client.crt;\
             discovery_tls_key=/secret/client.key;\
             discovery_identity=spiffe://secret.example/node-3;",
        )
        .expect("valid discovery config");
        let closed_provider = make_closed_provider();
        let err = closed_cfg
            .attach_token_provider_in_place(TokenProvider::new(closed_provider))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
        assert_eq!(closed_cfg.tls_roots_password.as_deref(), Some(""));
        assert_eq!(
            closed_cfg
                .discovery_config()
                .unwrap()
                .tls
                .identity
                .as_deref(),
            Some("")
        );

        // Public consuming `token_provider` delegates through the same path on errors.
        let err = ReaderConfig::from_conf(
            "wss::discovery=coord1:9093;\
             tls_roots=/secret/qdb.jks;\
             tls_roots_password=SUPER_KEYSTORE_PW;\
             discovery_tls_roots=/secret/coord-ca.pem;",
        )
        .expect("valid discovery config")
        .token_provider(make_closed_provider())
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }
}
