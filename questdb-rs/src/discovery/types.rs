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

//! Seam 1 discovery DTOs, configuration types, wire validators, and warning throttle.

use crate::discovery::json::{
    JsonValue, encode_canonical_json_bounded, get_object, get_str, parse_json_bytes,
    require_exact_keys,
};
use crate::error::{Error, ErrorCode, Result};
use crate::ingress::CertificateAuthority;
use base64ct::{Base64UrlUnpadded, Encoding};
use rustls_pki_types::{DnsName, IpAddr as PkiIpAddr, ServerName};
use std::collections::{BTreeMap, HashSet};
use std::fmt::{Debug, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Wire & configuration size caps
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub(crate) const MAX_WIRE_JSON_BYTES: usize = 16_384;
#[allow(dead_code)]
pub(crate) const MAX_DISCOVERY_TOPOLOGY_JSON_BYTES: usize = 64_512;
#[allow(dead_code)]
pub(crate) const MAX_DISCOVERY_REPLY_BYTES: usize = 65_536;
#[allow(dead_code)]
pub(crate) const MAX_DISCOVERY_SERVERS: usize = 128;
pub(crate) const MAX_BINDING_CANONICAL_JSON_BYTES: usize = 4_096;
pub(crate) const MAX_BINDING_HEADER_BYTES: usize = 5_462;
pub(crate) const MAX_DISCOVERY_QWP_ORIGIN_BYTES: usize = 2_048;
pub(crate) const MAX_DISCOVERY_TLS_IDENTITY_BYTES: usize = 256;
pub(crate) const MAX_SAN_LEN: usize = 1_028;
#[allow(dead_code)]
pub(crate) const MAX_COORDINATORS: usize = 16;
#[allow(dead_code)]
pub(crate) const MAX_DISCOVERY_CONF_BYTES: usize = 16_384;
pub(crate) const MAX_TLS_PATH_BYTES: usize = 1_024;

#[allow(dead_code)]
pub(crate) const DEFAULT_DISCOVERY_STALE_AFTER: Duration = Duration::from_millis(30_000);
#[allow(dead_code)]
pub(crate) const DEFAULT_DISCOVERY_LOOKUP_TIMEOUT: Duration = Duration::from_millis(5_000);
#[allow(dead_code)]
pub(crate) const DEFAULT_WATCH_ATTACH_TIMEOUT: Duration = Duration::from_millis(2_000);
#[allow(dead_code)]
pub(crate) const DEFAULT_WATCH_PONG_TIMEOUT: Duration = Duration::from_millis(5_000);

pub(crate) const QUESTDB_LONG_NULL_UUID: &str = "80000000-0000-0000-8000-000000000000";
pub(crate) const UNBOUND_STORAGE_NAMESPACE: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn protocol_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_discovery_protocol_error()
}

fn raft_fork_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolError, msg).with_raft_history_fork()
}

fn config_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ConfigError, msg)
}

// ---------------------------------------------------------------------------
// Grammar validators
// ---------------------------------------------------------------------------

fn is_printable_non_ws_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    let bytes = port_str.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    // Reject ":0" and leading zeros like ":09093".
    if bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

fn is_rejected_rightmost_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    if bytes.len() >= 2
        && bytes[0] == b'0'
        && (bytes[1] == b'x' || bytes[1] == b'X')
        && bytes[2..].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    false
}

/// Validates a non-wildcard RFC-1123 DNS hostname, rejecting numeric/hex rightmost labels
/// (which catch decimal/octal/hex IPv4 forms and trailing-dot IP literals).
fn is_valid_rfc1123_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    // Reject bare "." and empty labels; strip at most one trailing dot for label checks.
    let stripped = host.strip_suffix('.').unwrap_or(host);
    if stripped.is_empty() || stripped.ends_with('.') {
        return false;
    }

    let mut last_label = "";
    for label in stripped.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }

    !is_rejected_rightmost_dns_label(last_label)
}

/// Returns true iff `s` matches `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`.
pub(crate) fn is_valid_lowercase_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !is_lower_hex(b) {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
pub(crate) fn validate_uuid(field: &str, s: &str) -> Result<()> {
    if !is_valid_lowercase_uuid(s) {
        return Err(protocol_err(format!(
            "discovery field '{field}' must be a 36-character lowercase UUID"
        )));
    }
    Ok(())
}

pub(crate) fn validate_database_id(s: &str) -> Result<()> {
    if !is_valid_lowercase_uuid(s) {
        return Err(protocol_err(
            "discovery field 'database_id' must be a 36-character lowercase UUID",
        ));
    }
    if s == QUESTDB_LONG_NULL_UUID {
        return Err(protocol_err(
            "discovery field 'database_id' must not be the QuestDB LONG_NULL sentinel",
        ));
    }
    Ok(())
}

pub(crate) fn validate_storage_namespace(s: &str) -> Result<()> {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return Err(protocol_err(
            "discovery field 'storage_namespace' must start with 'sha256:'",
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(is_lower_hex) {
        return Err(protocol_err(
            "discovery field 'storage_namespace' must be 'sha256:' followed by 64 lowercase hex characters",
        ));
    }
    if s == UNBOUND_STORAGE_NAMESPACE {
        return Err(protocol_err(
            "discovery field 'storage_namespace' must not be the unbound all-zero sentinel",
        ));
    }
    Ok(())
}

pub(crate) fn validate_intent_digest(s: &str) -> Result<()> {
    if s.len() != 64 || !s.bytes().all(is_lower_hex) {
        return Err(protocol_err(
            "discovery field 'active_intent.intent_digest' must be 64 bare lowercase hex characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_cluster_name(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 256 || !is_printable_non_ws_ascii(s) {
        return Err(protocol_err(
            "discovery field 'cluster' must be 1..=256 bytes of printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

pub(crate) fn validate_operation_or_stream_id(field: &str, s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 128 || !is_printable_non_ws_ascii(s) {
        return Err(protocol_err(format!(
            "discovery field '{field}' must be 1..=128 bytes of printable non-whitespace ASCII"
        )));
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_wire_zone(s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(protocol_err(
            "discovery wire field 'zone' must be 1..=64 bytes",
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(protocol_err(
            "discovery wire field 'zone' must start with [a-z0-9]",
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(protocol_err(
            "discovery wire field 'zone' contains invalid characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_config_zone(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 64 || !is_printable_non_ws_ascii(s) {
        return Err(config_err(
            "discovery 'zone' must be 1..=64 bytes of printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

pub(crate) fn parse_wire_nonzero_u64(field: &str, s: &str) -> Result<NonZeroU64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(protocol_err(format!(
            "discovery field '{field}' must be a positive decimal integer string"
        )));
    }
    let val = s.parse::<u64>().map_err(|_| {
        protocol_err(format!(
            "discovery field '{field}' overflows u64 decimal integer"
        ))
    })?;
    NonZeroU64::new(val).ok_or_else(|| {
        protocol_err(format!(
            "discovery field '{field}' must be a non-zero decimal integer string"
        ))
    })
}

#[allow(dead_code)]
pub(crate) fn parse_wire_u64(field: &str, s: &str) -> Result<u64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(protocol_err(format!(
            "discovery field '{field}' must be a decimal integer string"
        )));
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(protocol_err(format!(
            "discovery field '{field}' must not have leading zeros"
        )));
    }
    s.parse::<u64>().map_err(|_| {
        protocol_err(format!(
            "discovery field '{field}' overflows u64 decimal integer"
        ))
    })
}

// ---------------------------------------------------------------------------
// Configuration & scope pin entities
// ---------------------------------------------------------------------------

/// Zone-affinity routing policy for coordinator-discovered QWP reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZonePolicy {
    /// Prefer servers in the configured client zone, falling back to other zones.
    #[default]
    Prefer,
    /// Restrict routing strictly to servers in the configured client zone.
    Strict,
}

/// Validated TLS peer identity (non-wildcard RFC-1123 DNS or canonical IPv4/IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TlsPeerName {
    wire_value: String,
    server_name: ServerName<'static>,
}

impl TlsPeerName {
    /// Parses a non-wildcard DNS name or canonical IPv4/IPv6 address (`1..=256` bytes).
    ///
    /// Strips surrounding `[...]` brackets only when the enclosed text parses as IPv6.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty()
            || raw.len() > MAX_DISCOVERY_TLS_IDENTITY_BYTES
            || !is_printable_non_ws_ascii(raw)
        {
            return Err(protocol_err(
                "TLS peer identity must be 1..=256 bytes of printable non-whitespace ASCII",
            ));
        }

        // Strip brackets only when enclosed text parses as an IPv6 address.
        if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if inner.contains('%') {
                return Err(protocol_err(
                    "TLS peer identity IPv6 literal must not contain a zone identifier",
                ));
            }
            let ipv6 = inner.parse::<Ipv6Addr>().map_err(|_| {
                protocol_err("bracketed TLS peer identity must be a valid IPv6 literal")
            })?;
            let canonical = ipv6.to_string();
            let server_name = ServerName::IpAddress(PkiIpAddr::from(IpAddr::V6(ipv6)));
            return Ok(Self {
                wire_value: canonical,
                server_name,
            });
        }

        if raw.contains('[') || raw.contains(']') || raw.contains('*') || raw.contains('%') {
            return Err(protocol_err(
                "TLS peer identity contains forbidden wildcard, bracket, or zone characters",
            ));
        }

        if let Ok(ip) = raw.parse::<IpAddr>() {
            let canonical = ip.to_string();
            let server_name = ServerName::IpAddress(PkiIpAddr::from(ip));
            return Ok(Self {
                wire_value: canonical,
                server_name,
            });
        }

        if raw.contains(':') {
            return Err(protocol_err(
                "TLS peer identity with ':' must be a valid IPv6 literal",
            ));
        }

        if !is_valid_rfc1123_dns_hostname(raw) {
            return Err(protocol_err(
                "TLS peer identity must be a valid non-wildcard DNS hostname or IP literal",
            ));
        }

        let dns = DnsName::try_from(raw.to_owned())
            .map_err(|_| protocol_err("TLS peer identity is not a valid rustls DNS server name"))?;
        Ok(Self {
            wire_value: raw.to_string(),
            server_name: ServerName::DnsName(dns),
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.wire_value
    }

    #[allow(dead_code)]
    pub(crate) fn server_name(&self) -> ServerName<'static> {
        self.server_name.clone()
    }

    /// Formats an HTTP `Host` header value, bracketing IPv6 literals.
    #[allow(dead_code)]
    pub(crate) fn format_http_host(host: &str, port: u16) -> String {
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            && inner.parse::<Ipv6Addr>().is_ok()
        {
            return format!("[{inner}]:{port}");
        }
        if host.parse::<Ipv6Addr>().is_ok() {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }
}

/// Validated coordinator `host:port` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct CoordinatorEndpoint {
    pub raw_addr: String,
    pub host: String,
    pub port: u16,
    pub tls_peer_name: TlsPeerName,
    pub normalized_key: String,
}

impl CoordinatorEndpoint {
    /// Parses and validates a single `host:port` coordinator entry.
    #[allow(dead_code)]
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || !is_printable_non_ws_ascii(raw) {
            return Err(config_err(
                "coordinator address must be non-empty printable non-whitespace ASCII",
            ));
        }
        if raw.contains("://")
            || raw.contains('/')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('@')
            || raw.contains('\\')
        {
            return Err(config_err(
                "coordinator address must be 'host:port' with no scheme or path",
            ));
        }

        if let Some(rest) = raw.strip_prefix('[') {
            let Some((ipv6_str, after_bracket)) = rest.split_once(']') else {
                return Err(config_err(
                    "coordinator IPv6 address is missing closing ']'",
                ));
            };
            let Some(port_str) = after_bracket.strip_prefix(':') else {
                return Err(config_err(
                    "coordinator IPv6 address must include an explicit ':port'",
                ));
            };
            if ipv6_str.contains('%') {
                return Err(config_err(
                    "coordinator IPv6 address must not contain a zone identifier",
                ));
            }
            let ipv6 = ipv6_str
                .parse::<Ipv6Addr>()
                .map_err(|_| config_err("coordinator address contains an invalid IPv6 literal"))?;
            let port = parse_strict_port(port_str).ok_or_else(|| {
                config_err("coordinator port must be in 1..=65535 without leading zeros")
            })?;
            let host = ipv6.to_string();
            let tls_peer_name = TlsPeerName::parse(&host)
                .map_err(|_| config_err("coordinator IPv6 host is not a valid TLS peer name"))?;
            let normalized_key = format!("[{host}]:{port}");
            return Ok(Self {
                raw_addr: raw.to_string(),
                host,
                port,
                tls_peer_name,
                normalized_key,
            });
        }

        if raw.contains('[') || raw.contains(']') {
            return Err(config_err(
                "coordinator address contains misplaced brackets",
            ));
        }

        let Some((host_part, port_str)) = raw.split_once(':') else {
            return Err(config_err(
                "coordinator address must include an explicit ':port'",
            ));
        };
        if port_str.contains(':') {
            return Err(config_err(
                "IPv6 coordinator addresses must be bracketed as '[addr]:port'",
            ));
        }
        let port = parse_strict_port(port_str).ok_or_else(|| {
            config_err("coordinator port must be in 1..=65535 without leading zeros")
        })?;

        if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
            let host = ipv4.to_string();
            let tls_peer_name = TlsPeerName::parse(&host)
                .map_err(|_| config_err("coordinator IPv4 host is not a valid TLS peer name"))?;
            let normalized_key = format!("{host}:{port}");
            return Ok(Self {
                raw_addr: raw.to_string(),
                host,
                port,
                tls_peer_name,
                normalized_key,
            });
        }

        let tls_peer_name = TlsPeerName::parse(host_part).map_err(|_| {
            config_err("coordinator host must be a valid DNS hostname or IP literal")
        })?;
        let normalized_key = format!("{}:{port}", host_part.to_ascii_lowercase());
        Ok(Self {
            raw_addr: raw.to_string(),
            host: host_part.to_string(),
            port,
            tls_peer_name,
            normalized_key,
        })
    }
}

fn validate_tls_path(path: &Path, label: &str) -> Result<()> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err(config_err(format!("{label} must not be empty")));
    }
    if raw_bytes.len() > MAX_TLS_PATH_BYTES {
        return Err(config_err(format!(
            "{label} exceeds maximum path length of {MAX_TLS_PATH_BYTES} bytes"
        )));
    }
    if let Some(s) = path.to_str()
        && (s.contains("-----BEGIN") || s.contains("-----END"))
    {
        return Err(config_err(format!(
            "{label} must be a filesystem path, not inline PEM material"
        )));
    }
    Ok(())
}

/// Coordinator TLS file paths and optional explicit identity.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct DiscoveryTlsPaths {
    pub roots: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub identity: Option<String>,
}

impl DiscoveryTlsPaths {
    /// Validates path caps, inline-PEM rejection, cert/key pairing, and identity rules.
    #[allow(dead_code)]
    pub(crate) fn validate(&self) -> Result<()> {
        if let Some(ref roots) = self.roots {
            validate_tls_path(roots, "discovery_tls_roots")?;
        }
        if let Some(ref cert) = self.cert {
            validate_tls_path(cert, "discovery_tls_cert")?;
        }
        if let Some(ref key) = self.key {
            validate_tls_path(key, "discovery_tls_key")?;
        }
        if self.cert.is_some() != self.key.is_some() {
            return Err(config_err(
                "discovery_tls_cert and discovery_tls_key must be configured together",
            ));
        }
        if let Some(ref id) = self.identity {
            if self.cert.is_none() || self.key.is_none() {
                return Err(config_err(
                    "discovery_identity requires both discovery_tls_cert and discovery_tls_key",
                ));
            }
            if id.is_empty() || id.len() > MAX_SAN_LEN || !is_printable_non_ws_ascii(id) {
                return Err(config_err(format!(
                    "discovery_identity must be 1..={MAX_SAN_LEN} bytes of printable non-whitespace ASCII"
                )));
            }
        }
        Ok(())
    }
}

impl Debug for DiscoveryTlsPaths {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryTlsPaths")
            .field("roots", &self.roots.as_ref().map(|_| "<redacted>"))
            .field("cert", &self.cert.as_ref().map(|_| "<redacted>"))
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("identity", &self.identity.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Drop for DiscoveryTlsPaths {
    fn drop(&mut self) {
        if let Some(ref mut id) = self.identity {
            id.zeroize();
        }
    }
}

/// Programmatic immutable scope pins joined with upfront discovery pins at construction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ScopePins {
    pub managed_database_id: Option<String>,
    pub managed_storage_namespace: Option<String>,
}

impl ScopePins {
    #[allow(dead_code)]
    pub(crate) fn validate(&self) -> Result<()> {
        if let Some(ref db_id) = self.managed_database_id {
            validate_database_id(db_id).map_err(|_| {
                config_err("managed_database_id must be a valid non-null lowercase UUID")
            })?;
        }
        if let Some(ref ns) = self.managed_storage_namespace {
            validate_storage_namespace(ns).map_err(|_| {
                config_err(
                    "managed_storage_namespace must match 'sha256:<64 lowercase hex>' and not be all zeros",
                )
            })?;
        }
        Ok(())
    }
}

/// Immutable cluster scope pins observed so far (upfront config pins plus TOFU-learned pins).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ObservedScopePins {
    pub authority_id: Option<String>,
    pub cluster: Option<String>,
    pub database_id: Option<String>,
    pub storage_namespace: Option<String>,
}

/// Returns the default `CertificateAuthority` enabled by the current Cargo feature set.
#[allow(dead_code)]
pub(crate) fn default_fallback_ca() -> CertificateAuthority {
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

/// Validated coordinator discovery configuration.
#[derive(Clone, PartialEq)]
#[allow(dead_code)]
pub(crate) struct DiscoveryConfig {
    pub coordinators: Vec<CoordinatorEndpoint>,
    pub cluster: Option<String>,
    pub authority_id: Option<String>,
    pub scope_pins: ScopePins,
    pub tls: DiscoveryTlsPaths,
    pub fallback_ca: CertificateAuthority,
    pub stale_after: Duration,
    pub lookup_timeout: Duration,
    pub watch_attach_timeout: Duration,
    pub watch_pong_timeout: Duration,
    pub zone: Option<String>,
    pub zone_policy: ZonePolicy,
}

impl Eq for DiscoveryConfig {}

impl DiscoveryConfig {
    /// Validates coordinator endpoints, scope pins, TLS paths, timeouts, and zone policy.
    #[allow(dead_code)]
    pub(crate) fn validate(&self) -> Result<()> {
        if self.coordinators.is_empty() || self.coordinators.len() > MAX_COORDINATORS {
            return Err(config_err(format!(
                "discovery requires 1..={MAX_COORDINATORS} coordinator endpoints"
            )));
        }
        let mut seen = HashSet::with_capacity(self.coordinators.len());
        for ep in &self.coordinators {
            if !seen.insert(ep.normalized_key.as_str()) {
                return Err(config_err(
                    "duplicate coordinator endpoint in discovery list",
                ));
            }
        }
        if let Some(ref cluster) = self.cluster {
            validate_cluster_name(cluster).map_err(|_| {
                config_err(
                    "discovery_cluster must be 1..=256 bytes of printable non-whitespace ASCII",
                )
            })?;
        }
        if let Some(ref authority_id) = self.authority_id
            && !is_valid_lowercase_uuid(authority_id)
        {
            return Err(config_err(
                "discovery_authority must be a 36-character lowercase UUID",
            ));
        }
        self.scope_pins.validate()?;
        self.tls.validate()?;
        if self.tls.roots.is_none() && self.fallback_ca == CertificateAuthority::PemFile {
            return Err(config_err(
                "tls_ca=pem_file requires discovery_tls_roots or tls_roots",
            ));
        }
        if self.stale_after.is_zero() {
            return Err(config_err(
                "discovery_stale_after_ms must be greater than 0",
            ));
        }
        if self.lookup_timeout.is_zero() {
            return Err(config_err(
                "discovery lookup_timeout must be greater than 0",
            ));
        }
        if self.watch_attach_timeout.is_zero() {
            return Err(config_err(
                "discovery watch_attach_timeout must be greater than 0",
            ));
        }
        if self.watch_pong_timeout.is_zero() {
            return Err(config_err(
                "discovery watch_pong_timeout must be greater than 0",
            ));
        }
        if let Some(ref zone) = self.zone {
            validate_config_zone(zone)?;
        }
        if self.zone_policy == ZonePolicy::Strict && self.zone.is_none() {
            return Err(config_err(
                "zone_policy=strict requires a non-empty 'zone' parameter",
            ));
        }
        Ok(())
    }
}

impl Debug for DiscoveryConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryConfig")
            .field("coordinators_count", &self.coordinators.len())
            .field("cluster_set", &self.cluster.is_some())
            .field("authority_id_set", &self.authority_id.is_some())
            .field(
                "managed_database_id_set",
                &self.scope_pins.managed_database_id.is_some(),
            )
            .field(
                "managed_storage_namespace_set",
                &self.scope_pins.managed_storage_namespace.is_some(),
            )
            .field("tls", &self.tls)
            .field("fallback_ca", &self.fallback_ca)
            .field("stale_after", &self.stale_after)
            .field("lookup_timeout", &self.lookup_timeout)
            .field("watch_attach_timeout", &self.watch_attach_timeout)
            .field("watch_pong_timeout", &self.watch_pong_timeout)
            .field("zone", &self.zone)
            .field("zone_policy", &self.zone_policy)
            .finish()
    }
}

impl Drop for DiscoveryConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.cluster {
            s.zeroize();
        }
        if let Some(ref mut s) = self.authority_id {
            s.zeroize();
        }
        if let Some(ref mut s) = self.scope_pins.managed_database_id {
            s.zeroize();
        }
        if let Some(ref mut s) = self.scope_pins.managed_storage_namespace {
            s.zeroize();
        }
        if let Some(ref mut s) = self.zone {
            s.zeroize();
        }
    }
}

// ---------------------------------------------------------------------------
// Closed mc/1 wire enums (24 ReasonCode, 26 WireErrorCode)
// ---------------------------------------------------------------------------

/// Closed 24-value `mc/1` reason code enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub(crate) enum ReasonCode {
    None,
    BootPending,
    Shutdown,
    LocalStateUnexplained,
    IdentityConflict,
    StorageConflict,
    HistoryMissing,
    StorageUnavailable,
    AuthorityUnavailable,
    StaleIncarnation,
    Superseded,
    UnsupportedConfiguration,
    CatchupPending,
    CatchupRefused,
    DrainIncomplete,
    SwitchTorn,
    RequestTimeout,
    PersistenceFailed,
    PersistenceUncertain,
    RetryExhausted,
    CapacityExhausted,
    ObservationStale,
    BindingUnverified,
    ClockUnreliable,
}

impl ReasonCode {
    #[allow(dead_code)]
    pub(crate) fn parse_wire(s: &str) -> Result<Self> {
        match s {
            "none" => Ok(Self::None),
            "boot_pending" => Ok(Self::BootPending),
            "shutdown" => Ok(Self::Shutdown),
            "local_state_unexplained" => Ok(Self::LocalStateUnexplained),
            "identity_conflict" => Ok(Self::IdentityConflict),
            "storage_conflict" => Ok(Self::StorageConflict),
            "history_missing" => Ok(Self::HistoryMissing),
            "storage_unavailable" => Ok(Self::StorageUnavailable),
            "authority_unavailable" => Ok(Self::AuthorityUnavailable),
            "stale_incarnation" => Ok(Self::StaleIncarnation),
            "superseded" => Ok(Self::Superseded),
            "unsupported_configuration" => Ok(Self::UnsupportedConfiguration),
            "catchup_pending" => Ok(Self::CatchupPending),
            "catchup_refused" => Ok(Self::CatchupRefused),
            "drain_incomplete" => Ok(Self::DrainIncomplete),
            "switch_torn" => Ok(Self::SwitchTorn),
            "request_timeout" => Ok(Self::RequestTimeout),
            "persistence_failed" => Ok(Self::PersistenceFailed),
            "persistence_uncertain" => Ok(Self::PersistenceUncertain),
            "retry_exhausted" => Ok(Self::RetryExhausted),
            "capacity_exhausted" => Ok(Self::CapacityExhausted),
            "observation_stale" => Ok(Self::ObservationStale),
            "binding_unverified" => Ok(Self::BindingUnverified),
            "clock_unreliable" => Ok(Self::ClockUnreliable),
            _ => Err(protocol_err("unknown mc/1 discovery reason code")),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BootPending => "boot_pending",
            Self::Shutdown => "shutdown",
            Self::LocalStateUnexplained => "local_state_unexplained",
            Self::IdentityConflict => "identity_conflict",
            Self::StorageConflict => "storage_conflict",
            Self::HistoryMissing => "history_missing",
            Self::StorageUnavailable => "storage_unavailable",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::StaleIncarnation => "stale_incarnation",
            Self::Superseded => "superseded",
            Self::UnsupportedConfiguration => "unsupported_configuration",
            Self::CatchupPending => "catchup_pending",
            Self::CatchupRefused => "catchup_refused",
            Self::DrainIncomplete => "drain_incomplete",
            Self::SwitchTorn => "switch_torn",
            Self::RequestTimeout => "request_timeout",
            Self::PersistenceFailed => "persistence_failed",
            Self::PersistenceUncertain => "persistence_uncertain",
            Self::RetryExhausted => "retry_exhausted",
            Self::CapacityExhausted => "capacity_exhausted",
            Self::ObservationStale => "observation_stale",
            Self::BindingUnverified => "binding_unverified",
            Self::ClockUnreliable => "clock_unreliable",
        }
    }
}

impl Display for ReasonCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed 26-value `mc/1` wire error code enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub(crate) enum WireErrorCode {
    InvalidMessage,
    Unauthenticated,
    NotAuthorized,
    OperationNotFound,
    NodeNotFound,
    HeadNotFound,
    MethodNotAllowed,
    IntentConflict,
    RevisionConflict,
    StaleIncarnation,
    AuthorityMismatch,
    Superseded,
    StorageConflict,
    IdentityConflict,
    HistoryMissing,
    WorkSnapshotChanged,
    MessageTooLarge,
    UnsupportedMediaType,
    UnsupportedFormat,
    UnsupportedEffect,
    UnsupportedConfiguration,
    CapacityExhausted,
    PersistenceFailed,
    AuthorityUnavailable,
    PrerequisiteUnavailable,
    PersistenceUncertain,
}

impl WireErrorCode {
    #[allow(dead_code)]
    pub(crate) fn parse_wire(s: &str) -> Result<Self> {
        match s {
            "invalid_message" => Ok(Self::InvalidMessage),
            "unauthenticated" => Ok(Self::Unauthenticated),
            "not_authorized" => Ok(Self::NotAuthorized),
            "operation_not_found" => Ok(Self::OperationNotFound),
            "node_not_found" => Ok(Self::NodeNotFound),
            "head_not_found" => Ok(Self::HeadNotFound),
            "method_not_allowed" => Ok(Self::MethodNotAllowed),
            "intent_conflict" => Ok(Self::IntentConflict),
            "revision_conflict" => Ok(Self::RevisionConflict),
            "stale_incarnation" => Ok(Self::StaleIncarnation),
            "authority_mismatch" => Ok(Self::AuthorityMismatch),
            "superseded" => Ok(Self::Superseded),
            "storage_conflict" => Ok(Self::StorageConflict),
            "identity_conflict" => Ok(Self::IdentityConflict),
            "history_missing" => Ok(Self::HistoryMissing),
            "work_snapshot_changed" => Ok(Self::WorkSnapshotChanged),
            "message_too_large" => Ok(Self::MessageTooLarge),
            "unsupported_media_type" => Ok(Self::UnsupportedMediaType),
            "unsupported_format" => Ok(Self::UnsupportedFormat),
            "unsupported_effect" => Ok(Self::UnsupportedEffect),
            "unsupported_configuration" => Ok(Self::UnsupportedConfiguration),
            "capacity_exhausted" => Ok(Self::CapacityExhausted),
            "persistence_failed" => Ok(Self::PersistenceFailed),
            "authority_unavailable" => Ok(Self::AuthorityUnavailable),
            "prerequisite_unavailable" => Ok(Self::PrerequisiteUnavailable),
            "persistence_uncertain" => Ok(Self::PersistenceUncertain),
            _ => Err(protocol_err("unknown mc/1 discovery wire error code")),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::InvalidMessage => "invalid_message",
            Self::Unauthenticated => "unauthenticated",
            Self::NotAuthorized => "not_authorized",
            Self::OperationNotFound => "operation_not_found",
            Self::NodeNotFound => "node_not_found",
            Self::HeadNotFound => "head_not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::IntentConflict => "intent_conflict",
            Self::RevisionConflict => "revision_conflict",
            Self::StaleIncarnation => "stale_incarnation",
            Self::AuthorityMismatch => "authority_mismatch",
            Self::Superseded => "superseded",
            Self::StorageConflict => "storage_conflict",
            Self::IdentityConflict => "identity_conflict",
            Self::HistoryMissing => "history_missing",
            Self::WorkSnapshotChanged => "work_snapshot_changed",
            Self::MessageTooLarge => "message_too_large",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::UnsupportedFormat => "unsupported_format",
            Self::UnsupportedEffect => "unsupported_effect",
            Self::UnsupportedConfiguration => "unsupported_configuration",
            Self::CapacityExhausted => "capacity_exhausted",
            Self::PersistenceFailed => "persistence_failed",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::PrerequisiteUnavailable => "prerequisite_unavailable",
            Self::PersistenceUncertain => "persistence_uncertain",
        }
    }

    /// Returns `true` iff this `WireErrorCode` maps to retryable `DiscoveryUnavailable` on a
    /// WebSocket `WireErrorReply` frame (4 retryable codes; the other 22 are `DiscoveryRefused`).
    #[allow(dead_code)]
    pub(crate) fn is_retryable_ws(self) -> bool {
        matches!(
            self,
            Self::AuthorityUnavailable
                | Self::CapacityExhausted
                | Self::PersistenceUncertain
                | Self::PrerequisiteUnavailable
        )
    }
}

impl Display for WireErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Wire topology DTOs & Binding canonical codec
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    pub authority_id: String,
    pub cluster: String,
    pub storage_namespace: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IntentRef {
    pub operation_id: String,
    pub intent_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Incarnation {
    pub node_id: String,
    pub generation: NonZeroU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantRef {
    pub operation_id: String,
    pub order: NonZeroU64,
    pub owner: Incarnation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedQwpOrigin {
    pub raw: String,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
}

impl ParsedQwpOrigin {
    /// Parses and validates a coordinator-supplied `qwp_origin` URL.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty()
            || raw.len() > MAX_DISCOVERY_QWP_ORIGIN_BYTES
            || !is_printable_non_ws_ascii(raw)
        {
            return Err(protocol_err(
                "discovery qwp_origin must be 1..=2048 bytes of printable non-whitespace ASCII",
            ));
        }

        let after_scheme = if let Some(rest) = raw.strip_prefix("https://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("wss://") {
            rest
        } else {
            return Err(protocol_err(
                "discovery qwp_origin must use lowercase 'https://' or 'wss://' scheme",
            ));
        };

        if after_scheme
            .bytes()
            .any(|b| matches!(b, b'@' | b'\\' | b'?' | b'#'))
        {
            return Err(protocol_err(
                "discovery qwp_origin must not contain userinfo, backslash, query, or fragment",
            ));
        }

        let (authority, raw_path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, ""),
        };

        if authority.is_empty() {
            return Err(protocol_err(
                "discovery qwp_origin authority must not be empty",
            ));
        }

        let (host, port) = parse_origin_authority(authority)?;
        let path = parse_origin_path(raw_path)?;

        Ok(Self {
            raw: raw.to_string(),
            host,
            port,
            path,
        })
    }
}

fn parse_origin_authority(authority: &str) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6_str, after_bracket)) = rest.split_once(']') else {
            return Err(protocol_err(
                "discovery qwp_origin IPv6 authority is missing closing ']'",
            ));
        };
        if ipv6_str.contains('%') {
            return Err(protocol_err(
                "discovery qwp_origin IPv6 authority must not contain a zone identifier",
            ));
        }
        let ipv6 = ipv6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| protocol_err("discovery qwp_origin contains an invalid IPv6 literal"))?;
        let port = if after_bracket.is_empty() {
            443
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            parse_strict_port(port_str).ok_or_else(|| {
                protocol_err("discovery qwp_origin port must be in 1..=65535 without leading zeros")
            })?
        } else {
            return Err(protocol_err(
                "discovery qwp_origin contains unexpected characters after IPv6 literal",
            ));
        };
        return Ok((ipv6.to_string(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(protocol_err(
            "discovery qwp_origin authority contains misplaced brackets",
        ));
    }

    let (host_part, port) = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':') {
                return Err(protocol_err(
                    "discovery qwp_origin IPv6 literals must be bracketed",
                ));
            }
            let p = parse_strict_port(port_str).ok_or_else(|| {
                protocol_err("discovery qwp_origin port must be in 1..=65535 without leading zeros")
            })?;
            (h, p)
        }
        None => (authority, 443),
    };

    if host_part.is_empty() {
        return Err(protocol_err("discovery qwp_origin host must not be empty"));
    }

    if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
        return Ok((ipv4.to_string(), port));
    }

    if !is_valid_rfc1123_dns_hostname(host_part) {
        return Err(protocol_err(
            "discovery qwp_origin host must be a valid RFC-1123 hostname or IP literal",
        ));
    }

    Ok((host_part.to_string(), port))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_origin_path(raw_path: &str) -> Result<Option<String>> {
    if raw_path.is_empty() || raw_path == "/" {
        return Ok(None);
    }
    let Some(rest) = raw_path.strip_prefix('/') else {
        return Err(protocol_err(
            "discovery qwp_origin path must start with '/'",
        ));
    };
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(protocol_err(
                "discovery qwp_origin path must not contain empty, '.', or '..' segments",
            ));
        }
    }

    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&hi_b), Some(&lo_b)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(protocol_err(
                    "discovery qwp_origin path contains truncated percent-encoding",
                ));
            };
            let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
                return Err(protocol_err(
                    "discovery qwp_origin path contains invalid percent-encoding",
                ));
            };
            let decoded = (hi << 4) | lo;
            if decoded <= 0x1F || matches!(decoded, 0x7F | 0x2E | 0x2F | 0x5C) {
                return Err(protocol_err(
                    "discovery qwp_origin path contains forbidden percent-encoded byte",
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    Ok(Some(raw_path.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub scope: Scope,
    pub database_id: String,
    pub active_intent: IntentRef,
    pub epoch: NonZeroU64,
    pub grant: GrantRef,
    pub endpoint_revision: NonZeroU64,
    pub qwp_origin: ParsedQwpOrigin,
    pub tls_identity: TlsPeerName,
}

impl Binding {
    fn validate_fields(&self) -> Result<()> {
        validate_uuid("binding.scope.authority_id", &self.scope.authority_id)?;
        validate_cluster_name(&self.scope.cluster)?;
        validate_storage_namespace(&self.scope.storage_namespace)?;
        validate_database_id(&self.database_id)?;
        validate_operation_or_stream_id(
            "binding.active_intent.operation_id",
            &self.active_intent.operation_id,
        )?;
        validate_intent_digest(&self.active_intent.intent_digest)?;
        validate_operation_or_stream_id("binding.grant.operation_id", &self.grant.operation_id)?;
        validate_uuid("binding.grant.owner.node_id", &self.grant.owner.node_id)?;
        Ok(())
    }

    /// Decodes a `Binding` from a parsed strict `mc/1` JSON value.
    pub(crate) fn from_json_value(value: &JsonValue) -> Result<Self> {
        let JsonValue::Object(obj) = value else {
            return Err(protocol_err("discovery binding must be a JSON object"));
        };
        require_exact_keys(
            obj,
            &[
                "active_intent",
                "database_id",
                "endpoint_revision",
                "epoch",
                "grant",
                "qwp_origin",
                "scope",
                "tls_identity",
            ],
        )?;

        let scope_obj = require_exact_keys(
            get_object(obj, "scope")?,
            &["authority_id", "cluster", "storage_namespace"],
        )?;
        let authority_id = get_str(scope_obj, "authority_id")?;
        validate_uuid("binding.scope.authority_id", authority_id)?;
        let cluster = get_str(scope_obj, "cluster")?;
        validate_cluster_name(cluster)?;
        let storage_namespace = get_str(scope_obj, "storage_namespace")?;
        validate_storage_namespace(storage_namespace)?;

        let database_id = get_str(obj, "database_id")?;
        validate_database_id(database_id)?;

        let intent_obj = require_exact_keys(
            get_object(obj, "active_intent")?,
            &["intent_digest", "operation_id"],
        )?;
        let intent_op_id = get_str(intent_obj, "operation_id")?;
        validate_operation_or_stream_id("binding.active_intent.operation_id", intent_op_id)?;
        let intent_digest = get_str(intent_obj, "intent_digest")?;
        validate_intent_digest(intent_digest)?;

        let epoch = parse_wire_nonzero_u64("binding.epoch", get_str(obj, "epoch")?)?;

        let grant_obj = require_exact_keys(
            get_object(obj, "grant")?,
            &["operation_id", "order", "owner"],
        )?;
        let grant_op_id = get_str(grant_obj, "operation_id")?;
        validate_operation_or_stream_id("binding.grant.operation_id", grant_op_id)?;
        let order = parse_wire_nonzero_u64("binding.grant.order", get_str(grant_obj, "order")?)?;

        let owner_obj =
            require_exact_keys(get_object(grant_obj, "owner")?, &["generation", "node_id"])?;
        let node_id = get_str(owner_obj, "node_id")?;
        validate_uuid("binding.grant.owner.node_id", node_id)?;
        let generation = parse_wire_nonzero_u64(
            "binding.grant.owner.generation",
            get_str(owner_obj, "generation")?,
        )?;

        let endpoint_revision = parse_wire_nonzero_u64(
            "binding.endpoint_revision",
            get_str(obj, "endpoint_revision")?,
        )?;
        let qwp_origin = ParsedQwpOrigin::parse(get_str(obj, "qwp_origin")?)?;
        let tls_identity = TlsPeerName::parse(get_str(obj, "tls_identity")?)?;

        Ok(Self {
            scope: Scope {
                authority_id: authority_id.to_string(),
                cluster: cluster.to_string(),
                storage_namespace: storage_namespace.to_string(),
            },
            database_id: database_id.to_string(),
            active_intent: IntentRef {
                operation_id: intent_op_id.to_string(),
                intent_digest: intent_digest.to_string(),
            },
            epoch,
            grant: GrantRef {
                operation_id: grant_op_id.to_string(),
                order,
                owner: Incarnation {
                    node_id: node_id.to_string(),
                    generation,
                },
            },
            endpoint_revision,
            qwp_origin,
            tls_identity,
        })
    }

    /// Encodes canonical ASCII-sorted JSON (`<= 4,096` B).
    #[allow(dead_code)]
    pub(crate) fn to_canonical_json(&self) -> Result<String> {
        self.validate_fields()?;

        let mut scope = BTreeMap::new();
        scope.insert(
            "authority_id".to_string(),
            JsonValue::String(self.scope.authority_id.clone()),
        );
        scope.insert(
            "cluster".to_string(),
            JsonValue::String(self.scope.cluster.clone()),
        );
        scope.insert(
            "storage_namespace".to_string(),
            JsonValue::String(self.scope.storage_namespace.clone()),
        );

        let mut active_intent = BTreeMap::new();
        active_intent.insert(
            "intent_digest".to_string(),
            JsonValue::String(self.active_intent.intent_digest.clone()),
        );
        active_intent.insert(
            "operation_id".to_string(),
            JsonValue::String(self.active_intent.operation_id.clone()),
        );

        let mut owner = BTreeMap::new();
        owner.insert(
            "generation".to_string(),
            JsonValue::String(self.grant.owner.generation.get().to_string()),
        );
        owner.insert(
            "node_id".to_string(),
            JsonValue::String(self.grant.owner.node_id.clone()),
        );

        let mut grant = BTreeMap::new();
        grant.insert(
            "operation_id".to_string(),
            JsonValue::String(self.grant.operation_id.clone()),
        );
        grant.insert(
            "order".to_string(),
            JsonValue::String(self.grant.order.get().to_string()),
        );
        grant.insert("owner".to_string(), JsonValue::Object(owner));

        let mut root = BTreeMap::new();
        root.insert(
            "active_intent".to_string(),
            JsonValue::Object(active_intent),
        );
        root.insert(
            "database_id".to_string(),
            JsonValue::String(self.database_id.clone()),
        );
        root.insert(
            "endpoint_revision".to_string(),
            JsonValue::String(self.endpoint_revision.get().to_string()),
        );
        root.insert(
            "epoch".to_string(),
            JsonValue::String(self.epoch.get().to_string()),
        );
        root.insert("grant".to_string(), JsonValue::Object(grant));
        root.insert(
            "qwp_origin".to_string(),
            JsonValue::String(self.qwp_origin.raw.clone()),
        );
        root.insert("scope".to_string(), JsonValue::Object(scope));
        root.insert(
            "tls_identity".to_string(),
            JsonValue::String(self.tls_identity.as_str().to_string()),
        );

        encode_canonical_json_bounded(&JsonValue::Object(root), MAX_BINDING_CANONICAL_JSON_BYTES)
    }

    /// Encodes unpadded base64url(canonical JSON) (`<= 5,462` B) for `X-QWP-Managed-Binding`.
    #[allow(dead_code)]
    pub(crate) fn to_managed_header_value(&self) -> Result<String> {
        let json = self.to_canonical_json()?;
        let encoded = Base64UrlUnpadded::encode_string(json.as_bytes());
        if encoded.len() > MAX_BINDING_HEADER_BYTES {
            return Err(protocol_err(format!(
                "encoded X-QWP-Managed-Binding exceeds {MAX_BINDING_HEADER_BYTES}-byte cap"
            )));
        }
        Ok(encoded)
    }

    /// Decodes an echoed unpadded base64url `X-QWP-Managed-Binding` header (`<= 5,462` B).
    #[allow(dead_code)]
    pub(crate) fn from_managed_header_value(encoded: &str) -> Result<Self> {
        if encoded.is_empty() || encoded.len() > MAX_BINDING_HEADER_BYTES {
            return Err(protocol_err(format!(
                "X-QWP-Managed-Binding header length must be 1..={MAX_BINDING_HEADER_BYTES} bytes"
            )));
        }
        if encoded.contains('=') {
            return Err(protocol_err(
                "X-QWP-Managed-Binding header must be unpadded base64url",
            ));
        }
        let decoded = Base64UrlUnpadded::decode_vec(encoded).map_err(|_| {
            protocol_err("X-QWP-Managed-Binding header is not valid unpadded base64url")
        })?;
        if decoded.len() > MAX_BINDING_CANONICAL_JSON_BYTES {
            return Err(protocol_err(format!(
                "decoded X-QWP-Managed-Binding JSON exceeds {MAX_BINDING_CANONICAL_JSON_BYTES}-byte cap"
            )));
        }
        let value = parse_json_bytes(&decoded)?;
        Self::from_json_value(&value)
    }

    /// Reports the first mismatched field in exact Seam 2 order.
    #[allow(dead_code)]
    pub(crate) fn first_mismatch_field(&self, other: &Binding) -> Option<&'static str> {
        if self.scope != other.scope {
            return Some("scope");
        }
        if self.database_id != other.database_id {
            return Some("database_id");
        }
        if self.active_intent != other.active_intent {
            return Some("active_intent");
        }
        if self.epoch != other.epoch {
            return Some("epoch");
        }
        if self.grant.operation_id != other.grant.operation_id {
            return Some("grant.operation_id");
        }
        if self.grant.order != other.grant.order {
            return Some("grant.order");
        }
        if self.grant.owner.node_id != other.grant.owner.node_id {
            return Some("grant.owner.node_id");
        }
        if self.grant.owner.generation != other.grant.owner.generation {
            return Some("grant.owner.generation");
        }
        if self.endpoint_revision != other.endpoint_revision {
            return Some("endpoint_revision");
        }
        if self.qwp_origin != other.qwp_origin {
            return Some("qwp_origin");
        }
        if self.tls_identity != other.tls_identity {
            return Some("tls_identity");
        }
        None
    }

    /// Decodes an echoed `X-QWP-Managed-Binding` header and returns the first mismatched field.
    ///
    /// Returns `None` if `echoed_b64` fails to decode or matches all 11 fields.
    #[allow(dead_code)]
    pub(crate) fn first_mismatch_field_from_header(
        &self,
        echoed_b64: &str,
    ) -> Option<&'static str> {
        let other = Self::from_managed_header_value(echoed_b64).ok()?;
        self.first_mismatch_field(&other)
    }
}

// ---------------------------------------------------------------------------
// Shared outbound HTTP upgrade validators
// ---------------------------------------------------------------------------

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

/// Validates an outbound HTTP request target path before writing bytes to a socket.
#[allow(dead_code)]
pub(crate) fn validate_outbound_http_path(path: &str) -> Result<()> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' || !bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(config_err(
            "outbound HTTP request path must start with '/' and contain only printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

/// Validates an outbound HTTP `Host` header value before writing bytes to a socket.
#[allow(dead_code)]
pub(crate) fn validate_outbound_http_host(host: &str) -> Result<()> {
    let bytes = host.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(config_err(
            "outbound HTTP Host header must be non-empty printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

/// Validates an outbound HTTP header name (RFC 9110 token) and value (no CR, LF, NUL, or
/// forbidden control bytes `0x00..=0x08`, `0x0A..=0x1F`, `0x7F`) before writing bytes to a socket.
#[allow(dead_code)]
pub(crate) fn validate_outbound_http_header(name: &str, value: &str) -> Result<()> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_rfc9110_tchar) {
        return Err(config_err(
            "outbound HTTP header name is not a valid RFC 9110 token",
        ));
    }
    if value
        .bytes()
        .any(|b| b <= 0x08 || (0x0A..=0x1F).contains(&b) || b == 0x7F)
    {
        return Err(config_err(format!(
            "outbound HTTP header '{name}' value contains forbidden control bytes"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cursor progression & historical prefix validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub authority_id: String,
    pub database_id: Option<String>,
    pub term: NonZeroU64,
    pub leader_id: u64,
    pub index: NonZeroU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CursorRelation {
    Newer,
    Duplicate,
}

/// Validates forward monotonic progression (`prev -> next`).
///
/// Returns a Raft-fork `ProtocolError` on authority/database/term/leader conflict or index
/// regression.
pub(crate) fn validate_cursor_progression(prev: &Cursor, next: &Cursor) -> Result<CursorRelation> {
    if prev.authority_id != next.authority_id {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: authority_id changed from {} to {}; restart client if cluster was intentionally replaced",
            prev.authority_id, next.authority_id
        )));
    }

    if next.index < prev.index {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: cursor index regressed from {} to {}",
            prev.index, next.index
        )));
    }

    if next.index == prev.index {
        if prev.term == next.term
            && prev.leader_id == next.leader_id
            && prev.database_id == next.database_id
        {
            return Ok(CursorRelation::Duplicate);
        }
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: conflicting cursor metadata at index {}",
            next.index
        )));
    }

    // next.index > prev.index
    if prev.database_id.is_some() && prev.database_id != next.database_id {
        return Err(raft_fork_err(
            "coordinator Raft history fork: bound database_id changed or cleared across advancing cursor",
        ));
    }

    if next.term < prev.term {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: term regressed from {} to {} while index advanced",
            prev.term, next.term
        )));
    }

    if next.term == prev.term && next.leader_id != prev.leader_id {
        return Err(raft_fork_err(format!(
            "coordinator Raft history fork: leader_id changed from {} to {} within term {}",
            prev.leader_id, next.leader_id, next.term
        )));
    }

    Ok(CursorRelation::Newer)
}

/// Validates that `older` is a consistent historical prefix of `high_water`.
///
/// Returns a Raft-fork `ProtocolError` on genuine history fork or if `older.index > high_water.index`.
#[allow(dead_code)]
pub(crate) fn validate_historical_prefix(older: &Cursor, high_water: &Cursor) -> Result<()> {
    match validate_cursor_progression(older, high_water)? {
        CursorRelation::Newer | CursorRelation::Duplicate => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Projection, server, snapshot, and outcome DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum PrimaryProjection {
    Active { binding: Box<Binding> },
    NoActive { reason: ReasonCode },
    BindingRefused { reason: ReasonCode },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DiscoveryServerRole {
    Primary,
    Replica,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ServerKey {
    pub node_id: String,
    pub generation: NonZeroU64,
    pub endpoint_revision: NonZeroU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveryServer {
    pub node_id: String,
    pub generation: NonZeroU64,
    pub endpoint_revision: NonZeroU64,
    pub role: DiscoveryServerRole,
    pub qwp_origin: ParsedQwpOrigin,
    pub tls_identity: TlsPeerName,
    pub zone: Option<String>,
    pub read_ready: bool,
}

impl DiscoveryServer {
    #[allow(dead_code)]
    pub(crate) fn server_key(&self) -> ServerKey {
        ServerKey {
            node_id: self.node_id.clone(),
            generation: self.generation,
            endpoint_revision: self.endpoint_revision,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoverySnapshot {
    pub cursor: Cursor,
    pub primary: PrimaryProjection,
    pub servers: Vec<DiscoveryServer>,
}

impl DiscoverySnapshot {
    /// Canonical equality ignoring CSPRNG replica shuffle order.
    #[allow(dead_code)]
    pub(crate) fn canonically_equal(&self, other: &Self) -> bool {
        if self.cursor != other.cursor
            || self.primary != other.primary
            || self.servers.len() != other.servers.len()
        {
            return false;
        }
        if self.servers == other.servers {
            return true;
        }
        let mut left: Vec<&DiscoveryServer> = self.servers.iter().collect();
        let mut right: Vec<&DiscoveryServer> = other.servers.iter().collect();
        let cmp = |a: &&DiscoveryServer, b: &&DiscoveryServer| {
            let role_ord = |r: DiscoveryServerRole| match r {
                DiscoveryServerRole::Primary => 0u8,
                DiscoveryServerRole::Replica => 1u8,
            };
            (
                a.node_id.as_str(),
                a.generation.get(),
                a.endpoint_revision.get(),
                role_ord(a.role),
                a.qwp_origin.raw.as_str(),
                a.tls_identity.as_str(),
                a.zone.as_deref(),
                a.read_ready,
            )
                .cmp(&(
                    b.node_id.as_str(),
                    b.generation.get(),
                    b.endpoint_revision.get(),
                    role_ord(b.role),
                    b.qwp_origin.raw.as_str(),
                    b.tls_identity.as_str(),
                    b.zone.as_deref(),
                    b.read_ready,
                ))
        };
        left.sort_unstable_by(cmp);
        right.sort_unstable_by(cmp);
        left == right
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DiscoveryOutcome {
    Ok(Arc<DiscoverySnapshot>),
    Unavailable {
        reason: ReasonCode,
        quorum_unavailable: bool,
        detail: String,
    },
    Refused {
        error_code: Option<WireErrorCode>,
        reason: ReasonCode,
        http_status: Option<u16>,
        detail: String,
    },
    Tls(Error),
    Cancelled(Error),
    Protocol(Error),
}

// ---------------------------------------------------------------------------
// Local ASCII log::warn! throttle helper
// ---------------------------------------------------------------------------

const TLS_RELOAD_WARN_INTERVAL: Duration = Duration::from_secs(5);
const OPERATIONAL_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Discovery warning categories with fixed local throttle policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DiscoveryWarnEvent {
    /// `5 s` throttle.
    CoordTlsReloadFailed,
    /// `5 s` throttle.
    DataPlaneRootsReloadFailed,
    /// `60 s` throttle.
    KeyPermissions,
    /// `60 s` throttle.
    QuorumLossFallback,
    /// `60 s` throttle.
    WatchAuthRefused,
    /// `60 s` throttle.
    ThreadSpawnDegraded,
    /// Once per process (`AtomicBool`).
    TrustBoundaryWebpkiAuth,
    /// Once per process (`AtomicBool`).
    ClassicalTlsKeyExchange,
}

impl DiscoveryWarnEvent {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::CoordTlsReloadFailed => "coord_tls_reload_failed",
            Self::DataPlaneRootsReloadFailed => "data_plane_roots_reload_failed",
            Self::KeyPermissions => "key_permissions",
            Self::QuorumLossFallback => "quorum_loss_fallback",
            Self::WatchAuthRefused => "watch_auth_refused",
            Self::ThreadSpawnDegraded => "thread_spawn_degraded",
            Self::TrustBoundaryWebpkiAuth => "trust_boundary_webpki_auth",
            Self::ClassicalTlsKeyExchange => "classical_tls_key_exchange",
        }
    }
}

pub(crate) struct WarnRateLimiter {
    interval: Duration,
    last_logged: Mutex<Option<Instant>>,
}

impl WarnRateLimiter {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_logged: Mutex::new(None),
        }
    }

    pub(crate) fn should_log_at(&self, now: Instant) -> bool {
        let mut guard = self
            .last_logged
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            None => {
                *guard = Some(now);
                true
            }
            Some(prev) => {
                if now.saturating_duration_since(prev) >= self.interval {
                    *guard = Some(now);
                    true
                } else {
                    false
                }
            }
        }
    }
}

pub(crate) struct OnceWarnLimiter {
    warned: AtomicBool,
}

impl OnceWarnLimiter {
    pub(crate) const fn new() -> Self {
        Self {
            warned: AtomicBool::new(false),
        }
    }

    pub(crate) fn should_log(&self) -> bool {
        !self.warned.swap(true, Ordering::AcqRel)
    }
}

static COORD_TLS_RELOAD_LIMITER: WarnRateLimiter = WarnRateLimiter::new(TLS_RELOAD_WARN_INTERVAL);
static DATA_PLANE_ROOTS_RELOAD_LIMITER: WarnRateLimiter =
    WarnRateLimiter::new(TLS_RELOAD_WARN_INTERVAL);
static KEY_PERMISSIONS_LIMITER: WarnRateLimiter = WarnRateLimiter::new(OPERATIONAL_WARN_INTERVAL);
static QUORUM_LOSS_FALLBACK_LIMITER: WarnRateLimiter =
    WarnRateLimiter::new(OPERATIONAL_WARN_INTERVAL);
static WATCH_AUTH_REFUSED_LIMITER: WarnRateLimiter =
    WarnRateLimiter::new(OPERATIONAL_WARN_INTERVAL);
static THREAD_SPAWN_DEGRADED_LIMITER: WarnRateLimiter =
    WarnRateLimiter::new(OPERATIONAL_WARN_INTERVAL);
static TRUST_BOUNDARY_WEBPKI_WARNED: OnceWarnLimiter = OnceWarnLimiter::new();
static CLASSICAL_TLS_KEX_WARNED: OnceWarnLimiter = OnceWarnLimiter::new();

fn sanitize_ascii_log_detail(detail: &str) -> String {
    let mut out = String::with_capacity(detail.len().min(256));
    for ch in detail.chars() {
        if out.len() >= 256 {
            break;
        }
        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

/// Emits a strictly ASCII `log::warn!` message subject to the category's throttle policy.
///
/// Returns `true` if the warning passed its throttle gate and was emitted.
#[allow(dead_code)]
pub(crate) fn warn_discovery_throttled(event: DiscoveryWarnEvent, detail: &str) -> bool {
    let now = Instant::now();
    let allow = match event {
        DiscoveryWarnEvent::CoordTlsReloadFailed => COORD_TLS_RELOAD_LIMITER.should_log_at(now),
        DiscoveryWarnEvent::DataPlaneRootsReloadFailed => {
            DATA_PLANE_ROOTS_RELOAD_LIMITER.should_log_at(now)
        }
        DiscoveryWarnEvent::KeyPermissions => KEY_PERMISSIONS_LIMITER.should_log_at(now),
        DiscoveryWarnEvent::QuorumLossFallback => QUORUM_LOSS_FALLBACK_LIMITER.should_log_at(now),
        DiscoveryWarnEvent::WatchAuthRefused => WATCH_AUTH_REFUSED_LIMITER.should_log_at(now),
        DiscoveryWarnEvent::ThreadSpawnDegraded => THREAD_SPAWN_DEGRADED_LIMITER.should_log_at(now),
        DiscoveryWarnEvent::TrustBoundaryWebpkiAuth => TRUST_BOUNDARY_WEBPKI_WARNED.should_log(),
        DiscoveryWarnEvent::ClassicalTlsKeyExchange => CLASSICAL_TLS_KEX_WARNED.should_log(),
    };
    if allow {
        let sanitized = sanitize_ascii_log_detail(detail);
        log::warn!("questdb: discovery: {}: {}", event.code(), sanitized);
    }
    allow
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH_UUID: &str = "11111111-2222-4333-8444-555555555555";
    const AUTH_UUID_2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DB_UUID: &str = "22222222-3333-4444-8555-666666666666";
    const DB_UUID_2: &str = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    const NODE_UUID_1: &str = "33333333-4444-4555-8666-777777777777";
    const NODE_UUID_2: &str = "44444444-5555-4666-8777-888888888888";
    const NODE_UUID_3: &str = "55555555-6666-4777-8888-999999999999";
    const DIGEST_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DIGEST_64_2: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const STORAGE_NS: &str =
        "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).unwrap()
    }

    fn sample_binding() -> Binding {
        Binding {
            scope: Scope {
                authority_id: AUTH_UUID.to_string(),
                cluster: "prod-eu".to_string(),
                storage_namespace: STORAGE_NS.to_string(),
            },
            database_id: DB_UUID.to_string(),
            active_intent: IntentRef {
                operation_id: "op-intent-1".to_string(),
                intent_digest: DIGEST_64.to_string(),
            },
            epoch: nz(7),
            grant: GrantRef {
                operation_id: "op-grant-1".to_string(),
                order: nz(3),
                owner: Incarnation {
                    node_id: NODE_UUID_1.to_string(),
                    generation: nz(11),
                },
            },
            endpoint_revision: nz(19),
            qwp_origin: ParsedQwpOrigin::parse("wss://primary.example.com:9000/qwp").unwrap(),
            tls_identity: TlsPeerName::parse("primary.example.com").unwrap(),
        }
    }

    fn sample_cursor(
        authority_id: &str,
        database_id: Option<&str>,
        term: u64,
        leader_id: u64,
        index: u64,
    ) -> Cursor {
        Cursor {
            authority_id: authority_id.to_string(),
            database_id: database_id.map(str::to_string),
            term: nz(term),
            leader_id,
            index: nz(index),
        }
    }

    fn sample_server(
        node_id: &str,
        role: DiscoveryServerRole,
        zone: Option<&str>,
    ) -> DiscoveryServer {
        DiscoveryServer {
            node_id: node_id.to_string(),
            generation: nz(1),
            endpoint_revision: nz(2),
            role,
            qwp_origin: ParsedQwpOrigin::parse("https://node.example.com:9000/").unwrap(),
            tls_identity: TlsPeerName::parse("node.example.com").unwrap(),
            zone: zone.map(str::to_string),
            read_ready: true,
        }
    }

    fn assert_non_fork_protocol_err<T: Debug>(res: Result<T>) {
        let err = res.expect_err("expected non-fork discovery ProtocolError");
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(!err.is_raft_history_fork());
    }

    fn assert_raft_fork_err<T: Debug>(res: Result<T>) {
        let err = res.expect_err("expected Raft-fork ProtocolError");
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert!(err.is_discovery_protocol_error());
        assert!(err.is_raft_history_fork());
    }

    #[test]
    fn closed_reason_code_has_exact_24_wire_values() {
        let expected = [
            ("none", ReasonCode::None),
            ("boot_pending", ReasonCode::BootPending),
            ("shutdown", ReasonCode::Shutdown),
            ("local_state_unexplained", ReasonCode::LocalStateUnexplained),
            ("identity_conflict", ReasonCode::IdentityConflict),
            ("storage_conflict", ReasonCode::StorageConflict),
            ("history_missing", ReasonCode::HistoryMissing),
            ("storage_unavailable", ReasonCode::StorageUnavailable),
            ("authority_unavailable", ReasonCode::AuthorityUnavailable),
            ("stale_incarnation", ReasonCode::StaleIncarnation),
            ("superseded", ReasonCode::Superseded),
            (
                "unsupported_configuration",
                ReasonCode::UnsupportedConfiguration,
            ),
            ("catchup_pending", ReasonCode::CatchupPending),
            ("catchup_refused", ReasonCode::CatchupRefused),
            ("drain_incomplete", ReasonCode::DrainIncomplete),
            ("switch_torn", ReasonCode::SwitchTorn),
            ("request_timeout", ReasonCode::RequestTimeout),
            ("persistence_failed", ReasonCode::PersistenceFailed),
            ("persistence_uncertain", ReasonCode::PersistenceUncertain),
            ("retry_exhausted", ReasonCode::RetryExhausted),
            ("capacity_exhausted", ReasonCode::CapacityExhausted),
            ("observation_stale", ReasonCode::ObservationStale),
            ("binding_unverified", ReasonCode::BindingUnverified),
            ("clock_unreliable", ReasonCode::ClockUnreliable),
        ];
        assert_eq!(expected.len(), 24);
        let mut seen = HashSet::new();
        for (wire, variant) in expected {
            assert_eq!(ReasonCode::parse_wire(wire).unwrap(), variant);
            assert_eq!(variant.as_str(), wire);
            assert_eq!(variant.to_string(), wire);
            assert!(seen.insert(variant));
        }
        assert_non_fork_protocol_err(ReasonCode::parse_wire("NONE"));
        assert_non_fork_protocol_err(ReasonCode::parse_wire("unknown_reason"));
    }

    #[test]
    fn closed_wire_error_code_has_exact_26_values_and_4_retryable_ws_codes() {
        let expected = [
            ("invalid_message", WireErrorCode::InvalidMessage, false),
            ("unauthenticated", WireErrorCode::Unauthenticated, false),
            ("not_authorized", WireErrorCode::NotAuthorized, false),
            (
                "operation_not_found",
                WireErrorCode::OperationNotFound,
                false,
            ),
            ("node_not_found", WireErrorCode::NodeNotFound, false),
            ("head_not_found", WireErrorCode::HeadNotFound, false),
            ("method_not_allowed", WireErrorCode::MethodNotAllowed, false),
            ("intent_conflict", WireErrorCode::IntentConflict, false),
            ("revision_conflict", WireErrorCode::RevisionConflict, false),
            ("stale_incarnation", WireErrorCode::StaleIncarnation, false),
            (
                "authority_mismatch",
                WireErrorCode::AuthorityMismatch,
                false,
            ),
            ("superseded", WireErrorCode::Superseded, false),
            ("storage_conflict", WireErrorCode::StorageConflict, false),
            ("identity_conflict", WireErrorCode::IdentityConflict, false),
            ("history_missing", WireErrorCode::HistoryMissing, false),
            (
                "work_snapshot_changed",
                WireErrorCode::WorkSnapshotChanged,
                false,
            ),
            ("message_too_large", WireErrorCode::MessageTooLarge, false),
            (
                "unsupported_media_type",
                WireErrorCode::UnsupportedMediaType,
                false,
            ),
            (
                "unsupported_format",
                WireErrorCode::UnsupportedFormat,
                false,
            ),
            (
                "unsupported_effect",
                WireErrorCode::UnsupportedEffect,
                false,
            ),
            (
                "unsupported_configuration",
                WireErrorCode::UnsupportedConfiguration,
                false,
            ),
            ("capacity_exhausted", WireErrorCode::CapacityExhausted, true),
            (
                "persistence_failed",
                WireErrorCode::PersistenceFailed,
                false,
            ),
            (
                "authority_unavailable",
                WireErrorCode::AuthorityUnavailable,
                true,
            ),
            (
                "prerequisite_unavailable",
                WireErrorCode::PrerequisiteUnavailable,
                true,
            ),
            (
                "persistence_uncertain",
                WireErrorCode::PersistenceUncertain,
                true,
            ),
        ];
        assert_eq!(expected.len(), 26);
        let mut retryable_count = 0;
        let mut seen = HashSet::new();
        for (wire, variant, retryable) in expected {
            assert_eq!(WireErrorCode::parse_wire(wire).unwrap(), variant);
            assert_eq!(variant.as_str(), wire);
            assert_eq!(variant.to_string(), wire);
            assert_eq!(variant.is_retryable_ws(), retryable);
            if retryable {
                retryable_count += 1;
            }
            assert!(seen.insert(variant));
        }
        assert_eq!(retryable_count, 4);
        assert_non_fork_protocol_err(WireErrorCode::parse_wire("internal_error"));
    }

    #[test]
    fn tls_peer_name_parses_dns_ipv4_ipv6_and_rejects_hostile_values() {
        let dns = TlsPeerName::parse("coord-1.prod.internal").unwrap();
        assert_eq!(dns.as_str(), "coord-1.prod.internal");
        assert!(matches!(dns.server_name(), ServerName::DnsName(_)));

        let ipv4 = TlsPeerName::parse("127.0.0.1").unwrap();
        assert_eq!(ipv4.as_str(), "127.0.0.1");
        assert!(matches!(ipv4.server_name(), ServerName::IpAddress(_)));

        let ipv6_bracketed = TlsPeerName::parse("[2001:0db8::1]").unwrap();
        assert_eq!(ipv6_bracketed.as_str(), "2001:db8::1");
        assert!(matches!(
            ipv6_bracketed.server_name(),
            ServerName::IpAddress(_)
        ));

        let ipv6_bare = TlsPeerName::parse("::1").unwrap();
        assert_eq!(ipv6_bare.as_str(), "::1");

        assert_eq!(
            TlsPeerName::format_http_host("coord-1.example.com", 9093),
            "coord-1.example.com:9093"
        );
        assert_eq!(
            TlsPeerName::format_http_host("127.0.0.1", 9093),
            "127.0.0.1:9093"
        );
        assert_eq!(
            TlsPeerName::format_http_host("2001:db8::1", 9093),
            "[2001:db8::1]:9093"
        );
        assert_eq!(
            TlsPeerName::format_http_host("[2001:db8::1]", 9093),
            "[2001:db8::1]:9093"
        );

        for bad in [
            "",
            "*.example.com",
            "[example.com]",
            "[127.0.0.1]",
            "[2001:db8::1%eth0]",
            "2001:db8::1%eth0",
            ".",
            "..",
            "127.0.0.1.",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001",
            "foo.0x",
            "foo.123",
            "-bad.example.com",
            "bad-.example.com",
            "https://example.com",
            "example.com:9093",
            "bad host",
            "bad\nhost",
            &"a".repeat(257),
        ] {
            assert_non_fork_protocol_err(TlsPeerName::parse(bad));
        }
    }

    #[test]
    fn parsed_qwp_origin_enforces_exact_wire_grammar() {
        let p1 = ParsedQwpOrigin::parse("https://db.example.com").unwrap();
        assert_eq!(p1.raw, "https://db.example.com");
        assert_eq!(p1.host, "db.example.com");
        assert_eq!(p1.port, 443);
        assert_eq!(p1.path, None);

        // Bare root "/" normalizes path to None while preserving raw verbatim.
        let p2 = ParsedQwpOrigin::parse("wss://db.example.com/").unwrap();
        assert_eq!(p2.raw, "wss://db.example.com/");
        assert_eq!(p2.host, "db.example.com");
        assert_eq!(p2.port, 443);
        assert_eq!(p2.path, None);

        let p3 = ParsedQwpOrigin::parse("wss://[2001:0db8::1]:9443/custom/read").unwrap();
        assert_eq!(p3.raw, "wss://[2001:0db8::1]:9443/custom/read");
        assert_eq!(p3.host, "2001:db8::1");
        assert_eq!(p3.port, 9443);
        assert_eq!(p3.path.as_deref(), Some("/custom/read"));

        let p4 = ParsedQwpOrigin::parse("https://127.0.0.1:9000/v1/ok%20path").unwrap();
        assert_eq!(p4.host, "127.0.0.1");
        assert_eq!(p4.port, 9000);
        assert_eq!(p4.path.as_deref(), Some("/v1/ok%20path"));

        for bad in [
            "",
            "http://db.example.com",
            "ws://db.example.com",
            "HTTPS://db.example.com",
            "WSS://db.example.com",
            "https://",
            "https://user@db.example.com",
            "https://db.example.com\\path",
            "https://db.example.com/a?x=1",
            "https://db.example.com/a#frag",
            "https://db.example.com:0",
            "https://db.example.com:0443",
            "https://db.example.com:65536",
            "https://db.example.com:",
            "https://2001:db8::1:9000",
            "https://[2001:db8::1%eth0]:9000",
            "https://[2001:db8::1%25eth0]:9000",
            "https://0177.0.0.1:9000",
            "https://2130706433:9000",
            "https://0x7f000001:9000",
            "https://1.2.3.0x4:9000",
            "https://127.0.0.1.:9000",
            "https://foo.0x:9000",
            "https://*.example.com:9000",
            "https://db.example.com//a",
            "https://db.example.com/a/",
            "https://db.example.com/.",
            "https://db.example.com/..",
            "https://db.example.com/a/./b",
            "https://db.example.com/a/../b",
            "https://db.example.com/%00",
            "https://db.example.com/%1f",
            "https://db.example.com/%7f",
            "https://db.example.com/%2e",
            "https://db.example.com/%2E",
            "https://db.example.com/%2f",
            "https://db.example.com/%2F",
            "https://db.example.com/%5c",
            "https://db.example.com/%5C",
            "https://db.example.com/%2",
            "https://db.example.com/%ZZ",
            "https://db.example.com/bad space",
            &format!("https://db.example.com/{}", "a".repeat(2040)),
        ] {
            assert_non_fork_protocol_err(ParsedQwpOrigin::parse(bad));
        }
    }

    #[test]
    fn binding_canonical_json_base64url_round_trip_and_golden_order() {
        let binding = sample_binding();
        let canonical = binding.to_canonical_json().unwrap();
        let expected_json = format!(
            concat!(
                r#"{{"active_intent":{{"intent_digest":"{}","operation_id":"op-intent-1"}},"#,
                r#""database_id":"{}","endpoint_revision":"19","epoch":"7","#,
                r#""grant":{{"operation_id":"op-grant-1","order":"3","#,
                r#""owner":{{"generation":"11","node_id":"{}"}}}},"#,
                r#""qwp_origin":"wss://primary.example.com:9000/qwp","#,
                r#""scope":{{"authority_id":"{}","cluster":"prod-eu","storage_namespace":"{}"}},"#,
                r#""tls_identity":"primary.example.com"}}"#
            ),
            DIGEST_64, DB_UUID, NODE_UUID_1, AUTH_UUID, STORAGE_NS
        );
        assert_eq!(canonical, expected_json);

        let header = binding.to_managed_header_value().unwrap();
        assert!(!header.contains('='));
        assert!(!header.contains('+'));
        assert!(!header.contains('/'));
        assert!(header.len() <= MAX_BINDING_HEADER_BYTES);

        let decoded = Binding::from_managed_header_value(&header).unwrap();
        assert_eq!(decoded, binding);
        assert_eq!(binding.first_mismatch_field(&decoded), None);
        assert_eq!(binding.first_mismatch_field_from_header(&header), None);

        // Reject padded base64url, oversized headers, and invalid wire fields.
        assert_non_fork_protocol_err(Binding::from_managed_header_value(&format!("{header}=")));
        assert_non_fork_protocol_err(Binding::from_managed_header_value(""));
        assert_non_fork_protocol_err(Binding::from_managed_header_value(
            &"A".repeat(MAX_BINDING_HEADER_BYTES + 1),
        ));
        assert_eq!(
            binding.first_mismatch_field_from_header("not!valid!b64"),
            None
        );

        // Reject "sha256:" prefix on intent_digest (must be bare 64 lowercase hex).
        let bad_digest_json = canonical.replace(DIGEST_64, &format!("sha256:{DIGEST_64}"));
        let bad_digest_b64 = Base64UrlUnpadded::encode_string(bad_digest_json.as_bytes());
        assert_non_fork_protocol_err(Binding::from_managed_header_value(&bad_digest_b64));

        // Reject LONG_NULL database_id.
        let bad_db_json = canonical.replace(DB_UUID, QUESTDB_LONG_NULL_UUID);
        let bad_db_b64 = Base64UrlUnpadded::encode_string(bad_db_json.as_bytes());
        assert_non_fork_protocol_err(Binding::from_managed_header_value(&bad_db_b64));

        // Reject all-zero unbound storage_namespace.
        let bad_ns_json = canonical.replace(STORAGE_NS, UNBOUND_STORAGE_NAMESPACE);
        let bad_ns_b64 = Base64UrlUnpadded::encode_string(bad_ns_json.as_bytes());
        assert_non_fork_protocol_err(Binding::from_managed_header_value(&bad_ns_b64));

        // Independent base64url oracle containing both '-' and '_' (non-alphanumeric URL-safe
        // alphabet characters) and explicit rejection of standard base64 '+' and '/'.
        let mut url_binding = sample_binding();
        url_binding.active_intent.operation_id = "op-???~~~".to_string();
        let url_header = url_binding.to_managed_header_value().unwrap();
        let expected_url_header = concat!(
            "eyJhY3RpdmVfaW50ZW50Ijp7ImludGVudF9kaWdlc3QiOiIwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1",
            "Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwib3BlcmF0aW9uX2lk",
            "Ijoib3AtPz8_fn5-In0sImRhdGFiYXNlX2lkIjoiMjIyMjIyMjItMzMzMy00NDQ0LTg1NTUtNjY2",
            "NjY2NjY2NjY2IiwiZW5kcG9pbnRfcmV2aXNpb24iOiIxOSIsImVwb2NoIjoiNyIsImdyYW50Ijp7",
            "Im9wZXJhdGlvbl9pZCI6Im9wLWdyYW50LTEiLCJvcmRlciI6IjMiLCJvd25lciI6eyJnZW5lcmF0",
            "aW9uIjoiMTEiLCJub2RlX2lkIjoiMzMzMzMzMzMtNDQ0NC00NTU1LTg2NjYtNzc3Nzc3Nzc3Nzc3",
            "In19LCJxd3Bfb3JpZ2luIjoid3NzOi8vcHJpbWFyeS5leGFtcGxlLmNvbTo5MDAwL3F3cCIsInNj",
            "b3BlIjp7ImF1dGhvcml0eV9pZCI6IjExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1",
            "NSIsImNsdXN0ZXIiOiJwcm9kLWV1Iiwic3RvcmFnZV9uYW1lc3BhY2UiOiJzaGEyNTY6YWJjZGVm",
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4",
            "OSJ9LCJ0bHNfaWRlbnRpdHkiOiJwcmltYXJ5LmV4YW1wbGUuY29tIn0"
        );
        assert_eq!(url_header, expected_url_header);
        assert!(url_header.contains('-') && url_header.contains('_'));
        assert_eq!(
            Binding::from_managed_header_value(&url_header).unwrap(),
            url_binding
        );
        assert_non_fork_protocol_err(Binding::from_managed_header_value(
            &url_header.replace('-', "+"),
        ));
        assert_non_fork_protocol_err(Binding::from_managed_header_value(
            &url_header.replace('_', "/"),
        ));

        // Reject canonical JSON > 4,096 B on encode (with field-valid values so
        // `validate_fields()` passes and `encode_canonical_json_bounded` enforces the cap)
        // and encoded header > 5,462 B on decode.
        let mut oversized = sample_binding();
        oversized.qwp_origin = ParsedQwpOrigin::parse(&format!(
            "wss://a.b/{}",
            "\"".repeat(MAX_DISCOVERY_QWP_ORIGIN_BYTES - 10)
        ))
        .unwrap();
        oversized.validate_fields().unwrap();
        let canonical_err = oversized
            .to_canonical_json()
            .expect_err("expected canonical JSON > 4,096 B to fail");
        assert!(
            canonical_err.msg().contains("4096-byte cap"),
            "expected 4096-byte cap error, got: {}",
            canonical_err.msg()
        );
        assert_non_fork_protocol_err::<String>(Err(canonical_err));
        let header_err = oversized
            .to_managed_header_value()
            .expect_err("expected header encode > 4,096 B canonical JSON to fail");
        assert!(
            header_err.msg().contains("4096-byte cap"),
            "expected 4096-byte cap error, got: {}",
            header_err.msg()
        );
        assert_non_fork_protocol_err::<String>(Err(header_err));

        let over_4k = " ".repeat(MAX_BINDING_CANONICAL_JSON_BYTES + 1);
        let over_4k_b64 = Base64UrlUnpadded::encode_string(over_4k.as_bytes());
        assert!(over_4k_b64.len() > MAX_BINDING_HEADER_BYTES);
        assert_non_fork_protocol_err(Binding::from_managed_header_value(&over_4k_b64));

        // Reject integer epoch, zero epoch, leading-zero epoch, and extra unknown field.
        for mutated_json in [
            canonical.replace(r#""epoch":"7""#, r#""epoch":7"#),
            canonical.replace(r#""epoch":"7""#, r#""epoch":"0""#),
            canonical.replace(r#""epoch":"7""#, r#""epoch":"07""#),
            format!("{},\"extra\":null}}", &canonical[..canonical.len() - 1]),
        ] {
            let b64 = Base64UrlUnpadded::encode_string(mutated_json.as_bytes());
            assert_non_fork_protocol_err(Binding::from_managed_header_value(&b64));
        }
    }

    #[test]
    fn binding_first_mismatch_field_checks_exact_11_field_priority_order() {
        let base = sample_binding();
        let mut mutated = base.clone();

        // Mutate from lowest priority (11th) up to highest priority (1st) so each mutation
        // overrides all lower-priority mismatches.
        mutated.tls_identity = TlsPeerName::parse("other.example.com").unwrap();
        assert_eq!(base.first_mismatch_field(&mutated), Some("tls_identity"));
        assert_eq!(
            base.first_mismatch_field_from_header(&mutated.to_managed_header_value().unwrap()),
            Some("tls_identity")
        );

        mutated.qwp_origin = ParsedQwpOrigin::parse("wss://other.example.com:9000/qwp").unwrap();
        assert_eq!(base.first_mismatch_field(&mutated), Some("qwp_origin"));

        mutated.endpoint_revision = nz(20);
        assert_eq!(
            base.first_mismatch_field(&mutated),
            Some("endpoint_revision")
        );

        mutated.grant.owner.generation = nz(12);
        assert_eq!(
            base.first_mismatch_field(&mutated),
            Some("grant.owner.generation")
        );

        mutated.grant.owner.node_id = NODE_UUID_2.to_string();
        assert_eq!(
            base.first_mismatch_field(&mutated),
            Some("grant.owner.node_id")
        );

        mutated.grant.order = nz(4);
        assert_eq!(base.first_mismatch_field(&mutated), Some("grant.order"));

        mutated.grant.operation_id = "op-grant-2".to_string();
        assert_eq!(
            base.first_mismatch_field(&mutated),
            Some("grant.operation_id")
        );

        mutated.epoch = nz(8);
        assert_eq!(base.first_mismatch_field(&mutated), Some("epoch"));

        mutated.active_intent.intent_digest = DIGEST_64_2.to_string();
        assert_eq!(base.first_mismatch_field(&mutated), Some("active_intent"));

        mutated.database_id = DB_UUID_2.to_string();
        assert_eq!(base.first_mismatch_field(&mutated), Some("database_id"));

        mutated.scope.cluster = "prod-us".to_string();
        assert_eq!(base.first_mismatch_field(&mutated), Some("scope"));
    }

    #[test]
    fn cursor_progression_and_historical_prefix_enforce_raft_invariants() {
        let pre_bind = sample_cursor(AUTH_UUID, None, 1, 1, 10);
        let bound_11 = sample_cursor(AUTH_UUID, Some(DB_UUID), 1, 1, 11);
        let bound_12_new_term = sample_cursor(AUTH_UUID, Some(DB_UUID), 2, 2, 12);

        // Valid pre-bind None -> Some(db) transition and duplicate check.
        assert_eq!(
            validate_cursor_progression(&pre_bind, &pre_bind).unwrap(),
            CursorRelation::Duplicate
        );
        assert_eq!(
            validate_cursor_progression(&pre_bind, &bound_11).unwrap(),
            CursorRelation::Newer
        );
        assert_eq!(
            validate_cursor_progression(&bound_11, &bound_12_new_term).unwrap(),
            CursorRelation::Newer
        );
        assert!(validate_historical_prefix(&pre_bind, &bound_12_new_term).is_ok());
        assert!(validate_historical_prefix(&bound_11, &bound_12_new_term).is_ok());
        assert!(validate_historical_prefix(&bound_12_new_term, &bound_12_new_term).is_ok());

        // Authority mismatch -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID_2, Some(DB_UUID), 1, 1, 12),
        ));
        // Index regression -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(&bound_12_new_term, &bound_11));
        assert_raft_fork_err(validate_historical_prefix(&bound_12_new_term, &bound_11));
        // Conflicting metadata at equal index -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, Some(DB_UUID), 2, 1, 11),
        ));
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, Some(DB_UUID), 1, 2, 11),
        ));
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, Some(DB_UUID_2), 1, 1, 11),
        ));
        // Bound database_id cleared or mutated -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, None, 1, 1, 12),
        ));
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, Some(DB_UUID_2), 1, 1, 12),
        ));
        // Term regression -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(
            &bound_12_new_term,
            &sample_cursor(AUTH_UUID, Some(DB_UUID), 1, 2, 13),
        ));
        // Same term, different leader_id -> Raft fork.
        assert_raft_fork_err(validate_cursor_progression(
            &bound_11,
            &sample_cursor(AUTH_UUID, Some(DB_UUID), 1, 9, 12),
        ));
        // Conflicting older cursor fails historical prefix check.
        assert_raft_fork_err(validate_historical_prefix(
            &sample_cursor(AUTH_UUID, Some(DB_UUID), 2, 99, 11),
            &bound_12_new_term,
        ));
    }

    #[test]
    fn snapshot_canonically_equal_ignores_replica_order() {
        let s1 = sample_server(
            NODE_UUID_1,
            DiscoveryServerRole::Primary,
            Some("eu-west-1a"),
        );
        let s2 = sample_server(
            NODE_UUID_2,
            DiscoveryServerRole::Replica,
            Some("eu-west-1b"),
        );
        let s3 = sample_server(NODE_UUID_3, DiscoveryServerRole::Replica, None);

        let snap_a = DiscoverySnapshot {
            cursor: sample_cursor(AUTH_UUID, Some(DB_UUID), 2, 1, 5),
            primary: PrimaryProjection::Active {
                binding: Box::new(sample_binding()),
            },
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
        };
        let snap_b = DiscoverySnapshot {
            cursor: snap_a.cursor.clone(),
            primary: snap_a.primary.clone(),
            servers: vec![s3, s1, s2],
        };
        assert_ne!(snap_a, snap_b);
        assert!(snap_a.canonically_equal(&snap_b));

        let mut snap_c = snap_b.clone();
        snap_c.servers[0].read_ready = false;
        assert!(!snap_a.canonically_equal(&snap_c));
    }

    #[test]
    fn outbound_http_validators_reject_injection_and_bad_tokens() {
        assert!(validate_outbound_http_path("/v1/discovery").is_ok());
        assert!(validate_outbound_http_path("/api/v4/write").is_ok());
        for bad_path in [
            "",
            "v1/discovery",
            "/a b",
            "/a\r\n",
            "/a\x00",
            "/a\x7f",
            "/\u{00E9}",
        ] {
            let err = validate_outbound_http_path(bad_path).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        assert!(validate_outbound_http_host("coord.example.com:9093").is_ok());
        assert!(validate_outbound_http_host("[2001:db8::1]:9093").is_ok());
        for bad_host in ["", "a b:9093", "a\r\n:9093", "a\x00:9093", "a\x7f:9093"] {
            let err = validate_outbound_http_host(bad_host).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        assert!(validate_outbound_http_header("Authorization", "Bearer tok_123").is_ok());
        assert!(validate_outbound_http_header("X-Custom", "a\tb").is_ok());
        for bad_name in ["", "Bad Name", "X:Inject", "X\r\n"] {
            let err = validate_outbound_http_header(bad_name, "ok").unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }
        for bad_val in [
            "a\r\nb", "a\nb", "a\rb", "a\x00b", "a\x08b", "a\x1fb", "a\x7fb",
        ] {
            let err = validate_outbound_http_header("X-Test", bad_val).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(!err.msg().contains(bad_val));
        }
    }

    #[test]
    fn coordinator_endpoint_and_discovery_config_validation_and_redaction() {
        let ep1 = CoordinatorEndpoint::parse("Coord.Example.COM:9093").unwrap();
        assert_eq!(ep1.host, "Coord.Example.COM");
        assert_eq!(ep1.port, 9093);
        assert_eq!(ep1.normalized_key, "coord.example.com:9093");

        let ep2 = CoordinatorEndpoint::parse("[2001:0db8::1]:9093").unwrap();
        assert_eq!(ep2.host, "2001:db8::1");
        assert_eq!(ep2.normalized_key, "[2001:db8::1]:9093");

        for bad_ep in [
            "",
            "coord.example.com",
            "wss://coord.example.com:9093",
            "coord.example.com:9093/v1/discovery",
            "coord.example.com:0",
            "coord.example.com:09093",
            "2001:db8::1:9093",
            "[2001:db8::1%eth0]:9093",
            "bad host:9093",
        ] {
            assert_eq!(
                CoordinatorEndpoint::parse(bad_ep).unwrap_err().code(),
                ErrorCode::ConfigError
            );
        }

        let secret_path = PathBuf::from("/var/run/secrets/super-secret-ca.pem");
        let secret_cert = PathBuf::from("/var/run/secrets/client-secret-cert.pem");
        let secret_key = PathBuf::from("/var/run/secrets/client-secret-key.pem");
        let secret_id = "spiffe://cluster.local/ns/secret-ns/sa/secret-sa".to_string();

        let cfg = DiscoveryConfig {
            coordinators: vec![ep1.clone(), ep2],
            cluster: Some("prod".to_string()),
            authority_id: Some(AUTH_UUID.to_string()),
            scope_pins: ScopePins {
                managed_database_id: Some(DB_UUID.to_string()),
                managed_storage_namespace: Some(STORAGE_NS.to_string()),
            },
            tls: DiscoveryTlsPaths {
                roots: Some(secret_path),
                cert: Some(secret_cert),
                key: Some(secret_key),
                identity: Some(secret_id.clone()),
            },
            fallback_ca: default_fallback_ca(),
            stale_after: DEFAULT_DISCOVERY_STALE_AFTER,
            lookup_timeout: DEFAULT_DISCOVERY_LOOKUP_TIMEOUT,
            watch_attach_timeout: DEFAULT_WATCH_ATTACH_TIMEOUT,
            watch_pong_timeout: DEFAULT_WATCH_PONG_TIMEOUT,
            zone: Some("eu-west-1a".to_string()),
            zone_policy: ZonePolicy::Strict,
        };
        assert!(cfg.validate().is_ok());

        // Debug output must redact every TLS path and identity.
        let dbg_str = format!("{cfg:?}");
        assert!(!dbg_str.contains("super-secret-ca.pem"));
        assert!(!dbg_str.contains("client-secret-cert.pem"));
        assert!(!dbg_str.contains("client-secret-key.pem"));
        assert!(!dbg_str.contains(&secret_id));
        assert!(dbg_str.contains("<redacted>"));

        // Duplicate normalized coordinator rejected.
        let mut dup = cfg.clone();
        dup.coordinators
            .push(CoordinatorEndpoint::parse("coord.example.com:9093").unwrap());
        assert_eq!(dup.validate().unwrap_err().code(), ErrorCode::ConfigError);

        // Strict zone policy requires a zone.
        let mut strict_no_zone = cfg.clone();
        strict_no_zone.zone = None;
        assert_eq!(
            strict_no_zone.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // Zero stale_after rejected.
        let mut zero_stale = cfg.clone();
        zero_stale.stale_after = Duration::ZERO;
        assert_eq!(
            zero_stale.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // Inline PEM and unpaired cert/key rejected without echoing raw path.
        let mut inline_pem = cfg.clone();
        inline_pem.tls.roots = Some(PathBuf::from("-----BEGIN CERTIFICATE-----secret"));
        let pem_err = inline_pem.validate().unwrap_err();
        assert_eq!(pem_err.code(), ErrorCode::ConfigError);
        assert!(!pem_err.msg().contains("BEGIN CERTIFICATE"));

        let mut unpaired = cfg.clone();
        unpaired.tls.key = None;
        assert_eq!(
            unpaired.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        let mut id_without_mtls = cfg.clone();
        id_without_mtls.tls.cert = None;
        id_without_mtls.tls.key = None;
        assert_eq!(
            id_without_mtls.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // Overlong path (> 1,024 B) rejected without echoing path.
        let mut long_path = cfg.clone();
        long_path.tls.roots = Some(PathBuf::from("x".repeat(MAX_TLS_PATH_BYTES + 1)));
        let long_err = long_path.validate().unwrap_err();
        assert_eq!(long_err.code(), ErrorCode::ConfigError);
        assert!(!long_err.msg().contains("xxxxxxxx"));

        // Empty or >16 coordinators rejected.
        let mut empty_coords = cfg.clone();
        empty_coords.coordinators.clear();
        assert_eq!(
            empty_coords.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        let mut too_many_coords = cfg.clone();
        too_many_coords.coordinators = (1..=17)
            .map(|i| CoordinatorEndpoint::parse(&format!("coord-{i}.example.com:9093")).unwrap())
            .collect();
        assert_eq!(
            too_many_coords.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // Invalid ScopePins (LONG_NULL and all-zero storage_namespace) rejected.
        let mut bad_db_pin = cfg.clone();
        bad_db_pin.scope_pins.managed_database_id = Some(QUESTDB_LONG_NULL_UUID.to_string());
        assert_eq!(
            bad_db_pin.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        let mut bad_ns_pin = cfg.clone();
        bad_ns_pin.scope_pins.managed_storage_namespace =
            Some(UNBOUND_STORAGE_NAMESPACE.to_string());
        assert_eq!(
            bad_ns_pin.validate().unwrap_err().code(),
            ErrorCode::ConfigError
        );

        // tls_ca=pem_file without discovery_tls_roots / tls_roots must fail closed with ConfigError.
        let mut pem_no_roots = cfg.clone();
        pem_no_roots.tls.roots = None;
        pem_no_roots.fallback_ca = CertificateAuthority::PemFile;
        let pem_no_roots_err = pem_no_roots.validate().unwrap_err();
        assert_eq!(pem_no_roots_err.code(), ErrorCode::ConfigError);
        assert!(pem_no_roots_err.msg().contains("pem_file"));

        // tls_ca=pem_file with tls.roots configured remains valid.
        let mut pem_with_roots = cfg.clone();
        pem_with_roots.fallback_ca = CertificateAuthority::PemFile;
        assert!(pem_with_roots.validate().is_ok());

        // Built-in trust stores allow tls.roots = None.
        #[cfg(feature = "tls-webpki-certs")]
        {
            let mut webpki_no_roots = cfg.clone();
            webpki_no_roots.tls.roots = None;
            webpki_no_roots.fallback_ca = CertificateAuthority::WebpkiRoots;
            assert!(webpki_no_roots.validate().is_ok());
        }
        #[cfg(feature = "tls-native-certs")]
        {
            let mut os_no_roots = cfg.clone();
            os_no_roots.tls.roots = None;
            os_no_roots.fallback_ca = CertificateAuthority::OsRoots;
            assert!(os_no_roots.validate().is_ok());
        }
        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        {
            let mut both_no_roots = cfg.clone();
            both_no_roots.tls.roots = None;
            both_no_roots.fallback_ca = CertificateAuthority::WebpkiAndOsRoots;
            assert!(both_no_roots.validate().is_ok());
        }
    }

    #[test]
    fn wire_zone_u64_and_server_key_helpers_validate_boundaries() {
        assert!(validate_wire_zone("eu-west-1a").is_ok());
        assert!(validate_wire_zone("0a._-").is_ok());
        assert!(validate_wire_zone(&"a".repeat(64)).is_ok());
        for bad_zone in ["", "-a", ".a", "_a", "EU", "eu west", &"a".repeat(65)] {
            assert_non_fork_protocol_err(validate_wire_zone(bad_zone));
        }

        assert_eq!(parse_wire_u64("leader_id", "0").unwrap(), 0);
        assert_eq!(parse_wire_u64("leader_id", "1").unwrap(), 1);
        assert_eq!(
            parse_wire_u64("leader_id", "18446744073709551615").unwrap(),
            u64::MAX
        );
        for bad_u64 in ["", "00", "01", "-1", "18446744073709551616", "12a"] {
            assert_non_fork_protocol_err(parse_wire_u64("leader_id", bad_u64));
        }

        let srv = sample_server(
            NODE_UUID_1,
            DiscoveryServerRole::Primary,
            Some("eu-west-1a"),
        );
        assert_eq!(
            srv.server_key(),
            ServerKey {
                node_id: NODE_UUID_1.to_string(),
                generation: nz(1),
                endpoint_revision: nz(2),
            }
        );
    }

    #[test]
    fn warn_rate_limiter_and_ascii_sanitizer_enforce_intervals() {
        let limiter_5s = WarnRateLimiter::new(Duration::from_secs(5));
        let t0 = Instant::now();
        assert!(limiter_5s.should_log_at(t0));
        assert!(!limiter_5s.should_log_at(t0 + Duration::from_secs(4)));
        assert!(limiter_5s.should_log_at(t0 + Duration::from_secs(5)));
        assert!(!limiter_5s.should_log_at(t0 + Duration::from_secs(9)));

        let limiter_60s = WarnRateLimiter::new(Duration::from_secs(60));
        assert!(limiter_60s.should_log_at(t0));
        assert!(!limiter_60s.should_log_at(t0 + Duration::from_secs(59)));
        assert!(limiter_60s.should_log_at(t0 + Duration::from_secs(60)));

        let sanitized = sanitize_ascii_log_detail("ok\r\n\x00\u{00E9}end");
        assert_eq!(sanitized, "ok????end");
        assert!(sanitized.bytes().all(|b| (0x20..=0x7E).contains(&b)));

        // Once-per-process limiter emits at most once without touching process-global state.
        let once = OnceWarnLimiter::new();
        assert!(once.should_log());
        assert!(!once.should_log());
        assert!(!once.should_log());
    }
}
