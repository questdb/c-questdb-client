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

//! Shared coordinator discovery connect-string parser, validator, and split-CA resolver.

use crate::discovery::types::{
    CoordinatorEndpoint, DEFAULT_DISCOVERY_LOOKUP_TIMEOUT, DEFAULT_DISCOVERY_STALE_AFTER,
    DEFAULT_WATCH_ATTACH_TIMEOUT, DEFAULT_WATCH_PONG_TIMEOUT, DiscoveryConfig, DiscoveryTlsPaths,
    DiscoveryWarnEvent, MAX_COORDINATORS, MAX_DISCOVERY_CONF_BYTES, MAX_SAN_LEN,
    MAX_TLS_PATH_BYTES, ScopePins, ZonePolicy, default_fallback_ca, is_valid_lowercase_uuid,
    validate_cluster_name, validate_config_zone, warn_discovery_throttled,
};
use crate::error::{Error, ErrorCode, Result};
use crate::ingress::CertificateAuthority;
use std::collections::HashSet;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn config_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ConfigError, msg)
}

/// Known coordinator discovery parameter keys.
pub(crate) const DISCOVERY_PARAM_KEYS: &[&str] = &[
    "discovery",
    "discovery_cluster",
    "discovery_authority",
    "discovery_tls_roots",
    "discovery_tls_cert",
    "discovery_tls_key",
    "discovery_identity",
    "discovery_stale_after_ms",
];

/// Returns `true` if `key` is a known `discovery` or `discovery_*` connect-string key.
pub(crate) fn is_discovery_param_key(key: &str) -> bool {
    DISCOVERY_PARAM_KEYS.contains(&key)
}

/// Returns `true` if `key` is `discovery` or starts with `discovery_` (ASCII case-insensitive).
pub(crate) fn is_any_discovery_key_prefix(key: &str) -> bool {
    key.eq_ignore_ascii_case("discovery")
        || key
            .as_bytes()
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"discovery_"))
}

fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle.is_empty() || h.len() < needle.len() {
        return false;
    }
    h.windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

/// Pre-detects coordinator discovery mode BEFORE `questdb_confstr` or key parsing runs.
///
/// Walks `key=value;` pairs respecting `;;` escapes so a static `addr=` string whose
/// password or token value happens to contain `"discovery="` returns `false`.
pub(crate) fn has_discovery_key(conf: &str) -> bool {
    let Some((_, params)) = conf.split_once("::") else {
        // Malformed string missing `::` will fail parsing anyway; redact if it
        // looks like a discovery connect string so secrets are never echoed.
        return contains_ascii_ci(conf, b"discovery=") || contains_ascii_ci(conf, b"discovery_");
    };

    let bytes = params.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        // Scan key up to `=` or single `;`.
        let key_start = pos;
        let mut eq_pos = None;
        let mut semi_pos = None;
        while pos < bytes.len() {
            match bytes[pos] {
                b'=' => {
                    eq_pos = Some(pos);
                    pos += 1;
                    break;
                }
                b';' => {
                    semi_pos = Some(pos);
                    pos += 1;
                    break;
                }
                _ => pos += 1,
            }
        }

        if let Some(eq) = eq_pos {
            let key = &params[key_start..eq];
            if is_any_discovery_key_prefix(key) {
                return true;
            }
            // Skip value up to an unescaped single `;`.
            while pos < bytes.len() {
                if bytes[pos] == b';' {
                    if pos + 1 < bytes.len() && bytes[pos + 1] == b';' {
                        pos += 2;
                        continue;
                    }
                    pos += 1;
                    break;
                }
                pos += 1;
            }
        } else {
            let end = semi_pos.unwrap_or(bytes.len());
            let segment = &params[key_start..end];
            if is_any_discovery_key_prefix(segment) {
                return true;
            }
        }
    }

    false
}

/// Validates connect-string discovery pre-conditions BEFORE `questdb_confstr` parses `conf`.
///
/// Returns `Ok(false)` immediately for non-discovery (static `addr=`) strings so static
/// length limits and error messages stay unchanged.
///
/// Returns `Ok(true)` when `conf` is a structurally valid discovery connect string header
/// (`wss::`, `<= 16,384` bytes, single `discovery=`, no `addr=`, no `path=`, no unknown
/// `discovery_*` keys).
pub(crate) fn precheck_discovery_conf_str(conf: &str) -> Result<bool> {
    if !has_discovery_key(conf) {
        return Ok(false);
    }

    if conf.len() > MAX_DISCOVERY_CONF_BYTES {
        return Err(config_err(format!(
            "discovery connect string exceeds maximum length of {MAX_DISCOVERY_CONF_BYTES} bytes"
        )));
    }

    let Some((service, params)) = conf.split_once("::") else {
        return Err(config_err(
            "invalid discovery connect string: missing '::' service separator (details redacted)",
        ));
    };

    if !service.eq_ignore_ascii_case("wss") {
        return Err(config_err(
            "coordinator discovery requires the 'wss' scheme (TLS 1.3 is mandatory); plaintext 'ws::discovery=...' and other schemes are forbidden",
        ));
    }

    let bytes = params.as_bytes();
    let mut pos = 0usize;
    let mut discovery_count = 0usize;
    let mut has_addr = false;
    let mut has_path = false;

    while pos < bytes.len() {
        let key_start = pos;
        let mut eq_pos = None;
        while pos < bytes.len() {
            match bytes[pos] {
                b'=' => {
                    eq_pos = Some(pos);
                    pos += 1;
                    break;
                }
                b';' => {
                    return Err(config_err(
                        "invalid discovery connect string syntax: parameter missing '=' (details redacted)",
                    ));
                }
                _ => pos += 1,
            }
        }
        let Some(eq) = eq_pos else {
            return Err(config_err(
                "invalid discovery connect string syntax: parameter missing '=' (details redacted)",
            ));
        };

        let key = &params[key_start..eq];
        if key.is_empty() {
            return Err(config_err(
                "invalid discovery connect string syntax: empty parameter key (details redacted)",
            ));
        }

        if key == "discovery" {
            discovery_count = discovery_count.saturating_add(1);
        } else if key.eq_ignore_ascii_case("discovery") {
            return Err(config_err(
                "invalid discovery parameter casing: use lowercase 'discovery=...'",
            ));
        } else if is_any_discovery_key_prefix(key) && !is_discovery_param_key(key) {
            return Err(config_err("unknown discovery configuration key"));
        } else if key == "addr" {
            has_addr = true;
        } else if key == "path" {
            has_path = true;
        }

        // Advance past value respecting `;;` escaped semicolons.
        while pos < bytes.len() {
            if bytes[pos] == b';' {
                if pos + 1 < bytes.len() && bytes[pos + 1] == b';' {
                    pos += 2;
                    continue;
                }
                pos += 1;
                break;
            }
            pos += 1;
        }
    }

    if discovery_count > 1 {
        return Err(config_err(
            "repeated 'discovery' parameter is not allowed (hint: combine coordinator endpoints into a single comma-separated 'discovery=host1:port1,host2:port2' parameter)",
        ));
    }
    if discovery_count == 0 {
        return Err(config_err(
            "discovery_* parameters require 'discovery=...' and cannot be used with static 'addr=...'",
        ));
    }
    if has_addr {
        return Err(config_err(
            "cannot combine 'discovery' and 'addr' in the same connect string",
        ));
    }
    if has_path {
        return Err(config_err(
            "'path' cannot be set with 'discovery' (hint: coordinator discovery uses '/v1/discovery' and receives server QWP paths from the coordinator)",
        ));
    }

    Ok(true)
}

/// Formats a `questdb_confstr` parse error, omitting details in discovery mode so
/// missing-semicolon secret mergers never leak into error strings.
pub(crate) fn redact_conf_parse_error(is_discovery: bool, err: impl Display) -> Error {
    if is_discovery {
        config_err("invalid discovery connect string syntax (details redacted)")
    } else {
        config_err(format!("Config parse error: {err}"))
    }
}

/// Parses a strictly positive millisecond timeout with saturating `Duration` arithmetic.
///
/// Rejects empty values, non-digit characters, and zero (`0`) without echoing raw input.
pub(crate) fn parse_discovery_positive_duration_ms(
    key: &str,
    raw: &str,
    zero_hint: Option<&str>,
) -> Result<Duration> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(config_err(format!(
            "invalid value for '{key}': expected a positive integer number of milliseconds"
        )));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return match zero_hint {
            Some(hint) => Err(config_err(format!(
                "'{key}' must be greater than 0 ({hint})"
            ))),
            None => Err(config_err(format!("'{key}' must be greater than 0"))),
        };
    }
    let millis = raw.parse::<u64>().unwrap_or(u64::MAX);
    Ok(Duration::from_millis(millis))
}

/// Validates a TLS file path without ever echoing the raw path in error messages.
pub(crate) fn validate_tls_path_redacted(path: &Path, key: &str) -> Result<()> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err(config_err(format!("'{key}' must not be empty")));
    }
    if raw_bytes.len() > MAX_TLS_PATH_BYTES {
        return Err(config_err(format!(
            "'{key}' exceeds maximum path length of {MAX_TLS_PATH_BYTES} bytes"
        )));
    }
    if raw_bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return Err(config_err(format!(
            "'{key}' contains forbidden control characters"
        )));
    }
    if let Some(s) = path.to_str()
        && (s.contains("-----BEGIN") || s.contains("-----END"))
    {
        return Err(config_err(format!(
            "'{key}' must be a filesystem path, not inline PEM material"
        )));
    }
    Ok(())
}

/// Parses `tls_ca` including `"pem_file"`, with cfg-gated `CertificateAuthority` arms and
/// optional raw-value redaction for discovery mode.
pub(crate) fn parse_tls_ca_value(raw: &str, redact: bool) -> Result<CertificateAuthority> {
    match raw {
        #[cfg(feature = "tls-webpki-certs")]
        "webpki_roots" => Ok(CertificateAuthority::WebpkiRoots),
        #[cfg(not(feature = "tls-webpki-certs"))]
        "webpki_roots" => Err(config_err(
            "Config parameter \"tls_ca=webpki_roots\" requires the \"tls-webpki-certs\" feature",
        )),

        #[cfg(feature = "tls-native-certs")]
        "os_roots" => Ok(CertificateAuthority::OsRoots),
        #[cfg(not(feature = "tls-native-certs"))]
        "os_roots" => Err(config_err(
            "Config parameter \"tls_ca=os_roots\" requires the \"tls-native-certs\" feature",
        )),

        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        "webpki_and_os_roots" => Ok(CertificateAuthority::WebpkiAndOsRoots),
        #[cfg(not(all(feature = "tls-webpki-certs", feature = "tls-native-certs")))]
        "webpki_and_os_roots" => Err(config_err(
            "Config parameter \"tls_ca=webpki_and_os_roots\" requires both the \"tls-webpki-certs\" and \"tls-native-certs\" features",
        )),

        "pem_file" => Ok(CertificateAuthority::PemFile),

        _ if redact => Err(config_err(
            "invalid value for 'tls_ca' (allowed: webpki_roots, os_roots, webpki_and_os_roots, pem_file)",
        )),
        _ => Err(config_err(format!("Invalid value {raw:?} for \"tls_ca\""))),
    }
}

/// Parses `zone_policy` (`"prefer"` or `"strict"`), redacting raw input when `redact` is true.
pub(crate) fn parse_zone_policy(raw: &str, redact: bool) -> Result<ZonePolicy> {
    match raw {
        "prefer" => Ok(ZonePolicy::Prefer),
        "strict" => Ok(ZonePolicy::Strict),
        _ if redact => Err(config_err(
            "invalid value for 'zone_policy' (expected 'prefer' or 'strict')",
        )),
        _ => Err(config_err(format!(
            "Invalid value {raw:?} for \"zone_policy\" (expected \"prefer\" or \"strict\")"
        ))),
    }
}

/// Validates and normalizes `zone` in discovery mode against `policy`.
///
/// Rejects NUL and control bytes before trimming spaces/tabs. Empty or whitespace-only values
/// become `None` under `ZonePolicy::Prefer` and fail closed with an actionable hint under
/// `ZonePolicy::Strict`. Non-empty trimmed values must be `1..=64` bytes of printable
/// non-whitespace ASCII (`0x21..=0x7E`).
pub(crate) fn normalize_discovery_zone(
    raw: Option<&str>,
    policy: ZonePolicy,
) -> Result<Option<String>> {
    let Some(s) = raw else {
        if policy == ZonePolicy::Strict {
            return Err(config_err(
                "'zone_policy=strict' requires a non-empty 'zone' parameter (hint: set 'zone=<zone-name>' or use 'zone_policy=prefer')",
            ));
        }
        return Ok(None);
    };

    // Reject NUL, CR, LF, and other non-tab control bytes before trimming so
    // `"az-1\n"` or `"\r\n"` cannot slip past whitespace trimming.
    if s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return Err(config_err(
            "discovery 'zone' contains forbidden control characters",
        ));
    }

    let trimmed = s.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        if policy == ZonePolicy::Strict {
            return Err(config_err(
                "'zone_policy=strict' requires a non-empty 'zone' parameter (hint: set 'zone=<zone-name>' or use 'zone_policy=prefer')",
            ));
        }
        return Ok(None);
    }

    validate_config_zone(trimmed)?;
    Ok(Some(trimmed.to_string()))
}

/// Parses and deduplicates a comma-separated `discovery=` coordinator list (`1..=16` entries).
///
/// Never echoes raw entry text so missing-semicolon secret mergers cannot leak into errors.
pub(crate) fn parse_discovery_coordinators(raw: &str) -> Result<Vec<CoordinatorEndpoint>> {
    if raw.is_empty() {
        return Err(config_err(
            "'discovery' must specify 1..=16 comma-separated 'host:port' coordinator endpoints",
        ));
    }

    let mut endpoints = Vec::new();
    let mut seen = HashSet::new();

    for entry in raw.split(',') {
        if entry.is_empty() {
            return Err(config_err(
                "'discovery' contains an empty coordinator entry (check for leading, trailing, or consecutive commas)",
            ));
        }
        if endpoints.len() >= MAX_COORDINATORS {
            return Err(config_err(format!(
                "'discovery' accepts at most {MAX_COORDINATORS} coordinator endpoints"
            )));
        }

        // Provide actionable migration hints without echoing raw entry contents.
        if entry.contains("://") || entry.contains('/') {
            return Err(config_err(
                "coordinator entry in 'discovery' must be 'host:port' without a scheme or path (hint: remove 'wss://' and '/v1/discovery', e.g. 'coord1:9093')",
            ));
        }
        if entry.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
            return Err(config_err(
                "coordinator entry in 'discovery' contains forbidden whitespace or control characters (hint: check for a missing ';' delimiter)",
            ));
        }
        if !entry.starts_with('[') && entry.matches(':').count() > 1 {
            return Err(config_err(
                "IPv6 coordinator entry in 'discovery' must be bracketed with an explicit port (hint: use '[ipv6]:port', e.g. '[::1]:9093')",
            ));
        }
        if !entry.contains(':')
            || (entry.starts_with('[')
                && entry
                    .split_once(']')
                    .is_some_and(|(_, after)| !after.starts_with(':')))
        {
            return Err(config_err(
                "coordinator entry in 'discovery' is missing an explicit ':port' (hint: specify an explicit port, e.g. 'coord1:9093')",
            ));
        }

        let endpoint = CoordinatorEndpoint::parse(entry)?;
        if !seen.insert(endpoint.normalized_key.clone()) {
            return Err(config_err(
                "duplicate coordinator endpoint in 'discovery' list after host/IPv6 normalization",
            ));
        }
        endpoints.push(endpoint);
    }

    if endpoints.is_empty() {
        return Err(config_err(
            "'discovery' must specify 1..=16 comma-separated 'host:port' coordinator endpoints",
        ));
    }

    Ok(endpoints)
}

/// Resolved coordinator and QuestDB data-plane TLS CA configuration for discovery mode.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResolvedDiscoveryTls {
    pub coordinator_roots: Option<PathBuf>,
    pub coordinator_fallback_ca: CertificateAuthority,
    pub data_plane_roots: Option<PathBuf>,
    pub data_plane_ca: CertificateAuthority,
}

impl Eq for ResolvedDiscoveryTls {}

/// Resolves split-CA precedence between `tls_roots`, `tls_roots_password`, `discovery_tls_roots`,
/// and explicit `tls_ca` at final validation/build time.
pub(crate) fn resolve_discovery_tls(
    tls_roots: Option<&Path>,
    tls_roots_password_set: bool,
    discovery_tls_roots: Option<&Path>,
    explicit_tls_ca: Option<CertificateAuthority>,
) -> Result<ResolvedDiscoveryTls> {
    if let Some(p) = tls_roots {
        validate_tls_path_redacted(p, "tls_roots")?;
    }
    if let Some(p) = discovery_tls_roots {
        validate_tls_path_redacted(p, "discovery_tls_roots")?;
    }

    if tls_roots.is_some()
        && let Some(ca) = explicit_tls_ca
        && ca != CertificateAuthority::PemFile
    {
        return Err(config_err(
            "'tls_roots' cannot be combined with a non-'pem_file' 'tls_ca'",
        ));
    }

    if tls_roots_password_set {
        let Some(dp_roots) = tls_roots else {
            return Err(config_err(
                "'tls_roots_password' in discovery mode requires both explicit 'tls_roots' (JKS/PKCS#12 keystore) and explicit 'discovery_tls_roots' (PEM CA bundle)",
            ));
        };
        let Some(coord_roots) = discovery_tls_roots else {
            return Err(config_err(
                "'tls_roots_password' requires an explicit 'discovery_tls_roots' PEM CA bundle (hint: coordinator discovery cannot reuse a password-protected JKS/PKCS#12 'tls_roots' keystore; export the coordinator CA to a PEM file and set 'discovery_tls_roots')",
            ));
        };
        return Ok(ResolvedDiscoveryTls {
            coordinator_roots: Some(coord_roots.to_path_buf()),
            coordinator_fallback_ca: CertificateAuthority::PemFile,
            data_plane_roots: Some(dp_roots.to_path_buf()),
            data_plane_ca: CertificateAuthority::PemFile,
        });
    }

    if explicit_tls_ca == Some(CertificateAuthority::PemFile)
        && tls_roots.is_none()
        && discovery_tls_roots.is_none()
    {
        return Err(config_err(
            "'tls_ca=pem_file' requires 'tls_roots' or 'discovery_tls_roots'",
        ));
    }

    // Coordinator roots: explicit discovery_tls_roots, else fallback to tls_roots, else tls_ca.
    let (coordinator_roots, coordinator_fallback_ca) = if let Some(coord) = discovery_tls_roots {
        (
            Some(coord.to_path_buf()),
            explicit_tls_ca.unwrap_or_else(default_fallback_ca),
        )
    } else if let Some(dp) = tls_roots {
        (Some(dp.to_path_buf()), CertificateAuthority::PemFile)
    } else {
        let ca = explicit_tls_ca.unwrap_or_else(default_fallback_ca);
        if ca == CertificateAuthority::PemFile {
            return Err(config_err(
                "no TLS root CA available for coordinator discovery; configure 'discovery_tls_roots' or 'tls_roots'",
            ));
        }
        (None, ca)
    };

    // Data-plane roots: explicit tls_roots; else fallback to discovery_tls_roots when tls_ca is
    // omitted or pem_file; else honor explicit non-pem_file tls_ca (or default).
    let (data_plane_roots, data_plane_ca) = if let Some(dp) = tls_roots {
        (Some(dp.to_path_buf()), CertificateAuthority::PemFile)
    } else if let Some(coord) = discovery_tls_roots
        && matches!(explicit_tls_ca, None | Some(CertificateAuthority::PemFile))
    {
        (Some(coord.to_path_buf()), CertificateAuthority::PemFile)
    } else {
        let ca = explicit_tls_ca.unwrap_or_else(default_fallback_ca);
        if ca == CertificateAuthority::PemFile {
            return Err(config_err(
                "'tls_ca=pem_file' requires 'tls_roots' or 'discovery_tls_roots'",
            ));
        }
        (None, ca)
    };

    Ok(ResolvedDiscoveryTls {
        coordinator_roots,
        coordinator_fallback_ca,
        data_plane_roots,
        data_plane_ca,
    })
}

/// Raw unvalidated discovery parameters collected by a write, read, or pool parser.
#[derive(Default)]
pub(crate) struct RawDiscoveryParams<'a> {
    pub discovery: Option<&'a str>,
    pub cluster: Option<&'a str>,
    pub authority: Option<&'a str>,
    pub tls_roots: Option<&'a Path>,
    pub tls_roots_password_set: bool,
    pub discovery_tls_roots: Option<&'a Path>,
    pub discovery_tls_cert: Option<&'a Path>,
    pub discovery_tls_key: Option<&'a Path>,
    pub discovery_identity: Option<&'a str>,
    pub explicit_tls_ca: Option<CertificateAuthority>,
    pub stale_after_ms: Option<&'a str>,
    pub zone: Option<&'a str>,
    pub zone_policy: Option<&'a str>,
    pub tls_verify_off: bool,
    pub path_set: bool,
    pub addr_set: bool,
    pub scope_pins: ScopePins,
}

/// Validated discovery configuration paired with resolved QuestDB data-plane TLS CA settings.
#[derive(Debug, Clone)]
pub(crate) struct ParsedDiscoveryConfig {
    // Consumed by ingress `SenderBuilder::from_conf` and downstream egress/pool config wiring.
    #[allow(dead_code)]
    pub discovery: DiscoveryConfig,
    /// Resolved QuestDB data-plane CA file path; consumed by downstream egress and pool TLS reloaders.
    #[allow(dead_code)]
    pub data_plane_roots: Option<PathBuf>,
    /// Resolved QuestDB data-plane CA mode; consumed by downstream egress and pool TLS reloaders.
    #[allow(dead_code)]
    pub data_plane_ca: CertificateAuthority,
}

/// Validates and builds a [`ParsedDiscoveryConfig`] from raw parameters.
pub(crate) fn build_discovery_config(
    raw: &RawDiscoveryParams<'_>,
) -> Result<ParsedDiscoveryConfig> {
    if raw.addr_set {
        return Err(config_err(
            "cannot combine 'discovery' and 'addr' in the same connect string",
        ));
    }
    if raw.path_set {
        return Err(config_err(
            "'path' cannot be set with 'discovery' (hint: coordinator discovery uses '/v1/discovery' and receives server QWP paths from the coordinator)",
        ));
    }
    if raw.tls_verify_off {
        return Err(config_err(
            "'tls_verify=unsafe_off' is forbidden in discovery mode; TLS certificate verification is mandatory",
        ));
    }

    let Some(discovery_raw) = raw.discovery else {
        return Err(config_err(
            "discovery_* parameters require 'discovery=...' and cannot be used with static 'addr=...'",
        ));
    };

    let coordinators = parse_discovery_coordinators(discovery_raw)?;

    let cluster = match raw.cluster {
        Some(c) => {
            validate_cluster_name(c).map_err(|_| {
                config_err(
                    "'discovery_cluster' must be 1..=256 bytes of printable non-whitespace ASCII",
                )
            })?;
            Some(c.to_string())
        }
        None => None,
    };

    let authority_id = match raw.authority {
        Some(a) => {
            if !is_valid_lowercase_uuid(a) {
                return Err(config_err(
                    "'discovery_authority' must be a 36-character lowercase hyphenated UUID",
                ));
            }
            Some(a.to_string())
        }
        None => None,
    };

    let resolved_tls = resolve_discovery_tls(
        raw.tls_roots,
        raw.tls_roots_password_set,
        raw.discovery_tls_roots,
        raw.explicit_tls_ca,
    )?;

    if let Some(cert) = raw.discovery_tls_cert {
        validate_tls_path_redacted(cert, "discovery_tls_cert")?;
    }
    if let Some(key) = raw.discovery_tls_key {
        validate_tls_path_redacted(key, "discovery_tls_key")?;
    }
    if raw.discovery_tls_cert.is_some() != raw.discovery_tls_key.is_some() {
        return Err(config_err(
            "'discovery_tls_cert' and 'discovery_tls_key' must be configured together",
        ));
    }

    let identity = match raw.discovery_identity {
        Some(id) => {
            if raw.discovery_tls_cert.is_none() || raw.discovery_tls_key.is_none() {
                return Err(config_err(
                    "'discovery_identity' requires both 'discovery_tls_cert' and 'discovery_tls_key'",
                ));
            }
            if id.is_empty()
                || id.len() > MAX_SAN_LEN
                || !id.bytes().all(|b| (0x21..=0x7E).contains(&b))
            {
                return Err(config_err(format!(
                    "'discovery_identity' must be 1..={MAX_SAN_LEN} bytes of printable non-whitespace ASCII"
                )));
            }
            Some(id.to_string())
        }
        None => None,
    };

    let stale_after = match raw.stale_after_ms {
        Some(s) => parse_discovery_positive_duration_ms(
            "discovery_stale_after_ms",
            s,
            Some(
                "hint: omit 'discovery_stale_after_ms' for the 30000 ms default or set a positive value",
            ),
        )?,
        None => DEFAULT_DISCOVERY_STALE_AFTER,
    };

    let zone_policy = match raw.zone_policy {
        Some(p) => parse_zone_policy(p, true)?,
        None => ZonePolicy::Prefer,
    };
    let zone = normalize_discovery_zone(raw.zone, zone_policy)?;

    let discovery = DiscoveryConfig {
        coordinators,
        cluster,
        authority_id,
        scope_pins: raw.scope_pins.clone(),
        tls: DiscoveryTlsPaths {
            roots: resolved_tls.coordinator_roots,
            cert: raw.discovery_tls_cert.map(Path::to_path_buf),
            key: raw.discovery_tls_key.map(Path::to_path_buf),
            identity,
        },
        fallback_ca: resolved_tls.coordinator_fallback_ca,
        stale_after,
        lookup_timeout: DEFAULT_DISCOVERY_LOOKUP_TIMEOUT,
        watch_attach_timeout: DEFAULT_WATCH_ATTACH_TIMEOUT,
        watch_pong_timeout: DEFAULT_WATCH_PONG_TIMEOUT,
        zone,
        zone_policy,
    };
    discovery.validate()?;

    Ok(ParsedDiscoveryConfig {
        discovery,
        data_plane_roots: resolved_tls.data_plane_roots,
        data_plane_ca: resolved_tls.data_plane_ca,
    })
}

/// Returns `true` if `ca` trusts public webpki root CAs (`WebpkiRoots` or `WebpkiAndOsRoots`).
// Consumed by ingress validation and downstream egress/pool config wiring.
#[allow(dead_code)]
pub(crate) fn is_webpki_ca(ca: CertificateAuthority) -> bool {
    match ca {
        #[cfg(feature = "tls-webpki-certs")]
        CertificateAuthority::WebpkiRoots => true,
        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        CertificateAuthority::WebpkiAndOsRoots => true,
        #[cfg(feature = "tls-native-certs")]
        CertificateAuthority::OsRoots => false,
        CertificateAuthority::PemFile => false,
    }
}

/// Pure predicate for the `trust_boundary_webpki_auth` warning condition.
// Consumed by `maybe_warn_trust_boundary_webpki_auth` and downstream egress/pool config wiring.
#[allow(dead_code)]
pub(crate) fn needs_trust_boundary_webpki_auth_warning(
    data_plane_ca: CertificateAuthority,
    has_questdb_auth: bool,
) -> bool {
    has_questdb_auth && is_webpki_ca(data_plane_ca)
}

/// Logs the once-per-process `trust_boundary_webpki_auth` warning when QuestDB auth is sent
/// with public webpki CA roots in discovery mode.
// Consumed by `maybe_warn_trust_boundary_webpki_auth` and unit tests.
#[allow(dead_code)]
fn maybe_warn_trust_boundary_webpki_auth_with(
    data_plane_ca: CertificateAuthority,
    has_questdb_auth: bool,
    emit: impl FnOnce() -> bool,
) -> bool {
    if needs_trust_boundary_webpki_auth_warning(data_plane_ca, has_questdb_auth) {
        emit()
    } else {
        false
    }
}

/// Logs the once-per-process `trust_boundary_webpki_auth` warning when QuestDB auth is sent
/// with public webpki CA roots in discovery mode.
// Consumed by ingress validation and downstream egress/pool config wiring.
#[allow(dead_code)]
pub(crate) fn maybe_warn_trust_boundary_webpki_auth(
    data_plane_ca: CertificateAuthority,
    has_questdb_auth: bool,
) -> bool {
    maybe_warn_trust_boundary_webpki_auth_with(data_plane_ca, has_questdb_auth, || {
        warn_discovery_throttled(
            DiscoveryWarnEvent::TrustBoundaryWebpkiAuth,
            "QuestDB auth is enabled with public webpki CA roots in discovery mode; configure a dedicated QuestDB CA via tls_roots and pin discovery_authority",
        )
    })
}

/// Fail-closed error returned on discovery write paths before managed failover is wired.
// Consumed by QWP/WS sender and pool write paths (otherwise unused in reader-only builds).
#[allow(dead_code)]
pub(crate) fn discovery_write_not_supported_error() -> Error {
    config_err(
        "coordinator discovery does not support write senders yet; use static 'wss::addr=...' for writes or set 'sender_pool_min=0' for read-only pools",
    )
}

/// Parses and validates discovery settings from a raw connect string without performing I/O.
///
/// Returns `Ok(None)` for static `addr=` connect strings (after verifying `zone_policy=strict`
/// is not set on static mode).
// Shared entry point for downstream egress/pool connect-string validation and unit tests.
#[allow(dead_code)]
pub(crate) fn validate_discovery_conf_str(conf: &str) -> Result<Option<ParsedDiscoveryConfig>> {
    let is_discovery = precheck_discovery_conf_str(conf)?;
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    let qwp_ws_addr_scan = if is_discovery {
        None
    } else {
        crate::ingress::scan_qwp_ws_addr_params(conf)?
    };
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    let conf_to_parse = qwp_ws_addr_scan
        .as_ref()
        .map(|scan| scan.sanitized_conf.as_str())
        .unwrap_or(conf);
    #[cfg(not(any(feature = "_sender-qwp-ws", feature = "_egress")))]
    let conf_to_parse = conf;

    let parsed = questdb_confstr::parse_conf_str(conf_to_parse)
        .map_err(|e| redact_conf_parse_error(is_discovery, e))?;
    let params = parsed.params();

    if !is_discovery {
        if let Some(zp) = params.get("zone_policy") {
            let policy = parse_zone_policy(zp, false)?;
            if policy == ZonePolicy::Strict {
                return Err(config_err(
                    "'zone_policy=strict' requires 'wss::discovery=...' and cannot be used with static 'addr=...'",
                ));
            }
        }
        return Ok(None);
    }

    let explicit_tls_ca = match params.get("tls_ca") {
        Some(val) => Some(parse_tls_ca_value(val, true)?),
        None => None,
    };

    let tls_verify_off = match params.get("tls_verify").map(String::as_str) {
        Some("on") | None => false,
        Some("unsafe_off") => true,
        Some(_) => {
            return Err(config_err(
                "invalid value for 'tls_verify' (expected 'on' or 'unsafe_off')",
            ));
        }
    };

    // Reject zero timeouts on connect_timeout, auth_timeout, auth_timeout_ms, request_timeout.
    for key in [
        "connect_timeout",
        "auth_timeout",
        "auth_timeout_ms",
        "request_timeout",
    ] {
        if let Some(val) = params.get(key) {
            let _ = parse_discovery_positive_duration_ms(key, val, None)?;
        }
    }

    let tls_roots = params.get("tls_roots").map(PathBuf::from);
    let discovery_tls_roots = params.get("discovery_tls_roots").map(PathBuf::from);
    let discovery_tls_cert = params.get("discovery_tls_cert").map(PathBuf::from);
    let discovery_tls_key = params.get("discovery_tls_key").map(PathBuf::from);

    let raw = RawDiscoveryParams {
        discovery: params.get("discovery").map(String::as_str),
        cluster: params.get("discovery_cluster").map(String::as_str),
        authority: params.get("discovery_authority").map(String::as_str),
        tls_roots: tls_roots.as_deref(),
        tls_roots_password_set: params.contains_key("tls_roots_password"),
        discovery_tls_roots: discovery_tls_roots.as_deref(),
        discovery_tls_cert: discovery_tls_cert.as_deref(),
        discovery_tls_key: discovery_tls_key.as_deref(),
        discovery_identity: params.get("discovery_identity").map(String::as_str),
        explicit_tls_ca,
        stale_after_ms: params.get("discovery_stale_after_ms").map(String::as_str),
        zone: params.get("zone").map(String::as_str),
        zone_policy: params.get("zone_policy").map(String::as_str),
        tls_verify_off,
        path_set: params.contains_key("path"),
        addr_set: params.contains_key("addr"),
        scope_pins: ScopePins::default(),
    };

    build_discovery_config(&raw).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_UUID: &str = "11111111-2222-4333-8444-555555555555";
    const SECRET: &str = "ULTRA_SECRET_TOKEN_987654";
    const SECRET_PATH: &str = "/secret/private/tenant-key-dir/ca.pem";

    fn assert_config_err_redacted<T: std::fmt::Debug>(res: Result<T>) -> Error {
        let err = res.expect_err("expected ConfigError");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(
            !err.msg().contains(SECRET),
            "error leaked secret: {}",
            err.msg()
        );
        assert!(
            !err.msg().contains(SECRET_PATH),
            "error leaked raw path: {}",
            err.msg()
        );
        err
    }

    #[test]
    fn has_discovery_key_distinguishes_keys_from_static_values() {
        assert!(has_discovery_key("wss::discovery=coord1:9093;"));
        assert!(has_discovery_key("ws::discovery=coord1:9093;"));
        assert!(has_discovery_key("wss::addr=h:9000;discovery_cluster=c;"));
        assert!(has_discovery_key(
            "wss::token=secret;;more;discovery_stale_after_ms=100;"
        ));
        assert!(has_discovery_key(
            "wss::discovery=coord1:9093token=ULTRA_SECRET_TOKEN_987654;"
        ));
        assert!(has_discovery_key("wss:discovery=coord1:9093;token=SECRET;"));

        // Static strings whose password/token values contain "discovery=" must not
        // falsely trigger discovery mode.
        assert!(!has_discovery_key(
            "wss::addr=localhost:9000;password=discovery=123;"
        ));
        assert!(!has_discovery_key(
            "wss::addr=localhost:9000;token=foo;;discovery=bar;"
        ));
        assert!(!has_discovery_key(
            "ws::addr=localhost:9000;zone=us-east-1;zone_policy=prefer;"
        ));
    }

    #[test]
    fn valid_discovery_strings_parse_expected_values() {
        let parsed = validate_discovery_conf_str(
            "wss::discovery=coord1.internal:9093,coord2.internal:9093;tls_roots=/ca/qdb.pem;zone=AZ-1;zone_policy=strict;",
        )
        .unwrap()
        .expect("expected discovery config");

        assert_eq!(parsed.discovery.coordinators.len(), 2);
        assert_eq!(
            parsed.discovery.coordinators[0].normalized_key,
            "coord1.internal:9093"
        );
        assert_eq!(
            parsed.discovery.coordinators[1].normalized_key,
            "coord2.internal:9093"
        );
        assert_eq!(
            parsed.discovery.tls.roots.as_deref(),
            Some(Path::new("/ca/qdb.pem"))
        );
        assert_eq!(
            parsed.data_plane_roots.as_deref(),
            Some(Path::new("/ca/qdb.pem"))
        );
        assert_eq!(parsed.data_plane_ca, CertificateAuthority::PemFile);
        assert_eq!(parsed.discovery.stale_after, Duration::from_millis(30_000));
        assert_eq!(
            parsed.discovery.lookup_timeout,
            Duration::from_millis(5_000)
        );
        assert_eq!(
            parsed.discovery.watch_attach_timeout,
            Duration::from_millis(2_000)
        );
        assert_eq!(
            parsed.discovery.watch_pong_timeout,
            Duration::from_millis(5_000)
        );
        assert_eq!(parsed.discovery.zone.as_deref(), Some("AZ-1"));
        assert_eq!(parsed.discovery.zone_policy, ZonePolicy::Strict);
    }

    #[test]
    fn valid_discovery_with_mtls_ipv6_cluster_authority_and_large_jwt() {
        let jwt = "a".repeat(4_500);
        let conf = format!(
            "wss::discovery=[2001:db8::1]:9093,127.0.0.1:9093;\
             discovery_cluster=prod-eu;\
             discovery_authority={VALID_UUID};\
             discovery_tls_roots=/ca/coord.pem;\
             discovery_tls_cert=/mtls/client.crt;\
             discovery_tls_key=/mtls/client.key;\
             discovery_identity=spiffe://cluster.local/ns/default/sa/qdb;\
             discovery_stale_after_ms=15000;\
             token={jwt};"
        );
        let parsed = validate_discovery_conf_str(&conf).unwrap().unwrap();
        assert_eq!(parsed.discovery.coordinators.len(), 2);
        assert_eq!(
            parsed.discovery.coordinators[0].normalized_key,
            "[2001:db8::1]:9093"
        );
        assert_eq!(parsed.discovery.cluster.as_deref(), Some("prod-eu"));
        assert_eq!(parsed.discovery.authority_id.as_deref(), Some(VALID_UUID));
        assert_eq!(
            parsed.discovery.tls.identity.as_deref(),
            Some("spiffe://cluster.local/ns/default/sa/qdb")
        );
        assert_eq!(parsed.discovery.stale_after, Duration::from_millis(15_000));
        assert_eq!(
            parsed.data_plane_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
    }

    #[test]
    fn max_16_coordinators_accepted_and_17_rejected() {
        let list_16 = (1..=16)
            .map(|i| format!("coord{i}.internal:9093"))
            .collect::<Vec<_>>()
            .join(",");
        let ok = validate_discovery_conf_str(&format!(
            "wss::discovery={list_16};discovery_tls_roots=/ca/c.pem;"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(ok.discovery.coordinators.len(), 16);

        let list_17 = (1..=17)
            .map(|i| format!("coord{i}.internal:9093"))
            .collect::<Vec<_>>()
            .join(",");
        let err = validate_discovery_conf_str(&format!(
            "wss::discovery={list_17};discovery_tls_roots=/ca/c.pem;"
        ))
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("16"));
    }

    #[test]
    fn split_ca_precedence_and_tls_ca_pem_file_rules() {
        // 1. discovery_tls_roots omitted, tls_roots set -> coordinator falls back to tls_roots.
        let r = resolve_discovery_tls(Some(Path::new("/ca/qdb.pem")), false, None, None).unwrap();
        assert_eq!(
            r.coordinator_roots.as_deref(),
            Some(Path::new("/ca/qdb.pem"))
        );
        assert_eq!(
            r.data_plane_roots.as_deref(),
            Some(Path::new("/ca/qdb.pem"))
        );
        assert_eq!(r.data_plane_ca, CertificateAuthority::PemFile);

        // 2. tls_roots omitted, discovery_tls_roots set, tls_ca omitted -> data plane falls back.
        let r = resolve_discovery_tls(None, false, Some(Path::new("/ca/coord.pem")), None).unwrap();
        assert_eq!(
            r.coordinator_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(
            r.data_plane_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(r.data_plane_ca, CertificateAuthority::PemFile);

        // 3. tls_ca=pem_file + discovery_tls_roots (no tls_roots) -> data plane falls back.
        let r = resolve_discovery_tls(
            None,
            false,
            Some(Path::new("/ca/coord.pem")),
            Some(CertificateAuthority::PemFile),
        )
        .unwrap();
        assert_eq!(
            r.data_plane_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(r.data_plane_ca, CertificateAuthority::PemFile);

        // 4. tls_ca=pem_file with both roots omitted -> ConfigError.
        let err = resolve_discovery_tls(None, false, None, Some(CertificateAuthority::PemFile))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // 5. Distinct tls_roots and discovery_tls_roots -> strict split CA.
        let r = resolve_discovery_tls(
            Some(Path::new("/ca/qdb.pem")),
            false,
            Some(Path::new("/ca/coord.pem")),
            None,
        )
        .unwrap();
        assert_eq!(
            r.coordinator_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(
            r.data_plane_roots.as_deref(),
            Some(Path::new("/ca/qdb.pem"))
        );
        assert_eq!(r.data_plane_ca, CertificateAuthority::PemFile);

        // 6. Explicit non-pem_file tls_ca with discovery_tls_roots -> honor explicit tls_ca on data plane.
        #[cfg(feature = "tls-native-certs")]
        {
            let r = resolve_discovery_tls(
                None,
                false,
                Some(Path::new("/ca/coord.pem")),
                Some(CertificateAuthority::OsRoots),
            )
            .unwrap();
            assert_eq!(
                r.coordinator_roots.as_deref(),
                Some(Path::new("/ca/coord.pem"))
            );
            assert_eq!(r.data_plane_roots, None);
            assert_eq!(r.data_plane_ca, CertificateAuthority::OsRoots);

            // tls_roots + explicit os_roots conflicts.
            let err = resolve_discovery_tls(
                Some(Path::new("/ca/qdb.pem")),
                false,
                None,
                Some(CertificateAuthority::OsRoots),
            )
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        #[cfg(feature = "tls-webpki-certs")]
        {
            let r = resolve_discovery_tls(
                None,
                false,
                Some(Path::new("/ca/coord.pem")),
                Some(CertificateAuthority::WebpkiRoots),
            )
            .unwrap();
            assert_eq!(
                r.coordinator_roots.as_deref(),
                Some(Path::new("/ca/coord.pem"))
            );
            assert_eq!(r.data_plane_roots, None);
            assert_eq!(r.data_plane_ca, CertificateAuthority::WebpkiRoots);
        }
    }

    #[test]
    fn tls_roots_password_requires_both_explicit_root_paths_with_hint() {
        // Both explicit -> ok.
        let r = resolve_discovery_tls(
            Some(Path::new("/ca/qdb.jks")),
            true,
            Some(Path::new("/ca/coord.pem")),
            None,
        )
        .unwrap();
        assert_eq!(
            r.coordinator_roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(
            r.data_plane_roots.as_deref(),
            Some(Path::new("/ca/qdb.jks"))
        );

        // Missing discovery_tls_roots -> reverse split-CA PEM-bundle hint, raw path redacted.
        let err = assert_config_err_redacted(resolve_discovery_tls(
            Some(Path::new(SECRET_PATH)),
            true,
            None,
            None,
        ));
        assert!(err.msg().contains("PEM"), "msg: {}", err.msg());
        assert!(
            err.msg().contains("discovery_tls_roots"),
            "msg: {}",
            err.msg()
        );

        // Missing tls_roots -> discovery_tls_roots must never fill in tls_roots.
        let err = assert_config_err_redacted(resolve_discovery_tls(
            None,
            true,
            Some(Path::new(SECRET_PATH)),
            None,
        ));
        assert!(err.msg().contains("tls_roots"), "msg: {}", err.msg());

        // Both missing -> ConfigError.
        let err = resolve_discovery_tls(None, true, None, None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn discovery_16384_byte_cap_and_static_exemption() {
        // Exact 16,384-byte discovery connect string succeeds.
        let prefix = "wss::discovery=coord1:9093;discovery_tls_roots=/ca/c.pem;token=";
        let suffix = ";";
        let pad_len = MAX_DISCOVERY_CONF_BYTES - prefix.len() - suffix.len();
        let exact = format!("{prefix}{}{suffix}", "x".repeat(pad_len));
        assert_eq!(exact.len(), MAX_DISCOVERY_CONF_BYTES);
        assert!(validate_discovery_conf_str(&exact).unwrap().is_some());

        // 16,385-byte discovery connect string fails closed without echoing secret.
        let over = format!("{prefix}{SECRET}{}{suffix}", "x".repeat(pad_len));
        assert!(over.len() > MAX_DISCOVERY_CONF_BYTES);
        let err = assert_config_err_redacted(validate_discovery_conf_str(&over));
        assert!(err.msg().contains("16384"), "msg: {}", err.msg());

        // Static addr= string over 16,384 bytes is untouched (returns Ok(None)).
        let static_big = format!(
            "wss::addr=localhost:9000;token={};",
            "y".repeat(MAX_DISCOVERY_CONF_BYTES + 1024)
        );
        assert!(validate_discovery_conf_str(&static_big).unwrap().is_none());
    }

    #[test]
    fn actionable_migration_hints_and_invalid_coordinator_cases() {
        // Missing :port
        let err = validate_discovery_conf_str("wss::discovery=coord1.internal;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains(":port"), "msg: {}", err.msg());

        // Repeated discovery=
        let err = validate_discovery_conf_str("wss::discovery=coord1:9093;discovery=coord2:9093;")
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("comma-separated"), "msg: {}", err.msg());

        // Embedded wss:// or /v1/discovery
        let err = validate_discovery_conf_str("wss::discovery=wss://coord1:9093/v1/discovery;")
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("wss://"), "msg: {}", err.msg());

        // path= set with discovery=
        let err =
            validate_discovery_conf_str("wss::discovery=coord1:9093;path=/read/v1;").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("/v1/discovery"), "msg: {}", err.msg());

        // Empty / whitespace zone under zone_policy=strict (connect string)
        for z in ["", "   "] {
            let err = validate_discovery_conf_str(&format!(
                "wss::discovery=coord1:9093;zone={z};zone_policy=strict;"
            ))
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                err.msg().contains("zone_policy=prefer"),
                "msg: {}",
                err.msg()
            );
        }

        // Programmatic zone normalization (including tabs, control bytes, length boundary)
        assert_eq!(
            normalize_discovery_zone(None, ZonePolicy::Prefer).unwrap(),
            None
        );
        assert_eq!(
            normalize_discovery_zone(Some(""), ZonePolicy::Prefer).unwrap(),
            None
        );
        assert_eq!(
            normalize_discovery_zone(Some("   "), ZonePolicy::Prefer).unwrap(),
            None
        );
        assert_eq!(
            normalize_discovery_zone(Some(" \t "), ZonePolicy::Prefer).unwrap(),
            None
        );
        assert_eq!(
            normalize_discovery_zone(Some("  AZ-1  "), ZonePolicy::Strict).unwrap(),
            Some("AZ-1".to_string())
        );
        assert_eq!(
            normalize_discovery_zone(Some(&"a".repeat(64)), ZonePolicy::Strict).unwrap(),
            Some("a".repeat(64))
        );
        for z in [None, Some(""), Some("   "), Some(" \t ")] {
            let err = normalize_discovery_zone(z, ZonePolicy::Strict).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                err.msg().contains("zone_policy=prefer"),
                "msg: {}",
                err.msg()
            );
        }
        for bad_z in ["az-1\n", "az-1\r", "az-1\0", "az 1", "az\t1"] {
            let err = normalize_discovery_zone(Some(bad_z), ZonePolicy::Prefer).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }
        assert_eq!(
            normalize_discovery_zone(Some(&"a".repeat(65)), ZonePolicy::Prefer)
                .unwrap_err()
                .code(),
            ErrorCode::ConfigError
        );

        // discovery_stale_after_ms=0
        let err =
            validate_discovery_conf_str("wss::discovery=coord1:9093;discovery_stale_after_ms=0;")
                .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("30000"), "msg: {}", err.msg());

        // Leading zero port, zero port, unbracketed IPv6, empty/trailing/double commas, duplicates
        for bad in [
            "ws::discovery=coord1:9093;",
            "http::discovery=coord1:9093;",
            "wss::discovery=;",
            "wss::discovery=coord1:9093,;",
            "wss::discovery=,coord1:9093;",
            "wss::discovery=coord1:9093,,coord2:9093;",
            "wss::discovery=coord1:09093;",
            "wss::discovery=coord1:0;",
            "wss::discovery=2001:db8::1:9093;",
            "wss::discovery=Coord1.Internal:9093,coord1.internal:9093;",
            "wss::discovery=[2001:db8:0:0::1]:9093,[2001:db8::1]:9093;",
            "wss::discovery=coord1:9093;addr=localhost:9000;",
            "wss::addr=localhost:9000;discovery_cluster=prod;",
            "wss::addr=localhost:9000;zone_policy=strict;",
            "wss::discovery=coord1:9093;tls_verify=unsafe_off;",
            "wss::discovery=coord1:9093;discovery_tls_cert=/a.crt;",
            "wss::discovery=coord1:9093;discovery_tls_key=/a.key;",
            "wss::discovery=coord1:9093;discovery_identity=app;",
            "wss::discovery=coord1:9093;discovery_cluster=has space;",
            "wss::discovery=coord1:9093;discovery_authority=not-a-uuid;",
            "wss::discovery=coord1:9093;discovery_authority=11111111-2222-4333-8444-55555555555A;",
            "wss::discovery=coord1:9093;connect_timeout=0;",
            "wss::discovery=coord1:9093;auth_timeout=0;",
            "wss::discovery=coord1:9093;auth_timeout_ms=0;",
            "wss::discovery=coord1:9093;request_timeout=0;",
            "wss::discovery=coord1:9093;zone=az 1;",
            "wss::discovery=coord1:9093;zone=az-1\n;",
            "wss::discovery=coord1:9093;zone_policy=invalid;",
        ] {
            let err = validate_discovery_conf_str(bad)
                .expect_err(&format!("expected ConfigError for {bad:?}"));
            assert_eq!(err.code(), ErrorCode::ConfigError, "case: {bad:?}");
        }

        // Inline PEM markers and > 1,024-byte paths
        let long_path = format!("/{}", "a".repeat(MAX_TLS_PATH_BYTES));
        for bad in [
            "wss::discovery=coord1:9093;tls_roots=-----BEGIN CERTIFICATE-----;",
            "wss::discovery=coord1:9093;discovery_tls_roots=-----END CERTIFICATE-----;",
            "wss::discovery=coord1:9093;discovery_tls_cert=-----BEGIN-----;discovery_tls_key=/k.pem;",
            "wss::discovery=coord1:9093;discovery_tls_cert=/c.pem;discovery_tls_key=-----END-----;",
            &format!("wss::discovery=coord1:9093;tls_roots={long_path};"),
            &format!("wss::discovery=coord1:9093;discovery_tls_roots={long_path};"),
            &format!(
                "wss::discovery=coord1:9093;discovery_cluster={};",
                "c".repeat(257)
            ),
            &format!("wss::discovery=coord1:9093;zone={};", "z".repeat(65)),
        ] {
            let err = validate_discovery_conf_str(bad)
                .expect_err(&format!("expected ConfigError for {bad:?}"));
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(!err.msg().contains(&long_path));
        }
    }

    #[test]
    fn saturating_duration_arithmetic_handles_extreme_values() {
        let d = parse_discovery_positive_duration_ms(
            "discovery_stale_after_ms",
            "999999999999999999999999999999",
            None,
        )
        .unwrap();
        assert_eq!(d, Duration::from_millis(u64::MAX));

        let err = assert_config_err_redacted(parse_discovery_positive_duration_ms(
            "connect_timeout",
            &format!("1000{SECRET}"),
            None,
        ));
        assert!(err.msg().contains("connect_timeout"));

        let err = parse_discovery_positive_duration_ms("connect_timeout", "000", None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn missing_semicolon_secret_redaction_across_discovery_keys() {
        let cases = [
            format!("wss::discovery=coord1:9093token={SECRET};"),
            format!("wss::discovery=coord1:9093;discovery_cluster=bad space{SECRET};"),
            format!("wss::discovery=coord1:9093;discovery_authority=bad{SECRET};"),
            format!(
                "wss::discovery=coord1:9093;discovery_tls_roots={SECRET_PATH}-----BEGIN{SECRET};"
            ),
            format!(
                "wss::discovery=coord1:9093;discovery_tls_cert={SECRET_PATH};discovery_identity={SECRET};"
            ),
            format!("wss::discovery=coord1:9093;discovery_stale_after_ms=30000token={SECRET};"),
            format!("wss::discovery=coord1:9093;connect_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout_ms=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;request_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_ca=os_rootstoken={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_verify=ontoken={SECRET};"),
            format!("wss::discovery=coord1:9093;zone=az 1{SECRET};"),
            format!("wss::discovery=coord1:9093;zone_policy=stricttoken={SECRET};"),
            format!(
                "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
            ),
            format!("wss::discovery=coord1:9093;malformed_no_equals_{SECRET};"),
        ];

        for conf in &cases {
            assert_config_err_redacted(validate_discovery_conf_str(conf));
        }
    }

    #[test]
    fn trust_boundary_webpki_auth_predicate_and_once_per_process() {
        assert!(!needs_trust_boundary_webpki_auth_warning(
            CertificateAuthority::PemFile,
            true
        ));
        #[cfg(feature = "tls-native-certs")]
        assert!(!needs_trust_boundary_webpki_auth_warning(
            CertificateAuthority::OsRoots,
            true
        ));
        #[cfg(feature = "tls-webpki-certs")]
        {
            assert!(!needs_trust_boundary_webpki_auth_warning(
                CertificateAuthority::WebpkiRoots,
                false
            ));
            assert!(needs_trust_boundary_webpki_auth_warning(
                CertificateAuthority::WebpkiRoots,
                true
            ));
        }
        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        {
            assert!(!needs_trust_boundary_webpki_auth_warning(
                CertificateAuthority::WebpkiAndOsRoots,
                false
            ));
            assert!(needs_trust_boundary_webpki_auth_warning(
                CertificateAuthority::WebpkiAndOsRoots,
                true
            ));
        }

        // Verify once-per-process gating using an isolated limiter so parallel tests never race.
        #[cfg(feature = "tls-webpki-certs")]
        {
            let limiter = crate::discovery::types::OnceWarnLimiter::new();
            let non_triggering = maybe_warn_trust_boundary_webpki_auth_with(
                CertificateAuthority::WebpkiRoots,
                false,
                || limiter.should_log(),
            );
            assert!(
                !non_triggering,
                "non-triggering predicate must not emit or consume the once-per-process warning"
            );
            let first = maybe_warn_trust_boundary_webpki_auth_with(
                CertificateAuthority::WebpkiRoots,
                true,
                || limiter.should_log(),
            );
            let second = maybe_warn_trust_boundary_webpki_auth_with(
                CertificateAuthority::WebpkiRoots,
                true,
                || limiter.should_log(),
            );
            let third = maybe_warn_trust_boundary_webpki_auth_with(
                CertificateAuthority::WebpkiRoots,
                true,
                || limiter.should_log(),
            );
            assert!(
                first,
                "first trust_boundary_webpki_auth warning must fire once per process"
            );
            assert!(
                !second,
                "second warning must be suppressed once per process"
            );
            assert!(!third, "third warning must remain suppressed");
        }
    }

    #[test]
    fn static_addr_parity_preserved() {
        // zone_policy=prefer is accepted as a no-op on static addr=.
        assert!(
            validate_discovery_conf_str("ws::addr=localhost:9000;zone=;zone_policy=prefer;")
                .unwrap()
                .is_none()
        );
        // Static multi-endpoint repeated addr= strings are accepted as Ok(None).
        assert!(
            validate_discovery_conf_str("ws::addr=h1:9000;addr=h2:9000;")
                .unwrap()
                .is_none()
        );
        assert!(
            validate_discovery_conf_str("wss::addr=h1:9000;addr=h2:9000;zone_policy=prefer;")
                .unwrap()
                .is_none()
        );
        // zone_policy=strict fails closed on both single-addr and repeated-addr static strings.
        for conf in [
            "wss::addr=localhost:9000;zone=az-1;zone_policy=strict;",
            "wss::addr=h1:9000;addr=h2:9000;zone=az-1;zone_policy=strict;",
        ] {
            let err = validate_discovery_conf_str(conf).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError, "case: {conf:?}");
        }
    }

    #[test]
    fn tls_path_identity_and_precheck_edge_cases() {
        // Empty path and control bytes fail closed without echoing raw path or secret.
        for bad_path in [
            "",
            &format!("{SECRET_PATH}\n{SECRET}"),
            &format!("{SECRET_PATH}\r{SECRET}"),
            &format!("{SECRET_PATH}\0{SECRET}"),
            &format!("{SECRET_PATH}\x7f{SECRET}"),
        ] {
            let err = assert_config_err_redacted(validate_tls_path_redacted(
                Path::new(bad_path),
                "tls_roots",
            ));
            assert!(err.msg().contains("tls_roots"), "msg: {}", err.msg());
        }

        // discovery_identity boundary checks: empty, whitespace, control byte, max len, max len + 1.
        let max_id = "a".repeat(MAX_SAN_LEN);
        let ok = validate_discovery_conf_str(&format!(
            "wss::discovery=coord1:9093;discovery_tls_roots=/ca/c.pem;discovery_tls_cert=/c.pem;discovery_tls_key=/k.pem;discovery_identity={max_id};"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(ok.discovery.tls.identity.as_deref(), Some(max_id.as_str()));

        let over_id = "a".repeat(MAX_SAN_LEN + 1);
        for bad_id in [
            "",
            "id with space",
            "id\twith\ttab",
            "id\nnewline",
            &over_id,
        ] {
            let conf = format!(
                "wss::discovery=coord1:9093;discovery_tls_roots=/ca/c.pem;discovery_tls_cert=/c.pem;discovery_tls_key=/k.pem;discovery_identity={bad_id};"
            );
            let err = validate_discovery_conf_str(&conf)
                .expect_err(&format!("expected ConfigError for identity {bad_id:?}"));
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(!err.msg().contains(&over_id));
        }

        // Mixed-case DISCOVERY= and unknown discovery_* keys fail closed and redact secrets.
        assert_config_err_redacted(validate_discovery_conf_str(&format!(
            "wss::DISCOVERY=coord1:9093;token={SECRET};"
        )));
        assert_config_err_redacted(validate_discovery_conf_str(&format!(
            "wss::discovery=coord1:9093;discovery_unknown={SECRET};"
        )));
        assert_config_err_redacted(validate_discovery_conf_str(&format!(
            "wss::discovery=coord1:9093;discovery_bad_{SECRET}=1;"
        )));
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn sender_builder_discovery_parsing_bypasses_io_and_fails_closed_on_write() {
        use crate::ingress::{Protocol, SenderBuilder};

        // Non-existent tls_roots path must NOT trigger blocking File::open in discovery mode.
        let builder = SenderBuilder::from_conf(format!(
            "wss::discovery=coord1.internal:9093;tls_roots={SECRET_PATH};request_timeout=30000;token={SECRET};"
        ))
        .expect("discovery SenderBuilder::from_conf must succeed without opening tls_roots");

        assert!(builder.is_discovery());
        // Debug output must redact secrets and raw paths.
        let dbg = format!("{builder:?}");
        assert!(!dbg.contains(SECRET), "SenderBuilder Debug leaked secret");
        assert!(
            !dbg.contains(SECRET_PATH),
            "SenderBuilder Debug leaked path"
        );
        assert!(dbg.contains("<redacted>"));

        // Standalone writer now enters managed discovery connect, failing closed
        // on the non-existent tls_roots with a redacted TlsError (never echoing
        // the raw path or secret token).
        let err = builder
            .build()
            .expect_err("standalone discovery build must fail on non-existent tls_roots");
        assert_eq!(err.code(), ErrorCode::TlsError, "msg: {}", err.msg());
        assert!(
            !err.msg().contains(SECRET),
            "TlsError leaked secret: {}",
            err.msg()
        );
        assert!(
            !err.msg().contains(SECRET_PATH),
            "TlsError leaked path: {}",
            err.msg()
        );

        // Pool connector bypasses TlsSettings::build, sets endpoints = [], is_discovery = true.
        let connector = builder
            .build_qwp_ws_connector()
            .expect("discovery build_qwp_ws_connector must bypass blocking TLS I/O");
        assert!(connector.is_discovery());
        assert_eq!(connector.endpoint_count(), 0);
        assert_eq!(connector.request_timeout(), Duration::from_secs(30));

        let conn_dbg = format!("{connector:?}");
        assert!(
            !conn_dbg.contains(SECRET),
            "QwpWsConnector Debug leaked auth_header"
        );
        assert!(conn_dbg.contains("<redacted>"));

        // request_timeout works on ws::/wss:: independent of HTTP ingest.
        let ws_builder =
            SenderBuilder::from_conf("ws::addr=localhost:9000;request_timeout=25000;").unwrap();
        let ws_conn = ws_builder.build_qwp_ws_connector().unwrap();
        assert!(!ws_conn.is_discovery());
        assert_eq!(ws_conn.request_timeout(), Duration::from_secs(25));

        let prog_ws = SenderBuilder::new(Protocol::Ws, "localhost", 9000)
            .request_timeout(Duration::from_secs(12))
            .unwrap();
        assert_eq!(
            prog_ws.build_qwp_ws_connector().unwrap().request_timeout(),
            Duration::from_secs(12)
        );
        assert_eq!(
            SenderBuilder::new(Protocol::Wss, "localhost", 9000)
                .request_timeout(Duration::ZERO)
                .unwrap_err()
                .code(),
            ErrorCode::ConfigError
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn sender_builder_discovery_redacts_all_missing_semicolon_errors() {
        use crate::ingress::SenderBuilder;

        let cases = [
            format!("wss::discovery=coord1:9093token={SECRET};"),
            format!("wss::discovery=coord1:9093;{SECRET}==;"),
            format!("wss::discovery=coord1:9093;token{SECRET}=1;"),
            format!("wss::DISCOVERY=coord1:9093;token={SECRET};"),
            format!("wss::discovery=coord1:9093;discovery_unknown={SECRET};"),
            format!("wss::discovery=coord1:9093;discovery_stale_after_ms=30000token={SECRET};"),
            format!("wss::discovery=coord1:9093;connect_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;auth_timeout=0{SECRET};"),
            "wss::discovery=coord1:9093;auth_timeout=0;".to_string(),
            format!("wss::discovery=coord1:9093;auth_timeout_ms=0{SECRET};"),
            "wss::discovery=coord1:9093;auth_timeout_ms=0;".to_string(),
            format!("wss::discovery=coord1:9093;request_timeout=5000token={SECRET};"),
            format!("wss::discovery=coord1:9093;request_durable_ack=ontoken={SECRET};"),
            format!("wss::discovery=coord1:9093;tls_ca=os_rootstoken={SECRET};"),
            "wss::discovery=coord1:9093;tls_verify=unsafe_off;".to_string(),
            format!(
                "wss::discovery=coord1:9093;tls_roots={SECRET_PATH};tls_roots_password={SECRET};"
            ),
            format!("wss::discovery=coord1:9093;auto_flush=offtoken={SECRET};"),
            format!("wss::discovery=coord1:9093;sf_durability=memorytoken={SECRET};"),
            format!("wss::discovery=coord1:9093;drain_orphans=offtoken={SECRET};"),
            format!("wss::discovery=coord1:9093;protocol_version=2token={SECRET};"),
            format!("wss::discovery=coord1:9093;qwp_ws_progress=manualtoken={SECRET};"),
            "wss::discovery=coord1:9093;tls_ca=pem_file;".to_string(),
        ];

        for conf in &cases {
            assert_config_err_redacted(SenderBuilder::from_conf(conf));
        }

        // Static unknown key behavior stays unchanged (key name reported for static wss::addr=).
        let static_unknown =
            SenderBuilder::from_conf("wss::addr=localhost:9000;unknown_static_key=1;").unwrap_err();
        assert_eq!(static_unknown.code(), ErrorCode::ConfigError);
        assert!(static_unknown.msg().contains("unknown_static_key"));

        // Programmatic mutation: tls_roots_password without explicit tls_roots fails closed on build.
        let b = SenderBuilder::from_conf(format!(
            "wss::discovery=coord1:9093;discovery_tls_roots={SECRET_PATH};"
        ))
        .unwrap()
        .tls_roots_password(SECRET)
        .unwrap();
        assert_config_err_redacted(b.build());
        assert_config_err_redacted(b.build_qwp_ws_connector());
        assert_config_err_redacted(b.resolve_discovery_config());

        // Programmatic tls_roots() in discovery mode bypasses File::open and updates resolved config.
        let b2 = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
            .unwrap()
            .tls_roots(SECRET_PATH)
            .unwrap();
        let resolved_b2 = b2.resolve_discovery_config().unwrap().unwrap();
        assert_eq!(
            resolved_b2.discovery.tls.roots.as_deref(),
            Some(Path::new(SECRET_PATH))
        );
        assert_eq!(
            resolved_b2.data_plane_roots.as_deref(),
            Some(Path::new(SECRET_PATH))
        );
        assert_eq!(resolved_b2.data_plane_ca, CertificateAuthority::PemFile);
        assert!(b2.build_qwp_ws_connector().is_ok());

        // from_conf with tls_roots syncs tls_ca to Specified(PemFile) so conflicting .tls_ca() fails closed.
        let b3 =
            SenderBuilder::from_conf("wss::discovery=coord1:9093;tls_roots=/ca/qdb.pem;").unwrap();
        let b3_dbg = format!("{b3:?}");
        assert!(
            b3_dbg.contains("tls_ca: Specified(PemFile)"),
            "Debug should show Specified(PemFile): {b3_dbg}"
        );
        #[cfg(feature = "tls-webpki-certs")]
        assert_eq!(
            b3.tls_ca(CertificateAuthority::WebpkiRoots)
                .unwrap_err()
                .code(),
            ErrorCode::ConfigError
        );
        let b3_same =
            SenderBuilder::from_conf("wss::discovery=coord1:9093;tls_roots=/ca/qdb.pem;").unwrap();
        assert!(b3_same.tls_ca(CertificateAuthority::PemFile).is_ok());

        // Programmatic .tls_ca(OsRoots) after from_conf(discovery_tls_roots) updates resolved data-plane CA.
        #[cfg(feature = "tls-native-certs")]
        {
            let b4 = SenderBuilder::from_conf(
                "wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;",
            )
            .unwrap()
            .tls_ca(CertificateAuthority::OsRoots)
            .unwrap();
            let resolved_b4 = b4.resolve_discovery_config().unwrap().unwrap();
            assert_eq!(
                resolved_b4.discovery.tls.roots.as_deref(),
                Some(Path::new("/ca/coord.pem"))
            );
            assert_eq!(resolved_b4.data_plane_roots, None);
            assert_eq!(resolved_b4.data_plane_ca, CertificateAuthority::OsRoots);

            let b5 = SenderBuilder::from_conf("wss::discovery=coord1:9093;tls_roots=/ca/qdb.pem;")
                .unwrap();
            assert_eq!(
                b5.tls_ca(CertificateAuthority::OsRoots).unwrap_err().code(),
                ErrorCode::ConfigError
            );
        }

        // Full SenderBuilder::from_conf with all discovery_* keys and zone_policy=strict.
        let full = SenderBuilder::from_conf(format!(
            "wss::discovery=coord1.internal:9093,coord2.internal:9093;\
             discovery_cluster=prod-eu;\
             discovery_authority={VALID_UUID};\
             discovery_tls_roots=/ca/coord.pem;\
             discovery_tls_cert=/mtls/client.crt;\
             discovery_tls_key=/mtls/client.key;\
             discovery_identity=spiffe://cluster.local/sa/qdb;\
             discovery_stale_after_ms=12000;\
             zone=az-1;\
             zone_policy=strict;\
             connect_timeout=4000;\
             auth_timeout=5000;\
             request_timeout=20000;"
        ))
        .unwrap();
        let resolved_full = full.resolve_discovery_config().unwrap().unwrap();
        assert_eq!(resolved_full.discovery.coordinators.len(), 2);
        assert_eq!(resolved_full.discovery.cluster.as_deref(), Some("prod-eu"));
        assert_eq!(
            resolved_full.discovery.authority_id.as_deref(),
            Some(VALID_UUID)
        );
        assert_eq!(
            resolved_full.discovery.tls.roots.as_deref(),
            Some(Path::new("/ca/coord.pem"))
        );
        assert_eq!(
            resolved_full.discovery.tls.cert.as_deref(),
            Some(Path::new("/mtls/client.crt"))
        );
        assert_eq!(
            resolved_full.discovery.tls.key.as_deref(),
            Some(Path::new("/mtls/client.key"))
        );
        assert_eq!(
            resolved_full.discovery.tls.identity.as_deref(),
            Some("spiffe://cluster.local/sa/qdb")
        );
        assert_eq!(
            resolved_full.discovery.stale_after,
            Duration::from_millis(12_000)
        );
        assert_eq!(resolved_full.discovery.zone.as_deref(), Some("az-1"));
        assert_eq!(resolved_full.discovery.zone_policy, ZonePolicy::Strict);

        // Static builder resolves to Ok(None).
        let static_b = SenderBuilder::from_conf("ws::addr=localhost:9000;").unwrap();
        assert!(static_b.resolve_discovery_config().unwrap().is_none());

        // Programmatic tls_verify(false) in discovery mode fails closed even with insecure-skip-verify.
        #[cfg(feature = "insecure-skip-verify")]
        {
            let err = SenderBuilder::from_conf("wss::discovery=coord1:9093;")
                .unwrap()
                .tls_verify(false)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
        }

        // Static addr= with zone_policy=prefer succeeds; zone_policy=strict fails closed.
        assert!(
            SenderBuilder::from_conf("ws::addr=localhost:9000;zone=;zone_policy=prefer;").is_ok()
        );
        assert_eq!(
            SenderBuilder::from_conf("wss::addr=localhost:9000;zone=az-1;zone_policy=strict;")
                .unwrap_err()
                .code(),
            ErrorCode::ConfigError
        );
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn discovery_qwp_ws_connector_fails_closed_on_pooled_and_sfa_write_connects() {
        use crate::ingress::SenderBuilder;
        use std::sync::{Arc, Mutex};

        let builder = SenderBuilder::from_conf(
            "wss::discovery=coord1:9093;discovery_tls_roots=/ca/coord.pem;",
        )
        .unwrap();
        let connector = builder.build_qwp_ws_connector().unwrap();
        assert!(connector.is_discovery());
        assert_eq!(connector.endpoint_count(), 0);

        let health = Mutex::new(crate::ingress::sender::qwp_ws::QwpWsHostHealthTracker::new(
            1,
        ));
        let err = match connector.connect_round_pooled(&health, None) {
            Ok(_) => panic!("expected ConfigError"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ConfigError);

        let conn_events = Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let rejection_sink =
            Arc::new(crate::ingress::rejection_events::RejectionEventSource::logging_default());
        let err = match connector.connect_sfa_background_with_pool_slot(
            None,
            &[],
            &[],
            conn_events,
            rejection_sink,
            false,
        ) {
            Ok(_) => panic!("expected ConfigError"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }
}
