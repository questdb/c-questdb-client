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

//! [`crate::QuestDb`] pool connect-string parsing (shared by the column-major sender, row-major sender, and reader borrow kinds).
//!
//! Extracts pool-specific keys (`sender_pool_min`, `sender_pool_max`,
//! `query_pool_min`, `query_pool_max`, `acquire_timeout_ms`,
//! `idle_timeout_ms`, `pool_reap`, `lazy_connect` — names and defaults
//! matching the Java client's `QuestDBBuilder`), detects explicit disk-backed
//! store-and-forward opt-in (`sf_dir`), enforces a QWP/WebSocket schema, and
//! produces a sanitized conf string that the underlying
//! [`crate::ingress::SenderBuilder`] can consume to build connections.

use std::time::Duration;

use crate::{Result, error};

/// Default warm minimum per pool, matching the Java client's
/// `DEFAULT_POOL_MIN`.
pub(crate) const DEFAULT_POOL_MIN: usize = 1;
/// Default hard cap on per-pool auto-grow, matching the Java client's
/// `DEFAULT_POOL_MAX`.
pub(crate) const DEFAULT_POOL_MAX: usize = 4;
/// Default bound on how long an at-cap borrow waits for a connection to be
/// returned before failing, matching the Java client's
/// `DEFAULT_ACQUIRE_TIMEOUT_MILLIS`. Zero disables waiting (fail-fast).
pub(crate) const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(5_000);
/// Default idle timeout before the reaper closes an above-minimum
/// connection, matching the Java client's `DEFAULT_IDLE_TIMEOUT_MILLIS`.
pub(crate) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Hard cap on parsed pool sizes. Bounds the eager `Vec::with_capacity`
/// allocation in [`crate::QuestDb::connect`] so a malformed conf string
/// cannot abort the host via allocator OOM.
pub(crate) const MAX_POOL_SIZE: usize = 65_536;
/// Hard cap on parsed timeout keys (one year). Keeps `Duration`
/// arithmetic inside `i64`-microsecond range used downstream.
pub(crate) const MAX_POOL_TIMEOUT_MS: u64 = 365 * 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolReap {
    Auto,
    Manual,
}

#[derive(Debug, Clone)]
pub(crate) struct PoolConfig {
    pub(crate) sender_pool_min: usize,
    pub(crate) sender_pool_max: usize,
    pub(crate) query_pool_min: usize,
    pub(crate) query_pool_max: usize,
    pub(crate) acquire_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) pool_reap: PoolReap,
    /// `lazy_connect=true` tolerates a down server at startup, matching the
    /// Java client: no warm-minimum pre-connect, ingest borrows connect in
    /// the background, and `query_pool_min` defaults to 0. Off by default:
    /// `connect()` pre-opens the warm minimums and fails fast, honoring
    /// `initial_connect_retry`.
    pub(crate) lazy_connect: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            sender_pool_min: DEFAULT_POOL_MIN,
            sender_pool_max: DEFAULT_POOL_MAX,
            query_pool_min: DEFAULT_POOL_MIN,
            query_pool_max: DEFAULT_POOL_MAX,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            pool_reap: PoolReap::Auto,
            lazy_connect: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedConf {
    pub(crate) pool: PoolConfig,
    /// `sf_dir` was set: store-and-forward senders use disk-backed,
    /// pool-minted slot directories. When false they use in-memory queues.
    pub(crate) sf_disk: bool,
    /// `discovery=...` mode was detected and passed discovery pre-checks.
    pub(crate) is_discovery: bool,
}

/// Validate and extract pool-specific knobs from a QuestDb pool connect
/// string.
///
/// The conf string itself is **not** rewritten — the underlying
/// `SenderBuilder` silently ignores the pool keys, so a single parse over the
/// original conf is enough. This function pre-detects coordinator discovery
/// (enforcing secret/path redaction and discovery write security invariants),
/// checks the schema, validates store-and-forward opt-in, and returns the
/// [`PoolConfig`] the pool machinery needs.
pub(crate) fn parse(conf: &str) -> Result<ParsedConf> {
    let is_discovery = crate::discovery::config::precheck_discovery_conf_str(conf)?;
    if is_discovery {
        let _ = crate::discovery::config::validate_discovery_conf_str(conf)?;
    }

    let Some((service, params)) = conf.split_once("::") else {
        return Err(error::fmt!(
            ConfigError,
            "Invalid QuestDb pool config: missing '::' service separator"
        ));
    };

    if !is_qwp_ws_schema(service) {
        return Err(error::fmt!(
            ConfigError,
            "The QuestDb pool requires a QWP/WebSocket connect string \
             (schema must be 'ws' or 'wss', got {:?})",
            service
        ));
    }

    let mut pool = PoolConfig::default();
    let mut sf_dir_specified = false;
    let mut query_pool_min_specified = false;
    let mut initial_connect_retry: Option<String> = None;
    let mut request_durable_ack: Option<crate::ingress::DurableAckTiers> = None;

    walk_params(params, is_discovery, |key, value| {
        // `sf_dir` selects disk-backed store-and-forward slots;
        // all other `sf_*` / `sender_id` keys are passthrough to the
        // `SenderBuilder`, tuning the in-memory or disk queue — the same as the
        // row-major sender, which accepts them with or without `sf_dir`.
        if key == "sf_dir" {
            sf_dir_specified = true;
        }
        match key {
            "request_durable_ack" => {
                // Syntactic check; the SenderBuilder parses the same value
                // again for ColumnConn. In discovery mode, reject non-replicated
                // tiers and normalize `on`/`replicated` to `LegacyReplicated`.
                let tiers = if is_discovery {
                    crate::ingress::DurableAckTiers::parse_conf_redacted(value, true)?
                } else {
                    crate::ingress::DurableAckTiers::parse_conf(value)?
                };
                if is_discovery {
                    let normalized =
                        crate::ingress::DurableAckTiers::normalize_for_discovery(Some(tiers))?;
                    request_durable_ack = Some(normalized);
                } else {
                    request_durable_ack = Some(tiers);
                }
            }
            "durable_ack_keepalive_interval_millis" if is_discovery => {
                let _ = crate::discovery::config::parse_discovery_positive_duration_ms(
                    "durable_ack_keepalive_interval_millis",
                    value,
                    None,
                )?;
            }
            "qwp_ws_progress" if !value.eq_ignore_ascii_case("background") => {
                if is_discovery {
                    return Err(error::fmt!(
                        ConfigError,
                        "The QuestDb pool requires \"qwp_ws_progress=background\""
                    ));
                }
                return Err(error::fmt!(
                    ConfigError,
                    "The QuestDb pool requires \"qwp_ws_progress=background\" (got {:?})",
                    value
                ));
            }
            "sender_pool_min" => {
                pool.sender_pool_min = parse_pool_usize(key, value, is_discovery)?;
            }
            "sender_pool_max" => {
                let value = parse_pool_usize(key, value, is_discovery)?;
                if value == 0 {
                    return Err(error::fmt!(
                        ConfigError,
                        "\"sender_pool_max\" must be greater than 0"
                    ));
                }
                pool.sender_pool_max = value;
            }
            "query_pool_min" => {
                pool.query_pool_min = parse_pool_usize(key, value, is_discovery)?;
                query_pool_min_specified = true;
            }
            "query_pool_max" => {
                let value = parse_pool_usize(key, value, is_discovery)?;
                if value == 0 {
                    return Err(error::fmt!(
                        ConfigError,
                        "\"query_pool_max\" must be greater than 0"
                    ));
                }
                pool.query_pool_max = value;
            }
            "acquire_timeout_ms" => {
                pool.acquire_timeout =
                    parse_pool_timeout_ms("acquire_timeout_ms", value, is_discovery)?;
            }
            "idle_timeout_ms" => {
                pool.idle_timeout = parse_pool_timeout_ms("idle_timeout_ms", value, is_discovery)?;
            }
            "pool_reap" => {
                pool.pool_reap = match value {
                    "auto" => PoolReap::Auto,
                    "manual" => PoolReap::Manual,
                    other => {
                        if is_discovery {
                            return Err(error::fmt!(
                                ConfigError,
                                "Invalid value for \"pool_reap\" (expected 'auto' or 'manual')"
                            ));
                        }
                        return Err(error::fmt!(
                            ConfigError,
                            "Invalid value for \"pool_reap\" (expected 'auto' or 'manual'): {:?}",
                            other
                        ));
                    }
                };
            }
            "lazy_connect" => {
                // Java conf strings write true/false; accept on/off too,
                // case-insensitively, matching initial_connect_retry's
                // grammar.
                pool.lazy_connect = match value.to_ascii_lowercase().as_str() {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    other => {
                        if is_discovery {
                            return Err(error::fmt!(
                                ConfigError,
                                "Invalid value for \"lazy_connect\" (expected 'true' or 'false')"
                            ));
                        }
                        return Err(error::fmt!(
                            ConfigError,
                            "Invalid value for \"lazy_connect\" (expected \
                             'true' or 'false'): {:?}",
                            other
                        ));
                    }
                };
            }
            "initial_connect_retry" => {
                // Parsed by the SenderBuilder; recorded here only for the
                // lazy_connect conflict check below.
                initial_connect_retry = Some(value.to_owned());
            }
            "pool_size" | "pool_max" | "pool_idle_timeout_ms" => {
                return Err(error::fmt!(
                    ConfigError,
                    "{:?} was renamed; use \"sender_pool_min\" / \
                     \"sender_pool_max\" / \"query_pool_min\" / \
                     \"query_pool_max\" / \"idle_timeout_ms\" instead",
                    key
                ));
            }
            other if other.starts_with("pool_") => {
                if is_discovery {
                    return Err(error::fmt!(ConfigError, "Unknown pool config key"));
                }
                return Err(error::fmt!(
                    ConfigError,
                    "Unknown pool config key {:?}",
                    other
                ));
            }
            _ => {
                // Unknown / passthrough — leave the SenderBuilder to handle it.
            }
        }
        Ok(())
    })?;

    // lazy_connect needs BOTH sides to start non-blocking, matching the Java
    // client: an explicit knob that forces a blocking / fail-fast startup is
    // a configuration conflict, rejected with a remedy rather than silently
    // overridden.
    if pool.lazy_connect {
        // Conflict only for modes the ingress parser recognizes as blocking;
        // an unrecognized value falls through to the SenderBuilder's
        // invalid-value error instead of a misleading conflict message.
        // Reusing the parser keeps this check from drifting when a mode is
        // added there.
        let blocking_mode = initial_connect_retry
            .as_deref()
            .filter(|mode| crate::ingress::initial_connect_retry_value_is_blocking(mode));
        if let Some(mode) = blocking_mode {
            return Err(error::fmt!(
                ConfigError,
                "conflicting configuration: lazy_connect=true needs a non-blocking \
                 startup, but initial_connect_retry={} makes the initial connect \
                 block / fail-fast. Resolve by removing initial_connect_retry \
                 (lazy_connect implies initial_connect_retry=async) or setting \
                 initial_connect_retry=async.",
                mode
            ));
        }
        if query_pool_min_specified && pool.query_pool_min > 0 {
            return Err(error::fmt!(
                ConfigError,
                "conflicting configuration: lazy_connect=true needs query_pool_min=0 \
                 (the read pool connects lazily on first use and must not fail-fast \
                 at startup), but query_pool_min={} was set. Resolve by removing \
                 query_pool_min (lazy_connect defaults it to 0) or setting \
                 query_pool_min=0.",
                pool.query_pool_min
            ));
        }
        pool.query_pool_min = 0;
    }

    if pool.sender_pool_min > pool.sender_pool_max {
        return Err(error::fmt!(
            ConfigError,
            "\"sender_pool_min\" ({}) must not exceed \"sender_pool_max\" ({})",
            pool.sender_pool_min,
            pool.sender_pool_max
        ));
    }
    if pool.query_pool_min > pool.query_pool_max {
        return Err(error::fmt!(
            ConfigError,
            "\"query_pool_min\" ({}) must not exceed \"query_pool_max\" ({})",
            pool.query_pool_min,
            pool.query_pool_max
        ));
    }
    if is_discovery {
        let _ = crate::ingress::DurableAckTiers::normalize_for_discovery(request_durable_ack)?;
    }

    Ok(ParsedConf {
        pool,
        sf_disk: sf_dir_specified,
        is_discovery,
    })
}

fn is_qwp_ws_schema(service: &str) -> bool {
    service.eq_ignore_ascii_case("ws") || service.eq_ignore_ascii_case("wss")
}

fn parse_pool_timeout_ms(key: &str, value: &str, redact: bool) -> Result<Duration> {
    let millis: u64 = value.parse().map_err(|_| {
        if redact {
            error::fmt!(
                ConfigError,
                "Invalid value for {:?} (expected an unsigned integer)",
                key
            )
        } else {
            error::fmt!(
                ConfigError,
                "Invalid value for {:?} (expected an unsigned integer): {:?}",
                key,
                value
            )
        }
    })?;
    if millis > MAX_POOL_TIMEOUT_MS {
        return Err(error::fmt!(
            ConfigError,
            "{:?} ({}) exceeds maximum ({})",
            key,
            millis,
            MAX_POOL_TIMEOUT_MS
        ));
    }
    Ok(Duration::from_millis(millis))
}

fn parse_pool_usize(key: &str, value: &str, redact: bool) -> Result<usize> {
    let parsed: usize = value.parse().map_err(|_| {
        if redact {
            error::fmt!(
                ConfigError,
                "Invalid value for {:?} (expected an unsigned integer)",
                key
            )
        } else {
            error::fmt!(
                ConfigError,
                "Invalid value for {:?} (expected an unsigned integer): {:?}",
                key,
                value
            )
        }
    })?;
    if parsed > MAX_POOL_SIZE {
        return Err(error::fmt!(
            ConfigError,
            "{:?} ({}) exceeds maximum ({})",
            key,
            parsed,
            MAX_POOL_SIZE
        ));
    }
    Ok(parsed)
}

/// Walk a parsed conf-string `params` section, invoking `visit(key, value)`
/// for each `key=value;` pair.
///
/// Mirrors the value-parsing rules of [`crate::ingress::scan_qwp_ws_addr_params`]:
/// a doubled `;;` is treated as a literal semicolon inside a value.
fn walk_params<F>(params: &str, is_discovery: bool, mut visit: F) -> Result<()>
where
    F: FnMut(&str, &str) -> Result<()>,
{
    let mut pos = 0usize;
    while pos < params.len() {
        let Some(eq_rel) = params[pos..].find('=') else {
            if is_discovery {
                return Err(error::fmt!(
                    ConfigError,
                    "invalid discovery connect string syntax: parameter missing '=' (details redacted)"
                ));
            }
            return Err(error::fmt!(
                ConfigError,
                "Invalid QuestDb pool config: parameter without '=' at position {}",
                pos
            ));
        };
        let key = &params[pos..pos + eq_rel];
        pos = pos + eq_rel + 1;

        let mut value = zeroize::Zeroizing::new(String::new());
        while pos < params.len() {
            let rest = &params[pos..];
            let Some((_, ch)) = rest.char_indices().next() else {
                break;
            };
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

        visit(key, value.as_str())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn parse_ok(conf: &str) -> ParsedConf {
        parse(conf).unwrap_or_else(|e| panic!("expected ok, got {e}"))
    }

    fn parse_err(conf: &str) -> crate::Error {
        match parse(conf) {
            Ok(_) => panic!("expected error for {conf:?}"),
            Err(e) => e,
        }
    }

    #[test]
    fn defaults() {
        let p = parse_ok("ws::addr=localhost:9000;");
        assert_eq!(p.pool.sender_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.sender_pool_max, DEFAULT_POOL_MAX);
        assert_eq!(p.pool.query_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.query_pool_max, DEFAULT_POOL_MAX);
        assert_eq!(p.pool.acquire_timeout, DEFAULT_ACQUIRE_TIMEOUT);
        assert_eq!(p.pool.idle_timeout, DEFAULT_IDLE_TIMEOUT);
        assert_eq!(p.pool.pool_reap, PoolReap::Auto);
        assert!(!p.sf_disk);
    }

    #[test]
    fn parses_pool_knobs() {
        let p = parse_ok(
            "ws::addr=localhost:9000;sender_pool_min=4;sender_pool_max=8;\
             query_pool_min=2;query_pool_max=6;acquire_timeout_ms=250;\
             idle_timeout_ms=10000;pool_reap=manual;",
        );
        assert_eq!(p.pool.sender_pool_min, 4);
        assert_eq!(p.pool.sender_pool_max, 8);
        assert_eq!(p.pool.query_pool_min, 2);
        assert_eq!(p.pool.query_pool_max, 6);
        assert_eq!(p.pool.acquire_timeout, Duration::from_millis(250));
        assert_eq!(p.pool.idle_timeout, Duration::from_secs(10));
        assert_eq!(p.pool.pool_reap, PoolReap::Manual);
    }

    #[test]
    fn renamed_legacy_keys_are_rejected_with_guidance() {
        for key in ["pool_size", "pool_max", "pool_idle_timeout_ms"] {
            let conf = format!("ws::addr=localhost:9000;{key}=2;");
            let err = parse_err(&conf);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{key}");
            assert!(err.msg().contains("renamed"), "{key}: {}", err.msg());
        }
    }

    #[test]
    fn pool_min_zero_is_allowed() {
        let p = parse_ok("ws::addr=localhost:9000;sender_pool_min=0;query_pool_min=0;");
        assert_eq!(p.pool.sender_pool_min, 0);
        assert_eq!(p.pool.query_pool_min, 0);
    }

    #[test]
    fn acquire_timeout_zero_is_allowed() {
        let p = parse_ok("ws::addr=localhost:9000;acquire_timeout_ms=0;");
        assert_eq!(p.pool.acquire_timeout, Duration::ZERO);
    }

    #[test]
    fn refuses_non_qwp_ws_schema() {
        let err = parse_err("http::addr=localhost:9000;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("QWP/WebSocket"));
    }

    #[test]
    fn sf_dir_selects_disk_store_and_forward_without_changing_pool_max() {
        let p = parse_ok("ws::addr=localhost:9000;sf_dir=/tmp/qdb-sf;");
        assert!(p.sf_disk);
        assert_eq!(p.pool.sender_pool_min, 1);
        assert_eq!(p.pool.sender_pool_max, DEFAULT_POOL_MAX);
    }

    #[test]
    fn sf_dir_accepts_multi_slot_pool() {
        let p = parse_ok(
            "ws::addr=localhost:9000;sf_dir=/tmp/qdb-sf;sender_pool_min=4;sender_pool_max=8;sender_id=abc;",
        );
        assert!(p.sf_disk);
        assert_eq!(p.pool.sender_pool_min, 4);
        assert_eq!(p.pool.sender_pool_max, 8);
    }

    #[test]
    fn accepts_sf_keys_without_sf_dir() {
        // In-memory store-and-forward is always on, so SF tuning keys are
        // accepted without `sf_dir` (passthrough to the SenderBuilder), matching
        // the row-major sender. They select in-memory SF: `sf_disk` stays
        // false and the pool keeps the normal pool cap.
        for key in [
            "sender_id",
            "sf_max_segment_bytes",
            "sf_max_total_bytes",
            "sf_durability",
            "sf_sync_interval_millis",
            "sf_append_deadline_millis",
        ] {
            let conf = format!("ws::addr=localhost:9000;{key}=whatever;");
            let p = parse_ok(&conf);
            assert!(!p.sf_disk, "{key} must not imply disk-backed SF");
            assert_eq!(p.pool.sender_pool_max, DEFAULT_POOL_MAX, "key {key}");
        }
    }

    #[test]
    fn refuses_pool_max_zero() {
        for key in ["sender_pool_max", "query_pool_max"] {
            let conf = format!("ws::addr=localhost:9000;{key}=0;");
            let err = parse_err(&conf);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{key}");
            assert!(err.msg().contains(key), "{key}: {}", err.msg());
        }
    }

    #[test]
    fn refuses_pool_min_above_pool_max() {
        let err = parse_err("ws::addr=localhost:9000;sender_pool_min=10;sender_pool_max=5;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("sender_pool_min") && err.msg().contains("sender_pool_max"));
        let err = parse_err("ws::addr=localhost:9000;query_pool_min=10;query_pool_max=5;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("query_pool_min") && err.msg().contains("query_pool_max"));
    }

    #[test]
    fn invalid_pool_reap_value() {
        let err = parse_err("ws::addr=localhost:9000;pool_reap=sometimes;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("pool_reap"));
    }

    #[test]
    fn ignores_unknown_keys() {
        // Unknown keys are passed through to the underlying SenderBuilder,
        // which silently ignores its own unknowns. The pool config layer
        // must not error on them either.
        let _ = parse_ok("ws::addr=localhost:9000;auth_timeout=5000;some_future_key=value;");
    }

    #[test]
    fn parses_request_durable_ack() {
        // Syntactically valid values pass the pool config pre-check.
        // The actual tier set is sourced from the SenderBuilder inside
        // `ColumnConn::connect`.
        let _ = parse_ok("ws::addr=localhost:9000;");
        for value in [
            "on",
            "off",
            "local",
            "replicated",
            "local,replicated",
            "replicated,local",
        ] {
            let _ = parse_ok(&format!(
                "ws::addr=localhost:9000;request_durable_ack={value};"
            ));
        }
    }

    #[test]
    fn refuses_invalid_request_durable_ack_value() {
        let err = parse_err("ws::addr=localhost:9000;request_durable_ack=true;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("request_durable_ack"));
    }

    #[test]
    fn refuses_manual_progress_mode() {
        let err = parse_err("ws::addr=localhost:9000;qwp_ws_progress=manual;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("qwp_ws_progress"));
    }

    #[test]
    fn accepts_explicit_background_progress_mode() {
        for value in ["background", "BACKGROUND", "Background"] {
            let _ = parse_ok(&format!("ws::addr=localhost:9000;qwp_ws_progress={value};"));
            let p = parse_ok(&format!(
                "wss::discovery=coord1:9093;qwp_ws_progress={value};"
            ));
            assert!(p.is_discovery);
        }
    }

    #[test]
    fn doubled_semicolon_in_value() {
        // `;;` inside a value should be parsed as a literal `;`, not as a
        // record separator. Our walker mirrors `scan_qwp_ws_addr_params` so a
        // value containing `;;` does not bleed into the next key.
        let p = parse_ok("ws::addr=localhost:9000;password=a;;b;sender_pool_min=2;");
        assert!(!p.is_discovery);
    }

    #[test]
    fn static_password_containing_discovery_is_not_misclassified() {
        let p = parse_ok("ws::addr=localhost:9000;password=discovery=foo;");
        assert!(!p.is_discovery);
        assert_eq!(p.pool.sender_pool_min, DEFAULT_POOL_MIN);
    }

    #[test]
    fn discovery_preserves_sender_pool_min_default_and_allows_explicit_zero() {
        assert_eq!(PoolConfig::default().sender_pool_min, 1);

        // Omitted sender_pool_min defaults to 1 (matching static pools) and
        // accepts omitted request_durable_ack (normalized by SenderBuilder).
        let p = parse_ok("wss::discovery=coord1:9093;");
        assert!(p.is_discovery);
        assert_eq!(p.pool.sender_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.sender_pool_max, DEFAULT_POOL_MAX);
        assert_eq!(p.pool.query_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.query_pool_max, DEFAULT_POOL_MAX);

        // Explicit sender_pool_min > 0 succeeds up to sender_pool_max.
        let p = parse_ok("wss::discovery=coord1:9093;sender_pool_min=2;sender_pool_max=4;");
        assert!(p.is_discovery);
        assert_eq!(p.pool.sender_pool_min, 2);
        assert_eq!(p.pool.sender_pool_max, 4);

        // lazy_connect=true retains sender_pool_min=1 default and drops query_pool_min to 0.
        let p = parse_ok("wss::discovery=coord1:9093;lazy_connect=true;");
        assert!(p.is_discovery);
        assert!(p.pool.lazy_connect);
        assert_eq!(p.pool.sender_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.query_pool_min, 0);

        // Explicit sender_pool_min=0 succeeds for read-only pools and retains query_pool_min=1.
        let p = parse_ok("wss::discovery=coord1:9093;sender_pool_min=0;");
        assert!(p.is_discovery);
        assert_eq!(p.pool.sender_pool_min, 0);
        assert_eq!(p.pool.query_pool_min, DEFAULT_POOL_MIN);
        assert_eq!(p.pool.query_pool_max, DEFAULT_POOL_MAX);

        // sender_pool_min > sender_pool_max still fails closed.
        let err = parse_err("wss::discovery=coord1:9093;sender_pool_min=5;sender_pool_max=4;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("sender_pool_min"));

        // Plaintext ws::discovery=... fails closed.
        let err = parse_err("ws::discovery=coord1:9093;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = parse_err("ws::discovery=coord1:9093;sender_pool_min=0;");
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn discovery_normalizes_replicated_durable_ack_and_rejects_others() {
        for conf in [
            "wss::discovery=coord1:9093;",
            "wss::discovery=coord1:9093;request_durable_ack=on;",
            "wss::discovery=coord1:9093;request_durable_ack=ON;",
            "wss::discovery=coord1:9093;request_durable_ack=replicated;",
            "wss::discovery=coord1:9093;request_durable_ack=REPLICATED;",
        ] {
            let p = parse_ok(conf);
            assert!(p.is_discovery, "{conf}");
            let connector = crate::ingress::SenderBuilder::from_conf(conf)
                .unwrap_or_else(|e| panic!("SenderBuilder failed for {conf}: {e}"))
                .build_qwp_ws_connector()
                .unwrap_or_else(|e| panic!("connector failed for {conf}: {e}"));
            assert_eq!(
                connector.request_durable_ack(),
                crate::ingress::DurableAckTiers::LegacyReplicated,
                "{conf}"
            );
        }

        for rejected in [
            "off",
            "OFF",
            "local",
            "LOCAL",
            "local,replicated",
            "replicated,local",
        ] {
            let conf = format!("wss::discovery=coord1:9093;request_durable_ack={rejected};");
            let err = parse_err(&conf);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{conf}");
            assert!(
                err.msg().contains("request_durable_ack"),
                "expected request_durable_ack diagnostic for {conf}: {}",
                err.msg()
            );
        }
    }

    #[test]
    fn discovery_enforces_write_security_timeout_and_keepalive_invariants() {
        let secret = "SECRET_PWD_991122";
        let secret_path = "/private/secret/ca.pem";

        let rejected_cases = [
            "wss::discovery=coord1:9093;qwp_ws_progress=manual;",
            "wss::discovery=coord1:9093;qwp_ws_progress=MANUAL;",
            "wss::discovery=coord1:9093;tls_verify=unsafe_off;",
            "wss::discovery=coord1:9093;path=/custom;",
            "wss::discovery=coord1:9093;addr=localhost:9000;",
            "wss::discovery=coord1:9093;connect_timeout=0;",
            "wss::discovery=coord1:9093;auth_timeout=0;",
            "wss::discovery=coord1:9093;auth_timeout_ms=0;",
            "wss::discovery=coord1:9093;request_timeout=0;",
            "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=0;",
            "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=-5;",
            "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=abc;",
        ];
        for conf in rejected_cases {
            let err = parse_err(conf);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{conf}");
        }

        // Saturating huge keepalive interval succeeds without overflow or panic.
        let p = parse_ok(
            "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=999999999999999999999999;",
        );
        assert!(p.is_discovery);

        // tls_roots_password requires BOTH explicit tls_roots and explicit discovery_tls_roots.
        for bad_pwd in [
            format!("wss::discovery=coord1:9093;tls_roots_password={secret};"),
            format!(
                "wss::discovery=coord1:9093;tls_roots={secret_path};tls_roots_password={secret};"
            ),
            format!(
                "wss::discovery=coord1:9093;discovery_tls_roots={secret_path};tls_roots_password={secret};"
            ),
        ] {
            let err = parse_err(&bad_pwd);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{bad_pwd}");
            assert!(!err.msg().contains(secret), "secret leaked: {}", err.msg());
            assert!(
                !err.msg().contains(secret_path),
                "path leaked: {}",
                err.msg()
            );
        }

        // Pairing tls_roots_password with both explicit root paths and positive timeouts succeeds.
        let p = parse_ok(&format!(
            "wss::discovery=coord1:9093;tls_roots={secret_path};discovery_tls_roots={secret_path};\
             tls_roots_password={secret};connect_timeout=5000;auth_timeout=4000;request_timeout=10000;\
             durable_ack_keepalive_interval_millis=250;qwp_ws_progress=background;\
             request_durable_ack=replicated;"
        ));
        assert!(p.is_discovery);
    }

    #[test]
    fn discovery_pool_errors_redact_merged_secrets() {
        let secret = "SUPER_SECRET_TOKEN_XYZ_98765";
        let cases = [
            format!(
                "wss::discovery=coord1:9093;sender_pool_min=0;sender_pool_max=4token={secret};"
            ),
            format!(
                "wss::discovery=coord1:9093;sender_pool_min=0;request_durable_ack=badtoken={secret};"
            ),
            format!(
                "wss::discovery=coord1:9093;sender_pool_min=0;qwp_ws_progress=manualtoken={secret};"
            ),
            format!(
                "wss::discovery=coord1:9093;durable_ack_keepalive_interval_millis=0token={secret};"
            ),
            format!("wss::discovery=coord1:9093;sender_pool_min=0;pool_reap=badtoken={secret};"),
            format!("wss::discovery=coord1:9093;sender_pool_min=0;lazy_connect=badtoken={secret};"),
            format!(
                "wss::discovery=coord1:9093;sender_pool_min=0;acquire_timeout_ms=50token={secret};"
            ),
            format!("wss::discovery=coord1:9093;sender_pool_min=0;pool_unknown_{secret}=1;"),
        ];
        for conf in cases {
            let err = parse_err(&conf);
            assert_eq!(err.code(), ErrorCode::ConfigError, "{conf}");
            assert!(
                !err.msg().contains(secret),
                "secret leaked in error message: {}",
                err.msg()
            );
        }
    }
}
