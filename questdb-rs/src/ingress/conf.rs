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

#[cfg(feature = "_sender-qwp-ws")]
use super::QwpWsProgress;
use crate::{Error, ErrorCode, Result};
use std::ops::Deref;
#[cfg(feature = "_sender-qwp-ws")]
use std::path::PathBuf;

/// Wraps a SenderBuilder config setting with the intent of tracking
/// whether the value was user-specified or defaulted.
/// This helps the builder API ensure that a user-specified value can't
/// be changed once set.
#[derive(Debug, Clone)]
pub(crate) enum ConfigSetting<T: PartialEq> {
    Defaulted(T),
    Specified(T),
}

impl<T: PartialEq> ConfigSetting<T> {
    pub(crate) fn new_default(value: T) -> Self {
        ConfigSetting::Defaulted(value)
    }

    pub(crate) fn new_specified(value: T) -> Self {
        ConfigSetting::Specified(value)
    }

    /// `true` once the value has been explicitly set by the user (either
    /// via the conf string or a builder method); `false` while it still
    /// holds the default.
    pub(crate) fn is_specified(&self) -> bool {
        matches!(self, ConfigSetting::Specified(_))
    }

    /// Set the user-defined value.
    /// Note that it can't be changed once set.
    /// If the value is already specified, returns an error.
    pub(crate) fn set_specified(&mut self, setting_name: &str, value: T) -> Result<()> {
        match self {
            ConfigSetting::Defaulted(_) => {
                *self = ConfigSetting::Specified(value);
                Ok(())
            }
            ConfigSetting::Specified(curr_value) if *curr_value == value => Ok(()),
            _ => Err(Error::new(
                ErrorCode::ConfigError,
                format!("{setting_name:?} is already specified"),
            )),
        }
    }
}

impl<T: PartialEq> Deref for ConfigSetting<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self {
            ConfigSetting::Defaulted(v) => v,
            ConfigSetting::Specified(v) => v,
        }
    }
}

#[cfg(feature = "_sender-http")]
#[derive(Debug, Clone)]
pub(crate) struct HttpConfig {
    pub(crate) request_min_throughput: ConfigSetting<u64>,
    pub(crate) user_agent: String,
    pub(crate) retry_timeout: ConfigSetting<std::time::Duration>,
    pub(crate) retry_max_backoff: ConfigSetting<std::time::Duration>,
    pub(crate) request_timeout: ConfigSetting<std::time::Duration>,
}

#[cfg(feature = "_sender-http")]
impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            request_min_throughput: ConfigSetting::new_default(102400), // 100 KiB/s
            user_agent: concat!("questdb/rust/", env!("CARGO_PKG_VERSION")).to_string(),
            retry_timeout: ConfigSetting::new_default(std::time::Duration::from_secs(10)),
            retry_max_backoff: ConfigSetting::new_default(std::time::Duration::from_secs(1)),
            request_timeout: ConfigSetting::new_default(std::time::Duration::from_secs(10)),
        }
    }
}

#[cfg(feature = "_sender-qwp-udp")]
#[derive(Debug, Clone)]
pub(crate) struct QwpUdpConfig {
    pub(crate) max_datagram_size: ConfigSetting<usize>,
    pub(crate) multicast_ttl: ConfigSetting<u32>,
}

#[cfg(feature = "_sender-qwp-udp")]
impl Default for QwpUdpConfig {
    fn default() -> Self {
        Self {
            max_datagram_size: ConfigSetting::new_default(1400),
            multicast_ttl: ConfigSetting::new_default(1),
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_SENDER_ID: &str = "default";
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_SF_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_SF_MEMORY_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_SF_DISK_MAX_TOTAL_BYTES: u64 = 10 * 1024 * 1024 * 1024;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_SF_SYNC_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(5000);
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_MAX_BACKGROUND_DRAINERS: usize = 4;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_CLOSE_DRAIN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_ERROR_INBOX_CAPACITY: usize = 256;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_MIN_ERROR_INBOX_CAPACITY: usize = 16;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_MAX_FRAME_REJECTIONS: usize = 4;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) const QWP_WS_DEFAULT_POISON_MIN_ESCALATION_WINDOW: std::time::Duration =
    std::time::Duration::from_millis(5000);
/// Default per-connect monotonic budget (`15,000 ms`) for managed discovery
/// writes when `connect_timeout` is unset. Static `ws::addr=` and `wss::addr=`
/// paths keep `connect_timeout = None` by default.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) const QWP_WS_DISCOVERY_DEFAULT_CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(15_000);

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SfDurability {
    Memory,
    Flush,
    Append,
    Periodic,
}

#[cfg(feature = "_sender-qwp-ws")]
impl SfDurability {
    pub(crate) fn as_conf_value(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Flush => "flush",
            Self::Append => "append",
            Self::Periodic => "periodic",
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) fn is_valid_qwp_ws_sender_id(sender_id: &str) -> bool {
    !sender_id.is_empty()
        && sender_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QwpWsManagedSlotExclusion {
    /// Canonical pool-minted slot prefix, including the trailing separator
    /// before the decimal index, for example `default-ingest-`.
    pub(crate) prefix: String,
    /// Exclude only indices in `[0, slot_count)`. Out-of-range same-prefix
    /// slots remain drainable so shrinking a pool cannot strand old data.
    pub(crate) slot_count: usize,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsManagedSlotExclusion {
    pub(crate) fn new(prefix: String, slot_count: usize) -> Self {
        Self { prefix, slot_count }
    }

    pub(crate) fn slot_name(&self, index: usize) -> String {
        format!("{}{}", self.prefix, index)
    }

    pub(crate) fn parse_index(&self, name: &str) -> Option<usize> {
        name.starts_with(&self.prefix)
            .then(|| parse_canonical_slot_index(name, self.prefix.len()))
            .flatten()
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.parse_index(name)
            .is_some_and(|index| index < self.slot_count)
    }
}

#[cfg(feature = "_sender-qwp-ws")]
fn parse_canonical_slot_index(name: &str, from: usize) -> Option<usize> {
    let suffix = name.get(from..)?;
    if suffix.is_empty() {
        return None;
    }
    if suffix.len() > 1 && suffix.starts_with('0') {
        return None;
    }
    let mut acc = 0usize;
    for byte in suffix.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?;
        acc = acc.checked_add((byte - b'0') as usize)?;
    }
    Some(acc)
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QwpWsEndpoint {
    pub(crate) host: String,
    pub(crate) port: String,
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsEndpoint {
    pub(crate) fn new(host: String, port: String) -> Self {
        Self { host, port }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QwpWsInitialConnectMode {
    Off,
    Sync,
    Async,
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum DurableAckTiers {
    #[default]
    Off,
    /// Legacy `on`: replicated durability, sent as `true` and confirmed as
    /// `enabled` for compatibility with servers predating explicit tiers.
    LegacyReplicated,
    Local,
    Replicated,
    LocalAndReplicated,
}

#[cfg(feature = "_sender-qwp-ws")]
impl DurableAckTiers {
    /// Parse a `request_durable_ack` value, with the error both the sender
    /// builder and the pool's connect-string check report.
    pub(crate) fn parse_conf(value: &str) -> Result<Self> {
        Self::parse_conf_redacted(value, false)
    }

    /// Parse a `request_durable_ack` value, omitting raw input on error when
    /// `redact` is set (discovery mode) so missing-semicolon secret mergers
    /// cannot leak into error messages.
    pub(crate) fn parse_conf_redacted(value: &str, redact: bool) -> Result<Self> {
        let is = |name: &str| value.trim().eq_ignore_ascii_case(name);
        if is("off") {
            Ok(Self::Off)
        } else if is("on") {
            Ok(Self::LegacyReplicated)
        } else if is("local") {
            Ok(Self::Local)
        } else if is("replicated") {
            Ok(Self::Replicated)
        } else if is("local,replicated") || is("replicated,local") {
            Ok(Self::LocalAndReplicated)
        } else if redact {
            Err(crate::error::fmt!(
                ConfigError,
                "invalid request_durable_ack [allowed-values=[on, off, local, replicated, local,replicated]]"
            ))
        } else {
            Err(crate::error::fmt!(
                ConfigError,
                "invalid request_durable_ack [value={value}, allowed-values=[on, off, local, replicated, local,replicated]]"
            ))
        }
    }

    pub(crate) fn is_enabled(self) -> bool {
        self != Self::Off
    }

    pub(crate) fn has_replicated(self) -> bool {
        matches!(
            self,
            Self::LegacyReplicated | Self::Replicated | Self::LocalAndReplicated
        )
    }

    pub(crate) fn trims_on_local(self) -> bool {
        self == Self::Local
    }

    pub(crate) fn request_header_value(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::LegacyReplicated => Some("true"),
            _ => Some(self.config_value()),
        }
    }

    /// Refuse a wait or poll at `ack_level` unless this set makes the server
    /// send the acknowledgement that answers it, so a caller never gets a
    /// weaker guarantee than it asked for. As in the Java client, a set that
    /// includes the replicated level trims only on the replicated
    /// acknowledgement, so the local level is not offered with it.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub(crate) fn check_ack_level(self, ack_level: crate::ingress::AckLevel) -> Result<()> {
        use crate::ingress::AckLevel;
        match ack_level {
            AckLevel::Ok => Ok(()),
            AckLevel::Durable if self.has_replicated() => Ok(()),
            AckLevel::Durable => Err(crate::error::fmt!(
                InvalidApiCall,
                "AckLevel::Durable requires `request_durable_ack=on`, `replicated`, or `local,replicated` in the connect string."
            )),
            AckLevel::LocalDurable if self.trims_on_local() => Ok(()),
            AckLevel::LocalDurable if self.has_replicated() => Err(crate::error::fmt!(
                InvalidApiCall,
                "AckLevel::LocalDurable is not available with `request_durable_ack={}`: the sender trims on the replicated acknowledgement, so wait for AckLevel::Durable.",
                self.config_value()
            )),
            AckLevel::LocalDurable => Err(crate::error::fmt!(
                InvalidApiCall,
                "AckLevel::LocalDurable requires `request_durable_ack=local` in the connect string."
            )),
        }
    }

    /// The canonical `request_durable_ack` value that selects this set.
    pub(crate) fn config_value(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LegacyReplicated => "on",
            Self::Local => "local",
            Self::Replicated => "replicated",
            Self::LocalAndReplicated => "local,replicated",
        }
    }

    pub(crate) fn confirmation_value(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::LegacyReplicated => Some("enabled"),
            _ => Some(self.config_value()),
        }
    }

    /// Normalizes `request_durable_ack` for managed discovery write mode.
    ///
    /// Omitted (`None`), `on` (`LegacyReplicated`), and `replicated` (`Replicated`)
    /// normalize to [`DurableAckTiers::LegacyReplicated`], which sends
    /// `X-QWP-Request-Durable-Ack: true`, requires `X-QWP-Durable-Ack: enabled`,
    /// trims only on `WS_STATUS_DURABLE_ACK` (`0x02`), and rejects
    /// `AckLevel::LocalDurable`. Explicit `off`, `local`, and `local,replicated`
    /// fail closed with `ConfigError`.
    #[allow(dead_code)]
    pub(crate) fn normalize_for_discovery(configured: Option<Self>) -> Result<Self> {
        match configured {
            None | Some(Self::LegacyReplicated) | Some(Self::Replicated) => {
                Ok(Self::LegacyReplicated)
            }
            Some(Self::Off) => Err(crate::error::fmt!(
                ConfigError,
                "'request_durable_ack=off' is not allowed in discovery mode; replicated durable acknowledgements are required"
            )),
            Some(Self::Local) => Err(crate::error::fmt!(
                ConfigError,
                "'request_durable_ack=local' is not allowed in discovery mode; only replicated durable acknowledgements ('on' or 'replicated') are supported"
            )),
            Some(Self::LocalAndReplicated) => Err(crate::error::fmt!(
                ConfigError,
                "'request_durable_ack=local,replicated' is not allowed in discovery mode; only replicated durable acknowledgements ('on' or 'replicated') are supported"
            )),
        }
    }
}

/// Validated and normalized QWP/WebSocket write settings for managed
/// coordinator discovery mode.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiscoveryQwpWsSettings {
    pub(crate) connect_timeout: std::time::Duration,
    pub(crate) auth_timeout: std::time::Duration,
    pub(crate) request_timeout: std::time::Duration,
    pub(crate) durable_ack: DurableAckTiers,
    pub(crate) durable_ack_keepalive_interval: std::time::Duration,
}

/// Rejects a zero timeout or keepalive interval in discovery write mode.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn validate_discovery_positive_duration(
    setting_name: &str,
    value: std::time::Duration,
) -> Result<std::time::Duration> {
    if value.is_zero() {
        return Err(crate::error::fmt!(
            ConfigError,
            "'{setting_name}' must be greater than 0 in discovery mode"
        ));
    }
    Ok(value)
}

/// Rejects manual progress mode in managed discovery writes.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn validate_discovery_progress(progress: QwpWsProgress) -> Result<()> {
    if progress == QwpWsProgress::Manual {
        return Err(crate::error::fmt!(
            ConfigError,
            "'qwp_ws_progress=manual' is not allowed in discovery mode; background progress is required"
        ));
    }
    Ok(())
}

/// Resolves the managed discovery `connect_timeout`, defaulting omitted values
/// to `15,000 ms` and rejecting zero values with `ConfigError`.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn discovery_effective_connect_timeout(
    configured: Option<std::time::Duration>,
) -> Result<std::time::Duration> {
    match configured {
        None => Ok(QWP_WS_DISCOVERY_DEFAULT_CONNECT_TIMEOUT),
        Some(duration) => validate_discovery_positive_duration("connect_timeout", duration),
    }
}

/// Adds `budget` to `now` without panicking when `now + budget` overflows the
/// platform monotonic clock.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn saturating_deadline(
    now: std::time::Instant,
    budget: std::time::Duration,
) -> std::time::Instant {
    if let Some(deadline) = now.checked_add(budget) {
        return deadline;
    }
    // Binary-search the largest whole-second offset accepted by `Instant::checked_add`
    // so extreme durations (such as `Duration::from_millis(u64::MAX)` or `Duration::MAX`)
    // saturate safely on every OS and architecture.
    let mut lo: u64 = 0;
    let mut hi: u64 = budget.as_secs();
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if now
            .checked_add(std::time::Duration::from_secs(mid))
            .is_some()
        {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    now.checked_add(std::time::Duration::from_secs(lo))
        .unwrap_or(now)
}

/// Bounds one managed connect attempt by `connect_timeout` clamped to a positive
/// outer retry or borrow budget. A zero outer budget runs one attempt using
/// `connect_timeout` with no outer retry loop.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn clamp_discovery_attempt_budget(
    connect_timeout: std::time::Duration,
    outer_retry_budget: std::time::Duration,
) -> std::time::Duration {
    if outer_retry_budget.is_zero() {
        connect_timeout
    } else {
        connect_timeout.min(outer_retry_budget)
    }
}

/// Bounds a sub-phase budget (such as fresh lookup `5,000 ms` or HTTP upgrade
/// `auth_timeout`) to the remaining overall monotonic connect budget.
#[cfg(feature = "_sender-qwp-ws")]
#[allow(dead_code)]
pub(crate) fn clamp_discovery_phase_budget(
    phase_cap: std::time::Duration,
    remaining: std::time::Duration,
) -> std::time::Duration {
    phase_cap.min(remaining)
}

#[cfg(feature = "_sender-qwp-ws")]
#[derive(Debug, Clone)]
pub(crate) struct QwpWsConfig {
    pub(crate) endpoints: ConfigSetting<Vec<QwpWsEndpoint>>,
    pub(crate) auth_timeout: ConfigSetting<std::time::Duration>,
    /// Per-endpoint TCP connect (dial) budget. `None` (the default) keeps the
    /// OS-default blocking dial for caller-thread initial connects; every
    /// bounded dial -- reconnects, the async initial-connect retry loop, and
    /// background orphan drainers -- substitutes a finite 15-second fallback
    /// so bounded shutdown cannot be parked until the OS TCP-connect deadline.
    /// `Some` bounds each `TcpStream::connect_timeout` attempt and surfaces
    /// [`crate::ErrorCode::ConnectTimeout`] on expiry.
    /// Connect-string key: `connect_timeout` (milliseconds).
    pub(crate) connect_timeout: ConfigSetting<Option<std::time::Duration>>,
    pub(crate) request_timeout: ConfigSetting<std::time::Duration>,
    pub(crate) client_id: ConfigSetting<Option<String>>,
    pub(crate) max_protocol_version: ConfigSetting<u32>,
    pub(crate) request_durable_ack: ConfigSetting<DurableAckTiers>,
    /// Owner of the tables and columns the sender auto-creates (`owned_by`):
    /// sent as `X-QWP-Owned-By` on every upgrade, which fails unless the
    /// server echoes it back.
    pub(crate) owned_by: ConfigSetting<Option<String>>,
    pub(crate) durable_ack_keepalive_interval: ConfigSetting<std::time::Duration>,
    /// Per-outage wall-clock budget for the reconnect loop.
    pub(crate) reconnect_max_duration: ConfigSetting<std::time::Duration>,
    /// Initial reconnect backoff; the reconnect loop doubles the delay up to
    /// `reconnect_max_backoff`.
    pub(crate) reconnect_initial_backoff: ConfigSetting<std::time::Duration>,
    /// Cap on the reconnect backoff the retry loop doubles toward; the actual
    /// per-attempt delay is this value jittered to ~[half, 1.5x].
    pub(crate) reconnect_max_backoff: ConfigSetting<std::time::Duration>,
    /// Initial-connect retry mode. Default is fail-fast after one endpoint
    /// round, matching Java's startup behavior.
    pub(crate) initial_connect_retry: ConfigSetting<QwpWsInitialConnectMode>,
    /// Bounded wait used by Sender::close_drain().
    pub(crate) close_flush_timeout: ConfigSetting<std::time::Duration>,
    pub(crate) sf_dir: ConfigSetting<Option<PathBuf>>,
    pub(crate) sender_id: ConfigSetting<String>,
    pub(crate) sf_max_segment_bytes: ConfigSetting<u64>,
    /// Ceiling on the store-and-forward **segment** files (`sf-*.sfa`) a slot may
    /// allocate. It does NOT cover the slot's small side-files (`.symbol-dict`,
    /// `.ack-watermark`, `.lock`). The `.symbol-dict` write-ahead is append-only
    /// and bounded by the connection symbol-dictionary cap
    /// (`MAX_CONN_SYMBOL_DICT_SIZE`), so a very-high-cardinality connection can
    /// hold a side-file on top of this segment budget until the slot fully drains.
    pub(crate) sf_max_total_bytes: ConfigSetting<Option<u64>>,
    pub(crate) sf_durability: ConfigSetting<SfDurability>,
    pub(crate) sf_sync_interval: ConfigSetting<Option<std::time::Duration>>,
    pub(crate) sf_append_deadline: ConfigSetting<std::time::Duration>,
    pub(crate) drain_orphans: ConfigSetting<bool>,
    /// Internal pool hook: exact managed slot ranges that orphan scanning must
    /// skip because this pool can recreate and recover them itself.
    pub(crate) orphan_exclude_managed_slots: Vec<QwpWsManagedSlotExclusion>,
    /// Internal pool hook: explicit managed slot directories owned by this pool
    /// that should be tried by this sender's drainer regardless of the user's
    /// general orphan-drain setting. These are candidates only; replay-only open
    /// checks the publication log before doing any delivery work.
    pub(crate) orphan_extra_slots: Vec<PathBuf>,
    /// Internal pool hook: this QWP config opens a pool-minted slot, so a slot
    /// flock collision is a deterministic producer-id conflict rather than a
    /// retryable transport condition.
    pub(crate) pool_managed_slot: bool,
    pub(crate) max_background_drainers: ConfigSetting<usize>,
    pub(crate) error_inbox_capacity: ConfigSetting<usize>,
    pub(crate) progress: ConfigSetting<QwpWsProgress>,
    /// A rotating Bearer-token source pulled at each (re)connect (e.g. from
    /// `oidc::OidcDeviceAuth`), overriding any static basic/token auth. Set via
    /// [`SenderBuilder::qwp_ws_token_provider`](crate::ingress::SenderBuilder::qwp_ws_token_provider);
    /// programmatic-only (never from a conf string).
    pub(crate) token_provider: Option<crate::token_provider::TokenProvider>,
    pub(crate) max_frame_rejections: ConfigSetting<usize>,
    pub(crate) poison_min_escalation_window: ConfigSetting<std::time::Duration>,
    /// Optional connection lifecycle event source. Standalone senders set it
    /// through `SenderBuilder::connection_listener`; pooled store-and-forward
    /// senders receive the pool's shared source before their config is
    /// cloned into the runner. Carried in the config so blocking transports
    /// and store-and-forward runners can narrate foreground connects.
    pub(crate) conn_events: Option<std::sync::Arc<super::conn_events::ConnectionEventSource>>,
    /// Optional pool-wide rejection event sink. Set by the pool before the
    /// config is cloned into each store-and-forward runner; the runner
    /// publishes every recorded server rejection through it. `None` for
    /// standalone senders, whose handler is pulled at API-call boundaries.
    pub(crate) rejection_sink:
        Option<std::sync::Arc<super::rejection_events::RejectionEventSource>>,
}

#[cfg(feature = "_sender-qwp-ws")]
impl Default for QwpWsConfig {
    fn default() -> Self {
        Self {
            endpoints: ConfigSetting::new_default(Vec::new()),
            auth_timeout: ConfigSetting::new_default(std::time::Duration::from_secs(15)),
            connect_timeout: ConfigSetting::new_default(None),
            request_timeout: ConfigSetting::new_default(std::time::Duration::from_secs(30)),
            client_id: ConfigSetting::new_default(None),
            max_protocol_version: ConfigSetting::new_default(1),
            request_durable_ack: ConfigSetting::new_default(DurableAckTiers::Off),
            owned_by: ConfigSetting::new_default(None),
            durable_ack_keepalive_interval: ConfigSetting::new_default(
                std::time::Duration::from_millis(200),
            ),
            reconnect_max_duration: ConfigSetting::new_default(std::time::Duration::from_secs(300)),
            reconnect_initial_backoff: ConfigSetting::new_default(
                std::time::Duration::from_millis(100),
            ),
            reconnect_max_backoff: ConfigSetting::new_default(std::time::Duration::from_secs(5)),
            initial_connect_retry: ConfigSetting::new_default(QwpWsInitialConnectMode::Off),
            close_flush_timeout: ConfigSetting::new_default(QWP_WS_DEFAULT_CLOSE_DRAIN_TIMEOUT),
            sf_dir: ConfigSetting::new_default(None),
            sender_id: ConfigSetting::new_default(QWP_WS_DEFAULT_SENDER_ID.to_owned()),
            sf_max_segment_bytes: ConfigSetting::new_default(QWP_WS_DEFAULT_SF_SEGMENT_BYTES),
            sf_max_total_bytes: ConfigSetting::new_default(None),
            sf_durability: ConfigSetting::new_default(SfDurability::Memory),
            sf_sync_interval: ConfigSetting::new_default(None),
            sf_append_deadline: ConfigSetting::new_default(std::time::Duration::from_secs(30)),
            drain_orphans: ConfigSetting::new_default(false),
            orphan_exclude_managed_slots: Vec::new(),
            orphan_extra_slots: Vec::new(),
            pool_managed_slot: false,
            max_background_drainers: ConfigSetting::new_default(
                QWP_WS_DEFAULT_MAX_BACKGROUND_DRAINERS,
            ),
            error_inbox_capacity: ConfigSetting::new_default(QWP_WS_DEFAULT_ERROR_INBOX_CAPACITY),
            progress: ConfigSetting::new_default(QwpWsProgress::Background),
            token_provider: None,
            max_frame_rejections: ConfigSetting::new_default(QWP_WS_DEFAULT_MAX_FRAME_REJECTIONS),
            poison_min_escalation_window: ConfigSetting::new_default(
                QWP_WS_DEFAULT_POISON_MIN_ESCALATION_WINDOW,
            ),
            conn_events: None,
            rejection_sink: None,
        }
    }
}

#[cfg(feature = "_sender-qwp-ws")]
impl QwpWsConfig {
    pub(crate) fn periodic_sync_interval(&self) -> Option<std::time::Duration> {
        (*self.sf_durability == SfDurability::Periodic).then(|| {
            self.sf_sync_interval
                .as_ref()
                .copied()
                .unwrap_or(QWP_WS_DEFAULT_SF_SYNC_INTERVAL)
        })
    }

    pub(crate) fn sf_max_total_bytes(&self) -> u64 {
        if let Some(max_total_bytes) = *self.sf_max_total_bytes {
            return max_total_bytes;
        }

        if self.sf_dir.is_some() {
            // Two segments is the queue's publishable minimum. Keep the floor so
            // an oversize segment is caught at the knob rather than failing a
            // fresh slot's open with an unattributable capacity error, or
            // opening a recovered slot that back-pressures on every rotation.
            return QWP_WS_DEFAULT_SF_DISK_MAX_TOTAL_BYTES
                .max(self.sf_max_segment_bytes.saturating_mul(2));
        }
        // Floor at five segments, not two. A freshly opened slot already holds an
        // active segment plus a hot spare, and `has_deferred_commit_headroom`
        // reserves two more beyond the deferred frame's own rotation: one for
        // the committing frame, one for the hot spare the driver may install
        // concurrently. At a two-segment floor that reserve can never be
        // satisfied, so deferral silently never engages and an oversize chunk
        // commits once per frame -- correct, but without the batching the split
        // path exists to get. An explicitly configured `sf_max_total_bytes` is
        // left alone; it degrades the same safe way.
        //
        // Memory mode only, because split deferral is (see
        // `SyncQwpWsHandlerState::sfa_split_deferral_enabled`). Applying it to
        // the disk default would double a budget no valve can spend.
        QWP_WS_DEFAULT_SF_MEMORY_MAX_TOTAL_BYTES.max(self.sf_max_segment_bytes.saturating_mul(5))
    }

    /// Closes a documented footgun: `reconnect_max_duration_millis` and the
    /// other `reconnect_*` knobs only govern the *post-first-success*
    /// reconnect loop. The initial connect is one-shot unless
    /// `initial_connect_retry` is explicitly turned on, so a user who sets
    /// a longer reconnect budget expecting it to also bound the first
    /// connect silently gets no retry at all.
    ///
    /// Resolve the standalone sender's effective initial-connect mode.
    /// Explicit `initial_connect_retry` wins; otherwise any explicitly set
    /// `reconnect_*` key implies `Sync`, and the remaining default is `Off`.
    pub(crate) fn resolve_initial_connect_retry(&self) -> QwpWsInitialConnectMode {
        if self.initial_connect_retry.is_specified() {
            return *self.initial_connect_retry;
        }
        let any_reconnect_specified = self.reconnect_max_duration.is_specified()
            || self.reconnect_initial_backoff.is_specified()
            || self.reconnect_max_backoff.is_specified();
        if any_reconnect_specified {
            QwpWsInitialConnectMode::Sync
        } else {
            QwpWsInitialConnectMode::Off
        }
    }

    /// Store-and-forward pool borrows must create a producer handle even when no
    /// server is reachable; the background runner owns the initial connect.
    pub(crate) fn force_async_initial_connect(&mut self) {
        self.initial_connect_retry = ConfigSetting::Specified(QwpWsInitialConnectMode::Async);
    }

    /// Resolves `connect_timeout` for discovery mode, defaulting unset values
    /// to `15,000 ms` and rejecting zero values.
    #[allow(dead_code)]
    pub(crate) fn discovery_connect_timeout(&self) -> Result<std::time::Duration> {
        discovery_effective_connect_timeout(*self.connect_timeout)
    }

    /// Resolves and normalizes `request_durable_ack` for discovery mode.
    #[allow(dead_code)]
    pub(crate) fn discovery_durable_ack(&self) -> Result<DurableAckTiers> {
        let configured = if self.request_durable_ack.is_specified()
            || *self.request_durable_ack != DurableAckTiers::Off
        {
            Some(*self.request_durable_ack)
        } else {
            None
        };
        DurableAckTiers::normalize_for_discovery(configured)
    }

    /// Validates all managed discovery write invariants on this QWP/WebSocket
    /// config and returns the resolved settings.
    #[allow(dead_code)]
    pub(crate) fn validate_for_discovery(&self) -> Result<DiscoveryQwpWsSettings> {
        validate_discovery_progress(*self.progress)?;
        let connect_timeout = self.discovery_connect_timeout()?;
        let auth_timeout =
            validate_discovery_positive_duration("auth_timeout", *self.auth_timeout)?;
        let request_timeout =
            validate_discovery_positive_duration("request_timeout", *self.request_timeout)?;
        let durable_ack_keepalive_interval = validate_discovery_positive_duration(
            "durable_ack_keepalive_interval_millis",
            *self.durable_ack_keepalive_interval,
        )?;
        let durable_ack = self.discovery_durable_ack()?;
        Ok(DiscoveryQwpWsSettings {
            connect_timeout,
            auth_timeout,
            request_timeout,
            durable_ack,
            durable_ack_keepalive_interval,
        })
    }

    /// Validates this config for discovery mode and returns a cloned config with
    /// the discovery `connect_timeout` default (`15,000 ms`) and normalized
    /// replicated durable ACK (`LegacyReplicated`) applied.
    #[allow(dead_code)]
    pub(crate) fn normalized_for_discovery(&self) -> Result<Self> {
        let settings = self.validate_for_discovery()?;
        let mut normalized = self.clone();
        normalized.connect_timeout = if self.connect_timeout.is_specified() {
            ConfigSetting::new_specified(Some(settings.connect_timeout))
        } else {
            ConfigSetting::new_default(Some(settings.connect_timeout))
        };
        normalized.request_durable_ack = if self.request_durable_ack.is_specified() {
            ConfigSetting::new_specified(settings.durable_ack)
        } else {
            ConfigSetting::new_default(settings.durable_ack)
        };
        Ok(normalized)
    }
}

/// Owned credential string that zeroizes its buffer on drop and redacts itself
/// in `Debug` output.
#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretString(String);

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl SecretString {
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn zeroize_in_place(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[cfg(all(
    test,
    any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws"
    )
))]
thread_local! {
    static SECRET_STRING_DROP_SCRUBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl PartialEq<String> for SecretString {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws"
))]
impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize_in_place();
        #[cfg(test)]
        SECRET_STRING_DROP_SCRUBS.with(|c| c.set(c.get() + 1));
    }
}

#[cfg(test)]
thread_local! {
    static ZEROIZED_OPTION_STRING_DROP_SCRUBS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Optional credential string that zeroizes its buffer on drop and prints
/// `"<redacted>"` in `Debug` output. Used inside `SenderBuilder` so sensitive
/// fields scrub themselves even when non-sensitive builder fields are moved.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ZeroizedOptionString(Option<String>);

impl ZeroizedOptionString {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn some(value: String) -> Self {
        Self(Some(value))
    }

    pub(crate) fn as_deref(&self) -> Option<&str> {
        self.0.as_deref()
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn is_some(&self) -> bool {
        self.0.is_some()
    }

    fn zeroize_in_place(&mut self) {
        use zeroize::Zeroize;
        if let Some(ref mut s) = self.0 {
            s.zeroize();
        }
    }
}

impl From<Option<String>> for ZeroizedOptionString {
    fn from(value: Option<String>) -> Self {
        Self(value)
    }
}

impl std::fmt::Debug for ZeroizedOptionString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(_) => f.write_str("Some(\"<redacted>\")"),
            None => f.write_str("None"),
        }
    }
}

impl Drop for ZeroizedOptionString {
    fn drop(&mut self) {
        self.zeroize_in_place();
        #[cfg(test)]
        ZEROIZED_OPTION_STRING_DROP_SCRUBS.with(|c| c.set(c.get() + 1));
    }
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
#[derive(PartialEq, Clone)]
pub(crate) struct BasicAuthParams {
    pub(crate) username: SecretString,
    pub(crate) password: SecretString,
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
impl std::fmt::Debug for BasicAuthParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuthParams")
            .field("username", &self.username)
            .field("password", &self.password)
            .finish()
    }
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
impl BasicAuthParams {
    pub(crate) fn to_header_string(&self) -> String {
        use base64ct::{Base64, Encoding};
        let pair = zeroize::Zeroizing::new(format!(
            "{}:{}",
            self.username.as_str(),
            self.password.as_str()
        ));
        let encoded = zeroize::Zeroizing::new(Base64::encode_string(pair.as_bytes()));
        format!("Basic {}", encoded.as_str())
    }
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
#[derive(PartialEq, Clone)]
pub(crate) struct TokenAuthParams {
    pub(crate) token: SecretString,
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
impl std::fmt::Debug for TokenAuthParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAuthParams")
            .field("token", &self.token)
            .finish()
    }
}

#[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
impl TokenAuthParams {
    pub(crate) fn to_header_string(&self) -> crate::Result<String> {
        if self.token.contains('\n') {
            return Err(crate::error::fmt!(
                AuthError,
                "Bad auth token: Should not contain new-line char."
            ));
        }
        Ok(format!("Bearer {}", self.token.as_str()))
    }
}

#[cfg(feature = "_sender-tcp")]
#[derive(PartialEq, Clone)]
pub(crate) struct EcdsaAuthParams {
    pub(crate) key_id: SecretString,
    pub(crate) priv_key: SecretString,
    pub(crate) pub_key_x: SecretString,
    pub(crate) pub_key_y: SecretString,
}

#[cfg(feature = "_sender-tcp")]
impl std::fmt::Debug for EcdsaAuthParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaAuthParams")
            .field("key_id", &self.key_id)
            .field("priv_key", &self.priv_key)
            .field("pub_key_x", &self.pub_key_x)
            .field("pub_key_y", &self.pub_key_y)
            .finish()
    }
}

#[derive(PartialEq, Clone)]
pub(crate) enum AuthParams {
    #[cfg(feature = "_sender-tcp")]
    Ecdsa(EcdsaAuthParams),

    #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    Basic(BasicAuthParams),

    #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    Token(TokenAuthParams),
}

impl std::fmt::Debug for AuthParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(not(any(
            feature = "_sender-tcp",
            feature = "_sender-http",
            feature = "_sender-qwp-ws"
        )))]
        {
            let _ = f;
            match *self {}
        }
        #[cfg(any(
            feature = "_sender-tcp",
            feature = "_sender-http",
            feature = "_sender-qwp-ws"
        ))]
        match self {
            #[cfg(feature = "_sender-tcp")]
            Self::Ecdsa(ecdsa) => f.debug_tuple("Ecdsa").field(ecdsa).finish(),
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            Self::Basic(basic) => f.debug_tuple("Basic").field(basic).finish(),
            #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
            Self::Token(token) => f.debug_tuple("Token").field(token).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroized_string_scrubbed(s: &mut String, prev_len: usize) {
        assert!(s.is_empty());
        assert!(s.capacity() >= prev_len);
        // SAFETY: `String::zeroize` writes 0u8 across `0..capacity` before setting `len` to 0,
        // so `spare_capacity_mut()[..prev_len]` is initialized to 0u8 with full-allocation
        // provenance. We only read those bytes and leave `len == 0`, so `s` remains valid UTF-8.
        let scrubbed_all_zero = unsafe {
            s.as_mut_vec().spare_capacity_mut()[..prev_len]
                .iter()
                .all(|b| b.assume_init() == 0)
        };
        assert!(scrubbed_all_zero);
    }

    #[test]
    fn zeroized_option_string_redacts_debug_and_zeroizes_on_drop() {
        let secret = "super_secret_pw_918273";
        let mut opt = ZeroizedOptionString::some(secret.to_owned());
        let dbg = format!("{opt:?}");
        assert_eq!(dbg, "Some(\"<redacted>\")");
        assert!(!dbg.contains(secret));
        assert_eq!(opt.as_deref(), Some(secret));

        // Verify zeroize_in_place scrubs the live heap allocation to NUL bytes and empties it.
        let prev_len = opt.0.as_ref().unwrap().len();
        opt.zeroize_in_place();
        assert_zeroized_string_scrubbed(opt.0.as_mut().unwrap(), prev_len);

        // Verify Drop runs our custom Drop impl for both Some and None variants.
        let before = ZEROIZED_OPTION_STRING_DROP_SCRUBS.with(|c| c.get());
        drop(opt);
        let empty = ZeroizedOptionString::none();
        assert_eq!(format!("{empty:?}"), "None");
        assert_eq!(empty.as_deref(), None);
        drop(empty);
        let after = ZEROIZED_OPTION_STRING_DROP_SCRUBS.with(|c| c.get());
        assert_eq!(after - before, 2);
    }

    #[cfg(any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws"
    ))]
    #[test]
    fn secret_string_redacts_debug_and_zeroizes_on_drop() {
        let raw = "top_secret_credential_555";
        let mut secret = SecretString::from(raw);
        assert_eq!(format!("{secret:?}"), "\"<redacted>\"");
        assert_eq!(secret.as_str(), raw);

        let prev_len = secret.0.len();
        secret.zeroize_in_place();
        assert_zeroized_string_scrubbed(&mut secret.0, prev_len);

        let before = SECRET_STRING_DROP_SCRUBS.with(|c| c.get());
        drop(secret);
        let after = SECRET_STRING_DROP_SCRUBS.with(|c| c.get());
        assert_eq!(after - before, 1);
    }

    #[cfg(any(feature = "_sender-http", feature = "_sender-qwp-ws"))]
    #[test]
    fn basic_and_token_auth_params_redact_debug_and_zeroize_on_drop() {
        let user = "alice_secret_user_111";
        let pass = "bob_secret_pass_222";
        let basic = BasicAuthParams {
            username: SecretString::from(user),
            password: SecretString::from(pass),
        };
        let dbg_basic = format!("{basic:?}");
        assert_eq!(
            dbg_basic,
            "BasicAuthParams { username: \"<redacted>\", password: \"<redacted>\" }"
        );
        assert!(!dbg_basic.contains(user));
        assert!(!dbg_basic.contains(pass));

        let auth_basic = AuthParams::Basic(basic.clone());
        let dbg_auth_basic = format!("{auth_basic:?}");
        assert!(dbg_auth_basic.contains("<redacted>"));
        assert!(!dbg_auth_basic.contains(user));
        assert!(!dbg_auth_basic.contains(pass));
        assert_eq!(
            basic.to_header_string(),
            "Basic YWxpY2Vfc2VjcmV0X3VzZXJfMTExOmJvYl9zZWNyZXRfcGFzc18yMjI="
        );

        let before_basic = SECRET_STRING_DROP_SCRUBS.with(|c| c.get());
        drop(auth_basic);
        drop(basic);
        assert_eq!(
            SECRET_STRING_DROP_SCRUBS.with(|c| c.get()) - before_basic,
            4
        );

        let tok = "eyJhbGciOiJSUzI1NiJ9.secret_jwt_payload.sig";
        let token = TokenAuthParams {
            token: SecretString::from(tok),
        };
        let dbg_token = format!("{token:?}");
        assert_eq!(dbg_token, "TokenAuthParams { token: \"<redacted>\" }");
        assert!(!dbg_token.contains(tok));
        assert!(!dbg_token.contains("secret_jwt_payload"));

        let auth_token = AuthParams::Token(token.clone());
        let dbg_auth_token = format!("{auth_token:?}");
        assert!(dbg_auth_token.contains("<redacted>"));
        assert!(!dbg_auth_token.contains(tok));
        assert_eq!(token.to_header_string().unwrap(), format!("Bearer {tok}"));

        let before_token = SECRET_STRING_DROP_SCRUBS.with(|c| c.get());
        drop(auth_token);
        drop(token);
        assert_eq!(
            SECRET_STRING_DROP_SCRUBS.with(|c| c.get()) - before_token,
            2
        );
    }

    #[cfg(feature = "_sender-tcp")]
    #[test]
    fn ecdsa_auth_params_redact_debug_and_zeroize_on_drop() {
        let kid = "ecdsa_kid_secret_1";
        let priv_k = "ecdsa_priv_secret_2";
        let pub_x = "ecdsa_pub_x_secret_3";
        let pub_y = "ecdsa_pub_y_secret_4";
        let ecdsa = EcdsaAuthParams {
            key_id: SecretString::from(kid),
            priv_key: SecretString::from(priv_k),
            pub_key_x: SecretString::from(pub_x),
            pub_key_y: SecretString::from(pub_y),
        };
        let dbg_ecdsa = format!("{ecdsa:?}");
        assert_eq!(
            dbg_ecdsa,
            "EcdsaAuthParams { key_id: \"<redacted>\", priv_key: \"<redacted>\", pub_key_x: \"<redacted>\", pub_key_y: \"<redacted>\" }"
        );
        for secret in [kid, priv_k, pub_x, pub_y] {
            assert!(!dbg_ecdsa.contains(secret));
        }

        let auth_ecdsa = AuthParams::Ecdsa(ecdsa);
        let dbg_auth = format!("{auth_ecdsa:?}");
        assert!(dbg_auth.contains("<redacted>"));
        for secret in [kid, priv_k, pub_x, pub_y] {
            assert!(!dbg_auth.contains(secret));
        }

        let before_ecdsa = SECRET_STRING_DROP_SCRUBS.with(|c| c.get());
        drop(auth_ecdsa);
        assert_eq!(
            SECRET_STRING_DROP_SCRUBS.with(|c| c.get()) - before_ecdsa,
            4
        );
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn durable_ack_redacted_parse_omits_secret_value() {
        let secret = "SECRET_TOKEN_XYZ";
        let err = DurableAckTiers::parse_conf_redacted(&format!("on{secret}"), true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(!err.msg().contains(secret));

        let unredacted =
            DurableAckTiers::parse_conf_redacted(&format!("on{secret}"), false).unwrap_err();
        assert_eq!(unredacted.code(), ErrorCode::ConfigError);
        assert!(unredacted.msg().contains(secret));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn durable_ack_normalize_for_discovery_enforces_replicated_only() {
        // Omitted, `on`, and `replicated` normalize to LegacyReplicated ("true" / "enabled").
        for input in [
            None,
            Some(DurableAckTiers::LegacyReplicated),
            Some(DurableAckTiers::Replicated),
        ] {
            let normalized = DurableAckTiers::normalize_for_discovery(input).unwrap();
            assert_eq!(normalized, DurableAckTiers::LegacyReplicated);
            assert_eq!(normalized.request_header_value(), Some("true"));
            assert_eq!(normalized.confirmation_value(), Some("enabled"));
            assert!(normalized.is_enabled());
            assert!(normalized.has_replicated());
            assert!(!normalized.trims_on_local());
        }

        // Parse string forms and verify end-to-end normalization for managed write upgrades.
        for accepted in ["on", "ON", "replicated", "Replicated"] {
            let parsed = DurableAckTiers::parse_conf_redacted(accepted, true).unwrap();
            let normalized = DurableAckTiers::normalize_for_discovery(Some(parsed)).unwrap();
            assert_eq!(normalized, DurableAckTiers::LegacyReplicated);
            assert_eq!(normalized.request_header_value(), Some("true"));
            assert_eq!(normalized.confirmation_value(), Some("enabled"));
        }

        // Explicit `off`, `local`, and `local,replicated` fail closed with ConfigError.
        for (raw, expected_substr) in [
            ("off", "request_durable_ack=off"),
            ("local", "request_durable_ack=local"),
            ("local,replicated", "request_durable_ack=local,replicated"),
            ("replicated,local", "request_durable_ack=local,replicated"),
        ] {
            let parsed = DurableAckTiers::parse_conf_redacted(raw, true).unwrap();
            let err = DurableAckTiers::normalize_for_discovery(Some(parsed)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(
                err.msg().contains(expected_substr),
                "raw={raw}: unexpected error message: {}",
                err.msg()
            );
        }
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    #[test]
    fn normalized_discovery_durable_ack_rejects_local_durable_wait() {
        use crate::ingress::AckLevel;

        let normalized = DurableAckTiers::normalize_for_discovery(None).unwrap();
        assert!(normalized.check_ack_level(AckLevel::Ok).is_ok());
        assert!(normalized.check_ack_level(AckLevel::Durable).is_ok());
        let err = normalized
            .check_ack_level(AckLevel::LocalDurable)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidApiCall);
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn discovery_connect_timeout_defaults_to_15000ms_without_changing_static_default() {
        use std::time::Duration;

        // Static QwpWsConfig::default() stays unchanged (`None` connect_timeout, `Off` durable ACK).
        let static_cfg = QwpWsConfig::default();
        assert_eq!(*static_cfg.connect_timeout, None);
        assert!(!static_cfg.connect_timeout.is_specified());
        assert_eq!(*static_cfg.request_durable_ack, DurableAckTiers::Off);
        assert!(!static_cfg.request_durable_ack.is_specified());

        // Discovery effective default is 15,000 ms.
        assert_eq!(
            QWP_WS_DISCOVERY_DEFAULT_CONNECT_TIMEOUT,
            Duration::from_millis(15_000)
        );
        assert_eq!(
            discovery_effective_connect_timeout(None).unwrap(),
            Duration::from_millis(15_000)
        );
        assert_eq!(
            static_cfg.discovery_connect_timeout().unwrap(),
            Duration::from_millis(15_000)
        );

        // Explicit positive connect_timeout is preserved verbatim.
        assert_eq!(
            discovery_effective_connect_timeout(Some(Duration::from_millis(3_500))).unwrap(),
            Duration::from_millis(3_500)
        );
        assert_eq!(
            discovery_effective_connect_timeout(Some(Duration::from_millis(u64::MAX))).unwrap(),
            Duration::from_millis(u64::MAX)
        );

        // Zero connect_timeout fails with ConfigError.
        let err = discovery_effective_connect_timeout(Some(Duration::ZERO)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("connect_timeout"));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn discovery_validation_rejects_manual_progress_and_zero_timeouts_or_keepalive() {
        use std::time::Duration;

        assert!(validate_discovery_progress(QwpWsProgress::Background).is_ok());
        let manual_err = validate_discovery_progress(QwpWsProgress::Manual).unwrap_err();
        assert_eq!(manual_err.code(), ErrorCode::ConfigError);
        assert!(manual_err.msg().contains("qwp_ws_progress=manual"));

        // Default QwpWsConfig validates and normalizes cleanly for discovery mode.
        let default_cfg = QwpWsConfig::default();
        let settings = default_cfg.validate_for_discovery().unwrap();
        assert_eq!(settings.connect_timeout, Duration::from_millis(15_000));
        assert_eq!(settings.auth_timeout, Duration::from_secs(15));
        assert_eq!(settings.request_timeout, Duration::from_secs(30));
        assert_eq!(settings.durable_ack, DurableAckTiers::LegacyReplicated);
        assert_eq!(
            settings.durable_ack_keepalive_interval,
            Duration::from_millis(200)
        );

        // normalized_for_discovery applies defaults without mutating the source config
        // and is idempotent on repeated validation.
        let normalized = default_cfg.normalized_for_discovery().unwrap();
        assert_eq!(*default_cfg.connect_timeout, None);
        assert_eq!(*default_cfg.request_durable_ack, DurableAckTiers::Off);
        assert_eq!(
            *normalized.connect_timeout,
            Some(Duration::from_millis(15_000))
        );
        assert!(!normalized.connect_timeout.is_specified());
        assert_eq!(
            *normalized.request_durable_ack,
            DurableAckTiers::LegacyReplicated
        );
        assert!(!normalized.request_durable_ack.is_specified());
        assert_eq!(normalized.validate_for_discovery().unwrap(), settings);

        // Explicit `replicated` and explicit `connect_timeout` stay marked Specified.
        let mut explicit_cfg = QwpWsConfig::default();
        explicit_cfg
            .connect_timeout
            .set_specified("connect_timeout", Some(Duration::from_millis(4_000)))
            .unwrap();
        explicit_cfg
            .request_durable_ack
            .set_specified("request_durable_ack", DurableAckTiers::Replicated)
            .unwrap();
        let norm_explicit = explicit_cfg.normalized_for_discovery().unwrap();
        assert!(norm_explicit.connect_timeout.is_specified());
        assert_eq!(
            *norm_explicit.connect_timeout,
            Some(Duration::from_millis(4_000))
        );
        assert!(norm_explicit.request_durable_ack.is_specified());
        assert_eq!(
            *norm_explicit.request_durable_ack,
            DurableAckTiers::LegacyReplicated
        );

        // Every disallowed discovery mutation must fail closed with ConfigError.
        let mut bad_manual = QwpWsConfig::default();
        bad_manual
            .progress
            .set_specified("qwp_ws_progress", QwpWsProgress::Manual)
            .unwrap();
        let err = bad_manual.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("qwp_ws_progress=manual"));

        let mut bad_connect = QwpWsConfig::default();
        bad_connect
            .connect_timeout
            .set_specified("connect_timeout", Some(Duration::ZERO))
            .unwrap();
        let err = bad_connect.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("connect_timeout"));

        let mut bad_auth = QwpWsConfig::default();
        bad_auth
            .auth_timeout
            .set_specified("auth_timeout", Duration::ZERO)
            .unwrap();
        let err = bad_auth.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("auth_timeout"));

        let mut bad_req = QwpWsConfig::default();
        bad_req
            .request_timeout
            .set_specified("request_timeout", Duration::ZERO)
            .unwrap();
        let err = bad_req.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("request_timeout"));

        let mut bad_keepalive = QwpWsConfig::default();
        bad_keepalive
            .durable_ack_keepalive_interval
            .set_specified("durable_ack_keepalive_interval_millis", Duration::ZERO)
            .unwrap();
        let err = bad_keepalive.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("durable_ack_keepalive_interval_millis"));

        for disallowed in [
            DurableAckTiers::Off,
            DurableAckTiers::Local,
            DurableAckTiers::LocalAndReplicated,
        ] {
            let mut bad_ack = QwpWsConfig::default();
            bad_ack
                .request_durable_ack
                .set_specified("request_durable_ack", disallowed)
                .unwrap();
            let err = bad_ack.validate_for_discovery().unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigError);
            assert!(err.msg().contains("request_durable_ack="));
        }

        // Defensive check: even a Defaulted(Local) cannot bypass normalization.
        let defaulted_local = QwpWsConfig {
            request_durable_ack: ConfigSetting::new_default(DurableAckTiers::Local),
            ..Default::default()
        };
        let err = defaulted_local.validate_for_discovery().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        assert!(err.msg().contains("request_durable_ack=local"));
    }

    #[cfg(feature = "_sender-qwp-ws")]
    #[test]
    fn saturating_deadline_and_budget_clamping_never_overflow() {
        use std::time::{Duration, Instant};

        let now = Instant::now();

        // Exact small and normal budgets match `checked_add`.
        assert_eq!(saturating_deadline(now, Duration::ZERO), now);
        assert_eq!(
            saturating_deadline(now, Duration::from_millis(15_000)),
            now.checked_add(Duration::from_millis(15_000)).unwrap()
        );

        // Extreme durations saturate safely without panicking and stay well in the future.
        for extreme in [Duration::from_millis(u64::MAX), Duration::MAX] {
            let deadline = saturating_deadline(now, extreme);
            assert!(deadline >= now);
            assert!(
                deadline.saturating_duration_since(now) >= Duration::from_secs(365 * 24 * 3600)
            );
        }

        // Zero outer retry budget runs one attempt using connect_timeout.
        let ct = QWP_WS_DISCOVERY_DEFAULT_CONNECT_TIMEOUT;
        assert_eq!(clamp_discovery_attempt_budget(ct, Duration::ZERO), ct);

        // Tighter outer retry budget clamps connect_timeout; larger outer budget keeps connect_timeout.
        assert_eq!(
            clamp_discovery_attempt_budget(ct, Duration::from_millis(3_000)),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            clamp_discovery_attempt_budget(ct, Duration::from_millis(60_000)),
            ct
        );
        assert_eq!(
            clamp_discovery_attempt_budget(ct, Duration::from_millis(u64::MAX)),
            ct
        );
        assert_eq!(clamp_discovery_attempt_budget(ct, Duration::MAX), ct);

        // Phase budget clamps lookup (5 s) and upgrade reads (auth_timeout) to remaining time.
        assert_eq!(
            clamp_discovery_phase_budget(
                Duration::from_millis(5_000),
                Duration::from_millis(1_200)
            ),
            Duration::from_millis(1_200)
        );
        assert_eq!(
            clamp_discovery_phase_budget(
                Duration::from_millis(5_000),
                Duration::from_millis(12_000)
            ),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            clamp_discovery_phase_budget(Duration::from_secs(15), Duration::ZERO),
            Duration::ZERO
        );
    }
}
