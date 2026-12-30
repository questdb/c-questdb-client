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
}
