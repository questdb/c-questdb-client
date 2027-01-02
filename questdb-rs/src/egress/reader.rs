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

//! `Reader` (per-connection) + `Cursor` (per-query) public API.
//!
//! Each `Reader` allows at most one in-flight cursor at a time
//! (runtime-checked, not type-encoded). `Cursor::cancel()` issues a
//! CANCEL frame and drains until the terminal frame, leaving the
//! Reader reusable. Dropping a cursor before it has reached a
//! terminal closes the underlying WebSocket: subsequent operations
//! on the Reader fail at the transport layer (open a fresh Reader to
//! recover). Call `Cursor::cancel()` (or read until `next_batch()`
//! returns `None`) before drop if you want to keep the existing
//! connection alive. A mid-query failover that gives up leaves the
//! Reader disconnected too, but its next `execute()` reconnects
//! (design/qwp-token-provider-spec.md §8.3, "Egress recovery").
//!
//! The `sync-reader-qwp-ws` feature gate is applied at the module
//! declaration in `egress/mod.rs`; an inner `#![cfg(...)]` here would
//! duplicate that gate (clippy::duplicated_attributes) without
//! changing what's compiled.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::discovery::config::maybe_warn_trust_boundary_webpki_auth;
use crate::discovery::dns::split_linear_budget;
use crate::discovery::hub::SharedDiscoveryHub;
use crate::discovery::router::TopologyEndpointRouter;
use crate::discovery::tls::TlsRootsReloader;
use crate::discovery::{
    CoordinatorDiscoveryClient, DiscoveryClient, DiscoveryOutcome, DiscoveryServer,
    DiscoverySnapshot, DiscoveryWarnEvent, LookupAbortHandle, ServerKey, WatchHandle,
    WatchListener, WatchNotification, validate_cursor_progression, validate_historical_prefix,
    warn_discovery_throttled,
};
use crate::egress::binds::{Bind, SimpleNullKind};
use crate::egress::column::ColumnView;
use crate::egress::config::{Endpoint, ReaderConfig, Target, ZonePolicy};
use crate::egress::decoder::DecodedBatch;
use crate::egress::decoder::ZstdScratch;
use crate::egress::query_request::{
    QUERY_FLAG_RESET_DICT, QUERY_FLAG_TIMEOUT, QueryRequest, QueryRequestBuilder, REQUEST_ID_OFFSET,
};
use crate::egress::schema::Schema;
use crate::egress::server_event::UpgradeReject;
use crate::egress::server_event::{ServerEvent, ServerInfo, ServerRole, decode_frame};
use crate::egress::symbol_dict::SymbolDict;
use crate::egress::tls::build_discovery_roots_reloader;
use crate::egress::tracker::HostHealthTracker;
use crate::egress::transport::{
    CLOSE_TIMEOUT, DiscoveredConnectRequest, WRITE_TIMEOUT, WsTransport,
};
use crate::egress::wire::capabilities::{has_query_flags, has_query_timeout};
use crate::egress::wire::header::HEADER_LEN;
use crate::egress::wire::msg_kind::MsgKind;
use crate::egress::wire::varint;
use crate::error::{Error, ErrorCode, Result, fmt};

/// Maximum data-plane candidate dials permitted in a single discovery connect walk.
const MAX_DISCOVERY_DIALS_PER_WALK: u32 = 128;

/// Delay before a lazily attached standalone discovery watch dials `:9093`, so
/// short-lived 2-query sessions finish without opening a coordinator watch.
const STANDALONE_LAZY_WATCH_ATTACH_DELAY: Duration = Duration::from_millis(1_000);

/// Substring marking total data-plane failures that fell back to a stale
/// discovery snapshot during coordinator quorum loss.
const STALE_SNAPSHOT_ANNOTATION_MARKER: &str =
    "routed using stale discovery snapshot during coordinator quorum loss";

/// Internal wrapper that zeroes `ReaderConfig` credential copies on drop without
/// adding `impl Drop` to public [`ReaderConfig`].
struct ZeroizingReaderConfig(ReaderConfig);

impl Deref for ZeroizingReaderConfig {
    type Target = ReaderConfig;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingReaderConfig {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/// Diagnostic counters shared between a [`Reader`] and its FFI handle.
///
/// Held by the Reader via [`Arc`] so the FFI surface can clone it once
/// at handle-construction time and serve stat reads thereafter without
/// touching the `UnsafeCell<Reader>` that holds the Reader. That
/// decouples counter reads from the Reader's borrow stack: a stat
/// getter no longer synthesises a `&Reader` while a laundered
/// `&mut Reader` (held by an in-flight `ReaderQuery` / `Cursor`) is
/// still on the stack — eliminating the aliasing question entirely.
///
/// All four counters are `Relaxed` — pure counters with no associated
/// happens-before requirement.
#[derive(Debug, Default)]
pub struct ReaderStats {
    /// Total wire bytes (frame header + payload) read off the
    /// transport since this connection was opened.
    pub bytes_received: AtomicU64,
    /// Total bytes granted to the server via CREDIT (`0x15`) frames
    /// since this connection was opened.
    pub credit_granted_total: AtomicU64,
    /// Nanoseconds spent in `transport.read_frame()` since this
    /// connection was opened. Saturates at `u64::MAX`.
    pub read_ns: AtomicU64,
    /// Nanoseconds spent in `decode_frame()` since this connection
    /// was opened. Saturates at `u64::MAX`.
    pub decode_ns: AtomicU64,
}

/// Per-connection reader. Owns the WebSocket transport and the
/// connection-scoped symbol dictionary.
pub struct Reader {
    /// Snapshot of the config used to open this connection. Owned (not
    /// borrowed) because the cursor's failover machinery needs to outlive
    /// the original `from_config` call and reach back into the address
    /// list / failover knobs after the user has dropped their builder.
    ///
    /// Wrapped in [`Arc`] over [`ZeroizingReaderConfig`] so reconnect
    /// attempts share a single allocation and credential copies are
    /// scrubbed when the `Reader` drops.
    cfg: Arc<ZeroizingReaderConfig>,
    /// Index into [`ReaderConfig::addrs`] this connection is bound to in
    /// static mode (`0` in discovery mode).
    addr_idx: usize,
    /// Active connected endpoint (`host:port`). Populated from `cfg.addrs`
    /// in static mode and from the connected discovered server's `qwp_origin`
    /// in discovery mode so `current_addr()` and failover events never index
    /// an empty static address list.
    active_endpoint: Endpoint,
    /// Live WS transport. `None` once the connection was torn down: a
    /// cursor abandoned mid-stream, a terminal stream error, or a mid-query
    /// failover that gave up (see `reconnect_on_next_execute`). Briefly
    /// `None` inside [`Reader::reconnect_with_failover`] too, which takes
    /// the dead transport out via [`Option::take`] (releasing its TCP FD)
    /// **before** sleeping on the backoff. Use [`Reader::transport_ref`] /
    /// [`Reader::transport_mut`] to access it: they report a torn-down
    /// connection as an error.
    transport: Option<WsTransport>,
    /// Set while a mid-query failover that gave up has left the Reader
    /// without a transport: the next `execute()` reconnects instead of
    /// failing, so a failover that met, say, a token outage does not leave
    /// the Reader unusable (design/qwp-token-provider-spec.md §8.3, "Egress
    /// recovery"). A cursor abandoned mid-stream leaves it clear.
    reconnect_on_next_execute: bool,
    dict: SymbolDict,
    /// Schema for the in-flight query. Populated from the first
    /// `RESULT_BATCH` (`batch_seq == 0`) and reused by continuation
    /// batches; `ReaderQuery::execute` clears it at query start and the
    /// reconnect path clears it on failover so a replayed query re-reads
    /// it from the new node's batch 0. A single slot suffices because a
    /// `Reader` runs one cursor at a time; pipelined `request_id`s would
    /// need a map keyed by request id.
    query_schema: Option<Schema>,
    next_request_id: i64,
    cursor_active: bool,
    /// Server's `SERVER_INFO` (`0x18`), captured eagerly during connect.
    /// The single QWP version always sends it as the first frame, so this
    /// is `Some` outside the brief reconnect window; multi-addr role
    /// filtering uses it to dismiss endpoints whose role doesn't match
    /// `target`.
    server_info: Option<ServerInfo>,
    /// Diagnostic counters (`bytes_received`, `credit_granted_total`,
    /// `read_ns`, `decode_ns`) shared with the FFI handle via `Arc` so
    /// that monitoring-thread stat reads can be served without ever
    /// touching the `UnsafeCell<Reader>` that the FFI uses to hold this
    /// `Reader`. Decoupling the counters from the Reader's borrow stack
    /// removes the aliasing question of "what happens when a stat
    /// getter synthesises a `&Reader` while a laundered `&mut Reader`
    /// is in flight": the stat getter doesn't touch the Reader at all.
    ///
    /// The one-thread-at-a-time rule that governs the rest of the
    /// Reader API is intentionally relaxed for these counters and
    /// `reset_timing`: their getters take `&self`, touch only atomics,
    /// and may be invoked concurrently from a monitoring thread while
    /// another thread is driving a cursor. Every other accessor
    /// (`current_addr`, `server_info`, `server_version`) reads
    /// non-atomic state and remains bound by the one-thread-at-a-time
    /// contract — racing them with an in-flight cursor is undefined
    /// behaviour. `Relaxed` is sufficient: these are pure counters with
    /// no associated happens-before requirement on other state.
    stats: Arc<ReaderStats>,
    /// Reusable zstd decompressor + output buffer. Keeps a persistent
    /// `ZSTD_DCtx` across batches (so we don't pay context init per
    /// `RESULT_BATCH`) and a `Vec<u8>` whose allocation is reused as
    /// successive frames decompress through it.
    zstd_scratch: ZstdScratch,
    /// Per-client host-health tracker shared across the initial connect
    /// and every mid-query reconnect in static `addr=` mode.
    tracker: HostHealthTracker,
    /// Dynamic coordinator discovery state (`Some` iff `cfg.is_discovery()`).
    discovery: Option<DiscoveryReaderState>,
    /// Per-Reader PRNG for failover backoff jitter. Egress backoff
    /// uses **full-jitter** `[0, base)` per failover.md §3.1 — a
    /// query client is single-user and benefits from the lowest
    /// expected recovery time. Lives on the Reader so the state
    /// persists across reconnect cycles within a single Reader's
    /// lifetime.
    failover_rng: FailoverRng,
}

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(disc) = self.discovery.as_mut() {
            disc.teardown();
        }
    }
}

struct StandaloneWatchState {
    latest: Option<Arc<DiscoverySnapshot>>,
    last_quorum_confirmed_at: Option<Instant>,
    watch_connected: bool,
    watch_resnapshotting: bool,
    latched_fork: Option<Error>,
}

impl StandaloneWatchState {
    fn new() -> Self {
        Self {
            latest: None,
            last_quorum_confirmed_at: None,
            watch_connected: false,
            watch_resnapshotting: false,
            latched_fork: None,
        }
    }
}

struct StandaloneDiscoverySource {
    client: Arc<dyn DiscoveryClient>,
    roots_reloader: Arc<TlsRootsReloader>,
    /// Pre-allocated root abort handle for any lazily spawned standalone watch.
    watch_stop: LookupAbortHandle,
    watch_state: Arc<Mutex<StandaloneWatchState>>,
    watch_handle: Option<WatchHandle>,
    stale_after: Duration,
    lookup_timeout: Duration,
}

enum DiscoverySource {
    Standalone(StandaloneDiscoverySource),
    Pooled {
        hub: Arc<SharedDiscoveryHub>,
        lookup_timeout: Duration,
    },
}

struct DiscoveryReaderState {
    source: DiscoverySource,
    router: TopologyEndpointRouter,
    active_server: Option<DiscoveryServer>,
    addr_offset: usize,
    queries_executed: u64,
}

struct StandaloneWatchListener {
    state: Arc<Mutex<StandaloneWatchState>>,
    stop: LookupAbortHandle,
}

impl WatchListener for StandaloneWatchListener {
    fn on_notification(&self, event: WatchNotification) {
        match event {
            WatchNotification::Snapshot(snapshot) => {
                let now = Instant::now();
                let forked = {
                    let mut st = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if st.latched_fork.is_some() {
                        return;
                    }
                    match apply_standalone_snapshot(&mut st, &snapshot, now, false) {
                        Ok(()) => false,
                        Err(err) => {
                            st.latched_fork = Some(err);
                            st.watch_connected = false;
                            st.watch_resnapshotting = false;
                            true
                        }
                    }
                };
                if forked {
                    self.stop.abort();
                }
            }
            WatchNotification::ConnectivityChanged {
                connected,
                resnapshotting,
            } => {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if st.latched_fork.is_none() {
                    st.watch_connected = connected;
                    st.watch_resnapshotting = resnapshotting;
                }
            }
            WatchNotification::NonForkProtocolError(err) => {
                if err.is_raft_history_fork() {
                    {
                        let mut st = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if st.latched_fork.is_none() {
                            st.latched_fork = Some(err);
                            st.watch_connected = false;
                            st.watch_resnapshotting = false;
                        }
                    }
                    self.stop.abort();
                }
            }
            WatchNotification::RaftFork(err) => {
                let fork = if err.is_raft_history_fork() {
                    err
                } else {
                    err.with_raft_history_fork()
                };
                {
                    let mut st = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if st.latched_fork.is_none() {
                        st.latched_fork = Some(fork);
                        st.watch_connected = false;
                        st.watch_resnapshotting = false;
                    }
                }
                self.stop.abort();
            }
            WatchNotification::Shutdown => {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                st.watch_connected = false;
                st.watch_resnapshotting = false;
            }
        }
    }
}

struct WalkShutdownAbortListener {
    abort: LookupAbortHandle,
}

impl WatchListener for WalkShutdownAbortListener {
    fn on_notification(&self, event: WatchNotification) {
        if matches!(
            event,
            WatchNotification::Shutdown | WatchNotification::RaftFork(_)
        ) {
            self.abort.abort();
        }
    }
}

fn apply_standalone_snapshot(
    state: &mut StandaloneWatchState,
    snapshot: &Arc<DiscoverySnapshot>,
    now: Instant,
    advance_freshness_on_equal: bool,
) -> Result<()> {
    match state.latest.as_ref() {
        None => {
            state.latest = Some(Arc::clone(snapshot));
            state.last_quorum_confirmed_at = Some(now);
            Ok(())
        }
        Some(prev) => {
            if snapshot.cursor.index > prev.cursor.index {
                let _ = validate_cursor_progression(&prev.cursor, &snapshot.cursor)?;
                state.latest = Some(Arc::clone(snapshot));
                state.last_quorum_confirmed_at = Some(now);
                Ok(())
            } else if snapshot.cursor.index == prev.cursor.index {
                if snapshot.cursor != prev.cursor || !snapshot.canonically_equal(prev) {
                    return Err(Error::new(
                        ErrorCode::ProtocolError,
                        format!(
                            "coordinator Raft history fork: conflicting snapshot at cursor index {}",
                            snapshot.cursor.index
                        ),
                    )
                    .with_raft_history_fork());
                }
                if advance_freshness_on_equal {
                    state.last_quorum_confirmed_at = Some(now);
                }
                Ok(())
            } else {
                validate_historical_prefix(&snapshot.cursor, &prev.cursor)?;
                Ok(())
            }
        }
    }
}

impl DiscoveryReaderState {
    fn teardown(&mut self) {
        if let DiscoverySource::Standalone(src) = &mut self.source {
            src.watch_stop.abort();
            // Drop watch handle before closing the client so the watch thread joins cleanly.
            let _ = src.watch_handle.take();
            src.client.close();
        }
    }

    fn lookup_timeout(&self) -> Duration {
        match &self.source {
            DiscoverySource::Standalone(src) => src.lookup_timeout,
            DiscoverySource::Pooled { lookup_timeout, .. } => *lookup_timeout,
        }
    }

    fn roots_reloader(&self) -> &Arc<TlsRootsReloader> {
        match &self.source {
            DiscoverySource::Standalone(src) => &src.roots_reloader,
            DiscoverySource::Pooled { hub, .. } => hub.data_plane_roots_reloader(),
        }
    }

    fn latched_fork(&self) -> Option<Error> {
        match &self.source {
            DiscoverySource::Standalone(src) => src
                .watch_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .latched_fork
                .clone(),
            DiscoverySource::Pooled { hub, .. } => hub.latched_fork(),
        }
    }

    fn latest_snapshot(&self) -> Result<Option<Arc<DiscoverySnapshot>>> {
        match &self.source {
            DiscoverySource::Standalone(src) => {
                let st = src
                    .watch_state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(fork) = st.latched_fork.as_ref() {
                    return Err(fork.clone());
                }
                Ok(st.latest.clone())
            }
            DiscoverySource::Pooled { hub, .. } => hub.latest_snapshot(),
        }
    }

    fn is_stale(&self, now: Instant) -> bool {
        match &self.source {
            DiscoverySource::Standalone(src) => {
                let st = src
                    .watch_state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if !st.watch_connected || st.watch_resnapshotting {
                    return true;
                }
                match st.last_quorum_confirmed_at {
                    None => true,
                    Some(at) => now.saturating_duration_since(at) >= src.stale_after,
                }
            }
            DiscoverySource::Pooled { hub, .. } => hub.is_stale(now),
        }
    }

    fn refresh_for_read(&self, timeout: Duration, abort: &LookupAbortHandle) -> DiscoveryOutcome {
        match &self.source {
            DiscoverySource::Standalone(src) => {
                if let Some(fork) = self.latched_fork() {
                    return DiscoveryOutcome::Protocol(fork);
                }
                let outcome = src.client.lookup_fresh(timeout, abort);
                match outcome {
                    DiscoveryOutcome::Ok(snapshot) => {
                        let now = Instant::now();
                        let fork_err = {
                            let mut st = src
                                .watch_state
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if let Some(fork) = st.latched_fork.as_ref() {
                                return DiscoveryOutcome::Protocol(fork.clone());
                            }
                            match apply_standalone_snapshot(&mut st, &snapshot, now, true) {
                                Ok(()) => None,
                                Err(err) => {
                                    st.latched_fork = Some(err.clone());
                                    st.watch_connected = false;
                                    st.watch_resnapshotting = false;
                                    Some(err)
                                }
                            }
                        };
                        if let Some(fork) = fork_err {
                            src.watch_stop.abort();
                            return DiscoveryOutcome::Protocol(fork);
                        }
                        DiscoveryOutcome::Ok(snapshot)
                    }
                    DiscoveryOutcome::Protocol(err) if err.is_raft_history_fork() => {
                        {
                            let mut st = src
                                .watch_state
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if st.latched_fork.is_none() {
                                st.latched_fork = Some(err.clone());
                                st.watch_connected = false;
                                st.watch_resnapshotting = false;
                            }
                        }
                        src.watch_stop.abort();
                        DiscoveryOutcome::Protocol(err)
                    }
                    other => other,
                }
            }
            DiscoverySource::Pooled { hub, .. } => hub.refresh_for_read(timeout, abort),
        }
    }

    fn sync_router_from_latest(&mut self) -> Result<()> {
        if let Some(snapshot) = self.latest_snapshot()? {
            self.router.update_snapshot(snapshot);
        }
        Ok(())
    }

    /// Lazily attaches a delayed watch on standalone discovery readers.
    ///
    /// Called only on the 2nd query or on reconnect (never on initial connect or
    /// 1st query), keeping 1-shot standalone queries at 0 watches and 0 threads.
    fn ensure_standalone_watch_attached(&mut self) {
        let DiscoverySource::Standalone(src) = &mut self.source else {
            return;
        };
        if src.watch_handle.is_some() || src.watch_stop.is_aborted() {
            return;
        }
        let after_cursor = {
            let st = src
                .watch_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if st.latched_fork.is_some() {
                return;
            }
            st.latest
                .as_ref()
                .and_then(|s| s.cursor.database_id.is_some().then(|| s.cursor.clone()))
        };
        let listener: Arc<dyn WatchListener> = Arc::new(StandaloneWatchListener {
            state: Arc::clone(&src.watch_state),
            stop: src.watch_stop.clone(),
        });
        match src.client.watch(
            after_cursor,
            STANDALONE_LAZY_WATCH_ATTACH_DELAY,
            listener,
            Some(src.watch_stop.clone()),
        ) {
            Ok(handle) => {
                src.watch_handle = Some(handle);
            }
            Err(err) if err.code() == ErrorCode::SocketError => {
                warn_discovery_throttled(
                    DiscoveryWarnEvent::ThreadSpawnDegraded,
                    "failed to spawn lazy standalone discovery watch thread; continuing without background watch",
                );
                src.watch_handle = Some(WatchHandle::noop());
            }
            Err(_) => {}
        }
    }

    fn make_walk_abort(&self) -> Result<(LookupAbortHandle, Option<WatchHandle>)> {
        match &self.source {
            DiscoverySource::Standalone(src) => Ok((src.watch_stop.child(), None)),
            DiscoverySource::Pooled { hub, .. } => {
                if let Some(fork) = hub.latched_fork() {
                    return Err(fork);
                }
                let walk_abort = LookupAbortHandle::new();
                let listener: Arc<dyn WatchListener> = Arc::new(WalkShutdownAbortListener {
                    abort: walk_abort.clone(),
                });
                let sub = hub
                    .shared_client()
                    .watch(None, Duration::ZERO, listener, None)?;
                Ok((walk_abort, Some(sub)))
            }
        }
    }
}

// Compile-time pin for the cross-thread contract the FFI and the public
// Rust API both depend on: `Reader` may be migrated to a worker thread
// while a monitoring thread reads `bytes_received` / `read_ns` /
// `decode_ns` / `credit_granted_total` via the `Arc<ReaderStats>`.
//
// Without this assertion, a future field addition (`Rc<…>`, `RefCell<…>`,
// `MutexGuard<'static, …>`, a custom `!Send`/`!Sync` type) would silently
// flip Reader off `Send`/`Sync` and the PR description's claim that
// "the reader handle may be migrated between threads" would turn false
// without any signal — runtime tests would keep passing because nothing
// actually exercises the migration. Pinning it here makes the bound
// load-bearing: a regression breaks compilation.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Reader>();
    assert_send_sync::<ReaderStats>();
    assert_send_sync::<HostHealthTracker>();
};

// Query and cursor handles may be migrated between threads, provided the
// caller establishes a happens-before edge and never accesses a handle
// concurrently. Keep this assertion next to Reader's stronger Send + Sync
// assertion so a future non-Send field cannot silently narrow that contract.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<crate::egress::ReaderQuery<'_>>();
    assert_send::<crate::egress::Cursor<'_>>();
    #[cfg(feature = "arrow-egress")]
    assert_send::<crate::egress::arrow::CursorRecordBatchReader<'_, '_>>();
    #[cfg(feature = "polars-egress")]
    assert_send::<crate::egress::arrow::polars::CursorPolarsIter<'_, '_>>();
};

impl Reader {
    /// Open a new connection from a connect string.
    pub fn from_conf<T: AsRef<str>>(conf: T) -> Result<Self> {
        let cfg = ZeroizingReaderConfig(ReaderConfig::from_conf(conf)?);
        Self::from_config(&cfg)
    }

    /// Open a new connection from the config string stored in the
    /// `QDB_CLIENT_CONF` environment variable. Format matches [`Reader::from_conf`].
    pub fn from_env() -> Result<Self> {
        let conf =
            zeroize::Zeroizing::new(std::env::var("QDB_CLIENT_CONF").map_err(|e| match e {
                std::env::VarError::NotPresent => {
                    fmt!(ConfigError, "Environment variable QDB_CLIENT_CONF not set.")
                }
                std::env::VarError::NotUnicode(_) => fmt!(
                    InvalidUtf8,
                    "Environment variable QDB_CLIENT_CONF is set but its value is not valid UTF-8."
                ),
            })?);
        Self::from_conf(conf.as_str())
    }

    /// Open a new [`Reader`] from a validated [`ReaderConfig`].
    ///
    /// - **Static `addr=` mode:** walks `cfg.addrs` via the per-client
    ///   host-health tracker, opening the highest-priority unattempted
    ///   endpoint and eagerly consuming the `SERVER_INFO` frame. Accepts the
    ///   first endpoint whose role matches `cfg.target`, returning
    ///   `RoleMismatch`, `AuthError`, or `SocketError` on failure. Initial
    ///   connect walks every address once without applying `failover_backoff_*`.
    /// - **Coordinator discovery mode (`wss::discovery=...`):** runs a single
    ///   monotonic connect walk bounded by `cfg.connect_timeout_ms` (default
    ///   `15_000` ms), fetching a topology snapshot from the configured
    ///   coordinator seeds, selecting candidates according to `cfg.target`,
    ///   `cfg.zone`, and `cfg.zone_policy` (`Prefer` / `Strict`), and opening
    ///   a verified TLS data-plane WebSocket connection. Surfaces
    ///   `DiscoveryUnavailable`, `DiscoveryRefused`, `NoEligibleServer`,
    ///   `AuthError`, or transport/handshake diagnostics on failure.
    ///
    /// Mid-query failover (via [`Cursor::next_batch`]) applies
    /// `failover_backoff_*` and `failover_max_duration_ms` in both modes.
    pub fn from_config(cfg: &ReaderConfig) -> Result<Self> {
        // Re-run cap and consistency checks. `from_conf` validated at
        // parse time, but `ReaderConfig`'s `pub` fields can be mutated
        // post-parse (`#[non_exhaustive]` blocks struct-literal
        // construction, not field assignment), so a caller could
        // otherwise sneak invalid settings past parse-time checks.
        cfg.validate()?;
        if cfg.is_discovery() {
            maybe_warn_trust_boundary_webpki_auth(cfg.tls_ca, cfg.has_questdb_auth());
            let disc_cfg = cfg.discovery_config().ok_or_else(|| {
                fmt!(
                    ConfigError,
                    "missing discovery configuration on discovery ReaderConfig"
                )
            })?;
            let roots_reloader = build_discovery_roots_reloader(cfg)?;
            let client: Arc<dyn DiscoveryClient> =
                Arc::new(CoordinatorDiscoveryClient::new(disc_cfg.clone())?);
            return Self::from_config_with_discovery_client(cfg, client, roots_reloader);
        }

        // Single deep clone at the API boundary. Every subsequent
        // reconnect attempt — initial walk, mid-query failover —
        // shares the same allocation via `Arc::clone`.
        let cfg = Arc::new(ZeroizingReaderConfig(cfg.clone()));
        // Wire the `zone=` knob and the `target=primary` flag into the
        // tracker. Per failover.md §2, `target=primary` collapses every
        // host's zone tier to `Same` regardless of `zone=` — writers
        // must be followed across zones — so we pass the bool through.
        // Comparison against `SERVER_INFO.zone_id` / `X-QuestDB-Zone`
        // is case-insensitive and lives inside `HostHealthTracker`.
        let mut tracker = HostHealthTracker::new(
            cfg.addrs.len(),
            cfg.zone.as_deref(),
            matches!(cfg.target, Target::Primary),
        );
        if cfg.token_provider.is_some() && !cfg.tls {
            crate::token_provider::warn_once_if_cleartext("ws");
        }
        let walk = walk_via_tracker(
            &mut tracker,
            &cfg,
            // Initial connect: no fall-through reset — every host
            // starts at `Unknown`, so a single pass exhausts the list.
            // Failover.md §2.2 / spec §11.9.3: the retry-after-reset
            // pass is only meaningful when classifications have
            // accumulated, which doesn't happen on a fresh tracker.
            false,
            // Spec §6 / §11.9.3 WalkTracker pseudocode: `AuthError`
            // is terminal — credentials are cluster-wide, retrying
            // every host floods server logs without recovery. Matches
            // the Java reference's `connect()` which rethrows on
            // `QwpAuthFailedException` immediately.
            &WALK_TERMINAL_CODES,
            None,
        )?;
        let active_endpoint = cfg.addrs[walk.session.idx].clone();
        Ok(Reader {
            cfg,
            addr_idx: walk.session.idx,
            active_endpoint,
            transport: Some(walk.session.transport),
            reconnect_on_next_execute: false,
            dict: SymbolDict::new(),
            query_schema: None,
            next_request_id: 1,
            cursor_active: false,
            server_info: walk.session.server_info,
            stats: Arc::new(ReaderStats::default()),
            zstd_scratch: ZstdScratch::new(),
            tracker,
            discovery: None,
            failover_rng: FailoverRng::new(),
        })
    }

    /// Construct a standalone discovery [`Reader`] using an explicit
    /// [`DiscoveryClient`] and [`TlsRootsReloader`].
    ///
    /// Pre-allocates the root `watch_stop` handle and deliberately skips
    /// connect-time watch creation so 1-shot standalone queries spawn 0
    /// watches and 0 background threads.
    pub(crate) fn from_config_with_discovery_client(
        cfg: &ReaderConfig,
        client: Arc<dyn DiscoveryClient>,
        roots_reloader: Arc<TlsRootsReloader>,
    ) -> Result<Self> {
        cfg.validate()?;
        let disc_cfg = cfg.discovery_config().ok_or_else(|| {
            fmt!(
                ConfigError,
                "from_config_with_discovery_client requires a discovery ReaderConfig"
            )
        })?;
        maybe_warn_trust_boundary_webpki_auth(cfg.tls_ca, cfg.has_questdb_auth());

        let router = TopologyEndpointRouter::new(cfg.target, cfg.zone.as_deref(), cfg.zone_policy);
        let source = DiscoverySource::Standalone(StandaloneDiscoverySource {
            client,
            roots_reloader,
            watch_stop: LookupAbortHandle::new(),
            watch_state: Arc::new(Mutex::new(StandaloneWatchState::new())),
            watch_handle: None,
            stale_after: disc_cfg.stale_after,
            lookup_timeout: disc_cfg.lookup_timeout,
        });
        Self::finish_discovery_connect(cfg, source, router)
    }

    /// Construct a pooled discovery [`Reader`] backed by a pool-shared
    /// [`SharedDiscoveryHub`] (reusing the hub's single watch stream and
    /// pool-shared [`TlsRootsReloader`]).
    #[allow(dead_code)]
    pub(crate) fn from_config_with_hub(
        cfg: &ReaderConfig,
        hub: Arc<SharedDiscoveryHub>,
    ) -> Result<Self> {
        cfg.validate()?;
        let disc_cfg = cfg.discovery_config().ok_or_else(|| {
            fmt!(
                ConfigError,
                "from_config_with_hub requires a discovery ReaderConfig"
            )
        })?;
        maybe_warn_trust_boundary_webpki_auth(cfg.tls_ca, cfg.has_questdb_auth());

        let router = TopologyEndpointRouter::new(cfg.target, cfg.zone.as_deref(), cfg.zone_policy);
        let source = DiscoverySource::Pooled {
            hub,
            lookup_timeout: disc_cfg.lookup_timeout,
        };
        Self::finish_discovery_connect(cfg, source, router)
    }

    fn finish_discovery_connect(
        cfg: &ReaderConfig,
        source: DiscoverySource,
        router: TopologyEndpointRouter,
    ) -> Result<Self> {
        let cfg = Arc::new(ZeroizingReaderConfig(cfg.clone()));
        let mut discovery = DiscoveryReaderState {
            source,
            router,
            active_server: None,
            addr_offset: 0,
            queries_executed: 0,
        };

        let now = Instant::now();
        let deadline = now
            .checked_add(Duration::from_millis(cfg.connect_timeout_ms))
            .unwrap_or(now);
        let walk = match connect_discovery_walk(&mut discovery, &cfg, deadline, None, false) {
            Ok(w) => w,
            Err(err) => {
                discovery.teardown();
                return Err(err);
            }
        };

        let active_endpoint = Endpoint::new(
            walk.server.qwp_origin.host.clone(),
            walk.server.qwp_origin.port,
        );
        discovery.active_server = Some(walk.server);

        Ok(Reader {
            cfg,
            addr_idx: 0,
            active_endpoint,
            transport: Some(walk.transport),
            reconnect_on_next_execute: false,
            dict: SymbolDict::new(),
            query_schema: None,
            next_request_id: 1,
            cursor_active: false,
            server_info: walk.server_info,
            stats: Arc::new(ReaderStats::default()),
            zstd_scratch: ZstdScratch::new(),
            // Unused in discovery mode; `HostHealthTracker::new(1, ...)` avoids
            // the `host_count > 0` debug/runtime assumption without allocating
            // significant state.
            tracker: HostHealthTracker::new(1, None, false),
            discovery: Some(discovery),
            failover_rng: FailoverRng::new(),
        })
    }

    /// Returns a clone of the pre-allocated root watch stop handle for
    /// standalone discovery readers, or `None` for pooled and static readers.
    #[allow(dead_code)]
    pub(crate) fn standalone_watch_stop(&self) -> Option<LookupAbortHandle> {
        match self.discovery.as_ref().map(|d| &d.source) {
            Some(DiscoverySource::Standalone(src)) => Some(src.watch_stop.clone()),
            _ => None,
        }
    }

    /// Returns `true` when a parked discovery reader should be evicted during
    /// periodic or manual pool idle reaping (latched Raft fork, torn-down
    /// transport, or `is_connected_valid() == false` under the latest topology
    /// snapshot). Always returns `false` for static-mode readers.
    #[allow(dead_code)]
    pub(crate) fn is_draining_or_invalid_for_reap(&mut self) -> bool {
        let Some(disc) = self.discovery.as_mut() else {
            return false;
        };
        if self.transport.is_none() {
            return true;
        }
        if disc.latched_fork().is_some() {
            return true;
        }
        if disc.sync_router_from_latest().is_err() {
            return true;
        }
        let Some(active) = disc.active_server.as_ref() else {
            return true;
        };
        !disc.router.is_connected_valid(active, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn is_standalone_watch_attached(&self) -> bool {
        matches!(
            self.discovery.as_ref().map(|d| &d.source),
            Some(DiscoverySource::Standalone(src)) if src.watch_handle.is_some()
        )
    }

    /// Open a single endpoint by index. Used by [`walk_via_tracker`] on
    /// both initial connect and mid-query failover. On success, returns
    /// a [`TransportSession`] holding the bound socket plus the
    /// `SERVER_INFO` (when applicable); the caller decides whether to
    /// wrap it in a fresh `Reader` (initial connect) or splice into an
    /// existing one (reconnect). On role mismatch, a `RoleMismatch`
    /// error carrying the observed role + zone via `UpgradeReject` is
    /// surfaced so the tracker can classify identically to a `421`
    /// upgrade reject.
    fn connect_endpoint(
        cfg: &ReaderConfig,
        idx: usize,
        upgrade_headers: &[(&'static str, zeroize::Zeroizing<String>)],
    ) -> Result<TransportSession> {
        let mut transport = WsTransport::connect_to(cfg, idx, upgrade_headers).map_err(|e| {
            // Prepend the endpoint so a connect/handshake/auth failure
            // names the host it came from. Without this, aggregated
            // multi-endpoint diagnostics surface only the tungstenite
            // message ("HTTP error: 401") with no way to tell which
            // endpoint refused.
            let endpoint = &cfg.addrs[idx];
            let code = e.code();
            let msg = format!("endpoint {}: {}", endpoint, e.msg());
            e.reclassified(code, msg)
        })?;
        let server_info = if transport.server_version() >= 1 {
            Some(read_server_info_frame(
                &mut transport,
                Duration::from_millis(cfg.server_info_timeout_ms),
            )?)
        } else {
            None
        };
        if !matches!(cfg.target, Target::Any) {
            match server_info.as_ref() {
                None => {
                    // No SERVER_INFO was supplied, so there's no wire role
                    // to match against `target`. Surface a plain
                    // `RoleMismatch` without `UpgradeReject` — there's no
                    // role or zone to attach. With the single QWP version
                    // (which always sends SERVER_INFO) this is unreachable
                    // for a conformant server; it remains as a guard.
                    return Err(fmt!(
                        RoleMismatch,
                        "endpoint {} supplied no SERVER_INFO and cannot match target={:?}",
                        idx,
                        cfg.target
                    ));
                }
                Some(info) if !target_matches(cfg.target, info.role) => {
                    // The endpoint advertised a role that doesn't match `target=`.
                    // Attach `UpgradeReject` carrying the advertised role
                    // and zone so the host-health tracker classifies
                    // identically to a `421+role` response — same
                    // semantics, same data payload, regardless of which
                    // surface the rejection arrived on.
                    //
                    // Also attach the full `SERVER_INFO` so callers can
                    // see the cluster/node identity of the last endpoint
                    // that refused (wire-egress.md §11.9.3): `epoch`,
                    // `cluster_id`, `node_id`, `capabilities`,
                    // `server_wall_ns` — none of which fit on
                    // `UpgradeReject`. Lets operators distinguish "no
                    // endpoint matched target=" from "all endpoints
                    // unreachable".
                    let role = info.role;
                    let role_name = role.as_str();
                    let reject =
                        UpgradeReject::new(role.as_u8(), role_name.clone(), info.zone_id.clone());
                    return Err(Error::new(
                        ErrorCode::RoleMismatch,
                        format!(
                            "endpoint {} role={} cluster={:?} does not match target={:?}",
                            idx, role_name, info.cluster_id, cfg.target,
                        ),
                    )
                    .with_upgrade_reject(reject)
                    .with_server_info(info.clone()));
                }
                _ => {}
            }
        }
        Ok(TransportSession {
            idx,
            transport,
            server_info,
        })
    }

    /// Reconnect this Reader in place after a mid-query transport
    /// failure. Walks the configured endpoint list via the per-client
    /// [`HostHealthTracker`] (failover.md §2 priority lattice — Healthy
    /// → Unknown → TransientReject → TransportError → TopologyReject;
    /// same-zone preferred when zone is configured). On success, the
    /// old transport has been closed, the new transport + `SERVER_INFO`
    /// are bound, the symbol dict and per-query schema are reset to
    /// empty, and `addr_idx` reflects the new endpoint. The caller must
    /// re-issue the
    /// `QUERY_REQUEST` with a freshly-allocated `request_id`.
    ///
    /// The `failed_idx` argument is the address index that just failed
    /// — `record_mid_stream_failure` demotes it from `Healthy` to
    /// `TransportError` so the tracker won't reach for it first on the
    /// next walk.
    /// `budget` is cursor-owned and spans the whole `Execute()` call:
    /// reconnect rounds, backoff growth, and the wall-clock deadline do
    /// not reset after a successful replay.
    ///
    /// `on_attempt` is invoked once per reconnect round right before
    /// the `walk_via_tracker` dial runs (after the configured
    /// post-failure backoff sleep, so the wall-clock cost of the
    /// backoff is included in the elapsed measurement the caller
    /// derives). Passed by `&mut dyn` instead of generic `impl FnMut`
    /// so adding the hook doesn't monomorphise this large function per
    /// call site — there is one non-trivial caller
    /// (`Cursor::failover_reconnect_and_replay`).
    fn reconnect_with_failover(
        &mut self,
        failed_idx: usize,
        budget: &mut FailoverBudget,
        on_attempt: &mut dyn FnMut(u32),
    ) -> Result<u32> {
        let cfg = Arc::clone(&self.cfg);
        let mut last_err: Option<Error> = None;
        let mut deadline_exhausted = false;
        let is_discovery = self.discovery.is_some();

        if let Some(disc) = self.discovery.as_mut() {
            if let Some(active) = disc.active_server.as_ref() {
                disc.router
                    .record_mid_stream_failure(&active.server_key(), Instant::now());
            }
            disc.ensure_standalone_watch_attached();
        } else {
            // Spec invariant (failover.md §2.3): mid-stream demote MUST run
            // before the next `begin_round(forget=true)` — reversing the
            // order would let sticky-Healthy preserve the just-failed host
            // as priority pick. `walk_via_tracker` only calls
            // `begin_round(true)` on the fall-through reset, never before
            // the first `pick_next`, but the demote still has to land
            // before any walk so the first `pick_next` skips the dead host.
            self.tracker.record_mid_stream_failure(failed_idx);
        }
        // Drop the dead transport entirely **before** sleeping on the
        // backoff. `Drop for WsTransport` already issues a fire-and-
        // forget WS Close, so the explicit `drop(dead)` is what
        // releases the underlying TCP FD. Without this `take`, every
        // reconnect attempt against a dead cluster would hold the
        // dead FD for the whole
        // `failover_max_attempts × failover_backoff_max_ms` window.
        if let Some(dead) = self.transport.take() {
            drop(dead);
        }
        // Until a walk below succeeds, the Reader has no connection. If this
        // failover gives up, the next `execute()` reconnects rather than
        // leaving the Reader unusable (spec §8.3, "Egress recovery").
        self.reconnect_on_next_execute = true;
        // Cumulative dial count across every outer attempt's walk.
        // `FailoverResetEvent.attempts` carries this back to the user so
        // long-running diagnostics see real dial pressure, not just the
        // attempt index that landed.
        let mut total_dials: u32 = 0;
        // Per-failure reconnect counter — i.e. how many
        // walk rounds this call fired. Distinct from the
        // cursor-level budget because this call can enter with only
        // part of the original per-Execute budget left.
        let mut attempts_made: u32 = 0;
        loop {
            match budget.before_reconnect_round(&cfg, &mut self.failover_rng) {
                Ok(()) => {}
                Err(FailoverBudgetStop::AttemptsExhausted) => break,
                Err(FailoverBudgetStop::DeadlineExhausted) => {
                    deadline_exhausted = true;
                    break;
                }
            }
            // Count the attempt only after the shared budget gate above
            // has let us through; otherwise we'd over-report attempts
            // in exhaustion messages.
            attempts_made = attempts_made.saturating_add(1);
            // Fire the per-attempt hook *after* the deadline gate (so
            // the count we report matches the one the exhaustion errors
            // report) and *before* the dial (so observers see "about
            // to dial attempt N for this failure" rather than
            // retroactive "dial N finished"). Pass the 1-based attempt
            // number; the caller already knows the trigger and start
            // time.
            on_attempt(attempts_made);

            if is_discovery {
                let now = Instant::now();
                let connect_cap = now
                    .checked_add(Duration::from_millis(cfg.connect_timeout_ms))
                    .unwrap_or(now);
                let walk_deadline = match budget.deadline {
                    Some(dl) => dl.min(connect_cap),
                    None => connect_cap,
                };
                let disc = match self.discovery.as_mut() {
                    Some(d) => d,
                    None => {
                        return Err(fmt!(
                            ConfigError,
                            "internal invariant: discovery state missing during failover"
                        ));
                    }
                };
                match connect_discovery_walk(
                    disc,
                    &cfg,
                    walk_deadline,
                    budget.deadline,
                    last_err.is_some(),
                ) {
                    Ok(walk) => {
                        total_dials = total_dials.saturating_add(walk.dials);
                        self.install_discovery_session(walk);
                        return Ok(total_dials);
                    }
                    Err(e) => {
                        if !is_failover_eligible(&e) {
                            return Err(e);
                        }
                        if is_walk_deadline_cutoff(&e) && last_err.is_some() {
                            // Keep the earlier diagnostic error.
                        } else {
                            warn_on_protocol_error_failover(&e, "reconnect walk");
                            last_err = Some(e);
                        }
                    }
                }
                continue;
            }

            match walk_via_tracker(
                &mut self.tracker,
                &cfg,
                // Per failover.md §11.9.3, the WalkTracker fall-through
                // reset pass is for reconnects only — gives stale
                // `TransientReject` / `TopologyReject` hosts from prior
                // outages another shot before declaring the walk failed.
                true,
                // Spec §6: AuthError is terminal during reconnect
                // (cluster-wide credentials problem; retrying every
                // host floods server logs without recovery). Initial
                // connect accumulates instead — see `from_config`.
                &WALK_TERMINAL_CODES,
                // Bounds a token provider's credential resolution for this
                // walk; a static credential keeps the admitted-walk semantics.
                budget.deadline,
            ) {
                Ok(walk) => {
                    total_dials = total_dials.saturating_add(walk.dials);
                    // Splice the new transport state into self, keeping
                    // the counters callers query
                    // (`bytes_received`, `credit_granted_total`,
                    // `read_ns`, `decode_ns`, `next_request_id`).
                    self.install_session(walk.session);
                    return Ok(total_dials);
                }
                Err(e) => {
                    if !is_failover_eligible(&e) {
                        // Hard error (auth, config, unsupported server,
                        // etc.). Don't keep bouncing — these will fail
                        // identically on every endpoint.
                        return Err(e);
                    }
                    // A walk the deadline cut off while it resolved the token
                    // provider's credential, before it dialled anything,
                    // learned nothing about the cluster. Keep what the last
                    // walk that did dial found.
                    if is_walk_deadline_cutoff(&e) && last_err.is_some() {
                        // Keep earlier error.
                    } else {
                        warn_on_protocol_error_failover(&e, "reconnect walk");
                        last_err = Some(e);
                    }
                }
            }
        }
        if deadline_exhausted {
            return Err(failover_deadline_exhausted_error(
                cfg.failover_max_duration_ms,
                attempts_made,
                last_err,
            ));
        }
        Err(last_err.unwrap_or_else(|| {
            // Report the attempts this call actually ran; the
            // cursor-level cap may have been partly spent by earlier
            // successful failovers in the same Execute.
            fmt!(
                SocketError,
                "failover exhausted after {} attempts",
                attempts_made
            )
        }))
    }

    /// The endpoint this connection is currently bound to. Stable across
    /// connect-string reorderings and active in both static and coordinator
    /// discovery modes.
    pub fn current_addr(&self) -> &Endpoint {
        &self.active_endpoint
    }

    /// Bind a freshly walked static endpoint session to this Reader, resetting
    /// the connection-scoped state: the new connection has its own empty
    /// symbol dictionary, and no query is in flight on it.
    fn install_session(&mut self, session: TransportSession) {
        self.transport = Some(session.transport);
        self.server_info = session.server_info;
        self.dict = SymbolDict::new();
        self.query_schema = None;
        self.addr_idx = session.idx;
        self.active_endpoint = self.cfg.addrs[session.idx].clone();
        self.reconnect_on_next_execute = false;
    }

    /// Bind a freshly walked discovered endpoint session to this Reader.
    fn install_discovery_session(&mut self, walk: DiscoveryWalkOutcome) {
        self.transport = Some(walk.transport);
        self.server_info = walk.server_info;
        self.dict = SymbolDict::new();
        self.query_schema = None;
        self.active_endpoint = Endpoint::new(
            walk.server.qwp_origin.host.clone(),
            walk.server.qwp_origin.port,
        );
        if let Some(disc) = self.discovery.as_mut() {
            disc.active_server = Some(walk.server);
        }
        self.reconnect_on_next_execute = false;
    }

    /// Lazy pre-query validation for discovery mode:
    /// - Fails closed immediately if a Raft history fork has latched.
    /// - Lazily attaches the standalone watch on the 2nd query or reconnect.
    /// - Syncs the router with the latest watch/hub snapshot (zero I/O).
    /// - Keeps healthy matching sockets open with zero discovery refreshes.
    /// - Reconnects when the prior failover gave up or `is_connected_valid()`
    ///   reports that the connected server is no longer eligible/valid.
    fn prepare_for_execute(&mut self) -> Result<()> {
        if self.discovery.is_none() {
            return self.reconnect_if_failover_gave_up();
        }

        let cfg = Arc::clone(&self.cfg);
        let need_reconnect = {
            let Some(disc) = self.discovery.as_mut() else {
                return Ok(());
            };
            if let Some(fork) = disc.latched_fork() {
                if let Some(mut t) = self.transport.take() {
                    t.close_in_place();
                }
                disc.active_server = None;
                return Err(fork);
            }
            if disc.queries_executed >= 1 {
                disc.ensure_standalone_watch_attached();
            }
            disc.queries_executed = disc.queries_executed.saturating_add(1);

            if let Err(fork) = disc.sync_router_from_latest() {
                if let Some(mut t) = self.transport.take() {
                    t.close_in_place();
                }
                disc.active_server = None;
                return Err(fork);
            }

            if self.transport.is_none() {
                self.reconnect_on_next_execute
            } else {
                let valid = disc
                    .active_server
                    .as_ref()
                    .is_some_and(|srv| disc.router.is_connected_valid(srv, Instant::now()));
                if !valid {
                    if let Some(mut t) = self.transport.take() {
                        t.close_in_place();
                    }
                    disc.active_server = None;
                    self.reconnect_on_next_execute = true;
                    disc.ensure_standalone_watch_attached();
                    true
                } else {
                    false
                }
            }
        };

        if !need_reconnect {
            return Ok(());
        }

        let now = Instant::now();
        let deadline = now
            .checked_add(Duration::from_millis(cfg.connect_timeout_ms))
            .unwrap_or(now);
        let Some(disc) = self.discovery.as_mut() else {
            return Ok(());
        };
        disc.ensure_standalone_watch_attached();
        let walk = connect_discovery_walk(disc, &cfg, deadline, None, false)?;
        self.install_discovery_session(walk);
        Ok(())
    }

    /// Reconnect before a new query when a mid-query failover gave up and
    /// left this Reader without a connection (design/qwp-token-provider-spec.md
    /// §8.3, "Egress recovery"): an outage that outlasted one query's
    /// failover budget, such as a rejected or unavailable token, must not
    /// leave the Reader unusable. One endpoint walk, like the initial
    /// connect; a failure fails this call, and the next one tries again.
    fn reconnect_if_failover_gave_up(&mut self) -> Result<()> {
        if self.transport.is_some() || !self.reconnect_on_next_execute {
            return Ok(());
        }
        let cfg = Arc::clone(&self.cfg);
        // The fall-through reset gives endpoints the failed failover
        // classified another chance, as a failover reconnect does.
        match walk_via_tracker(&mut self.tracker, &cfg, true, &WALK_TERMINAL_CODES, None) {
            Ok(walk) => {
                self.install_session(walk.session);
                Ok(())
            }
            Err(err) => {
                let code = err.code();
                let msg = format!(
                    "could not reconnect the Reader after its last failover gave up: {}",
                    err.msg()
                );
                Err(err.reclassified(code, msg))
            }
        }
    }

    /// Mutable access to the live transport. Returns `SocketError`
    /// when the transport is `None`, which happens after the connection
    /// was torn down: a cursor was dropped before being fully read (drop
    /// closes the WebSocket — see [`Cursor`]'s docs), a stream error
    /// ended it, or a mid-query failover gave up. After a failover gives
    /// up, the next `execute()` reconnects; otherwise the fix is to drain
    /// cursors (`next_batch()` until `None`) or `Cursor::cancel()` before
    /// dropping them, or to open a fresh Reader. Inside
    /// `reconnect_with_failover` the transport is only briefly absent
    /// (between dropping the dead one and splicing in a new one); that path
    /// uses `self.transport` directly and never goes through this accessor.
    fn transport_mut(&mut self) -> Result<&mut WsTransport> {
        self.transport.as_mut().ok_or_else(connection_closed_error)
    }

    /// Read access to the live transport. See [`Reader::transport_mut`].
    fn transport_ref(&self) -> Result<&WsTransport> {
        self.transport.as_ref().ok_or_else(connection_closed_error)
    }

    /// Allocate the next `request_id`, skipping `0` and negatives on
    /// wrap. `0` is the server-side sentinel for "no active streaming
    /// request" and must never be used by the client.
    fn alloc_request_id(&mut self) -> i64 {
        let id = self.next_request_id;
        let next = self.next_request_id.wrapping_add(1);
        self.next_request_id = if next <= 0 { 1 } else { next };
        id
    }

    /// Total wire bytes (frame header + payload) read off the transport
    /// since this connection was opened. Useful for benchmarking the
    /// effective throughput a query produces.
    pub fn bytes_received(&self) -> u64 {
        self.stats.bytes_received.load(Ordering::Relaxed)
    }

    /// `true` when the underlying transport has been torn down (mid-stream
    /// cursor abandonment, fatal socket error, role-mismatch failover that
    /// couldn't find a replacement). Pool return paths should treat such a
    /// reader as must-close.
    pub fn transport_torn_down(&self) -> bool {
        self.transport.is_none()
    }

    /// Total bytes granted to the server via CREDIT (`0x15`) frames
    /// since this connection was opened. Useful for verifying that
    /// flow-control replenishment behaves as expected — in particular,
    /// that `Cursor::cancel()` doesn't continue topping up the server's
    /// budget while draining frames it's about to discard.
    pub fn credit_granted_total(&self) -> u64 {
        self.stats.credit_granted_total.load(Ordering::Relaxed)
    }

    /// Diagnostic accumulator (nanoseconds): time spent in
    /// `transport.read_frame()`. Saturates at `u64::MAX` (~584 years).
    /// Reset to zero by [`Reader::reset_timing`].
    pub fn read_ns(&self) -> u64 {
        self.stats.read_ns.load(Ordering::Relaxed)
    }
    /// Diagnostic accumulator (nanoseconds): time spent in
    /// `decode_frame()`. Saturates at `u64::MAX`.
    /// Reset to zero by [`Reader::reset_timing`].
    pub fn decode_ns(&self) -> u64 {
        self.stats.decode_ns.load(Ordering::Relaxed)
    }
    /// Reset both `read_ns` and `decode_ns` accumulators to zero.
    pub fn reset_timing(&self) {
        self.stats.read_ns.store(0, Ordering::Relaxed);
        self.stats.decode_ns.store(0, Ordering::Relaxed);
    }

    /// Borrow the shared diagnostic counters. The FFI clones this at
    /// `qwp_reader_from_conf` time so its stat getters can read the
    /// counters without touching the `UnsafeCell<Reader>` that holds
    /// this Reader — eliminating the aliasing question of "what
    /// happens when a stat getter synthesises a `&Reader` while a
    /// laundered `&mut Reader` is in flight."
    pub fn stats(&self) -> &Arc<ReaderStats> {
        &self.stats
    }

    /// `SERVER_INFO` (`0x18`) captured at connect time. `None` only while
    /// a reconnect is in flight; the single QWP version always supplies it.
    pub fn server_info(&self) -> Option<&ServerInfo> {
        self.server_info.as_ref()
    }

    /// Negotiated QWP version this connection is using. Returns
    /// `SocketError` when the Reader is poisoned after a failed
    /// mid-query failover.
    pub fn server_version(&self) -> Result<u8> {
        Ok(self.transport_ref()?.server_version())
    }

    /// Connection-scoped symbol dictionary.
    pub fn symbol_dict(&self) -> &SymbolDict {
        &self.dict
    }

    /// Begin building a parametrised query. The returned `ReaderQuery`
    /// exclusively borrows the reader; only one in-flight cursor at a
    /// time. Append binds in placeholder order, then call `.execute()`.
    pub fn prepare<S: Into<String>>(&mut self, sql: S) -> ReaderQuery<'_> {
        let timeout_ms = self.cfg.query_timeout_ms;
        ReaderQuery {
            reader: self,
            builder: QueryRequest::builder(sql),
            reset_symbol_dict: false,
            timeout_ms,
            on_failover_reset: None,
            on_failover_progress: None,
        }
    }

    /// Execute a SQL statement with no binds and return a streaming
    /// cursor. Convenience for `self.prepare(sql).execute()`.
    pub fn execute<S: Into<String>>(&mut self, sql: S) -> Result<Cursor<'_>> {
        self.prepare(sql).execute()
    }
}

// ---------------------------------------------------------------------------
// Query builder
// ---------------------------------------------------------------------------

/// Notification delivered to the [`ReaderQuery::on_failover_reset`]
/// callback right before replayed batches start arriving on a new
/// connection. Mirrors the Java `onFailoverReset(newNode)` contract:
/// the user-side handler is responsible for discarding any rows it
/// had accumulated from the previous (now-dead) connection, since the
/// query restarts from `batch_seq=0` against the new endpoint.
///
/// Marked `#[non_exhaustive]` so we can add fields without breaking
/// downstream pattern matches.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FailoverResetEvent {
    /// Endpoint that just failed. Use `failed_addr.host` /
    /// `failed_addr.port` directly; the [`Endpoint`] struct replaces
    /// the older `(String, u16)` tuple.
    ///
    /// The address-list index is deliberately not exposed: indices
    /// are brittle if the connect string is reordered between runs,
    /// and the endpoint host/port is stable.
    pub failed_addr: Endpoint,
    /// Endpoint of the new connection.
    pub new_addr: Endpoint,
    /// `SERVER_INFO` of the new endpoint (`None` only if the server
    /// omitted it).
    pub new_server_info: Option<ServerInfo>,
    /// Newly-allocated `request_id` the cursor will receive frames for
    /// from now on. Different from `Cursor::request_id` *before* the
    /// failover.
    pub new_request_id: i64,
    /// Count of reconnect dials the current failover cycle burned
    /// before this success. `1` means the first reconnect dial
    /// succeeded and its replay write went through cleanly. Larger
    /// values mean earlier dials in this cycle missed (rotating
    /// through endpoints) before one landed. Pairs with
    /// [`elapsed`](Self::elapsed) — both measure the same failover
    /// event.
    pub attempts: u32,
    /// The error that triggered this failover (the failure of the
    /// previous connection). The full error — code + message — is
    /// preserved so callers can both route on the [`ErrorCode`] (for
    /// metrics / categorization) and log the raw message (for
    /// diagnostics: `errno` text on `SocketError`, peer info on
    /// `TlsError`, decode-site detail on `ProtocolError`, etc.). Use
    /// [`Error::code`] to extract just the category.
    ///
    /// Without this, the cause-of-death of the previous connection is
    /// lost forever once failover succeeds — it's not re-surfaced as
    /// `Err` anywhere else in the cursor's API.
    pub trigger: Error,
    /// Wall-clock time spent reconnecting (sleep + dial + handshake +
    /// SERVER_INFO read). Excludes the time from the cursor's last
    /// successful read until the failure was observed.
    pub elapsed: std::time::Duration,
}

/// Boxed user callback type for failover-reset notifications.
type FailoverResetCallback<'r> = Box<dyn FnMut(&FailoverResetEvent) + Send + 'r>;

/// Phase discriminant on [`FailoverProgressEvent`].
///
/// The same callback fires for every phase of a mid-query failover —
/// from the moment the cursor's connection dies through to either a
/// successful reconnect or an exhausted retry budget. Operators can
/// route on the phase to feed SLO dashboards ("disconnected for N
/// seconds" alerts), per-attempt retry telemetry, or a one-shot
/// "gave up" notifier.
///
/// Marked `#[non_exhaustive]` so we can add phases (e.g. a hypothetical
/// `Cancelled` for cancel-during-failover races) without breaking
/// downstream matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailoverPhase {
    /// The cursor's connection just died. Fires once, *before* the
    /// retry loop runs.
    Disconnected = 0,
    /// A reconnect dial is about to be attempted. Fires once per
    /// outer-loop iteration of the retry walk, *after* the inter-
    /// attempt backoff sleep has elapsed.
    Retrying = 1,
    /// A reconnect succeeded; replayed batches will start arriving on
    /// the new connection. Fires immediately *before* the
    /// [`ReaderQuery::on_failover_reset`] callback (when both are
    /// installed) so a single sink sees the entire lifecycle.
    Reset = 2,
    /// The retry budget is exhausted. The cursor is terminal; the
    /// error returned to the caller is in
    /// [`FailoverProgressEvent::final_error`].
    GaveUp = 3,
}

/// Notification delivered to the
/// [`ReaderQuery::on_failover_progress`] callback at each transition
/// of a mid-query failover lifecycle. See [`FailoverPhase`] for the
/// per-variant semantics.
///
/// Several fields are populated only in certain phases — see the
/// per-field docs. Marked `#[non_exhaustive]` so we can add fields
/// without breaking downstream pattern matches.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FailoverProgressEvent {
    /// Which lifecycle phase fired this event.
    pub phase: FailoverPhase,
    /// Endpoint that died. Set on every phase — even `Reset` keeps it
    /// so a single sink can correlate the failed/new pair without
    /// remembering state across calls.
    pub failed_addr: Endpoint,
    /// New endpoint the cursor is now bound to. `Some` only on
    /// [`FailoverPhase::Reset`].
    pub new_addr: Option<Endpoint>,
    /// `SERVER_INFO` of the new endpoint. `Some` only on
    /// [`FailoverPhase::Reset`].
    pub new_server_info: Option<ServerInfo>,
    /// Newly-allocated `request_id`. `Some` only on
    /// [`FailoverPhase::Reset`].
    pub new_request_id: Option<i64>,
    /// 1-based attempt counter:
    ///
    /// - `0` on `Disconnected` (no attempt yet).
    /// - `N ≥ 1` on `Retrying` for the Nth dial.
    /// - On `Reset`, the attempt that landed.
    /// - On `GaveUp`, the total number of attempts burned. May be `0`
    ///   when the wall-clock deadline was already exhausted before any
    ///   walk fired.
    pub attempt: u32,
    /// The error that triggered the failover (the original
    /// cause-of-death of the previous connection). Preserved across
    /// every phase so subscribers see consistent context regardless of
    /// when they latch on.
    pub trigger: Error,
    /// Wall-clock time since the disconnect was observed (the start of
    /// the failover cycle). Monotonically non-decreasing across phases
    /// of the same event.
    pub elapsed: std::time::Duration,
    /// Final error returned to the caller. `Some` only on
    /// [`FailoverPhase::GaveUp`]; this is the value the next call to
    /// [`Cursor::next_batch`] (or `add_credit`) will surface.
    pub final_error: Option<Error>,
}

/// Boxed user callback type for failover-progress notifications.
type FailoverProgressCallback<'r> = Box<dyn FnMut(&FailoverProgressEvent) + Send + 'r>;

/// Borrows a `Reader` exclusively while the query is being constructed and
/// (eventually) the cursor is live.
///
/// `ReaderQuery` is [`Send`], but not safe for concurrent access. It may be
/// moved to another thread after an explicit happens-before hand-off. Any
/// installed failover callback must therefore also be [`Send`]; it runs on
/// whichever thread subsequently drives the cursor.
#[must_use = "ReaderQuery does nothing until you call .execute(); dropping it discards \
              the prepared SQL and any binds without sending a QUERY_REQUEST"]
pub struct ReaderQuery<'r> {
    reader: &'r mut Reader,
    builder: QueryRequestBuilder,
    /// Request a query-scoped SYMBOL dict reset; translated to a
    /// `query_flags` trailer at [`Self::execute`] iff the server advertised
    /// `CAP_QUERY_FLAGS`.
    reset_symbol_dict: bool,
    /// Per-query timeout in milliseconds; `0` = none. Seeded from
    /// [`ReaderConfig::query_timeout_ms`] by [`Reader::prepare`] and
    /// overridden by [`Self::timeout`]. Turned into a `timeout_ms` field at
    /// [`Self::execute`], which also rejects a non-zero value against a
    /// server that does not advertise `CAP_QUERY_TIMEOUT`.
    timeout_ms: u64,
    /// Optional handler called every time the cursor reconnects after a
    /// transport-level failure (see [`FailoverResetEvent`]).
    on_failover_reset: Option<FailoverResetCallback<'r>>,
    /// Optional progress handler invoked at every phase of a mid-query
    /// failover lifecycle — see [`FailoverProgressEvent`] /
    /// [`FailoverPhase`].
    on_failover_progress: Option<FailoverProgressCallback<'r>>,
}

macro_rules! bind_method {
    ($(#[$meta:meta])* $name:ident, $($arg:ident : $ty:ty),*) => {
        $(#[$meta])*
        pub fn $name(mut self, $($arg : $ty),*) -> Self {
            // Manually re-assign because QueryRequestBuilder consumes self.
            self.builder = self.builder.$name($($arg),*);
            self
        }
    };
}

impl<'r> ReaderQuery<'r> {
    /// Override the `initial_credit` (bytes; `0` = unbounded).
    pub fn initial_credit(mut self, credit: u64) -> Self {
        self.builder = self.builder.initial_credit(credit);
        self
    }

    /// Request a query-scoped SYMBOL dict: the server resets the connection
    /// dict before streaming this query so it never inherits symbols from
    /// earlier queries on the same connection. Silently no-op against a server
    /// that does not advertise `CAP_QUERY_FLAGS`.
    pub fn reset_symbol_dict(mut self, reset: bool) -> Self {
        self.reset_symbol_dict = reset;
        self
    }

    /// Run this query under its own timeout instead of the server-wide
    /// `query.timeout`, overriding the connection's
    /// [`ReaderConfig::query_timeout_ms`] default.
    ///
    /// [`Duration::ZERO`] means "no client timeout" and clears a default
    /// inherited from the connect string. The server sets no ceiling, so a
    /// value above `query.timeout` is honoured — which is the point for a
    /// long transform. A sub-millisecond non-zero duration is rounded *up*
    /// to 1 ms: truncating it to zero would silently mean "no timeout".
    ///
    /// # Errors
    ///
    /// [`Self::execute`] fails with [`crate::ErrorCode::UnsupportedServer`]
    /// when a non-zero timeout is set and the server does not advertise
    /// `CAP_QUERY_TIMEOUT`, rather than running the query under the server
    /// default and letting the caller believe its timeout applied. The
    /// refusal happens before anything is written, so the connection is
    /// untouched. Raise the server's `query.timeout` instead, or clear the
    /// timeout here. A mid-query failover onto such a server fails the same
    /// way instead of replaying the query. The code is deliberately not
    /// [`crate::ErrorCode::QueryTimeout`]: that one means the budget ran
    /// out, and retrying it with a larger budget is a reasonable reaction
    /// that would never succeed here.
    ///
    /// # Behaviour on expiry
    ///
    /// The query ends with [`crate::ErrorCode::QueryTimeout`] and the
    /// connection stays open and authenticated, so the next query runs on
    /// it without reconnecting. **Do not retry a write on that error:** a
    /// statement that finishes past its timeout is reported as `EXEC_DONE`
    /// instead (so a retry cannot apply it twice), and a DDL / `INSERT` /
    /// `UPDATE` that timed out waiting for the table writer may still be
    /// applied afterwards.
    ///
    /// The server enforces it per request, so a failover replay re-sends
    /// the full timeout rather than the remainder. Nothing bounds the
    /// query's end-to-end wall-clock:
    /// [`ReaderConfig::failover_max_duration_ms`] only limits when a new
    /// failover round may start.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        let ms = timeout.as_millis();
        self.timeout_ms = if ms == 0 && !timeout.is_zero() {
            1
        } else {
            ms.min(u64::MAX as u128) as u64
        };
        self
    }

    /// Install a callback fired every time the cursor's underlying
    /// connection is replaced via mid-query failover. The closure
    /// receives a [`FailoverResetEvent`] describing the new endpoint and
    /// runs *before* any replayed `RESULT_BATCH` arrives — the
    /// user-side handler must use this signal to discard rows it had
    /// accumulated from the previous (now-dead) connection. The query
    /// restarts from `batch_seq=0` against the new endpoint with a
    /// fresh `request_id`.
    ///
    /// **Installing this callback is the caller's opt-in to "I will
    /// handle replay-after-data-delivered correctly."** Without it,
    /// [`Cursor::next_batch`] refuses to fail over once any batch has
    /// been yielded — returning
    /// [`crate::ErrorCode::FailoverWouldDuplicate`]
    /// instead — to avoid silently doubling up rows in the caller's
    /// accumulator. Initial-connect failover (before any batch is
    /// yielded) is transparent and does not require this callback.
    ///
    /// Calling this method twice on the same `ReaderQuery` **replaces**
    /// the previous closure — only the most recent callback is invoked.
    /// The callback must be [`Send`]: a query/cursor may be handed to
    /// another thread, and the callback then runs and is dropped on that
    /// destination thread. This bound is required even if the caller never
    /// migrates the handle.
    ///
    /// Mirrors the Java client's `onFailoverReset(newNode)` contract.
    ///
    /// # Panics from the callback
    ///
    /// The callback is invoked synchronously from inside
    /// [`Cursor::next_batch`] (specifically, from the failover-replay
    /// path). If the callback panics, the unwind propagates through
    /// `next_batch` to the caller. The cursor's [`Drop`] still runs,
    /// which closes the WebSocket cleanly, so no resources are leaked
    /// — but the `Cursor` is gone. There is no "swallow and resume"
    /// behavior; treat a panicking callback as a bug and either
    /// `catch_unwind` inside the callback yourself or ensure the
    /// callback is panic-free. The C FFI binding wraps the callback in
    /// `catch_unwind` + `abort()` (panics across the C boundary are
    /// undefined behavior); the pure-Rust API leaves them as normal
    /// unwinds.
    ///
    /// ```no_run
    /// use std::sync::{Arc, Mutex};
    /// use questdb::egress::{FailoverResetEvent, Reader};
    ///
    /// # fn ex() -> questdb::Result<()> {
    /// let mut reader = Reader::from_conf(
    ///     "ws::addr=db-a:9000,db-b:9000;target=primary",
    /// )?;
    /// // The handler accumulates rows in a buffer shared with the
    /// // callback. On failover the callback discards what was buffered
    /// // — the replayed query restarts at `batch_seq=0` against the
    /// // new endpoint, so anything already pushed would otherwise
    /// // double up.
    /// let rows: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    /// let rows_for_cb = Arc::clone(&rows);
    /// let mut cursor = reader
    ///     .prepare("select x from t order by ts")
    ///     .on_failover_reset(move |ev: &FailoverResetEvent| {
    ///         eprintln!(
    ///             "failover: {} → {} after {} attempt(s) ({:?}, trigger={:?}: {})",
    ///             ev.failed_addr, ev.new_addr,
    ///             ev.attempts, ev.elapsed,
    ///             ev.trigger.code(), ev.trigger.msg(),
    ///         );
    ///         rows_for_cb.lock().unwrap().clear();
    ///     })
    ///     .execute()?;
    /// while let Some(_batch) = cursor.next_batch()? {
    ///     // ... project `_batch` into `rows.lock().unwrap()` ...
    /// }
    /// # let _ = rows; Ok(())
    /// # }
    /// ```
    pub fn on_failover_reset<F>(mut self, callback: F) -> Self
    where
        F: FnMut(&FailoverResetEvent) + Send + 'r,
    {
        self.on_failover_reset = Some(Box::new(callback));
        self
    }

    /// Install a callback fired at every phase of a mid-query failover
    /// lifecycle: `Disconnected` when the cursor's connection dies,
    /// `Retrying` before each reconnect dial attempt, `Reset` after a
    /// successful failover (immediately before
    /// [`Self::on_failover_reset`] runs), and `GaveUp` when the retry
    /// budget is exhausted.
    ///
    /// This callback is observational: installing it does **not** authorize
    /// replay after a batch has already reached the caller. Install
    /// [`Self::on_failover_reset`] as well when the caller can discard partial
    /// results safely. Without a reset callback, a post-delivery failure still
    /// returns [`ErrorCode::FailoverWouldDuplicate`].
    ///
    /// Calling this method twice on the same `ReaderQuery` **replaces**
    /// the previous closure — only the most recent callback is invoked.
    /// The callback must be [`Send`]: a query/cursor may be handed to
    /// another thread, and the callback then runs and is dropped on that
    /// destination thread. This bound is required even if the caller never
    /// migrates the handle.
    ///
    /// # Reentrancy
    ///
    /// The callback is invoked synchronously on the cursor's drive
    /// thread, while [`Cursor::next_batch`] (or `add_credit`) is
    /// mid-mutation of the underlying `Reader`. The same contract as
    /// [`Self::on_failover_reset`] applies:
    ///
    /// - **Must not** call back into the originating reader, query, or
    ///   cursor — including read-only stat getters.
    /// - **Must not** panic / `longjmp` / unwind across the boundary
    ///   (the FFI trampoline `catch_unwind` + `abort`s on escape).
    /// - **Must not** block indefinitely — every batch read, CREDIT
    ///   grant, and cancel waits until the callback returns.
    pub fn on_failover_progress<F>(mut self, callback: F) -> Self
    where
        F: FnMut(&FailoverProgressEvent) + Send + 'r,
    {
        self.on_failover_progress = Some(Box::new(callback));
        self
    }

    /// Append a typed bind parameter.
    pub fn bind(mut self, value: Bind) -> Self {
        self.builder = self.builder.bind(value);
        self
    }

    bind_method!(bind_null, kind: SimpleNullKind);
    bind_method!(bind_bool, v: bool);
    bind_method!(bind_i8, v: i8);
    bind_method!(bind_i16, v: i16);
    bind_method!(bind_i32, v: i32);
    bind_method!(bind_i64, v: i64);
    bind_method!(bind_f32, v: f32);
    bind_method!(bind_f64, v: f64);
    bind_method!(bind_timestamp_micros, v: i64);
    bind_method!(bind_timestamp_nanos, v: i64);
    bind_method!(bind_date_millis, v: i64);
    bind_method!(
        /// Bind a UUID as 16 bytes in canonical RFC-4122 big-endian order,
        /// which is what `uuid::Uuid::as_bytes()` returns.
        bind_uuid,
        v: [u8; 16]
    );
    bind_method!(
        /// Bind a LONG256 as 32 raw little-endian bytes: four 64-bit limbs,
        /// least-significant limb first.
        bind_long256,
        v: [u8; 32]
    );
    bind_method!(bind_char, v: u16);
    bind_method!(bind_ipv4, v: Ipv4Addr);

    pub fn bind_varchar<S: Into<String>>(mut self, v: S) -> Self {
        self.builder = self.builder.bind_varchar(v);
        self
    }

    pub fn bind_decimal64(mut self, value: i64, scale: i8) -> Self {
        self.builder = self.builder.bind_decimal64(value, scale);
        self
    }

    pub fn bind_decimal128(mut self, value: i128, scale: i8) -> Self {
        self.builder = self.builder.bind_decimal128(value, scale);
        self
    }

    pub fn bind_decimal256(mut self, bytes: [u8; 32], scale: i8) -> Self {
        self.builder = self.builder.bind_decimal256(bytes, scale);
        self
    }

    pub fn bind_geohash(mut self, value: u64, precision_bits: u8) -> Self {
        self.builder = self.builder.bind_geohash(value, precision_bits);
        self
    }

    pub fn bind_binary<B: Into<Vec<u8>>>(mut self, v: B) -> Self {
        self.builder = self.builder.bind_binary(v);
        self
    }

    pub fn bind_null_varchar(mut self) -> Self {
        self.builder = self.builder.bind_null_varchar();
        self
    }

    pub fn bind_null_binary(mut self) -> Self {
        self.builder = self.builder.bind_null_binary();
        self
    }

    pub fn bind_null_decimal64(mut self, scale: i8) -> Self {
        self.builder = self.builder.bind_null_decimal64(scale);
        self
    }

    pub fn bind_null_decimal128(mut self, scale: i8) -> Self {
        self.builder = self.builder.bind_null_decimal128(scale);
        self
    }

    pub fn bind_null_decimal256(mut self, scale: i8) -> Self {
        self.builder = self.builder.bind_null_decimal256(scale);
        self
    }

    pub fn bind_null_geohash(mut self, precision_bits: u8) -> Self {
        self.builder = self.builder.bind_null_geohash(precision_bits);
        self
    }

    /// Send the QUERY_REQUEST and return a streaming `Cursor`.
    ///
    /// If the Reader's last mid-query failover gave up and left it without a
    /// connection, this reconnects first, walking the configured endpoints
    /// once. A failed reconnect fails this call, with the reconnect's error
    /// code, and the next call tries again.
    pub fn execute(self) -> Result<Cursor<'r>> {
        if self.reader.cursor_active {
            return Err(fmt!(
                InvalidApiCall,
                "another cursor is already in flight on this connection (only one cursor at a time per Reader)"
            ));
        }
        // Before anything reads the connection's SERVER_INFO: a reconnect
        // may land on another endpoint, with other capabilities. In discovery
        // mode this also runs the lazy pre-query fork and `is_connected_valid()`
        // checks and lazily attaches the standalone watch on the 2nd query.
        self.reader.prepare_for_execute()?;
        let request_id = self.reader.alloc_request_id();
        // The schema rides the first RESULT_BATCH (batch_seq == 0) of each
        // query; clear any schema left from the prior query so a stray
        // continuation batch can't bind rows to a stale schema.
        self.reader.query_schema = None;
        // Cap-gate the query_flags trailer: only emit it when the server
        // advertised CAP_QUERY_FLAGS, so an older server sees the baseline
        // QUERY_REQUEST layout and the reset request silently degrades.
        let capabilities = self
            .reader
            .server_info()
            .map(|info| info.capabilities)
            .unwrap_or(0);
        let query_flags =
            derive_query_flags(capabilities, self.reset_symbol_dict, self.timeout_ms)?;
        let req = self
            .builder
            .request_id(request_id)
            .query_flags(query_flags)
            .timeout_ms(self.timeout_ms)
            .build()?;
        let credit_enabled = req.initial_credit() > 0;
        // Encode the QUERY_REQUEST once and stash the bytes on the
        // cursor. Mid-query failover replays the query by patching
        // the 8-byte `request_id` span in place and writing the same
        // buffer again — no builder clone, no bind clone, no
        // re-encode. The wire layout is:
        //   [0]   MsgKind::QueryRequest (1 byte)
        //   [1..9] request_id (i64 LE, 8 bytes)
        //   [9..]  varint sql_len, sql, varint initial_credit,
        //          varint binds_len, encoded binds...
        // Encoding can fail (e.g. an unsupported bind kind) — that
        // failure surfaces here and the cursor never starts.
        let mut encoded_request = Vec::with_capacity(64);
        req.encode(&mut encoded_request)?;
        // Layout invariant guard, runtime-checked in release too: the
        // failover-replay path patches `[REQUEST_ID_OFFSET..+8]` of
        // this buffer with a fresh request_id on every reconnect. If
        // `QueryRequest::encode` ever changes the prefix (adds a
        // length header, version byte, different MsgKind), patching
        // the wrong offset would silently corrupt every replayed
        // request — and the corruption surfaces as a `ProtocolError`
        // which is itself failover-eligible, so the cursor would
        // burn its retry budget bouncing through the cluster with
        // bad bytes. Fail loudly at execute() time instead.
        if encoded_request.len() < REQUEST_ID_OFFSET + 8
            || encoded_request[0] != MsgKind::QueryRequest.as_u8()
        {
            return Err(fmt!(
                ProtocolError,
                "QUERY_REQUEST encoding layout invariant violated (len={}, first={:?})",
                encoded_request.len(),
                encoded_request.first().copied(),
            ));
        }
        debug_assert_eq!(
            i64::from_le_bytes(
                encoded_request[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8]
                    .try_into()
                    .expect("length checked above"),
            ),
            request_id,
            "request_id at byte offset {} doesn't match the value just encoded",
            REQUEST_ID_OFFSET,
        );
        // Wrap the encoded request as Bytes once. `Bytes::from(Vec)` is
        // a zero-copy move; cloning a Bytes is a refcount bump so the
        // initial write and the stashed copy share one allocation.
        let encoded_request: Bytes = encoded_request.into();
        self.reader
            .transport_mut()?
            .write_message(encoded_request.clone())?;

        self.reader.cursor_active = true;
        let failover_budget = FailoverBudget::new(&self.reader.cfg);
        Ok(Cursor {
            reader: self.reader,
            request_id,
            last_batch: None,
            terminal: None,
            credit_enabled,
            cancelling: false,
            done: false,
            terminal_error: None,
            encoded_request,
            timeout_ms: self.timeout_ms,
            on_failover_reset: self.on_failover_reset,
            on_failover_progress: self.on_failover_progress,
            failover_budget,
            failover_resets: 0,
            decode_failover_rounds: 0,
            stale_plan_retries: 0,
            data_delivered: false,
            #[cfg(feature = "arrow-egress")]
            drifted_batch: None,
            #[cfg(feature = "arrow-egress")]
            sym_values: crate::egress::arrow::SymbolValuesCache::default(),
            #[cfg(feature = "arrow-egress")]
            sym_scratch: crate::egress::arrow::SymbolBuildScratch::default(),
            #[cfg(feature = "polars-egress")]
            symbol_registry: None,
            #[cfg(feature = "polars-egress")]
            symbol_delta_modes: Vec::new(),
        })
    }
}

/// The `query_flags` word for a query sent to a server advertising
/// `capabilities`.
fn derive_query_flags(capabilities: u32, reset_symbol_dict: bool, timeout_ms: u64) -> Result<u64> {
    let mut query_flags = 0u64;
    if reset_symbol_dict && has_query_flags(capabilities) {
        query_flags |= QUERY_FLAG_RESET_DICT;
    }
    if timeout_ms > 0 {
        // A timeout is a correctness request, not a hint, so it does
        // NOT degrade the way `reset_symbol_dict` does: silently
        // dropping it would leave the caller believing it had a long
        // budget while the server kills the query at `query.timeout`.
        // The field rides *inside* the query_flags trailer, so both
        // bits are required — a server advertising the timeout bit
        // without the flags bit could not parse the frame we would
        // send.
        require_query_timeout(capabilities, timeout_ms)?;
        query_flags |= QUERY_FLAG_TIMEOUT;
    }
    Ok(query_flags)
}

/// Fails with `UnsupportedServer` when `capabilities` cannot carry a
/// non-zero `timeout_ms`. Checked on every connection a query is sent to,
/// so a failover replay cannot land the timeout on a server that ignores it.
fn require_query_timeout(capabilities: u32, timeout_ms: u64) -> Result<()> {
    if timeout_ms > 0 && !(has_query_flags(capabilities) && has_query_timeout(capabilities)) {
        return Err(fmt!(
            UnsupportedServer,
            "server does not support per-query timeouts \
             (SERVER_INFO capabilities 0x{:08X}, need CAP_QUERY_TIMEOUT 0x{:08X} \
             and CAP_QUERY_FLAGS 0x{:08X}): the requested {} ms timeout cannot be \
             honoured. Raise the server's `query.timeout` instead, or clear the \
             per-query timeout.",
            capabilities,
            crate::egress::wire::capabilities::CAP_QUERY_TIMEOUT,
            crate::egress::wire::capabilities::CAP_QUERY_FLAGS,
            timeout_ms,
        ));
    }
    Ok(())
}

/// Patch the request_id span of a stashed `QUERY_REQUEST` payload in
/// place and return it as fresh `Bytes`.
///
/// Fast path: `Bytes::try_into_mut` recovers the underlying `BytesMut`
/// zero-copy when the buffer is uniquely owned (the previous
/// `write_message` clone has been dropped). Patching mutates 8 bytes in
/// place, then `BytesMut::freeze` returns to `Bytes` zero-copy. The
/// multi-MB bind payload is never copied across reconnects.
///
/// Slow path: tungstenite still holds a reference (e.g., a partial write
/// flushed only after this routine ran). `try_into_mut` returns the
/// original `Bytes` back via `Err`; we fall back to a one-time
/// allocate-and-copy via `Bytes::copy_from_slice`. Same cost as the
/// pre-fix code, but unreachable in the steady state where every
/// `write_message` returns with the WS frame fully flushed.
fn patch_request_id(buf: Bytes, new_rid: i64) -> Bytes {
    let mut buf = match buf.try_into_mut() {
        Ok(buf_mut) => buf_mut,
        Err(shared) => BytesMut::from(&shared[..]),
    };
    buf[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8].copy_from_slice(&new_rid.to_le_bytes());
    buf.freeze()
}

/// Bounded read timeout applied to the underlying TCP stream for the
/// duration of [`Cursor::cancel`]'s post-CANCEL drain.
///
/// Without this, a stuck-but-not-RST'd peer that stops sending bytes
/// after we deliver the CANCEL frame would block the drain
/// indefinitely. The drain consumes whatever batches the server
/// already had in flight plus the terminal QUERY_ERROR; under healthy
/// operation each frame arrives within milliseconds. 30 s is far past
/// any realistic batch transit and short enough that an unresponsive
/// peer surfaces a clear error rather than appearing to hang.
const CANCEL_DRAIN_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Dedicated per-Execute cap on failover rounds triggered by a *frame
/// decode* failure, as opposed to a raw transport (socket / TLS / WS)
/// read failure.
///
/// A decode failure is ambiguous: it can be transient wire corruption
/// (a truncated WS frame, a malformed varint emitted by a dying
/// endpoint) — which a single reconnect to a fresh connection cures —
/// or a *deterministic* protocol violation (unknown `MsgKind`,
/// mismatched lengths, a version-mismatched frame) that every replay
/// reproduces byte-for-byte. Both surface as `ProtocolError`, so they
/// are indistinguishable at the [`ErrorCode`] level.
///
/// Routing decode failures through the *full* per-Execute failover
/// budget lets a deterministically-corrupting server drive a
/// reconnect -> replay -> re-corrupt loop that drains every reconnect
/// round (`failover_max_attempts - 1`, up to 1023) — burning the
/// backoff schedule and emitting one warning per round — before the
/// identical decode error is finally surfaced. Capping decode-driven
/// replays at a small constant preserves recovery from a one-off
/// transient blip (one reconnect rules it out) while failing fast on
/// deterministic corruption. Raw read failures are unaffected and keep
/// the full budget.
const MAX_DECODE_FAILOVER_ROUNDS: u32 = 1;

/// Bound on transparent re-issues of a query the server rejected with the
/// transient stale-cached-plan `INTERNAL_ERROR` (see [`is_stale_plan_error`]).
///
/// Each retry is a same-connection resend that makes the server recompile
/// the query against the table's *current* metadata; a single retry clears
/// the realistic one-`ALTER`-in-flight race. The cap stops a table under
/// relentless concurrent schema churn from looping forever — once spent, the
/// stale-plan error surfaces like any other server error. Retries are
/// naturally paced by the server's recompile + round-trip latency, so the
/// loop never busy-spins and no client-side sleep is needed.
const MAX_STALE_PLAN_RETRIES: u32 = 15;

/// Classifies the origin of a mid-query stream failure routed through
/// [`Cursor::failover_after_stream_failure`]. Decode failures get a
/// small dedicated replay cap ([`MAX_DECODE_FAILOVER_ROUNDS`]); raw
/// transport read failures keep the full per-Execute budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFailureKind {
    /// A raw transport read failed (socket closed, TLS reset, truncated
    /// WS frame at the transport layer).
    Read,
    /// A complete frame was read but `decode_frame` rejected it.
    Decode,
}

impl StreamFailureKind {
    /// Human-readable context for the failover warning.
    fn context(self) -> &'static str {
        match self {
            StreamFailureKind::Read => "mid-query frame read",
            StreamFailureKind::Decode => "mid-query frame decode",
        }
    }
}

// ---------------------------------------------------------------------------
// Cursor + BatchView
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailoverBudgetStop {
    AttemptsExhausted,
    DeadlineExhausted,
}

/// Mutable per-Execute failover budget.
///
/// A cursor may fail over, replay, then fail again before the query
/// reaches its terminal frame. The public knobs are per Execute, not
/// per outage, so reconnect rounds, backoff growth, and the wall-clock
/// deadline all live here on the cursor rather than inside
/// `Reader::reconnect_with_failover`.
struct FailoverBudget {
    reconnect_rounds_remaining: u32,
    next_backoff_ms: u64,
    deadline: Option<std::time::Instant>,
}

impl FailoverBudget {
    fn new(cfg: &ReaderConfig) -> Self {
        let deadline = if cfg.failover_max_duration_ms == 0 {
            None
        } else {
            Some(std::time::Instant::now() + Duration::from_millis(cfg.failover_max_duration_ms))
        };
        Self {
            reconnect_rounds_remaining: cfg.failover_reconnect_rounds(),
            next_backoff_ms: cfg.failover_backoff_initial_ms,
            deadline,
        }
    }

    fn advance_backoff(&mut self, max_backoff_ms: u64) {
        if self.next_backoff_ms > 0 {
            self.next_backoff_ms = self.next_backoff_ms.saturating_mul(2).min(max_backoff_ms);
        }
    }

    fn before_reconnect_round(
        &mut self,
        cfg: &ReaderConfig,
        rng: &mut FailoverRng,
    ) -> std::result::Result<(), FailoverBudgetStop> {
        if self.reconnect_rounds_remaining == 0 {
            return Err(FailoverBudgetStop::AttemptsExhausted);
        }

        // Failover.md §11.9 + §3.1: the first reconnect sleeps the
        // configured initial backoff, then subsequent rounds grow the
        // base exponentially up to the configured max. A zero initial
        // backoff is the documented "no sleeps" sentinel.
        let jittered_ms = rng.full_jitter_ms(self.next_backoff_ms);
        let sleep_dur = match self.deadline {
            Some(dl) => match dl.checked_duration_since(std::time::Instant::now()) {
                Some(remaining) if !remaining.is_zero() => {
                    std::cmp::min(Duration::from_millis(jittered_ms), remaining)
                }
                _ => return Err(FailoverBudgetStop::DeadlineExhausted),
            },
            None => Duration::from_millis(jittered_ms),
        };
        std::thread::sleep(sleep_dur);
        self.advance_backoff(cfg.failover_backoff_max_ms);
        self.reconnect_rounds_remaining = self.reconnect_rounds_remaining.saturating_sub(1);
        Ok(())
    }
}

/// Reason the stream ended. Surfaced via [`Cursor::terminal`] once
/// `next_batch` returns `None`.
///
/// `#[non_exhaustive]` because future protocol revisions may add
/// terminal kinds (e.g. server-side timeouts).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Terminal {
    /// `RESULT_END` (`0x12`).
    End { final_seq: u64, total_rows: u64 },
    /// `EXEC_DONE` (`0x16`) — non-SELECT acknowledgement.
    ///
    /// `rows_affected` is the row count of an `INSERT` / `UPDATE`. The
    /// server reports no count for statements it executes at parse time
    /// (`TRUNCATE`, `RENAME TABLE`, `SET`, ...): it sends `-1`, which the
    /// unsigned varint carries as [`ROWS_AFFECTED_UNKNOWN`]. `op_type` is
    /// the server's operation-type byte, carried through opaquely.
    ExecDone { op_type: u8, rows_affected: u64 },
}

/// The `rows_affected` value of a [`Terminal::ExecDone`] whose statement
/// reports no row count (`u64::MAX`, the server's `-1` as an unsigned
/// varint). Compare against it rather than against the literal.
pub const ROWS_AFFECTED_UNKNOWN: u64 = u64::MAX;

/// Streaming cursor over `RESULT_BATCH` frames.
///
/// `next_batch` advances the stream by one batch, returning `None` once a
/// terminal frame arrives (which is then accessible via [`Cursor::terminal`]).
/// `cancel` sends a `CANCEL` frame and drains until the server's terminal.
///
/// `Cursor` is [`Send`], but not safe for concurrent access. It may be moved
/// to another thread after an explicit happens-before hand-off. Failover
/// callbacks run on whichever thread drives the cursor.
#[must_use = "Cursor must be drained via next_batch() or cancelled via cancel(); \
              dropping mid-stream sends a best-effort CANCEL and closes the WebSocket, \
              tearing down the connection for the next query on this Reader"]
pub struct Cursor<'r> {
    reader: &'r mut Reader,
    request_id: i64,
    last_batch: Option<DecodedBatch>,
    terminal: Option<Terminal>,
    /// Pre-encoded `QUERY_REQUEST` payload from `execute()`, stashed
    /// so the cursor can resend the same query on a fresh connection
    /// after mid-query failover. The 8-byte `request_id` lives at
    /// `[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8]`; replay recovers
    /// `BytesMut` via [`Bytes::try_into_mut`], overwrites that span
    /// with a freshly-allocated id, and re-freezes — so the multi-MB
    /// `Bind::Binary` / `Bind::Varchar` payload is never copied
    /// across reconnects, only the 8-byte request_id span is mutated
    /// in place.
    encoded_request: Bytes,
    /// Per-query timeout baked into `encoded_request`; `0` = none.
    timeout_ms: u64,
    /// User callback fired right before replayed batches arrive on a
    /// new connection. See [`ReaderQuery::on_failover_reset`].
    on_failover_reset: Option<FailoverResetCallback<'r>>,
    /// User callback fired at every phase of a mid-query failover
    /// lifecycle. See [`ReaderQuery::on_failover_progress`].
    on_failover_progress: Option<FailoverProgressCallback<'r>>,
    /// Shared per-Execute budget for mid-query failover. This spans
    /// every reconnect in the cursor's life; it must not reset after a
    /// successful replay.
    failover_budget: FailoverBudget,
    /// Number of successful failover resets observed by this cursor
    /// since `execute()`. Useful for tests and for asserting the
    /// query did not silently restart under the user's feet.
    failover_resets: u32,
    /// Count of failover rounds this cursor has triggered specifically
    /// from a *frame decode* failure (as opposed to a raw transport
    /// read failure). Capped at [`MAX_DECODE_FAILOVER_ROUNDS`] so a
    /// deterministically-corrupting server can't drive a
    /// reconnect/replay loop that drains the whole per-Execute budget;
    /// once the cap is hit the decode error is surfaced terminally.
    decode_failover_rounds: u32,
    /// Count of transparent same-connection query re-issues this cursor has
    /// performed in response to the server's transient stale-cached-plan
    /// `INTERNAL_ERROR` (see [`Cursor::next_batch`] and
    /// [`is_stale_plan_error`]). Capped at [`MAX_STALE_PLAN_RETRIES`]; stays
    /// `0` on the happy path. Distinct from `failover_resets` — no reconnect
    /// is involved, the recompile happens on the existing healthy connection.
    stale_plan_retries: u32,
    /// Sticky: set the first time a `RESULT_BATCH` is yielded to the
    /// caller and never reset. Drives the safety check in
    /// [`Cursor::next_batch`] that refuses mid-query failover when no
    /// [`ReaderQuery::on_failover_reset`] callback is installed —
    /// silently replaying after the caller already received rows
    /// would deliver duplicates the caller has no way to detect.
    /// Distinct from `last_batch.is_some()`, which is cleared at the
    /// start of every replay; this flag must NOT reset, because the
    /// hazard is "the caller saw data at some point during this
    /// query," not "on the current connection."
    data_delivered: bool,
    /// `true` when the QUERY_REQUEST set `initial_credit > 0`. The
    /// cursor then auto-emits a CREDIT (`0x15`) frame after each
    /// RESULT_BATCH consumed, replenishing the server's per-request
    /// budget by exactly the wire size of the batch we just received
    /// (12-byte header + payload).
    credit_enabled: bool,
    /// Set once `cancel()` has written its CANCEL frame and entered the
    /// drain loop. Suppresses auto-credit replenishment for the rest of
    /// the cursor's life so the server's budget is allowed to drain to
    /// zero — this is the backpressure that hastens the post-cancel
    /// terminal. Without this, every drained batch would top the budget
    /// back up and the server could keep streaming at full rate until
    /// it finally observed the CANCEL on its input socket.
    cancelling: bool,
    /// Set once any terminal frame has been observed for this cursor:
    /// `RESULT_END`, `EXEC_DONE`, or `QUERY_ERROR` (including the
    /// `STATUS_CANCELLED` reply to `cancel()`). Also set on the
    /// failover-give-up path and on every other error-terminal in
    /// `next_batch`. Drives the early return in `next_batch()` so a
    /// follow-up call doesn't try to read another frame off a server
    /// that has already finished with this `request_id`. `terminal`
    /// (the public lifecycle accessor) only stores the success
    /// terminals; error terminals are stashed in `terminal_error`
    /// instead and re-raised from any subsequent `next_batch` /
    /// `add_credit` call so a transient-retry caller can't mistake
    /// an errored cursor for a clean RESULT_END.
    done: bool,
    /// `Some(err)` iff the cursor terminated with an error (failover
    /// give-up, server `QUERY_ERROR`, decode failure, stale-rid, etc).
    /// Clone-replayed by every public method that would otherwise
    /// short-circuit on `self.done` — without this, the first call
    /// surfaces the error and every subsequent call returns
    /// `Ok(None)`, looking indistinguishable from a clean RESULT_END
    /// to a caller with a retry-on-transient-error loop.
    ///
    /// Captured at most once (the first error wins) so a follow-up
    /// failure during teardown can't overwrite the originating cause.
    terminal_error: Option<Error>,
    /// A batch decoded but not handed out because its Arrow schema drifted
    /// from the pinned one, parked for replay on the next `next_arrow_batch*`
    /// call so the rows are recoverable rather than dropped.
    #[cfg(feature = "arrow-egress")]
    drifted_batch: Option<DecodedBatch>,
    /// Connection-dict SYMBOL values array, interned once per cursor and reused
    /// across batches until the dict grows (see [`SymbolValuesCache`]).
    #[cfg(feature = "arrow-egress")]
    sym_values: crate::egress::arrow::SymbolValuesCache,
    #[cfg(feature = "arrow-egress")]
    sym_scratch: crate::egress::arrow::SymbolBuildScratch,
    /// Per-cursor SYMBOL → polars `Categories`, interned once and grown
    /// incrementally across batches (see [`SymbolRegistry`]).
    #[cfg(feature = "polars-egress")]
    symbol_registry: Option<crate::egress::arrow::polars::SymbolRegistry>,
    /// `[i]` = column `i` is a delta-mode SYMBOL, captured per batch from the
    /// `DecodedBatch` before it is assembled.
    #[cfg(feature = "polars-egress")]
    symbol_delta_modes: Vec<bool>,
}

/// Borrow-free outcome of `next_batch_inner`. The wrapper in
/// `next_batch` matches on this and constructs the public `BatchView`
/// (which holds borrows into `self`) only in the `HaveBatch` arm —
/// keeping the inner result borrow-free is what lets the `Err` arm
/// mutate `self.terminal_error` to stash the cursor-killing error
/// for replay on subsequent calls.
enum NextOutcome {
    HaveBatch,
    Done,
}

impl<'r> Cursor<'r> {
    pub fn request_id(&self) -> i64 {
        self.request_id
    }

    /// `Some` after a `RESULT_END` or `EXEC_DONE` has been observed.
    pub fn terminal(&self) -> Option<&Terminal> {
        self.terminal.as_ref()
    }

    /// Whether dropping this cursor leaves its reader connection reusable:
    /// the stream reached a terminal frame (or was cancelled to one), no
    /// query is still active on the connection, and the transport is up.
    ///
    /// `done` alone is not enough. A cursor ended mid-stream by a
    /// client-side error (an Arrow conversion failure, say) is `done` but
    /// still has the query's frames in flight; [`Drop`] sends `CANCEL` and
    /// tears the transport down for it, so it must report `false` here
    /// rather than let a pool recycle a connection that is about to die.
    pub fn connection_reusable(&self) -> bool {
        self.done && !self.reader.cursor_active && !self.reader.transport_torn_down()
    }

    /// Pass-through to [`Reader::credit_granted_total`]. Exists so
    /// callers holding the cursor's mutable borrow on the reader can
    /// still observe the connection-level CREDIT-bytes counter.
    pub fn credit_granted_total(&self) -> u64 {
        self.reader
            .stats
            .credit_granted_total
            .load(Ordering::Relaxed)
    }

    /// Advance the cursor by one batch. Returns `Ok(None)` when the stream
    /// has terminated (success). `QUERY_ERROR` becomes `Err`.
    ///
    /// On a transport-level failure (socket close, TLS error, WS
    /// framing error), the cursor will reconnect to the next address
    /// in the configured list (with exponential backoff and a bounded
    /// retry budget — see `failover_*` config keys), replay the
    /// `QUERY_REQUEST` with a fresh `request_id`, and resume from
    /// `batch_seq=0` on the new connection. The user-side handler is
    /// notified before any replayed batches arrive via the
    /// [`ReaderQuery::on_failover_reset`] callback. If failover is
    /// disabled (`failover=off`) or the retry budget is exhausted,
    /// the failure is surfaced as the underlying error.
    ///
    /// **Silent-duplicate guard.** If a batch has already been
    /// yielded to the caller and no `on_failover_reset` callback was
    /// installed, the cursor refuses to fail over and returns
    /// [`crate::ErrorCode::FailoverWouldDuplicate`]
    /// instead. Replay would otherwise re-deliver rows the caller
    /// already consumed — with no signal — because the server
    /// restarts streaming from `batch_seq=0` on the new connection.
    /// Install the callback (and discard partial state on each
    /// invocation) to opt in to seeing replays; otherwise re-execute
    /// the query from scratch when this error fires. Failover that
    /// happens before the first batch is yielded — including initial
    /// connect failover — is unaffected and remains transparent.
    ///
    /// Failover-eligible decode errors (malformed payload, bad varint,
    /// zstd corruption) use the same reconnect-and-replay path as
    /// transport failures. Replaying after rows were already yielded is
    /// still blocked unless the caller installed a replay-aware callback,
    /// since the server restarts streaming from `batch_seq=0`.
    ///
    /// **Blocking time during failover.** When failover is engaged,
    /// this method blocks the calling thread for the duration of the
    /// reconnect cycle: each attempt sleeps the configured backoff
    /// (capped by `failover_backoff_max_ms`), then dials, handshakes,
    /// and reads `SERVER_INFO` against the next endpoint. The
    /// worst-case wall-clock blocking time is approximately
    /// `2 × (failover_max_attempts - 1) × failover_backoff_max_ms`
    /// plus per-attempt connect+handshake overhead — with the
    /// parse-time caps that's up to ~2 hours. There is no per-call timeout or
    /// AtomicBool cancel hook; use `on_failover_progress` for observability.
    /// If you need bounded latency, set `failover_max_attempts` and
    /// `failover_backoff_max_ms` to values appropriate for your SLA, or set
    /// `failover=off` and handle reconnect at the application layer.
    pub fn next_batch(&mut self) -> Result<Option<BatchView<'_>>> {
        // Replay-on-terminal guard. If the cursor previously terminated
        // with an error, surface that error on every subsequent call
        // rather than collapsing to `Ok(None)` (which is the clean-EOF
        // signal — a retry-on-transient-error caller would silently
        // treat an incomplete result set as complete).
        if self.done {
            return match self.terminal_error.as_ref() {
                Some(e) => Err(e.clone()),
                None => Ok(None),
            };
        }
        // Inner returns a borrow-free discriminant so the borrow
        // checker can split the lifetime — the Err arm needs to
        // mutate `self.terminal_error`, which it can't if the
        // inner result still holds a reference into `self`.
        // Capture is conditioned on `self.done` (set by every
        // error-terminal path, either directly or via
        // `terminate_with_close`) and on `terminal_error.is_none()`
        // so the FIRST cause wins — a follow-up teardown failure
        // can't overwrite the originating error.
        match self.next_batch_inner() {
            Ok(NextOutcome::HaveBatch) => {
                // `next_batch_inner` populates `last_batch` (via `.insert`)
                // and verifies `query_schema` is `Some` before returning
                // `HaveBatch`, so both are present here. Re-check with the
                // inner's *soft* pattern rather than `.expect()`: a panic
                // would abort the whole process across the FFI boundary
                // (`panic=abort`), so a future refactor that breaks the
                // invariant must surface a terminal `ProtocolError`, not
                // kill the host.
                if self.last_batch.is_none() || self.reader.query_schema.is_none() {
                    let err = fmt!(
                        ProtocolError,
                        "internal invariant: next_batch produced a batch without a decoded view or schema"
                    );
                    self.terminate_with_close();
                    if self.done && self.terminal_error.is_none() {
                        self.terminal_error = Some(err.clone());
                    }
                    return Err(err);
                }
                Ok(Some(BatchView {
                    decoded: self.last_batch.as_ref().unwrap(),
                    dict: &self.reader.dict,
                    schema: self.reader.query_schema.as_ref().unwrap(),
                }))
            }
            Ok(NextOutcome::Done) => Ok(None),
            Err(e) => {
                if self.done && self.terminal_error.is_none() {
                    self.terminal_error = Some(e.clone());
                }
                Err(e)
            }
        }
    }

    /// Wrap this cursor as an Arrow [`RecordBatchReader`]. Blocks until
    /// the first `RESULT_BATCH` is decoded, then snapshots its schema.
    /// Mid-stream schema drift poisons the adapter; re-wrap to resume.
    /// Returns [`ErrorCode::NoSchema`] if the stream terminates before
    /// any batch is produced.
    ///
    /// [`RecordBatchReader`]: arrow::array::RecordBatchReader
    /// [`ErrorCode::NoSchema`]: crate::ErrorCode::NoSchema
    #[cfg(feature = "arrow-egress")]
    pub fn as_arrow_reader<'c>(
        &'c mut self,
    ) -> Result<crate::egress::arrow::CursorRecordBatchReader<'r, 'c>> {
        crate::egress::arrow::CursorRecordBatchReader::new(self)
    }

    /// Eagerly drain every batch and return them together with the
    /// pinned Arrow schema. Symmetric with
    /// [`Cursor::fetch_all_polars`](crate::egress::Cursor::fetch_all_polars).
    /// Errors as [`ErrorCode::NoSchema`] if the stream ends without
    /// producing a batch; surfaces drift as
    /// [`ErrorCode::SchemaDrift`].
    ///
    /// [`ErrorCode::NoSchema`]: crate::ErrorCode::NoSchema
    /// [`ErrorCode::SchemaDrift`]: crate::ErrorCode::SchemaDrift
    #[cfg(feature = "arrow-egress")]
    pub fn fetch_all_arrow(
        &mut self,
    ) -> Result<(arrow::datatypes::SchemaRef, Vec<arrow::array::RecordBatch>)> {
        // Materialise-whole: nothing leaves the library until the full
        // result is built, so a mid-query failover can re-read it
        // transparently. Opt into replay and discard the partial
        // accumulation when the cursor reports a reset.
        self.enable_internal_replay();
        let mut reader = self.as_arrow_reader()?;
        let mut resets_seen = reader.failover_resets();
        let mut batches: Vec<arrow::array::RecordBatch> = Vec::new();
        loop {
            // Manual drive (not `for`/`by_ref`) so the reset counter can be
            // polled between batches without holding an iterator borrow.
            let Some(item) = reader.next() else { break };
            let rb = item.map_err(|e| {
                crate::egress::arrow::try_downcast_questdb(&e)
                    .cloned()
                    .unwrap_or_else(|| fmt!(ArrowExport, "{}", e))
            })?;
            let resets_now = reader.failover_resets();
            if resets_now != resets_seen {
                resets_seen = resets_now;
                batches.clear();
            }
            batches.push(rb);
        }
        Ok((reader.schema(), batches))
    }

    /// Drift-checked iterator over Polars [`DataFrame`](polars::frame::DataFrame)s,
    /// one per QWP batch. Snapshots the first batch's Arrow schema
    /// and yields `Err(SchemaDrift)` then terminates if a
    /// later batch diverges. Returns `Err(NoSchema)` if the stream
    /// ends before any batch is produced.
    ///
    /// Use this in preference to a `while let Some(df) = cursor.next_polars()?`
    /// loop when you care about schema consistency mid-stream.
    #[cfg(feature = "polars-egress")]
    pub fn iter_polars<'c>(&'c mut self) -> Result<crate::egress::arrow::CursorPolarsIter<'r, 'c>> {
        crate::egress::arrow::CursorPolarsIter::new(self)
    }

    /// Next batch as an Arrow [`RecordBatch`](arrow::array::RecordBatch).
    /// `Ok(None)` on stream end; replays terminal errors like
    /// [`Cursor::next_batch`]. No drift check — use
    /// [`Cursor::as_arrow_reader`] for that.
    #[cfg(feature = "arrow-egress")]
    pub fn next_arrow_batch(&mut self) -> Result<Option<arrow::array::RecordBatch>> {
        self.next_arrow_batch_inner(None, false)
    }

    #[cfg(feature = "arrow-egress")]
    #[doc(hidden)]
    pub fn next_arrow_batch_inner(
        &mut self,
        expected_schema: Option<&arrow::datatypes::SchemaRef>,
        compact: bool,
    ) -> Result<Option<arrow::array::RecordBatch>> {
        use crate::egress::arrow::{batch_arrow_schema, batch_to_record_batch_with, schemas_equal};
        use std::sync::Arc;

        if self.done {
            return match self.terminal_error.as_ref() {
                Some(e) => Err(e.clone()),
                None => Ok(None),
            };
        }
        // Replay a batch that drifted on a previous call before reading a new
        // frame; its transport side effects already ran, so skip
        // `next_batch_inner`.
        let decoded = if let Some(stashed) = self.drifted_batch.take() {
            stashed
        } else {
            let outcome = match self.next_batch_inner() {
                Ok(o) => o,
                Err(e) => {
                    if self.done && self.terminal_error.is_none() {
                        self.terminal_error = Some(e.clone());
                    }
                    return Err(e);
                }
            };
            match outcome {
                NextOutcome::Done => return Ok(None),
                // `next_batch_inner` populates `last_batch` before returning
                // `HaveBatch`; re-check softly rather than `.expect()`, since a
                // panic would abort the whole process across the FFI boundary
                // (`panic=abort`) if a future refactor broke the invariant.
                NextOutcome::HaveBatch => match self.last_batch.take() {
                    Some(b) => b,
                    None => {
                        let e = fmt!(
                            ProtocolError,
                            "internal invariant: next_batch produced a batch without a decoded view"
                        );
                        self.stash_arrow_terminal_error(&e);
                        return Err(e);
                    }
                },
            }
        };
        let egress_schema = match self.reader.query_schema.as_ref() {
            Some(s) => s.clone(),
            None => {
                let e = fmt!(
                    ProtocolError,
                    "internal invariant: next_batch produced a batch without a decoded schema"
                );
                self.stash_arrow_terminal_error(&e);
                return Err(e);
            }
        };
        let arrow_schema = match batch_arrow_schema(&egress_schema, &decoded) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.stash_arrow_terminal_error(&e);
                return Err(e);
            }
        };
        if let Some(expected) = expected_schema
            && !schemas_equal(expected.as_ref(), arrow_schema.as_ref())
        {
            let e = fmt!(
                SchemaDrift,
                "mid-stream Arrow schema drift: expected schema differs from batch_seq={}",
                decoded.batch_seq
            );
            // Keep the batch so its rows stay retrievable via
            // `Cursor::next_arrow_batch` rather than dropped.
            self.drifted_batch = Some(decoded);
            return Err(e);
        }
        #[cfg(feature = "polars-egress")]
        {
            self.symbol_delta_modes.clear();
            self.symbol_delta_modes
                .extend(decoded.columns.iter().map(|c| {
                    matches!(
                        c,
                        crate::egress::decoder::DecodedColumn::Symbol {
                            local_dict: None,
                            ..
                        }
                    )
                }));
        }
        match batch_to_record_batch_with(
            arrow_schema,
            &egress_schema,
            decoded,
            &self.reader.dict,
            &mut self.sym_values,
            if compact {
                Some(&mut self.sym_scratch)
            } else {
                None
            },
        ) {
            Ok(rb) => Ok(Some(rb)),
            Err(e) => {
                self.stash_arrow_terminal_error(&e);
                Err(e)
            }
        }
    }

    #[cfg(feature = "polars-egress")]
    pub(crate) fn symbol_registry_synced(
        &mut self,
    ) -> Result<&crate::egress::arrow::polars::SymbolRegistry> {
        let reg = self
            .symbol_registry
            .get_or_insert_with(crate::egress::arrow::polars::SymbolRegistry::new);
        reg.sync(&self.reader.dict)?;
        Ok(reg)
    }

    #[cfg(feature = "polars-egress")]
    pub(crate) fn symbol_delta_modes(&self) -> &[bool] {
        &self.symbol_delta_modes
    }

    // Replay-contract stash for fatal errors that bypass `next_batch_inner`
    // (missing/invalid Arrow schema, `batch_to_record_batch`): marks the
    // cursor terminal so the error replays on every later call instead of
    // silently advancing. Schema drift is NOT terminal — it leaves the cursor
    // live and parks the drifted batch in `drifted_batch` so the caller can
    // re-snapshot and retrieve those rows on the next call (see
    // `next_arrow_batch_inner`).
    #[cfg(feature = "arrow-egress")]
    fn stash_arrow_terminal_error(&mut self, err: &Error) {
        self.done = true;
        if self.terminal_error.is_none() {
            self.terminal_error = Some(err.clone());
        }
    }

    fn next_batch_inner(&mut self) -> Result<NextOutcome> {
        loop {
            // Transport read: a failure here (socket closed, TLS
            // reset, truncated WS frame) is what failover is for.
            let (header, payload) = match self.read_frame_raw() {
                Ok(hp) => hp,
                Err(e) => {
                    self.failover_after_stream_failure(e, StreamFailureKind::Read)?;
                    continue;
                }
            };
            // Capture wire size BEFORE the decode consumes the header.
            let wire_bytes = HEADER_LEN as u64 + header.payload_length as u64;
            // Decode failures can be the symptom of a dying endpoint that
            // managed to emit one complete-but-corrupt WS frame. Route
            // failover-eligible errors through the same replay machinery as
            // raw read failures; deterministic codes such as
            // UnsupportedServer remain terminal via `is_failover_eligible`.
            // Unlike a raw read failure, a decode failure gets only a small
            // dedicated replay cap (`MAX_DECODE_FAILOVER_ROUNDS`) so a
            // deterministically-corrupting server can't drive a
            // reconnect/replay loop that drains the whole per-Execute budget
            // — see `failover_after_stream_failure`.
            let t1 = std::time::Instant::now();
            let decode_result = decode_frame(
                header,
                &payload,
                &mut self.reader.dict,
                &mut self.reader.query_schema,
                &mut self.reader.zstd_scratch,
            );
            // Account for decode time on both arms — the error path is
            // rare and terminal, but skipping the sample makes the
            // metric subtly biased toward "successful decodes are slow."
            self.reader.stats.decode_ns.fetch_add(
                u64::try_from(t1.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            let event = match decode_result {
                Ok(ev) => ev,
                Err(e) => {
                    self.failover_after_stream_failure(e, StreamFailureKind::Decode)?;
                    continue;
                }
            };
            match event {
                ServerEvent::Batch(b) => {
                    if b.request_id != self.request_id {
                        let err = fmt!(
                            ProtocolError,
                            "RESULT_BATCH request_id {} != cursor {}",
                            b.request_id,
                            self.request_id
                        );
                        // Stale-rid frames mean the server is still
                        // streaming for an old request — keep reading
                        // would only deepen the corruption.
                        self.terminate_with_close();
                        return Err(err);
                    }
                    // Replenish the server's per-request byte budget for
                    // the bytes we just took off the wire. The wire bytes
                    // are no longer pinned in our buffer; sending CREDIT
                    // here matches the server's "release on drain" policy.
                    //
                    // Suppress replenishment once `cancel()` has started
                    // draining: topping the server's budget back up while
                    // we're throwing the bytes away defeats the very
                    // backpressure that should be hastening cancellation.
                    if self.credit_enabled
                        && !self.cancelling
                        && let Err(e) = self.send_credit_frame(wire_bytes)
                    {
                        // A failed credit write means the transport
                        // just died. Surface it as a hard cursor
                        // failure rather than leaving the cursor
                        // "active" (which would let the next
                        // `next_batch` call silently failover and
                        // mask the credit-write error from the user).
                        self.terminate_with_close();
                        return Err(e);
                    }
                    // decode_result_batch guarantees `query_schema` is
                    // populated on Ok (batch_seq == 0 sets it; > 0 errors
                    // when it's absent). Defensive check rather than an
                    // `.expect()` so an internal-invariant violation can't
                    // abort the process across the FFI boundary.
                    if self.reader.query_schema.is_none() {
                        let err = fmt!(ProtocolError, "RESULT_BATCH decoded without a schema");
                        self.terminate_with_close();
                        return Err(err);
                    }
                    let last = self.last_batch.insert(b);
                    // Latch sticky `data_delivered` BEFORE yielding the
                    // batch view — a subsequent failover-eligible read
                    // error must see the latch already set, since by
                    // that point the caller has consumed at least one
                    // row from this query.
                    self.data_delivered = true;
                    // BatchView construction is hoisted to `next_batch`
                    // (the wrapper) so the inner returns a borrow-free
                    // discriminant; the wrapper re-acquires the borrows
                    // on `last_batch`, `dict`, and `query_schema` itself.
                    // `last` is still in scope here only for the side
                    // effects (insert + data_delivered).
                    let _ = last;
                    return Ok(NextOutcome::HaveBatch);
                }
                ServerEvent::End {
                    request_id,
                    final_seq,
                    total_rows,
                } => {
                    if let Err(e) = self.check_rid(request_id, "RESULT_END") {
                        self.terminate_with_close();
                        return Err(e);
                    }
                    self.terminal = Some(Terminal::End {
                        final_seq,
                        total_rows,
                    });
                    self.reader.cursor_active = false;
                    self.done = true;
                    return Ok(NextOutcome::Done);
                }
                ServerEvent::ExecDone {
                    request_id,
                    op_type,
                    rows_affected,
                } => {
                    if let Err(e) = self.check_rid(request_id, "EXEC_DONE") {
                        self.terminate_with_close();
                        return Err(e);
                    }
                    self.terminal = Some(Terminal::ExecDone {
                        op_type,
                        rows_affected,
                    });
                    self.reader.cursor_active = false;
                    self.done = true;
                    return Ok(NextOutcome::Done);
                }
                ServerEvent::Error {
                    request_id,
                    status,
                    message,
                } => {
                    if let Err(e) = self.check_rid(request_id, "QUERY_ERROR") {
                        self.terminate_with_close();
                        return Err(e);
                    }
                    // Transparent recovery from the transient stale-cached-plan
                    // fault. An async `ALTER COLUMN TYPE` bumps the table's
                    // metadata version between this query's server-side
                    // compilation and its execution, so the server rejects its
                    // own cached plan with `INTERNAL_ERROR`. The recompile on
                    // the very next execution succeeds — this is exactly how
                    // QuestDB's PGWire / REST endpoints self-heal, and that
                    // friction must never leak to the caller (it is not
                    // something a user can act on, so surfacing it is pure
                    // noise).
                    //
                    // Replaying is safe only before any row was handed to the
                    // caller (`!data_delivered`): the fault is a compile-time
                    // error that fires before `batch_seq == 0`, so in practice
                    // the guard always holds — but it is load-bearing, because
                    // replaying after delivery would re-stream rows the caller
                    // already consumed. The connection is healthy (the
                    // `QUERY_ERROR` is terminal only for *this* request_id), so
                    // unlike failover we re-issue on the same connection with a
                    // fresh request_id instead of reconnecting. `cancelling`
                    // suppresses the retry so a concurrent `cancel()` wins.
                    if !self.cancelling
                        && !self.data_delivered
                        && self.stale_plan_retries < MAX_STALE_PLAN_RETRIES
                        && is_stale_plan_error(status, &message)
                    {
                        self.stale_plan_retries = self.stale_plan_retries.saturating_add(1);
                        match self.replay_query_same_connection() {
                            Ok(()) => continue,
                            Err(e) => {
                                self.terminate_with_close();
                                return Err(e);
                            }
                        }
                    }
                    self.reader.cursor_active = false;
                    self.done = true;
                    return Err(map_server_status(status, message));
                }
                ServerEvent::CacheReset { .. } => {
                    // `decode_frame` already cleared the connection dict.
                    self.reset_symbol_caches();
                    continue;
                }
                ServerEvent::ServerInfo(_) => {
                    // State already mutated by decode_frame; keep reading.
                    continue;
                }
            }
        }
    }

    /// Number of successful failover reconnects this cursor has
    /// observed since `execute()`. Useful for tests asserting the
    /// query did or did not silently restart.
    pub fn failover_resets(&self) -> u32 {
        self.failover_resets
    }

    /// Number of times this cursor transparently re-issued its query on the
    /// current connection after the server reported the transient
    /// stale-cached-plan `INTERNAL_ERROR` (see [`Cursor::next_batch`]).
    /// Stays `0` on the happy path; exposed for tests and diagnostics that
    /// want to confirm the self-heal fired (and how often) without the
    /// caller ever seeing the underlying error.
    pub fn stale_plan_retries(&self) -> u32 {
        self.stale_plan_retries
    }

    /// Opt this cursor into transparent mid-query replay from the
    /// materialise-whole adapters (`fetch_all_polars`, `fetch_all_arrow`).
    /// Those adapters hold the entire result internally and discard their
    /// accumulator on a reset (tracked via [`Cursor::failover_resets`]), so
    /// replay-from-`batch_seq 0` re-reads the whole result exactly once —
    /// nothing has left the library. Installing a no-op reset callback is
    /// what clears the silent-duplicate guard in `next_batch_inner` (see
    /// [`would_silently_duplicate`]); the streaming entry points
    /// (`iter_polars`, `next_polars`, `next_arrow_batch`) deliberately do
    /// **not** call this, so a batch already yielded to the caller still
    /// surfaces [`ErrorCode::FailoverWouldDuplicate`].
    ///
    /// Leaves a user-installed callback in place: if the caller already
    /// opted into replays, that contract wins.
    #[cfg(feature = "arrow-egress")]
    pub(crate) fn enable_internal_replay(&mut self) {
        if self.on_failover_reset.is_none() {
            self.on_failover_reset = Some(Box::new(|_: &FailoverResetEvent| {}));
        }
    }

    /// The endpoint the cursor's underlying connection is currently
    /// bound to. While the cursor is live the `Reader` is mutably
    /// borrowed, so [`Reader::current_addr`] is unreachable from
    /// user code — this is the in-cursor accessor for "which
    /// endpoint did the last batch come from?". After mid-query
    /// failover, this reflects the new endpoint (matching the
    /// `new_addr` from the most recent
    /// [`crate::egress::FailoverResetEvent`]).
    pub fn current_addr(&self) -> &Endpoint {
        self.reader.current_addr()
    }

    /// Negotiated QWP version of the cursor's underlying connection. The
    /// in-cursor accessor for [`Reader::server_version`], unreachable from
    /// user code while the cursor holds the `Reader`'s mutable borrow.
    /// Reflects the renegotiated version after mid-query failover.
    pub fn server_version(&self) -> Result<u8> {
        self.reader.server_version()
    }

    /// `SERVER_INFO` of the cursor's currently connected endpoint;
    /// `None` only while a reconnect is in flight (the single QWP
    /// version always supplies it). The in-cursor accessor for
    /// [`Reader::server_info`], unreachable from user code while the
    /// cursor holds the `Reader`'s mutable borrow. Reflects the new
    /// endpoint after mid-query failover.
    pub fn server_info(&self) -> Option<&ServerInfo> {
        self.reader.server_info()
    }

    /// Read one raw frame (header + payload) off the transport, with
    /// no decode. Errors here are transport-level (socket closed,
    /// truncated WS frame, TLS reset, etc.). Decoding is deliberately
    /// NOT done here — the caller decides whether decode failures are
    /// failover-eligible too.
    fn read_frame_raw(
        &mut self,
    ) -> Result<(crate::egress::wire::header::FrameHeader, bytes::Bytes)> {
        let t0 = std::time::Instant::now();
        let (header, payload) = self.reader.transport_mut()?.read_frame()?;
        self.reader.stats.read_ns.fetch_add(
            u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let wire_bytes = HEADER_LEN as u64 + header.payload_length as u64;
        self.reader
            .stats
            .bytes_received
            .fetch_add(wire_bytes, Ordering::Relaxed);
        Ok((header, payload))
    }

    /// Shared failover gate for failures observed while consuming a query
    /// stream. This covers raw transport reads and failover-eligible decode
    /// errors so both surfaces obey the same cancellation, duplicate-delivery,
    /// callback, budget, and endpoint-tracker rules.
    fn failover_after_stream_failure(&mut self, e: Error, kind: StreamFailureKind) -> Result<()> {
        if self.cancelling || !self.reader.cfg.failover || !is_failover_eligible(&e) {
            // Match every other terminal path in this loop: tear down the
            // WS so the cursor's flags stay coherent with the transport
            // state, with no half-cooked cursors that defer cleanup to
            // `Reader::Drop`.
            self.terminate_with_close();
            return Err(e);
        }
        // Silent-duplicate guard. If at least one batch was already yielded
        // to the caller and they didn't install a reset callback,
        // replay would deliver those rows again with no signal — see
        // `ErrorCode::FailoverWouldDuplicate`. The exact-once contract is
        // "rows surface to the caller at most once unless they explicitly
        // opt in to seeing replays."
        //
        // The trigger error `e` is preserved in the message so the caller
        // still learns *why* the cursor died; diagnostics shouldn't get
        // worse just because we re-classified the surface.
        if would_silently_duplicate(self.data_delivered, self.on_failover_reset.is_some()) {
            let err = fmt!(
                FailoverWouldDuplicate,
                "mid-query failover would replay rows already delivered to the caller \
                 (install on_failover_reset to authorize replay); \
                 cursor terminated. Trigger: {} ({:?})",
                e.msg(),
                e.code()
            );
            self.terminate_with_close();
            return Err(err);
        }
        // Decode-driven replays get a small dedicated cap. A decode
        // failure can be transient wire corruption (one reconnect to a
        // fresh connection cures it) or a deterministic protocol
        // violation (every replay reproduces it byte-for-byte). The two
        // are indistinguishable at the `ErrorCode` level, so we allow a
        // bounded number of decode-triggered replays to recover the
        // transient case, then surface the decode error terminally
        // rather than draining the full per-Execute failover budget
        // (and emitting one warning per round) against a server that
        // will just re-corrupt the replayed query forever. Raw transport
        // read failures are unaffected and keep the full budget.
        if kind == StreamFailureKind::Decode {
            if self.decode_failover_rounds >= MAX_DECODE_FAILOVER_ROUNDS {
                self.terminate_with_close();
                return Err(e);
            }
            self.decode_failover_rounds = self.decode_failover_rounds.saturating_add(1);
        }
        warn_on_protocol_error_failover(&e, kind.context());
        self.failover_reconnect_and_replay(e)
    }

    /// Re-issue the stashed `QUERY_REQUEST` on the *current* connection with
    /// a fresh `request_id`. Used to transparently recover from the
    /// transient stale-cached-plan `INTERNAL_ERROR`: the connection is
    /// healthy (the `QUERY_ERROR` was terminal only for the old
    /// request_id), so unlike [`Cursor::failover_reconnect_and_replay`] this
    /// does NOT reconnect. It patches the 8-byte request_id span in place,
    /// clears the per-query schema (mirroring [`ReaderQuery::execute`] so a
    /// stale schema can't bind the replayed rows), drops any half-built
    /// batch view, and resends the same bytes verbatim — no builder/bind
    /// clone, no re-encode. The server recompiles against the table's
    /// current metadata and streams afresh from `batch_seq == 0`.
    ///
    /// The connection-scoped symbol dict is deliberately *not* reset: this
    /// is a sequential query on the same connection (just like a second
    /// `execute()`), so the dict — and the per-cursor caches keyed on it —
    /// remain valid. `cursor_active` stays `true`; the cursor is still live.
    fn replay_query_same_connection(&mut self) -> Result<()> {
        let new_rid = self.reader.alloc_request_id();
        self.request_id = new_rid;
        self.encoded_request = patch_request_id(std::mem::take(&mut self.encoded_request), new_rid);
        // Mirror execute(): the schema rides batch_seq==0 of the new query.
        self.reader.query_schema = None;
        self.last_batch = None;
        // Any parked drift-replay batch belonged to the rejected attempt.
        #[cfg(feature = "arrow-egress")]
        {
            self.drifted_batch = None;
        }
        self.reader
            .transport_mut()
            .and_then(|t| t.write_message(self.encoded_request.clone()))
    }

    /// Drop the per-cursor SYMBOL caches keyed on the connection dict.
    /// Must be called whenever `self.dict` is replaced, otherwise a
    /// re-grown dict can alias stale interned values/codes.
    fn reset_symbol_caches(&mut self) {
        #[cfg(feature = "arrow-egress")]
        {
            self.sym_values = crate::egress::arrow::SymbolValuesCache::default();
            self.sym_scratch = crate::egress::arrow::SymbolBuildScratch::default();
        }
        #[cfg(feature = "polars-egress")]
        {
            self.symbol_registry = None;
        }
    }

    /// Mid-query failover: the underlying connection just died with
    /// `trigger`. Walk the address list (skipping the failed endpoint
    /// first), with exponential backoff, until a fresh connection is
    /// established; then reset the cursor for replay (new
    /// `request_id`, cleared `last_batch`), re-encode the original
    /// `QUERY_REQUEST`, and notify the user-side handler so it can
    /// discard accumulated rows. On exhausted budget or hard error,
    /// the cursor is marked terminal and the failure is propagated.
    fn failover_reconnect_and_replay(&mut self, trigger: Error) -> Result<()> {
        let mut trigger = trigger;
        loop {
            let started = std::time::Instant::now();
            let failed_idx = self.reader.addr_idx;
            // Snapshot the failing endpoint before reconnect mutates
            // `active_endpoint` — `FailoverResetEvent` reports it back to the user.
            let failed_addr = self.reader.active_endpoint.clone();

            // Phase: Disconnected. Fires before the retry loop runs so an
            // SLO dashboard sees the outage *now*, not retroactively when
            // a reconnect lands or the budget exhausts.
            if let Some(cb) = self.on_failover_progress.as_mut() {
                let event = FailoverProgressEvent {
                    phase: FailoverPhase::Disconnected,
                    failed_addr: failed_addr.clone(),
                    new_addr: None,
                    new_server_info: None,
                    new_request_id: None,
                    attempt: 0,
                    trigger: trigger.clone(),
                    elapsed: started.elapsed(),
                    final_error: None,
                };
                cb(&event);
            }

            // Phase: Retrying. The closure fires once per outer-loop
            // iteration of `reconnect_with_failover`. We split the borrow
            // on `self` so the closure can mutate the progress callback
            // while `reader.reconnect_with_failover` holds a `&mut Reader`.
            // `last_attempt` is tracked outside the closure so the GaveUp
            // event can report the final attempt count even when the
            // reconnect loop breaks out via the wall-clock-deadline path
            // (which doesn't surface the count in its `Err`).
            let mut last_attempt: u32 = 0;
            let reconnect_result = {
                let Self {
                    reader,
                    on_failover_progress,
                    failover_budget,
                    ..
                } = self;
                let failed_addr_ref = &failed_addr;
                let trigger_ref = &trigger;
                reader.reconnect_with_failover(failed_idx, failover_budget, &mut |attempt: u32| {
                    last_attempt = attempt;
                    if let Some(cb) = on_failover_progress.as_mut() {
                        let event = FailoverProgressEvent {
                            phase: FailoverPhase::Retrying,
                            failed_addr: failed_addr_ref.clone(),
                            new_addr: None,
                            new_server_info: None,
                            new_request_id: None,
                            attempt,
                            trigger: trigger_ref.clone(),
                            elapsed: started.elapsed(),
                            final_error: None,
                        };
                        cb(&event);
                    }
                })
            };
            let attempts = match reconnect_result {
                Ok(n) => n,
                Err(e) => {
                    // Phase: GaveUp. Fire before mutating state / returning
                    // so the callback sees the cursor in its
                    // about-to-be-terminal form and can correlate against
                    // the error the caller is about to receive via
                    // `next_batch`.
                    if let Some(cb) = self.on_failover_progress.as_mut() {
                        let event = FailoverProgressEvent {
                            phase: FailoverPhase::GaveUp,
                            failed_addr: failed_addr.clone(),
                            new_addr: None,
                            new_server_info: None,
                            new_request_id: None,
                            attempt: last_attempt,
                            trigger: trigger.clone(),
                            elapsed: started.elapsed(),
                            final_error: Some(e.clone()),
                        };
                        cb(&event);
                    }
                    self.reader.cursor_active = false;
                    self.done = true;
                    // Surface the most diagnostic error. The original
                    // `trigger` is almost always a generic transport
                    // failure (socket close, decode error). Anything
                    // specific the reconnect saw — auth rejected, role
                    // mismatched on every endpoint, config-level issue —
                    // tells the user *what to fix* and should win over
                    // the original cause-of-death.
                    //
                    // So does an OIDC failure, or a token provider's failure
                    // to supply a credential (see `prefer_over_trigger`),
                    // including one carried by the wall-clock exhaustion
                    // error, which keeps the last walk's payload.
                    return Err(if prefer_over_trigger(&e) { e } else { trigger });
                }
            };
            // Reset connection-scoped state. The new connection has its
            // own (empty) dict and per-query schema already (set up by
            // `connect_endpoint`). Drop any in-flight batch buffer so we
            // don't accidentally surface a stale view.
            self.last_batch = None;
            // The parked drift-replay batch belongs to the old stream.
            #[cfg(feature = "arrow-egress")]
            {
                self.drifted_batch = None;
            }
            // The new connection installed a fresh empty dict; the SYMBOL
            // caches keyed on the old one would otherwise alias stale values.
            self.reset_symbol_caches();
            // Allocate a fresh request_id and re-issue the same
            // QUERY_REQUEST bytes. The cursor stashed the encoded
            // payload at `execute()` time; here we patch the 8-byte
            // request_id span in place and write the buffer
            // verbatim. No builder clone, no Bind clone, no
            // re-encode — and crucially no memcpy of the body
            // either: the previous `write_message` call has dropped
            // its `Bytes` clone, so this clone is uniquely owned and
            // `try_into_mut` recovers the underlying `BytesMut`
            // zero-copy. With `failover_max_attempts` up to `1024`
            // and queries that may carry multi-MB `Bind::Binary`
            // payloads, this is the difference between a few bytes
            // and gigabytes of churn per failure event.
            // The stashed bytes carry the timeout the *original* server
            // accepted; a replacement that lacks the capability would run
            // the query under its own default instead.
            let capabilities = self
                .reader
                .server_info()
                .map(|info| info.capabilities)
                .unwrap_or(0);
            if let Err(e) = require_query_timeout(capabilities, self.timeout_ms) {
                if let Some(cb) = self.on_failover_progress.as_mut() {
                    let event = FailoverProgressEvent {
                        phase: FailoverPhase::GaveUp,
                        failed_addr: failed_addr.clone(),
                        new_addr: None,
                        new_server_info: None,
                        new_request_id: None,
                        attempt: attempts,
                        trigger: trigger.clone(),
                        elapsed: started.elapsed(),
                        final_error: Some(e.clone()),
                    };
                    cb(&event);
                }
                self.reader.cursor_active = false;
                self.done = true;
                return Err(e);
            }
            let new_rid = self.reader.alloc_request_id();
            self.request_id = new_rid;
            self.encoded_request =
                patch_request_id(std::mem::take(&mut self.encoded_request), new_rid);
            match self
                .reader
                .transport_mut()
                .and_then(|t| t.write_message(self.encoded_request.clone()))
            {
                Ok(()) => {
                    self.failover_resets = self.failover_resets.saturating_add(1);
                    let new_addr = self.reader.active_endpoint.clone();
                    let new_server_info = self.reader.server_info.clone();
                    // Report the successful reconnect to telemetry first, then
                    // invoke the reset hook that lets the caller discard its
                    // partial result before any replayed batch is delivered.
                    if let Some(cb) = self.on_failover_progress.as_mut() {
                        let event = FailoverProgressEvent {
                            phase: FailoverPhase::Reset,
                            failed_addr: failed_addr.clone(),
                            new_addr: Some(new_addr.clone()),
                            new_server_info: new_server_info.clone(),
                            new_request_id: Some(new_rid),
                            attempt: attempts,
                            trigger: trigger.clone(),
                            elapsed: started.elapsed(),
                            final_error: None,
                        };
                        cb(&event);
                    }
                    if let Some(cb) = self.on_failover_reset.as_mut() {
                        let event = FailoverResetEvent {
                            failed_addr,
                            new_addr,
                            new_server_info,
                            new_request_id: new_rid,
                            attempts,
                            trigger,
                            elapsed: started.elapsed(),
                        };
                        cb(&event);
                    }
                    return Ok(());
                }
                Err(e) => {
                    // The freshly reconnected socket died while sending the
                    // replayed QUERY_REQUEST. That failed replay is the next
                    // Execute attempt in Java's model, so it has already spent
                    // the reconnect round that got us here. If the same
                    // cursor-owned budget still has room, feed the write error
                    // back through the same reconnect loop; do not invent a
                    // separate write-retry schedule.
                    warn_on_protocol_error_failover(&e, "replay query write");
                    if !self.reader.cfg.failover || !is_failover_eligible(&e) {
                        if let Some(cb) = self.on_failover_progress.as_mut() {
                            let event = FailoverProgressEvent {
                                phase: FailoverPhase::GaveUp,
                                failed_addr: failed_addr.clone(),
                                new_addr: None,
                                new_server_info: None,
                                new_request_id: None,
                                attempt: attempts,
                                trigger: trigger.clone(),
                                elapsed: started.elapsed(),
                                final_error: Some(e.clone()),
                            };
                            cb(&event);
                        }
                        if let Some(dead) = self.reader.transport.take() {
                            drop(dead);
                        }
                        // The failover found an endpoint but could not
                        // replay on it: the next `execute()` reconnects.
                        self.reader.reconnect_on_next_execute = true;
                        self.reader.cursor_active = false;
                        self.done = true;
                        return Err(e);
                    }
                    trigger = e;
                    continue;
                }
            }
        }
    }

    /// Send a CANCEL frame and drain until the server emits a terminal
    /// frame for this request.
    ///
    /// Blocking, but bounded. The CANCEL write inherits the transport's
    /// `WRITE_TIMEOUT`; immediately after the CANCEL is accepted by
    /// the kernel send buffer, the read timeout is tightened to
    /// `CANCEL_DRAIN_READ_TIMEOUT` and the write timeout to
    /// `CLOSE_TIMEOUT` for the duration of the credit-nudge + drain.
    /// That bounds the worst-case latency at one `WRITE_TIMEOUT`
    /// (CANCEL) + `CLOSE_TIMEOUT` (nudge) + `CANCEL_DRAIN_READ_TIMEOUT`
    /// (drain) — installing the drain bounds before the nudge avoids
    /// a second `WRITE_TIMEOUT` window on a stuck TLS peer. If the
    /// CANCEL write itself fails, the transport is torn down before
    /// the error is returned so the cursor's flags and the underlying
    /// connection state are left coherent.
    pub fn cancel(&mut self) -> Result<()> {
        if self.done {
            return Ok(());
        }
        // Record the user's intent to cancel BEFORE attempting any
        // network write. If the CANCEL write (or the credit-nudge
        // write) fails because the transport just died, a subsequent
        // `next_batch` MUST NOT failover-replay the query — the user
        // explicitly asked to cancel it. The failover guard in
        // `next_batch` is keyed on `self.cancelling`; setting it after
        // the writes leaves a window where a failed write returns
        // `Err` with `cancelling=false`, and the next `next_batch`
        // call would silently reconnect to another endpoint and run
        // the query the user just cancelled.
        //
        // Side benefit (which used to be the only purpose of setting
        // this flag): from this point on the cursor stops topping up
        // the server's credit window, so the remaining budget bleeds
        // off and the server stops generating new batches behind the
        // cancel.
        self.cancelling = true;
        let mut payload = Vec::with_capacity(9);
        payload.push(MsgKind::Cancel.as_u8());
        payload.extend_from_slice(&self.request_id.to_le_bytes());

        // Capture the CANCEL write error explicitly: a `?` here would
        // leave `cancelling=true, done=false, transport=Some(broken)`,
        // and the half-broken transport would only be cleaned up when
        // `Reader::Drop` ran. Tearing it down here keeps the cursor's
        // flags and the transport in lockstep with the other terminal
        // paths in `next_batch`.
        let write_outcome = match self.reader.transport_mut() {
            Ok(t) => t.write_message(Bytes::from(payload)),
            Err(e) => Err(e),
        };
        if let Err(e) = write_outcome {
            self.terminate_with_close();
            return Err(e);
        }
        // Bound the drain reads AND the credit-nudge write before
        // anything else can block. tungstenite's `read()` is otherwise
        // a pure blocking syscall, and a stuck-but-not-RST'd TLS peer
        // whose kernel send buffer is still draining can absorb the
        // credit-nudge write for the full `WRITE_TIMEOUT` (60 s)
        // before the drain timeout would otherwise have a chance to
        // fire. Tightening to `CLOSE_TIMEOUT` here caps the worst-case
        // cancel() latency at `WRITE_TIMEOUT` (CANCEL) + `CLOSE_TIMEOUT`
        // (nudge) + `CANCEL_DRAIN_READ_TIMEOUT` (drain) instead of
        // 2 × `WRITE_TIMEOUT` + drain.
        if let Some(t) = self.reader.transport.as_mut() {
            t.set_read_timeout(Some(CANCEL_DRAIN_READ_TIMEOUT));
            t.set_write_timeout(Some(CLOSE_TIMEOUT));
        }

        // Wake the server in case it's already credit-suspended. The
        // server's `handleCancel` only sets a flag; the cancel takes
        // effect when `streamResults` is next re-entered, which on a
        // credit-suspended stream happens only via `handleCredit`. A
        // 1-byte top-up is enough — `streamResults` checks the cancel
        // flag before the credit check, so the abort path fires
        // immediately and emits the terminal QUERY_ERROR. Without this
        // nudge a `cancel()` against a credit-suspended server would
        // deadlock.
        // Best-effort: the CANCEL frame has already been accepted by
        // the server, so reporting the credit-nudge failure as the
        // user-visible result of `cancel()` would mislead — the user
        // would see "cancel failed" while the cancellation is in
        // fact under way. If the nudge write fails (transport just
        // died) the drain loop below will pick up the same transport
        // failure and either route through failover or terminate the
        // cursor (depending on `cancelling`, which we already set).
        // If the nudge succeeds the drain proceeds normally. Either
        // way, swallowing the error here gives the user the truthful
        // signal: the cancellation request was delivered.
        if self.credit_enabled {
            // No-accounting variant: this 1-byte nudge exists only to
            // unstick a credit-suspended server so it can deliver the
            // QUERY_ERROR for our CANCEL. Bumping
            // `stats.credit_granted_total` here would violate the
            // counter's documented purpose ("cancel doesn't continue
            // topping up the server's budget"). See
            // `write_credit_frame_raw`.
            let _ = self.write_credit_frame_raw(1);
        }

        // Drain until any terminal frame (RESULT_END / EXEC_DONE /
        // QUERY_ERROR including STATUS_CANCELLED) — swallow batches
        // between CANCEL and the server's acknowledgement. `done` is
        // the right guard here, not `terminal`: an error terminal
        // sets `done` but leaves `terminal` as `None`.
        let mut drain_result: Result<()> = Ok(());
        while !self.done {
            match self.next_batch() {
                Ok(Some(_)) => {} // discarded
                Ok(None) => break,
                Err(e) => {
                    if matches!(e.code(), crate::ErrorCode::Cancelled) {
                        break;
                    }
                    drain_result = Err(e);
                    break;
                }
            }
        }

        // Restore timeouts if the connection survived.
        if let Some(t) = self.reader.transport.as_mut() {
            t.set_read_timeout(None);
            t.set_write_timeout(Some(WRITE_TIMEOUT));
        }

        drain_result
    }

    /// Manually grant the server `additional_bytes` of read budget on
    /// this cursor's request. Useful when the user wants a larger
    /// outstanding window than the per-batch auto-replenishment would
    /// give them, or when initial_credit was 0 but the user changes
    /// their mind mid-stream.
    ///
    /// Mirrors [`Self::next_batch`]'s failover policy: a transport-
    /// class write failure on the current connection triggers a
    /// reconnect-and-replay (when the connect string declares
    /// failover endpoints), after which the credit frame is re-sent
    /// on the new connection so the user's grant is preserved. If the
    /// reconnect fails or the failure is not failover-eligible
    /// (auth/config/protocol), the cursor is torn down so a follow-up
    /// `next_batch` sees a dead cursor instead of silently failing
    /// over.
    pub fn add_credit(&mut self, additional_bytes: u64) -> Result<()> {
        if self.done {
            return Err(match self.terminal_error.as_ref() {
                Some(e) => e.clone(),
                None => fmt!(InvalidApiCall, "cursor is terminal; add_credit not allowed"),
            });
        }
        // Same first-cause capture as `next_batch`: without it a cursor
        // killed here reads as a clean EOF on the next `next_batch`.
        let result = self.add_credit_inner(additional_bytes);
        if let Err(e) = &result
            && self.done
            && self.terminal_error.is_none()
        {
            self.terminal_error = Some(e.clone());
        }
        result
    }

    fn add_credit_inner(&mut self, additional_bytes: u64) -> Result<()> {
        let first_err = match self.send_credit_frame(additional_bytes) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        if self.cancelling || !self.reader.cfg.failover || !is_failover_eligible(&first_err) {
            self.terminate_with_close();
            return Err(first_err);
        }
        // Mirrors the silent-duplicate guard in `next_batch`. Once data
        // has been delivered to the caller without an
        // `on_failover_reset` callback, a reconnect-and-replay would
        // re-deliver those rows with no signal — violating the
        // exact-once contract. The trigger error is preserved in the
        // message so the caller still learns why the cursor died.
        if would_silently_duplicate(self.data_delivered, self.on_failover_reset.is_some()) {
            let err = fmt!(
                FailoverWouldDuplicate,
                "mid-query failover would replay rows already delivered to the caller \
                 (install on_failover_reset to authorize replay); \
                 cursor terminated. Trigger: {} ({:?})",
                first_err.msg(),
                first_err.code()
            );
            self.terminate_with_close();
            return Err(err);
        }
        warn_on_protocol_error_failover(&first_err, "add_credit write");
        self.failover_reconnect_and_replay(first_err)?;
        // Replay succeeded; the user's grant intent applies to the new
        // request now in flight. Re-send on the new connection. If
        // *that* fails too, treat it as a sticky terminal failure
        // rather than recursing — one failover per user call keeps the
        // latency bound predictable.
        match self.send_credit_frame(additional_bytes) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.terminate_with_close();
                Err(e)
            }
        }
    }

    fn send_credit_frame(&mut self, additional_bytes: u64) -> Result<()> {
        self.write_credit_frame_raw(additional_bytes)?;
        self.reader
            .stats
            .credit_granted_total
            .fetch_add(additional_bytes, Ordering::Relaxed);
        Ok(())
    }

    /// Wire-only CREDIT emit, **without** bumping
    /// `stats.credit_granted_total`. Used by `cancel()`'s wake nudge so
    /// the counter's documented invariant — "`cancel()` doesn't
    /// continue topping up the server's budget" — holds exactly,
    /// without a "modulo the 1-byte cancel nudge" caveat. Every other
    /// CREDIT path goes through `send_credit_frame` and is accounted for.
    fn write_credit_frame_raw(&mut self, additional_bytes: u64) -> Result<()> {
        let mut payload = Vec::with_capacity(16);
        payload.push(MsgKind::Credit.as_u8());
        payload.extend_from_slice(&self.request_id.to_le_bytes());
        varint::encode_u64(additional_bytes, &mut payload);
        self.reader
            .transport_mut()?
            .write_message(Bytes::from(payload))?;
        Ok(())
    }

    fn check_rid(&self, got: i64, what: &str) -> Result<()> {
        if got != self.request_id {
            return Err(fmt!(
                ProtocolError,
                "{} request_id {} != cursor {}",
                what,
                got,
                self.request_id
            ));
        }
        Ok(())
    }

    /// Mark the cursor terminal and tear down the underlying WS
    /// transport. Used on every irrecoverable post-read error path in
    /// `next_batch` so the cursor's `cursor_active` / `done` flags
    /// and the transport are always left coherent — no half-cooked
    /// cursors that rely on `Drop` to clean up, and no stale frames
    /// left buffered for a follow-up `Reader::prepare()` to pick up.
    ///
    /// `take()` + explicit `drop` matches `reconnect_with_failover`'s
    /// pattern: `close_in_place` issues the WS Close frame but leaves
    /// the `WsTransport` (and its TCP `FD` + tungstenite read/write
    /// buffers) alive until the value is dropped. Leaving the dead
    /// transport in `self.reader.transport = Some(_)` would pin the
    /// FD and several MiB of buffers until the entire `Reader` is
    /// dropped — a bounded but real leak per terminated cursor.
    /// Taking ownership and dropping here releases both immediately.
    fn terminate_with_close(&mut self) {
        if let Some(mut t) = self.reader.transport.take() {
            t.close_in_place();
            drop(t);
        }
        self.reader.cursor_active = false;
        self.done = true;
    }
}

impl Drop for Cursor<'_> {
    fn drop(&mut self) {
        // `cursor_active` is cleared by `next_batch()` on every terminal
        // path (RESULT_END, EXEC_DONE, QUERY_ERROR) and by `cancel()`
        // once it's drained. If it's still set at drop time, this cursor
        // was abandoned mid-stream: query frames are still en route on
        // the WS, and reusing the Reader for a new query would let the
        // next cursor pick them up and trip the request_id check.
        //
        // Send a best-effort CANCEL frame before tearing the WebSocket
        // down. Without this, the server keeps streaming `RESULT_BATCH`
        // frames for the abandoned request until it observes the WS
        // close — holding dictionary + schema + flow-control state for
        // a request the user no longer cares about. The CANCEL gets the
        // server to release that state immediately. `try_write_cancel`
        // tightens the write timeout so a stuck peer can't hold this
        // dropping thread for the full `WRITE_TIMEOUT`, and swallows
        // every error: Drop has nowhere to surface them.
        //
        // Defensive: while the cursor invariant says transport is
        // `Some` whenever `cursor_active` is true (the failover
        // paths clear `cursor_active` whenever they leave the
        // transport `None`), `Drop` should never panic.
        if self.reader.cursor_active {
            if let Some(mut t) = self.reader.transport.take() {
                if !self.cancelling {
                    t.try_write_cancel(self.request_id);
                }
                t.close_in_place();
                drop(t);
            }
            self.reader.cursor_active = false;
        }
    }
}

/// Borrowed view over the most recently decoded batch.
#[must_use = "BatchView is a borrowed projection; dropping it without iterating \
              the rows or calling its accessors throws away the just-decoded batch"]
pub struct BatchView<'c> {
    decoded: &'c DecodedBatch,
    dict: &'c SymbolDict,
    schema: &'c Schema,
}

impl<'c> BatchView<'c> {
    pub fn request_id(&self) -> i64 {
        self.decoded.request_id
    }

    pub fn batch_seq(&self) -> u64 {
        self.decoded.batch_seq
    }

    /// Per-batch wire flags from the frame header. Useful for asserting
    /// that compression / Gorilla paths were actually exercised.
    pub fn flags(&self) -> u8 {
        self.decoded.flags
    }

    pub fn schema(&self) -> &'c Schema {
        self.schema
    }

    pub fn row_count(&self) -> usize {
        self.decoded.row_count
    }

    pub fn column_count(&self) -> usize {
        self.decoded.columns.len()
    }

    /// Project a single column to a typed view.
    pub fn column(&self, idx: usize) -> Result<ColumnView<'_>> {
        self.decoded.column_view(idx, self.dict)
    }

    /// Connection-scoped symbol dictionary backing every SYMBOL column
    /// in this batch; a `SymbolColumn`'s codes index into it.
    pub fn dict(&self) -> &'c SymbolDict {
        self.dict
    }
}

/// Predicate for the failover trigger filter. Mirrors the Java
/// reference's "transport-level terminal failure" classification: any
/// failure that's plausibly fixable by reconnecting to a different
/// endpoint, but not failures that signal a hard problem (auth, bad
/// SQL, malformed binds, role-mismatch on a single-node config) which
/// would just bounce off every endpoint identically.
/// Predicate gating the silent-duplicate guard in
/// [`Cursor::next_batch`]: returns `true` when a mid-query failover
/// would silently re-deliver rows the caller has already consumed.
///
/// Replay restarts at `batch_seq=0` against the new endpoint, so the
/// caller's accumulator would see every previously-yielded row again.
/// The opt-in for "I will discard partial state on each replay" is installing
/// [`ReaderQuery::on_failover_reset`], which fires immediately before the first
/// replayed batch arrives on the new connection. The progress callback is
/// telemetry-only and does not authorize replay. Without a reset hook, the
/// only safe response is to terminate the cursor and let the caller re-execute
/// from scratch.
///
/// Extracted as a free function so the truth table is unit-testable
/// without needing a live transport.
fn would_silently_duplicate(data_delivered: bool, has_reset_callback: bool) -> bool {
    data_delivered && !has_reset_callback
}

fn is_failover_eligible(err: &Error) -> bool {
    match err.code() {
        ErrorCode::SocketError
        | ErrorCode::ConnectTimeout
        | ErrorCode::HandshakeError
        | ErrorCode::CouldNotResolveAddr
        // RoleMismatch is "soft" for failover purposes: we just
        // skip this endpoint and try the next one (counting against
        // the budget). The eventual surfaced error is RoleMismatch
        // if the budget exhausts entirely on mismatching nodes.
        | ErrorCode::RoleMismatch
        | ErrorCode::DiscoveryUnavailable
        | ErrorCode::NoEligibleServer => true,
        // Coordinator TLS errors fail closed; QuestDB data-plane TLS errors
        // stay failover-eligible so a single bad replica does not block reads.
        ErrorCode::TlsError => !err.is_coordinator_tls_error(),
        // Discovery protocol errors (Raft forks and non-fork wire violations)
        // fail closed; QWP binary frame decode errors stay failover-eligible.
        ErrorCode::ProtocolError => !err.is_discovery_protocol_error(),
        _ => false,
    }
}

/// `ProtocolError` is failover-eligible because it most often signals
/// transient wire-frame corruption (truncated WS frame, malformed
/// varint mid-stream) that a fresh connection will recover from. The
/// same code, however, also fires on deterministic protocol bugs
/// (unknown `MsgKind`, mismatched lengths) — and the silent-duplicate
/// guard in [`Cursor::next_batch`] only blocks replay when *no*
/// `on_failover_reset` callback is installed. With a callback set,
/// replay proceeds even for deterministic violations.
///
/// Emit a warning whenever a `ProtocolError` actually triggers failover
/// so operators can spot masked corruption. Routed through the `log`
/// facade (level `warn`) rather than unconditional `eprintln!`: with no
/// logger installed this is a no-op, so a deterministically-corrupting
/// server can't spam the process's stderr, while operators who want the
/// signal install a logger and filter by target/level. The
/// decode-replay cap (`MAX_DECODE_FAILOVER_ROUNDS`) independently bounds
/// how many times this can fire per Execute for decode-triggered
/// failover.
fn warn_on_protocol_error_failover(err: &Error, context: &str) {
    if err.code() == ErrorCode::ProtocolError && !err.is_discovery_protocol_error() {
        log::warn!(
            "ProtocolError triggered failover ({}): {} — \
             reconnecting may mask transient wire-frame corruption \
             (truncated frames, malformed varints) or a deterministic \
             protocol violation; check server logs if this recurs.",
            context,
            err.msg()
        );
    }
}

/// Errors that carry more diagnostic value than a generic transport
/// `trigger` (the cause-of-death of the previous connection). When the
/// failover loop surfaces one of these, the user should see *that*,
/// not the original socket close — these tell the user *what to fix*
/// (credentials, cluster topology, server version, config, TLS / WS
/// handshake, discovery errors, or an attached OIDC recovery action),
/// whereas the trigger just says "the network broke at some point."
///
/// `HandshakeError` and `TlsError` are preferred for the same reason
/// as `AuthError`: when every reachable endpoint rejects the WS
/// upgrade or fails certificate validation, the original
/// `SocketError` trigger ("connection dropped") is far less
/// actionable than the handshake/cert message that actually names
/// the problem.
fn prefer_over_trigger(err: &Error) -> bool {
    #[cfg(feature = "_oidc")]
    if err.oidc_error().is_some() {
        return true;
    }
    // The token provider could not supply a credential: the spec's
    // credential-unavailable class, which the error for a failed failover
    // must name (design/qwp-token-provider-spec.md §8.3).
    if err.is_provider_failure() {
        return true;
    }
    if err.code() == ErrorCode::ProtocolError && err.is_discovery_protocol_error() {
        return true;
    }
    // Preserve stale-snapshot quorum-loss context over a generic transport trigger
    // when all cached data-plane replicas fail during coordinator quorum loss.
    if err.msg().contains(STALE_SNAPSHOT_ANNOTATION_MARKER) {
        return true;
    }

    matches!(
        err.code(),
        ErrorCode::AuthError
            | ErrorCode::RoleMismatch
            | ErrorCode::ConfigError
            | ErrorCode::UnsupportedServer
            | ErrorCode::HandshakeError
            | ErrorCode::TlsError
            | ErrorCode::DiscoveryUnavailable
            | ErrorCode::DiscoveryRefused
            | ErrorCode::NoEligibleServer
            | ErrorCode::ManagedHandshakeRefused
    )
}

/// The error of a failover that ran out of `failover_max_duration_ms`: a
/// `SocketError` (or preserved `DiscoveryUnavailable` / `NoEligibleServer`)
/// naming the budget and the last reconnect error, keeping that error's
/// structured diagnostics.
fn failover_deadline_exhausted_error(
    max_duration_ms: u64,
    attempts: u32,
    last_error: Option<Error>,
) -> Error {
    let last_msg = last_error
        .as_ref()
        .map_or("<no error captured>", |err| err.msg());
    let msg = format!(
        "failover wall-clock budget exhausted (failover_max_duration_ms={max_duration_ms}) after {attempts} attempt(s); last error: {last_msg}"
    );
    match last_error {
        Some(err) => {
            let target_code = match err.code() {
                ErrorCode::DiscoveryUnavailable => ErrorCode::DiscoveryUnavailable,
                ErrorCode::NoEligibleServer => ErrorCode::NoEligibleServer,
                _ => ErrorCode::SocketError,
            };
            err.reclassified(target_code, msg)
        }
        None => Error::new(ErrorCode::SocketError, msg),
    }
}

/// Splitmix64 PRNG state for failover backoff jitter. Lives on the
/// `Reader`; each instance gets a distinct seed at construction time.
/// Splitmix64 is the simplest non-trivial 64-bit generator with good
/// statistical properties for this use case (uniform draws over small
/// integer ranges); avoids pulling `rand` into the `sync-reader-qwp-ws`
/// feature.
///
/// The state is mutated on every draw. Splitmix64 is full-period
/// (cycles through all 2^64 values), so deterministic seeding is fine
/// — the only requirement is that draws within a single reconnect
/// round are uncorrelated.
#[derive(Debug)]
pub(crate) struct FailoverRng {
    state: u64,
}

impl FailoverRng {
    /// Seed from process time + a per-process monotonic counter so two
    /// Readers built in the same nanosecond still get distinct streams.
    pub(crate) fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let bump = COUNTER.fetch_add(1, Ordering::Relaxed);
        // XOR-mix the two so neither's alone determines the seed —
        // SystemTime can be coarse on some platforms; the counter
        // alone would make collisions across processes likely.
        Self {
            state: now_ns ^ bump.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        }
    }

    /// Splitmix64 step. Returns a uniformly-distributed `u64`.
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Full-jitter draw per failover.md §3.1: `FullJitter(base) =
    /// uniform_long[0, base)`. Returns the random milliseconds to
    /// sleep before the next reconnect attempt. `base = 0` returns 0
    /// (sleeping for zero is a no-op).
    pub(crate) fn full_jitter_ms(&mut self, base: u64) -> u64 {
        if base == 0 {
            return 0;
        }
        // Modulo is safe: the bias for tiny `base` against the 2^64
        // value space is far below the resolution we care about for a
        // backoff jitter (sub-microsecond bias on a millisecond
        // schedule).
        self.next_u64() % base
    }
}

/// Per the Java reference (`QwpQueryClient.matchesTarget`):
/// `STANDALONE` counts as `PRIMARY` so single-node OSS deployments work
/// with `target=primary`.
fn target_matches(target: Target, role: ServerRole) -> bool {
    match target {
        Target::Any => true,
        Target::Primary => matches!(
            role,
            ServerRole::Primary | ServerRole::PrimaryCatchup | ServerRole::Standalone
        ),
        Target::Replica => matches!(role, ServerRole::Replica),
    }
}

/// Bound socket + decoded `SERVER_INFO` for one endpoint. Internal
/// intermediate produced by [`Reader::connect_endpoint`] and consumed
/// by [`walk_via_tracker`] / [`Reader::from_config`] /
/// [`Reader::reconnect_with_failover`].
struct TransportSession {
    idx: usize,
    transport: WsTransport,
    server_info: Option<ServerInfo>,
}

/// Result of a successful tracker walk.
struct WalkOutcome {
    session: TransportSession,
    /// Number of `connect_endpoint` calls the walk made before
    /// landing on a successful endpoint. Includes failed picks before
    /// the success. The `FailoverResetEvent.attempts` field carries this
    /// value back to the user (cumulative across outer reconnect
    /// cycles).
    dials: u32,
}

/// Result of a successful discovery connect walk.
struct DiscoveryWalkOutcome {
    server: DiscoveryServer,
    transport: WsTransport,
    server_info: Option<ServerInfo>,
    dials: u32,
}

/// Computes the refresh timeout for discovery reads.
///
/// When a prior valid snapshot exists, clamps refresh to
/// `min(lookup_timeout, min(walk_rem, outer_rem) / 2)` so at least half of the
/// tighter remaining budget (current walk or outer failover budget) is
/// preserved for dialing cached replicas on quorum loss or coordinator timeout.
fn compute_discovery_refresh_timeout(
    lookup_timeout: Duration,
    walk_deadline: Instant,
    failover_budget_deadline: Option<Instant>,
    has_prior_snapshot: bool,
    now: Instant,
) -> Duration {
    let walk_rem = walk_deadline.saturating_duration_since(now);
    if walk_rem.is_zero() {
        return Duration::ZERO;
    }
    if !has_prior_snapshot {
        return lookup_timeout.min(walk_rem);
    }
    let outer_rem = failover_budget_deadline
        .map(|dl| dl.saturating_duration_since(now))
        .unwrap_or(walk_rem);
    if outer_rem.is_zero() {
        return Duration::ZERO;
    }
    let effective_rem = walk_rem.min(outer_rem);
    let half_budget = (effective_rem / 2).max(Duration::from_millis(1));
    lookup_timeout.min(half_budget)
}

fn annotate_stale_snapshot_error(err: Error, stale_reason: Option<&str>) -> Error {
    let code = err.code();
    let note = stale_reason.unwrap_or("coordinator quorum unavailable");
    let msg = format!(
        "{} ({}: {})",
        err.msg(),
        STALE_SNAPSHOT_ANNOTATION_MARKER,
        note
    );
    err.reclassified(code, msg)
}

fn is_discovery_walk_terminal(err: &Error) -> bool {
    WALK_TERMINAL_CODES.contains(&err.code())
        || err.code() == ErrorCode::Cancelled
        || err.code() == ErrorCode::DiscoveryRefused
        || err.is_discovery_protocol_error()
        || err.is_coordinator_tls_error()
}

/// Connects to one discovered QuestDB server and validates its `SERVER_INFO`
/// against `cfg.target` and `cfg.zone_policy`.
#[allow(clippy::too_many_arguments)]
fn connect_discovered_server(
    cfg: &ReaderConfig,
    server: &DiscoveryServer,
    roots_reloader: &TlsRootsReloader,
    addr_offset: &mut usize,
    upgrade_headers: &[(&'static str, zeroize::Zeroizing<String>)],
    candidate_deadline: Instant,
    walk_deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<(WsTransport, Option<ServerInfo>)> {
    let endpoint_label = Endpoint::new(server.qwp_origin.host.clone(), server.qwp_origin.port);
    let (mut transport, initial_frame) = WsTransport::connect_discovered_with_initial_frame(
        DiscoveredConnectRequest {
            config: cfg,
            origin: &server.qwp_origin,
            tls_identity: &server.tls_identity,
            roots_reloader,
            extra_headers: upgrade_headers,
        },
        addr_offset,
        candidate_deadline,
        walk_deadline,
        abort,
    )
    .map_err(|e| {
        let code = e.code();
        let msg = format!("endpoint {}: {}", endpoint_label, e.msg());
        e.reclassified(code, msg)
    })?;

    let server_info = match initial_frame {
        Some((header, payload)) => match decode_server_info_frame(header, &payload) {
            Ok(info) => Some(info),
            Err(e) => {
                transport.close_in_place();
                return Err(e);
            }
        },
        None => None,
    };

    if !matches!(cfg.target, Target::Any) {
        match server_info.as_ref() {
            None => {
                transport.close_in_place();
                return Err(fmt!(
                    RoleMismatch,
                    "endpoint {} supplied no SERVER_INFO and cannot match target={:?}",
                    endpoint_label,
                    cfg.target
                ));
            }
            Some(info) if !target_matches(cfg.target, info.role) => {
                transport.close_in_place();
                let role = info.role;
                let role_name = role.as_str();
                let reject =
                    UpgradeReject::new(role.as_u8(), role_name.clone(), info.zone_id.clone());
                return Err(Error::new(
                    ErrorCode::RoleMismatch,
                    format!(
                        "endpoint {} role={} cluster={:?} does not match target={:?}",
                        endpoint_label, role_name, info.cluster_id, cfg.target,
                    ),
                )
                .with_upgrade_reject(reject)
                .with_server_info(info.clone()));
            }
            _ => {}
        }
    }

    // Strict zone policy: if SERVER_INFO advertises a non-empty zone that
    // contradicts the configured client zone, classify as a topological reject.
    if cfg.zone_policy == ZonePolicy::Strict
        && let Some(info) = server_info.as_ref()
        && let Some(server_zone) = info
            .zone_id
            .as_deref()
            .map(str::trim)
            .filter(|z| !z.is_empty())
        && let Some(client_zone) = cfg.zone.as_deref().map(str::trim)
        && !server_zone.eq_ignore_ascii_case(client_zone)
    {
        transport.close_in_place();
        // Use `roles::UNKNOWN_NAME` and a non-PRIMARY_CATCHUP role label so
        // `UpgradeReject::is_transient()` always classifies a strict-zone
        // mismatch as a topological rejection, even when `info.role` is
        // `ServerRole::PrimaryCatchup`.
        let reject = UpgradeReject::new(
            crate::egress::wire::roles::UNKNOWN_NAME,
            "ZONE_MISMATCH".to_string(),
            info.zone_id.clone(),
        );
        return Err(Error::new(
            ErrorCode::RoleMismatch,
            format!(
                "endpoint {} zone={} does not match strict client zone={}",
                endpoint_label, server_zone, client_zone
            ),
        )
        .with_upgrade_reject(reject)
        .with_server_info(info.clone()));
    }

    Ok((transport, server_info))
}

/// Runs a single monotonic discovery connect walk bounded by `walk_deadline`
/// (`<= 128` dials, `<= 1` single-flight refresh on `421`/server-info mismatch,
/// quorum-loss fallback when a prior valid snapshot exists).
fn connect_discovery_walk(
    disc: &mut DiscoveryReaderState,
    cfg: &ReaderConfig,
    walk_deadline: Instant,
    failover_budget_deadline: Option<Instant>,
    has_prior_failover_err: bool,
) -> Result<DiscoveryWalkOutcome> {
    if let Some(fork) = disc.latched_fork() {
        return Err(fork);
    }

    let (walk_abort, _walk_sub) = disc.make_walk_abort()?;
    disc.sync_router_from_latest()?;

    let mut has_prior_snapshot = disc.router.snapshot().is_some();
    let mut used_stale_fallback = false;
    let mut stale_fallback_reason: Option<String> = None;
    let mut refresh_used_this_walk = false;

    let run_refresh = |disc: &mut DiscoveryReaderState,
                       has_prior_snapshot: &mut bool,
                       used_stale_fallback: &mut bool,
                       stale_fallback_reason: &mut Option<String>,
                       refresh_used_this_walk: &mut bool|
     -> Result<()> {
        *refresh_used_this_walk = true;
        let now = Instant::now();
        let refresh_timeout = compute_discovery_refresh_timeout(
            disc.lookup_timeout(),
            walk_deadline,
            failover_budget_deadline,
            *has_prior_snapshot,
            now,
        );
        if refresh_timeout.is_zero() {
            if *has_prior_snapshot {
                return Ok(());
            }
            return Err(Error::new(
                ErrorCode::DiscoveryUnavailable,
                "coordinator discovery lookup deadline exceeded",
            ));
        }
        match disc.refresh_for_read(refresh_timeout, &walk_abort) {
            DiscoveryOutcome::Ok(_snapshot) => {
                disc.sync_router_from_latest()?;
                *has_prior_snapshot = disc.router.snapshot().is_some();
                Ok(())
            }
            DiscoveryOutcome::Unavailable { reason, detail, .. } => {
                if *has_prior_snapshot {
                    *used_stale_fallback = true;
                    *stale_fallback_reason = Some(format!("reason={reason}: {detail}"));
                    warn_discovery_throttled(
                        DiscoveryWarnEvent::QuorumLossFallback,
                        "coordinator unavailable during read refresh; routing against last valid topology snapshot",
                    );
                    Ok(())
                } else {
                    Err(Error::new(
                        ErrorCode::DiscoveryUnavailable,
                        format!("coordinator discovery unavailable (reason={reason}): {detail}"),
                    ))
                }
            }
            DiscoveryOutcome::Refused { detail, .. } => {
                Err(Error::new(ErrorCode::DiscoveryRefused, detail))
            }
            DiscoveryOutcome::Tls(err) => Err(err),
            DiscoveryOutcome::Cancelled(err) => {
                if let Some(fork) = disc.latched_fork() {
                    return Err(fork);
                }
                Err(err)
            }
            DiscoveryOutcome::Protocol(err) => Err(err),
        }
    };

    if !has_prior_snapshot || disc.is_stale(Instant::now()) {
        run_refresh(
            disc,
            &mut has_prior_snapshot,
            &mut used_stale_fallback,
            &mut stale_fallback_reason,
            &mut refresh_used_this_walk,
        )?;
    }

    let mut upgrade_headers =
        match upgrade_headers_for_walk(cfg, Some(walk_deadline), Some(&walk_abort)) {
            Ok(headers) => headers,
            Err(err) => {
                if let Some(fork) = disc.latched_fork() {
                    return Err(fork);
                }
                return Err(err);
            }
        };
    if let Some(fork) = disc.latched_fork() {
        return Err(fork);
    }
    if walk_abort.is_aborted() {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "discovery reader connect cancelled",
        ));
    }
    if cfg.token_provider.is_some() {
        ensure_walk_deadline(Some(walk_deadline))?;
    }

    let mut auth_rotation_retry_used = false;
    let mut tried: HashSet<ServerKey> = HashSet::new();
    let mut dials: u32 = 0;
    let mut last_role_mismatch: Option<Error> = None;
    let mut last_transport_err: Option<Error> = None;

    while dials < MAX_DISCOVERY_DIALS_PER_WALK {
        if let Some(fork) = disc.latched_fork() {
            return Err(fork);
        }
        if walk_abort.is_aborted() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "discovery reader connect cancelled",
            ));
        }
        let now = Instant::now();
        let rem = walk_deadline.saturating_duration_since(now);
        if rem.is_zero() {
            break;
        }

        disc.sync_router_from_latest()?;

        let candidates = match disc.router.ranked_candidates(now) {
            Ok(list) => list,
            Err(err) => {
                if !refresh_used_this_walk {
                    run_refresh(
                        disc,
                        &mut has_prior_snapshot,
                        &mut used_stale_fallback,
                        &mut stale_fallback_reason,
                        &mut refresh_used_this_walk,
                    )?;
                    match disc.router.ranked_candidates(Instant::now()) {
                        Ok(list) => list,
                        Err(err2) => {
                            return Err(if used_stale_fallback {
                                annotate_stale_snapshot_error(
                                    err2,
                                    stale_fallback_reason.as_deref(),
                                )
                            } else {
                                err2
                            });
                        }
                    }
                } else {
                    return Err(if used_stale_fallback {
                        annotate_stale_snapshot_error(err, stale_fallback_reason.as_deref())
                    } else {
                        err
                    });
                }
            }
        };

        let untried_count = candidates
            .iter()
            .filter(|c| !tried.contains(&c.server_key()))
            .count();
        let Some(candidate) = candidates
            .into_iter()
            .find(|c| !tried.contains(&c.server_key()))
        else {
            break;
        };

        // Recompute `now` and remaining budget AFTER any in-loop refresh so
        // synchronous refresh latency never produces an already-expired
        // `candidate_deadline` that falsely penalizes the top-ranked replica.
        let dial_now = Instant::now();
        let dial_rem = walk_deadline.saturating_duration_since(dial_now);
        if dial_rem.is_zero() {
            break;
        }

        let key = candidate.server_key();
        tried.insert(key.clone());
        dials = dials.saturating_add(1);

        let candidate_budget = split_linear_budget(dial_rem, untried_count.max(1));
        let candidate_deadline = dial_now
            .checked_add(candidate_budget)
            .map_or(walk_deadline, |d| d.min(walk_deadline));

        let roots_reloader = Arc::clone(disc.roots_reloader());
        let mut connected = connect_discovered_server(
            cfg,
            &candidate,
            &roots_reloader,
            &mut disc.addr_offset,
            &upgrade_headers,
            candidate_deadline,
            walk_deadline,
            &walk_abort,
        );

        // Mirror static 401 token-provider rotation retry on one endpoint.
        if matches!(&connected, Err(err) if err.upgrade_401_allows_token_refresh())
            && !auth_rotation_retry_used
            && cfg.token_provider.is_some()
            && dials < MAX_DISCOVERY_DIALS_PER_WALK
        {
            auth_rotation_retry_used = true;
            if let Some(fork) = disc.latched_fork() {
                return Err(fork);
            }
            if walk_abort.is_aborted() {
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "discovery reader connect cancelled",
                ));
            }
            if ensure_walk_deadline(Some(walk_deadline)).is_err() {
                if let Err(err) = connected {
                    return Err(err);
                }
            } else {
                let rotated_headers = match crate::token_provider::with_rejected_credential(
                    authorization_header(&upgrade_headers),
                    || upgrade_headers_for_walk(cfg, Some(walk_deadline), Some(&walk_abort)),
                ) {
                    Ok(headers) => headers,
                    Err(error) if is_walk_deadline_cutoff(&error) => {
                        return match connected {
                            Err(auth_error) => Err(auth_error),
                            Ok(_) => Err(error),
                        };
                    }
                    Err(error) => {
                        if let Some(fork) = disc.latched_fork() {
                            return Err(fork);
                        }
                        return Err(error);
                    }
                };
                if let Some(fork) = disc.latched_fork() {
                    return Err(fork);
                }
                if walk_abort.is_aborted() {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "discovery reader connect cancelled",
                    ));
                }
                if ensure_walk_deadline(Some(walk_deadline)).is_err() {
                    return match connected {
                        Err(auth_error) => Err(auth_error),
                        Ok(_) => Err(Error::new(ErrorCode::SocketError, WALK_DEADLINE_CUTOFF_MSG)),
                    };
                }
                if authorization_header(&rotated_headers) != authorization_header(&upgrade_headers)
                {
                    upgrade_headers = rotated_headers;
                    dials = dials.saturating_add(1);
                    connected = connect_discovered_server(
                        cfg,
                        &candidate,
                        &roots_reloader,
                        &mut disc.addr_offset,
                        &upgrade_headers,
                        walk_deadline,
                        walk_deadline,
                        &walk_abort,
                    );
                }
            }
        }

        match connected {
            Ok((mut transport, server_info)) => {
                if let Some(fork) = disc.latched_fork() {
                    transport.close_in_place();
                    return Err(fork);
                }
                if walk_abort.is_aborted() {
                    transport.close_in_place();
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "discovery reader connect cancelled",
                    ));
                }
                if let Some(info) = server_info.as_ref() {
                    disc.router
                        .record_observed_zone(&key, info.zone_id.as_deref());
                }
                disc.router.record_success(&key);
                return Ok(DiscoveryWalkOutcome {
                    server: candidate,
                    transport,
                    server_info,
                    dials,
                });
            }
            Err(err) => {
                if let Some(fork) = disc.latched_fork() {
                    return Err(fork);
                }
                if is_discovery_walk_terminal(&err) {
                    return Err(err);
                }
                if err.code() == ErrorCode::RoleMismatch {
                    let reject = err.upgrade_reject();
                    let transient = reject.is_some_and(|r| r.is_transient());
                    if let Some(r) = reject {
                        disc.router.record_observed_zone(&key, r.zone.as_deref());
                    }
                    disc.router
                        .record_role_reject(&key, transient, Instant::now());
                    last_role_mismatch = Some(err);

                    // Run at most one single-flight refresh per connect walk on
                    // HTTP 421 or SERVER_INFO role/strict-zone mismatch.
                    if !refresh_used_this_walk {
                        run_refresh(
                            disc,
                            &mut has_prior_snapshot,
                            &mut used_stale_fallback,
                            &mut stale_fallback_reason,
                            &mut refresh_used_this_walk,
                        )?;
                    }
                } else {
                    disc.router.record_transport_error(&key, Instant::now());
                    last_transport_err = Some(err);
                }
            }
        }
    }

    if dials == 0
        && last_role_mismatch.is_none()
        && last_transport_err.is_none()
        && failover_budget_deadline.is_some()
        && walk_deadline_passed(Some(walk_deadline))
        && (!used_stale_fallback || has_prior_failover_err)
    {
        return Err(Error::new(ErrorCode::SocketError, WALK_DEADLINE_CUTOFF_MSG));
    }

    let final_err = last_role_mismatch
        .or(last_transport_err)
        .unwrap_or_else(|| {
            fmt!(
                ConnectTimeout,
                "all discovered servers unreachable within connect budget (dials={})",
                dials
            )
        });
    if used_stale_fallback {
        return Err(annotate_stale_snapshot_error(
            final_err,
            stale_fallback_reason.as_deref(),
        ));
    }
    Err(final_err)
}

/// The `Authorization` header value from an upgrade header set, if present.
/// Used to tell a rotated credential from an unchanged one after a 401.
fn authorization_header<'a>(
    headers: &'a [(&'static str, zeroize::Zeroizing<String>)],
) -> Option<&'a str> {
    headers
        .iter()
        .find_map(|(name, value)| (*name == "Authorization").then_some(value.as_str()))
}

/// Error codes that end an endpoint walk at once rather than move on to the
/// next endpoint: credentials are cluster-wide, and so are configuration and
/// a server too old for this client (spec §6 / §11.9.3). See
/// [`walk_via_tracker`].
const WALK_TERMINAL_CODES: [ErrorCode; 3] = [
    ErrorCode::ConfigError,
    ErrorCode::UnsupportedServer,
    ErrorCode::AuthError,
];

/// The error for an operation on a Reader whose connection was torn down.
fn connection_closed_error() -> Error {
    fmt!(
        SocketError,
        "Reader connection is closed: a cursor was dropped before being fully read, a stream \
         error ended the connection, or a mid-query failover gave up. After a failover gives \
         up, the next execute() reconnects. Otherwise, to keep the connection reusable, drain \
         each cursor (call next_batch() until it returns None) or call cursor.cancel() before \
         dropping it; or open a fresh Reader."
    )
}

const WALK_DEADLINE_CUTOFF_MSG: &str =
    "failover deadline expired during endpoint or credential resolution";

fn walk_deadline_passed(deadline: Option<std::time::Instant>) -> bool {
    deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
}

fn ensure_walk_deadline(deadline: Option<std::time::Instant>) -> Result<()> {
    if walk_deadline_passed(deadline) {
        return Err(Error::new(ErrorCode::SocketError, WALK_DEADLINE_CUTOFF_MSG));
    }
    Ok(())
}

/// Whether a walk failed only because the failover deadline stopped it before
/// it dialled an endpoint (see [`ensure_walk_deadline`]).
fn is_walk_deadline_cutoff(error: &Error) -> bool {
    error.code() == ErrorCode::SocketError && error.msg() == WALK_DEADLINE_CUTOFF_MSG
}

/// Resolve the upgrade headers for one walk, bounded by the failover deadline.
///
/// When the deadline cancels the provider acquisition before it answered, the
/// result is reported as the walk-deadline cutoff it is (see
/// [`is_walk_deadline_cutoff`]), not as a transport "shutting down": the
/// caller then keeps what an earlier walk found, such as a `RoleMismatch`.
fn upgrade_headers_for_walk(
    cfg: &ReaderConfig,
    deadline: Option<std::time::Instant>,
    abort: Option<&LookupAbortHandle>,
) -> Result<Vec<(&'static str, zeroize::Zeroizing<String>)>> {
    if abort.is_some_and(|a| a.is_aborted()) {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "discovery reader connect cancelled",
        ));
    }
    let result = match (deadline, abort) {
        (Some(deadline), Some(abort)) => cfg
            .upgrade_headers_until(|| abort.is_aborted() || std::time::Instant::now() >= deadline),
        (Some(deadline), None) => {
            cfg.upgrade_headers_until(|| std::time::Instant::now() >= deadline)
        }
        (None, Some(abort)) => cfg.upgrade_headers_until(|| abort.is_aborted()),
        (None, None) => cfg.upgrade_headers(),
    }
    .map(|headers| {
        headers
            .into_iter()
            .map(|(name, value)| (name, zeroize::Zeroizing::new(value)))
            .collect()
    });
    if abort.is_some_and(|a| a.is_aborted()) {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "discovery reader connect cancelled",
        ));
    }
    match result {
        Err(error)
            if crate::token_provider::is_provider_shutdown_error(&error)
                && walk_deadline_passed(deadline) =>
        {
            Err(Error::new(ErrorCode::SocketError, WALK_DEADLINE_CUTOFF_MSG))
        }
        result => result,
    }
}

/// Walk the tracker until either an endpoint accepts or the round is
/// exhausted. Shared between [`Reader::from_config`] (initial connect)
/// and [`Reader::reconnect_with_failover`] (mid-query failover).
///
/// `allow_reset_pass`: when `true`, on exhaustion call
/// `tracker.begin_round(forget=true)` once and walk the list one more
/// time (failover.md §11.9.3). Initial connect passes `false` (the
/// tracker is fresh — every host already starts at `Unknown` and a
/// second pass would be a no-op anyway).
///
/// `terminal_codes`: error codes that abort the walk immediately
/// rather than being recorded into the tracker. Both callers pass
/// `[ConfigError, UnsupportedServer, AuthError]` — `AuthError` is
/// cluster-wide (credentials don't differ per host); the others are
/// build-level (client built without a feature the server requires)
/// or config-level (bad URL / unresolved name). Retrying every host
/// against any of these floods server logs without recovery, so the
/// walk bails on the first occurrence per spec §6 / §11.9.3.
fn walk_via_tracker(
    tracker: &mut HostHealthTracker,
    cfg: &ReaderConfig,
    allow_reset_pass: bool,
    terminal_codes: &[ErrorCode],
    deadline: Option<std::time::Instant>,
) -> Result<WalkOutcome> {
    // Reset the within-round attempted bits. Topology classifications
    // accumulated by prior Executes are preserved (the within-outage
    // reset per failover.md §11.9.2). The fall-through pass below is
    // what re-evaluates stale classifications.
    tracker.begin_round(false);
    // Resolve the fallible token provider once for this whole endpoint walk,
    // before DNS or TCP work. A successful token is cluster-wide and can be
    // reused across endpoints in the walk; a failed provider must not create
    // and immediately discard one socket per endpoint (or twice per endpoint
    // when the reconnect fall-through pass runs). The next outer reconnect
    // round calls this function again and therefore polls the provider afresh.
    let mut upgrade_headers = upgrade_headers_for_walk(cfg, deadline, None)?;
    // Provider resolution during failover is isolated and cancellation-aware.
    // Re-check immediately afterwards so a result racing the deadline is never
    // followed by endpoint dials or a second credential resolution. A static
    // credential performs no blocking provider work and keeps the historical
    // admitted-walk deadline semantics.
    if cfg.token_provider.is_some() {
        ensure_walk_deadline(deadline)?;
    }
    let mut auth_rotation_retry_used = false;
    let mut last_role_mismatch: Option<Error> = None;
    let mut last_transport_err: Option<Error> = None;
    let mut retried_after_reset = false;
    let mut dials: u32 = 0;
    loop {
        let idx = match tracker.pick_next() {
            Some(i) => i,
            None => {
                if allow_reset_pass && !retried_after_reset {
                    // Failover.md §11.9.3 fall-through reset: give
                    // stale `TransientReject` / `TopologyReject` hosts
                    // from prior outages another shot before declaring
                    // the entire walk failed. Only one reset, then fail.
                    tracker.begin_round(true);
                    retried_after_reset = true;
                    continue;
                }
                break;
            }
        };
        dials = dials.saturating_add(1);
        let mut connected = Reader::connect_endpoint(cfg, idx, &upgrade_headers);
        // A valid credential can expire during endpoint setup. On one definite
        // 401, ask only a rotating provider for a fresh header and replay this
        // same endpoint once when the value changed. Endpoint failover still
        // reuses one cluster-wide credential and all other auth failures remain
        // terminal, including a 401 whose Bearer challenge names an error other
        // than `invalid_token` (spec §8.2).
        if matches!(&connected, Err(err) if err.upgrade_401_allows_token_refresh())
            && !auth_rotation_retry_used
            && cfg.token_provider.is_some()
        {
            auth_rotation_retry_used = true;
            if let Err(deadline_err) = ensure_walk_deadline(deadline) {
                // The endpoint has already answered 401. There is no time to
                // fetch another credential, but replacing that definite auth
                // rejection with a deadline error would make failover report
                // the earlier socket failure instead.
                if let Err(err) = connected {
                    return Err(err);
                }
                return Err(deadline_err);
            }
            // Name the rejected token, so a cache-first provider such as
            // `OidcDeviceAuth` refreshes it rather than handing it back.
            let rotated_headers = match crate::token_provider::with_rejected_credential(
                authorization_header(&upgrade_headers),
                || upgrade_headers_for_walk(cfg, deadline, None),
            ) {
                Ok(headers) => headers,
                Err(error) if is_walk_deadline_cutoff(&error) => {
                    // A refresh cut off by the deadline cannot undo the 401
                    // already returned by this endpoint. Otherwise an older
                    // socket/role failure wins at the reconnect boundary.
                    return match connected {
                        Err(auth_error) => Err(auth_error),
                        Ok(_) => Err(error),
                    };
                }
                Err(error) => return Err(error),
            };
            if let Err(deadline_error) = ensure_walk_deadline(deadline) {
                // A provider can finish just as the deadline passes. In that
                // race we still have an observed 401, not a transport timeout.
                return match connected {
                    Err(auth_error) => Err(auth_error),
                    Ok(_) => Err(deadline_error),
                };
            }
            if authorization_header(&rotated_headers) != authorization_header(&upgrade_headers) {
                upgrade_headers = rotated_headers;
                dials = dials.saturating_add(1);
                connected = Reader::connect_endpoint(cfg, idx, &upgrade_headers);
            }
        }
        match connected {
            Ok(session) => {
                // Update zone tier from `SERVER_INFO.zone_id` when the
                // server advertised one (gated by `CAP_ZONE`). `record_zone`
                // with `None`/empty is a no-op, so passing the field
                // unconditionally is safe even when the server advertised
                // no zone (CAP_ZONE=0).
                if let Some(info) = session.server_info.as_ref() {
                    tracker.record_zone(idx, info.zone_id.as_deref());
                }
                tracker.record_success(idx);
                return Ok(WalkOutcome { session, dials });
            }
            Err(e) => {
                let code = e.code();
                if terminal_codes.contains(&code) {
                    // Hard error (config, unsupported server, auth).
                    // Bail out before recording into the tracker;
                    // there's no point preserving classifications when
                    // the walk is about to fail outright.
                    return Err(e);
                }
                match code {
                    ErrorCode::RoleMismatch => {
                        // Pull the role/zone bytes out of `UpgradeReject`
                        // (set by both the SERVER_INFO target-mismatch path
                        // and the `421 + X-QuestDB-Role` upgrade-reject path
                        // in transport.rs). A mismatch with no
                        // `UpgradeReject` (the no-SERVER_INFO guard)
                        // defaults to topological.
                        let reject = e.upgrade_reject();
                        let transient = reject.is_some_and(|r| r.is_transient());
                        if let Some(r) = reject {
                            tracker.record_zone(idx, r.zone.as_deref());
                        }
                        tracker.record_role_reject(idx, transient);
                        last_role_mismatch = Some(e);
                    }
                    _ => {
                        tracker.record_transport_error(idx);
                        last_transport_err = Some(e);
                    }
                }
            }
        }
    }
    // Walk exhausted (and reset pass, if any, exhausted too). Prefer
    // surfacing the last RoleMismatch (carries `UpgradeReject` with the
    // advertised role + zone, useful for diagnosing "no endpoint
    // matched target=") over a generic transport flop.
    if let Some(e) = last_role_mismatch {
        return Err(e);
    }
    Err(last_transport_err
        .unwrap_or_else(|| fmt!(SocketError, "all {} endpoints unreachable", cfg.addrs.len())))
}

/// Read one frame off a fresh transport and expect `SERVER_INFO`.
/// Called once per successful upgrade. Uses throwaway dict / schema /
/// zstd scratch since `SERVER_INFO` itself
/// never carries symbols, schemas, or compressed payload — those state
/// machines only kick in once the Reader is assembled and starts
/// pulling `RESULT_BATCH` frames.
///
/// Bounded by `timeout` (sourced from
/// [`ReaderConfig::server_info_timeout_ms`], default 5 s per
/// failover.md §1.1). The `auth_timeout_ms` knob covers the HTTP
/// upgrade-response read only, and a server that accepts the upgrade
/// but then never sends the `SERVER_INFO` binary frame would
/// otherwise stall the connect indefinitely. The timeout is applied
/// as a TCP read deadline; on expiry the underlying read surfaces as
/// an `io::ErrorKind::WouldBlock` / `TimedOut` and tungstenite
/// renders it as `Error::Io` — which the transport mapper classifies
/// as `SocketError` (failover-eligible so the walk continues to the
/// next host).
///
/// The deadline is cleared on the way out so subsequent
/// `Cursor::next_batch` reads (which can legitimately block for as
/// long as the server takes to plan and execute the query) aren't
/// subject to it.
fn read_server_info_frame(transport: &mut WsTransport, timeout: Duration) -> Result<ServerInfo> {
    transport.set_read_timeout(Some(timeout));
    let result = transport.read_frame();
    transport.set_read_timeout(None);
    let (header, payload) = result?;
    decode_server_info_frame(header, &payload)
}

fn decode_server_info_frame(
    header: crate::egress::wire::header::FrameHeader,
    payload: &bytes::Bytes,
) -> Result<ServerInfo> {
    let mut dict = SymbolDict::new();
    let mut query_schema: Option<Schema> = None;
    let mut zstd_scratch = ZstdScratch::new();
    let event = decode_frame(
        header,
        payload,
        &mut dict,
        &mut query_schema,
        &mut zstd_scratch,
    )?;
    match event {
        ServerEvent::ServerInfo(info) => Ok(info),
        other => Err(fmt!(
            ProtocolError,
            "expected SERVER_INFO as the first frame, got {:?}",
            std::mem::discriminant(&other)
        )),
    }
}

/// Substrings QuestDB uses for the transient "the cached query plan no
/// longer matches the table's current metadata version" condition. The
/// server raises it (as `INTERNAL_ERROR`, `0x06`) when an async
/// `ALTER TABLE ... ALTER COLUMN TYPE` bumps a table's metadata version
/// between a SELECT's compilation and its execution. The wire has no
/// dedicated "retryable" status — every transient server fault is folded
/// into `INTERNAL_ERROR` — so the condition is identified by message text,
/// matched case-insensitively. Kept lowercase so the match is a plain
/// `contains` against the lowercased server message.
const STALE_PLAN_PATTERNS: [&str; 2] = [
    "cached query plan cannot be used",
    "table schema has changed",
];

/// True when a server `QUERY_ERROR` is the transient stale-cached-plan
/// fault that [`Cursor::next_batch`] recovers from by transparently
/// re-issuing the query. Gated on `INTERNAL_ERROR` so a genuinely
/// different error that merely echoes the text in its message can't be
/// silently swallowed.
fn is_stale_plan_error(status: crate::egress::wire::msg_kind::StatusCode, message: &str) -> bool {
    use crate::egress::wire::msg_kind::StatusCode as S;
    if status != S::InternalError {
        return false;
    }
    let lower = message.to_ascii_lowercase();
    STALE_PLAN_PATTERNS.iter().any(|p| lower.contains(p))
}

fn map_server_status(
    status: crate::egress::wire::msg_kind::StatusCode,
    message: String,
) -> crate::Error {
    use crate::ErrorCode as C;
    use crate::egress::wire::msg_kind::StatusCode as S;
    let code = match status {
        S::SchemaMismatch => C::ServerSchemaMismatch,
        S::ParseError => C::ServerParseError,
        S::InternalError => C::ServerInternalError,
        S::SecurityError => C::ServerSecurityError,
        S::Cancelled => C::Cancelled,
        S::LimitExceeded => C::ServerLimitExceeded,
        S::QueryTimeout => C::QueryTimeout,
    };
    crate::Error::new(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ReaderStats` lives behind `Arc` so the FFI handle can clone it
    /// once and read counters without touching the `UnsafeCell<Reader>`
    /// that owns the Reader. This test pins the contract that writes
    /// through one clone are observable through any other — the
    /// premise the FFI relies on for `_bytes_received` / `_read_ns` /
    /// etc. to return up-to-date values without crossing the cell.
    #[test]
    fn reader_stats_arc_clones_share_storage() {
        let stats = Arc::new(ReaderStats::default());
        let alias = Arc::clone(&stats);
        stats.bytes_received.fetch_add(42, Ordering::Relaxed);
        stats.credit_granted_total.fetch_add(7, Ordering::Relaxed);
        stats.read_ns.fetch_add(1_000, Ordering::Relaxed);
        stats.decode_ns.fetch_add(500, Ordering::Relaxed);
        assert_eq!(alias.bytes_received.load(Ordering::Relaxed), 42);
        assert_eq!(alias.credit_granted_total.load(Ordering::Relaxed), 7);
        assert_eq!(alias.read_ns.load(Ordering::Relaxed), 1_000);
        assert_eq!(alias.decode_ns.load(Ordering::Relaxed), 500);
        // Reset via the inner Reader's API is visible through the
        // FFI's clone too (the contract of `qwp_reader_reset_timing`).
        alias.read_ns.store(0, Ordering::Relaxed);
        alias.decode_ns.store(0, Ordering::Relaxed);
        assert_eq!(stats.read_ns.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decode_ns.load(Ordering::Relaxed), 0);
    }

    /// Anchors `REQUEST_ID_OFFSET` to the actual `QueryRequest::encode`
    /// output. The failover-replay path in `Cursor::failover_reconnect_and_replay`
    /// patches `[REQUEST_ID_OFFSET..+8]` of the stashed encoded request
    /// to substitute a fresh request_id; if `encode` ever grows a prefix,
    /// the constant must move with it. This test fails red on any layout
    /// drift before the runtime guard in `execute()` would.
    #[test]
    fn request_id_offset_matches_encoder_layout() {
        const RID: i64 = 0x0123_4567_89AB_CDEF;
        let req = QueryRequest::builder("SELECT 1")
            .request_id(RID)
            .build()
            .expect("build");
        let mut buf = Vec::new();
        req.encode(&mut buf).expect("encode");

        assert!(buf.len() >= REQUEST_ID_OFFSET + 8);
        assert_eq!(buf[0], MsgKind::QueryRequest.as_u8());
        let mut id_bytes = [0u8; 8];
        id_bytes.copy_from_slice(&buf[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8]);
        assert_eq!(i64::from_le_bytes(id_bytes), RID);
    }

    /// Confirm `patch_request_id` mutates the request_id span and
    /// preserves every other byte, on both the unique-owner fast path
    /// and the shared-owner fallback path. This is what makes
    /// failover-replay zero-copy on the body: the multi-MB tail must
    /// be byte-identical to the original after a patch.
    #[test]
    fn patch_request_id_preserves_body_and_updates_id() {
        const OLD_RID: i64 = 0x1111_2222_3333_4444;
        const NEW_RID: i64 = 0x5555_6666_7777_8888;
        // Build a realistic encoded request so the test exercises the
        // same layout the production replay path patches.
        let req = QueryRequest::builder("SELECT * FROM big_table WHERE x > $1")
            .request_id(OLD_RID)
            .build()
            .expect("build");
        let mut original = Vec::with_capacity(64);
        req.encode(&mut original).expect("encode");
        let original = Bytes::from(original);

        // Unique-owner fast path: only this Bytes references the buffer,
        // so try_into_mut succeeds and the patch is in-place.
        let patched = patch_request_id(original.clone(), NEW_RID);
        // The cloned `original` we kept around drops at scope end; the
        // call above received its own clone which write_message would
        // consume. Verify the returned Bytes carries the new id.
        assert_eq!(patched[0], MsgKind::QueryRequest.as_u8());
        let mut id_bytes = [0u8; 8];
        id_bytes.copy_from_slice(&patched[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8]);
        assert_eq!(i64::from_le_bytes(id_bytes), NEW_RID);
        // Body before and after the request_id span is byte-identical.
        assert_eq!(
            &patched[..REQUEST_ID_OFFSET],
            &original[..REQUEST_ID_OFFSET]
        );
        assert_eq!(
            &patched[REQUEST_ID_OFFSET + 8..],
            &original[REQUEST_ID_OFFSET + 8..]
        );

        // Shared-owner fallback: hold an extra clone alive across the
        // call so try_into_mut returns Err and patch_request_id falls
        // back to BytesMut::from(&shared[..]). Same correctness.
        let _hold = patched.clone();
        let patched_again = patch_request_id(patched, OLD_RID);
        let mut id_bytes = [0u8; 8];
        id_bytes.copy_from_slice(&patched_again[REQUEST_ID_OFFSET..REQUEST_ID_OFFSET + 8]);
        assert_eq!(i64::from_le_bytes(id_bytes), OLD_RID);
    }

    /// The flag word `execute()` derives from the capability bits. Pinned
    /// here as a truth table so the cap-gating cannot regress into
    /// "always send" (which an older server rejects) or "never send".
    #[test]
    fn query_flag_derivation_matrix() {
        use crate::egress::wire::capabilities::{CAP_QUERY_FLAGS, CAP_QUERY_TIMEOUT, CAP_ZONE};

        /// `None` = execute() must fail fast.
        fn derive(caps: u32, reset_dict: bool, timeout_ms: u64) -> Option<u64> {
            derive_query_flags(caps, reset_dict, timeout_ms).ok()
        }

        let both = CAP_QUERY_FLAGS | CAP_QUERY_TIMEOUT;

        // No timeout requested: unchanged behaviour on every server.
        assert_eq!(derive(0, false, 0), Some(0));
        assert_eq!(
            derive(0, true, 0),
            Some(0),
            "no caps -> dict reset degrades"
        );
        assert_eq!(
            derive(CAP_QUERY_FLAGS, true, 0),
            Some(QUERY_FLAG_RESET_DICT)
        );

        // Timeout requested against a capable server.
        assert_eq!(derive(both, false, 1_000), Some(QUERY_FLAG_TIMEOUT));
        assert_eq!(
            derive(both, true, 1_000),
            Some(QUERY_FLAG_RESET_DICT | QUERY_FLAG_TIMEOUT),
            "both bits ride in one flags word"
        );
        assert_eq!(
            derive(both | CAP_ZONE, false, 1_000),
            Some(QUERY_FLAG_TIMEOUT),
            "unrelated capability bits must not disturb the derivation"
        );

        // Timeout requested against a server that cannot honour it.
        assert_eq!(derive(0, false, 1_000), None, "no capabilities at all");
        assert_eq!(
            derive(CAP_QUERY_FLAGS, false, 1_000),
            None,
            "flags trailer but no timeout support"
        );
        assert_eq!(
            derive(CAP_QUERY_TIMEOUT, false, 1_000),
            None,
            "timeout bit without the flags trailer it rides in"
        );
    }

    #[test]
    fn missing_timeout_capability_is_unsupported_server_not_query_timeout() {
        use crate::egress::wire::capabilities::{CAP_QUERY_FLAGS, CAP_QUERY_TIMEOUT};

        for caps in [0, CAP_QUERY_FLAGS, CAP_QUERY_TIMEOUT] {
            let err = require_query_timeout(caps, 1_000).expect_err("must refuse");
            assert_eq!(
                err.code(),
                ErrorCode::UnsupportedServer,
                "caps 0x{caps:08X}"
            );
            assert!(err.msg().contains("CAP_QUERY_TIMEOUT"), "{}", err.msg());
            assert!(err.msg().contains("query.timeout"), "{}", err.msg());
        }
        assert!(require_query_timeout(CAP_QUERY_FLAGS | CAP_QUERY_TIMEOUT, 1_000).is_ok());
        assert!(require_query_timeout(0, 0).is_ok());
    }

    /// A timeout error must never be in-doubt-free silence: a write that
    /// timed out may still land, so the code has to be distinguishable
    /// from a cancel and from a server limit.
    #[test]
    fn query_timeout_is_its_own_code() {
        use crate::egress::wire::msg_kind::StatusCode as S;
        let timeout = map_server_status(S::QueryTimeout, "too slow".to_string());
        assert_eq!(timeout.code(), ErrorCode::QueryTimeout);
        assert_ne!(timeout.code(), ErrorCode::Cancelled);
        assert_ne!(timeout.code(), ErrorCode::ServerLimitExceeded);
        assert_eq!(timeout.msg(), "too slow");
    }

    /// Exhaustively pin `is_failover_eligible` against every
    /// `ErrorCode` variant. The function is a single `matches!` arm
    /// today; this guards against (a) silently dropping an arm
    /// during a refactor, (b) accidentally promoting a hard error
    /// (auth, config) into the eligible set, which would make the
    /// failover loop bounce off identical-failure endpoints. Adding
    /// a new `ErrorCode` variant later forces this test to be
    /// updated — that's the point.
    #[test]
    fn is_failover_eligible_matrix() {
        use ErrorCode::*;
        // Eligible: every transport-level failure that may differ
        // between endpoints, plus RoleMismatch (soft skip).
        for code in [
            SocketError,
            ConnectTimeout,
            HandshakeError,
            TlsError,
            ProtocolError,
            CouldNotResolveAddr,
            RoleMismatch,
            DiscoveryUnavailable,
            NoEligibleServer,
        ] {
            let err = Error::new(code, "test");
            assert!(
                is_failover_eligible(&err),
                "{:?} must be failover-eligible",
                code
            );
        }
        // Provenance-qualified non-eligible errors: coordinator TLS and discovery ProtocolError.
        assert!(!is_failover_eligible(
            &Error::new(TlsError, "coord tls").with_coordinator_tls_error()
        ));
        assert!(!is_failover_eligible(
            &Error::new(ProtocolError, "disc proto").with_discovery_protocol_error()
        ));
        assert!(!is_failover_eligible(
            &Error::new(ProtocolError, "raft fork").with_raft_history_fork()
        ));
        // Not eligible: failures that signal a hard problem
        // (credentials, config, server build) which would fail
        // identically on every endpoint, OR are client-side
        // validation errors / server-reported terminals that aren't
        // about transport.
        for code in [
            ConfigError,
            InvalidApiCall,
            AuthError,
            UnsupportedServer,
            InvalidUtf8,
            InvalidBind,
            ServerSchemaMismatch,
            ServerParseError,
            ServerInternalError,
            ServerSecurityError,
            LimitExceeded,
            ServerLimitExceeded,
            Cancelled,
            DiscoveryRefused,
            ManagedHandshakeRefused,
            // A timeout is the server having done exactly what it was
            // told. Replaying it on another endpoint would re-run the
            // work under the same budget and, for a write, risk applying
            // a statement the first attempt may already have applied.
            QueryTimeout,
        ] {
            let err = Error::new(code, "test");
            assert!(
                !is_failover_eligible(&err),
                "{:?} must NOT be failover-eligible",
                code
            );
        }
    }

    /// Pin the `StatusCode` → `ErrorCode` mapping. Every server-reported
    /// terminal status maps to a distinct `ErrorCode`; a refactor that
    /// merges two arms (e.g. lumps `LimitExceeded` and `InternalError`
    /// together) would silently swallow useful per-status discrimination.
    /// Adding a new `StatusCode` variant later forces this test to be
    /// updated — that's the point.
    #[test]
    fn map_server_status_matrix() {
        use crate::egress::wire::msg_kind::StatusCode as S;
        use ErrorCode as C;

        let cases: &[(S, C)] = &[
            (S::SchemaMismatch, C::ServerSchemaMismatch),
            (S::ParseError, C::ServerParseError),
            (S::InternalError, C::ServerInternalError),
            (S::SecurityError, C::ServerSecurityError),
            (S::Cancelled, C::Cancelled),
            (S::LimitExceeded, C::ServerLimitExceeded),
            (S::QueryTimeout, C::QueryTimeout),
        ];

        for (status, expected_code) in cases {
            let err = map_server_status(*status, "msg".to_string());
            assert_eq!(
                err.code(),
                *expected_code,
                "status {:?} should map to {:?}",
                status,
                expected_code
            );
            assert_eq!(err.msg(), "msg");
        }

        // Sanity: each ErrorCode in the table is unique. If two
        // statuses ever collapse to the same code, this assertion
        // surfaces it — the matrix above could be wrong-but-passing if
        // both sides changed in lockstep.
        let mut seen = std::collections::HashSet::new();
        for (_, code) in cases {
            assert!(
                seen.insert(*code),
                "ErrorCode {:?} mapped from two distinct StatusCode values",
                code
            );
        }
    }

    /// Pin `prefer_over_trigger`: the failover loop surfaces these
    /// codes in place of the original transport `trigger` because
    /// they tell the user *what to fix* (credentials, topology,
    /// server build, config). Bouncing through the matrix locks the
    /// predicate so a refactor that drops `UnsupportedServer` or
    /// `ConfigError` from the preferred set goes red.
    #[test]
    fn prefer_over_trigger_matrix() {
        use ErrorCode::*;
        for code in [
            AuthError,
            RoleMismatch,
            ConfigError,
            UnsupportedServer,
            HandshakeError,
            TlsError,
        ] {
            let err = Error::new(code, "test");
            assert!(
                prefer_over_trigger(&err),
                "{:?} must be preferred over the trigger",
                code
            );
        }
        // Generic transport flops, decode failures, and client-side
        // validation errors are NOT more diagnostic than the trigger
        // — keep the original cause-of-death in those cases.
        for code in [
            SocketError,
            ProtocolError,
            CouldNotResolveAddr,
            InvalidApiCall,
            InvalidUtf8,
            InvalidBind,
            ServerInternalError,
            Cancelled,
        ] {
            let err = Error::new(code, "test");
            assert!(
                !prefer_over_trigger(&err),
                "{:?} must NOT be preferred over the trigger",
                code
            );
        }
        // A provider contract violation never reaches the walk as
        // `InvalidApiCall`: `classify_provider_error` re-codes it to a terminal
        // `ConfigError`, which is preferred above.
        let provider = crate::token_provider::TokenProvider::new(|| {
            Err::<String, _>(Error::new(
                InvalidApiCall,
                "provider callback contract violated",
            ))
        });
        let invalid_call = provider.bearer_header().unwrap_err();
        assert_eq!(invalid_call.code(), ConfigError);
        assert!(prefer_over_trigger(&invalid_call));
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn structured_oidc_socket_error_is_preferred_over_trigger() {
        let err = Error::from(crate::oidc::OidcError::interaction_required("sign in"))
            .reclassified(ErrorCode::SocketError, "token provider failed");

        assert!(prefer_over_trigger(&err));
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn failover_deadline_context_preserves_oidc_detail() {
        let original = Error::from(crate::oidc::OidcError::interaction_required("sign in"))
            .reclassified(ErrorCode::SocketError, "token provider failed");

        let err = failover_deadline_exhausted_error(25, 2, Some(original));

        assert_eq!(err.code(), ErrorCode::SocketError);
        assert!(err.msg().contains("wall-clock budget exhausted"));
        assert!(err.msg().contains("last error: token provider failed"));
        assert_eq!(
            err.oidc_error().map(crate::oidc::OidcError::kind),
            Some(crate::oidc::OidcErrorKind::InteractionRequired)
        );
    }

    #[test]
    fn failover_deadline_abandons_a_blocked_token_provider() {
        let cfg = ReaderConfig::from_conf("ws::addr=localhost:9000;")
            .unwrap()
            .token_provider(|| {
                std::thread::sleep(Duration::from_millis(250));
                Ok::<_, Error>("token".to_string())
            })
            .unwrap();
        let start = std::time::Instant::now();
        let error = upgrade_headers_for_walk(
            &cfg,
            Some(std::time::Instant::now() + Duration::from_millis(20)),
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::SocketError);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "failover waited for the synchronous provider past its deadline"
        );
    }

    #[test]
    fn tracker_walk_rejects_work_after_the_execute_deadline() {
        let expired = std::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let error = ensure_walk_deadline(Some(expired)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::SocketError);
        assert!(error.msg().contains("failover deadline expired"));
        assert!(ensure_walk_deadline(None).is_ok());
    }

    /// Pin the exponential base schedule without measuring wall-clock
    /// time. Socket setup and scheduler delays are unrelated to the
    /// configured backoff, so elapsed-time integration assertions can
    /// fail even when this progression is correct.
    #[test]
    fn failover_budget_backoff_base_grows_and_caps() {
        let mut budget = FailoverBudget {
            reconnect_rounds_remaining: 9,
            next_backoff_ms: 10,
            deadline: None,
        };
        let observed: [u64; 9] = std::array::from_fn(|_| {
            let base = budget.next_backoff_ms;
            budget.advance_backoff(20);
            base
        });
        assert_eq!(observed, [10, 20, 20, 20, 20, 20, 20, 20, 20]);

        let mut disabled = FailoverBudget {
            reconnect_rounds_remaining: 1,
            next_backoff_ms: 0,
            deadline: None,
        };
        disabled.advance_backoff(20);
        assert_eq!(disabled.next_backoff_ms, 0);
    }

    /// Exercise the production call path without using elapsed time as
    /// an oracle. The configured bases keep the real sleeps at 0–1 ms;
    /// scheduler oversleep can delay the test but cannot change its
    /// state assertions.
    #[test]
    fn before_reconnect_round_applies_configured_backoff_cap() {
        let cfg = ReaderConfig::from_conf(concat!(
            "ws::addr=localhost:9000;",
            "failover_max_attempts=4;",
            "failover_backoff_initial_ms=1;",
            "failover_backoff_max_ms=2"
        ))
        .unwrap();
        let mut budget = FailoverBudget::new(&cfg);
        let mut rng = FailoverRng { state: 0 };

        let observed: [u64; 3] = std::array::from_fn(|_| {
            budget.before_reconnect_round(&cfg, &mut rng).unwrap();
            budget.next_backoff_ms
        });
        assert_eq!(observed, [2, 2, 2]);
        assert_eq!(budget.reconnect_rounds_remaining, 0);
        assert_eq!(
            budget.before_reconnect_round(&cfg, &mut rng),
            Err(FailoverBudgetStop::AttemptsExhausted)
        );

        let disabled_cfg = ReaderConfig::from_conf(concat!(
            "ws::addr=localhost:9000;",
            "failover_max_attempts=2;",
            "failover_backoff_initial_ms=0;",
            "failover_backoff_max_ms=2"
        ))
        .unwrap();
        let mut disabled = FailoverBudget::new(&disabled_cfg);
        let mut disabled_rng = FailoverRng { state: 0 };
        disabled
            .before_reconnect_round(&disabled_cfg, &mut disabled_rng)
            .unwrap();
        assert_eq!(disabled.next_backoff_ms, 0);
        assert_eq!(disabled.reconnect_rounds_remaining, 0);
    }

    /// `base = 0` MUST return 0 without touching the splitmix state.
    /// A backoff of zero is the documented "sleep is a no-op" sentinel
    /// and the caller passes it whenever `failover_backoff_initial_ms`
    /// has been driven to zero by repeated doubling under saturation.
    #[test]
    fn full_jitter_ms_zero_base_returns_zero() {
        let mut rng = FailoverRng::new();
        for _ in 0..32 {
            assert_eq!(rng.full_jitter_ms(0), 0);
        }
    }

    /// Every draw lies in `[0, base)` — the full-jitter contract from
    /// failover.md §3.1. SF ingress uses a different scheme (centered
    /// jitter, `[base/2, 3*base/2)`, in `qwp_ws_driver.rs`); this test
    /// pins the egress full-jitter contract, which — unlike that — may
    /// wait near zero. 10k samples per base across several bases
    /// (powers of two, near-`u32::MAX`, and primes that exercise the
    /// `% base` reduction) catches both off-by-one and signed/unsigned
    /// mix-ups.
    #[test]
    fn full_jitter_ms_draws_are_in_range() {
        let mut rng = FailoverRng::new();
        for &base in &[1u64, 2, 80, 100, 1_000, 65_537, u32::MAX as u64] {
            for _ in 0..10_000 {
                let d = rng.full_jitter_ms(base);
                assert!(
                    d < base,
                    "full_jitter_ms({}) returned {}, which is >= base \
                     (full-jitter draws must be in [0, base))",
                    base,
                    d
                );
            }
        }
    }

    /// The draws span the full `[0, base)` range, not a clamped sub-
    /// interval. With `base = 100` and 10k samples drawn from a
    /// Splitmix64-derived uniform, statistical guarantees are
    /// effectively certain: P(no sample < 10) = (0.9)^10000 ≈ 10^-457,
    /// and likewise for >= 90. A regression to a constant or a
    /// half-range clamp would fail one of the two assertions
    /// deterministically. This replaces the prior wall-clock-based
    /// `failover_backoff_uses_full_jitter` test, which had to drown
    /// scheduler noise out of an integration measurement.
    #[test]
    fn full_jitter_ms_distribution_covers_full_range() {
        let mut rng = FailoverRng::new();
        let mut saw_low = false;
        let mut saw_high = false;
        for _ in 0..10_000 {
            let d = rng.full_jitter_ms(100);
            if d < 10 {
                saw_low = true;
            }
            if d >= 90 {
                saw_high = true;
            }
            if saw_low && saw_high {
                break;
            }
        }
        assert!(
            saw_low,
            "expected at least one draw < 10 out of 10k samples"
        );
        assert!(
            saw_high,
            "expected at least one draw >= 90 out of 10k samples"
        );
    }

    /// Truth-table coverage for the silent-duplicate guard.
    ///
    /// The four input combinations cover every reachable cursor state
    /// at the moment a failover-eligible transport error fires.
    /// Only `on_failover_reset` is replay-aware. The progress callback is
    /// telemetry-only and does not affect this predicate.
    ///
    /// | data_delivered | reset callback installed | refuses replay? |
    /// |----------------|--------------------------|-----------------|
    /// | false          | false                     | no — initial-connect-style failover, transparent |
    /// | false          | true                      | no — caller will be notified anyway |
    /// | true           | false                     | **YES** — silent duplicates would otherwise reach the caller |
    /// | true           | true                      | no — caller opted in to replays |
    ///
    /// A regression that flipped the predicate (e.g. inverted the
    /// callback check or removed the data-delivered latch) would fail
    /// at least one row of this matrix.
    #[test]
    fn would_silently_duplicate_truth_table() {
        // No data yet — failover is always safe, regardless of reset hook.
        assert!(!would_silently_duplicate(false, false));
        assert!(!would_silently_duplicate(false, true));
        // Data already delivered — only the reset hook unlocks replay.
        assert!(would_silently_duplicate(true, false));
        assert!(!would_silently_duplicate(true, true));
    }

    // -----------------------------------------------------------------------
    // Coordinator discovery Reader unit tests
    // -----------------------------------------------------------------------

    mod discovery_tests {
        use super::*;
        use crate::discovery::types::{
            Cursor as DiscoveryCursor, DiscoveryServerRole, ObservedScopePins, ParsedQwpOrigin,
            PrimaryProjection, ReasonCode, TlsPeerName,
        };
        use crate::egress::wire::capabilities::CAP_ZONE;
        use crate::egress::wire::header::PROTOCOL_VERSION;
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};
        use std::collections::VecDeque;
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpListener};
        use std::num::NonZeroU64;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        const AUTH_UUID: &str = "11111111-2222-4333-8444-555555555555";
        const DB_UUID: &str = "22222222-3333-4444-8555-666666666666";

        fn nz(v: u64) -> NonZeroU64 {
            NonZeroU64::new(v).expect("non-zero")
        }

        fn node_uuid(id: u32) -> String {
            format!("00000000-0000-4000-8000-{id:012x}")
        }

        fn tls_fixture_path(name: &str) -> std::path::PathBuf {
            let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            p.pop();
            p.push("tls_certs");
            p.push(name);
            p
        }

        fn test_tls_server_config() -> Arc<rustls::ServerConfig> {
            let cert_bytes = std::fs::read(tls_fixture_path("server.crt")).unwrap();
            let key_bytes = std::fs::read(tls_fixture_path("server.key")).unwrap();
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).unwrap();
            Arc::new(
                rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            )
        }

        fn wrap_qwp1_frame(payload: &[u8]) -> Vec<u8> {
            let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
            frame.extend_from_slice(b"QWP1");
            frame.push(PROTOCOL_VERSION);
            frame.push(0); // flags
            frame.extend_from_slice(&0u16.to_le_bytes()); // table_count
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(payload);
            frame
        }

        fn write_ws_binary_frame<W: Write>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
            let mut hdr = Vec::with_capacity(10);
            hdr.push(0x82); // FIN + Binary
            if payload.len() < 126 {
                hdr.push(payload.len() as u8);
            } else if payload.len() <= u16::MAX as usize {
                hdr.push(126);
                hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            } else {
                hdr.push(127);
                hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
            w.write_all(&hdr)?;
            w.write_all(payload)?;
            w.flush()
        }

        fn read_client_ws_frame<R: Read>(r: &mut R) -> std::io::Result<Option<Vec<u8>>> {
            let mut head = [0u8; 2];
            if let Err(e) = r.read_exact(&mut head) {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok(None);
                }
                return Err(e);
            }
            let opcode = head[0] & 0x0F;
            let masked = (head[1] & 0x80) != 0;
            let len7 = head[1] & 0x7F;
            let len: usize = match len7 {
                0..=125 => len7 as usize,
                126 => {
                    let mut b = [0u8; 2];
                    r.read_exact(&mut b)?;
                    u16::from_be_bytes(b) as usize
                }
                _ => {
                    let mut b = [0u8; 8];
                    r.read_exact(&mut b)?;
                    u64::from_be_bytes(b) as usize
                }
            };
            let mask = if masked {
                let mut m = [0u8; 4];
                r.read_exact(&mut m)?;
                Some(m)
            } else {
                None
            };
            let mut payload = vec![0u8; len];
            r.read_exact(&mut payload)?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            if opcode == 0x8 {
                return Ok(None);
            }
            Ok(Some(payload))
        }

        fn build_server_info_payload(role: ServerRole, zone: Option<&str>) -> Vec<u8> {
            let caps = if zone.is_some() { CAP_ZONE } else { 0u32 };
            let mut p = vec![MsgKind::ServerInfo.as_u8()];
            p.push(role.as_u8());
            p.extend_from_slice(&1u64.to_le_bytes()); // epoch
            p.extend_from_slice(&caps.to_le_bytes());
            p.extend_from_slice(&0i64.to_le_bytes()); // wall_ns
            let cluster = b"test-cluster";
            p.extend_from_slice(&(cluster.len() as u16).to_le_bytes());
            p.extend_from_slice(cluster);
            let node = b"test-node";
            p.extend_from_slice(&(node.len() as u16).to_le_bytes());
            p.extend_from_slice(node);
            if let Some(z) = zone {
                p.extend_from_slice(&(z.len() as u16).to_le_bytes());
                p.extend_from_slice(z.as_bytes());
            }
            p
        }

        fn build_result_end_payload(rid: i64) -> Vec<u8> {
            let mut p = vec![MsgKind::ResultEnd.as_u8()];
            p.extend_from_slice(&rid.to_le_bytes());
            varint::encode_u64(0, &mut p); // final_seq
            varint::encode_u64(0, &mut p); // total_rows
            p
        }

        #[derive(Clone)]
        enum MockQwpBehavior {
            /// Accept WS, send SERVER_INFO, respond to each QUERY_REQUEST with RESULT_END.
            ServeQueries {
                role: ServerRole,
                zone: Option<String>,
            },
            /// Accept WS, send SERVER_INFO, then drop socket on the first QUERY_REQUEST.
            DropOnFirstQuery {
                role: ServerRole,
                zone: Option<String>,
            },
            /// Reject HTTP upgrade with 421 + X-QuestDB-Role (+ optional X-QuestDB-Zone).
            Reject421 { role: String, zone: Option<String> },
            /// Accept only `Authorization: Bearer <expected_token>`, otherwise return
            /// a QuestDB-faithful chunked 401 Unauthorized with `WWW-Authenticate`.
            RequireBearerTokenChunked401 {
                expected_token: String,
                role: ServerRole,
                zone: Option<String>,
                www_authenticate: String,
            },
            /// Accept WS 101 then continuously send unsolicited Pong frames without
            /// ever sending SERVER_INFO, stopping once `stop` is set or write fails.
            PongChatterNoServerInfo { stop: Arc<AtomicBool> },
            /// Accept WS 101, signal `entered`, and block on `release` before either
            /// closing or sending `SERVER_INFO` (if `send_after_release` is `Some`).
            HoldBeforeServerInfo {
                entered: Arc<(Mutex<bool>, std::sync::Condvar)>,
                release: Arc<(Mutex<bool>, std::sync::Condvar)>,
                send_after_release: Option<(ServerRole, Option<String>)>,
            },
        }

        fn graceful_tls_shutdown(
            conn: &mut rustls::ServerConnection,
            tcp: &mut std::net::TcpStream,
        ) {
            conn.send_close_notify();
            while conn.wants_write() {
                match conn.write_tls(tcp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tcp.flush();
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut drain = [0u8; 256];
            while Instant::now() < deadline {
                match tcp.read(&mut drain) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        struct MockTlsQwpServer {
            addr: SocketAddr,
            stop: Arc<AtomicBool>,
            close_new_conns: Arc<AtomicBool>,
            accept_count: Arc<AtomicUsize>,
            join: Option<std::thread::JoinHandle<()>>,
        }

        impl MockTlsQwpServer {
            fn start(behavior: MockQwpBehavior) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let addr = listener.local_addr().unwrap();
                let server_cfg = test_tls_server_config();
                let stop = Arc::new(AtomicBool::new(false));
                let stop_bg = Arc::clone(&stop);
                let close_new_conns = Arc::new(AtomicBool::new(false));
                let close_new_bg = Arc::clone(&close_new_conns);
                let accept_count = Arc::new(AtomicUsize::new(0));
                let accept_bg = Arc::clone(&accept_count);

                let join = std::thread::spawn(move || {
                    let mut workers = Vec::new();
                    while !stop_bg.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((mut tcp, _)) => {
                                accept_bg.fetch_add(1, Ordering::AcqRel);
                                if close_new_bg.load(Ordering::Acquire) {
                                    drop(tcp);
                                    continue;
                                }
                                let _ = tcp.set_nonblocking(false);
                                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                                let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                                let cfg = Arc::clone(&server_cfg);
                                let beh = behavior.clone();
                                workers.push(std::thread::spawn(move || {
                                    let Ok(mut conn) = rustls::ServerConnection::new(cfg) else {
                                        return;
                                    };
                                    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                                    let mut req = Vec::new();
                                    let mut buf = [0u8; 4096];
                                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                                        match stream.read(&mut buf) {
                                            Ok(0) | Err(_) => return,
                                            Ok(n) => req.extend_from_slice(&buf[..n]),
                                        }
                                    }
                                    let Ok(req_str) = String::from_utf8(req) else {
                                        return;
                                    };
                                    let Some(ws_key) = req_str
                                        .lines()
                                        .find(|l| {
                                            l.to_ascii_lowercase().starts_with("sec-websocket-key:")
                                        })
                                        .and_then(|l| l.split_once(':'))
                                        .map(|(_, v)| v.trim())
                                    else {
                                        return;
                                    };

                                    match beh {
                                        MockQwpBehavior::PongChatterNoServerInfo { stop } => {
                                            let accept = crate::ws::crypto::compute_accept(ws_key);
                                            let resp = format!(
                                                "HTTP/1.1 101 Switching Protocols\r\n\
                                                 Upgrade: websocket\r\n\
                                                 Connection: Upgrade\r\n\
                                                 Sec-WebSocket-Accept: {accept}\r\n\
                                                 X-QWP-Version: 1\r\n\
                                                 X-QWP-Content-Encoding: raw\r\n\r\n"
                                            );
                                            if stream.write_all(resp.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                return;
                                            }
                                            while !stop.load(Ordering::Acquire) {
                                                // Unsolicited empty WS Pong frame (FIN=1, opcode=0xA, len=0).
                                                if stream.write_all(&[0x8Au8, 0]).is_err()
                                                    || stream.flush().is_err()
                                                {
                                                    return;
                                                }
                                                std::thread::sleep(Duration::from_millis(20));
                                            }
                                        }
                                        MockQwpBehavior::HoldBeforeServerInfo {
                                            entered,
                                            release,
                                            send_after_release,
                                        } => {
                                            let accept = crate::ws::crypto::compute_accept(ws_key);
                                            let resp = format!(
                                                "HTTP/1.1 101 Switching Protocols\r\n\
                                                 Upgrade: websocket\r\n\
                                                 Connection: Upgrade\r\n\
                                                 Sec-WebSocket-Accept: {accept}\r\n\
                                                 X-QWP-Version: 1\r\n\
                                                 X-QWP-Content-Encoding: raw\r\n\r\n"
                                            );
                                            if stream.write_all(resp.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                return;
                                            }
                                            {
                                                let mut e = entered.0.lock().unwrap();
                                                *e = true;
                                                entered.1.notify_all();
                                            }
                                            {
                                                let mut r = release.0.lock().unwrap();
                                                while !*r {
                                                    r = release.1.wait(r).unwrap();
                                                }
                                            }
                                            if let Some((role, zone)) = send_after_release {
                                                let si =
                                                    wrap_qwp1_frame(&build_server_info_payload(
                                                        role,
                                                        zone.as_deref(),
                                                    ));
                                                let _ = write_ws_binary_frame(&mut stream, &si);
                                            }
                                        }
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
                                            graceful_tls_shutdown(&mut conn, &mut tcp);
                                        }
                                        MockQwpBehavior::ServeQueries { role, zone } => {
                                            let accept = crate::ws::crypto::compute_accept(ws_key);
                                            let resp = format!(
                                                "HTTP/1.1 101 Switching Protocols\r\n\
                                                 Upgrade: websocket\r\n\
                                                 Connection: Upgrade\r\n\
                                                 Sec-WebSocket-Accept: {accept}\r\n\
                                                 X-QWP-Version: 1\r\n\
                                                 X-QWP-Content-Encoding: raw\r\n\r\n"
                                            );
                                            if stream.write_all(resp.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                return;
                                            }
                                            let si = wrap_qwp1_frame(&build_server_info_payload(
                                                role,
                                                zone.as_deref(),
                                            ));
                                            if write_ws_binary_frame(&mut stream, &si).is_err() {
                                                return;
                                            }
                                            while let Ok(Some(msg)) =
                                                read_client_ws_frame(&mut stream)
                                            {
                                                if msg.len() >= 9
                                                    && msg[0] == MsgKind::QueryRequest.as_u8()
                                                {
                                                    let rid = i64::from_le_bytes(
                                                        msg[1..9].try_into().unwrap(),
                                                    );
                                                    let end = wrap_qwp1_frame(
                                                        &build_result_end_payload(rid),
                                                    );
                                                    if write_ws_binary_frame(&mut stream, &end)
                                                        .is_err()
                                                    {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        MockQwpBehavior::DropOnFirstQuery { role, zone } => {
                                            let accept = crate::ws::crypto::compute_accept(ws_key);
                                            let resp = format!(
                                                "HTTP/1.1 101 Switching Protocols\r\n\
                                                 Upgrade: websocket\r\n\
                                                 Connection: Upgrade\r\n\
                                                 Sec-WebSocket-Accept: {accept}\r\n\
                                                 X-QWP-Version: 1\r\n\
                                                 X-QWP-Content-Encoding: raw\r\n\r\n"
                                            );
                                            if stream.write_all(resp.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                return;
                                            }
                                            let si = wrap_qwp1_frame(&build_server_info_payload(
                                                role,
                                                zone.as_deref(),
                                            ));
                                            if write_ws_binary_frame(&mut stream, &si).is_err() {
                                                return;
                                            }
                                            // Wait for QUERY_REQUEST, then drop immediately without replying.
                                            let _ = read_client_ws_frame(&mut stream);
                                        }
                                        MockQwpBehavior::RequireBearerTokenChunked401 {
                                            expected_token,
                                            role,
                                            zone,
                                            www_authenticate,
                                        } => {
                                            let expected_header =
                                                format!("Bearer {expected_token}");
                                            let auth_ok = req_str
                                                .lines()
                                                .find(|l| {
                                                    l.to_ascii_lowercase()
                                                        .starts_with("authorization:")
                                                })
                                                .and_then(|l| l.split_once(':'))
                                                .map(|(_, v)| v.trim() == expected_header)
                                                .unwrap_or(false);
                                            if !auth_ok {
                                                let resp = format!(
                                                    "HTTP/1.1 401 Unauthorized\r\n\
                                                     Transfer-Encoding: chunked\r\n\
                                                     WWW-Authenticate: {www_authenticate}\r\n\r\n\
                                                     c\r\nUnauthorized\r\n0\r\n\r\n"
                                                );
                                                let _ = stream.write_all(resp.as_bytes());
                                                let _ = stream.flush();
                                                graceful_tls_shutdown(&mut conn, &mut tcp);
                                                return;
                                            }
                                            let accept = crate::ws::crypto::compute_accept(ws_key);
                                            let resp = format!(
                                                "HTTP/1.1 101 Switching Protocols\r\n\
                                                 Upgrade: websocket\r\n\
                                                 Connection: Upgrade\r\n\
                                                 Sec-WebSocket-Accept: {accept}\r\n\
                                                 X-QWP-Version: 1\r\n\
                                                 X-QWP-Content-Encoding: raw\r\n\r\n"
                                            );
                                            if stream.write_all(resp.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                return;
                                            }
                                            let si = wrap_qwp1_frame(&build_server_info_payload(
                                                role,
                                                zone.as_deref(),
                                            ));
                                            if write_ws_binary_frame(&mut stream, &si).is_err() {
                                                return;
                                            }
                                            while let Ok(Some(msg)) =
                                                read_client_ws_frame(&mut stream)
                                            {
                                                if msg.len() >= 9
                                                    && msg[0] == MsgKind::QueryRequest.as_u8()
                                                {
                                                    let rid = i64::from_le_bytes(
                                                        msg[1..9].try_into().unwrap(),
                                                    );
                                                    let end = wrap_qwp1_frame(
                                                        &build_result_end_payload(rid),
                                                    );
                                                    if write_ws_binary_frame(&mut stream, &end)
                                                        .is_err()
                                                    {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                    for w in workers {
                        let _ = w.join();
                    }
                });

                Self {
                    addr,
                    stop,
                    close_new_conns,
                    accept_count,
                    join: Some(join),
                }
            }

            fn port(&self) -> u16 {
                self.addr.port()
            }

            fn accepts(&self) -> usize {
                self.accept_count.load(Ordering::Acquire)
            }

            fn start_closing_new_conns(&self) {
                self.close_new_conns.store(true, Ordering::Release);
            }
        }

        /// Blocking accept-and-close TCP listener for deterministic immediate-EOF
        /// dial failures across Linux, macOS, and Windows (avoids Windows 1–2 s
        /// closed-port SYN retries and nonblocking poll jitter).
        struct AcceptAndCloseListener {
            addr: SocketAddr,
            stop: Arc<AtomicBool>,
            accepts: Arc<AtomicUsize>,
            join: Option<std::thread::JoinHandle<()>>,
        }

        impl AcceptAndCloseListener {
            fn start() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let stop = Arc::new(AtomicBool::new(false));
                let stop_bg = Arc::clone(&stop);
                let accepts = Arc::new(AtomicUsize::new(0));
                let accepts_bg = Arc::clone(&accepts);
                let join = std::thread::spawn(move || {
                    loop {
                        match listener.accept() {
                            Ok((tcp, _)) => {
                                if stop_bg.load(Ordering::Acquire) {
                                    drop(tcp);
                                    break;
                                }
                                accepts_bg.fetch_add(1, Ordering::AcqRel);
                                drop(tcp);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                });
                Self {
                    addr,
                    stop,
                    accepts,
                    join: Some(join),
                }
            }

            fn port(&self) -> u16 {
                self.addr.port()
            }

            fn shutdown(&mut self) {
                self.stop.store(true, Ordering::Release);
                let _ = std::net::TcpStream::connect(self.addr);
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }

            fn stop_and_count(mut self) -> usize {
                self.shutdown();
                self.accepts.load(Ordering::Acquire)
            }
        }

        impl Drop for AcceptAndCloseListener {
            fn drop(&mut self) {
                self.shutdown();
            }
        }

        impl Drop for MockTlsQwpServer {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Release);
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }
        }

        struct MockDiscoveryClient {
            lookup_outcomes: Mutex<VecDeque<DiscoveryOutcome>>,
            lookup_calls: AtomicUsize,
            lookup_timeouts: Mutex<Vec<Duration>>,
            lookup_delay: Mutex<Duration>,
            on_lookup: Mutex<Option<Box<dyn Fn() + Send>>>,
            watch_calls: AtomicUsize,
            watch_attach_delays: Mutex<Vec<Duration>>,
            watch_fail_eagain: AtomicBool,
            watch_listener: Mutex<Option<Arc<dyn WatchListener>>>,
            watch_stop: Mutex<Option<LookupAbortHandle>>,
            closed: AtomicBool,
        }

        impl MockDiscoveryClient {
            fn new(outcomes: Vec<DiscoveryOutcome>) -> Arc<Self> {
                Arc::new(Self {
                    lookup_outcomes: Mutex::new(VecDeque::from(outcomes)),
                    lookup_calls: AtomicUsize::new(0),
                    lookup_timeouts: Mutex::new(Vec::new()),
                    lookup_delay: Mutex::new(Duration::ZERO),
                    on_lookup: Mutex::new(None),
                    watch_calls: AtomicUsize::new(0),
                    watch_attach_delays: Mutex::new(Vec::new()),
                    watch_fail_eagain: AtomicBool::new(false),
                    watch_listener: Mutex::new(None),
                    watch_stop: Mutex::new(None),
                    closed: AtomicBool::new(false),
                })
            }

            fn emit_watch(&self, event: WatchNotification) {
                let listener = self.watch_listener.lock().unwrap().clone();
                if let Some(l) = listener {
                    l.on_notification(event);
                }
            }
        }

        impl DiscoveryClient for MockDiscoveryClient {
            fn lookup_fresh(
                &self,
                timeout: Duration,
                _abort: &LookupAbortHandle,
            ) -> DiscoveryOutcome {
                self.lookup_calls.fetch_add(1, Ordering::AcqRel);
                self.lookup_timeouts.lock().unwrap().push(timeout);
                let delay = *self.lookup_delay.lock().unwrap();
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                if let Some(hook) = self.on_lookup.lock().unwrap().take() {
                    hook();
                }
                let mut q = self.lookup_outcomes.lock().unwrap();
                if q.len() > 1 {
                    q.pop_front().unwrap()
                } else if let Some(last) = q.front() {
                    last.clone()
                } else {
                    DiscoveryOutcome::Unavailable {
                        reason: ReasonCode::AuthorityUnavailable,
                        quorum_unavailable: true,
                        detail: "mock queue empty".to_string(),
                    }
                }
            }

            fn watch(
                &self,
                _after_cursor: Option<DiscoveryCursor>,
                attach_delay: Duration,
                listener: Arc<dyn WatchListener>,
                parent_stop: Option<LookupAbortHandle>,
            ) -> Result<WatchHandle> {
                self.watch_calls.fetch_add(1, Ordering::AcqRel);
                self.watch_attach_delays.lock().unwrap().push(attach_delay);
                if self.watch_fail_eagain.load(Ordering::Acquire) {
                    return Err(Error::new(
                        ErrorCode::SocketError,
                        "simulated EAGAIN thread exhaustion",
                    ));
                }
                let stop = parent_stop
                    .as_ref()
                    .map_or_else(LookupAbortHandle::new, LookupAbortHandle::child);
                *self.watch_listener.lock().unwrap() = Some(listener);
                *self.watch_stop.lock().unwrap() = Some(stop.clone());
                Ok(WatchHandle::from_parts(stop, None))
            }

            fn pinned_scope(&self) -> ObservedScopePins {
                ObservedScopePins {
                    authority_id: Some(AUTH_UUID.to_string()),
                    cluster: Some("test-cluster".to_string()),
                    database_id: Some(DB_UUID.to_string()),
                    storage_namespace: None,
                }
            }

            fn close(&self) {
                self.closed.store(true, Ordering::Release);
            }
        }

        fn make_server(
            id: u32,
            port: u16,
            role: DiscoveryServerRole,
            zone: Option<&str>,
            read_ready: bool,
        ) -> DiscoveryServer {
            DiscoveryServer {
                node_id: node_uuid(id),
                generation: nz(1),
                endpoint_revision: nz(1),
                role,
                qwp_origin: ParsedQwpOrigin::parse(&format!("wss://127.0.0.1:{port}/")).unwrap(),
                tls_identity: TlsPeerName::parse("localhost").unwrap(),
                zone: zone.map(str::to_string),
                read_ready,
            }
        }

        fn make_snapshot(index: u64, servers: Vec<DiscoveryServer>) -> Arc<DiscoverySnapshot> {
            Arc::new(DiscoverySnapshot {
                cursor: DiscoveryCursor {
                    authority_id: AUTH_UUID.to_string(),
                    database_id: Some(DB_UUID.to_string()),
                    term: nz(1),
                    leader_id: 1,
                    index: nz(index),
                },
                primary: PrimaryProjection::NoActive {
                    reason: ReasonCode::None,
                },
                servers,
            })
        }

        fn discovery_reader_cfg(extra: &str) -> (ReaderConfig, Arc<TlsRootsReloader>) {
            let ca_path = tls_fixture_path("server_rootCA.pem");
            let conf = format!(
                "wss::discovery=coord1:9093;tls_roots={};{extra}",
                ca_path.display()
            );
            let cfg = ReaderConfig::from_conf(conf).expect("discovery reader cfg");
            let reloader = build_discovery_roots_reloader(&cfg).expect("roots reloader");
            (cfg, reloader)
        }

        #[test]
        fn discovery_failover_classification_and_deadline_preservation() {
            // Read-path table: DiscoveryUnavailable & NoEligibleServer retry AND preserve on deadline.
            for code in [ErrorCode::DiscoveryUnavailable, ErrorCode::NoEligibleServer] {
                let err = Error::new(code, "detail");
                assert!(is_failover_eligible(&err));
                assert!(prefer_over_trigger(&err));
                let exhausted = failover_deadline_exhausted_error(500, 3, Some(err));
                assert_eq!(exhausted.code(), code);
                assert!(prefer_over_trigger(&exhausted));
            }

            // DiscoveryRefused fails closed immediately and prefers over trigger.
            let refused = Error::new(ErrorCode::DiscoveryRefused, "403");
            assert!(!is_failover_eligible(&refused));
            assert!(prefer_over_trigger(&refused));

            // Discovery ProtocolError (fork and non-fork) fails closed and prefers over trigger.
            let disc_proto =
                Error::new(ErrorCode::ProtocolError, "bad mc/1").with_discovery_protocol_error();
            assert!(!is_failover_eligible(&disc_proto));
            assert!(prefer_over_trigger(&disc_proto));

            let raft_fork = Error::new(ErrorCode::ProtocolError, "fork").with_raft_history_fork();
            assert!(!is_failover_eligible(&raft_fork));
            assert!(prefer_over_trigger(&raft_fork));

            // QWP binary decode ProtocolError stays failover-eligible and does not beat trigger.
            let qwp_proto = Error::new(ErrorCode::ProtocolError, "bad varint");
            assert!(is_failover_eligible(&qwp_proto));
            assert!(!prefer_over_trigger(&qwp_proto));

            // Coordinator TLS fails closed and prefers over trigger; data-plane TLS stays failover-eligible.
            let coord_tls = Error::new(ErrorCode::TlsError, "coord").with_coordinator_tls_error();
            assert!(!is_failover_eligible(&coord_tls));
            assert!(prefer_over_trigger(&coord_tls));

            let dp_tls = Error::new(ErrorCode::TlsError, "replica cert");
            assert!(is_failover_eligible(&dp_tls));
            assert!(prefer_over_trigger(&dp_tls));
        }

        #[test]
        fn discovery_refresh_timeout_clamps_to_half_budget_on_prior_snapshot() {
            let now = Instant::now();
            let lookup_timeout = Duration::from_millis(5_000);
            let walk_dl = now + Duration::from_millis(15_000);

            // Cold start (no prior snapshot): full min(lookup_timeout, walk_rem).
            let cold = compute_discovery_refresh_timeout(lookup_timeout, walk_dl, None, false, now);
            assert_eq!(cold, Duration::from_millis(5_000));

            // Prior snapshot with tighter failover budget (4,000 ms -> half = 2,000 ms).
            let fb_dl = now + Duration::from_millis(4_000);
            let clamped =
                compute_discovery_refresh_timeout(lookup_timeout, walk_dl, Some(fb_dl), true, now);
            assert_eq!(clamped, Duration::from_millis(2_000));

            // Prior snapshot with generous failover budget (20,000 ms) and generous walk
            // (15,000 ms) -> half of min(15,000, 20,000) is 7,500 ms -> capped by lookup_timeout 5,000 ms.
            let fb_dl_big = now + Duration::from_millis(20_000);
            let capped = compute_discovery_refresh_timeout(
                lookup_timeout,
                walk_dl,
                Some(fb_dl_big),
                true,
                now,
            );
            assert_eq!(capped, Duration::from_millis(5_000));

            // Prior snapshot where the current walk (500 ms) is shorter than the outer
            // failover budget (30,000 ms): must cap refresh at half of walk_rem (250 ms)
            // so the remaining 250 ms is preserved for dialing healthy cached replicas.
            let short_walk_dl = now + Duration::from_millis(500);
            let long_fb_dl = now + Duration::from_millis(30_000);
            let clamped_walk = compute_discovery_refresh_timeout(
                lookup_timeout,
                short_walk_dl,
                Some(long_fb_dl),
                true,
                now,
            );
            assert_eq!(clamped_walk, Duration::from_millis(250));
        }

        #[test]
        fn standalone_one_shot_spawns_zero_watches_and_attaches_lazily_on_second_query() {
            let srv = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let snap = make_snapshot(
                1,
                vec![make_server(
                    1,
                    srv.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
            let (cfg, reloader) = discovery_reader_cfg("");

            let mut reader = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .expect("standalone discovery connect");

            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", srv.port())
            );
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 1);
            assert_eq!(client.watch_calls.load(Ordering::Acquire), 0);
            assert!(!reader.is_standalone_watch_attached());
            let root_stop = reader
                .standalone_watch_stop()
                .expect("standalone discovery reader must pre-allocate watch_stop");
            assert!(!root_stop.is_aborted());

            // 1st query: 0 watches attached, 0 extra lookups.
            {
                let mut cursor = reader.execute("SELECT 1").expect("1st query");
                assert_eq!(
                    cursor.current_addr(),
                    &Endpoint::new("127.0.0.1", srv.port())
                );
                assert!(cursor.next_batch().expect("drain 1st").is_none());
            }
            assert_eq!(client.watch_calls.load(Ordering::Acquire), 0);
            assert!(!reader.is_standalone_watch_attached());
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 1);

            // 2nd query: lazily attaches delayed watch (attach_delay = 1,000 ms), 0 extra lookups.
            {
                let mut cursor = reader.execute("SELECT 2").expect("2nd query");
                assert!(cursor.next_batch().expect("drain 2nd").is_none());
            }
            assert_eq!(client.watch_calls.load(Ordering::Acquire), 1);
            assert_eq!(
                *client.watch_attach_delays.lock().unwrap(),
                vec![STANDALONE_LAZY_WATCH_ATTACH_DELAY]
            );
            assert!(reader.is_standalone_watch_attached());
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 1);

            // Tripping the pre-allocated root handle cascades immediately to the lazy watch stop.
            let watch_stop = client
                .watch_stop
                .lock()
                .unwrap()
                .clone()
                .expect("watch stop");
            assert!(!watch_stop.is_aborted());
            root_stop.abort();
            assert!(watch_stop.is_aborted());

            drop(reader);
            assert!(client.closed.load(Ordering::Acquire));
        }

        #[test]
        fn standalone_lazy_watch_degrades_cleanly_on_eagain() {
            let srv = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let snap = make_snapshot(
                1,
                vec![make_server(
                    1,
                    srv.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
            client.watch_fail_eagain.store(true, Ordering::Release);
            let (cfg, reloader) = discovery_reader_cfg("");

            let mut reader = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .expect("connect");

            assert!(
                reader
                    .execute("SELECT 1")
                    .unwrap()
                    .next_batch()
                    .unwrap()
                    .is_none()
            );
            // 2nd query tries lazy watch, hits EAGAIN, degrades cleanly, and completes query.
            assert!(
                reader
                    .execute("SELECT 2")
                    .unwrap()
                    .next_batch()
                    .unwrap()
                    .is_none()
            );
            assert_eq!(client.watch_calls.load(Ordering::Acquire), 1);
        }

        #[test]
        fn http_421_and_strict_zone_mismatch_trigger_single_refresh_and_recover() {
            let bad_421 = MockTlsQwpServer::start(MockQwpBehavior::Reject421 {
                role: "REPLICA".to_string(),
                zone: Some("az-1".to_string()),
            });
            let good_primary = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Primary,
                zone: Some("az-1".to_string()),
            });

            let snap1 = make_snapshot(
                1,
                vec![make_server(
                    1,
                    bad_421.port(),
                    DiscoveryServerRole::Primary,
                    Some("az-1"),
                    true,
                )],
            );
            let snap2 = make_snapshot(
                2,
                vec![make_server(
                    2,
                    good_primary.port(),
                    DiscoveryServerRole::Primary,
                    Some("az-1"),
                    true,
                )],
            );

            // Use a pooled hub with snap1 already warm (0 cold-start lookups), so the 421
            // triggers the single allowed walk refresh and lands on good_primary.
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap2)]);
            let (cfg, reloader) = discovery_reader_cfg("target=primary;");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(snap1));

            let reader = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                .expect("should recover via single refresh on 421");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", good_primary.port())
            );
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 1);
            assert!(bad_421.accepts() >= 1);
            hub.close(Duration::from_millis(250));

            // Strict zone mismatch on SERVER_INFO: server 1 claims az-2 despite snapshot az-1.
            let wrong_zone = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-2".to_string()),
            });
            let right_zone = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let zs1 = make_snapshot(
                1,
                vec![make_server(
                    10,
                    wrong_zone.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let zs2 = make_snapshot(
                2,
                vec![make_server(
                    11,
                    right_zone.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let zclient = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(zs2)]);
            let (zcfg, zreloader) = discovery_reader_cfg("zone=az-1;zone_policy=strict;");
            let zhub = SharedDiscoveryHub::new(
                Arc::clone(&zclient) as Arc<dyn DiscoveryClient>,
                zreloader,
                Duration::from_secs(30),
            )
            .expect("zhub");
            zclient.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            zclient.emit_watch(WatchNotification::Snapshot(zs1));

            let zreader = Reader::from_config_with_hub(&zcfg, Arc::clone(&zhub))
                .expect("should recover from SERVER_INFO strict-zone mismatch");
            assert_eq!(
                zreader.current_addr(),
                &Endpoint::new("127.0.0.1", right_zone.port())
            );
            assert_eq!(zclient.lookup_calls.load(Ordering::Acquire), 1);
            zhub.close(Duration::from_millis(250));
        }

        #[test]
        fn quorum_loss_fallback_failover_and_stale_annotation_and_fail_closed_refusal() {
            // Case 1: Mid-query failover during coordinator quorum loss falls back to cached snapshot.
            let drop_srv = MockTlsQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let healthy_srv = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-2".to_string()),
            });
            let snap = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        drop_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        healthy_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let client = MockDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "quorum lost".to_string(),
                },
            ]);
            let (cfg, reloader) = discovery_reader_cfg(
                "zone=az-1;zone_policy=prefer;failover_backoff_initial_ms=0;failover_backoff_max_ms=0;failover_max_duration_ms=4000;",
            );
            let mut reader = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .expect("initial connect to az-1");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", drop_srv.port())
            );

            let reset_events: Arc<Mutex<Vec<(Endpoint, Endpoint)>>> =
                Arc::new(Mutex::new(Vec::new()));
            let reset_cap = Arc::clone(&reset_events);
            {
                let mut cursor = reader
                    .prepare("SELECT 1")
                    .on_failover_reset(move |ev| {
                        reset_cap
                            .lock()
                            .unwrap()
                            .push((ev.failed_addr.clone(), ev.new_addr.clone()));
                    })
                    .execute()
                    .expect("execute");
                assert!(cursor.next_batch().expect("failover to az-2").is_none());
            }
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", healthy_srv.port())
            );
            let resets = reset_events.lock().unwrap();
            assert_eq!(resets.len(), 1);
            assert_eq!(resets[0].0, Endpoint::new("127.0.0.1", drop_srv.port()));
            assert_eq!(resets[0].1, Endpoint::new("127.0.0.1", healthy_srv.port()));
            // Verify quorum-loss refresh timeout was clamped to <= remaining_failover_budget / 2 (2000 ms).
            let timeouts = client.lookup_timeouts.lock().unwrap();
            assert!(timeouts.len() >= 2);
            assert!(
                timeouts[1] <= Duration::from_millis(2_000),
                "expected clamped refresh timeout <= 2000ms, got {:?}",
                timeouts[1]
            );

            // Case 2: Cold start with Unavailable and no prior snapshot fails with DiscoveryUnavailable.
            let unavail_client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Unavailable {
                reason: ReasonCode::AuthorityUnavailable,
                quorum_unavailable: true,
                detail: "no quorum".to_string(),
            }]);
            let (cfg2, reloader2) = discovery_reader_cfg("");
            let err = Reader::from_config_with_discovery_client(
                &cfg2,
                unavail_client as Arc<dyn DiscoveryClient>,
                reloader2,
            )
            .err()
            .expect("cold start unavailable must fail");
            assert_eq!(err.code(), ErrorCode::DiscoveryUnavailable);

            // Case 3: Mid-query failover with DiscoveryRefused fails closed without cached fallback.
            let drop2 = MockTlsQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let snap_ref = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        drop2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        healthy_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let ref_client = MockDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap_ref),
                DiscoveryOutcome::Refused {
                    error_code: None,
                    reason: ReasonCode::None,
                    http_status: Some(403),
                    detail: "coordinator refused".to_string(),
                },
            ]);
            let (cfg3, reloader3) = discovery_reader_cfg(
                "zone=az-1;zone_policy=prefer;failover_backoff_initial_ms=0;failover_backoff_max_ms=0;",
            );
            let mut r3 = Reader::from_config_with_discovery_client(
                &cfg3,
                ref_client as Arc<dyn DiscoveryClient>,
                reloader3,
            )
            .expect("connect");
            let err = r3
                .execute("SELECT 1")
                .expect("execute")
                .next_batch()
                .err()
                .expect("must fail closed on DiscoveryRefused");
            assert_eq!(err.code(), ErrorCode::DiscoveryRefused);

            // Case 4: Total data-plane failure during quorum loss annotates error with stale-snapshot context.
            let drop3 = MockTlsQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let dead_port = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let snap_dead = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        drop3.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        dead_port,
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let stale_client = MockDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap_dead),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "quorum down".to_string(),
                },
            ]);
            let (cfg4, reloader4) = discovery_reader_cfg(
                "zone=az-1;zone_policy=prefer;failover_max_attempts=2;failover_backoff_initial_ms=0;failover_backoff_max_ms=0;connect_timeout=1000;",
            );
            let mut r4 = Reader::from_config_with_discovery_client(
                &cfg4,
                stale_client as Arc<dyn DiscoveryClient>,
                reloader4,
            )
            .expect("connect");
            drop(drop3); // Now both endpoints in cached snapshot are dead.
            let err = r4
                .execute("SELECT 1")
                .expect("execute")
                .next_batch()
                .err()
                .expect("must fail when all cached replicas are dead");
            assert!(
                err.msg().contains("stale discovery snapshot"),
                "expected stale-snapshot annotation, got: {}",
                err.msg()
            );
        }

        #[test]
        fn pooled_reader_zero_extra_lookups_reap_invalidation_and_raft_fork_latching() {
            let s1 = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let s2 = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-2".to_string()),
            });

            let snap1 = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        s1.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        s2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let client = MockDiscoveryClient::new(vec![]);
            let (cfg, reloader) = discovery_reader_cfg("zone=az-1;zone_policy=prefer;");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(snap1));

            let mut reader =
                Reader::from_config_with_hub(&cfg, Arc::clone(&hub)).expect("pooled connect");
            assert!(reader.standalone_watch_stop().is_none());
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s1.port())
            );
            assert_eq!(
                client.lookup_calls.load(Ordering::Acquire),
                0,
                "pooled reader must reuse hub snapshot with 0 extra lookups"
            );
            assert!(!reader.is_draining_or_invalid_for_reap());

            // Snapshot v2 marks s1 read_ready=false while s2 stays read_ready=true.
            let snap2 = make_snapshot(
                2,
                vec![
                    make_server(
                        1,
                        s1.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        false,
                    ),
                    make_server(
                        2,
                        s2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            client.emit_watch(WatchNotification::Snapshot(snap2));
            assert!(reader.is_draining_or_invalid_for_reap());

            // Lazy pre-query validity check drops s1 and reconnects to s2 with 0 extra lookups.
            {
                let mut cursor = reader.execute("SELECT 1").expect("lazy reconnect to s2");
                assert!(cursor.next_batch().expect("drain").is_none());
            }
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s2.port())
            );
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 0);
            assert!(!reader.is_draining_or_invalid_for_reap());

            // Snapshot v3 makes s2 the sole server with read_ready=false: must NOT thrash!
            let snap3 = make_snapshot(
                3,
                vec![make_server(
                    2,
                    s2.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-2"),
                    false,
                )],
            );
            client.emit_watch(WatchNotification::Snapshot(snap3));
            assert!(
                !reader.is_draining_or_invalid_for_reap(),
                "must never thrash a sole non-ready server"
            );
            {
                let mut cursor = reader.execute("SELECT 2").expect("keep sole server open");
                assert!(cursor.next_batch().expect("drain").is_none());
            }
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s2.port())
            );
            assert_eq!(client.lookup_calls.load(Ordering::Acquire), 0);

            // Latched Raft fork on hub immediately marks reader invalid for reap AND fails execute().
            client.emit_watch(WatchNotification::RaftFork(
                Error::new(ErrorCode::ProtocolError, "simulated raft fork")
                    .with_raft_history_fork(),
            ));
            assert!(reader.is_draining_or_invalid_for_reap());
            let err = reader
                .execute("SELECT 3")
                .err()
                .expect("latched fork must reject query execution");
            assert_eq!(err.code(), ErrorCode::ProtocolError);
            assert!(err.is_raft_history_fork());
            assert!(reader.transport_torn_down());

            hub.close(Duration::from_millis(250));
        }

        #[test]
        fn chunked_401_fast_fails_without_spraying_and_rotates_token_provider() {
            // 1. Without a TokenProvider, QuestDB chunked 401 fast-fails with AuthError
            //    on server 1 and must NOT spray rejected credentials to server 2.
            let s1 = MockTlsQwpServer::start(MockQwpBehavior::RequireBearerTokenChunked401 {
                expected_token: "good-token".to_string(),
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
                www_authenticate: "Bearer error=\"invalid_token\"".to_string(),
            });
            let s2 = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-2".to_string()),
            });
            let snap = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        s1.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        s2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(Arc::clone(&snap))]);
            let (cfg, reloader) = discovery_reader_cfg("zone=az-1;zone_policy=prefer;token=bad;");
            let err = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .err()
            .expect("chunked 401 must fail with AuthError");
            assert_eq!(err.code(), ErrorCode::AuthError);
            assert_eq!(err.ws_http_status(), Some(401));
            assert_eq!(s1.accepts(), 1);
            assert_eq!(
                s2.accepts(),
                0,
                "terminal AuthError must not spray rejected credentials to server 2"
            );

            // 2. With a rotating TokenProvider, chunked 401 + Bearer error="invalid_token"
            //    refreshes the token once and succeeds on server 1 without dialing server 2.
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_cb = Arc::clone(&calls);
            let (base_cfg, reloader2) = discovery_reader_cfg("zone=az-1;zone_policy=prefer;");
            let cfg_rot = base_cfg
                .token_provider(move || {
                    let n = calls_cb.fetch_add(1, Ordering::AcqRel);
                    if n == 0 {
                        Ok::<_, Error>("expired-token".to_string())
                    } else {
                        Ok::<_, Error>("good-token".to_string())
                    }
                })
                .expect("token provider");
            let client2 = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
            let mut reader = Reader::from_config_with_discovery_client(
                &cfg_rot,
                Arc::clone(&client2) as Arc<dyn DiscoveryClient>,
                reloader2,
            )
            .expect("401 token rotation should succeed on chunked 401");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s1.port())
            );
            assert_eq!(calls.load(Ordering::Acquire), 2);
            assert_eq!(s2.accepts(), 0);
            assert!(
                reader
                    .execute("SELECT 1")
                    .unwrap()
                    .next_batch()
                    .unwrap()
                    .is_none()
            );
        }

        #[test]
        fn proactive_drain_reconnect_failure_recovers_on_subsequent_execute() {
            let s1 = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let s3 = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-2".to_string()),
            });
            let dead_port = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };

            let snap1 = make_snapshot(
                1,
                vec![make_server(
                    1,
                    s1.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let client = MockDiscoveryClient::new(vec![]);
            let (cfg, reloader) =
                discovery_reader_cfg("zone=az-1;zone_policy=prefer;connect_timeout=500;");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(snap1));

            let mut reader =
                Reader::from_config_with_hub(&cfg, Arc::clone(&hub)).expect("initial connect");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s1.port())
            );

            // Snapshot v2 replaces s1 with unreachable s2 (so s1 is no longer valid and
            // proactive drain reconnect must fail transiently).
            let snap2 = make_snapshot(
                2,
                vec![make_server(
                    2,
                    dead_port,
                    DiscoveryServerRole::Replica,
                    Some("az-2"),
                    true,
                )],
            );
            client.emit_watch(WatchNotification::Snapshot(snap2));

            // First execute() tears down s1 and fails to reach dead s2.
            let err = reader
                .execute("SELECT 1")
                .err()
                .expect("proactive drain reconnect to dead server must fail");
            assert!(
                !err.msg().contains("Reader connection is closed"),
                "unexpected error: {}",
                err.msg()
            );

            // Snapshot v3 publishes healthy s3; subsequent execute() must reconnect cleanly
            // instead of being permanently bricked with "Reader connection is closed".
            let snap3 = make_snapshot(
                3,
                vec![make_server(
                    3,
                    s3.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-2"),
                    true,
                )],
            );
            client.emit_watch(WatchNotification::Snapshot(snap3));

            {
                let mut cursor = reader
                    .execute("SELECT 2")
                    .expect("subsequent execute must recover after failed proactive drain");
                assert!(cursor.next_batch().expect("drain").is_none());
            }
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", s3.port())
            );
            hub.close(Duration::from_millis(250));
        }

        #[test]
        fn failover_wall_clock_backoff_exhaustion_preserves_no_eligible_and_stale_annotation() {
            // Case 1: Round 1 fails with NoEligibleServer, round 2 backoff sleep reaches
            // budget.deadline -> zero-dial cutoff must NOT clobber NoEligibleServer.
            let drop_srv = MockTlsQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let snap_initial = make_snapshot(
                1,
                vec![make_server(
                    1,
                    drop_srv.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let snap_empty = make_snapshot(2, vec![]);
            let client = MockDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap_initial),
                DiscoveryOutcome::Ok(snap_empty),
            ]);
            let (cfg, reloader) = discovery_reader_cfg(
                "zone=az-1;zone_policy=strict;\
                 failover_max_attempts=10;\
                 failover_backoff_initial_ms=400;\
                 failover_backoff_max_ms=800;\
                 failover_max_duration_ms=600;\
                 connect_timeout=1000;",
            );
            let mut reader = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .expect("connect");

            let err = reader
                .execute("SELECT 1")
                .expect("execute")
                .next_batch()
                .err()
                .expect("must exhaust with NoEligibleServer");
            assert_eq!(
                err.code(),
                ErrorCode::NoEligibleServer,
                "zero-dial cutoff clobbered NoEligibleServer: {:?}",
                err
            );

            // Case 2: Round 1 fails with stale-snapshot-annotated error during quorum loss,
            // round 2 backoff sleep hits budget.deadline -> stale annotation must be preserved.
            // Use blocking accept-and-close listeners instead of closed ports so Windows
            // does not burn 1-2 s on TCP SYN retries before round 1 completes.
            let drop_srv2 = MockTlsQwpServer::start(MockQwpBehavior::DropOnFirstQuery {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let eof_srv2 = AcceptAndCloseListener::start();
            let snap_stale = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        drop_srv2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        eof_srv2.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let client2 = MockDiscoveryClient::new(vec![
                DiscoveryOutcome::Ok(snap_stale),
                DiscoveryOutcome::Unavailable {
                    reason: ReasonCode::AuthorityUnavailable,
                    quorum_unavailable: true,
                    detail: "quorum lost".to_string(),
                },
            ]);
            let (cfg2, reloader2) = discovery_reader_cfg(
                "zone=az-1;zone_policy=prefer;\
                 failover_max_attempts=10;\
                 failover_backoff_initial_ms=500;\
                 failover_backoff_max_ms=800;\
                 failover_max_duration_ms=900;\
                 connect_timeout=1000;",
            );
            let mut reader2 = Reader::from_config_with_discovery_client(
                &cfg2,
                Arc::clone(&client2) as Arc<dyn DiscoveryClient>,
                reloader2,
            )
            .expect("connect");
            // Keep drop_srv2 bound so reconnect attempts fail with immediate EOF rather
            // than Windows closed-port SYN retries, while the existing connection drops on query 1.
            drop_srv2.start_closing_new_conns();

            let err2 = reader2
                .execute("SELECT 1")
                .expect("execute")
                .next_batch()
                .err()
                .expect("must exhaust with stale-snapshot annotation");
            assert!(
                err2.msg().contains(STALE_SNAPSHOT_ANNOTATION_MARKER),
                "zero-dial cutoff clobbered stale-snapshot annotation: {}",
                err2.msg()
            );
            drop(eof_srv2);
            drop(drop_srv2);
        }

        #[test]
        fn in_loop_refresh_recomputes_dial_budget_before_candidate_deadline() {
            // Fresh snapshot has 0 eligible servers (so upfront refresh is skipped).
            // Inside the loop, `ranked_candidates` triggers `run_refresh` which sleeps
            // 1050ms and returns 10 servers where server 1 (local zone az-1) is healthy.
            // With walk budget = 10000ms and N = 10, stale pre-refresh budget would be
            // 1000ms < 1050ms (already expired!), causing server 1 to fail with ConnectTimeout.
            // Recomputing `(dial_now, dial_rem)` post-refresh gives ~895ms > 0 so server 1
            // succeeds on the very first dial even under cold Debug TLS 1.3 handshakes.
            let healthy = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let dead_port = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };

            let snap_empty = make_snapshot(1, vec![]);
            let mut servers = Vec::with_capacity(10);
            servers.push(make_server(
                1,
                healthy.port(),
                DiscoveryServerRole::Replica,
                Some("az-1"),
                true,
            ));
            for id in 2..=10 {
                servers.push(make_server(
                    id,
                    dead_port,
                    DiscoveryServerRole::Replica,
                    Some("az-2"),
                    true,
                ));
            }
            let snap_populated = make_snapshot(2, servers);

            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap_populated)]);
            *client.lookup_delay.lock().unwrap() = Duration::from_millis(1_050);
            let (cfg, reloader) =
                discovery_reader_cfg("zone=az-1;zone_policy=prefer;connect_timeout=10000;");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(snap_empty));

            let reader = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                .expect("top-ranked local-zone server must connect after in-loop refresh");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", healthy.port())
            );
            assert_eq!(
                healthy.accepts(),
                1,
                "healthy server should succeed on first dial without stale-deadline timeout"
            );
            hub.close(Duration::from_millis(250));
        }

        #[test]
        fn strict_zone_mismatch_on_primary_catchup_is_classified_as_topological() {
            let wrong_zone_catchup = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::PrimaryCatchup,
                zone: Some("az-2".to_string()),
            });
            let server = make_server(
                1,
                wrong_zone_catchup.port(),
                DiscoveryServerRole::Primary,
                Some("az-1"),
                true,
            );
            let (cfg, reloader) = discovery_reader_cfg("target=any;zone=az-1;zone_policy=strict;");
            let headers = upgrade_headers_for_walk(&cfg, None, None).unwrap();
            let abort = LookupAbortHandle::new();
            let mut offset = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);

            let err = connect_discovered_server(
                &cfg,
                &server,
                &reloader,
                &mut offset,
                &headers,
                deadline,
                deadline,
                &abort,
            )
            .err()
            .expect("strict-zone mismatch must reject PrimaryCatchup in wrong zone");
            assert_eq!(err.code(), ErrorCode::RoleMismatch);
            let reject = err
                .upgrade_reject()
                .expect("must attach UpgradeReject for strict-zone mismatch");
            assert!(
                !reject.is_transient(),
                "strict-zone mismatch on PrimaryCatchup must be TopologyReject, not TransientReject"
            );
        }

        #[test]
        fn run_refresh_installs_monotonic_latest_and_never_regresses_concurrent_watch() {
            // Setup: watch is connected with empty snap1 (index 1).
            // In-loop `lookup_fresh` returns older snap2 (index 2, only dead server A),
            // while concurrently the watch commits newer snap3 (index 3, healthy server B).
            // `run_refresh` must install monotonic latest (snap3 -> server B), never regressing
            // the router to snap2 (dead server A).
            let srv_b = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let dead_port = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };

            let snap1 = make_snapshot(1, vec![]);
            let snap2_older = make_snapshot(
                2,
                vec![make_server(
                    1,
                    dead_port,
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );
            let snap3_newer = make_snapshot(
                3,
                vec![make_server(
                    2,
                    srv_b.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );

            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap2_older)]);
            let client_hook = Arc::clone(&client);
            let snap3_for_hook = Arc::clone(&snap3_newer);
            *client.on_lookup.lock().unwrap() = Some(Box::new(move || {
                client_hook.emit_watch(WatchNotification::Snapshot(Arc::clone(&snap3_for_hook)));
            }));

            let (cfg, reloader) =
                discovery_reader_cfg("zone=az-1;zone_policy=prefer;connect_timeout=2000;");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(snap1));

            let reader = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                .expect("router must use monotonic latest snap3 (srv_b)");
            assert_eq!(
                reader.current_addr(),
                &Endpoint::new("127.0.0.1", srv_b.port())
            );
            hub.close(Duration::from_millis(250));
        }

        #[test]
        fn walk_abort_cancels_slow_token_provider_and_surfaces_latched_fork() {
            struct ReleaseOnDrop(Arc<(Mutex<bool>, std::sync::Condvar)>);
            impl Drop for ReleaseOnDrop {
                fn drop(&mut self) {
                    let mut g = self.0.0.lock().unwrap_or_else(|p| p.into_inner());
                    *g = true;
                    self.0.1.notify_all();
                }
            }

            fn wait_latch(latch: &(Mutex<bool>, std::sync::Condvar), timeout: Duration) -> bool {
                let dl = Instant::now() + timeout;
                let mut g = latch.0.lock().unwrap_or_else(|p| p.into_inner());
                while !*g {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return false;
                    }
                    let (next, _) = latch
                        .1
                        .wait_timeout(g, rem)
                        .unwrap_or_else(|p| p.into_inner());
                    g = next;
                }
                true
            }

            let srv = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });
            let snap = make_snapshot(
                1,
                vec![make_server(
                    1,
                    srv.port(),
                    DiscoveryServerRole::Replica,
                    Some("az-1"),
                    true,
                )],
            );

            // 1. Hub close aborts a slow TokenProvider promptly (well below 10s connect_timeout).
            let entered1 = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let release1 = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let _release_guard1 = ReleaseOnDrop(Arc::clone(&release1));
            let entered1_p = Arc::clone(&entered1);
            let release1_p = Arc::clone(&release1);

            let client = MockDiscoveryClient::new(vec![]);
            let (base_cfg, reloader) = discovery_reader_cfg("connect_timeout=10000;");
            let cfg = base_cfg
                .token_provider(move || {
                    {
                        let mut g = entered1_p.0.lock().unwrap_or_else(|p| p.into_inner());
                        *g = true;
                        entered1_p.1.notify_all();
                    }
                    let _ = wait_latch(&release1_p, Duration::from_secs(10));
                    Ok::<_, Error>("late-token".to_string())
                })
                .expect("token provider");
            let hub = SharedDiscoveryHub::new(
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
                Duration::from_secs(30),
            )
            .expect("hub");
            client.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client.emit_watch(WatchNotification::Snapshot(Arc::clone(&snap)));

            let hub_closer = Arc::clone(&hub);
            let entered1_bg = Arc::clone(&entered1);
            let closer_thread = std::thread::spawn(move || {
                assert!(
                    wait_latch(&entered1_bg, Duration::from_secs(5)),
                    "token provider did not enter within 5 s"
                );
                hub_closer.close(Duration::from_millis(250));
            });

            let started = Instant::now();
            let err = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                .err()
                .expect("hub close must cancel slow token provider wait");
            let elapsed = started.elapsed();
            closer_thread.join().unwrap();
            drop(_release_guard1);
            assert_eq!(err.code(), ErrorCode::Cancelled);
            assert!(
                elapsed < Duration::from_secs(4),
                "walk waited past abort; elapsed={elapsed:?}"
            );

            // 2. Raft fork during slow TokenProvider wait aborts and surfaces the latched fork.
            let entered2 = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let release2 = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let _release_guard2 = ReleaseOnDrop(Arc::clone(&release2));
            let entered2_p = Arc::clone(&entered2);
            let release2_p = Arc::clone(&release2);

            let client2 = MockDiscoveryClient::new(vec![]);
            let (base_cfg2, reloader2) = discovery_reader_cfg("connect_timeout=10000;");
            let cfg2 = base_cfg2
                .token_provider(move || {
                    {
                        let mut g = entered2_p.0.lock().unwrap_or_else(|p| p.into_inner());
                        *g = true;
                        entered2_p.1.notify_all();
                    }
                    let _ = wait_latch(&release2_p, Duration::from_secs(10));
                    Ok::<_, Error>("late-token".to_string())
                })
                .expect("token provider");
            let hub2 = SharedDiscoveryHub::new(
                Arc::clone(&client2) as Arc<dyn DiscoveryClient>,
                reloader2,
                Duration::from_secs(30),
            )
            .expect("hub2");
            client2.emit_watch(WatchNotification::ConnectivityChanged {
                connected: true,
                resnapshotting: false,
            });
            client2.emit_watch(WatchNotification::Snapshot(snap));

            let client2_bg = Arc::clone(&client2);
            let entered2_bg = Arc::clone(&entered2);
            let fork_thread = std::thread::spawn(move || {
                assert!(
                    wait_latch(&entered2_bg, Duration::from_secs(5)),
                    "token provider 2 did not enter within 5 s"
                );
                client2_bg.emit_watch(WatchNotification::RaftFork(
                    Error::new(ErrorCode::ProtocolError, "fork during token wait")
                        .with_raft_history_fork(),
                ));
            });

            let started2 = Instant::now();
            let err2 = Reader::from_config_with_hub(&cfg2, Arc::clone(&hub2))
                .err()
                .expect("raft fork must cancel slow token provider wait");
            let elapsed2 = started2.elapsed();
            fork_thread.join().unwrap();
            drop(_release_guard2);
            assert_eq!(err2.code(), ErrorCode::ProtocolError);
            assert!(err2.is_raft_history_fork());
            assert!(
                elapsed2 < Duration::from_secs(4),
                "walk waited past fork abort; elapsed={elapsed2:?}"
            );
            hub2.close(Duration::from_millis(250));
        }

        #[test]
        fn discovery_connect_walk_enforces_128_dial_cap() {
            // Stand up a blocking accept-and-close TCP listener (fast EOF on TLS handshake)
            // and populate a snapshot with 135 distinct servers pointing at it.
            // `connect_discovery_walk` must stop after exactly `MAX_DISCOVERY_DIALS_PER_WALK` (128).
            let eof_listener = AcceptAndCloseListener::start();
            let port = eof_listener.port();

            let servers: Vec<DiscoveryServer> = (1..=135)
                .map(|id| make_server(id, port, DiscoveryServerRole::Replica, Some("az-1"), true))
                .collect();
            let snap = make_snapshot(1, servers);
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
            let (cfg, reloader) = discovery_reader_cfg("connect_timeout=30000;");

            let err = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .err()
            .expect("all 128 dials fail on immediate EOF");
            assert_eq!(err.code(), ErrorCode::SocketError);
            let total_accepts = eof_listener.stop_and_count();
            assert_eq!(
                total_accepts, MAX_DISCOVERY_DIALS_PER_WALK as usize,
                "walk must cap total dials at MAX_DISCOVERY_DIALS_PER_WALK (128)"
            );
        }

        #[test]
        fn config_validation_error_and_reader_from_conf_zeroize_paths() {
            // Invalid `failover_max_attempts=0` exercises the `cfg.validate()` error
            // zeroization path in `ReaderConfig::from_conf` with credentials present.
            let err = ReaderConfig::from_conf(
                "wss::addr=localhost:9000;username=alice;password=s3cr3t;failover_max_attempts=0;",
            )
            .expect_err("failover_max_attempts=0 must fail validate()");
            assert_eq!(err.code(), ErrorCode::ConfigError);

            // `Reader::from_conf` wraps its temporary `ReaderConfig` in `ZeroizingReaderConfig`
            // and returns an error cleanly when the peer rejects the WebSocket upgrade with an
            // explicit HTTP 401 (deterministic across Linux, macOS, and Windows with no FIN/RST race).
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let peer = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let mut req = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
                        match std::io::Read::read(&mut stream, &mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = std::io::Write::write_all(
                        &mut stream,
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
                    );
                    let _ = std::io::Write::flush(&mut stream);
                }
            });
            let err = Reader::from_conf(format!(
                "ws::addr=127.0.0.1:{port};username=alice;password=s3cr3t;connect_timeout=5000;"
            ))
            .err()
            .expect("HTTP 401 upgrade rejection must fail");
            let _ = peer.join();
            assert_eq!(err.code(), ErrorCode::AuthError);
        }

        #[test]
        fn server_info_pong_chatter_respects_candidate_deadline_and_falls_back() {
            let stop_pong = Arc::new(AtomicBool::new(false));
            let stalling_srv = MockTlsQwpServer::start(MockQwpBehavior::PongChatterNoServerInfo {
                stop: Arc::clone(&stop_pong),
            });
            let healthy_srv = MockTlsQwpServer::start(MockQwpBehavior::ServeQueries {
                role: ServerRole::Replica,
                zone: Some("az-1".to_string()),
            });

            // Candidate 1 (same zone, read_ready=true) ranks ahead of Candidate 2 (other zone).
            // With connect_timeout=3000 ms and 2 candidates, candidate 1 receives ~1500 ms;
            // continuous Pong frames must NOT extend SERVER_INFO past candidate 1's deadline,
            // preserving budget for candidate 2 to connect and serve queries.
            let snap = make_snapshot(
                1,
                vec![
                    make_server(
                        1,
                        stalling_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    ),
                    make_server(
                        2,
                        healthy_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-2"),
                        true,
                    ),
                ],
            );
            let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
            let (mut cfg, reloader) = discovery_reader_cfg("connect_timeout=3000;zone=az-1;");
            cfg.server_info_timeout_ms = 10_000;

            let mut reader = Reader::from_config_with_discovery_client(
                &cfg,
                Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                reloader,
            )
            .expect("must fail over from Pong-chattering candidate 1 to healthy candidate 2");
            stop_pong.store(true, Ordering::Release);

            assert_eq!(reader.current_addr().port, healthy_srv.port());
            assert!(
                stalling_srv.accepts() >= 1,
                "candidate 1 must have been dialed first"
            );
            let mut cursor = reader.execute("SELECT 1").expect("query on candidate 2");
            assert!(cursor.next_batch().expect("next_batch").is_none());
        }

        #[test]
        fn server_info_wait_aborts_promptly_on_hub_shutdown_and_raft_fork() {
            struct ReleaseOnDrop(Arc<(Mutex<bool>, std::sync::Condvar)>);
            impl Drop for ReleaseOnDrop {
                fn drop(&mut self) {
                    let mut r = self.0.0.lock().unwrap();
                    *r = true;
                    self.0.1.notify_all();
                }
            }

            // Subcase A: Hub shutdown aborts SERVER_INFO wait promptly (< 3 s, well below 15 s timeout).
            {
                let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let hold_srv = MockTlsQwpServer::start(MockQwpBehavior::HoldBeforeServerInfo {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                    send_after_release: None,
                });
                // Declare `_release_guard` AFTER `hold_srv` so LIFO drop wakes worker threads
                // before `MockTlsQwpServer::drop` joins them.
                let _release_guard = ReleaseOnDrop(Arc::clone(&release));

                let snap = make_snapshot(
                    1,
                    vec![make_server(
                        1,
                        hold_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    )],
                );
                let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
                let (mut cfg, reloader) = discovery_reader_cfg("connect_timeout=15000;");
                cfg.server_info_timeout_ms = 15_000;
                let hub = SharedDiscoveryHub::new(
                    Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                    Arc::clone(&reloader),
                    Duration::from_secs(30),
                )
                .expect("hub");

                let hub_w = Arc::clone(&hub);
                let entered_w = Arc::clone(&entered);
                let closer = std::thread::spawn(move || {
                    let mut e = entered_w.0.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*e {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        assert!(!rem.is_zero(), "server never reached SERVER_INFO wait");
                        let (next, _) = entered_w.1.wait_timeout(e, rem).unwrap();
                        e = next;
                    }
                    hub_w.close(Duration::from_millis(100));
                });

                let t0 = Instant::now();
                let err = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                    .err()
                    .expect("hub shutdown must abort SERVER_INFO wait");
                closer.join().unwrap();

                assert_eq!(err.code(), ErrorCode::Cancelled, "{err}");
                assert!(
                    t0.elapsed() < Duration::from_secs(3),
                    "SERVER_INFO wait did not wake promptly on hub close: {:?}",
                    t0.elapsed()
                );
            }

            // Subcase B: Raft fork emitted while waiting for SERVER_INFO aborts the wait
            // and surfaces ProtocolError with is_raft_history_fork() == true.
            {
                let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                let hold_srv = MockTlsQwpServer::start(MockQwpBehavior::HoldBeforeServerInfo {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                    send_after_release: Some((ServerRole::Replica, Some("az-1".to_string()))),
                });
                let _release_guard = ReleaseOnDrop(Arc::clone(&release));

                let snap = make_snapshot(
                    1,
                    vec![make_server(
                        1,
                        hold_srv.port(),
                        DiscoveryServerRole::Replica,
                        Some("az-1"),
                        true,
                    )],
                );
                let client = MockDiscoveryClient::new(vec![DiscoveryOutcome::Ok(snap)]);
                let (mut cfg, reloader) = discovery_reader_cfg("connect_timeout=15000;");
                cfg.server_info_timeout_ms = 15_000;
                let hub = SharedDiscoveryHub::new(
                    Arc::clone(&client) as Arc<dyn DiscoveryClient>,
                    Arc::clone(&reloader),
                    Duration::from_secs(30),
                )
                .expect("hub");

                let client_f = Arc::clone(&client);
                let entered_f = Arc::clone(&entered);
                let forker = std::thread::spawn(move || {
                    let mut e = entered_f.0.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*e {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        assert!(!rem.is_zero(), "server never reached SERVER_INFO wait");
                        let (next, _) = entered_f.1.wait_timeout(e, rem).unwrap();
                        e = next;
                    }
                    let fork_err = Error::new(
                        ErrorCode::ProtocolError,
                        "coordinator Raft history fork during SERVER_INFO",
                    )
                    .with_raft_history_fork();
                    client_f.emit_watch(WatchNotification::RaftFork(fork_err));
                });

                let t0 = Instant::now();
                let err = Reader::from_config_with_hub(&cfg, Arc::clone(&hub))
                    .err()
                    .expect("Raft fork must abort SERVER_INFO wait");
                forker.join().unwrap();

                assert_eq!(err.code(), ErrorCode::ProtocolError, "{err}");
                assert!(err.is_raft_history_fork(), "expected fork flag: {err}");
                assert!(
                    t0.elapsed() < Duration::from_secs(3),
                    "SERVER_INFO wait did not wake promptly on Raft fork: {:?}",
                    t0.elapsed()
                );
                hub.close(Duration::from_millis(100));
            }
        }
    }
}
