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

//! QWP ingestion connection pool.
//!
//! `QuestDb` is a thread-safe pool of store-and-forward producer handles to a
//! single QuestDB QWP/WebSocket endpoint. By default (Java parity) `connect`
//! is eager: it pre-opens the warm minimums (`sender_pool_min`,
//! `query_pool_min`), honoring `initial_connect_retry` for the ingest
//! senders (readers always connect fail-fast), so a down server fails the
//! constructor fast. With `lazy_connect=true` the pool tolerates a down
//! server at startup: `connect` performs no blocking network I/O,
//! `query_pool_min` defaults to 0, and borrowing
//! [`QuestDb::borrow_sender`] creates a local store-and-forward producer
//! immediately whose background runner connects later, so callers can buffer
//! while the server is absent. In disk-backed store-and-forward mode either
//! variant may pre-open parked recovery senders whose initial connect and
//! replay run in the background. Direct ingestion senders open their
//! transport on first borrow.
//! The pools auto-grow up to their configured caps (`sender_pool_max` /
//! `query_pool_max`) on demand and (under `pool_reap=auto`)
//! run a background thread that closes above-minimum idle entries after
//! `idle_timeout_ms`.
//!
//! Each pool slot is handed out as a [`BorrowedSender`] which returns
//! itself to the pool on `Drop`. Slots whose underlying connection has
//! latched terminal state are dropped on return instead of being
//! recycled.

use std::fmt::{self, Debug, Formatter};
use std::marker::PhantomData;
#[cfg(feature = "_egress")]
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::hub::SharedDiscoveryHub;
use crate::discovery::types::PrimaryProjection;
use crate::discovery::{CoordinatorDiscoveryClient, DiscoveryClient};
#[cfg(feature = "_egress")]
use crate::egress::{Reader, ReaderConfig};
use crate::ingress::conn_events;
use crate::ingress::rejection_events;
use crate::ingress::saturating_deadline;
use crate::ingress::sender::is_candidate_orphan;
use crate::ingress::sender::qwp_ws::{ManagedQwpWsInputs, QwpWsHostHealthTracker};
use crate::ingress::{Buffer, SenderBuilder};
use crate::ingress::{
    QwpWsConnector, QwpWsManagedSlotExclusion, RawQwpWsRoundStream, ReconnectReason,
};
// The reconnect backoff helpers are only consumed by the retry-capable borrow
// paths: Polars `reborrow_with_retry` and the FFI owned
// `*_with_retry` entry points. Keep the import unconditional (so the shared
// re-export chain that feeds it stays live) but quiet the unused-import lint in
// the plain library build that compiles neither retry path.
#[cfg_attr(
    not(any(
        test,
        feature = "polars-ingress",
        feature = "polars-egress",
        feature = "ffi-support"
    )),
    allow(unused_imports)
)]
use crate::ingress::{reconnect_backoff_step, reconnect_error_is_foreground_terminal};
use crate::{Result, error};

/// Connect-string parsing for the [`QuestDb`] pool. Shared by every borrow
/// kind (store-and-forward ingestion, direct ingestion, reader), so it lives
/// with the pool rather than under a payload encoder.
mod conf;

use crate::ingress::AckLevel;
use crate::ingress::column_sender::conn::ColumnConn;
use crate::ingress::column_sender::{DirectSenderCore, PooledSenderCore};
use conf::PoolReap;

/// FFI escape-hatch surface: owned (lifetime-free) pool handles and the entry
/// points that mint them, for the `questdb-rs-ffi` C-ABI crate. Hidden,
/// feature-gated, and not part of the public Rust API — normal Rust users
/// borrow lifetime-bound handles via [`QuestDb::borrow_sender`] (and, with
/// egress, `QuestDb::borrow_reader`).
/// Only `questdb-rs-ffi` enables the `ffi-support` feature.
#[cfg(feature = "ffi-support")]
#[doc(hidden)]
pub mod ffi_support;

/// Lower bound on the reaper's wake interval.
const REAPER_MIN_TICK: Duration = Duration::from_secs(5);

/// Maximum wait time for the shared discovery hub watch thread to join on pool close.
const HUB_CLOSE_JOIN_TIMEOUT: Duration = Duration::from_millis(1_000);

/// Poison-tolerant lock helper. The pool must survive a panic in another
/// thread's locked region: under `panic=abort` (FFI consumers) poisoning
/// can never be observed, but `questdb-rs` library consumers run with
/// `panic=unwind` and a single panicking thread would otherwise turn
/// every subsequent borrow/return into a panic via `.expect("poisoned")`.
fn lock_state<S>(m: &Mutex<PoolState<S>>) -> std::sync::MutexGuard<'_, PoolState<S>> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_health(
    m: &Mutex<QwpWsHostHealthTracker>,
) -> std::sync::MutexGuard<'_, QwpWsHostHealthTracker> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(feature = "_egress")]
fn lock_reader_state(m: &Mutex<ReaderPoolState>) -> std::sync::MutexGuard<'_, ReaderPoolState> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// RAII guard that increments `state.in_use` on construction and
/// decrements it on drop unless [`InUseSlot::commit`] is called first.
/// Closes the leak window between `state.in_use += 1` and the connect
/// round: a panic in the connect path (allocator OOM,
/// TLS handshake panic) would otherwise skip the matching decrement
/// and permanently strand a pool slot.
struct InUseSlot<'a, S> {
    state: &'a Mutex<PoolState<S>>,
    cv: &'a Condvar,
    slot_index: Option<usize>,
    armed: bool,
}

impl<S> InUseSlot<'_, S> {
    fn commit(mut self) {
        self.armed = false;
    }
}

impl<S> Drop for InUseSlot<'_, S> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = lock_state(self.state);
            state.in_use = state.in_use.saturating_sub(1);
            state.free_slot_index(self.slot_index);
            self.cv.notify_all();
        }
    }
}

#[cfg(feature = "_egress")]
struct ReaderInUseSlot<'a> {
    inner: &'a DbInner,
    /// True while this slot is counted in `ReaderPoolState::connecting`.
    connecting: bool,
    /// True until ownership of the `in_use` slot is transferred to a live handle.
    armed: bool,
}

#[cfg(feature = "_egress")]
impl ReaderInUseSlot<'_> {
    fn commit(mut self) {
        if self.connecting {
            let mut state = lock_reader_state(&self.inner.reader_state);
            state.connecting = state.connecting.saturating_sub(1);
            self.connecting = false;
        }
        self.armed = false;
    }
}

#[cfg(feature = "_egress")]
impl Drop for ReaderInUseSlot<'_> {
    fn drop(&mut self) {
        if self.armed || self.connecting {
            let notify = self.armed;
            {
                let mut state = lock_reader_state(&self.inner.reader_state);
                if self.connecting {
                    state.connecting = state.connecting.saturating_sub(1);
                    self.connecting = false;
                }
                if self.armed {
                    state.in_use = state.in_use.saturating_sub(1);
                    self.armed = false;
                }
            }
            if notify {
                self.inner.reader_cv.notify_all();
            }
        }
    }
}

struct SenderSlotRelease<'a> {
    inner: &'a DbInner,
    slot_index: Option<usize>,
    decrement_in_use: bool,
    decrement_closing: bool,
}

impl Drop for SenderSlotRelease<'_> {
    fn drop(&mut self) {
        if self.slot_index.is_none() && !self.decrement_in_use && !self.decrement_closing {
            return;
        }
        let mut state = lock_state(&self.inner.state);
        if self.decrement_in_use {
            state.in_use = state.in_use.saturating_sub(1);
        }
        if self.decrement_closing {
            state.closing = state.closing.saturating_sub(1);
        }
        state.free_slot_index(self.slot_index);
        self.inner.cv.notify_all();
    }
}

/// Connection pool for QWP/WebSocket ingestion and egress.
///
/// Construct with [`QuestDb::connect`]. Share the pool across threads — its
/// internal state is `Mutex`-guarded so [`QuestDb::borrow_sender`] /
/// [`QuestDb::reap_idle`] / Drop-driven returns are safe to interleave.
///
/// Each borrow ([`BorrowedSender`] / the internal direct sender) is **not**
/// `Send` — it belongs to the thread that borrowed it. To ingest in parallel,
/// borrow one sender per worker thread from the same `QuestDb`.
/// Optional per-pool event handlers for [`QuestDb::connect_with_handlers`].
#[derive(Default)]
#[non_exhaustive]
pub struct ConnectHandlers {
    /// Connection lifecycle listener; see [`QuestDb::connect_with_listener`].
    pub connection_listener: Option<crate::ingress::ConnectionListener>,
    /// Listener inbox capacity; `0` selects the default (64).
    pub connection_event_inbox_capacity: usize,
    /// Server-rejection handler; without one every rejection is logged.
    pub error_handler: Option<crate::ingress::QwpWsErrorHandler>,
    /// Handler inbox capacity; `0` selects the default (64).
    pub error_inbox_capacity: usize,
}

pub struct QuestDb {
    inner: Arc<DbInner>,
    reaper: Option<JoinHandle<()>>,
}

/// Wrapper that zeroes [`ReaderConfig`] credential fields on drop without
/// adding `impl Drop` to public [`ReaderConfig`].
#[cfg(feature = "_egress")]
struct ZeroizingReaderConfig(ReaderConfig);

#[cfg(feature = "_egress")]
impl ZeroizingReaderConfig {
    fn new(cfg: ReaderConfig) -> Self {
        Self(cfg)
    }

    fn try_attach_token_provider(
        &mut self,
        provider: crate::token_provider::TokenProvider,
    ) -> Result<()> {
        if !matches!(self.0.auth, crate::egress::auth::AuthMode::None) {
            return Err(error::fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH
            ));
        }
        if self.0.token_provider.is_some() {
            return Err(error::fmt!(
                ConfigError,
                "{}",
                crate::token_provider::PROVIDER_ALREADY_ATTACHED
            ));
        }
        if let Some(err) = provider.attach_error() {
            return Err(err);
        }
        self.0.token_provider = Some(provider);
        Ok(())
    }

    fn get(&self) -> &ReaderConfig {
        &self.0
    }
}

#[cfg(feature = "_egress")]
impl Drop for ZeroizingReaderConfig {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

/// Where a pooled reader's configuration comes from.
///
/// One connect string drives both the ingest and the query side, and the two
/// parsers do not accept the same values: the sender treats the query-side keys
/// as pass-through (see `QWP_WS_PORTABLE_CONFIG_KEYS`), while `ReaderConfig`
/// range-checks them. Parsing the query side eagerly is what lets a rotating
/// token provider be wired into every pooled reader, but making that parse
/// fatal would refuse a connect string this pool accepted before the parse
/// moved forward -- breaking an ingest-only deployment on upgrade, over a value
/// its query side never used. In discovery mode (`wss::discovery=...`), query
/// validation is always eager and fail-closed.
#[cfg(feature = "_egress")]
enum ReaderConfigSource {
    /// Parsed at connect time, with any rotating token provider already wired
    /// in and inherited by every pooled reader connection.
    Ready(Box<ZeroizingReaderConfig>),
    /// The connect string carries a query-side value `ReaderConfig` rejects
    /// (static `addr=` mode only).
    /// The pool still opens for ingest; the failure is reproduced from the
    /// original string if and when a reader is actually asked for, which is the
    /// same point, and the same error, a caller met before the parse was
    /// hoisted to connect time. A token provider cannot be wired into a config
    /// that does not parse, but nothing here can produce a reader anyway.
    Deferred(String),
}

struct DbInner {
    /// Reusable reader configuration. Kept as a resolved config rather than the
    /// original connect string so programmatic state such as a rotating token
    /// provider is inherited by every pooled reader connection.
    #[cfg(feature = "_egress")]
    reader_config: ReaderConfigSource,
    /// Pool-scoped coordinator discovery hub (`Some` in discovery mode, `None`
    /// in static `addr=` mode). Owns at most one coordinator watch stream and
    /// the shared QuestDB data-plane CA roots reloader.
    discovery_hub: Option<Arc<SharedDiscoveryHub>>,
    /// Permanent pool shutdown abort handle. Tripped during [`QuestDb::drop`]
    /// so blocked pooled direct-column dials and retryable borrow backoff
    /// sleeps wake in `< 50 ms`.
    pool_abort: LookupAbortHandle,
    /// Resolved, reusable QWP/WebSocket connect ingredients (endpoint list,
    /// TLS, auth, config). Every sender connection — first-borrow open,
    /// auto-grow, and failover re-borrow — opens through this connector so it rotates
    /// across the configured endpoints. A single-endpoint pool behaves
    /// exactly as before (one endpoint, no rotation).
    connector: QwpWsConnector,
    /// Buffer-factory configuration retained directly on the pool root so a
    /// caller can create a QWP/WebSocket Buffer without borrowing a sender.
    buffer_max_name_len: usize,
    /// One health tracker shared by every static connect attempt (`None` in
    /// discovery mode, where static `QwpWsConnector::endpoints` is empty). A
    /// connect failure or mid-stream transport death marks the offending
    /// endpoint unhealthy so subsequent borrows skip it until it re-probes
    /// healthy; role rejects rotate to the writable primary.
    health: Option<Mutex<QwpWsHostHealthTracker>>,
    /// Warm minimum the reaper preserves in the store-and-forward
    /// ingestion pool.
    sender_pool_min: usize,
    /// Hard cap on the store-and-forward ingestion pool and on the direct
    /// column-sender pool (both are ingestion-side connections).
    sender_pool_max: usize,
    /// Warm minimum the reaper preserves in the reader pool.
    #[cfg(feature = "_egress")]
    query_pool_min: usize,
    /// Hard cap on the reader pool.
    #[cfg(feature = "_egress")]
    query_pool_max: usize,
    /// How long an at-cap borrow waits for a connection to be returned
    /// before failing. Zero disables waiting (fail-fast).
    acquire_timeout: Duration,
    /// `sf_dir` set: store-and-forward senders use pool-minted disk slots.
    sf_disk: bool,
    /// Configured `sender_id` kept as the slot base. Disk-backed pool slots are
    /// minted as `<base>-ingest-<index>`.
    slot_base_id: String,
    /// Managed ingestion slot range excluded from orphan scans so sibling
    /// senders do not adopt each other's live pool slots.
    managed_slot_exclusion: Option<QwpWsManagedSlotExclusion>,
    /// Same-base managed slots left outside this pool's live index range by a
    /// larger previous run. Snapshotted once before the pool is published and
    /// reused by every sender build, so borrow-triggered growth never rescans
    /// `sf_dir`. The pool namespace is exclusive: a same-base slot created
    /// after connect is recovered by the next pool instance.
    out_of_range_recovery_candidates: Vec<PathBuf>,
    idle_timeout: Duration,
    /// Pool-wide connection lifecycle event source (dispatcher + attempt
    /// counter + success-classification state). Fixed at connect — with a
    /// listener via [`QuestDb::connect_with_listener`], disabled otherwise —
    /// before any recovery sender is pre-opened, so every direct or
    /// store-and-forward emitter reports through it from its first connect.
    conn_events: Arc<conn_events::ConnectionEventSource>,
    state: Mutex<PoolState<PooledSenderCore>>,
    /// Always-direct column-sender pool, independent of `sf_dir`. Backs
    /// [`QuestDb::borrow_direct_column_sender`] (DataFrame ingestion). Lazy-init
    /// like the reader pool: starts empty, opens a direct
    /// connection on demand, recycles through its own free list and the shared
    /// `sender_pool_max` cap. Kept separate from `state` so DataFrame ingest always
    /// gets a plain pipelined connection even when `state` is in
    /// store-and-forward mode.
    direct_state: Mutex<PoolState<DirectSenderCore>>,
    /// Reader pool. Lazy-init: starts empty, populated on first
    /// `borrow_reader_owned` call. Sized by `query_pool_min` /
    /// `query_pool_max` with the shared `idle_timeout`, but
    /// tracks and caps them on an independent free list, so heavy ingest
    /// can't starve queries. The caps are enforced separately, so the
    /// combined live connection count across the store-and-forward ingress,
    /// direct ingestion, and reader pools can reach up to
    /// `2 * sender_pool_max + query_pool_max`.
    #[cfg(feature = "_egress")]
    reader_state: Mutex<ReaderPoolState>,
    /// Wakes at-cap store-and-forward borrows when a sender is returned or
    /// an in-flight disk slot close releases its flock. Paired with `state`.
    cv: Condvar,
    /// Wakes the reaper on shutdown, without triggering a sweep on every
    /// store-and-forward sender return. Also paired with `state`.
    reaper_cv: Condvar,
    /// Wakes at-cap direct-pool borrows when a direct sender is returned
    /// or a reservation is rolled back. Paired with `direct_state`.
    direct_cv: Condvar,
    /// Wakes at-cap reader borrows when a reader is returned or a
    /// reservation is rolled back. Paired with `reader_state`.
    #[cfg(feature = "_egress")]
    reader_cv: Condvar,
    /// Test-only condvar notified when a borrower parks on `reader_cv`,
    /// kept separate from `reader_cv` so concurrent test waiters do not
    /// wake each other. Paired with `reader_state`.
    #[cfg(all(test, feature = "_egress"))]
    reader_waiter_cv: Condvar,
    /// Pool-wide server-rejection event source. Every rejection a
    /// store-and-forward runner records is published through it: to the
    /// user handler on a dedicated dispatcher thread when one was
    /// registered, otherwise to the log (warn for retriable policies,
    /// error for terminal), so silence is never the default.
    rejections: Arc<rejection_events::RejectionEventSource>,
    shutdown: AtomicBool,
}

#[derive(Default)]
struct SlotReservations(Option<Vec<bool>>);

impl SlotReservations {
    fn with_disk_slots(pool_max: usize) -> Self {
        Self(Some(vec![false; pool_max]))
    }

    fn reserved_total(&self, fallback_total: usize) -> usize {
        match &self.0 {
            Some(slots) => slots.iter().filter(|in_use| **in_use).count(),
            None => fallback_total,
        }
    }

    fn allocate(&mut self) -> Option<usize> {
        let slots = self.0.as_mut()?;
        let index = slots.iter().position(|in_use| !*in_use)?;
        slots[index] = true;
        Some(index)
    }

    fn reserve(&mut self, index: usize) -> bool {
        let Some(slots) = self.0.as_mut() else {
            return false;
        };
        let Some(slot) = slots.get_mut(index) else {
            return false;
        };
        if *slot {
            return false;
        }
        *slot = true;
        true
    }

    fn free(&mut self, slot_index: Option<usize>) {
        if let (Some(slots), Some(index)) = (&mut self.0, slot_index)
            && let Some(slot) = slots.get_mut(index)
        {
            *slot = false;
        }
    }
}

struct PoolState<S> {
    /// Idle connections. Borrow/return is LIFO on the back (push/pop);
    /// the reaper drains the oldest entries from the front. Keeps hot
    /// connections warm in the common case while the reaper still
    /// retires entries in age order.
    free: Vec<PoolEntry<S>>,
    /// Sum of currently-borrowed senders + in-flight grow operations.
    in_use: usize,
    /// Reserved disk slots whose sender has started close/drop but has not yet
    /// released the slot flock. Borrowers at cap may wait for this to complete.
    closing: usize,
    /// Disk-backed store-and-forward slot reservations. Empty for in-memory
    /// SF and direct senders; populated for pool-minted disk slot indices.
    slots: SlotReservations,
    /// Number of threads currently parked inside the acquire-timeout condvar
    /// wait (test-only synchronization hook).
    #[cfg(test)]
    waiting_acquire: usize,
}

impl<S> Default for PoolState<S> {
    fn default() -> Self {
        Self {
            free: Vec::new(),
            in_use: 0,
            closing: 0,
            slots: SlotReservations::default(),
            #[cfg(test)]
            waiting_acquire: 0,
        }
    }
}

impl<S> PoolState<S> {
    fn total(&self) -> usize {
        self.free.len() + self.in_use
    }

    fn with_disk_slots(pool_max: usize) -> Self {
        Self {
            free: Vec::new(),
            in_use: 0,
            closing: 0,
            slots: SlotReservations::with_disk_slots(pool_max),
            #[cfg(test)]
            waiting_acquire: 0,
        }
    }

    fn reserved_total(&self) -> usize {
        self.slots.reserved_total(self.total())
    }

    fn allocate_slot_index(&mut self) -> Option<usize> {
        self.slots.allocate()
    }

    fn reserve_slot_index(&mut self, index: usize) -> bool {
        self.slots.reserve(index)
    }

    fn free_slot_index(&mut self, slot_index: Option<usize>) {
        self.slots.free(slot_index);
    }
}

struct PoolEntry<S> {
    sender: S,
    slot_index: Option<usize>,
    // Fixed-size SF pools never reap idle entries.
    last_idle_at: Option<Instant>,
}

struct PooledSender<S> {
    sender: S,
    slot_index: Option<usize>,
}

#[cfg(feature = "_egress")]
#[derive(Default)]
struct ReaderPoolState {
    /// Idle readers, oldest at front, newest at back (push on return /
    /// pop on borrow). Same FIFO/LIFO discipline as the sender free list.
    free: Vec<ReaderPoolEntry>,
    /// Currently-borrowed readers + in-flight grow operations (`connecting`).
    in_use: usize,
    /// Subset of `in_use` slots currently running a blocking connect outside the lock.
    connecting: usize,
    /// Number of callers currently parked on `reader_cv.wait_timeout` (test sync only).
    #[cfg(test)]
    parked_waiters: usize,
}

#[cfg(feature = "_egress")]
impl ReaderPoolState {
    fn total(&self) -> usize {
        self.free.len() + self.in_use
    }
}

#[cfg(feature = "_egress")]
struct ReaderPoolEntry {
    /// The reader carries its own per-connection state (symbol dict,
    /// schema registry, request-id sequence) inside itself, so unlike
    /// the sender pool we don't need to track them as separate fields.
    reader: Reader,
    last_idle_at: Instant,
}

/// Connection counts for a single pool inside a [`QuestDb`], part of the
/// unstable diagnostics snapshot returned by [`QuestDb::dbg_pool_counts`].
///
/// **Not semver-stable.** `#[doc(hidden)]` and `#[non_exhaustive]`; exists for
/// soak / leak harnesses to assert the pool drains back to a steady baseline
/// after load and failover episodes.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DbgPoolCount {
    /// Idle connections parked on the free list.
    pub free: usize,
    /// Borrowed connections plus in-flight grow operations.
    pub in_use: usize,
    /// Disk store-and-forward slots that have begun close/drop but have not
    /// yet released their slot flock. Always 0 for the direct and reader
    /// pools (they hold no disk slots).
    pub closing: usize,
}

/// Per-pool connection-count snapshot for a [`QuestDb`], for soak / leak
/// diagnostics. **Not semver-stable** (`#[doc(hidden)]`, `#[non_exhaustive]`).
///
/// The ingestion and direct pools are each capped at `sender_pool_max` and
/// the reader pool at `query_pool_max`, so `free + in_use` summed across all
/// three fields can reach `2 * sender_pool_max + query_pool_max` when egress
/// is enabled.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DbgPoolCounts {
    /// Store-and-forward ingestion pool (the pool behind `borrow_sender`).
    pub ingress: DbgPoolCount,
    /// Always-direct column-sender pool (DataFrame ingest, the pool behind
    /// `borrow_direct_column_sender`).
    pub column_direct: DbgPoolCount,
    /// Reader (egress) pool. Always zero when the crate is built without an
    /// egress feature.
    pub reader: DbgPoolCount,
}

struct ManagedSlotRecoveryCandidate {
    index: usize,
    path: PathBuf,
}

#[derive(Default)]
struct ManagedSlotRecoveryScan {
    in_range: Vec<ManagedSlotRecoveryCandidate>,
    out_of_range: Vec<PathBuf>,
}

fn managed_slot_exclusion(base: &str, pool_max: usize) -> QwpWsManagedSlotExclusion {
    QwpWsManagedSlotExclusion::new(managed_slot_prefix(base), pool_max)
}

fn managed_slot_id(base: &str, index: usize) -> String {
    managed_slot_exclusion(base, usize::MAX).slot_name(index)
}

fn managed_slot_prefix(base: &str) -> String {
    format!("{base}-ingest-")
}

fn parse_managed_slot_id(base: &str, name: &str) -> Option<usize> {
    managed_slot_exclusion(base, usize::MAX).parse_index(name)
}

fn managed_slot_recovery_scan_from(
    sf_dir: &Path,
    base: &str,
    pool_max: usize,
) -> ManagedSlotRecoveryScan {
    let Ok(entries) = std::fs::read_dir(sf_dir) else {
        return ManagedSlotRecoveryScan::default();
    };
    let mut scan = ManagedSlotRecoveryScan::default();
    for entry in entries.flatten() {
        let slot_path = entry.path();
        if !slot_path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(index) = parse_managed_slot_id(base, &name) else {
            continue;
        };
        if !is_candidate_orphan(&slot_path) {
            continue;
        }
        // In-range managed slots are owned by this live pool even when they
        // are not currently borrowed. They are pre-opened by connect-time
        // recovery, so a sibling drainer must not take their flock.
        if index < pool_max {
            scan.in_range.push(ManagedSlotRecoveryCandidate {
                index,
                path: slot_path,
            });
        } else {
            // The pool-lifetime snapshot emits this warning once per candidate
            // instead of repeating it on every borrow-triggered sender build.
            log::warn!(
                "adopting out-of-range store-and-forward slot `{}`; \
                 `<sender_id>-ingest-*` directories under \
                 sf_dir belong to the QuestDb pool namespace, so use a unique \
                 sender_id for pools sharing an sf_dir",
                slot_path.display()
            );
            scan.out_of_range.push(slot_path);
        }
    }
    scan
}

/// Pre-open dirty in-range disk-SF slots at connect so a restart at lower
/// concurrency still replays all recoverable queued frames without waiting for
/// the exact high index to be borrowed again.
///
/// Recovery senders count toward the ingestion pool total like ordinary parked
/// senders. They are reaped only after their queues are delivered and idle past
/// the timeout, and drain on pool close via `drain_sfa_senders_bounded`. Each
/// pre-opened sender also enrolls the pool's snapshotted out-of-range managed
/// slots in its orphan-drainer set, so those slots may begin replay at connect
/// as well.
fn preopen_recovery_senders(
    inner: &Arc<DbInner>,
    in_range_candidates: &[ManagedSlotRecoveryCandidate],
) {
    for candidate in in_range_candidates {
        preopen_recovery_sender(
            inner,
            candidate.index,
            &candidate.path,
            &inner.out_of_range_recovery_candidates,
        );
    }
}

fn preopen_recovery_sender(
    inner: &Arc<DbInner>,
    index: usize,
    slot_path: &Path,
    recovery_candidates: &[PathBuf],
) {
    let slot = {
        let mut state = lock_state(&inner.state);
        if !state.reserve_slot_index(index) {
            return;
        }
        state.in_use += 1;
        InUseSlot {
            state: &inner.state,
            cv: &inner.cv,
            slot_index: Some(index),
            armed: true,
        }
    };

    match connect_sfa_pool_with_recovery_candidates(
        inner,
        Some(index),
        recovery_candidates,
        true,
        None,
    ) {
        Ok(sender) => {
            let slot_index = slot.slot_index;
            {
                let mut state = lock_state(&inner.state);
                state.in_use = state.in_use.saturating_sub(1);
                state.free.push(PoolEntry {
                    sender,
                    slot_index,
                    last_idle_at: (inner.sender_pool_min < inner.sender_pool_max)
                        .then(Instant::now),
                });
            }
            slot.commit();
            inner.cv.notify_all();
        }
        Err(err) => {
            log::warn!(
                "skipping parked store-and-forward ingestion slot `{}` during recovery: {}",
                slot_path.display(),
                err
            );
        }
    }
}

impl QuestDb {
    /// Open a pool against `conf`.
    ///
    /// The connect string must use a QWP/WebSocket schema (`ws::` or `wss::`),
    /// targeting either static `addr=` endpoints or coordinator discovery via
    /// `wss::discovery=...`. Pool-specific keys are recognised:
    ///
    /// | Key                  | Default | Meaning                                                          |
    /// |----------------------|---------|------------------------------------------------------------------|
    /// | `sender_pool_min`    | 1       | Warm minimum of the ingestion pool, pre-opened at connect unless `lazy_connect=true`. |
    /// | `sender_pool_max`    | 4       | Hard cap on the ingestion pool; the direct column-sender pool used by DataFrame ingestion is capped separately at the same value. |
    /// | `query_pool_min`     | 1 (0 when lazy) | Warm minimum of the reader pool, pre-opened at connect unless `lazy_connect=true`. |
    /// | `query_pool_max`     | 4       | Hard cap on the reader pool. |
    /// | `acquire_timeout_ms` | 5000    | How long an at-cap borrow waits for a return before failing; `0` fails immediately. |
    /// | `idle_timeout_ms`    | 60000   | Above-minimum idle connections are closed after this long. |
    /// | `pool_reap`          | `auto`  | `auto` runs a background reaper; `manual` requires `reap_idle`. |
    /// | `lazy_connect`       | `false` | Tolerate a down server at startup: connect opens nothing, senders buffer and connect in the background, readers connect on first borrow. |
    ///
    /// Key names and defaults match the Java client's `QuestDBBuilder`; the
    /// Java-only lifecycle keys (`max_lifetime_ms`, `housekeeper_interval_ms`,
    /// `query_close_timeout_ms`) have no counterpart here — the reaper tick
    /// and `close_flush_timeout` own those responsibilities.
    ///
    /// [`Self::borrow_sender`] is always store-and-forward (in-memory when no
    /// `sf_dir`, disk-backed when set). Setting `sf_dir` gives every pooled
    /// sender its own slot directory, minted from the configured `sender_id`
    /// base as `<base>-ingest-<index>`. Those `<sender_id>-ingest-*`
    /// directories are reserved for this pool namespace under `sf_dir`; use a
    /// unique `sender_id` for each pool that shares an `sf_dir`.
    /// `sender_pool_min` / `sender_pool_max` apply to this unified ingestion pool. At
    /// cap, borrows return `InvalidApiCall` except disk-backed
    /// ingestion borrows can wait up to `close_flush_timeout` (default 5s)
    /// while an in-flight slot close releases its lock. For a plain pipelined
    /// (non-SF) connection — used by DataFrame ingestion — see
    /// [`Self::borrow_direct_column_sender`].
    ///
    /// Startup matches the Java client. By default `connect` is **eager**:
    /// it pre-opens `sender_pool_min` ingest senders — honoring only an
    /// explicitly set `initial_connect_retry`: `off` (the default) fails
    /// fast, `sync` retries within the reconnect budget, `async` connects in
    /// the background — and `query_pool_min` readers, which have no retry
    /// mode and always connect synchronously, failing fast; `sync` governs
    /// only the ingest side. Reconnect-to-sync promotion applies only to
    /// standalone [`SenderBuilder::build`]; pools honor only an explicitly
    /// set mode. Bare `initial_connect_retry=async` is likewise not a
    /// non-blocking startup while `query_pool_min > 0`; `lazy_connect=true`
    /// is. Growth borrows beyond the minimum honor the same rules.
    ///
    /// With `lazy_connect=true` the pool tolerates a down server at startup:
    /// `connect` performs no blocking network I/O, `query_pool_min` defaults
    /// to 0 (readers connect lazily on first use), and every ingest borrow
    /// creates its local store-and-forward producer immediately and connects
    /// in the background, so the borrower can buffer while the server is
    /// absent. An explicit blocking `initial_connect_retry` alongside
    /// `lazy_connect=true` is rejected as a configuration conflict. In
    /// disk-backed store-and-forward mode, either variant may pre-open parked
    /// recovery senders whose initial connect and replay run in the
    /// background. Direct senders open their transport on first borrow.
    /// `sender_pool_min` / `query_pool_min` are the warm minimums the reaper
    /// keeps.
    ///
    /// # Store-and-forward durability
    ///
    /// Disk store-and-forward (`sf_dir`) writes queued frames and their symbol
    /// dictionary to disk but does **not** `fsync` — the data is *page-cache
    /// durable*, matching the standalone QWP/WebSocket sender. That survives a **process / JVM
    /// crash** (unacked frames replay on the next borrow / recovery), but **not**
    /// a **host / power crash**, which can lose or tear unflushed pages. A
    /// recovery that finds a torn symbol dictionary (or a frame whose dictionary
    /// cannot be re-registered on the fresh server) fails loudly with a
    /// **terminal, resend-required** error —
    /// [`StoreResendRequired`](crate::ErrorCode::StoreResendRequired), a code
    /// *distinct from* the transient [`SocketError`](crate::ErrorCode::SocketError)
    /// you would retry, so callers can branch on it directly. The sender's own
    /// reconnect/failover loops treat it as terminal (they stop) rather than
    /// retrying it to their deadline. Those rows must be re-ingested from their
    /// source, not retried in place.
    /// In-memory store-and-forward (no `sf_dir`) has no cross-restart durability.
    ///
    /// # Coordinator discovery (`wss::discovery=...`)
    ///
    /// Discovery pools share a single coordinator discovery client and at most
    /// one active coordinator watch stream across all pooled row/store-and-forward
    /// writers, direct column writers, orphan drainers, and query readers.
    /// `sender_pool_min` defaults to `1` (matching static pools); read-only
    /// discovery pools may set `sender_pool_min=0` explicitly. Every
    /// `wss::discovery=...` pool (including `sender_pool_min=0` pools) eagerly
    /// enforces TLS 1.3 with strict certificate verification, background
    /// progress mode, positive timeouts and durable-ACK keepalive interval,
    /// replicated durable acknowledgements (omitted, `on`, and `replicated`
    /// normalize to replicated durable ACK and default pooled direct/Arrow/Polars
    /// flushes to [`AckLevel::Durable`]), and fail-closed query-side
    /// configuration validation.
    ///
    /// # Oversize chunks
    ///
    /// A chunk too large for one frame is split into several frames and may
    /// be committed in more than one server transaction: always once per
    /// frame with `sf_dir`; without `sf_dir` normally once, at its last frame,
    /// but earlier if the sender's queue byte budget is tight. Do not rely on
    /// oversize-chunk atomicity. Without `sf_dir` the server also withholds
    /// the acks of the chunk's earlier frames until its committing frame
    /// lands, so a `wait` no-progress deadline sees no watermark movement for
    /// the whole chunk; size the timeout for the largest chunk you flush.
    ///
    pub fn connect(conf: &str) -> Result<Self> {
        Self::connect_with_handlers(conf, ConnectHandlers::default())
    }

    /// [`Self::connect`] with a connection lifecycle listener. Events (see
    /// [`ConnectionEventKind`](crate::ingress::ConnectionEventKind)) are
    /// delivered on a dedicated dispatcher thread through a bounded
    /// inbox — a slow listener can never stall connect, publish, or
    /// reconnect paths; on overflow the oldest undelivered event is
    /// dropped (counted by [`Self::connection_events_dropped`]).
    ///
    /// All direct and store-and-forward senders share this one source and
    /// inbox. Concurrent emitters are serialized into the inbox in emission
    /// order. `inbox_capacity == 0` selects the default (64).
    ///
    /// The listener is registered before the pool opens anything, so it
    /// observes every transition — including the initial
    /// [`Connected`](crate::ingress::ConnectionEventKind::Connected) of disk
    /// recovery senders pre-opened by connect itself. This is the only way to
    /// attach a listener to a pool: registration after connect would race
    /// those recovery connects and could miss them.
    pub fn connect_with_listener(
        conf: &str,
        listener: crate::ingress::ConnectionListener,
        inbox_capacity: usize,
    ) -> Result<Self> {
        Self::connect_with_handlers(
            conf,
            ConnectHandlers {
                connection_listener: Some(listener),
                connection_event_inbox_capacity: inbox_capacity,
                ..ConnectHandlers::default()
            },
        )
    }

    /// [`Self::connect`] with any combination of a connection lifecycle
    /// listener (see [`Self::connect_with_listener`]) and a server-rejection
    /// handler.
    ///
    /// The rejection handler receives every server rejection any of the
    /// pool's store-and-forward connections records — including rejections
    /// for frames whose lease was already returned — on a dedicated
    /// dispatcher thread through a bounded inbox (overflow drops the oldest
    /// event, counted by [`Self::rejection_events_dropped`]). Without a
    /// handler every rejection is logged instead: warn for retriable
    /// policies (the frames are replayed, not lost), error for terminal
    /// ones. Use the handler for dead-lettering, alerting, and metrics;
    /// producer-side abort logic belongs with the terminal error raised by
    /// the sender calls themselves.
    pub fn connect_with_handlers(conf: &str, handlers: ConnectHandlers) -> Result<Self> {
        Self::connect_with_handlers_and_provider(conf, handlers, None)
    }

    /// [`Self::connect`] with one rotating Bearer-token provider shared by all
    /// ingestion and query connections created by the pool. The callback is
    /// pulled on every sender/reader connect and reconnect.
    ///
    /// Call an interactive provider once on the main thread before constructing
    /// an eager pool. Otherwise initial sender/reader prewarming may invoke it
    /// from connection setup, and lazy/background senders may invoke it from a
    /// worker thread.
    ///
    /// A [`RefreshingTokenProvider`](crate::token_provider::RefreshingTokenProvider)
    /// that was already closed is refused here, with the permanent error its
    /// [`token`](crate::token_provider::RefreshingTokenProvider::token) returns.
    pub fn connect_with_token_provider<P>(conf: &str, provider: P) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        Self::connect_with_handlers_and_token_provider(conf, ConnectHandlers::default(), provider)
    }

    /// [`Self::connect_with_handlers`] with one rotating Bearer-token provider
    /// shared by the sender and reader pools.
    pub fn connect_with_handlers_and_token_provider<P>(
        conf: &str,
        handlers: ConnectHandlers,
        provider: P,
    ) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        Self::connect_with_handlers_and_provider(
            conf,
            handlers,
            Some(crate::token_provider::TokenProvider::new(provider)),
        )
    }

    /// Binding-only form that shares one authentication object's isolated QWP
    /// acquisition across every sender and reader attachment in this pool.
    #[doc(hidden)]
    pub fn connect_with_handlers_and_token_provider_with_isolation<P>(
        conf: &str,
        handlers: ConnectHandlers,
        provider: P,
        isolation: crate::TokenProviderIsolation,
    ) -> Result<Self>
    where
        P: crate::token_provider::BearerTokenProvider + 'static,
    {
        Self::connect_with_handlers_and_provider(
            conf,
            handlers,
            Some(crate::token_provider::TokenProvider::new_with_isolation(
                provider, isolation,
            )),
        )
    }

    fn connect_with_handlers_and_provider(
        conf: &str,
        handlers: ConnectHandlers,
        token_provider: Option<crate::token_provider::TokenProvider>,
    ) -> Result<Self> {
        Self::connect_impl(conf, handlers, token_provider)
    }

    fn connect_impl(
        conf: &str,
        handlers: ConnectHandlers,
        token_provider: Option<crate::token_provider::TokenProvider>,
    ) -> Result<Self> {
        let parsed = conf::parse(conf)?;
        // The public ingestion pool is always store-and-forward: in-memory
        // queues when no `sf_dir`, disk-backed pool-minted slots when set.
        let sf_disk = parsed.sf_disk;
        let is_discovery = parsed.is_discovery;
        let pool_cfg = parsed.pool;

        let mut builder = SenderBuilder::from_conf(conf)?;
        // In discovery mode, query-side validation is eager and fail-closed.
        // In static mode, query-side rejections remain deferred so ingest-only
        // deployments keep opening unchanged (see `ReaderConfigSource`).
        #[cfg(feature = "_egress")]
        let mut reader_config = if is_discovery {
            Some(ZeroizingReaderConfig::new(ReaderConfig::from_conf(conf)?))
        } else {
            match ReaderConfig::from_conf(conf) {
                Ok(cfg) => Some(ZeroizingReaderConfig::new(cfg)),
                Err(e) => {
                    log::warn!(
                        "Ignoring the query-side configuration for this connection: {e}. \
                         Ingestion is unaffected, and this is reported again if a reader \
                         or query is requested."
                    );
                    None
                }
            }
        };
        if let Some(provider) = token_provider {
            // Preserve one isolated-acquisition identity while sharing this
            // provider across the pool's sender and reader factories. Reboxing
            // `provide()` in each factory used to create an independent cell
            // per attachment and defeated the global worker bound.
            builder = builder.qwp_ws_token_provider_object(provider.clone())?;
            #[cfg(feature = "_egress")]
            if let Some(cfg) = reader_config.as_mut() {
                cfg.try_attach_token_provider(provider)?;
            }
        }
        // Complete all synchronous discovery and connector validation before
        // spawning background discovery watch or event dispatcher threads so
        // invalid configs never dial `:9093` or spawn/join threads on error.
        #[cfg(feature = "_egress")]
        let discovery_hub_ingredients = if is_discovery {
            let Some(cfg) = reader_config.as_ref().map(ZeroizingReaderConfig::get) else {
                return Err(error::fmt!(
                    ConfigError,
                    "missing discovery reader configuration"
                ));
            };
            cfg.validate()?;
            let disc_cfg = cfg
                .discovery_config()
                .ok_or_else(|| error::fmt!(ConfigError, "missing discovery configuration"))?;
            let roots_reloader = crate::egress::tls::build_discovery_roots_reloader(cfg)?;
            let client: Arc<dyn DiscoveryClient> =
                Arc::new(CoordinatorDiscoveryClient::new(disc_cfg.clone())?);
            Some((client, roots_reloader, disc_cfg.stale_after))
        } else {
            None
        };
        #[cfg(not(feature = "_egress"))]
        let discovery_hub_ingredients = if is_discovery {
            let parsed_disc = builder
                .resolve_discovery_config()?
                .ok_or_else(|| error::fmt!(ConfigError, "missing discovery configuration"))?;
            let password = extract_discovery_roots_password(conf)?;
            let roots_reloader = Arc::new(crate::discovery::tls::TlsRootsReloader::new(
                parsed_disc.data_plane_roots,
                password,
                parsed_disc.data_plane_ca,
            )?);
            let client: Arc<dyn DiscoveryClient> = Arc::new(CoordinatorDiscoveryClient::new(
                parsed_disc.discovery.clone(),
            )?);
            Some((client, roots_reloader, parsed_disc.discovery.stale_after))
        } else {
            None
        };
        #[cfg(feature = "_egress")]
        let reader_config = match reader_config {
            Some(cfg) => ReaderConfigSource::Ready(Box::new(cfg)),
            None => ReaderConfigSource::Deferred(conf.to_string()),
        };
        if pool_cfg.lazy_connect {
            // Java's lazy_connect injects an async initial connect into the
            // ingest config once; every pooled sender then inherits it.
            builder.force_async_initial_connect();
        }
        let buffer_max_name_len = builder.configured_max_name_len();
        let connector = builder.build_qwp_ws_connector()?;
        debug_assert!(
            !is_discovery
                || connector.request_durable_ack()
                    == crate::ingress::DurableAckTiers::LegacyReplicated
        );

        let discovery_hub = match discovery_hub_ingredients {
            Some((client, roots_reloader, stale_after)) => Some(SharedDiscoveryHub::new(
                client,
                roots_reloader,
                stale_after,
            )?),
            None => None,
        };
        let conn_events = match handlers.connection_listener {
            Some(listener) => conn_events::ConnectionEventSource::new(
                listener,
                handlers.connection_event_inbox_capacity,
            ),
            None => conn_events::ConnectionEventSource::disabled(),
        };
        let rejections = match handlers.error_handler {
            Some(handler) => rejection_events::RejectionEventSource::with_handler(
                handler,
                handlers.error_inbox_capacity,
            ),
            None => rejection_events::RejectionEventSource::logging_default(),
        };
        let health = if is_discovery {
            None
        } else {
            Some(Mutex::new(QwpWsHostHealthTracker::new(
                connector.endpoint_count(),
            )))
        };
        let slot_base_id = connector.sender_id().to_owned();
        let managed_slot_exclusion = if sf_disk {
            Some(managed_slot_exclusion(
                &slot_base_id,
                pool_cfg.sender_pool_max,
            ))
        } else {
            None
        };
        // Snapshot managed recovery before any sender is built.
        let recovery_scan = if sf_disk {
            connector
                .sf_dir()
                .map(|sf_dir| {
                    managed_slot_recovery_scan_from(sf_dir, &slot_base_id, pool_cfg.sender_pool_max)
                })
                .unwrap_or_default()
        } else {
            ManagedSlotRecoveryScan::default()
        };
        let ManagedSlotRecoveryScan {
            in_range: in_range_recovery_candidates,
            out_of_range: out_of_range_recovery_candidates,
        } = recovery_scan;

        // Start empty; connect-time recovery may pre-open dirty disk-SF slots
        // after `inner` exists, otherwise the pools open on first borrow.
        let free = Vec::new();

        let inner = Arc::new(DbInner {
            #[cfg(feature = "_egress")]
            reader_config,
            discovery_hub,
            pool_abort: LookupAbortHandle::new(),
            connector,
            buffer_max_name_len,
            health,
            sender_pool_min: pool_cfg.sender_pool_min,
            sender_pool_max: pool_cfg.sender_pool_max,
            #[cfg(feature = "_egress")]
            query_pool_min: pool_cfg.query_pool_min,
            #[cfg(feature = "_egress")]
            query_pool_max: pool_cfg.query_pool_max,
            acquire_timeout: pool_cfg.acquire_timeout,
            sf_disk,
            slot_base_id,
            managed_slot_exclusion,
            out_of_range_recovery_candidates,
            idle_timeout: pool_cfg.idle_timeout,
            state: Mutex::new(if sf_disk {
                PoolState::with_disk_slots(pool_cfg.sender_pool_max)
            } else {
                PoolState {
                    free,
                    ..PoolState::default()
                }
            }),
            direct_state: Mutex::new(PoolState::default()),
            #[cfg(feature = "_egress")]
            reader_state: Mutex::new(ReaderPoolState::default()),
            cv: Condvar::new(),
            reaper_cv: Condvar::new(),
            direct_cv: Condvar::new(),
            #[cfg(feature = "_egress")]
            reader_cv: Condvar::new(),
            #[cfg(all(test, feature = "_egress"))]
            reader_waiter_cv: Condvar::new(),
            rejections: Arc::new(rejections),
            shutdown: AtomicBool::new(false),
            conn_events: Arc::new(conn_events),
        });

        let reaper = match pool_cfg.pool_reap {
            PoolReap::Auto => Some(spawn_reaper(Arc::clone(&inner)).map_err(|err| {
                inner.shutdown.store(true, Ordering::SeqCst);
                inner.pool_abort.abort();
                if let Some(hub) = inner.discovery_hub.as_ref() {
                    hub.close(HUB_CLOSE_JOIN_TIMEOUT);
                }
                crate::Error::new(
                    crate::ErrorCode::SocketError,
                    format!("Failed to spawn pool reaper thread: {err}"),
                )
            })?),
            PoolReap::Manual => None,
        };

        let db = Self { inner, reaper };
        // Prewarm BEFORE recovery pre-open, matching the Java client's order.
        // On error the drop of `db` closes whatever was opened and tears down
        // any shared discovery hub cleanly.
        if !pool_cfg.lazy_connect {
            prewarm_min_connections(&db)?;
        }
        // Recovery pre-open then re-adopts any dirty slots prewarm did not
        // claim.
        preopen_recovery_senders(&db.inner, &in_range_recovery_candidates);
        Ok(db)
    }

    /// Create a caller-owned QWP/WebSocket row buffer using this pool's
    /// configured table/column name limit. The buffer is independent of any
    /// particular sender borrow and may be filled or moved before it is
    /// published by a store-and-forward sender from this pool.
    pub fn new_buffer(&self) -> Buffer {
        Buffer::qwp_ws_with_max_name_len(self.inner.buffer_max_name_len)
    }

    /// Configured name limit used by [`Self::new_buffer`]. Exposed for the C++
    /// wrapper so a moved-from buffer can lazily recreate the same kind of
    /// buffer without retaining a pool reference.
    #[doc(hidden)]
    pub fn buffer_max_name_len(&self) -> usize {
        self.inner.buffer_max_name_len
    }

    /// Borrow a sender.
    ///
    /// Selection: pop the most-recently-returned slot from the free list;
    /// failing that, open a new connection if we are below `sender_pool_max`;
    /// failing that, in disk-backed store-and-forward mode only, wait up to
    /// `close_flush_timeout` (default 5s) while an in-flight slot close
    /// releases its lock; failing that, wait up to `acquire_timeout_ms` for a
    /// return (`acquire_timeout_ms=0` fails fast); failing that, return
    /// `InvalidApiCall`.
    ///
    /// A borrow that opens a new connection honors `initial_connect_retry`:
    /// `off` (the default) connects synchronously and fails fast, `sync`
    /// retries within the reconnect budget before returning. Under
    /// `lazy_connect=true` the connection starts in the background instead,
    /// so the borrow succeeds even while the server is away; see
    /// [`Self::connect`].
    pub fn borrow_sender(&self) -> Result<BorrowedSender<'_>> {
        let cs = self.pick_sender()?;
        Ok(BorrowedSender(SenderHandle::new(self, cs)))
    }

    /// Borrow a **direct** (non-store-and-forward) column sender from the
    /// always-direct pool, independent of `sf_dir`.
    ///
    /// Not part of the public API: the direct sender is the transport behind
    /// [`Self::flush_arrow_batch`] / [`Self::flush_polars_dataframe`], which own
    /// their own commit + replay. Hidden from the docs; callers ingest through
    /// those entry points rather than handling a sender.
    #[doc(hidden)]
    pub fn borrow_direct_column_sender(&self) -> Result<BorrowedDirectColumnSender<'_>> {
        let cs = pick_direct_sender(&self.inner)?;
        Ok(BorrowedDirectColumnSender(DirectSenderHandle::new(
            self, cs,
        )))
    }

    /// Flush a single Arrow [`RecordBatch`](arrow::array::RecordBatch) to
    /// `table` in one call.
    ///
    /// This is the recommended entry point for one-off Arrow ingestion: it
    /// borrows a direct column sender from the pool, publishes the batch as a
    /// commit boundary, waits for the server `Ok` ack, and returns the sender
    /// to the pool — callers never handle a sender.
    ///
    /// `timestamp_column` selects where each row's designated timestamp comes
    /// from:
    /// * `Some(col)` — source it from the named `Timestamp(_)` column of
    ///   `batch` (mirrors the old `flush_arrow_batch_at_column`).
    /// * `None` — let the server stamp each row on arrival (mirrors the old
    ///   `flush_arrow_batch_at_now`).
    ///
    /// `overrides` carries per-column wire-type hints (e.g. promote a UTF-8
    /// column to SYMBOL, or a UInt32 to IPv4); pass `&[]` when the Arrow schema
    /// is self-describing.
    ///
    /// `ack_level` chooses how far the call blocks before returning:
    /// * `None` — wait for the connect string's default, i.e. the same level
    ///   the store-and-forward senders use: [`AckLevel::LocalDurable`] for
    ///   `request_durable_ack=local`, [`AckLevel::Durable`] for `on`,
    ///   `replicated`, or `local,replicated`, otherwise [`AckLevel::Ok`].
    /// * `Some(level)` — wait for exactly `level`. [`AckLevel::Durable`]
    ///   requires QuestDB Enterprise and `request_durable_ack=on`,
    ///   `replicated`, or `local,replicated`; [`AckLevel::LocalDurable`]
    ///   requires `request_durable_ack=local`; otherwise the call is rejected
    ///   with [`ErrorCode::InvalidApiCall`].
    ///
    /// The call publishes the batch as a commit boundary and blocks until the
    /// resolved acknowledgement level is reached. An `Ok` acknowledgement
    /// confirms server acceptance only; the durable levels confirm durability:
    /// [`AckLevel::LocalDurable`] on the server's own disk, the Enterprise
    /// [`AckLevel::Durable`] in replication storage. On a transient
    /// [`ErrorCode::FailoverRetry`] it surfaces the error rather than
    /// replaying (the batch is fully owned by the caller, so retrying is a
    /// plain re-call); the DataFrame path ([`Self::flush_polars_dataframe`])
    /// re-drives automatically instead.
    ///
    /// [`ErrorCode::FailoverRetry`]: crate::ErrorCode::FailoverRetry
    /// [`ErrorCode::InvalidApiCall`]: crate::ErrorCode::InvalidApiCall
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch<'t, T>(
        &self,
        table: T,
        batch: &arrow::array::RecordBatch,
        timestamp_column: Option<crate::ingress::ColumnName<'_>>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
        ack_level: Option<AckLevel>,
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        let ack = ack_level.unwrap_or_else(|| self.default_ack_level());
        let mut sender = self.borrow_direct_column_sender()?;
        // `table` is moved into exactly one arm, so the generic `T` flows
        // straight through to the chosen `_and_wait` method unchanged.
        match timestamp_column {
            Some(ts) => {
                sender.flush_arrow_batch_at_column_and_wait(table, batch, ts, overrides, ack)
            }
            None => sender.flush_arrow_batch_at_now_and_wait(table, batch, overrides, ack),
        }
    }

    /// The ack level these convenience flushes wait for when the caller does
    /// not name one; see [`default_ack_level_for_tiers`].
    #[cfg(feature = "arrow-ingress")]
    pub(crate) fn default_ack_level(&self) -> AckLevel {
        default_ack_level_for_tiers(self.inner.connector.request_durable_ack())
    }

    /// FFI escape hatch: like [`Self::borrow_sender`] but the returned
    /// handle is not lifetime-bound to `&self`. Carries an `Arc<DbInner>`
    /// internally so it can outlive the user-facing `QuestDb` pointer
    /// (the pool's return path stays alive as long as any borrow is
    /// outstanding; after pool close, returned handles are dropped instead of
    /// recycled).
    ///
    /// Hidden from the Rust API because Rust callers should prefer the
    /// lifetime-bound `borrow_sender`, which catches use-after-close at
    /// compile time. C callers reach this through `questdb_db_borrow_sender`.
    #[cfg(feature = "ffi-support")]
    pub(crate) fn borrow_sender_owned(&self) -> Result<OwnedSender> {
        let cs = self.pick_sender()?;
        Ok(OwnedSender::new(Arc::clone(&self.inner), cs))
    }

    /// Like [`borrow_sender_owned`] but retries the connect within `budget`
    /// using the pool's reconnect backoff (the cluster may be electing a
    /// primary). Backs the C ABI's `questdb_db_borrow_sender_with_retry`.
    ///
    /// A zero budget runs one pool borrow attempt with zero outer retry loop
    /// (matching [`borrow_sender_owned`]). Positive budgets clamp each managed
    /// connect attempt to `min(connect_timeout, remaining)` (and clamp
    /// `initial_connect_retry=sync` to the remaining budget) using saturating
    /// monotonic arithmetic so extreme values (such as
    /// `Duration::from_millis(u64::MAX)`) never overflow.
    #[cfg(feature = "ffi-support")]
    pub(crate) fn borrow_sender_owned_with_retry(&self, budget: Duration) -> Result<OwnedSender> {
        let cs = if budget.is_zero() {
            pick_sfa_sender_with_budget(&self.inner, None)?
        } else {
            let deadline = saturating_deadline(Instant::now(), budget);
            reconnect_pick(&self.inner, deadline, pick_sfa_sender_with_budget)?
        };
        Ok(OwnedSender::new(Arc::clone(&self.inner), cs))
    }

    /// FFI escape hatch: like [`Self::borrow_direct_column_sender`] but the
    /// returned handle is not lifetime-bound to `&self` (carries an
    /// `Arc<DbInner>` so it can outlive the user-facing `QuestDb` pointer).
    /// Backs the C ABI's `questdb_db_borrow_direct_sender`. Hidden from
    /// the Rust API; Rust callers should prefer the lifetime-bound
    /// [`Self::borrow_direct_column_sender`].
    #[cfg(feature = "ffi-support")]
    pub(crate) fn borrow_direct_column_sender_owned(&self) -> Result<OwnedDirectColumnSender> {
        let cs = pick_direct_sender(&self.inner)?;
        Ok(OwnedDirectColumnSender::new(Arc::clone(&self.inner), cs))
    }

    /// Like [`borrow_direct_column_sender_owned`] but retries the connect
    /// within `budget` using the reconnect backoff. Backs the C ABI's
    /// `questdb_db_borrow_direct_sender_with_retry`.
    ///
    /// A zero budget runs one pool borrow attempt using `connect_timeout` with
    /// zero outer retry loop (matching [`borrow_direct_column_sender_owned`]).
    /// Positive budgets clamp each managed connect attempt to
    /// `min(connect_timeout, remaining)` using saturating monotonic arithmetic.
    #[cfg(feature = "ffi-support")]
    pub(crate) fn borrow_direct_column_sender_owned_with_retry(
        &self,
        budget: Duration,
    ) -> Result<OwnedDirectColumnSender> {
        let cs = if budget.is_zero() {
            pick_direct_sender_with_budget(&self.inner, None)?
        } else {
            let deadline = saturating_deadline(Instant::now(), budget);
            reconnect_pick(&self.inner, deadline, pick_direct_sender_with_budget)?
        };
        Ok(OwnedDirectColumnSender::new(Arc::clone(&self.inner), cs))
    }

    fn pick_sender(&self) -> Result<PooledSender<PooledSenderCore>> {
        pick_sfa_sender(&self.inner)
    }

    fn pick_replacement_sender_with_budget(
        &self,
        outer_budget: Option<Duration>,
    ) -> Result<PooledSender<DirectSenderCore>> {
        if self.inner.shutdown.load(Ordering::SeqCst) {
            return Err(error::fmt!(
                InvalidApiCall,
                "QuestDb pool is closed; cannot replace sender"
            ));
        }
        if let Some(hub) = self.inner.discovery_hub.as_ref()
            && let Some(fork) = hub.latched_fork()
        {
            retire_all_parked(
                &self.inner,
                &self.inner.direct_state,
                StaleReason::HubRaftFork,
            );
            return Err(fork);
        }
        // Same-handle replacement: the borrowed direct sender already owns one
        // logical in-use slot, so this must not reserve another one or
        // sender_pool_max=1 would reject replacing a dead direct connection.
        loop {
            let popped = lock_state(&self.inner.direct_state).free.pop();
            let Some(entry) = popped else {
                break;
            };
            if let Some(reason) = entry.sender.stale_reason(&self.inner) {
                retire_stale_entry(&self.inner, entry, reason);
                continue;
            }
            if let Some(hub) = self.inner.discovery_hub.as_ref()
                && let Some(fork) = hub.latched_fork()
            {
                retire_stale_entry(&self.inner, entry, StaleReason::HubRaftFork);
                retire_all_parked(
                    &self.inner,
                    &self.inner.direct_state,
                    StaleReason::HubRaftFork,
                );
                return Err(fork);
            }
            return Ok(PooledSender {
                sender: entry.sender,
                slot_index: entry.slot_index,
            });
        }

        let conn = connect_conn_pool(&self.inner, outer_budget)?;
        let sender = DirectSenderCore::new(
            conn,
            crate::ingress::SymbolGlobalDict::new(),
            crate::ingress::column_sender::encoder::EncodeScratch::new(),
            false,
        );
        if self.inner.shutdown.load(Ordering::SeqCst) {
            drop(sender);
            return Err(error::fmt!(
                InvalidApiCall,
                "QuestDb pool is closed; cannot replace sender"
            ));
        }
        if let Some(hub) = self.inner.discovery_hub.as_ref()
            && let Some(fork) = hub.latched_fork()
        {
            emit_direct_disconnected(&self.inner, &sender);
            drop(sender);
            retire_all_parked(
                &self.inner,
                &self.inner.direct_state,
                StaleReason::HubRaftFork,
            );
            return Err(fork);
        }
        Ok(PooledSender {
            sender,
            slot_index: None,
        })
    }

    /// Manually reap idle connections.
    ///
    /// Closes free-list entries that have been idle longer than
    /// `idle_timeout_ms`, never shrinking the sender pools below
    /// `sender_pool_min` or (in static `addr=` mode) the reader pool below
    /// `query_pool_min`. In coordinator discovery mode (`wss::discovery=...`),
    /// parked direct writers whose binding no longer matches the hub's active
    /// primary (primary change, withdrawal, or Raft fork) are evicted
    /// immediately (emitting `Disconnected` with their discovered host and
    /// port), parked store-and-forward writers are evicted immediately on a
    /// Raft-forked hub even below `sender_pool_min` and before
    /// `idle_timeout_ms` elapses (aborting without waiting on
    /// `close_flush_timeout`), and parked readers whose connected server is
    /// draining, invalid, or on a Raft-forked hub are evicted immediately even
    /// below `query_pool_min` and before `idle_timeout_ms` elapses (without
    /// thrashing parked readers on a sole non-ready server). Returns the
    /// number of connections closed.
    ///
    /// Under the default `pool_reap=auto`, a background thread invokes this
    /// logic periodically and this call is harmless. Under
    /// `pool_reap=manual`, callers that want shrinking must invoke this on
    /// their own cadence.
    pub fn reap_idle(&self) -> usize {
        reap_idle_inner(&self.inner)
    }

    /// Total connection events discarded by the listener inbox's
    /// drop-oldest policy. `0` when no listener is registered.
    pub fn connection_events_dropped(&self) -> u64 {
        self.inner.conn_events.dropped()
    }

    /// Total connection events delivered to the listener. `0` when no
    /// listener is registered.
    pub fn connection_events_delivered(&self) -> u64 {
        self.inner.conn_events.delivered()
    }

    /// Total server rejections delivered to the rejection handler (or to
    /// the default log handler when none was registered).
    pub fn rejection_events_delivered(&self) -> u64 {
        self.inner.rejections.delivered()
    }

    /// Total server rejections discarded by the rejection handler inbox's
    /// drop-oldest policy. Always `0` without a registered handler: the
    /// default log handler has no inbox.
    pub fn rejection_events_dropped(&self) -> u64 {
        self.inner.rejections.dropped()
    }

    /// Snapshot per-pool connection counts for diagnostics.
    ///
    /// Soak / leak harnesses read this on a cadence and assert every pool
    /// returns to a steady baseline after load and failover episodes (an FD /
    /// connection leak shows up as `in_use` or `free` failing to fall back).
    ///
    /// Each pool's lock is taken in turn (never two at once), so every field
    /// is internally consistent but the three are not a single atomic instant —
    /// fine for a monitoring snapshot. **Not semver-stable** (`#[doc(hidden)]`,
    /// `#[non_exhaustive]` result); mirrors the `questdb_db_dbg_reader_*_count`
    /// FFI diagnostics precedent.
    #[doc(hidden)]
    pub fn dbg_pool_counts(&self) -> DbgPoolCounts {
        let ingress = {
            let s = lock_state(&self.inner.state);
            DbgPoolCount {
                free: s.free.len(),
                in_use: s.in_use,
                closing: s.closing,
            }
        };
        let column_direct = {
            let s = lock_state(&self.inner.direct_state);
            DbgPoolCount {
                free: s.free.len(),
                in_use: s.in_use,
                closing: s.closing,
            }
        };
        #[cfg(feature = "_egress")]
        let reader = {
            let s = lock_reader_state(&self.inner.reader_state);
            DbgPoolCount {
                free: s.free.len(),
                in_use: s.in_use,
                closing: 0,
            }
        };
        #[cfg(not(feature = "_egress"))]
        let reader = DbgPoolCount::default();
        DbgPoolCounts {
            ingress,
            column_direct,
            reader,
        }
    }

    /// Active waiter count in an in-flight `refresh_for_read` call on the
    /// discovery hub, or `0` for static pools. **Not semver-stable** (`#[doc(hidden)]`).
    #[doc(hidden)]
    pub fn dbg_read_refresh_waiters(&self) -> usize {
        self.inner
            .discovery_hub
            .as_ref()
            .map_or(0, |hub| hub.read_refresh_waiters())
    }

    /// Highest applied coordinator discovery snapshot cursor index on the
    /// discovery hub, or `None` for static pools or before any snapshot.
    /// **Not semver-stable** (`#[doc(hidden)]`).
    #[doc(hidden)]
    pub fn dbg_discovery_snapshot_index(&self) -> Option<u64> {
        self.inner
            .discovery_hub
            .as_ref()
            .and_then(|hub| hub.latest_snapshot_index())
    }

    /// Close the pool: stop the reaper (if any), reject future borrows, drop
    /// all idle connections, and consume `self`.
    ///
    /// FFI-owned outstanding handles remain return/drop-safe through their
    /// internal pool reference, but return after close drops the connection
    /// instead of recycling it.
    ///
    /// Drop has the same effect; `close` exists for parity with the C ABI
    /// (where `Drop` is not available) and to give callers a place to handle
    /// any reaper-join errors explicitly in the future.
    pub fn close(self) {
        drop(self);
    }

    /// The pool's reconnect backoff budget, parsed from the connect string's
    /// `reconnect_*` keys.
    #[cfg(any(test, feature = "polars-ingress", feature = "polars-egress"))]
    pub(crate) fn reconnect_policy(&self) -> crate::ingress::ReconnectPolicy {
        self.inner.connector.reconnect_policy()
    }

    /// The pool's failover budget (`reconnect_max_duration`, default 300s).
    /// Exposed so the C ABI can let callers bound an overall failover deadline.
    #[cfg(feature = "ffi-support")]
    pub(crate) fn reconnect_max_duration(&self) -> Duration {
        self.inner.connector.reconnect_policy().max_duration()
    }

    /// Snapshot the number of idle (free) connections currently in the pool.
    #[cfg(test)]
    pub(crate) fn free_count(&self) -> usize {
        lock_state(&self.inner.state).free.len()
    }

    /// Snapshot the number of currently-borrowed (or in-flight-being-built)
    /// connections.
    #[cfg(test)]
    pub(crate) fn in_use_count(&self) -> usize {
        lock_state(&self.inner.state).in_use
    }

    /// Snapshot the number of disk store-and-forward column slots currently
    /// waiting for their close/drop path to release the slot flock.
    #[cfg(all(test, feature = "ffi-support"))]
    pub(crate) fn closing_count(&self) -> usize {
        lock_state(&self.inner.state).closing
    }

    /// Snapshot the number of idle (free) senders in the always-direct pool.
    #[cfg(test)]
    pub(crate) fn direct_free_count(&self) -> usize {
        lock_state(&self.inner.direct_state).free.len()
    }

    /// Snapshot the number of currently-borrowed senders in the always-direct
    /// pool.
    #[cfg(test)]
    pub(crate) fn direct_in_use_count(&self) -> usize {
        lock_state(&self.inner.direct_state).in_use
    }

    /// Borrow a query [`Reader`] from the egress pool.
    ///
    /// Egress companion to [`Self::borrow_sender`]: pulls a [`Reader`]
    /// from the pool's reader free list, lazily opening a fresh connection
    /// when the free list is empty and the pool is below `query_pool_max`.
    /// A new connection uses the reader configuration parsed from the connect
    /// string when the pool opened, together with any token provider attached
    /// through [`Self::connect_with_token_provider`]. If the connect string's
    /// query-side settings did not parse then, the borrow fails with that
    /// configuration error instead. The reader pool is lazily grown and capped
    /// **independently** of the two ingestion pools, so heavy ingest can't
    /// starve queries and vice versa (the combined live-connection ceiling
    /// across all three pools is `2 * sender_pool_max + query_pool_max`).
    ///
    /// Borrow at the cap waits up to `acquire_timeout_ms` for a return
    /// (`acquire_timeout_ms=0` fails fast), then returns
    /// [`InvalidApiCall`](crate::ErrorCode::InvalidApiCall).
    ///
    /// The returned [`BorrowedReader`] derefs to `Reader`, so the usual
    /// `prepare` / `execute` cursor flow works unchanged, and returns the
    /// reader to the pool on `Drop` — unless its transport has been torn
    /// down (or [`BorrowedReader::drop_on_return`] was called), in which
    /// case it is dropped and the next borrow opens a fresh one.
    ///
    /// Like [`BorrowedSender`], [`BorrowedReader`] is **not** `Send` or
    /// `Sync`: borrow one reader per worker thread from the same `QuestDb`.
    #[cfg(feature = "_egress")]
    pub fn borrow_reader(&self) -> crate::error::Result<BorrowedReader<'_>> {
        let reader = self.pick_reader()?;
        Ok(BorrowedReader::new(self, reader))
    }

    /// FFI escape hatch: borrow a reader from the egress pool.
    ///
    /// Same shape as [`Self::borrow_sender_owned`] but pulls a
    /// [`Reader`] from the reader free list (lazily opens one if the
    /// free list is empty and total < `query_pool_max`). Returned via
    /// [`OwnedReader`]'s Drop: see the sender variant for the same
    /// pattern.
    #[cfg(all(feature = "_egress", feature = "ffi-support"))]
    pub(crate) fn borrow_reader_owned(&self) -> crate::error::Result<OwnedReader> {
        let reader = self.pick_reader()?;
        Ok(OwnedReader {
            inner: Arc::clone(&self.inner),
            reader: Some(reader),
            must_close: false,
        })
    }

    /// Construct an opaque pool reference that downstream code (the
    /// FFI's `reader` wrapper, in particular) can hold to return
    /// readers without having to expose [`DbInner`].
    #[cfg(all(feature = "_egress", feature = "ffi-support"))]
    pub(crate) fn reader_pool_handle(&self) -> ReaderPoolHandle {
        ReaderPoolHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    #[cfg(feature = "_egress")]
    fn pick_reader(&self) -> crate::error::Result<Reader> {
        use crate::{Error, ErrorCode};
        if self.inner.shutdown.load(Ordering::SeqCst) {
            return Err(Error::new(
                ErrorCode::InvalidApiCall,
                "QuestDb pool is closed; cannot borrow reader",
            ));
        }
        if let Some(hub) = self.inner.discovery_hub.as_ref()
            && let Some(fork) = hub.latched_fork()
        {
            return Err(fork);
        }
        let slot = {
            let mut state = lock_reader_state(&self.inner.reader_state);
            let mut acquire_deadline = None;
            loop {
                if self.inner.shutdown.load(Ordering::SeqCst) {
                    return Err(Error::new(
                        ErrorCode::InvalidApiCall,
                        "QuestDb pool is closed; cannot borrow reader",
                    ));
                }
                if let Some(entry) = state.free.pop() {
                    state.in_use += 1;
                    drop(state);
                    let popped_slot = ReaderInUseSlot {
                        inner: &self.inner,
                        connecting: false,
                        armed: true,
                    };
                    if let Some(hub) = self.inner.discovery_hub.as_ref()
                        && let Some(fork) = hub.latched_fork()
                    {
                        drop(entry.reader);
                        return Err(fork);
                    }
                    popped_slot.commit();
                    return Ok(entry.reader);
                }
                if state.total() < self.inner.query_pool_max {
                    break;
                }
                if let Some(wait_for) =
                    remaining_wait(&mut acquire_deadline, self.inner.acquire_timeout)
                {
                    #[cfg(test)]
                    {
                        state.parked_waiters += 1;
                        self.inner.reader_waiter_cv.notify_all();
                    }
                    let (next_state, _) = match self.inner.reader_cv.wait_timeout(state, wait_for) {
                        Ok((guard, result)) => (guard, result),
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    state = next_state;
                    #[cfg(test)]
                    {
                        state.parked_waiters = state.parked_waiters.saturating_sub(1);
                    }
                    continue;
                }
                let in_use = state.in_use;
                let connecting = state.connecting;
                drop(state);
                if let Some(hub) = self.inner.discovery_hub.as_ref()
                    && let Some(fork) = hub.latched_fork()
                {
                    return Err(fork);
                }
                return Err(Error::new(
                    ErrorCode::InvalidApiCall,
                    format!(
                        "Reader pool exhausted: {} readers are currently in use \
                         ({} connecting) at the `query_pool_max` cap of {} after waiting \
                         acquire_timeout_ms={}. Release a reader, or raise \
                         `query_pool_max` / `acquire_timeout_ms`.",
                        in_use,
                        connecting,
                        self.inner.query_pool_max,
                        self.inner.acquire_timeout.as_millis()
                    ),
                ));
            }
            state.in_use += 1;
            state.connecting += 1;
            ReaderInUseSlot {
                inner: &self.inner,
                connecting: true,
                armed: true,
            }
        };
        let reader = match (&self.inner.reader_config, &self.inner.discovery_hub) {
            (ReaderConfigSource::Ready(cfg), Some(hub)) => {
                Reader::from_config_with_hub(cfg.get(), Arc::clone(hub))?
            }
            (ReaderConfigSource::Ready(cfg), None) => Reader::from_config(cfg.get())?,
            // Reproduce the parse failure the pool tolerated at connect time,
            // at the point a caller actually needs the query side.
            (ReaderConfigSource::Deferred(conf), _) => Reader::from_conf(conf)?,
        };
        if self.inner.shutdown.load(Ordering::SeqCst) {
            drop(reader);
            return Err(Error::new(
                ErrorCode::InvalidApiCall,
                "QuestDb pool is closed; cannot borrow reader",
            ));
        }
        if let Some(hub) = self.inner.discovery_hub.as_ref()
            && let Some(fork) = hub.latched_fork()
        {
            drop(reader);
            return Err(fork);
        }
        slot.commit();
        Ok(reader)
    }

    /// Snapshot the number of idle (free) readers currently in the pool.
    #[cfg(all(feature = "_egress", any(test, feature = "ffi-support")))]
    pub(crate) fn reader_free_count(&self) -> usize {
        lock_reader_state(&self.inner.reader_state).free.len()
    }

    /// Snapshot the number of currently-borrowed readers.
    #[cfg(all(feature = "_egress", any(test, feature = "ffi-support")))]
    pub(crate) fn reader_in_use_count(&self) -> usize {
        lock_reader_state(&self.inner.reader_state).in_use
    }
}

impl Debug for QuestDb {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let state = lock_state(&self.inner.state);
        let mut s = f.debug_struct("QuestDb");
        s.field("sender_pool_min", &self.inner.sender_pool_min)
            .field("sender_pool_max", &self.inner.sender_pool_max);
        #[cfg(feature = "_egress")]
        s.field("query_pool_min", &self.inner.query_pool_min)
            .field("query_pool_max", &self.inner.query_pool_max);
        s.field("acquire_timeout", &self.inner.acquire_timeout)
            .field("free", &state.free.len())
            .field("in_use", &state.in_use)
            .finish()
    }
}

impl Drop for QuestDb {
    fn drop(&mut self) {
        // Wake the reaper, any at-cap borrow waits, and any blocked pooled
        // direct-column dials or retryable borrow sleeps, and let them observe
        // shutdown.
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner.pool_abort.abort();
        // Notifying under the mutex avoids the lost-wakeup race where the
        // waiter has just released the lock and is about to wait.
        {
            let _g = lock_state(&self.inner.state);
            self.inner.cv.notify_all();
            self.inner.reaper_cv.notify_all();
        }
        {
            let _g = lock_state(&self.inner.direct_state);
            self.inner.direct_cv.notify_all();
        }
        #[cfg(feature = "_egress")]
        {
            let _g = lock_reader_state(&self.inner.reader_state);
            self.inner.reader_cv.notify_all();
        }
        if let Some(handle) = self.reaper.take() {
            let _ = handle.join();
        }
        // Close idle resources now. Outstanding borrows hold their own Arc and
        // will be dropped instead of recycled when they return after shutdown.
        drain_idle_inner(&self.inner);
        // FFI-owned senders may outlive the public pool handle. Detach and join
        // the dispatchers after idle emitters are gone; any outstanding sender
        // still holds the sources but can no longer reach the user callbacks.
        // Returning from pool close is therefore a callback/user_data fence.
        self.inner.conn_events.close();
        self.inner.rejections.close();
        // Stage 1 discovery teardown: atomically mark hub shut down, abort
        // in-flight lookups and subscriber dials in < 50 ms, notify fan-out
        // subscribers outside hub locks, and join the single watch stream
        // within <= 1,000 ms. Stage 2 lets outliving handles finish already-open
        // sockets while any later lookup or watch returns Cancelled.
        if let Some(hub) = self.inner.discovery_hub.as_ref() {
            hub.close(HUB_CLOSE_JOIN_TIMEOUT);
        }
    }
}

struct SenderHandle<'a> {
    db: &'a QuestDb,
    sender: Option<PooledSenderCore>,
    slot_index: Option<usize>,
    _not_send: PhantomData<Rc<()>>,
}

impl<'a> SenderHandle<'a> {
    fn new(db: &'a QuestDb, sender: PooledSender<PooledSenderCore>) -> Self {
        Self {
            db,
            sender: Some(sender.sender),
            slot_index: sender.slot_index,
            _not_send: PhantomData,
        }
    }

    fn inner_mut(&mut self) -> &mut PooledSenderCore {
        self.sender
            .as_mut()
            .expect("borrowed sender already returned")
    }

    fn inner_ref(&self) -> &PooledSenderCore {
        self.sender
            .as_ref()
            .expect("borrowed sender already returned")
    }
}

struct DirectSenderHandle<'a> {
    db: &'a QuestDb,
    sender: Option<DirectSenderCore>,
    /// Tracks whether `record_sender_transport_failure` (and `Disconnected`)
    /// was already emitted for the currently held connection so failed retries
    /// in `reborrow_with_retry` and a subsequent `Drop` never emit duplicates.
    transport_failure_recorded: bool,
    _not_send: PhantomData<Rc<()>>,
}

impl<'a> DirectSenderHandle<'a> {
    fn new(db: &'a QuestDb, sender: PooledSender<DirectSenderCore>) -> Self {
        debug_assert!(sender.slot_index.is_none());
        Self {
            db,
            sender: Some(sender.sender),
            transport_failure_recorded: false,
            _not_send: PhantomData,
        }
    }

    fn inner_mut(&mut self) -> &mut DirectSenderCore {
        self.sender
            .as_mut()
            .expect("borrowed direct sender already returned")
    }

    #[cfg(test)]
    fn inner_ref(&self) -> &DirectSenderCore {
        self.sender
            .as_ref()
            .expect("borrowed direct sender already returned")
    }

    #[cfg(any(test, feature = "polars-ingress", feature = "polars-egress"))]
    pub(crate) fn reconnect_policy(&self) -> crate::ingress::ReconnectPolicy {
        self.db.reconnect_policy()
    }

    /// Drop the current connection (and its paired connection-scoped
    /// `SymbolGlobalDict`) back to the pool and obtain a fresh one **behind
    /// the same handle**, so the caller's borrowed direct sender stays valid.
    ///
    /// This is the direct sender's failover primitive: after a transient
    /// (`ErrorCode::FailoverRetry`) flush/sync failure, call this to swap onto
    /// a live connection — the pool's connect path rotates across endpoints,
    /// skips the dead one, and follows the writable primary. The dropped
    /// connection's dict is discarded with it; the fresh connection brings its
    /// own dict, consistent with the server it talks to, so the unchanged
    /// delta-dict encoder re-drives correctly on the re-iterated source.
    ///
    /// The current connection stays behind this handle until a replacement has
    /// been opened. If replacement connect fails, the handle remains populated
    /// (possibly with a terminal connection) so later safe calls report errors
    /// instead of panicking. Once replacement succeeds, a failed connection is
    /// dropped (not recycled); a clean connection with un-sync'd in-flight
    /// frames is also dropped, mirroring [`Drop`], so the next borrower never
    /// commits this caller's data.
    pub fn reborrow_from_pool(&mut self) -> Result<()> {
        self.reborrow_from_pool_with_budget(None)
    }

    fn reborrow_from_pool_with_budget(&mut self, outer_budget: Option<Duration>) -> Result<()> {
        let mut old_hub_mismatch = false;
        if let Some(sender) = self.sender.as_mut() {
            old_hub_mismatch = self
                .db
                .inner
                .discovery_hub
                .as_ref()
                .is_some_and(|hub| !sender.matches_hub_primary(hub));
            // reborrow is a failover path, not a forced rotate. A healthy,
            // fully-sync'd connection matching the active primary needs no
            // replacement; replacing it would open a fresh connection and
            // recycle this one, growing the pool.
            if sender.in_flight() == 0
                && !sender.must_close()
                && !sender.transport_dead()
                && !old_hub_mismatch
            {
                return Ok(());
            }
            if sender.in_flight() > 0 {
                log::warn!(
                    "direct sender failover dropped a connection with un-sync'd \
                     deferred frame(s); their data is discarded. Re-drive the source \
                     from the last successful sync(), not from the failing chunk."
                );
                sender.mark_must_close();
            }
            if old_hub_mismatch {
                sender.mark_must_close();
            }
            if !self.transport_failure_recorded && sender.transport_dead() {
                record_sender_transport_failure(&self.db.inner, sender);
                self.transport_failure_recorded = true;
            }
        }
        let fresh = self.db.pick_replacement_sender_with_budget(outer_budget)?;
        debug_assert!(fresh.slot_index.is_none());
        let already_disconnected = std::mem::replace(&mut self.transport_failure_recorded, false);
        if let Some(old) = self.sender.replace(fresh.sender) {
            finish_replaced_sender(&self.db.inner, old, old_hub_mismatch, already_disconnected);
        }
        Ok(())
    }

    /// Retry [`reborrow_from_pool`] within `deadline` using the row API's
    /// reconnect backoff (centered-jittered, role-reject reset; `AuthError` /
    /// `ProtocolVersionError` terminal, and so is a token-provider failure the
    /// provider did not classify retryable: see
    /// [`reconnect_error_is_foreground_terminal`]). On terminal failure or
    /// budget exhaustion the handle stays populated (per
    /// [`reborrow_from_pool`]), so a later call reports a typed error rather
    /// than panicking.
    #[cfg(any(test, feature = "polars-ingress", feature = "polars-egress"))]
    pub(crate) fn reborrow_with_retry(&mut self, deadline: Option<Instant>) -> Result<()> {
        let policy = self.reconnect_policy();
        let zero_retry_budget = policy.max_duration().is_zero();
        let mut backoff = policy.initial_backoff();
        let mut attempts = 0usize;
        let mut last_error: Option<crate::Error> = None;
        loop {
            let outer_budget = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if attempts == 0 && zero_retry_budget {
                        None
                    } else if rem.is_zero() {
                        return Err(last_error.unwrap_or_else(|| {
                            error::fmt!(
                                ConnectTimeout,
                                "direct sender reborrow retry budget exhausted"
                            )
                        }));
                    } else {
                        Some(rem.max(Duration::from_millis(1)))
                    }
                }
                None => None,
            };
            attempts += 1;
            match self.reborrow_from_pool_with_budget(outer_budget) {
                Ok(()) => return Ok(()),
                Err(e) if reconnect_error_is_foreground_terminal(&e) => {
                    return Err(e);
                }
                Err(e) => {
                    if reconnect_deadline_expired(deadline) {
                        return Err(
                            crate::ingress::sender::qwp_ws::select_managed_write_retryable_error(
                                last_error.take(),
                                e,
                                true,
                            ),
                        );
                    }
                    let (sleep_for, next) = reconnect_backoff_step(
                        &e,
                        policy.initial_backoff(),
                        policy.max_backoff(),
                        backoff,
                    );
                    if sleep_until_deadline_abortable(&self.db.inner, sleep_for, deadline) {
                        return Err(error::fmt!(
                            InvalidApiCall,
                            "QuestDb pool is closed; cannot replace sender"
                        ));
                    }
                    let expired = reconnect_deadline_expired(deadline);
                    let selected =
                        crate::ingress::sender::qwp_ws::select_managed_write_retryable_error(
                            last_error.take(),
                            e,
                            expired,
                        );
                    if expired {
                        return Err(selected);
                    }
                    last_error = Some(selected);
                    backoff = next;
                }
            }
        }
    }
}

impl Debug for SenderHandle<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderHandle")
            .field("sender", &self.sender)
            .finish()
    }
}

impl Debug for DirectSenderHandle<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectSenderHandle")
            .field("sender", &self.sender)
            .finish()
    }
}

/// Store-and-forward QWP sender borrowed from a [`QuestDb`] pool — the
/// handle returned by [`QuestDb::borrow_sender`].
///
/// [`Self::flush`] appends a frame to the connection's store-and-forward queue
/// and returns as soon as it is accepted locally (no server round-trip); the
/// connection's background runner delivers it asynchronously. While the handle
/// is borrowed or parked in the pool the runner keeps delivering, so returning
/// or dropping the handle does not by itself lose accepted frames.
///
/// Delivery is completed best-effort when the pool is closed or the connection
/// is retired, bounded by `close_flush_timeout` (default 5s): an in-memory
/// queue whose server stays unreachable past that window drops its undelivered
/// tail, logging a warning. For a hard guarantee, call [`Self::wait`] before
/// closing the pool — it blocks until the frames published so far reach the
/// requested [`AckLevel`], i.e. confirms delivery — or configure `sf_dir` for
/// crash-durable on-disk persistence with replay. [`Self::flush_and_wait`]
/// combines the two ("publish this batch and return once it is delivered");
/// its wait is bounded by the pool-wide `request_timeout` setting, so compose
/// [`Self::flush`] then [`Self::wait`] if you want to pass an explicit
/// timeout instead.
/// Use FSNs only for non-blocking progress tracking while this borrowed sender
/// is still held: they are stream watermarks, not portable receipts to check
/// through an arbitrary later pool borrow.
///
/// Not `Send` or `Sync`.
///
/// The lease cannot outlive its pool:
///
/// ```compile_fail
/// use questdb::{BorrowedSender, QuestDb};
///
/// fn escape() -> BorrowedSender<'static> {
///     let db = QuestDb::connect("ws::addr=localhost:9000;").unwrap();
///     db.borrow_sender().unwrap()
/// }
/// ```
///
/// It cannot be moved to another thread:
///
/// ```compile_fail
/// use questdb::QuestDb;
///
/// let db = QuestDb::connect("ws::addr=localhost:9000;").unwrap();
/// let sender = db.borrow_sender().unwrap();
/// std::thread::scope(|scope| {
///     scope.spawn(move || drop(sender));
/// });
/// ```
///
/// Nor can a shared reference be sent to another thread:
///
/// ```compile_fail
/// use questdb::QuestDb;
///
/// let db = QuestDb::connect("ws::addr=localhost:9000;").unwrap();
/// let sender = db.borrow_sender().unwrap();
/// std::thread::scope(|scope| {
///     scope.spawn(|| std::hint::black_box(&sender));
/// });
/// ```
pub struct BorrowedSender<'a>(SenderHandle<'a>);

impl<'a> BorrowedSender<'a> {
    #[cfg(test)]
    pub(crate) fn effective_frame_cap_for_test(&self) -> (usize, bool) {
        self.0.inner_ref().effective_frame_cap()
    }

    /// Create a caller-owned QWP/WebSocket [`Buffer`] using the pool's
    /// configured name limit. The buffer is not tied to this lease and may be
    /// flushed by another sender borrowed from the same pool.
    pub fn new_buffer(&self) -> Buffer {
        self.0.db.new_buffer()
    }

    /// Encode and publish `chunk` into the store-and-forward queue, returning
    /// as soon as the frame is accepted locally (no server round-trip). On
    /// success `chunk` is cleared; on a delivery-uncertain failure the error
    /// is tagged [`in_doubt`](crate::Error::in_doubt).
    pub fn flush(&mut self, chunk: &mut crate::ingress::column_sender::Chunk<'_>) -> Result<()> {
        self.0.inner_mut().flush(chunk)
    }

    /// Publish a caller-owned QWP/WebSocket [`Buffer`] into this sender's local
    /// store-and-forward queue and clear it after local acceptance.
    ///
    /// A buffer above the frame cap can go out in several frames that the
    /// server commits together. If such a flush stops part way, it fails with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted) and the
    /// buffer keeps its rows. That code says what may be committed and what to
    /// do next.
    pub fn flush_buffer(&mut self, buffer: &mut Buffer) -> Result<()> {
        self.0.inner_mut().flush_buffer(buffer)
    }

    /// Publish a caller-owned QWP/WebSocket [`Buffer`] without clearing it.
    /// Like [`Self::flush_buffer`], a flush in several frames can fail with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted).
    pub fn flush_buffer_and_keep(&mut self, buffer: &Buffer) -> Result<()> {
        self.0.inner_mut().flush_buffer_and_keep(buffer)
    }

    /// Publish and clear a QWP/WebSocket [`Buffer`], returning its local frame
    /// sequence number. Empty buffers publish no frame and return `None`. A
    /// buffer that goes out in several frames returns the number of its last
    /// frame. Like [`Self::flush_buffer`], such a flush can fail with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted).
    pub fn flush_buffer_and_get_fsn(&mut self, buffer: &mut Buffer) -> Result<Option<u64>> {
        self.0.inner_mut().flush_buffer_and_get_fsn(buffer)
    }

    /// Publish a QWP/WebSocket [`Buffer`] without clearing it and return its
    /// local frame sequence number. Empty buffers return `None`. A buffer that
    /// goes out in several frames returns the number of its last frame. Like
    /// [`Self::flush_buffer`], such a flush can fail with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted).
    pub fn flush_buffer_and_keep_and_get_fsn(&mut self, buffer: &Buffer) -> Result<Option<u64>> {
        self.0.inner_mut().flush_buffer_and_keep_and_get_fsn(buffer)
    }

    /// Publish and clear a QWP/WebSocket [`Buffer`], then wait for the requested
    /// ACK boundary using the pool's configured request timeout. Like
    /// [`Self::flush_buffer`], a flush in several frames can fail with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted).
    pub fn flush_buffer_and_wait(
        &mut self,
        buffer: &mut Buffer,
        ack_level: AckLevel,
    ) -> Result<()> {
        self.0.inner_mut().flush_buffer_and_wait(buffer, ack_level)
    }

    /// Publish `chunk` into the store-and-forward queue as a completion
    /// boundary, then wait until every frame published on this handle so far
    /// reaches `ack_level` — [`Self::flush`] followed by [`Self::wait`] in one
    /// call. Unlike [`Self::wait`], which takes an explicit timeout argument,
    /// this call's wait is bounded by the pool-wide `request_timeout` setting
    /// (the no-progress timeout fires when the ack watermark stops advancing
    /// for that long); compose the two calls yourself to choose the timeout
    /// per call. Without `sf_dir`, an oversize chunk's split frames are acked
    /// only once its committing frame lands, so the watermark does not move
    /// mid-chunk: a chunk that takes longer than `request_timeout` to deliver
    /// times out here even though delivery is progressing.
    ///
    /// `AckLevel::Durable` requires QuestDB Enterprise and a pool opened with
    /// `request_durable_ack=on`, `replicated`, or `local,replicated`, and
    /// `AckLevel::LocalDurable` a pool opened with `request_durable_ack=local`;
    /// otherwise the call is rejected up front (`InvalidApiCall`) before
    /// `chunk` is touched.
    ///
    /// Failure contract: if local publication fails, `chunk` is untouched and
    /// retryable. Once the frame is accepted into the queue `chunk` is cleared
    /// even if the wait then fails. On the no-progress timeout
    /// ([`ErrorCode::FailoverRetry`](crate::ErrorCode)) the frames remain
    /// queued and the background runner keeps delivering them — recover by
    /// calling [`Self::wait`] until it returns `Ok`, not by re-flushing
    /// (which would deliver the same rows twice). A terminal server rejection
    /// or transport failure instead ends delivery on this sender: drop the
    /// borrow and recover per the rejection policy.
    pub fn flush_and_wait(
        &mut self,
        chunk: &mut crate::ingress::column_sender::Chunk<'_>,
        ack_level: AckLevel,
    ) -> Result<()> {
        self.0.inner_mut().flush_and_wait(chunk, ack_level)
    }

    /// Encode and publish `chunk` into the store-and-forward queue and return
    /// the highest published frame sequence number.
    ///
    /// This is the non-blocking progress-tracking form of [`Self::flush`]:
    /// success means the frame was accepted locally, not that the server has
    /// ACKed it. If the chunk is split into multiple frames, the returned FSN
    /// is the final frame boundary; cumulative ACK coverage of that boundary
    /// covers the whole chunk. Without `sf_dir` the split commits once at that
    /// frame (earlier if the queue byte budget is tight); with `sf_dir` each
    /// frame commits on its own. Use [`Self::wait`] when you only need a simple
    /// blocking barrier for everything published so far. Treat the returned
    /// FSN as meaningful only with this sender stream while this borrow is
    /// held.
    pub fn flush_and_get_fsn(
        &mut self,
        chunk: &mut crate::ingress::column_sender::Chunk<'_>,
    ) -> Result<Option<u64>> {
        self.0.inner_mut().flush_and_get_fsn(chunk)
    }

    /// Return the highest frame sequence number published locally by this
    /// sender, or `None` if no frame has been published.
    ///
    /// After a flush fails with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted), this is
    /// the last frame published before that flush, or `None` if there was
    /// none. [`Self::acked_fsn`] then stays at or below it, even when the
    /// server commits part of the failed flush on its own (a table with at
    /// least `qwp.max.uncommitted.rows` rows).
    ///
    /// This is a stream watermark for the currently borrowed sender, not a
    /// portable receipt to check through an arbitrary later pool borrow.
    pub fn published_fsn(&self) -> Result<Option<u64>> {
        self.0.inner_ref().published_fsn()
    }

    /// Return the highest frame sequence number completed by server ACK or
    /// server-side reject-and-continue, or `None` if no frame has completed.
    ///
    /// With durable ACKs this watermark advances only once the durable level
    /// the pool was opened for covers the frame: the local one for
    /// `request_durable_ack=local`, the replicated one for any value that
    /// includes `replicated`. Use [`Self::wait`] when you need an explicit
    /// [`AckLevel::Ok`], [`AckLevel::LocalDurable`], or [`AckLevel::Durable`]
    /// barrier. Compare it only with FSNs produced by this same sender stream.
    /// After a flush fails with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted), this stays
    /// at or below [`Self::published_fsn`].
    pub fn acked_fsn(&self) -> Result<Option<u64>> {
        self.0.inner_ref().acked_fsn()
    }

    /// Wait up to `timeout` for every frame published through this lease so
    /// far to reach `ack_level`. Short-circuits when the lease published
    /// nothing or the watermark already covers its latest frame. The barrier
    /// is a watermark check plus a terminal-latch check: only a terminal
    /// connection failure fails it. Server rejections are delivered to the
    /// pool's rejection handler (default: logged; see
    /// [`QuestDb::connect_with_handlers`]) rather than raised here;
    /// retriable ones are replayed by the queue. `AckLevel::Durable` requires
    /// QuestDB Enterprise and a pool opened with `request_durable_ack=on`,
    /// `replicated`, or `local,replicated`; `AckLevel::LocalDurable` requires
    /// a pool opened with `request_durable_ack=local`.
    ///
    /// `timeout` is a no-progress deadline (it fires only if the ack watermark
    /// fails to advance for that long); `Duration::ZERO` waits indefinitely.
    /// On expiry it returns an [`ErrorCode::FailoverRetry`](crate::ErrorCode)
    /// error; the frames remain queued and the background runner keeps
    /// delivering them, so recover by calling `wait()` again until it returns
    /// `Ok` — not by re-flushing, which would deliver the same rows twice.
    /// Without `sf_dir`, an oversize chunk's split frames are acked only once
    /// its committing frame lands, so the watermark does not move mid-chunk;
    /// size `timeout` for the largest chunk flushed.
    ///
    /// After a flush fails with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted), this waits
    /// only for the frames published before that flush, and succeeds once they
    /// reach `ack_level`.
    pub fn wait(&mut self, ack_level: AckLevel, timeout: Duration) -> Result<()> {
        self.0.inner_mut().wait(ack_level, timeout)
    }

    /// Force this borrowed connection to be dropped (not recycled) on return.
    ///
    /// Use normal `Drop` for healthy connections: the return path already
    /// retires connections that latched terminal state, or whose pool has been
    /// closed. Call this after abandoning work or handling an error where the
    /// next borrower must not inherit this backend. If queued
    /// store-and-forward frames must not be lost, call [`Self::wait`] first or
    /// configure `sf_dir` for replay.
    pub fn drop_on_return(&mut self) {
        self.0.inner_mut().mark_must_close()
    }

    #[cfg(test)]
    pub(crate) fn must_close_for_test(&self) -> bool {
        self.0.inner_ref().must_close()
    }

    #[cfg(test)]
    pub(crate) fn poll_error_for_test(&self) -> Result<Option<crate::ingress::QwpWsSenderError>> {
        self.0.inner_ref().poll_error()
    }

    /// Always `true` for an SF handle (it wraps a store-and-forward backend).
    /// Retained for symmetry with [`BorrowedDirectColumnSender`] and test assertions.
    #[cfg(test)]
    pub(crate) fn is_store_and_forward(&self) -> bool {
        true
    }

    /// In-flight (published-but-unacked) frame count. Always 0 for the SF
    /// backend, whose queue tracks delivery internally.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> u32 {
        0
    }

    /// Encode and publish an Arrow [`RecordBatch`](arrow::array::RecordBatch)
    /// into the queue, letting the server stamp each row's designated
    /// timestamp on arrival. Publish-only; call [`Self::wait`] for an ack.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_now(table, batch, overrides)
    }

    /// ACKing counterpart of [`Self::flush_arrow_batch_at_now`]: publish the
    /// batch as a completion boundary, then wait for `ack_level`. The same
    /// contract as [`Self::flush_and_wait`] applies.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_now_and_wait(table, batch, overrides, ack_level)
    }

    /// Arrow counterpart of [`Self::flush_and_get_fsn`], letting the server
    /// stamp each row's designated timestamp on arrival.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_now_and_get_fsn<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<Option<u64>>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_now_and_get_fsn(table, batch, overrides)
    }

    /// Encode and publish an Arrow [`RecordBatch`](arrow::array::RecordBatch)
    /// into the queue, sourcing the designated timestamp from the named
    /// column. Publish-only; call [`Self::wait`] for an ack.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        ts_column: crate::ingress::ColumnName<'_>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_column(table, batch, ts_column, overrides)
    }

    /// ACKing counterpart of [`Self::flush_arrow_batch_at_column`]: publish
    /// the batch as a completion boundary, then wait for `ack_level`. The same
    /// contract as [`Self::flush_and_wait`] applies.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        ts_column: crate::ingress::ColumnName<'_>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_column_and_wait(table, batch, ts_column, overrides, ack_level)
    }

    /// Arrow counterpart of [`Self::flush_and_get_fsn`], sourcing the
    /// designated timestamp from the named column.
    #[cfg(feature = "arrow-ingress")]
    pub fn flush_arrow_batch_at_column_and_get_fsn<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        ts_column: crate::ingress::ColumnName<'_>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<Option<u64>>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_column_and_get_fsn(table, batch, ts_column, overrides)
    }
}

impl Debug for BorrowedSender<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BorrowedSender").field(&self.0).finish()
    }
}

/// Direct (pipelined, non-store-and-forward) column sender borrowed from a
/// [`QuestDb`] pool — the handle returned by
/// [`QuestDb::borrow_direct_column_sender`], used by DataFrame ingestion.
///
/// The first successful [`Self::flush`] on a fresh physical connection is
/// non-deferred, including an empty flush; subsequent flushes are deferred.
/// [`Self::commit`] (or [`Self::flush_and_wait`] on the final chunk) sends a
/// commit boundary and waits for `ack_level`. Normal `Drop` makes a best-effort commit of
/// uncommitted deferred frames at the pool's default ack level. If that commit
/// fails, or if [`Self::drop_on_return`] was requested, those frames are
/// discarded; for deterministic error handling, call [`Self::commit`] or
/// [`Self::flush_and_wait`] yourself. A low-level flush error describes that
/// operation; callers track any earlier publications before replaying a source.
///
/// Not `Send` or `Sync`.
pub struct BorrowedDirectColumnSender<'a>(DirectSenderHandle<'a>);

impl<'a> BorrowedDirectColumnSender<'a> {
    /// Encode and publish `chunk` without waiting. The first successful flush
    /// on a fresh physical connection is non-deferred, including an empty
    /// flush; subsequent flushes are deferred until [`Self::commit`] /
    /// [`Self::flush_and_wait`].
    pub fn flush(&mut self, chunk: &mut crate::ingress::column_sender::Chunk<'_>) -> Result<()> {
        self.0.inner_mut().flush(chunk)
    }

    /// Publish `chunk` as a non-deferred commit boundary and block until it
    /// (and all prior pipelined frames) reach `ack_level`.
    pub fn flush_and_wait(
        &mut self,
        chunk: &mut crate::ingress::column_sender::Chunk<'_>,
        ack_level: AckLevel,
    ) -> Result<()> {
        self.0.inner_mut().flush_and_wait(chunk, ack_level)
    }

    /// Send the commit boundary for all pipelined frames and block until they
    /// reach `ack_level`. This is the direct sender's explicit durability
    /// checkpoint; normal `Drop` attempts the same kind of commit best-effort,
    /// but callers that need deterministic error handling should call
    /// `commit()` themselves.
    pub fn commit(&mut self, ack_level: AckLevel) -> Result<()> {
        self.0.inner_mut().sync(ack_level)
    }

    /// Failover primitive: swap onto a fresh connection from the pool behind
    /// the same handle after a transient flush failure. No-op on a healthy,
    /// fully-committed connection.
    pub fn reborrow_from_pool(&mut self) -> Result<()> {
        self.0.reborrow_from_pool()
    }

    #[cfg(any(test, feature = "polars-ingress", feature = "polars-egress"))]
    pub(crate) fn reborrow_with_retry(&mut self, deadline: Option<Instant>) -> Result<()> {
        self.0.reborrow_with_retry(deadline)
    }

    #[cfg(any(feature = "polars-ingress", feature = "polars-egress"))]
    pub(crate) fn reconnect_policy(&self) -> crate::ingress::ReconnectPolicy {
        self.0.reconnect_policy()
    }

    /// The pool's default ack level (see [`QuestDb::default_ack_level`]),
    /// reached through the handle's owning `QuestDb`.
    #[cfg(feature = "polars-ingress")]
    pub(crate) fn default_ack_level(&self) -> AckLevel {
        self.0.db.default_ack_level()
    }

    /// Force this borrowed connection to be dropped (not recycled) on return.
    ///
    /// Use normal `Drop` for healthy connections: the return path already
    /// retires connections that latched terminal state, or whose pool has been
    /// closed. Call this after abandoning deferred frames or handling an error
    /// where the next borrower must not inherit this backend. Call this only
    /// after you are done using the handle. To preserve deferred frames, commit
    /// them successfully with [`Self::commit`] or [`Self::flush_and_wait`]
    /// before calling `drop_on_return()`; after this call the connection is
    /// terminal and later commit/flush attempts may fail.
    pub fn drop_on_return(&mut self) {
        self.0.inner_mut().mark_must_close()
    }

    #[cfg(test)]
    pub(crate) fn must_close_for_test(&self) -> bool {
        self.0.inner_ref().must_close()
    }

    /// Always `false` for a direct handle. Retained for symmetry with
    /// [`BorrowedSender`] and test assertions.
    #[cfg(test)]
    pub(crate) fn is_store_and_forward(&self) -> bool {
        false
    }

    /// In-flight (published-but-unacked) deferred frame count.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> u32 {
        self.0.inner_ref().in_flight()
    }

    /// Publish-only Arrow flush (server-stamped). Pair with [`Self::commit`].
    /// Only the DataFrame checkpoint loop pipelines publish-only frames, so this
    /// is gated on `polars-ingress` (a plain `arrow-ingress` build reaches the
    /// server only through the ACKing `flush_arrow_batch`).
    #[cfg(feature = "polars-ingress")]
    pub(crate) fn flush_arrow_batch_at_now<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_now(table, batch, overrides)
    }

    /// Publish-only Arrow flush (column-stamped). Pair with [`Self::commit`].
    /// `polars-ingress`-gated for the same reason as
    /// [`Self::flush_arrow_batch_at_now`].
    #[cfg(feature = "polars-ingress")]
    pub(crate) fn flush_arrow_batch_at_column<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        ts_column: crate::ingress::ColumnName<'_>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_column(table, batch, ts_column, overrides)
    }

    /// ACKing Arrow flush (server-stamped): publish as a commit boundary and
    /// wait for `ack_level`.
    #[cfg(feature = "arrow-ingress")]
    pub(crate) fn flush_arrow_batch_at_now_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_now_and_wait(table, batch, overrides, ack_level)
    }

    /// ACKing Arrow flush (column-stamped): publish as a commit boundary and
    /// wait for `ack_level`.
    #[cfg(feature = "arrow-ingress")]
    pub(crate) fn flush_arrow_batch_at_column_and_wait<'t, T>(
        &mut self,
        table: T,
        batch: &arrow::array::RecordBatch,
        ts_column: crate::ingress::ColumnName<'_>,
        overrides: &[crate::ingress::column_sender::ArrowColumnOverride<'_>],
        ack_level: AckLevel,
    ) -> Result<()>
    where
        T: TryInto<crate::ingress::TableName<'t>>,
        crate::Error: From<T::Error>,
    {
        self.0
            .inner_mut()
            .flush_arrow_batch_at_column_and_wait(table, batch, ts_column, overrides, ack_level)
    }
}

impl Debug for BorrowedDirectColumnSender<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BorrowedDirectColumnSender")
            .field(&self.0)
            .finish()
    }
}

impl Drop for SenderHandle<'_> {
    fn drop(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        return_sfa_to_pool(&self.db.inner, sender, self.slot_index);
    }
}

impl Drop for DirectSenderHandle<'_> {
    fn drop(&mut self) {
        let Some(mut sender) = self.sender.take() else {
            return;
        };
        commit_in_flight_on_drop(
            default_ack_level_for_tiers(self.db.inner.connector.request_durable_ack()),
            &mut sender,
            hub_latched_fork(&self.db.inner),
        );
        return_direct_to_pool_inner(&self.db.inner, sender, self.transport_failure_recorded);
    }
}

/// Owned (lifetime-free) variant of a borrowed sender used by the C FFI.
///
/// Holds an `Arc<DbInner>` so the pool's return path outlives the
/// user-facing `QuestDb` pointer — the C ABI can free its `questdb_db*`
/// before dropping outstanding `qwp_sender*` or `qwp_direct_sender*`
/// handles. After pool close, returned handles are dropped instead of recycled.
#[cfg(feature = "ffi-support")]
pub struct OwnedSender {
    inner: Arc<DbInner>,
    sender: Option<PooledSenderCore>,
    slot_index: Option<usize>,
}

#[cfg(feature = "ffi-support")]
impl OwnedSender {
    fn new(inner: Arc<DbInner>, sender: PooledSender<PooledSenderCore>) -> Self {
        Self {
            inner,
            sender: Some(sender.sender),
            slot_index: sender.slot_index,
        }
    }

    /// Borrow the underlying [`PooledSenderCore`] mutably. Always returns a
    /// live reference until `Drop` runs.
    pub fn get_mut(&mut self) -> &mut PooledSenderCore {
        self.sender
            .as_mut()
            .expect("OwnedSender already returned to the pool")
    }

    /// Inspect the wrapped sender without taking ownership.
    pub fn get(&self) -> &PooledSenderCore {
        self.sender
            .as_ref()
            .expect("OwnedSender already returned to the pool")
    }

    /// `true` after the originating pool has been closed. FFI callers use
    /// this to reject new work on checked-out handles while still allowing
    /// return/drop to clean up safely.
    pub fn pool_closed(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    /// Force this sender to be dropped instead of recycled when the owned FFI
    /// handle is released.
    pub fn mark_must_close(&mut self) {
        self.get_mut().mark_must_close();
    }

    /// `true` when this sender cannot be returned to the pool, either because
    /// the sender is terminal or because its originating pool has closed.
    pub fn must_close(&self) -> bool {
        self.pool_closed() || self.get().must_close()
    }
}

#[cfg(feature = "ffi-support")]
impl Drop for OwnedSender {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            return_sfa_to_pool(&self.inner, sender, self.slot_index);
        }
    }
}

/// Backing of an [`OwnedDirectColumnSender`]: either a slot returned to a
/// pool, or a poolless connection owned outright.
#[cfg(feature = "ffi-support")]
enum DirectBacking {
    Pool(Arc<DbInner>),
    Standalone { default_ack_level: AckLevel },
}

/// Owned variant of the hidden direct sender used by the C FFI. Either
/// borrowed from a [`QuestDb`] pool or built standalone from a config string.
#[cfg(feature = "ffi-support")]
pub struct OwnedDirectColumnSender {
    backing: DirectBacking,
    sender: Option<DirectSenderCore>,
}

#[cfg(feature = "ffi-support")]
impl OwnedDirectColumnSender {
    fn new(inner: Arc<DbInner>, sender: PooledSender<DirectSenderCore>) -> Self {
        debug_assert!(sender.slot_index.is_none());
        Self {
            backing: DirectBacking::Pool(inner),
            sender: Some(sender.sender),
        }
    }

    /// Build a direct column sender from a QWP/WebSocket config string,
    /// opening its own connection and owning it outright — no pool.
    pub fn from_conf(conf: &str) -> Result<Self> {
        Self::from_builder(&SenderBuilder::from_conf(conf)?)
    }

    /// Build a direct column sender from an already-configured
    /// [`SenderBuilder`] (which carries auth/TLS applied programmatically,
    /// not just what a config string encodes), owning its own connection
    /// with no pool. The builder is only borrowed.
    pub fn from_builder(builder: &SenderBuilder) -> Result<Self> {
        let connector = builder.build_qwp_ws_connector()?;
        let raw = if connector.is_discovery() {
            connector.connect_round_managed_standalone(None)?
        } else {
            let health = Mutex::new(QwpWsHostHealthTracker::new(connector.endpoint_count()));
            connector.connect_round_pooled(&health, None)?
        };
        let conn = ColumnConn::from_round_stream(raw)?;
        let sender = DirectSenderCore::new(
            conn,
            crate::ingress::SymbolGlobalDict::new(),
            crate::ingress::column_sender::encoder::EncodeScratch::new(),
            false,
        );
        Ok(Self {
            backing: DirectBacking::Standalone {
                default_ack_level: default_ack_level_for_tiers(connector.request_durable_ack()),
            },
            sender: Some(sender),
        })
    }

    pub fn get_mut(&mut self) -> &mut DirectSenderCore {
        self.sender
            .as_mut()
            .expect("OwnedDirectColumnSender already released")
    }

    pub fn get(&self) -> &DirectSenderCore {
        self.sender
            .as_ref()
            .expect("OwnedDirectColumnSender already released")
    }

    pub fn pool_closed(&self) -> bool {
        match &self.backing {
            DirectBacking::Pool(inner) => inner.shutdown.load(Ordering::SeqCst),
            DirectBacking::Standalone { .. } => false,
        }
    }

    pub fn mark_must_close(&mut self) {
        self.get_mut().mark_must_close();
    }

    pub fn must_close(&self) -> bool {
        self.pool_closed() || self.get().must_close()
    }
}

#[cfg(feature = "ffi-support")]
impl Drop for OwnedDirectColumnSender {
    fn drop(&mut self) {
        let Some(mut sender) = self.sender.take() else {
            return;
        };
        match &self.backing {
            DirectBacking::Pool(inner) => {
                commit_in_flight_on_drop(
                    default_ack_level_for_tiers(inner.connector.request_durable_ack()),
                    &mut sender,
                    hub_latched_fork(inner),
                );
                return_direct_to_pool(inner, sender);
            }
            DirectBacking::Standalone { default_ack_level } => {
                commit_in_flight_on_drop(*default_ack_level, &mut sender, false);
            }
        }
    }
}

/// A query [`Reader`] borrowed from a [`QuestDb`] pool.
///
/// Egress companion to [`BorrowedSender`]. Derefs to `Reader`, so the usual
/// `prepare` / `execute` cursor flow works unchanged. On `Drop` the reader
/// is returned to the reader pool, unless its transport has been torn down
/// (or [`Self::drop_on_return`] was called), in which case it is dropped
/// and the next borrow opens a fresh one.
///
/// `BorrowedReader` is **not** `Send` or `Sync`: the borrowed connection
/// belongs to the borrowing thread for the duration of the borrow.
#[cfg(feature = "_egress")]
pub struct BorrowedReader<'a> {
    db: &'a QuestDb,
    reader: Option<Reader>,
    must_close: bool,
    /// !Send / !Sync marker, mirroring [`BorrowedSender`].
    _not_send: PhantomData<Rc<()>>,
}

#[cfg(feature = "_egress")]
impl<'a> BorrowedReader<'a> {
    fn new(db: &'a QuestDb, reader: Reader) -> Self {
        Self {
            db,
            reader: Some(reader),
            must_close: false,
            _not_send: PhantomData,
        }
    }

    /// Force this borrowed reader to be dropped (not recycled) when the borrow
    /// ends.
    ///
    /// Use normal `Drop` for healthy readers: the return path already retires
    /// readers whose transport was torn down, or whose pool has been closed.
    /// Call this after abandoning work or handling an error where the next
    /// borrower must not inherit this connection.
    pub fn drop_on_return(&mut self) {
        self.must_close = true;
    }
}

#[cfg(feature = "_egress")]
impl Debug for BorrowedReader<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // `Reader` is not `Debug`; surface only the handle state.
        f.debug_struct("BorrowedReader")
            .field("borrowed", &self.reader.is_some())
            .field("must_close", &self.must_close)
            .finish()
    }
}

#[cfg(feature = "_egress")]
impl Deref for BorrowedReader<'_> {
    type Target = Reader;

    fn deref(&self) -> &Self::Target {
        self.reader
            .as_ref()
            .expect("borrowed reader already returned")
    }
}

#[cfg(feature = "_egress")]
impl DerefMut for BorrowedReader<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.reader
            .as_mut()
            .expect("borrowed reader already returned")
    }
}

#[cfg(feature = "_egress")]
impl Drop for BorrowedReader<'_> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            return_reader_to_pool(&self.db.inner, reader, self.must_close);
        }
    }
}

/// Owned (lifetime-free) variant of a borrowed reader used by the C FFI.
///
/// Holds an `Arc<DbInner>` for the same reason [`OwnedSender`] does: the
/// C ABI can free its `questdb_db*` pointer before dropping outstanding
/// reader handles. After pool close, returned readers are dropped instead of
/// recycled.
///
/// `must_close` short-circuits the return path: when set, the reader is
/// dropped instead of being returned to the pool. Pool shutdown has the same
/// effect. The egress-side
/// cursor lifecycle uses this to force-close readers whose underlying
/// transport has been torn down by a mid-stream cursor drop.
#[cfg(all(feature = "_egress", feature = "ffi-support"))]
pub struct OwnedReader {
    inner: Arc<DbInner>,
    reader: Option<Reader>,
    must_close: bool,
}

#[cfg(all(feature = "_egress", feature = "ffi-support"))]
impl OwnedReader {
    /// Inspect the wrapped reader without taking ownership.
    pub fn get(&self) -> &Reader {
        self.reader
            .as_ref()
            .expect("OwnedReader already returned to the pool")
    }

    /// Borrow the underlying reader mutably.
    pub fn get_mut(&mut self) -> &mut Reader {
        self.reader
            .as_mut()
            .expect("OwnedReader already returned to the pool")
    }

    /// Mark this reader for must-close: it will be dropped on Drop
    /// instead of returned to the pool.
    pub fn mark_must_close(&mut self) {
        self.must_close = true;
    }

    /// Take the inner reader, leaving the wrapper inert. Used by the
    /// FFI to expose the raw `Reader` to other call sites that don't
    /// know about the pool (e.g. monitoring stat getters).
    ///
    /// After this call, `Drop` no longer decrements the pool's
    /// `in_use` counter — the caller has assumed responsibility for
    /// either dropping the returned `Reader` into oblivion (e.g.
    /// `qwp_reader_close`'s leak-on-active branch) or routing it
    /// back to the pool via [`ReaderPoolHandle::return_reader`].
    /// Forgetting both permanently burns one pool slot.
    pub fn take(mut self) -> Option<Reader> {
        self.reader.take()
    }
}

#[cfg(all(feature = "_egress", feature = "ffi-support"))]
impl Drop for OwnedReader {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            return_reader_to_pool(&self.inner, reader, self.must_close);
        }
    }
}

/// Opaque handle to a [`QuestDb`] pool, used by the FFI's
/// `reader` wrapper to return readers without exposing
/// `DbInner`. Cheap to clone (just bumps the inner `Arc`).
#[cfg(all(feature = "_egress", feature = "ffi-support"))]
#[derive(Clone)]
pub struct ReaderPoolHandle {
    inner: Arc<DbInner>,
}

#[cfg(all(feature = "_egress", feature = "ffi-support"))]
impl ReaderPoolHandle {
    /// Return a [`Reader`] to the pool it came from. If `must_close`
    /// is set the reader is dropped instead of recycled — matching
    /// the [`OwnedReader::mark_must_close`] semantics.
    pub fn return_reader(&self, reader: Reader, must_close: bool) {
        return_reader_to_pool(&self.inner, reader, must_close);
    }

    /// `true` after the originating pool has been closed.
    pub fn pool_closed(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    /// Release the `in_use` slot that was reserved when this reader
    /// was borrowed, without returning the `Reader` itself. Used by
    /// the FFI leak-on-active path: when a `qwp_reader_close` arrives
    /// with a cursor still live, the underlying `Reader` cannot be
    /// extracted (UnsafeCell aliasing with the in-flight `&mut Reader`),
    /// so it leaks — but the pool's borrow accounting must still drop
    /// the slot or a `query_pool_max` slot is permanently burned.
    pub fn release_leaked_slot(&self) {
        {
            let mut state = lock_reader_state(&self.inner.reader_state);
            state.in_use = state.in_use.saturating_sub(1);
        }
        self.inner.reader_cv.notify_all();
    }
}

#[cfg(feature = "_egress")]
fn return_reader_to_pool(inner: &Arc<DbInner>, reader: Reader, must_close: bool) {
    let hub_forked = inner
        .discovery_hub
        .as_ref()
        .is_some_and(|hub| hub.latched_fork().is_some());
    let must_close = must_close || reader.transport_torn_down() || hub_forked;
    let mut state = lock_reader_state(&inner.reader_state);
    state.in_use = state.in_use.saturating_sub(1);
    if !must_close && !inner.shutdown.load(Ordering::SeqCst) {
        state.free.push(ReaderPoolEntry {
            reader,
            last_idle_at: Instant::now(),
        });
    }
    drop(state);
    inner.reader_cv.notify_all();
}

impl DirectSenderCore {
    /// Returns `true` iff `hub` has no latched Raft fork and its latest
    /// committed snapshot still names an `Active` primary whose binding
    /// matches this connection's verified HTTP `101` binding.
    pub(crate) fn matches_hub_primary(&self, hub: &SharedDiscoveryHub) -> bool {
        if hub.latched_fork().is_some() {
            return false;
        }
        let Ok(Some(snapshot)) = hub.latest_snapshot() else {
            return false;
        };
        match &snapshot.primary {
            PrimaryProjection::Active { binding } => self
                .bound_binding()
                .is_some_and(|bound| bound.as_ref() == binding.as_ref()),
            PrimaryProjection::NoActive { .. } | PrimaryProjection::BindingRefused { .. } => false,
        }
    }
}

fn managed_inputs_for_hub(hub: &Arc<SharedDiscoveryHub>) -> ManagedQwpWsInputs {
    ManagedQwpWsInputs {
        client: hub.shared_client(),
        roots: Arc::clone(hub.data_plane_roots_reloader()),
        // `SharedHubClient::watch` ignores `attach_delay` and registers an
        // in-process fan-out subscriber on the hub's single watch stream.
        attach_delay: Duration::ZERO,
    }
}

fn emit_direct_disconnected(inner: &DbInner, sender: &DirectSenderCore) {
    if let Some((host, port)) = sender.discovered_endpoint() {
        inner.conn_events.disconnected(host, port);
    } else if let Some(endpoint) = inner.connector.endpoint(sender.endpoint_idx()) {
        inner
            .conn_events
            .disconnected(&endpoint.host, &endpoint.port);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StaleReason {
    MustClose,
    HubPrimaryInvalidated,
    HubRaftFork,
}

fn hub_latched_fork(inner: &DbInner) -> bool {
    inner
        .discovery_hub
        .as_ref()
        .is_some_and(|hub| hub.latched_fork().is_some())
}

/// Pop a free connection or open a fresh one within `sender_pool_max`; at cap,
/// wait up to `acquire_timeout_ms` for a return. Reserves the pool slot under
/// one lock so a concurrent return can't race past the cap.
/// Recyclability hooks shared by the store-and-forward and direct sender
/// pools so `pick_sender_inner` can retire free-list entries that latched
/// terminal state or became invalid while parked instead of lending them out.
trait PoolableSender {
    fn stale_reason(&self, inner: &DbInner) -> Option<StaleReason>;
    fn fork_retire_reason() -> StaleReason;
    fn drain_for_retire(&mut self, inner: &DbInner, reason: StaleReason);
}

impl PoolableSender for PooledSenderCore {
    fn stale_reason(&self, inner: &DbInner) -> Option<StaleReason> {
        if hub_latched_fork(inner) {
            Some(StaleReason::HubRaftFork)
        } else if self.must_close() {
            Some(StaleReason::MustClose)
        } else {
            None
        }
    }

    fn fork_retire_reason() -> StaleReason {
        StaleReason::HubRaftFork
    }

    fn drain_for_retire(&mut self, inner: &DbInner, reason: StaleReason) {
        drain_sfa_before_drop(inner, self, reason == StaleReason::HubRaftFork);
    }
}

impl PoolableSender for DirectSenderCore {
    fn stale_reason(&self, inner: &DbInner) -> Option<StaleReason> {
        if self.must_close() {
            Some(StaleReason::MustClose)
        } else if hub_latched_fork(inner) {
            Some(StaleReason::HubRaftFork)
        } else if inner
            .discovery_hub
            .as_ref()
            .is_some_and(|hub| !self.matches_hub_primary(hub))
        {
            Some(StaleReason::HubPrimaryInvalidated)
        } else {
            None
        }
    }

    fn fork_retire_reason() -> StaleReason {
        StaleReason::HubRaftFork
    }

    fn drain_for_retire(&mut self, inner: &DbInner, reason: StaleReason) {
        if matches!(
            reason,
            StaleReason::HubPrimaryInvalidated | StaleReason::HubRaftFork
        ) && !self.transport_dead()
        {
            emit_direct_disconnected(inner, self);
        }
    }
}

fn retire_stale_entry<S: PoolableSender>(
    inner: &Arc<DbInner>,
    entry: PoolEntry<S>,
    reason: StaleReason,
) {
    let _release = entry.slot_index.is_some().then(|| SenderSlotRelease {
        inner: inner.as_ref(),
        slot_index: entry.slot_index,
        decrement_in_use: false,
        decrement_closing: true,
    });
    let mut sender = entry.sender;
    sender.drain_for_retire(inner, reason);
    drop(sender);
}

fn retire_all_parked<S: PoolableSender>(
    inner: &Arc<DbInner>,
    pool: &Mutex<PoolState<S>>,
    reason: StaleReason,
) {
    let parked: Vec<PoolEntry<S>> = {
        let mut state = lock_state(pool);
        let drained = std::mem::take(&mut state.free);
        for entry in &drained {
            if entry.slot_index.is_some() {
                state.closing += 1;
            }
        }
        drained
    };
    for entry in parked {
        retire_stale_entry(inner, entry, reason);
    }
}

fn pick_sender_inner<S: PoolableSender>(
    inner: &Arc<DbInner>,
    pool: &Mutex<PoolState<S>>,
    cv: &Condvar,
    sfa: bool,
    connect: impl FnOnce(Option<usize>) -> Result<S>,
) -> Result<PooledSender<S>> {
    if let Some(hub) = inner.discovery_hub.as_ref()
        && let Some(fork) = hub.latched_fork()
    {
        retire_all_parked(inner, pool, S::fork_retire_reason());
        return Err(fork);
    }
    let slot = {
        let mut state = lock_state(pool);
        let mut close_wait_deadline = None;
        let mut acquire_deadline = None;
        loop {
            if inner.shutdown.load(Ordering::SeqCst) {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "QuestDb pool is closed; cannot borrow sender"
                ));
            }
            if let Some(hub) = inner.discovery_hub.as_ref()
                && let Some(fork) = hub.latched_fork()
            {
                let parked = std::mem::take(&mut state.free);
                for entry in &parked {
                    if entry.slot_index.is_some() {
                        state.closing += 1;
                    }
                }
                drop(state);
                for entry in parked {
                    retire_stale_entry(inner, entry, S::fork_retire_reason());
                }
                return Err(fork);
            }
            if let Some(entry) = state.free.pop() {
                if let Some(reason) = entry.sender.stale_reason(inner) {
                    if entry.slot_index.is_some() {
                        state.closing += 1;
                    }
                    drop(state);
                    retire_stale_entry(inner, entry, reason);
                    state = lock_state(pool);
                    continue;
                }
                state.in_use += 1;
                let popped_slot = InUseSlot {
                    state: pool,
                    cv,
                    slot_index: entry.slot_index,
                    armed: true,
                };
                drop(state);
                if let Some(hub) = inner.discovery_hub.as_ref()
                    && let Some(fork) = hub.latched_fork()
                {
                    let mut sender = entry.sender;
                    sender.drain_for_retire(inner, S::fork_retire_reason());
                    drop(sender);
                    drop(popped_slot);
                    retire_all_parked(inner, pool, S::fork_retire_reason());
                    return Err(fork);
                }
                let slot_index = popped_slot.slot_index;
                popped_slot.commit();
                return Ok(PooledSender {
                    sender: entry.sender,
                    slot_index,
                });
            }
            if state.reserved_total() < inner.sender_pool_max {
                break;
            }
            let wait_timeout = inner.connector.close_flush_timeout();
            if sfa
                && inner.sf_disk
                && state.closing > 0
                && let Some(wait_for) = remaining_wait(&mut close_wait_deadline, wait_timeout)
            {
                let (next_state, _) = match cv.wait_timeout(state, wait_for) {
                    Ok((guard, result)) => (guard, result),
                    Err(poisoned) => poisoned.into_inner(),
                };
                state = next_state;
                continue;
            }
            if let Some(wait_for) = remaining_wait(&mut acquire_deadline, inner.acquire_timeout) {
                #[cfg(test)]
                {
                    state.waiting_acquire += 1;
                }
                let (next_state, _) = match cv.wait_timeout(state, wait_for) {
                    Ok((guard, result)) => (guard, result),
                    Err(poisoned) => poisoned.into_inner(),
                };
                state = next_state;
                #[cfg(test)]
                {
                    state.waiting_acquire = state.waiting_acquire.saturating_sub(1);
                }
                continue;
            }
            let in_use = state.in_use;
            drop(state);
            if let Some(hub) = inner.discovery_hub.as_ref()
                && let Some(fork) = hub.latched_fork()
            {
                return Err(fork);
            }
            return Err(error::fmt!(
                InvalidApiCall,
                "Connection pool exhausted: {} sender(s) in use at the \
                 sender_pool_max cap of {} after waiting acquire_timeout_ms={}. \
                 Drop a borrowed sender, or raise sender_pool_max / \
                 acquire_timeout_ms.",
                in_use,
                inner.sender_pool_max,
                inner.acquire_timeout.as_millis()
            ));
        }
        let slot_index = state.allocate_slot_index();
        debug_assert_eq!(slot_index.is_some(), sfa && inner.sf_disk);
        state.in_use += 1;
        InUseSlot {
            state: pool,
            cv,
            slot_index,
            armed: true,
        }
    };
    let mut sender = connect(slot.slot_index)?;
    if inner.shutdown.load(Ordering::SeqCst) {
        sender.drain_for_retire(inner, StaleReason::MustClose);
        drop(sender);
        return Err(error::fmt!(
            InvalidApiCall,
            "QuestDb pool is closed; cannot borrow sender"
        ));
    }
    if let Some(hub) = inner.discovery_hub.as_ref()
        && let Some(fork) = hub.latched_fork()
    {
        sender.drain_for_retire(inner, S::fork_retire_reason());
        drop(sender);
        drop(slot);
        retire_all_parked(inner, pool, S::fork_retire_reason());
        return Err(fork);
    }
    let slot_index = slot.slot_index;
    slot.commit();
    Ok(PooledSender { sender, slot_index })
}

fn pick_sfa_sender(inner: &Arc<DbInner>) -> Result<PooledSender<PooledSenderCore>> {
    pick_sfa_sender_with_budget(inner, None)
}

fn pick_sfa_sender_with_budget(
    inner: &Arc<DbInner>,
    outer_budget: Option<Duration>,
) -> Result<PooledSender<PooledSenderCore>> {
    let mut picked = pick_sender_inner(inner, &inner.state, &inner.cv, true, |slot_index| {
        connect_sfa_pool(inner, slot_index, outer_budget)
    })?;
    picked.sender.rebase_lease_observation();
    Ok(picked)
}

fn pick_direct_sender(inner: &Arc<DbInner>) -> Result<PooledSender<DirectSenderCore>> {
    pick_direct_sender_with_budget(inner, None)
}

fn pick_direct_sender_with_budget(
    inner: &Arc<DbInner>,
    outer_budget: Option<Duration>,
) -> Result<PooledSender<DirectSenderCore>> {
    pick_sender_inner(
        inner,
        &inner.direct_state,
        &inner.direct_cv,
        false,
        |_slot_index| {
            let conn = connect_conn_pool(inner, outer_budget)?;
            Ok(DirectSenderCore::new(
                conn,
                crate::ingress::SymbolGlobalDict::new(),
                crate::ingress::column_sender::encoder::EncodeScratch::new(),
                false,
            ))
        },
    )
}

/// Java-parity eager startup: open ingest senders until the pool holds
/// `sender_pool_min` and readers until it holds `query_pool_min`, honoring
/// an explicitly set `initial_connect_retry`. Runs BEFORE recovery pre-open,
/// so every warm sender performs a real foreground connect — adopting dirty
/// disk slots (and replaying them) along the way via the borrow path's
/// recovery candidates. All warm borrows are held at once so each opens a
/// distinct connection, then returned to the free lists; on the first
/// failure the already-opened connections are returned and the error
/// propagates to `connect()`.
fn prewarm_min_connections(db: &QuestDb) -> Result<()> {
    let inner = &db.inner;
    let mut warm = Vec::new();
    let mut outcome: Result<()> = Ok(());
    for _ in 0..inner.sender_pool_min {
        match pick_sfa_sender(inner) {
            Ok(sender) => warm.push(sender),
            Err(err) => {
                outcome = Err(err);
                break;
            }
        }
    }
    for picked in warm {
        return_sfa_to_pool(inner, picked.sender, picked.slot_index);
    }
    outcome?;
    #[cfg(feature = "_egress")]
    {
        let mut warm = Vec::new();
        let mut outcome: Result<()> = Ok(());
        for _ in 0..inner.query_pool_min {
            match db.pick_reader() {
                Ok(reader) => warm.push(reader),
                Err(err) => {
                    outcome = Err(err);
                    break;
                }
            }
        }
        for reader in warm {
            return_reader_to_pool(inner, reader, false);
        }
        outcome?;
    }
    Ok(())
}

fn connect_sfa_pool(
    inner: &Arc<DbInner>,
    slot_index: Option<usize>,
    outer_budget: Option<Duration>,
) -> Result<PooledSenderCore> {
    // The connector already carries the pool's resolved initial-connect mode.
    connect_sfa_pool_with_recovery_candidates(
        inner,
        slot_index,
        &inner.out_of_range_recovery_candidates,
        false,
        outer_budget,
    )
}

fn connect_sfa_pool_with_recovery_candidates(
    inner: &Arc<DbInner>,
    slot_index: Option<usize>,
    recovery_candidates: &[PathBuf],
    force_async_initial_connect: bool,
    outer_budget: Option<Duration>,
) -> Result<PooledSenderCore> {
    let sender_id = slot_index.map(|index| managed_slot_id(&inner.slot_base_id, index));
    let state = if let Some(hub) = inner.discovery_hub.as_ref() {
        if let Some(fork) = hub.latched_fork() {
            return Err(fork);
        }
        inner
            .connector
            .connect_sfa_managed_background_with_pool_slot(
                managed_inputs_for_hub(hub),
                sender_id.as_deref(),
                inner.managed_slot_exclusion.as_slice(),
                recovery_candidates,
                Arc::clone(&inner.conn_events),
                Arc::clone(&inner.rejections),
                force_async_initial_connect,
                Some(&inner.pool_abort),
                outer_budget,
            )
    } else {
        inner.connector.connect_sfa_background_with_pool_slot(
            sender_id.as_deref(),
            inner.managed_slot_exclusion.as_slice(),
            recovery_candidates,
            Arc::clone(&inner.conn_events),
            Arc::clone(&inner.rejections),
            force_async_initial_connect,
        )
    }
    .map_err(|err| {
        // `reclassified` keeps the whole payload, including role rejections,
        // discovery provenance flags, and `ManagedHandshakeRefusal`:
        // `reconnect_pick` then retries transient failures until the caller's
        // budget while failing fast on terminal errors.
        let code = err.code();
        let msg = format!("Failed to open store-and-forward sender: {}", err.msg());
        err.reclassified(code, msg)
    })?;
    PooledSenderCore::new_store_and_forward(
        state,
        inner.connector.max_buf_size(),
        inner.connector.request_durable_ack(),
        inner.connector.request_timeout(),
    )
}

/// Re-acquire a live connection within `deadline`, retrying with the pool's
/// reconnect backoff: a failed pick (every endpoint role-rejecting while the
/// cluster elects a primary, or a transient transport error) backs off and
/// retries. Errors [`reconnect_error_is_foreground_terminal`] treats as
/// terminal -- `AuthError`, `DiscoveryRefused`, non-retriable
/// `ManagedHandshakeRefused`, discovery `ProtocolError`, `TlsError`,
/// `Cancelled`, a `ProtocolVersionError` that carries no role rejection, a
/// token-provider failure the provider did not classify retryable -- and
/// deadline exhaustion end it.
#[cfg(feature = "ffi-support")]
fn reconnect_pick<S>(
    inner: &Arc<DbInner>,
    deadline: Instant,
    mut pick: impl FnMut(&Arc<DbInner>, Option<Duration>) -> Result<PooledSender<S>>,
) -> Result<PooledSender<S>> {
    let policy = inner.connector.reconnect_policy();
    let mut backoff = policy.initial_backoff();
    let mut last_error: Option<crate::Error> = None;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        let outer_budget = if rem.is_zero() {
            Some(Duration::from_millis(1))
        } else {
            Some(rem)
        };
        match pick(inner, outer_budget) {
            Ok(cs) => return Ok(cs),
            Err(e) if reconnect_error_is_foreground_terminal(&e) => {
                return Err(e);
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(
                        crate::ingress::sender::qwp_ws::select_managed_write_retryable_error(
                            last_error.take(),
                            e,
                            true,
                        ),
                    );
                }
                let (sleep_for, next) = reconnect_backoff_step(
                    &e,
                    policy.initial_backoff(),
                    policy.max_backoff(),
                    backoff,
                );
                if sleep_until_deadline_abortable(inner, sleep_for, Some(deadline)) {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "QuestDb pool is closed; cannot borrow sender"
                    ));
                }
                let expired = Instant::now() >= deadline;
                let selected = crate::ingress::sender::qwp_ws::select_managed_write_retryable_error(
                    last_error.take(),
                    e,
                    expired,
                );
                if expired {
                    return Err(selected);
                }
                last_error = Some(selected);
                backoff = next;
            }
        }
    }
}

#[cfg(any(test, feature = "polars-ingress", feature = "polars-egress"))]
pub(crate) fn reconnect_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

fn remaining_wait(deadline: &mut Option<Instant>, timeout: Duration) -> Option<Duration> {
    if timeout.is_zero() {
        return None;
    }
    let now = Instant::now();
    let deadline = deadline.get_or_insert_with(|| saturating_deadline(now, timeout));
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        None
    } else {
        Some(remaining)
    }
}

/// Sleeps up to `sleep_for` clamped to `deadline`, waking promptly (`< 50 ms`)
/// if `inner.pool_abort` trips on pool shutdown. Returns `true` if aborted.
#[cfg(any(
    test,
    feature = "polars-ingress",
    feature = "polars-egress",
    feature = "ffi-support"
))]
fn sleep_until_deadline_abortable(
    inner: &DbInner,
    sleep_for: Duration,
    deadline: Option<Instant>,
) -> bool {
    let now = Instant::now();
    let d = match deadline {
        Some(dl) => sleep_for.min(dl.saturating_duration_since(now)),
        None => sleep_for,
    };
    if d.is_zero() {
        return inner.pool_abort.is_aborted();
    }
    inner.pool_abort.sleep_until(saturating_deadline(now, d))
}

/// Open one direct connection through the live pool's `connector`.
///
/// In discovery mode, opens a fenced managed stream via the pool's shared
/// [`SharedDiscoveryHub::shared_client`] and [`SharedDiscoveryHub::data_plane_roots_reloader`],
/// optionally clamped by `outer_budget`. In static mode, locks the shared
/// health tracker only per tracker operation (pick/claim/record), never across
/// the blocking TCP+TLS+WS-upgrade handshake.
fn connect_conn_pool(inner: &Arc<DbInner>, outer_budget: Option<Duration>) -> Result<ColumnConn> {
    let raw: RawQwpWsRoundStream = if let Some(hub) = inner.discovery_hub.as_ref() {
        if let Some(fork) = hub.latched_fork() {
            return Err(fork);
        }
        let inputs = managed_inputs_for_hub(hub);
        inner.connector.connect_round_managed_pooled(
            &inputs,
            Some(inner.conn_events.as_ref()),
            &inner.pool_abort,
            outer_budget,
        )?
    } else {
        let Some(health) = inner.health.as_ref() else {
            return Err(error::fmt!(
                ConfigError,
                "missing static endpoint health tracker for QWP/WebSocket pool"
            ));
        };
        inner
            .connector
            .connect_round_pooled(health, Some(inner.conn_events.as_ref()))?
    };
    ColumnConn::from_round_stream(raw)
}

/// The ack level a pool waits for when the caller names none: the level whose
/// acknowledgement trims the store-and-forward copy for the pool's
/// `request_durable_ack` setting.
fn default_ack_level_for_tiers(tiers: crate::ingress::DurableAckTiers) -> AckLevel {
    if tiers.has_replicated() {
        AckLevel::Durable
    } else if tiers.trims_on_local() {
        AckLevel::LocalDurable
    } else {
        AckLevel::Ok
    }
}

/// Best-effort commit of un-sync'd deferred frames on drop, so the natural
/// `flush()`-loop-then-drop path doesn't silently lose data. Commits at the
/// pool's default ack level so a durable-ack pool still waits for the durable
/// ACK it trims on instead of silently downgrading to `Ok`. On failure the
/// connection is latched `must_close` so the next borrower can't commit these
/// frames under a foreign table.
///
/// Gated on [`can_drain_in_flight`](DirectSenderCore::can_drain_in_flight), not
/// `!must_close()`: a connection retired for a **full symbol dictionary**
/// (`SymbolDictFull`) is `spent` but its transport is healthy, so its deferred
/// tail — frames the caller already flushed, referencing already-interned
/// symbols — is committed here rather than discarded. A symbol-less commit
/// interns nothing, so the full dictionary does not block it. Only a hard latch
/// (transport death, or a prior failed commit) skips the attempt.
/// When `abort_for_fork` is set (coordinator Raft history fork latched on the
/// pool's discovery hub), skips the drop-time commit entirely and latches
/// `must_close` so no post-fork commit frame is sent and `Drop` does not stall
/// waiting on `close_flush_timeout` or `request_timeout`.
fn commit_in_flight_on_drop(ack: AckLevel, sender: &mut DirectSenderCore, abort_for_fork: bool) {
    if abort_for_fork {
        if sender.in_flight() > 0 {
            log::warn!(
                "direct sender dropped after coordinator Raft history fork with \
                 un-sync'd deferred frame(s); skipping commit and discarding data."
            );
        }
        sender.mark_must_close();
        return;
    }
    if sender.in_flight() == 0 {
        return;
    }
    let close_cap = sender.close_flush_timeout();
    let max_wait = (!close_cap.is_zero()).then_some(close_cap);
    let committed = sender.can_drain_in_flight() && sender.sync_capped(ack, max_wait).is_ok();
    if !committed {
        log::warn!(
            "direct sender dropped with un-sync'd deferred frame(s) that could \
             not be committed; their data is discarded. Call sync() (or \
             flush_and_wait() on the final chunk) before the handle is dropped."
        );
        sender.mark_must_close();
    }
}

/// Best-effort delivery of a store-and-forward connection's queued frames just
/// before it is dropped (not recycled) — on pool shutdown or a `must_close`
/// return. While a connection is parked in the free list its background runner
/// keeps delivering, but dropping it stops the runner, so we give the queue a
/// bounded window (the configured `close_flush_timeout`) to finish. On timeout
/// or a terminal transport the undelivered frames are discarded with a warning,
/// mirroring [`commit_in_flight_on_drop`] for the direct backend.
///
/// Never bypasses `begin_close` / `drain_to_deadline` when `timeout == 0` or
/// `sfa_fully_delivered` is already true: `drain_to_deadline` trips the
/// runner's `root_abort` (waking blocked managed dials in `< 50 ms`) and tears
/// down any owned `orphan_pool` by `close_flush_timeout` instead of falling
/// through to `OrphanDrainerPool::drop`'s hardcoded fallback cap.
///
/// When `abort_for_fork` (or `hub_latched_fork(inner)`) is set, skips
/// `close_open_deferred_group()` and passes an already-elapsed deadline so
/// unconfirmed `.sfa` segments stay preserved on disk while the runner and
/// orphan pool stop immediately without flushing to a forked primary.
fn drain_sfa_before_drop(inner: &DbInner, sender: &mut PooledSenderCore, abort_for_fork: bool) {
    let fork_aborted = abort_for_fork || hub_latched_fork(inner);
    let timeout = if fork_aborted {
        Duration::ZERO
    } else {
        inner.connector.close_flush_timeout()
    };
    let durable = inner.connector.request_durable_ack().is_enabled();
    let already_delivered = sender.sfa_fully_delivered(durable) && !sender.has_aborted_flush();
    // Before begin_close stops accepting publications: a split that failed
    // part-way may have left a deferred group open, and after this point
    // nothing can close it. On a Raft fork, never emit a post-fork commit.
    if !fork_aborted && !timeout.is_zero() && !already_delivered {
        sender.close_open_deferred_group();
    }
    sender.begin_close();
    let deadline = Some(saturating_deadline(Instant::now(), timeout));
    if let Err(err) = sender.drain_to_deadline_for_drop(deadline)
        && !already_delivered
    {
        if fork_aborted {
            log::warn!(
                "store-and-forward sender aborted on coordinator Raft history fork; \
                 unconfirmed frames were not flushed to the forked primary. Cause: {err}"
            );
        } else if !timeout.is_zero() {
            if sender.has_aborted_flush() && sender.sfa_fully_delivered(durable) {
                log::warn!(
                    "store-and-forward sender whose flush stopped part way dropped while \
                     its connection was still closing at close_flush_timeout; the flushes \
                     before that flush are confirmed. Cause: {err}"
                );
            } else {
                log::warn!(
                    "store-and-forward sender dropped with frame(s) that could \
                     not be delivered within close_flush_timeout; their data is \
                     discarded. Call wait() before closing the pool, or set sf_dir for \
                     crash-durable persistence. Cause: {err}"
                );
            }
        }
    }
}

/// Batched [`drain_sfa_before_drop`] for the connections retired together when
/// the pool is closed or reaped. Every runner is signalled first (non-blocking)
/// so their deliveries overlap, then each is awaited under a *single* shared
/// deadline — so total close time is roughly one `close_flush_timeout` no
/// matter how many connections are draining, instead of the sum.
///
/// Runs `begin_close` and `drain_to_deadline` on every sender even when
/// `timeout == 0` or `sfa_fully_delivered` is true so blocked managed connects
/// wake in `< 50 ms` and per-sender orphan drainers honor `close_flush_timeout`.
/// When `hub_latched_fork(inner)` is set, aborts immediately without emitting
/// post-fork commits or waiting on `close_flush_timeout`.
fn drain_sfa_senders_bounded(inner: &DbInner, senders: &mut [PooledSenderCore]) {
    if senders.is_empty() {
        return;
    }
    let fork_aborted = hub_latched_fork(inner);
    let timeout = if fork_aborted {
        Duration::ZERO
    } else {
        inner.connector.close_flush_timeout()
    };
    let durable = inner.connector.request_durable_ack().is_enabled();
    // Anchor the shared deadline before the orphan closes, which can block on
    // queue back-pressure: the "one close_flush_timeout" bound is on the whole
    // retirement, not just the drain.
    let deadline = Some(saturating_deadline(Instant::now(), timeout));
    for sender in senders.iter_mut() {
        let already_delivered = sender.sfa_fully_delivered(durable) && !sender.has_aborted_flush();
        if !fork_aborted && !timeout.is_zero() && !already_delivered {
            // See drain_sfa_before_drop: must precede begin_close.
            sender.close_open_deferred_group();
        }
        sender.begin_close();
    }
    for sender in senders.iter_mut() {
        let already_delivered = sender.sfa_fully_delivered(durable) && !sender.has_aborted_flush();
        if let Err(err) = sender.drain_to_deadline_for_drop(deadline)
            && !already_delivered
        {
            if fork_aborted {
                log::warn!(
                    "store-and-forward sender aborted on coordinator Raft history fork; \
                     unconfirmed frames were not flushed to the forked primary. Cause: {err}"
                );
            } else if !timeout.is_zero() {
                if sender.has_aborted_flush() && sender.sfa_fully_delivered(durable) {
                    log::warn!(
                        "store-and-forward sender whose flush stopped part way dropped on \
                         pool close while its connection was still closing at \
                         close_flush_timeout; the flushes before that flush are confirmed. \
                         Cause: {err}"
                    );
                } else {
                    log::warn!(
                        "store-and-forward sender dropped on pool close with \
                         frame(s) that could not be delivered within close_flush_timeout; \
                         their data is discarded. Call wait() before close, or set \
                         sf_dir for crash-durable persistence. Cause: {err}"
                    );
                }
            }
        }
    }
}

fn return_sfa_to_pool(
    inner: &Arc<DbInner>,
    mut sender: PooledSenderCore,
    slot_index: Option<usize>,
) {
    let hub_forked = hub_latched_fork(inner);
    let must_close = sender.must_close() || hub_forked;
    let release_slot;
    {
        let mut state = lock_state(&inner.state);
        if !must_close && !inner.shutdown.load(Ordering::SeqCst) {
            state.in_use = state.in_use.saturating_sub(1);
            state.free.push(PoolEntry {
                sender,
                slot_index,
                last_idle_at: (inner.sender_pool_min < inner.sender_pool_max).then(Instant::now),
            });
            inner.cv.notify_all();
            return;
        }
        release_slot = slot_index.is_some();
        if release_slot {
            state.closing += 1;
        } else {
            state.in_use = state.in_use.saturating_sub(1);
            inner.cv.notify_all();
        }
    }
    let _release = release_slot.then(|| SenderSlotRelease {
        inner: inner.as_ref(),
        slot_index,
        decrement_in_use: true,
        decrement_closing: true,
    });
    // Not recycling: this connection and its background runner are about to be
    // dropped, so drain its queue first (bounded, outside the pool lock).
    drain_sfa_before_drop(inner, &mut sender, hub_forked);
    drop(sender);
}

#[cfg(feature = "ffi-support")]
fn return_direct_to_pool(inner: &Arc<DbInner>, sender: DirectSenderCore) {
    return_direct_to_pool_inner(inner, sender, false);
}

fn return_direct_to_pool_inner(
    inner: &Arc<DbInner>,
    sender: DirectSenderCore,
    failure_already_recorded: bool,
) {
    let hub_invalidated = inner
        .discovery_hub
        .as_ref()
        .is_some_and(|hub| !sender.matches_hub_primary(hub));
    let must_close = sender.must_close() || hub_invalidated;
    if !failure_already_recorded {
        record_sender_transport_failure(inner, &sender);
    }
    if hub_invalidated && !sender.transport_dead() && !failure_already_recorded {
        emit_direct_disconnected(inner, &sender);
    }
    let mut to_drop = None;
    {
        let mut state = lock_state(&inner.direct_state);
        state.in_use = state.in_use.saturating_sub(1);
        if !must_close && !inner.shutdown.load(Ordering::SeqCst) {
            state.free.push(PoolEntry {
                sender,
                slot_index: None,
                last_idle_at: Some(Instant::now()),
            });
        } else {
            to_drop = Some(sender);
        }
    }
    inner.direct_cv.notify_all();
    drop(to_drop);
}

fn finish_replaced_sender(
    inner: &Arc<DbInner>,
    sender: DirectSenderCore,
    hub_mismatch: bool,
    already_disconnected: bool,
) {
    let hub_invalidated = hub_mismatch
        || inner
            .discovery_hub
            .as_ref()
            .is_some_and(|hub| !sender.matches_hub_primary(hub));
    let must_close = sender.must_close() || hub_invalidated;
    if hub_invalidated && !sender.transport_dead() && !already_disconnected {
        emit_direct_disconnected(inner, &sender);
    }
    let mut to_drop = None;
    {
        let mut state = lock_state(&inner.direct_state);
        if !must_close
            && !inner.shutdown.load(Ordering::SeqCst)
            && state.total() < inner.sender_pool_max
        {
            state.free.push(PoolEntry {
                sender,
                slot_index: None,
                last_idle_at: Some(Instant::now()),
            });
        } else {
            to_drop = Some(sender);
        }
    }
    inner.direct_cv.notify_all();
    drop(to_drop);
}

fn record_sender_transport_failure(inner: &Arc<DbInner>, sender: &DirectSenderCore) {
    if sender.transport_dead() {
        let idx = sender.endpoint_idx();
        if let Some(health) = inner.health.as_ref() {
            lock_health(health)
                .record_mid_stream_failure(idx, Some(ReconnectReason::RetryableFailure));
        }
        emit_direct_disconnected(inner, sender);
    }
}

#[cfg(not(feature = "_egress"))]
fn extract_discovery_roots_password(conf: &str) -> Result<Option<zeroize::Zeroizing<String>>> {
    let parsed = questdb_confstr::parse_conf_str(conf)
        .map_err(|e| crate::discovery::config::redact_conf_parse_error(true, e))?;
    Ok(parsed
        .params()
        .get("tls_roots_password")
        .map(|pwd| zeroize::Zeroizing::new(pwd.clone())))
}

fn spawn_reaper(inner: Arc<DbInner>) -> std::io::Result<JoinHandle<()>> {
    let tick = reaper_tick(inner.idle_timeout);
    thread::Builder::new()
        .name("questdb-ingress-pool-reaper".to_string())
        .spawn(move || reaper_loop(inner, tick))
}

fn reaper_tick(idle_timeout: Duration) -> Duration {
    let twelfth = idle_timeout / 12;
    if twelfth > REAPER_MIN_TICK {
        twelfth
    } else {
        REAPER_MIN_TICK
    }
}

fn reaper_loop(inner: Arc<DbInner>, tick: Duration) {
    loop {
        // Check shutdown WHILE holding the lock so a concurrent Drop's
        // notify-under-lock is never lost: Drop sets `shutdown` then
        // acquires the same lock to notify, so either we observe
        // `shutdown=true` before sleeping or we are sleeping when the
        // notify arrives.
        let state = lock_state(&inner.state);
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let (state, _) = inner
            .reaper_cv
            .wait_timeout(state, tick)
            .unwrap_or_else(|e| e.into_inner());
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        drop(state);
        reap_idle_inner(&inner);
    }
}

fn reap_idle_inner(inner: &DbInner) -> usize {
    let mut dropped = reap_idle_senders(inner);
    dropped += reap_idle_direct_senders(inner);
    #[cfg(feature = "_egress")]
    {
        dropped += reap_idle_readers(inner);
    }
    dropped
}

fn drain_idle_inner(inner: &DbInner) -> usize {
    let mut dropped = drain_idle_senders(inner);
    dropped += drain_idle_direct_senders(inner);
    #[cfg(feature = "_egress")]
    {
        dropped += drain_idle_readers(inner);
    }
    dropped
}

fn drain_idle_senders(inner: &DbInner) -> usize {
    let mut to_drop: Vec<PooledSenderCore> = {
        let mut state = lock_state(&inner.state);
        state.free.drain(..).map(|entry| entry.sender).collect()
    };
    let dropped = to_drop.len();
    // The Main pool is store-and-forward: deliver each connection's queued
    // frames (bounded by close_flush_timeout, shared across all of them) before
    // the runners are stopped on drop. Done outside the pool lock.
    drain_sfa_senders_bounded(inner, &mut to_drop);
    drop(to_drop);
    dropped
}

fn drain_idle_direct_senders(inner: &DbInner) -> usize {
    let to_drop: Vec<DirectSenderCore> = {
        let mut state = lock_state(&inner.direct_state);
        state.free.drain(..).map(|entry| entry.sender).collect()
    };
    let dropped = to_drop.len();
    drop(to_drop);
    dropped
}

#[cfg(feature = "_egress")]
fn drain_idle_readers(inner: &DbInner) -> usize {
    let to_drop: Vec<Reader> = {
        let mut state = lock_reader_state(&inner.reader_state);
        state.free.drain(..).map(|entry| entry.reader).collect()
    };
    let dropped = to_drop.len();
    drop(to_drop);
    dropped
}

fn reap_idle_senders(inner: &DbInner) -> usize {
    let durable = inner.connector.request_durable_ack().is_enabled();
    let reapable = take_reapable_column_senders(inner, durable);
    if reapable.is_empty() {
        return 0;
    }
    let dropped = reapable.len();
    // Declare `releases` before `senders` so disk-slot flocks drop with
    // `senders` BEFORE `SenderSlotRelease` frees the slot index and wakes
    // waiters (including on unwind).
    let mut releases = Vec::with_capacity(dropped);
    let mut senders = Vec::with_capacity(dropped);
    for (sender, slot_index) in reapable {
        if slot_index.is_some() {
            releases.push(SenderSlotRelease {
                inner,
                slot_index,
                decrement_in_use: false,
                decrement_closing: true,
            });
        }
        senders.push(sender);
    }
    drain_sfa_senders_bounded(inner, &mut senders);
    drop(senders);
    drop(releases);
    dropped
}

fn take_reapable_column_senders(
    inner: &DbInner,
    durable: bool,
) -> Vec<(PooledSenderCore, Option<usize>)> {
    if inner.shutdown.load(Ordering::SeqCst) {
        return Vec::new();
    }
    let mut state = lock_state(&inner.state);
    if inner.shutdown.load(Ordering::SeqCst) {
        return Vec::new();
    }
    if hub_latched_fork(inner) {
        let drained = std::mem::take(&mut state.free);
        let mut out = Vec::with_capacity(drained.len());
        for entry in drained {
            if entry.slot_index.is_some() {
                state.closing += 1;
            }
            out.push((entry.sender, entry.slot_index));
        }
        return out;
    }
    let now = Instant::now();
    // Free-list is oldest at front, newest at back (push on return /
    // pop on borrow). We must protect `total() >= sender_pool_min` after the
    // drop, so we only remove entries while total stays above the floor.
    let mut out = Vec::new();
    let mut i = 0;
    while i < state.free.len() {
        if state.total() <= inner.sender_pool_min {
            break;
        }
        let expired = state.free[i]
            .last_idle_at
            .is_some_and(|idle_at| now.saturating_duration_since(idle_at) > inner.idle_timeout);
        // Never evict a connection whose store-and-forward queue still holds
        // undelivered frames: its background runner is still delivering, and
        // dropping it now would lose that data. It becomes reapable once the
        // runner drains it (or the transport goes terminal). `sfa_fully_delivered`
        // is a lock-free progress read in the healthy case.
        if expired && state.free[i].sender.sfa_fully_delivered(durable) {
            let entry = state.free.remove(i);
            if entry.slot_index.is_some() {
                state.closing += 1;
            }
            out.push((entry.sender, entry.slot_index));
        } else {
            i += 1;
        }
    }
    out
}

fn reap_idle_direct_senders(inner: &DbInner) -> usize {
    // Direct pool is lazy-init (no pre-population at connect), so there is no
    // warm-min floor to preserve. In discovery mode, also evict any parked
    // direct writer whose verified binding no longer matches the hub's active
    // primary (primary change, withdrawal, or Raft fork) regardless of
    // `idle_timeout`, emitting `Disconnected` with the discovered `(host, port)`
    // strictly outside the pool lock.
    let (invalidated, expired): (Vec<DirectSenderCore>, Vec<DirectSenderCore>) = {
        let mut state = lock_state(&inner.direct_state);
        let mut invalidated = Vec::new();
        let mut expired = Vec::new();
        let now = Instant::now();
        let mut i = 0;
        while i < state.free.len() {
            if inner
                .discovery_hub
                .as_ref()
                .is_some_and(|hub| !state.free[i].sender.matches_hub_primary(hub))
            {
                let entry = state.free.remove(i);
                invalidated.push(entry.sender);
                continue;
            }
            let is_expired = state.free[i]
                .last_idle_at
                .is_some_and(|idle_at| now.saturating_duration_since(idle_at) > inner.idle_timeout);
            if is_expired {
                let entry = state.free.remove(i);
                expired.push(entry.sender);
            } else {
                i += 1;
            }
        }
        (invalidated, expired)
    };
    for sender in &invalidated {
        if !sender.transport_dead() {
            emit_direct_disconnected(inner, sender);
        }
    }
    let dropped = invalidated.len() + expired.len();
    drop(invalidated);
    drop(expired);
    dropped
}

#[cfg(feature = "_egress")]
fn reap_idle_readers(inner: &DbInner) -> usize {
    // In discovery mode, evict parked readers whose connected server is
    // draining or invalid (or whose hub has latched a Raft fork) regardless of
    // `idle_timeout` and `query_pool_min`, while never thrashing a sole
    // non-ready server (`is_draining_or_invalid_for_reap` reuses the exact
    // lazy validity predicate).
    let to_drop: Vec<Reader> = {
        let mut state = lock_reader_state(&inner.reader_state);
        let mut to_drop = Vec::new();
        if inner.discovery_hub.is_some() {
            let mut i = 0;
            while i < state.free.len() {
                if state.free[i].reader.is_draining_or_invalid_for_reap() {
                    let entry = state.free.remove(i);
                    to_drop.push(entry.reader);
                } else {
                    i += 1;
                }
            }
        }
        // `query_pool_min` readers are pre-opened at connect by default
        // (none under lazy_connect, where the pool fills on first borrow);
        // either way `query_pool_min` is the reaper's floor here.
        let now = Instant::now();
        let mut i = 0;
        while i < state.free.len() {
            if state.total() <= inner.query_pool_min {
                break;
            }
            let idle_for = now.saturating_duration_since(state.free[i].last_idle_at);
            if idle_for > inner.idle_timeout {
                let entry = state.free.remove(i);
                to_drop.push(entry.reader);
            } else {
                i += 1;
            }
        }
        to_drop
    };
    let dropped = to_drop.len();
    drop(to_drop);
    dropped
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<QuestDb>();
    #[cfg(feature = "ffi-support")]
    {
        fn assert_send<T: Send>() {}
        assert_send::<OwnedSender>();
        assert_send::<OwnedDirectColumnSender>();
    }
};

const _: fn() = || {
    trait AmbiguousIfSend<A> {
        fn _disambiguate() {}
    }
    impl<T: ?Sized> AmbiguousIfSend<()> for T {}
    impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}
    fn assert_not_send<T: ?Sized>() {
        let _: fn() = <T as AmbiguousIfSend<_>>::_disambiguate;
    }
    assert_not_send::<BorrowedSender<'_>>();
    assert_not_send::<BorrowedDirectColumnSender<'_>>();
    #[cfg(feature = "_egress")]
    assert_not_send::<BorrowedReader<'_>>();
    assert_not_send::<crate::ingress::column_sender::Chunk<'_>>();
};

const _: fn() = || {
    trait AmbiguousIfSync<A> {
        fn _disambiguate() {}
    }
    impl<T: ?Sized> AmbiguousIfSync<()> for T {}
    impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}
    fn assert_not_sync<T: ?Sized>() {
        let _: fn() = <T as AmbiguousIfSync<_>>::_disambiguate;
    }
    assert_not_sync::<BorrowedSender<'_>>();
    assert_not_sync::<BorrowedDirectColumnSender<'_>>();
    #[cfg(feature = "_egress")]
    assert_not_sync::<BorrowedReader<'_>>();
    assert_not_sync::<crate::ingress::column_sender::Chunk<'_>>();
};

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{SlotReservations, default_ack_level_for_tiers, managed_slot_recovery_scan_from};
    use crate::ingress::{AckLevel, DurableAckTiers};

    fn dirty_slot(root: &std::path::Path, name: &str) {
        let slot = root.join(name);
        fs::create_dir(&slot).unwrap();
        fs::write(slot.join("sf-0.sfa"), b"queued").unwrap();
    }

    /// Regression: hoisting `ReaderConfig::from_conf` to connect time made the
    /// query-side parser a gate on opening the pool at all. One connect string
    /// drives both sides and the sender treats the query-side keys as
    /// pass-through, so values like `compression=none` or `max_version=2` had
    /// always been accepted here and simply never read by the ingest path.
    /// Making them fatal broke ingest-only deployments on upgrade over a query
    /// side they do not use.
    #[cfg(all(feature = "_egress", feature = "sync-sender-qwp-ws"))]
    #[test]
    fn pool_opens_when_only_the_query_side_config_is_rejected() {
        for bad in [
            "compression=none",
            "max_version=2",
            "connect_timeout=99999999",
            "auth_timeout_ms=99999999",
        ] {
            let conf = format!("ws::addr=127.0.0.1:19009;lazy_connect=on;{bad};");
            // The query side rejects it on its own.
            assert!(
                crate::egress::ReaderConfig::from_conf(&conf).is_err(),
                "{bad} is no longer a query-side rejection; pick another value"
            );
            // The pool still opens, exactly as it did before the parse moved.
            let db = crate::QuestDb::connect(&conf)
                .unwrap_or_else(|e| panic!("{bad} must not block the pool: {e}"));
            // And the failure is still reported when the query side is asked for.
            let err = db.borrow_reader().unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::ConfigError, "{bad}");
            db.close();
        }
    }

    #[test]
    fn managed_slot_recovery_candidates_exclude_live_pool_range() {
        let temp = TempDir::new().unwrap();
        dirty_slot(temp.path(), "default-ingest-0");
        dirty_slot(temp.path(), "default-ingest-1");
        dirty_slot(temp.path(), "default-ingest-2");
        dirty_slot(temp.path(), &format!("default-{}-2", "col"));
        dirty_slot(temp.path(), &format!("default-{}-2", "row"));

        let mut actual = managed_slot_recovery_scan_from(temp.path(), "default", 2).out_of_range;
        actual.sort();

        assert_eq!(actual, vec![temp.path().join("default-ingest-2")]);
    }

    #[test]
    fn slot_reservations_reserve_specific_index() {
        let mut disk = SlotReservations::with_disk_slots(2);
        assert!(disk.reserve(1));
        assert!(!disk.reserve(1), "double-reserve must fail");
        assert!(!disk.reserve(2), "out-of-range reserve must fail");
        disk.free(Some(1));
        assert!(disk.reserve(1), "freed slot can be reserved again");

        let mut in_memory = SlotReservations::default();
        assert!(!in_memory.reserve(0));
    }

    #[test]
    fn default_ack_level_is_the_level_each_setting_trims_on() {
        for (tiers, expected) in [
            (DurableAckTiers::Off, AckLevel::Ok),
            (DurableAckTiers::LegacyReplicated, AckLevel::Durable),
            (DurableAckTiers::Local, AckLevel::LocalDurable),
            (DurableAckTiers::Replicated, AckLevel::Durable),
            (DurableAckTiers::LocalAndReplicated, AckLevel::Durable),
        ] {
            let level = default_ack_level_for_tiers(tiers);
            assert_eq!(level, expected, "{tiers:?}");
            // The drop-time commit waits at this level, so it must never be
            // refused by the setting it comes from.
            tiers
                .check_ack_level(level)
                .unwrap_or_else(|e| panic!("{tiers:?} refuses its own default: {}", e.msg()));
        }
    }

    fn test_ca_path() -> std::path::PathBuf {
        let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.pop();
        p.push("tls_certs");
        p.push("server_rootCA.pem");
        p
    }

    fn unused_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[test]
    fn discovery_pool_preserves_sender_pool_min_default_and_activates_managed_writes() {
        let ca = test_ca_path();
        let port = unused_loopback_port();

        // Omitted sender_pool_min defaults to 1, normalizes durable ACK to
        // LegacyReplicated (AckLevel::Durable), and opens cleanly with lazy_connect=true.
        let db = crate::QuestDb::connect(&format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};lazy_connect=true;\
             pool_reap=manual;connect_timeout=200;close_flush_timeout_millis=0;",
            ca.display()
        ))
        .expect("discovery pool with default sender_pool_min=1 and lazy_connect=true");
        assert_eq!(db.inner.sender_pool_min, 1);
        assert!(db.inner.health.is_none());
        assert!(db.inner.discovery_hub.is_some());
        assert_eq!(
            db.inner.connector.request_durable_ack(),
            DurableAckTiers::LegacyReplicated
        );
        assert_eq!(
            default_ack_level_for_tiers(db.inner.connector.request_durable_ack()),
            AckLevel::Durable
        );

        // Direct borrow attempts a managed coordinator lookup rather than
        // failing with a ConfigError write guard.
        let err = db.borrow_direct_column_sender().unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);

        // Store-and-forward borrow succeeds asynchronously under lazy_connect=true.
        let sender = db.borrow_sender().expect("async discovery SFA borrow");
        drop(sender);

        // Closing with close_flush_timeout_millis=0 wakes blocked background
        // managed connects promptly without waiting on a hardcoded 2.5 s cap.
        let close_started = std::time::Instant::now();
        db.close();
        assert!(
            close_started.elapsed() < std::time::Duration::from_millis(1_500),
            "pool close took too long: {:?}",
            close_started.elapsed()
        );

        // Explicit sender_pool_min=0 remains supported for read-only discovery pools.
        let ro_db = crate::QuestDb::connect(&format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};sender_pool_min=0;\
             lazy_connect=true;pool_reap=manual;",
            ca.display()
        ))
        .expect("read-only discovery pool with sender_pool_min=0");
        assert_eq!(ro_db.inner.sender_pool_min, 0);
        ro_db.close();

        // Eager connect with default sender_pool_min=1 dials coordinator and
        // reports DiscoveryUnavailable on the closed port (not ConfigError).
        let err = crate::QuestDb::connect(&format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};connect_timeout=200;\
             close_flush_timeout_millis=0;",
            ca.display()
        ))
        .unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
    }

    #[test]
    fn discovery_pool_validates_connector_before_spawning_watch_or_dispatchers() {
        let ca = test_ca_path();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let handlers = super::ConnectHandlers {
            connection_listener: Some(std::sync::Arc::new(|_| {})),
            error_handler: Some(crate::ingress::QwpWsErrorHandler::new(|_| {})),
            ..super::ConnectHandlers::default()
        };
        let conf = format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};sender_pool_min=0;lazy_connect=true;\
             init_buf_size=2048;max_buf_size=1024;",
            ca.display()
        );
        let t0 = std::time::Instant::now();
        let err = crate::QuestDb::connect_with_handlers(&conf, handlers).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ConfigError);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "invalid config should fail synchronously without waiting on hub watch drop: {:?}",
            t0.elapsed()
        );
        assert!(
            matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "invalid config must not dial the discovery coordinator"
        );
    }

    #[test]
    fn discovery_pool_enables_sf_dir_recovery_and_slot_exclusion() {
        let ca = test_ca_path();
        let temp = TempDir::new().unwrap();
        dirty_slot(temp.path(), "default-ingest-0");
        dirty_slot(temp.path(), "default-ingest-1");
        dirty_slot(temp.path(), "default-ingest-2");

        let port = unused_loopback_port();
        let db = crate::QuestDb::connect(&format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};sf_dir={};\
             sender_pool_min=0;sender_pool_max=2;lazy_connect=true;pool_reap=manual;\
             close_flush_timeout_millis=0;",
            ca.display(),
            temp.path().display(),
        ))
        .expect("discovery pool with sf_dir recovery");

        assert!(db.inner.managed_slot_exclusion.is_some());
        assert_eq!(
            db.inner.out_of_range_recovery_candidates,
            vec![temp.path().join("default-ingest-2")]
        );
        // Both dirty in-range slots were pre-opened as parked recovery senders.
        assert_eq!(db.free_count(), 2);

        let close_started = std::time::Instant::now();
        db.close();
        assert!(
            close_started.elapsed() < std::time::Duration::from_millis(1_500),
            "discovery pool close with recovery senders and orphans must honor close_flush_timeout=0: {:?}",
            close_started.elapsed()
        );
    }

    fn seed_real_sfa_slot(root: &std::path::Path, slot_name: &str) -> std::path::PathBuf {
        let port = unused_loopback_port();
        let conf = format!(
            "ws::addr=127.0.0.1:{port};sf_dir={};sender_id={slot_name};\
             initial_connect_retry=async;drain_orphans=off;close_flush_timeout_millis=0;",
            root.display()
        );
        let mut sender = crate::ingress::SenderBuilder::from_conf(&conf)
            .expect("seed sender builder")
            .build()
            .expect("seed async sender");
        let mut buf = sender.new_buffer();
        buf.table("orphan_seed")
            .unwrap()
            .column_i64("v", 42)
            .unwrap()
            .at_now()
            .unwrap();
        sender.flush(&mut buf).expect("seed flush");
        drop(sender);
        let slot_dir = root.join(slot_name);
        let has_valid_segment = fs::read_dir(&slot_dir)
            .expect("read seeded slot_dir")
            .flatten()
            .any(|entry| {
                entry.path().extension().is_some_and(|ext| ext == "sfa")
                    && entry.metadata().is_ok_and(|m| m.len() >= 24)
            });
        assert!(
            has_valid_segment,
            "seeded slot {} must contain a real >=24-byte .sfa segment",
            slot_dir.display()
        );
        slot_dir
    }

    #[test]
    fn orphan_teardown_honors_close_flush_timeout_zero_when_foreground_is_empty() {
        use crate::discovery::types::{DiscoveryOutcome, ReasonCode};

        let temp = TempDir::new().unwrap();
        let slot_dir = seed_real_sfa_slot(temp.path(), "external-orphan-slot");

        let client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "waiting for election".to_owned(),
        });
        client.set_block_lookup_until_abort(true);
        let events =
            std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&client),
            events,
            &format!(
                "sf_dir={};drain_orphans=on;sender_pool_min=0;sender_pool_max=1;\
                 lazy_connect=true;pool_reap=manual;connect_timeout=10000;\
                 close_flush_timeout_millis=0;",
                temp.path().display()
            ),
        );

        // Borrow an empty-queue sender (sfa_fully_delivered == true) that starts
        // an orphan drainer for `external-orphan-slot`, wait until both the
        // foreground runner and the orphan drainer are parked inside
        // `lookup_fresh` (proving the real `.sfa` segment opened cleanly and is
        // actively dialing), then mark `drop_on_return` so `return_sfa_to_pool`
        // -> `drain_sfa_before_drop` tears down the orphan pool.
        let mut sender = db.borrow_sender().expect("borrow lazy SFA sender");
        assert!(
            client.wait_for_lookup_calls(2, std::time::Duration::from_secs(3)),
            "expected both foreground async runner and orphan drainer to block in lookup_fresh, got {}",
            client.lookup_calls()
        );
        sender.drop_on_return();
        let t0 = std::time::Instant::now();
        drop(sender);
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(1_800),
            "returning empty-queue sender with blocked orphan drainer under close_flush_timeout=0 \
             must not fall back to 2.5 s OrphanDrainerPool::drop: {:?}",
            t0.elapsed()
        );
        assert!(
            client.lookup_aborted() >= 2,
            "drain_sfa_before_drop must abort both foreground and orphan lookups, got {}",
            client.lookup_aborted()
        );
        let sfa_preserved = fs::read_dir(&slot_dir)
            .unwrap()
            .flatten()
            .any(|e| e.path().extension().is_some_and(|ext| ext == "sfa"));
        assert!(
            sfa_preserved,
            "unconfirmed .sfa segment must remain preserved on disk"
        );
        assert!(!slot_dir.join(".last_error").exists());
        assert!(!slot_dir.join(".failed").exists());
        db.close();
    }

    fn make_test_binding(
        node_id: &str,
        epoch: u64,
        host: &str,
        port: u16,
    ) -> std::sync::Arc<crate::discovery::types::Binding> {
        use crate::discovery::types::{
            Binding, GrantRef, Incarnation, IntentRef, ParsedQwpOrigin, Scope, TlsPeerName,
        };
        use std::num::NonZeroU64;

        std::sync::Arc::new(Binding {
            scope: Scope {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                cluster: "prod".to_owned(),
                storage_namespace: format!("sha256:{}", "a".repeat(64)),
            },
            database_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            active_intent: IntentRef {
                operation_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                intent_digest: "b".repeat(64),
            },
            epoch: NonZeroU64::new(epoch).unwrap(),
            grant: GrantRef {
                operation_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                order: NonZeroU64::new(epoch).unwrap(),
                owner: Incarnation {
                    node_id: node_id.to_owned(),
                    generation: NonZeroU64::new(1).unwrap(),
                },
            },
            endpoint_revision: NonZeroU64::new(epoch).unwrap(),
            qwp_origin: ParsedQwpOrigin::parse(&format!("wss://{host}:{port}/api/v4/write"))
                .unwrap(),
            tls_identity: TlsPeerName::parse(host).unwrap(),
        })
    }

    fn make_test_snapshot(
        index: u64,
        primary: crate::discovery::types::PrimaryProjection,
    ) -> std::sync::Arc<crate::discovery::types::DiscoverySnapshot> {
        use crate::discovery::types::{Cursor, DiscoverySnapshot};
        use std::num::NonZeroU64;

        std::sync::Arc::new(DiscoverySnapshot {
            cursor: Cursor {
                authority_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                database_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
                term: NonZeroU64::new(1).unwrap(),
                leader_id: 1,
                index: NonZeroU64::new(index).unwrap(),
            },
            primary,
            servers: Vec::new(),
        })
    }

    struct FakeHubDiscoveryClient {
        listener: std::sync::Mutex<Option<std::sync::Arc<dyn crate::discovery::WatchListener>>>,
        lookup_calls: std::sync::atomic::AtomicUsize,
        lookup_aborted: std::sync::atomic::AtomicUsize,
        block_lookup_until_abort: std::sync::atomic::AtomicBool,
        lookup_cv: (std::sync::Mutex<usize>, std::sync::Condvar),
        next_outcome: std::sync::Mutex<crate::discovery::types::DiscoveryOutcome>,
        queued_outcomes:
            std::sync::Mutex<std::collections::VecDeque<crate::discovery::types::DiscoveryOutcome>>,
    }

    impl FakeHubDiscoveryClient {
        fn new(outcome: crate::discovery::types::DiscoveryOutcome) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                listener: std::sync::Mutex::new(None),
                lookup_calls: std::sync::atomic::AtomicUsize::new(0),
                lookup_aborted: std::sync::atomic::AtomicUsize::new(0),
                block_lookup_until_abort: std::sync::atomic::AtomicBool::new(false),
                lookup_cv: (std::sync::Mutex::new(0), std::sync::Condvar::new()),
                next_outcome: std::sync::Mutex::new(outcome),
                queued_outcomes: std::sync::Mutex::new(std::collections::VecDeque::new()),
            })
        }

        fn push(&self, notification: crate::discovery::WatchNotification) {
            let listener = self.listener.lock().unwrap().clone();
            if let Some(listener) = listener {
                listener.on_notification(notification);
            }
        }

        fn set_outcome(&self, outcome: crate::discovery::types::DiscoveryOutcome) {
            *self.next_outcome.lock().unwrap() = outcome;
        }

        fn set_outcomes(
            &self,
            outcomes: impl IntoIterator<Item = crate::discovery::types::DiscoveryOutcome>,
        ) {
            let mut q = self.queued_outcomes.lock().unwrap();
            q.clear();
            q.extend(outcomes);
        }

        fn set_block_lookup_until_abort(&self, block: bool) {
            self.block_lookup_until_abort
                .store(block, std::sync::atomic::Ordering::Release);
        }

        fn lookup_calls(&self) -> usize {
            self.lookup_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn lookup_aborted(&self) -> usize {
            self.lookup_aborted
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn wait_for_lookup_calls(&self, min_calls: usize, timeout: std::time::Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            let (lock, cv) = &self.lookup_cv;
            let mut count = lock.lock().unwrap();
            while *count < min_calls {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return false;
                }
                let (next, _) = cv.wait_timeout(count, rem).unwrap();
                count = next;
            }
            true
        }
    }

    impl crate::discovery::DiscoveryClient for FakeHubDiscoveryClient {
        fn lookup_fresh(
            &self,
            timeout: std::time::Duration,
            abort: &crate::discovery::LookupAbortHandle,
        ) -> crate::discovery::types::DiscoveryOutcome {
            let calls = self
                .lookup_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            {
                let (lock, cv) = &self.lookup_cv;
                let mut count = lock.lock().unwrap();
                *count = calls;
                cv.notify_all();
            }
            if abort.is_aborted() {
                self.lookup_aborted
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return crate::discovery::types::DiscoveryOutcome::Cancelled(crate::Error::new(
                    crate::ErrorCode::Cancelled,
                    "fake lookup cancelled",
                ));
            }
            if self
                .block_lookup_until_abort
                .load(std::sync::atomic::Ordering::Acquire)
            {
                let deadline = super::saturating_deadline(std::time::Instant::now(), timeout);
                if abort.sleep_until(deadline) {
                    self.lookup_aborted
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return crate::discovery::types::DiscoveryOutcome::Cancelled(
                        crate::Error::new(crate::ErrorCode::Cancelled, "fake lookup cancelled"),
                    );
                }
            }
            if let Some(outcome) = self.queued_outcomes.lock().unwrap().pop_front() {
                return outcome;
            }
            self.next_outcome.lock().unwrap().clone()
        }

        fn watch(
            &self,
            _after_cursor: Option<crate::discovery::types::Cursor>,
            _attach_delay: std::time::Duration,
            listener: std::sync::Arc<dyn crate::discovery::WatchListener>,
            parent_stop: Option<crate::discovery::LookupAbortHandle>,
        ) -> crate::Result<crate::discovery::WatchHandle> {
            *self.listener.lock().unwrap() = Some(listener);
            let stop = parent_stop.as_ref().map_or_else(
                crate::discovery::LookupAbortHandle::new,
                crate::discovery::LookupAbortHandle::child,
            );
            Ok(crate::discovery::WatchHandle::from_parts(stop, None))
        }

        fn pinned_scope(&self) -> crate::discovery::types::ObservedScopePins {
            crate::discovery::types::ObservedScopePins::default()
        }

        fn close(&self) {}
    }

    fn make_parked_discovery_direct_sender(
        binding: std::sync::Arc<crate::discovery::types::Binding>,
        host: &str,
        port: &str,
    ) -> (super::DirectSenderCore, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let raw = crate::ingress::RawQwpWsRoundStream {
            endpoint_idx: 0,
            stream: crate::ingress::sender::qwp_ws::WsStream::Plain(
                crate::ws::nosigpipe::NoSigpipeTcp::new(client).unwrap(),
            ),
            leftover: Vec::new(),
            max_buf_size: 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(5),
            durable_ack_tiers: DurableAckTiers::LegacyReplicated,
            durable_ack_keepalive_interval: std::time::Duration::from_millis(200),
            discovered_endpoint: Some((host.to_owned(), port.to_owned())),
            bound_binding: Some(binding),
            is_discovery: true,
            close_flush_timeout: std::time::Duration::from_secs(5),
        };
        let conn = crate::ingress::column_sender::conn::ColumnConn::from_round_stream(raw).unwrap();
        let sender = super::DirectSenderCore::new(
            conn,
            crate::ingress::SymbolGlobalDict::new(),
            crate::ingress::column_sender::encoder::EncodeScratch::new(),
            false,
        );
        (sender, server)
    }

    fn make_test_discovery_db(
        client: std::sync::Arc<FakeHubDiscoveryClient>,
        events: std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>,
    ) -> crate::QuestDb {
        make_test_discovery_db_with_conf(
            client,
            events,
            "sender_pool_min=0;sender_pool_max=2;lazy_connect=true;pool_reap=manual;\
             connect_timeout=500;reconnect_initial_backoff_millis=10;\
             reconnect_max_backoff_millis=20;",
        )
    }

    fn make_test_discovery_db_with_conf(
        client: std::sync::Arc<FakeHubDiscoveryClient>,
        events: std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>,
        extra_conf: &str,
    ) -> crate::QuestDb {
        let ca = test_ca_path();
        let conf = format!(
            "wss::discovery=127.0.0.1:9093;tls_roots={};{extra_conf}",
            ca.display()
        );
        let parsed = super::conf::parse(&conf).unwrap();
        let pool_cfg = parsed.pool;
        let sf_disk = parsed.sf_disk;
        let mut builder = crate::ingress::SenderBuilder::from_conf(&conf).unwrap();
        if pool_cfg.lazy_connect {
            builder.force_async_initial_connect();
        }
        let connector = builder.build_qwp_ws_connector().unwrap();
        let slot_base_id = connector.sender_id().to_owned();
        let managed_slot_exclusion =
            sf_disk.then(|| super::managed_slot_exclusion(&slot_base_id, pool_cfg.sender_pool_max));
        let roots = std::sync::Arc::new(
            crate::discovery::tls::TlsRootsReloader::new(
                Some(ca),
                None,
                crate::ingress::CertificateAuthority::PemFile,
            )
            .unwrap(),
        );
        let hub = crate::discovery::hub::SharedDiscoveryHub::new(
            client,
            roots,
            std::time::Duration::from_secs(30),
        )
        .unwrap();
        #[cfg(feature = "_egress")]
        let reader_config =
            super::ReaderConfigSource::Ready(Box::new(super::ZeroizingReaderConfig::new(
                crate::egress::ReaderConfig::from_conf(&conf).unwrap(),
            )));
        let inner = std::sync::Arc::new(super::DbInner {
            #[cfg(feature = "_egress")]
            reader_config,
            discovery_hub: Some(hub),
            pool_abort: crate::discovery::LookupAbortHandle::new(),
            connector,
            buffer_max_name_len: 127,
            health: None,
            sender_pool_min: pool_cfg.sender_pool_min,
            sender_pool_max: pool_cfg.sender_pool_max,
            #[cfg(feature = "_egress")]
            query_pool_min: pool_cfg.query_pool_min,
            #[cfg(feature = "_egress")]
            query_pool_max: pool_cfg.query_pool_max,
            acquire_timeout: pool_cfg.acquire_timeout,
            sf_disk,
            slot_base_id,
            managed_slot_exclusion,
            out_of_range_recovery_candidates: Vec::new(),
            idle_timeout: pool_cfg.idle_timeout,
            conn_events: events,
            state: std::sync::Mutex::new(if sf_disk {
                super::PoolState::with_disk_slots(pool_cfg.sender_pool_max)
            } else {
                super::PoolState::default()
            }),
            direct_state: std::sync::Mutex::new(super::PoolState::default()),
            #[cfg(feature = "_egress")]
            reader_state: std::sync::Mutex::new(super::ReaderPoolState::default()),
            cv: std::sync::Condvar::new(),
            reaper_cv: std::sync::Condvar::new(),
            direct_cv: std::sync::Condvar::new(),
            #[cfg(feature = "_egress")]
            reader_cv: std::sync::Condvar::new(),
            #[cfg(all(test, feature = "_egress"))]
            reader_waiter_cv: std::sync::Condvar::new(),
            rejections: std::sync::Arc::new(
                crate::ingress::rejection_events::RejectionEventSource::logging_default(),
            ),
            shutdown: std::sync::atomic::AtomicBool::new(false),
        });
        crate::QuestDb {
            inner,
            reaper: None,
        }
    }

    #[test]
    fn matches_hub_primary_and_parked_direct_invalidation_cover_all_transitions() {
        use crate::discovery::WatchNotification;
        use crate::discovery::types::{DiscoveryOutcome, PrimaryProjection, ReasonCode};

        let b1 = make_test_binding(
            "55555555-5555-4555-8555-555555555551",
            1,
            "primary1.internal",
            9000,
        );
        let b2 = make_test_binding(
            "55555555-5555-4555-8555-555555555552",
            2,
            "primary2.internal",
            9001,
        );

        let client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "no active primary".to_owned(),
        });
        let (events, seen) = make_recording_connection_events();
        let db = make_test_discovery_db(std::sync::Arc::clone(&client), events);
        let hub = std::sync::Arc::clone(db.inner.discovery_hub.as_ref().unwrap());

        let (sender_b1, _srv1) = make_parked_discovery_direct_sender(
            std::sync::Arc::clone(&b1),
            "primary1.internal",
            "9000",
        );

        // No snapshot yet -> false.
        assert!(!sender_b1.matches_hub_primary(&hub));

        // Matching Active(b1) -> true.
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            1,
            PrimaryProjection::Active {
                binding: Box::new((*b1).clone()),
            },
        )));
        assert!(sender_b1.matches_hub_primary(&hub));

        // Park sender_b1; manual reap keeps it while primary still matches b1.
        {
            let mut st = super::lock_state(&db.inner.direct_state);
            st.free.push(super::PoolEntry {
                sender: sender_b1,
                slot_index: None,
                last_idle_at: Some(std::time::Instant::now()),
            });
        }
        assert_eq!(db.reap_idle(), 0);
        assert_eq!(db.direct_free_count(), 1);

        // Primary changes to b2 -> reap_idle() evicts sender_b1 immediately and
        // emits Disconnected with discovered ("primary1.internal", "9000").
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            2,
            PrimaryProjection::Active {
                binding: Box::new((*b2).clone()),
            },
        )));
        assert_eq!(db.reap_idle(), 1);
        assert_eq!(db.direct_free_count(), 0);

        // Park sender_b2, then withdraw primary (NoActive) -> borrow_direct_column_sender
        // invalidates sender_b2, emits Disconnected("primary2.internal", "9001"), and
        // runs a fresh lookup (returning DiscoveryUnavailable).
        let (sender_b2, _srv2) = make_parked_discovery_direct_sender(
            std::sync::Arc::clone(&b2),
            "primary2.internal",
            "9001",
        );
        assert!(sender_b2.matches_hub_primary(&hub));
        {
            let mut st = super::lock_state(&db.inner.direct_state);
            st.free.push(super::PoolEntry {
                sender: sender_b2,
                slot_index: None,
                last_idle_at: Some(std::time::Instant::now()),
            });
        }
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            3,
            PrimaryProjection::NoActive {
                reason: ReasonCode::BootPending,
            },
        )));
        let err = db.borrow_direct_column_sender().unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
        assert_eq!(db.direct_free_count(), 0);

        // BindingRefused also invalidates matches_hub_primary.
        let (sender_b2_refused, _srv3) = make_parked_discovery_direct_sender(
            std::sync::Arc::clone(&b2),
            "primary2.internal",
            "9001",
        );
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            4,
            PrimaryProjection::BindingRefused {
                reason: ReasonCode::IdentityConflict,
            },
        )));
        assert!(!sender_b2_refused.matches_hub_primary(&hub));

        // Park sender_b2_refused and latch Raft fork -> borrow_direct_column_sender,
        // borrow_sender, and pick_replacement_sender_with_budget all fail closed with
        // Raft-fork ProtocolError and evict parked entries.
        {
            let mut st = super::lock_state(&db.inner.direct_state);
            st.free.push(super::PoolEntry {
                sender: sender_b2_refused,
                slot_index: None,
                last_idle_at: Some(std::time::Instant::now()),
            });
        }
        let fork_err = crate::Error::new(
            crate::ErrorCode::ProtocolError,
            "simulated coordinator Raft history fork",
        )
        .with_raft_history_fork();
        client.push(WatchNotification::RaftFork(fork_err));

        let err = db.borrow_direct_column_sender().unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ProtocolError);
        assert!(err.is_raft_history_fork());
        assert_eq!(db.direct_free_count(), 0);

        let err = db.borrow_sender().unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ProtocolError);
        assert!(err.is_raft_history_fork());

        let err = match db.pick_replacement_sender_with_budget(None) {
            Ok(_) => panic!("expected Raft-fork ProtocolError"),
            Err(err) => err,
        };
        assert_eq!(err.code(), crate::ErrorCode::ProtocolError);
        assert!(err.is_raft_history_fork());

        // Wait for async EventDispatcher delivery before db.close() discards any unread backlog.
        assert!(
            wait_for_recorded_events(&seen, std::time::Duration::from_secs(3), |evs| {
                count_disconnected_events(evs, "primary1.internal", "9000") >= 1
                    && count_disconnected_events(evs, "primary2.internal", "9001") >= 1
            }),
            "expected Disconnected events for primary1.internal:9000 and primary2.internal:9001 \
             before close, got {:?}",
            seen.0.lock().unwrap()
        );
        db.close();
        let events = seen.0.lock().unwrap();
        assert!(
            count_disconnected_events(&events, "primary1.internal", "9000") >= 1,
            "expected Disconnected for primary1.internal:9000, got {events:?}"
        );
        assert!(
            count_disconnected_events(&events, "primary2.internal", "9001") >= 1,
            "expected Disconnected for primary2.internal:9001, got {events:?}"
        );
    }

    #[cfg(feature = "ffi-support")]
    #[test]
    fn retryable_borrow_clamps_zero_extreme_and_positive_budgets() {
        use crate::discovery::types::{DiscoveryOutcome, ReasonCode};

        let unavailable = DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "election in progress".to_owned(),
        };
        let refused = DiscoveryOutcome::Refused {
            error_code: None,
            reason: ReasonCode::IdentityConflict,
            http_status: None,
            detail: "binding refused".to_owned(),
        };

        // 0. Zero budget runs exactly 1 attempt using `connect_timeout` with zero outer
        //    retry loop even on retryable `DiscoveryUnavailable`.
        {
            let zero_client = FakeHubDiscoveryClient::new(unavailable.clone());
            zero_client.set_block_lookup_until_abort(true);
            let zero_events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let zero_db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&zero_client),
                zero_events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=120;\
                 reconnect_initial_backoff_millis=15;reconnect_max_backoff_millis=30;",
            );
            let err = match zero_db
                .borrow_direct_column_sender_owned_with_retry(std::time::Duration::ZERO)
            {
                Ok(_) => panic!("expected DiscoveryUnavailable"),
                Err(err) => err,
            };
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
            assert_eq!(zero_client.lookup_calls(), 1);

            let err = match zero_db.borrow_sender_owned_with_retry(std::time::Duration::ZERO) {
                Ok(_) => panic!("expected DiscoveryUnavailable"),
                Err(err) => err,
            };
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
            assert_eq!(zero_client.lookup_calls(), 2);
            zero_db.close();
        }

        // 1. Direct & SFA (initial_connect_retry=off) with generous 5,000 ms connect_timeout.
        let client = FakeHubDiscoveryClient::new(refused);
        let events =
            std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&client),
            events,
            "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=5000;\
             reconnect_initial_backoff_millis=15;reconnect_max_backoff_millis=30;",
        );

        // Extreme budgets saturate without panic/overflow and fail fast on terminal DiscoveryRefused.
        let err = match db.borrow_direct_column_sender_owned_with_retry(
            std::time::Duration::from_millis(u64::MAX),
        ) {
            Ok(_) => panic!("expected DiscoveryRefused"),
            Err(err) => err,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
        assert_eq!(client.lookup_calls(), 1);

        let err = match db.borrow_sender_owned_with_retry(std::time::Duration::MAX) {
            Ok(_) => panic!("expected DiscoveryRefused"),
            Err(err) => err,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
        assert_eq!(client.lookup_calls(), 2);

        // Positive tight budget (120 ms) clamps blocked 5,000 ms connect_timeout for BOTH direct and SFA.
        client.set_outcome(unavailable.clone());
        client.set_block_lookup_until_abort(true);
        let t0 = std::time::Instant::now();
        let err = match db
            .borrow_direct_column_sender_owned_with_retry(std::time::Duration::from_millis(120))
        {
            Ok(_) => panic!("expected DiscoveryUnavailable"),
            Err(err) => err,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(1_500),
            "tight 120 ms direct borrow budget must clamp 5,000 ms connect_timeout: {:?}",
            t0.elapsed()
        );

        let t1 = std::time::Instant::now();
        let err = match db.borrow_sender_owned_with_retry(std::time::Duration::from_millis(120)) {
            Ok(_) => panic!("expected DiscoveryUnavailable"),
            Err(err) => err,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
        assert!(
            t1.elapsed() < std::time::Duration::from_millis(1_500),
            "tight 120 ms SFA borrow budget (initial_connect_retry=off) must clamp 5,000 ms connect_timeout: {:?}",
            t1.elapsed()
        );
        db.close();

        // 2. SFA with initial_connect_retry=sync and 60,000 ms reconnect_max_duration also clamps to 120 ms!
        let sync_client = FakeHubDiscoveryClient::new(unavailable);
        sync_client.set_block_lookup_until_abort(true);
        let sync_events =
            std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let sync_db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&sync_client),
            sync_events,
            "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=5000;\
             initial_connect_retry=sync;reconnect_max_duration_millis=60000;\
             reconnect_initial_backoff_millis=15;reconnect_max_backoff_millis=30;",
        );
        let t2 = std::time::Instant::now();
        let err =
            match sync_db.borrow_sender_owned_with_retry(std::time::Duration::from_millis(120)) {
                Ok(_) => panic!("expected DiscoveryUnavailable"),
                Err(err) => err,
            };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
        assert!(
            t2.elapsed() < std::time::Duration::from_millis(1_500),
            "tight 120 ms SFA borrow budget (initial_connect_retry=sync) must clamp 60 s reconnect_max_duration: {:?}",
            t2.elapsed()
        );
        sync_db.close();
    }

    #[test]
    fn pool_abort_wakes_blocked_dials_and_retry_sleeps() {
        use crate::discovery::types::{DiscoveryOutcome, ReasonCode};

        let unavailable = DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "no primary".to_owned(),
        };

        // 1. Blocked direct dial (`pick_direct_sender_with_budget`) wakes promptly on `pool_abort`.
        {
            let client = FakeHubDiscoveryClient::new(unavailable.clone());
            client.set_block_lookup_until_abort(true);
            let events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let db = std::sync::Arc::new(make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=10000;",
            ));
            let db_w = std::sync::Arc::clone(&db);
            let handle = std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                let err = db_w.borrow_direct_column_sender().unwrap_err();
                (err.code(), t0.elapsed())
            });
            assert!(client.wait_for_lookup_calls(1, std::time::Duration::from_secs(3)));
            let abort_at = std::time::Instant::now();
            db.inner.pool_abort.abort();
            let (code, _) = handle.join().unwrap();
            assert_eq!(code, crate::ErrorCode::Cancelled);
            assert!(
                abort_at.elapsed() < std::time::Duration::from_secs(1),
                "pool_abort must wake blocked direct dial promptly: {:?}",
                abort_at.elapsed()
            );
            std::sync::Arc::try_unwrap(db).unwrap().close();
        }

        // 2. Blocked synchronous SFA dial (`connect_managed_initial`) wakes promptly on `pool_abort`.
        {
            let client = FakeHubDiscoveryClient::new(unavailable.clone());
            client.set_block_lookup_until_abort(true);
            let events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let db = std::sync::Arc::new(make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=10000;",
            ));
            let db_w = std::sync::Arc::clone(&db);
            let handle = std::thread::spawn(move || db_w.borrow_sender().unwrap_err().code());
            assert!(client.wait_for_lookup_calls(1, std::time::Duration::from_secs(3)));
            let abort_at = std::time::Instant::now();
            db.inner.pool_abort.abort();
            let code = handle.join().unwrap();
            assert_eq!(code, crate::ErrorCode::Cancelled);
            assert!(
                abort_at.elapsed() < std::time::Duration::from_secs(1),
                "pool_abort must wake blocked sync SFA dial promptly: {:?}",
                abort_at.elapsed()
            );
            std::sync::Arc::try_unwrap(db).unwrap().close();
        }

        // 3. `reconnect_pick` backoff sleep (`sleep_until_deadline_abortable`) wakes promptly on `pool_abort`.
        #[cfg(feature = "ffi-support")]
        {
            let client = FakeHubDiscoveryClient::new(unavailable);
            let (events, attempt_done) = make_all_endpoints_unreachable_signal();
            let db = std::sync::Arc::new(make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=30;\
                 reconnect_initial_backoff_millis=5000;reconnect_max_backoff_millis=10000;",
            ));
            let db_w = std::sync::Arc::clone(&db);
            let handle = std::thread::spawn(move || {
                match db_w.borrow_sender_owned_with_retry(std::time::Duration::from_secs(10)) {
                    Ok(_) => panic!("expected InvalidApiCall on pool_abort"),
                    Err(e) => e.code(),
                }
            });
            // Wait deterministically until Attempt 1 finishes its connect_timeout
            // budget and emits AllEndpointsUnreachable right before returning to
            // reconnect_pick's 5 s backoff sleep (`sleep_until_deadline_abortable`).
            assert!(
                wait_for_bool_signal(&attempt_done, std::time::Duration::from_secs(3)),
                "Attempt 1 must emit AllEndpointsUnreachable before entering outer backoff sleep"
            );
            let abort_at = std::time::Instant::now();
            db.inner.pool_abort.abort();
            let code = handle.join().unwrap();
            assert_eq!(code, crate::ErrorCode::InvalidApiCall);
            assert!(
                abort_at.elapsed() < std::time::Duration::from_secs(1),
                "pool_abort must wake reconnect_pick backoff sleep promptly: {:?}",
                abort_at.elapsed()
            );
            std::sync::Arc::try_unwrap(db).unwrap().close();
        }
    }

    type EventRecorder = std::sync::Arc<(
        std::sync::Mutex<Vec<crate::ingress::ConnectionEvent>>,
        std::sync::Condvar,
    )>;

    fn make_recording_connection_events() -> (
        std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>,
        EventRecorder,
    ) {
        let recorded: EventRecorder =
            std::sync::Arc::new((std::sync::Mutex::new(Vec::new()), std::sync::Condvar::new()));
        let recorded_cb = std::sync::Arc::clone(&recorded);
        let events = std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::new(
            std::sync::Arc::new(move |ev: &crate::ingress::ConnectionEvent| {
                let (lock, cv) = &*recorded_cb;
                lock.lock().unwrap().push(ev.clone());
                cv.notify_all();
            }),
            64,
        ));
        (events, recorded)
    }

    fn wait_for_recorded_events(
        recorded: &EventRecorder,
        timeout: std::time::Duration,
        mut pred: impl FnMut(&[crate::ingress::ConnectionEvent]) -> bool,
    ) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let (lock, cv) = &**recorded;
        let mut events = lock.lock().unwrap();
        while !pred(&events) {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = cv.wait_timeout(events, rem).unwrap();
            events = next;
        }
        true
    }

    fn count_disconnected_events(
        events: &[crate::ingress::ConnectionEvent],
        host: &str,
        port: &str,
    ) -> usize {
        events
            .iter()
            .filter(|ev| {
                ev.kind == crate::ingress::ConnectionEventKind::Disconnected
                    && ev.host.as_deref() == Some(host)
                    && ev.port.as_deref() == Some(port)
            })
            .count()
    }

    fn make_all_endpoints_unreachable_signal() -> (
        std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>,
        std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    ) {
        let signal = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let signal_cb = std::sync::Arc::clone(&signal);
        let events = std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::new(
            std::sync::Arc::new(move |ev: &crate::ingress::ConnectionEvent| {
                if ev.kind == crate::ingress::ConnectionEventKind::AllEndpointsUnreachable {
                    let (lock, cv) = &*signal_cb;
                    *lock.lock().unwrap() = true;
                    cv.notify_all();
                }
            }),
            64,
        ));
        (events, signal)
    }

    fn wait_for_bool_signal(
        signal: &(std::sync::Mutex<bool>, std::sync::Condvar),
        timeout: std::time::Duration,
    ) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let (lock, cv) = signal;
        let mut ready = lock.lock().unwrap();
        while !*ready {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = cv.wait_timeout(ready, rem).unwrap();
            ready = next;
        }
        true
    }

    #[test]
    fn reborrow_with_retry_budget_clamping_abort_and_single_disconnected_event() {
        use crate::discovery::WatchNotification;
        use crate::discovery::types::{DiscoveryOutcome, PrimaryProjection, ReasonCode};

        let b1 = make_test_binding(
            "66666666-6666-4666-8666-666666666661",
            1,
            "primary-rb.internal",
            9010,
        );
        let unavailable = DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "no active primary".to_owned(),
        };

        // 1. Expired positive deadline must return immediately with 0 lookups (no 15 s expansion!).
        {
            let client = FakeHubDiscoveryClient::new(unavailable.clone());
            let events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=5000;\
                 reconnect_max_duration_millis=5000;reconnect_initial_backoff_millis=10;\
                 reconnect_max_backoff_millis=20;",
            );
            let (mut core, server_tcp) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-rb.internal",
                "9010",
            );
            drop(server_tcp);
            core.mark_must_close();
            {
                super::lock_state(&db.inner.direct_state).in_use = 1;
            }
            let mut handle = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
                &db,
                super::PooledSender {
                    sender: core,
                    slot_index: None,
                },
            ));
            let past = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_millis(10))
                .unwrap_or_else(std::time::Instant::now);
            let err = handle.reborrow_with_retry(Some(past)).unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::ConnectTimeout);
            assert_eq!(
                client.lookup_calls(),
                0,
                "expired positive deadline must not dial or expand budget"
            );
            drop(handle);
            db.close();
        }

        // 2. Zero retry budget (`reconnect_max_duration_millis=0`) runs exactly 1 attempt
        //    using `connect_timeout` and stops without retrying; foreground-terminal
        //    `DiscoveryRefused` also stops after 1 attempt.
        {
            let client = FakeHubDiscoveryClient::new(unavailable.clone());
            client.set_block_lookup_until_abort(true);
            let events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=120;\
                 reconnect_max_duration_millis=0;reconnect_initial_backoff_millis=10;\
                 reconnect_max_backoff_millis=20;",
            );
            let (mut core, _server_tcp) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-rb.internal",
                "9010",
            );
            core.mark_must_close();
            {
                super::lock_state(&db.inner.direct_state).in_use = 1;
            }
            let mut handle = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
                &db,
                super::PooledSender {
                    sender: core,
                    slot_index: None,
                },
            ));
            let t0 = std::time::Instant::now();
            let err = handle
                .reborrow_with_retry(Some(std::time::Instant::now()))
                .unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
            assert_eq!(client.lookup_calls(), 1);
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(1),
                "zero retry budget must run 1 connect_timeout=120ms attempt: {:?}",
                t0.elapsed()
            );

            client.set_block_lookup_until_abort(false);
            client.set_outcome(DiscoveryOutcome::Refused {
                error_code: None,
                reason: ReasonCode::IdentityConflict,
                http_status: None,
                detail: "refused".to_owned(),
            });
            let err = handle
                .reborrow_with_retry(Some(
                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                ))
                .unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
            assert_eq!(client.lookup_calls(), 2);
            drop(handle);
            db.close();
        }

        // 3. Multiple failed retries on a transport-dead sender + Drop emit `Disconnected`
        //    EXACTLY ONCE (no duplicate events per retry or on Drop).
        {
            let client = FakeHubDiscoveryClient::new(unavailable.clone());
            client.set_block_lookup_until_abort(false);
            client.set_outcomes([
                unavailable.clone(),
                unavailable.clone(),
                DiscoveryOutcome::Refused {
                    error_code: None,
                    reason: ReasonCode::IdentityConflict,
                    http_status: None,
                    detail: "terminal refusal after retries".to_owned(),
                },
            ]);
            let (events, seen) = make_recording_connection_events();
            let db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=1000;\
                 reconnect_max_duration_millis=5000;reconnect_initial_backoff_millis=5;\
                 reconnect_max_backoff_millis=10;",
            );
            client.push(WatchNotification::Snapshot(make_test_snapshot(
                1,
                PrimaryProjection::Active {
                    binding: Box::new((*b1).clone()),
                },
            )));
            let (mut core, server_tcp) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-rb.internal",
                "9010",
            );
            // Force a real mid-stream transport failure so `core.transport_dead() == true`.
            drop(server_tcp);
            let mut chunk = crate::ingress::column_sender::Chunk::new("t");
            chunk.column_i64("v", &[1], None).unwrap();
            chunk.at_now().unwrap();
            let flush_err = core.flush_and_wait(&mut chunk, AckLevel::Durable);
            assert!(
                flush_err.is_err(),
                "flushing against a dropped peer socket must fail"
            );
            assert!(
                core.transport_dead(),
                "closed socket must mark transport_dead"
            );
            {
                super::lock_state(&db.inner.direct_state).in_use = 1;
            }
            let mut handle = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
                &db,
                super::PooledSender {
                    sender: core,
                    slot_index: None,
                },
            ));
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let err = handle.reborrow_with_retry(Some(dl)).unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::DiscoveryRefused);
            assert_eq!(
                client.lookup_calls(),
                3,
                "expected exact 3 scripted attempts (Unavailable, Unavailable, Refused), got {}",
                client.lookup_calls()
            );
            drop(handle);
            assert!(
                wait_for_recorded_events(&seen, std::time::Duration::from_secs(3), |evs| {
                    count_disconnected_events(evs, "primary-rb.internal", "9010") >= 1
                }),
                "dead sender across retries + Drop must deliver Disconnected before close, got {:?}",
                seen.0.lock().unwrap()
            );
            db.close();

            let disc_count =
                count_disconnected_events(&seen.0.lock().unwrap(), "primary-rb.internal", "9010");
            assert_eq!(
                disc_count, 1,
                "dead sender across retries + Drop must emit Disconnected exactly once"
            );
        }

        // 4. `pool_abort` wakes `reborrow_with_retry` backoff sleep promptly.
        {
            let client = FakeHubDiscoveryClient::new(unavailable);
            let (events, attempt_done) = make_all_endpoints_unreachable_signal();
            let db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&client),
                events,
                "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;connect_timeout=30;\
                 reconnect_max_duration_millis=10000;reconnect_initial_backoff_millis=5000;\
                 reconnect_max_backoff_millis=10000;",
            );
            let (mut core, _server_tcp) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-rb.internal",
                "9010",
            );
            core.mark_must_close();
            {
                super::lock_state(&db.inner.direct_state).in_use = 1;
            }
            let abort_handle = db.inner.pool_abort.clone();
            let aborter = std::thread::spawn(move || {
                assert!(
                    wait_for_bool_signal(&attempt_done, std::time::Duration::from_secs(3)),
                    "Attempt 1 must emit AllEndpointsUnreachable before entering outer backoff sleep"
                );
                abort_handle.abort();
            });
            let mut handle = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
                &db,
                super::PooledSender {
                    sender: core,
                    slot_index: None,
                },
            ));
            let t0 = std::time::Instant::now();
            let err = handle
                .reborrow_with_retry(Some(
                    std::time::Instant::now() + std::time::Duration::from_secs(10),
                ))
                .unwrap_err();
            aborter.join().unwrap();
            assert_eq!(err.code(), crate::ErrorCode::InvalidApiCall);
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(2),
                "pool_abort must wake reborrow_with_retry sleep promptly: {:?}",
                t0.elapsed()
            );
            drop(handle);
            db.close();
        }
    }

    #[test]
    fn reap_idle_sfa_raft_fork_and_post_change_or_fork_return_invalidation() {
        use crate::discovery::WatchNotification;
        use crate::discovery::types::{DiscoveryOutcome, PrimaryProjection, ReasonCode};

        let b1 = make_test_binding(
            "77777777-7777-4777-8777-777777777771",
            1,
            "primary-ret1.internal",
            9020,
        );
        let b2 = make_test_binding(
            "77777777-7777-4777-8777-777777777772",
            2,
            "primary-ret2.internal",
            9021,
        );

        let client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "no active primary".to_owned(),
        });
        client.set_block_lookup_until_abort(true);
        let (events, seen) = make_recording_connection_events();
        let db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&client),
            events,
            "sender_pool_min=2;sender_pool_max=3;lazy_connect=true;pool_reap=manual;\
             idle_timeout_ms=60000;close_flush_timeout_millis=15000;",
        );
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            1,
            PrimaryProjection::Active {
                binding: Box::new((*b1).clone()),
            },
        )));

        // 1. Post-change `return_direct_to_pool_inner`: borrowed matching b1,
        //    primary advances to b2 before drop -> NOT recycled, Disconnected emitted once.
        {
            let (core, _srv) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-ret1.internal",
                "9020",
            );
            super::lock_state(&db.inner.direct_state).in_use = 1;
            let handle = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
                &db,
                super::PooledSender {
                    sender: core,
                    slot_index: None,
                },
            ));
            client.push(WatchNotification::Snapshot(make_test_snapshot(
                2,
                PrimaryProjection::Active {
                    binding: Box::new((*b2).clone()),
                },
            )));
            drop(handle);
            assert_eq!(
                db.direct_free_count(),
                0,
                "post-change direct return must not recycle"
            );
        }

        // 2. Borrow 3 lazy SFA senders: park 2 (equal to sender_pool_min=2!) and
        //    hold the 3rd checked out; also hold a direct sender matching b2.
        let sfa_1 = db.borrow_sender().expect("borrow sfa 1");
        let sfa_2 = db.borrow_sender().expect("borrow sfa 2");
        let sfa_checked_out = db.borrow_sender().expect("borrow sfa 3");
        drop(sfa_1);
        drop(sfa_2);
        assert_eq!(db.free_count(), 2);

        let (direct_b2, _srv2) = make_parked_discovery_direct_sender(
            std::sync::Arc::clone(&b2),
            "primary-ret2.internal",
            "9021",
        );
        super::lock_state(&db.inner.direct_state).in_use = 1;
        let direct_checked_out = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
            &db,
            super::PooledSender {
                sender: direct_b2,
                slot_index: None,
            },
        ));

        // Latch Raft fork on hub.
        let fork_err = crate::Error::new(
            crate::ErrorCode::ProtocolError,
            "simulated coordinator Raft history fork",
        )
        .with_raft_history_fork();
        client.push(WatchNotification::RaftFork(fork_err));

        // `reap_idle()` must evict BOTH parked SFA senders immediately (ignoring
        // sender_pool_min=2, idle_timeout_ms=60000, and close_flush_timeout=15000).
        let t_reap = std::time::Instant::now();
        let reaped = db.reap_idle();
        assert_eq!(
            reaped, 2,
            "reap_idle must evict both parked SFA senders on fork"
        );
        assert_eq!(db.free_count(), 0);
        assert!(
            t_reap.elapsed() < std::time::Duration::from_millis(1_500),
            "fork reap_idle must abort promptly instead of stalling 2*15s: {:?}",
            t_reap.elapsed()
        );

        // Post-fork `return_sfa_to_pool` must drop (not recycle) promptly.
        let t_ret_sfa = std::time::Instant::now();
        drop(sfa_checked_out);
        assert_eq!(db.free_count(), 0);
        assert!(
            t_ret_sfa.elapsed() < std::time::Duration::from_millis(1_500),
            "post-fork return_sfa_to_pool must abort promptly: {:?}",
            t_ret_sfa.elapsed()
        );

        // Post-fork `return_direct_to_pool_inner` must drop (not recycle) and emit Disconnected.
        drop(direct_checked_out);
        assert_eq!(db.direct_free_count(), 0);

        // Wait for async EventDispatcher delivery before db.close() discards any unread backlog.
        assert!(
            wait_for_recorded_events(&seen, std::time::Duration::from_secs(3), |evs| {
                count_disconnected_events(evs, "primary-ret1.internal", "9020") >= 1
                    && count_disconnected_events(evs, "primary-ret2.internal", "9021") >= 1
            }),
            "expected Disconnected events for primary-ret1.internal:9020 and \
             primary-ret2.internal:9021 before close, got {:?}",
            seen.0.lock().unwrap()
        );
        db.close();

        // When `inner.shutdown` is set, `reap_idle_senders` skips reaping immediately
        // so `QuestDb::drop` hands remaining idle senders to `drain_sfa_senders_bounded`.
        {
            let shutdown_client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
                reason: ReasonCode::BootPending,
                quorum_unavailable: false,
                detail: "no active primary".to_owned(),
            });
            let shutdown_events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let shutdown_db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&shutdown_client),
                shutdown_events,
                "sender_pool_min=0;sender_pool_max=2;lazy_connect=true;pool_reap=manual;\
                 idle_timeout_ms=0;close_flush_timeout_millis=0;",
            );
            let s1 = shutdown_db.borrow_sender().expect("borrow s1");
            drop(s1);
            assert_eq!(shutdown_db.free_count(), 1);
            shutdown_db
                .inner
                .shutdown
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                super::reap_idle_senders(&shutdown_db.inner),
                0,
                "reap_idle_senders must skip reaping once inner.shutdown is set"
            );
            assert_eq!(shutdown_db.free_count(), 1);
            shutdown_db.close();
        }

        let events = seen.0.lock().unwrap();
        assert_eq!(
            count_disconnected_events(&events, "primary-ret1.internal", "9020"),
            1
        );
        assert_eq!(
            count_disconnected_events(&events, "primary-ret2.internal", "9021"),
            1
        );
    }

    #[test]
    fn direct_sender_drop_aborts_in_flight_on_raft_fork_without_commit_or_stall() {
        use crate::discovery::WatchNotification;
        use crate::discovery::types::{DiscoveryOutcome, PrimaryProjection, ReasonCode};
        use std::io::Read as _;

        let b1 = make_test_binding(
            "88888888-8888-4888-8888-888888888881",
            1,
            "primary-fork-direct.internal",
            9030,
        );
        let client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "no active primary".to_owned(),
        });
        let (events, seen) = make_recording_connection_events();
        let events_ref = std::sync::Arc::clone(&events);
        let db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&client),
            events,
            "sender_pool_min=0;sender_pool_max=2;lazy_connect=true;pool_reap=manual;\
             close_flush_timeout_millis=15000;",
        );
        client.push(WatchNotification::Snapshot(make_test_snapshot(
            1,
            PrimaryProjection::Active {
                binding: Box::new((*b1).clone()),
            },
        )));

        // Subcase A: `DirectSenderHandle::drop` with un-sync'd in-flight frame.
        let (mut core_a, mut srv_a) = make_parked_discovery_direct_sender(
            std::sync::Arc::clone(&b1),
            "primary-fork-direct.internal",
            "9030",
        );
        srv_a
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        {
            let mut chunk = crate::ingress::column_sender::Chunk::new("t_fork_a");
            chunk.column_i64("v", &[1], None).unwrap();
            chunk.at_now().unwrap();
            core_a.flush(&mut chunk).expect("pre-fork flush a");
            assert_eq!(core_a.in_flight(), 1);
        }
        fn read_exact_client_ws_frame<R: std::io::Read>(
            stream: &mut R,
        ) -> std::io::Result<(u8, Vec<u8>)> {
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
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            Ok((opcode, payload))
        }

        // Drain the complete pre-fork WS frame from the server socket so any post-fork write is detectable.
        let (pre_op_a, pre_payload_a) =
            read_exact_client_ws_frame(&mut srv_a).expect("read exact pre-fork frame a");
        assert_eq!(pre_op_a, 0x02);
        assert!(!pre_payload_a.is_empty());
        super::lock_state(&db.inner.direct_state).in_use += 1;
        let handle_a = super::BorrowedDirectColumnSender(super::DirectSenderHandle::new(
            &db,
            super::PooledSender {
                sender: core_a,
                slot_index: None,
            },
        ));

        // Subcase B: `OwnedDirectColumnSender::drop` (FFI pooled backing) with un-sync'd in-flight frame.
        #[cfg(feature = "ffi-support")]
        let (handle_b, mut srv_b) = {
            let (mut core_b, mut srv_b) = make_parked_discovery_direct_sender(
                std::sync::Arc::clone(&b1),
                "primary-fork-direct.internal",
                "9030",
            );
            srv_b
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut chunk = crate::ingress::column_sender::Chunk::new("t_fork_b");
            chunk.column_i64("v", &[2], None).unwrap();
            chunk.at_now().unwrap();
            core_b.flush(&mut chunk).expect("pre-fork flush b");
            assert_eq!(core_b.in_flight(), 1);
            let (pre_op_b, pre_payload_b) =
                read_exact_client_ws_frame(&mut srv_b).expect("read exact pre-fork frame b");
            assert_eq!(pre_op_b, 0x02);
            assert!(!pre_payload_b.is_empty());
            super::lock_state(&db.inner.direct_state).in_use += 1;
            let handle_b = super::OwnedDirectColumnSender::new(
                std::sync::Arc::clone(&db.inner),
                super::PooledSender {
                    sender: core_b,
                    slot_index: None,
                },
            );
            (handle_b, srv_b)
        };

        // Latch Raft fork on hub.
        let fork_err = crate::Error::new(
            crate::ErrorCode::ProtocolError,
            "simulated coordinator Raft history fork",
        )
        .with_raft_history_fork();
        client.push(WatchNotification::RaftFork(fork_err));

        // Drop `DirectSenderHandle`: must abort immediately without committing or stalling.
        let t_a = std::time::Instant::now();
        drop(handle_a);
        assert!(
            t_a.elapsed() < std::time::Duration::from_secs(1),
            "DirectSenderHandle::drop must abort promptly on Raft fork instead of stalling: {:?}",
            t_a.elapsed()
        );
        let mut post_a = Vec::new();
        srv_a
            .read_to_end(&mut post_a)
            .expect("peer socket must reach EOF promptly on forked drop");
        assert!(
            post_a.is_empty() || (post_a.len() == 8 && post_a[0] == 0x88),
            "DirectSenderHandle::drop must send zero QWP binary/commit frames post-fork \
             (at most the 8-byte WS Close control frame 0x88), got {} bytes: {:02x?}",
            post_a.len(),
            post_a
        );

        #[cfg(feature = "ffi-support")]
        {
            let t_b = std::time::Instant::now();
            drop(handle_b);
            assert!(
                t_b.elapsed() < std::time::Duration::from_secs(1),
                "OwnedDirectColumnSender::drop must abort promptly on Raft fork instead of stalling: {:?}",
                t_b.elapsed()
            );
            let mut post_b = Vec::new();
            srv_b
                .read_to_end(&mut post_b)
                .expect("peer socket must reach EOF promptly on forked owned drop");
            assert!(
                post_b.is_empty() || (post_b.len() == 8 && post_b[0] == 0x88),
                "OwnedDirectColumnSender::drop must send zero QWP binary/commit frames post-fork \
                 (at most the 8-byte WS Close control frame 0x88), got {} bytes: {:02x?}",
                post_b.len(),
                post_b
            );
        }

        assert_eq!(db.direct_free_count(), 0);
        assert_eq!(super::lock_state(&db.inner.direct_state).in_use, 0);

        #[cfg(feature = "ffi-support")]
        let expected_disc = 2;
        #[cfg(not(feature = "ffi-support"))]
        let expected_disc = 1;

        // Wait for async EventDispatcher delivery before db.close() discards any unread backlog.
        assert!(
            wait_for_recorded_events(&seen, std::time::Duration::from_secs(3), |evs| {
                count_disconnected_events(evs, "primary-fork-direct.internal", "9030")
                    >= expected_disc
            }),
            "expected {expected_disc} Disconnected event(s) before close, got {:?}",
            seen.0.lock().unwrap()
        );
        assert_eq!(
            events_ref.dropped(),
            0,
            "no connection events should be dropped before close"
        );
        db.close();

        let disc_count = count_disconnected_events(
            &seen.0.lock().unwrap(),
            "primary-fork-direct.internal",
            "9030",
        );
        assert_eq!(
            disc_count, expected_disc,
            "each forked direct sender drop must emit Disconnected once"
        );
    }

    #[test]
    fn reap_idle_senders_non_fork_batched_concurrent_drain_and_shutdown_handoff() {
        use crate::discovery::types::{DiscoveryOutcome, ReasonCode};

        let temp = TempDir::new().unwrap();
        let client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
            reason: ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "waiting for election".to_owned(),
        });
        client.set_block_lookup_until_abort(true);
        let events =
            std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
        let db = make_test_discovery_db_with_conf(
            std::sync::Arc::clone(&client),
            events,
            &format!(
                "sf_dir={};drain_orphans=on;sender_pool_min=2;sender_pool_max=4;\
                 lazy_connect=true;pool_reap=manual;idle_timeout_ms=10;\
                 connect_timeout=10000;close_flush_timeout_millis=1000;",
                temp.path().display()
            ),
        );

        // Slot 0: undelivered foreground frame (`sfa_fully_delivered == false`) ->
        // must be skipped via `else { i += 1; }` in `take_reapable_column_senders`.
        let mut s_undelivered = db.borrow_sender().expect("borrow undelivered sender");
        let mut buf = db.new_buffer();
        buf.table("non_fork_reap_skip")
            .unwrap()
            .column_i64("v", 1)
            .unwrap()
            .at_now()
            .unwrap();
        s_undelivered
            .flush_buffer(&mut buf)
            .expect("queue undelivered frame");
        assert!(
            client.wait_for_lookup_calls(1, std::time::Duration::from_secs(3)),
            "undelivered foreground runner must park in lookup_fresh"
        );

        // Slot 1: empty foreground (`sfa_fully_delivered == true`) owning stalled orphan-batch-1.
        let orphan_dir_1 = seed_real_sfa_slot(temp.path(), "orphan-batch-1");
        let s_reap_1 = db.borrow_sender().expect("borrow reapable sender 1");
        assert!(
            client.wait_for_lookup_calls(3, std::time::Duration::from_secs(3)),
            "sender 1 foreground runner and orphan-batch-1 drainer must park in lookup_fresh, got {}",
            client.lookup_calls()
        );

        // Slot 2: empty foreground (`sfa_fully_delivered == true`) owning stalled orphan-batch-2.
        // orphan-batch-1 is already locked by s_reap_1's drainer, so s_reap_2 locks orphan-batch-2.
        let orphan_dir_2 = seed_real_sfa_slot(temp.path(), "orphan-batch-2");
        let s_reap_2 = db.borrow_sender().expect("borrow reapable sender 2");
        assert!(
            client.wait_for_lookup_calls(5, std::time::Duration::from_secs(3)),
            "sender 2 foreground runner and orphan-batch-2 drainer must park in lookup_fresh, got {}",
            client.lookup_calls()
        );

        // Slot 3: empty foreground (`sfa_fully_delivered == true`) -> must be
        // preserved by `state.total() <= inner.sender_pool_min` (`min == 2`).
        let s_floor = db.borrow_sender().expect("borrow floor sender");
        assert!(
            client.wait_for_lookup_calls(6, std::time::Duration::from_secs(3)),
            "floor sender foreground runner must park in lookup_fresh, got {}",
            client.lookup_calls()
        );

        // Return in order so free list is [s_undelivered, s_reap_1, s_reap_2, s_floor].
        drop(s_undelivered);
        drop(s_reap_1);
        drop(s_reap_2);
        drop(s_floor);
        assert_eq!(db.free_count(), 4);

        // Expire all four idle timestamps deterministically.
        if let Some(expired_at) =
            std::time::Instant::now().checked_sub(std::time::Duration::from_millis(100))
        {
            let mut state = super::lock_state(&db.inner.state);
            for entry in &mut state.free {
                entry.last_idle_at = Some(expired_at);
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        // Batched non-fork reap must skip s_undelivered, reap s_reap_1 and s_reap_2
        // under one shared 1000 ms deadline (not serial ~2000 ms), and preserve s_floor.
        let t0 = std::time::Instant::now();
        let reaped = db.reap_idle();
        let elapsed = t0.elapsed();
        assert_eq!(
            reaped, 2,
            "reap_idle must skip undelivered slot 0, reap 2 expired above-min slots, and stop at sender_pool_min=2"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(800),
            "non-fork reap_idle must honor close_flush_timeout=1000 ms rather than aborting immediately: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1_900),
            "non-fork reap_idle must drain both orphan drainers under one shared 1000 ms deadline (serial would take >= 2000 ms): {elapsed:?}"
        );
        assert_eq!(db.free_count(), 2);
        assert_eq!(
            super::lock_state(&db.inner.state).closing,
            0,
            "closing count must return to 0 after batched reap drops senders and releases slots"
        );
        assert!(
            client.lookup_aborted() >= 4,
            "batched reap must abort both foreground runners and both orphan drainers, got {}",
            client.lookup_aborted()
        );
        for slot_dir in [&orphan_dir_1, &orphan_dir_2] {
            let has_sfa = fs::read_dir(slot_dir)
                .unwrap()
                .flatten()
                .any(|e| e.path().extension().is_some_and(|ext| ext == "sfa"));
            assert!(
                has_sfa,
                "unconfirmed .sfa segments must remain preserved in {}",
                slot_dir.display()
            );
            assert!(!slot_dir.join(".last_error").exists());
            assert!(!slot_dir.join(".failed").exists());
        }

        // Verify `inner.shutdown` early-exit handoff on a non-fork pool with
        // >= 2 idle-expired above-min senders: reaper skips and `close()` drains.
        {
            let shutdown_client = FakeHubDiscoveryClient::new(DiscoveryOutcome::Unavailable {
                reason: ReasonCode::BootPending,
                quorum_unavailable: false,
                detail: "no active primary".to_owned(),
            });
            let shutdown_events =
                std::sync::Arc::new(crate::ingress::conn_events::ConnectionEventSource::disabled());
            let shutdown_db = make_test_discovery_db_with_conf(
                std::sync::Arc::clone(&shutdown_client),
                shutdown_events,
                "sender_pool_min=0;sender_pool_max=2;lazy_connect=true;pool_reap=manual;\
                 idle_timeout_ms=10;close_flush_timeout_millis=0;",
            );
            let a = shutdown_db.borrow_sender().expect("borrow shutdown a");
            let b = shutdown_db.borrow_sender().expect("borrow shutdown b");
            drop(a);
            drop(b);
            if let Some(expired_at) =
                std::time::Instant::now().checked_sub(std::time::Duration::from_millis(100))
            {
                let mut state = super::lock_state(&shutdown_db.inner.state);
                for entry in &mut state.free {
                    entry.last_idle_at = Some(expired_at);
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            shutdown_db
                .inner
                .shutdown
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                super::reap_idle_senders(&shutdown_db.inner),
                0,
                "reap_idle_senders must exit early once inner.shutdown is set"
            );
            assert_eq!(
                shutdown_db.free_count(),
                2,
                "both idle senders must remain for QuestDb::close handoff"
            );
            shutdown_db.close();
        }

        db.close();
    }

    #[cfg(feature = "_egress")]
    #[test]
    fn zeroizing_reader_config_retains_config_for_drop_zeroization_on_attach_error() {
        struct DummyProvider;
        impl crate::token_provider::BearerTokenProvider for DummyProvider {
            fn token(&self) -> crate::Result<String> {
                Ok("fresh-tok".to_string())
            }
        }

        let ca = test_ca_path();
        let port = unused_loopback_port();
        let conf = format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};discovery_tls_roots={};\
             tls_roots_password=TOPSECRET;auth=Bearer STATIC_TOK;sender_pool_min=0;",
            ca.display(),
            ca.display()
        );
        let mut zcfg = super::ZeroizingReaderConfig::new(
            crate::egress::ReaderConfig::from_conf(&conf).expect("parse reader config"),
        );
        let provider = crate::token_provider::TokenProvider::new(DummyProvider);
        let err = zcfg.try_attach_token_provider(provider).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::ConfigError);
        assert!(
            err.msg()
                .contains(crate::token_provider::PROVIDER_CONFLICTS_WITH_STATIC_AUTH),
            "{}",
            err.msg()
        );
        // The underlying ReaderConfig remained owned in place so Drop runs `zeroize_secrets()`.
        assert_eq!(zcfg.get().tls_roots_password.as_deref(), Some("TOPSECRET"));
        drop(zcfg);
    }

    #[cfg(feature = "_egress")]
    #[test]
    fn discovery_pool_validates_query_side_config_eagerly() {
        let ca = test_ca_path();
        let port = unused_loopback_port();
        for bad in [
            "compression=none",
            "max_version=2",
            "connect_timeout=0",
            "zone_policy=strict",
        ] {
            let conf = format!(
                "wss::discovery=127.0.0.1:{port};tls_roots={};sender_pool_min=0;lazy_connect=true;{bad};",
                ca.display()
            );
            let err = crate::QuestDb::connect(&conf).unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::ConfigError, "{bad}");
        }
    }

    #[cfg(feature = "ffi-support")]
    #[test]
    fn owned_direct_column_sender_enforces_discovery_guards_and_connects_managed() {
        let ca = test_ca_path();
        let port = unused_loopback_port();

        // Invalid discovery write settings fail closed with ConfigError before dialing.
        for bad in [
            "request_durable_ack=off",
            "request_durable_ack=local",
            "request_durable_ack=local,replicated",
            "qwp_ws_progress=manual",
            "durable_ack_keepalive_interval_millis=0",
        ] {
            let conf = format!(
                "wss::discovery=127.0.0.1:{port};tls_roots={};{bad};",
                ca.display()
            );
            let err = match super::OwnedDirectColumnSender::from_conf(&conf) {
                Ok(_) => panic!("invalid discovery direct sender config '{bad}' must fail"),
                Err(e) => e,
            };
            assert_eq!(err.code(), crate::ErrorCode::ConfigError, "{bad}");
        }

        // Valid discovery config bypasses static health tracking and attempts a
        // managed coordinator lookup (failing with DiscoveryUnavailable on the
        // closed loopback port rather than Feature 001's ConfigError guard).
        let conf = format!(
            "wss::discovery=127.0.0.1:{port};tls_roots={};connect_timeout=200;",
            ca.display()
        );
        let err = match super::OwnedDirectColumnSender::from_conf(&conf) {
            Ok(_) => panic!("unreachable discovery coordinator must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);

        let builder = crate::ingress::SenderBuilder::from_conf(&conf).expect("builder");
        let err = match super::OwnedDirectColumnSender::from_builder(&builder) {
            Ok(_) => panic!("unreachable discovery coordinator must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code(), crate::ErrorCode::DiscoveryUnavailable);
    }

    #[cfg(all(feature = "_egress", feature = "ffi-support"))]
    #[test]
    fn release_leaked_slot_wakes_blocked_reader_borrower() {
        let ca = test_ca_path();
        let port = unused_loopback_port();
        let db = std::sync::Arc::new(
            crate::QuestDb::connect(&format!(
                "wss::discovery=127.0.0.1:{port};tls_roots={};sender_pool_min=0;\
                 query_pool_max=1;acquire_timeout_ms=5000;lazy_connect=true;pool_reap=manual;",
                ca.display()
            ))
            .expect("discovery pool"),
        );
        let handle = db.reader_pool_handle();

        // Simulate 1 borrowed reader holding the sole slot at cap.
        {
            let mut st = super::lock_reader_state(&db.inner.reader_state);
            st.in_use = 1;
        }

        let db_waiter = std::sync::Arc::clone(&db);
        let waiter = std::thread::spawn(move || {
            // Will park on reader_cv until release_leaked_slot() notifies,
            // then observe shutdown (InvalidApiCall) in well under 5 s.
            let t0 = std::time::Instant::now();
            let err = db_waiter.borrow_reader().unwrap_err();
            (err.code(), t0.elapsed())
        });

        // Wait deterministically until the borrower is parked on `reader_cv.wait_timeout`.
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut st = super::lock_reader_state(&db.inner.reader_state);
            while st.parked_waiters == 0 {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(
                    !rem.is_zero(),
                    "borrower did not park on reader_cv within 3 s"
                );
                let (next, _) = db
                    .inner
                    .reader_waiter_cv
                    .wait_timeout(st, rem)
                    .unwrap_or_else(|p| p.into_inner());
                st = next;
            }
        }
        // Mark shutdown before releasing so waiter exits deterministically without dialing.
        db.inner
            .shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        handle.release_leaked_slot();

        let (code, elapsed) = waiter.join().unwrap();
        assert_eq!(code, crate::ErrorCode::InvalidApiCall);
        assert!(
            elapsed < std::time::Duration::from_millis(2_000),
            "release_leaked_slot did not wake blocked borrower promptly: {elapsed:?}"
        );
    }

    #[cfg(feature = "ffi-support")]
    #[test]
    fn reconnect_pick_preserves_prior_managed_handshake_refused_on_trailing_expiry() {
        use crate::error::ManagedHandshakeRefusal;

        let client = FakeHubDiscoveryClient::new(crate::discovery::DiscoveryOutcome::Unavailable {
            reason: crate::discovery::ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "unused".to_owned(),
        });
        let (events, _) = make_recording_connection_events();
        let db = make_test_discovery_db_with_conf(
            client,
            events,
            "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;\
             reconnect_initial_backoff_millis=5;reconnect_max_backoff_millis=10;",
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(800);
        let mut calls = 0usize;
        let err: crate::Error =
            match super::reconnect_pick::<()>(&db.inner, deadline, |_inner, outer_budget| {
                calls += 1;
                if calls == 1 {
                    Err(crate::Error::new(
                        crate::ErrorCode::ManagedHandshakeRefused,
                        "authority unavailable",
                    )
                    .with_managed_handshake_refusal(
                        ManagedHandshakeRefusal::new(
                            true,
                            Some(503),
                            Some("authority_unavailable".to_owned()),
                            None,
                        ),
                    ))
                } else {
                    if let Some(budget) = outer_budget {
                        std::thread::sleep(budget + std::time::Duration::from_millis(5));
                    }
                    Err(crate::Error::new(
                        crate::ErrorCode::DiscoveryUnavailable,
                        "trailing round expired",
                    ))
                }
            }) {
                Ok(_) => panic!("expected reconnect_pick to fail at deadline"),
                Err(e) => e,
            };
        assert_eq!(calls, 2);
        assert_eq!(err.code(), crate::ErrorCode::ManagedHandshakeRefused);
        assert_eq!(
            err.managed_handshake_refusal().and_then(|r| r.error_code()),
            Some("authority_unavailable")
        );
        db.close();
    }

    #[test]
    fn lazy_sender_slot_release_does_not_corrupt_counters_when_slot_index_is_none() {
        // Guard against `bool::then_some(SenderSlotRelease { .. })` eagerly
        // constructing and immediately dropping a release guard when
        // `slot_index` is `None`. Exercises the real `retire_stale_entry` path
        // with a dummy `PoolableSender` so a regression back to `then_some`
        // fails directly.
        struct DummyPoolable;
        impl super::PoolableSender for DummyPoolable {
            fn stale_reason(&self, _inner: &super::DbInner) -> Option<super::StaleReason> {
                Some(super::StaleReason::HubPrimaryInvalidated)
            }
            fn fork_retire_reason() -> super::StaleReason {
                super::StaleReason::HubRaftFork
            }
            fn drain_for_retire(&mut self, _inner: &super::DbInner, _reason: super::StaleReason) {}
        }

        let client = FakeHubDiscoveryClient::new(crate::discovery::DiscoveryOutcome::Unavailable {
            reason: crate::discovery::ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "unused".to_owned(),
        });
        let (events, _) = make_recording_connection_events();
        let db = make_test_discovery_db_with_conf(
            client,
            events,
            "sender_pool_min=0;sender_pool_max=2;pool_reap=manual;",
        );
        {
            let mut st = super::lock_state(&db.inner.state);
            st.in_use = 2;
            st.closing = 1;
        }
        super::retire_stale_entry(
            &db.inner,
            super::PoolEntry {
                sender: DummyPoolable,
                slot_index: None,
                last_idle_at: None,
            },
            super::StaleReason::HubPrimaryInvalidated,
        );
        {
            let st = super::lock_state(&db.inner.state);
            assert_eq!(
                st.in_use, 2,
                "retire_stale_entry with slot_index=None must not decrement in_use"
            );
            assert_eq!(
                st.closing, 1,
                "retire_stale_entry with slot_index=None must not decrement closing"
            );
        }
        // Reset synthetic counters before close.
        {
            let mut st = super::lock_state(&db.inner.state);
            st.in_use = 0;
            st.closing = 0;
        }
        db.close();
    }

    #[test]
    fn discarding_in_memory_sender_notifies_waiting_borrower_at_capacity() {
        let client = FakeHubDiscoveryClient::new(crate::discovery::DiscoveryOutcome::Unavailable {
            reason: crate::discovery::ReasonCode::BootPending,
            quorum_unavailable: false,
            detail: "unused".to_owned(),
        });
        let (events, _) = make_recording_connection_events();
        let db = make_test_discovery_db_with_conf(
            client,
            events,
            "sender_pool_min=0;sender_pool_max=1;lazy_connect=true;\
             pool_reap=manual;acquire_timeout_ms=10000;close_flush_timeout_millis=0;",
        );

        let mut s1 = db.borrow_sender().expect("borrow first in-memory sender");
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let s2 = db.borrow_sender().expect(
                    "waiting borrower must wake when discarded in-memory sender releases capacity",
                );
                drop(s2);
            });

            // Wait deterministically until the second borrower is parked inside
            // `inner.cv.wait_timeout` (lock released atomically by wait_timeout).
            let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let waiting = super::lock_state(&db.inner.state).waiting_acquire;
                if waiting == 1 {
                    break;
                }
                assert!(
                    std::time::Instant::now() < wait_deadline,
                    "waiter thread did not enter acquire condvar wait"
                );
                std::thread::yield_now();
            }

            // Discard the in-memory sender (slot_index == None): must decrement
            // `in_use` and wake the waiting borrower immediately instead of letting
            // it stall for acquire_timeout_ms=10000.
            let t0 = std::time::Instant::now();
            s1.drop_on_return();
            drop(s1);
            waiter.join().expect("waiter thread panicked");
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(5),
                "waiting borrower stalled instead of waking on discarded in-memory sender: {:?}",
                t0.elapsed()
            );
        });
        db.close();
    }
}
