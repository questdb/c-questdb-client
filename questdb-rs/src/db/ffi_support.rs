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

//! FFI escape-hatch surface — **hidden, feature-gated, not semver-stable**.
//!
//! The `questdb-rs-ffi` C-ABI crate builds the C / C++ / Python clients on top
//! of [`QuestDb`]. C and Python cannot express Rust lifetimes, so the C ABI
//! cannot hand out the lifetime-bound `BorrowedSender` / `BorrowedReader`
//! handles that the normal Rust API
//! uses. Instead it hands out *owned* (lifetime-free) handles that carry their
//! own pool reference internally, so a C caller can free its `questdb_db*`
//! before dropping outstanding `qwp_sender*` / `qwp_reader*`
//! handles. After the pool is closed those handles still return / drop safely;
//! new operations on them fail cleanly with `InvalidApiCall`.
//!
//! Those owned handles and the entry points that mint them live here, behind
//! the `ffi-support` feature, so they never appear on the public [`QuestDb`]
//! surface that ordinary Rust users see. **Rust users want the lifetime-bound
//! API** — [`QuestDb::borrow_sender`] and (with egress)
//! `QuestDb::borrow_reader` — which catch use-after-close
//! at compile time.
//!
//! Everything re-exported or defined here is `#[doc(hidden)]` via the module
//! gate and exempt from semver. Do not depend on it from regular Rust code.

use std::time::Duration;

use super::QuestDb;
use crate::Result;

pub use super::{OwnedDirectColumnSender, OwnedSender};

#[cfg(feature = "_egress")]
pub use super::{OwnedReader, ReaderPoolHandle};

/// Append portable LE decimal128 bytes without imposing i128 alignment or a
/// compiler-specific C integer type. The slice remains borrowed by the chunk.
/// Unlike [`crate::ingress::Buffer::column_dec128`] with
/// [`crate::ingress::DecimalView::Scaled`], which accepts big-endian mantissas,
/// this function requires little-endian bytes.
pub fn chunk_column_decimal128<'a, 'c>(
    chunk: &'c mut crate::ingress::column_sender::Chunk<'a>,
    name: &str,
    data: &'a [[u8; 16]],
    scale: u8,
    validity: Option<&crate::ingress::column_sender::Validity<'a>>,
) -> Result<&'c mut crate::ingress::column_sender::Chunk<'a>> {
    // SAFETY: each row is exactly 16 little-endian mantissa bytes, with no
    // padding or alignment requirement beyond u8, borrowed for the chunk's lifetime.
    unsafe {
        chunk.push_numpy_deferred(
            name,
            crate::ingress::column_sender::NumpyDtype::Decimal128 { scale },
            data.as_ptr().cast(),
            data.len(),
            validity,
        )
    }
}

/// Borrow the store-and-forward QWP sender as an owned, lifetime-free handle.
///
/// FFI counterpart to [`QuestDb::borrow_sender`]; backs the C ABI's
/// `questdb_db_borrow_sender`.
pub fn borrow_sender_owned(db: &QuestDb) -> Result<OwnedSender> {
    db.borrow_sender_owned()
}

/// Like [`borrow_sender_owned`] but retries the connect within `budget`
/// using the pool reconnect backoff (the cluster may be electing a
/// primary). Backs the C ABI's `questdb_db_borrow_sender_with_retry`.
pub fn borrow_sender_owned_with_retry(db: &QuestDb, budget: Duration) -> Result<OwnedSender> {
    db.borrow_sender_owned_with_retry(budget)
}

/// Borrow a **direct** (non-store-and-forward) column-major sender as an
/// owned, lifetime-free handle. FFI counterpart to
/// [`QuestDb::borrow_direct_column_sender`]; backs the C ABI's
/// `questdb_db_borrow_direct_sender`.
pub fn borrow_direct_column_sender_owned(db: &QuestDb) -> Result<OwnedDirectColumnSender> {
    db.borrow_direct_column_sender_owned()
}

/// Like [`borrow_direct_column_sender_owned`] but retries the connect within
/// `budget` using the reconnect backoff. Backs the C ABI's
/// `questdb_db_borrow_direct_sender_with_retry`.
pub fn borrow_direct_column_sender_owned_with_retry(
    db: &QuestDb,
    budget: Duration,
) -> Result<OwnedDirectColumnSender> {
    db.borrow_direct_column_sender_owned_with_retry(budget)
}

/// Build a **direct** (non-store-and-forward) column-major sender from a
/// QWP/WebSocket config string, owning its own connection with no pool.
/// Backs the C ABI's `qwp_direct_sender_from_conf`.
pub fn direct_column_sender_from_conf(conf: &str) -> Result<OwnedDirectColumnSender> {
    OwnedDirectColumnSender::from_conf(conf)
}

/// Build a **direct** column-major sender from an already-configured
/// [`SenderBuilder`], owning its own connection with no pool — the builder's
/// full auth/TLS config (including options set programmatically rather than
/// via a config string) is honoured. Backs the C ABI's
/// `qwp_direct_sender_from_opts`.
pub fn direct_column_sender_from_opts(
    builder: &crate::ingress::SenderBuilder,
) -> Result<OwnedDirectColumnSender> {
    OwnedDirectColumnSender::from_builder(builder)
}

/// The pool's failover budget (`reconnect_max_duration`, default 300s).
/// Exposed so the C ABI can let callers bound an overall failover deadline.
pub fn reconnect_max_duration(db: &QuestDb) -> Duration {
    db.reconnect_max_duration()
}

/// Borrow a query [`Reader`](crate::egress::Reader) as an owned, lifetime-free
/// handle. FFI counterpart to `QuestDb::borrow_reader`; backs the C ABI's
/// `questdb_db_borrow_reader`.
#[cfg(feature = "_egress")]
pub fn borrow_reader_owned(db: &QuestDb) -> crate::error::Result<OwnedReader> {
    db.borrow_reader_owned()
}

/// An opaque pool reference the FFI's reader wrapper holds to return readers
/// without exposing the pool internals. Cheap to clone.
#[cfg(feature = "_egress")]
pub fn reader_pool_handle(db: &QuestDb) -> ReaderPoolHandle {
    db.reader_pool_handle()
}

/// Snapshot the number of idle (free) readers in the pool. Diagnostics only.
#[cfg(feature = "_egress")]
pub fn reader_free_count(db: &QuestDb) -> usize {
    db.reader_free_count()
}

/// Snapshot the number of currently-borrowed readers. Diagnostics only.
#[cfg(feature = "_egress")]
pub fn reader_in_use_count(db: &QuestDb) -> usize {
    db.reader_in_use_count()
}

/// Opaque abort handle for stopping a standalone discovery reader's lazily
/// attached coordinator watch from FFI close paths without aliasing an active
/// cursor's `&mut Reader`.
#[cfg(feature = "_egress")]
#[doc(hidden)]
#[derive(Clone)]
pub struct ReaderWatchStop(Option<crate::discovery::LookupAbortHandle>);

#[cfg(feature = "_egress")]
impl std::fmt::Debug for ReaderWatchStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderWatchStop")
            .field("armed", &self.0.is_some())
            .finish()
    }
}

#[cfg(feature = "_egress")]
impl ReaderWatchStop {
    /// Inert handle used for pooled readers and static standalone readers.
    pub fn noop() -> Self {
        Self(None)
    }

    /// Aborts any running or future lazy watch on the associated standalone
    /// discovery reader. No-op on [`Self::noop`].
    pub fn abort(&self) {
        if let Some(handle) = self.0.as_ref() {
            handle.abort();
        }
    }
}

/// Extract a [`ReaderWatchStop`] for a standalone [`Reader`](crate::egress::Reader).
///
/// Returns [`ReaderWatchStop::noop()`] for static and pooled readers, and a
/// clone of the pre-allocated root watch stop handle for standalone discovery
/// readers even before any lazy watch has spawned.
#[cfg(feature = "_egress")]
#[doc(hidden)]
pub fn standalone_reader_watch_stop(reader: &crate::egress::Reader) -> ReaderWatchStop {
    ReaderWatchStop(reader.standalone_watch_stop())
}

/// Emit an ASCII-only `log::warn!` diagnostic when FFI closes a reader while a
/// query or cursor is still active, avoiding raw `stderr` writes.
#[cfg(feature = "_egress")]
#[doc(hidden)]
pub fn warn_reader_closed_with_active_cursor(bytes_in_flight: u64) {
    log::warn!(
        "questdb: discovery: qwp_reader_close called with an active query or cursor; \
         reader leaked (~{bytes_in_flight} bytes in flight) to avoid use-after-free, \
         any standalone watch aborted and any pool slot released; close the cursor or free \
         the query before closing the reader"
    );
}

#[cfg(feature = "_egress")]
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ReaderWatchStop>();
};
