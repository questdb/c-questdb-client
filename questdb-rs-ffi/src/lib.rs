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

#![allow(non_camel_case_types, clippy::missing_safety_doc)]
// The C-ABI surface documents parameters with doxygen `@param[in]` /
// `@param[out]` annotations, which `cbindgen` (`documentation_style = "doxy"`)
// propagates verbatim into the generated C/C++ headers. rustdoc misreads the
// `[in]` / `[out]` as intra-doc links and warns, but this crate is a
// `publish = false` cdylib whose rustdoc is never built or shipped — and
// escaping the brackets would corrupt the doxygen in the real C/C++ headers.
// Suppress the false positive rather than break the headers.
#![allow(rustdoc::broken_intra_doc_links)]

// ----------------------------------------------------------------------------
// Panic policy
//
// This crate sets `panic = "abort"` in both `[profile.release]` and
// `[profile.dev]` (see `questdb-rs-ffi/Cargo.toml`). Any Rust panic that
// reaches the panic handler — debug assertion, arithmetic overflow, slice
// indexing, allocator overflow, `unwrap()` on `None`, etc. — terminates the
// host process immediately. The unwinder is not linked in, so there is no
// FFI panic boundary: `catch_unwind` would be a no-op even if it were
// installed, and a panic cannot be converted into `false` + `err_out`.
//
// As a result, each `extern "C"` entry point validates the structural values
// its ABI exposes before known panic-capable operations. This is not a promise
// to recover from invalid producer-owned memory: dangling pointers, undersized
// allocations, unterminated C strings and concurrent mutation remain caller
// violations. See `line_sender_buffer_reserve` for the ordinary counted-buffer
// pattern and the Arrow preflight below for the guarded Arrow import boundary.
//
// The `[profile.test]` and `[profile.bench]` profiles are forced to
// `panic = "unwind"` by cargo (the test harness needs to catch panics
// to report them), so any test that panics will *not* abort. Do not let
// this mislead you: in production builds the abort is the contract.
// ----------------------------------------------------------------------------

use libc::{c_char, c_void, size_t};
use questdb::ingress::DecimalView;
use std::ascii;
use std::boxed::Box;
use std::convert::{From, Into};
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::str;

use questdb::{
    Error, ErrorCode, ingress,
    ingress::{
        Buffer, CertificateAuthority, ColumnName, Protocol,
        QwpWsErrorCategory as RustQwpWsErrorCategory, QwpWsErrorPolicy as RustQwpWsErrorPolicy,
        QwpWsProgress as RustQwpWsProgress, QwpWsSenderError, Sender, SenderBuilder, TableName,
        TimestampMicros, TimestampNanos,
    },
};
use std::time::Duration;

macro_rules! bubble_err_to_c {
    ($err_out:expr, $expression:expr) => {
        bubble_err_to_c!($err_out, $expression, false)
    };
    ($err_out:expr, $expression:expr, $sentinel:expr) => {
        match $expression {
            Ok(value) => value,
            Err(err) => {
                #[allow(unused_unsafe)]
                unsafe {
                    set_err_out_from_error($err_out, err)
                };
                return $sentinel;
            }
        }
    };
}

mod ndarr;
use ndarr::StrideArrayView;

mod egress;
mod oidc;
mod token_provider;

pub mod column_sender;
pub use column_sender::*;

#[macro_export]
macro_rules! fmt_error {
    ($code:ident, $($arg:tt)*) => {
        questdb::Error::new(
            questdb::ErrorCode::$code,
            format!($($arg)*))
    }
}

macro_rules! new_stride_array {
    (
        $ty:ty,
        $rank:expr,
        $m:literal,
        $n:literal,
        $shape:expr,
        $strides:expr,
        $data:expr,
        $data_len:expr,
        $err_out:expr,
        $buffer:expr,
        $name:expr
    ) => {{
        let view = match StrideArrayView::<$ty, $m, $n>::new($shape, $strides, $data, $data_len) {
            Ok(value) => value,
            Err(err) => {
                set_err_out_from_error($err_out, err);
                return false;
            }
        };
        bubble_err_to_c!(
            $err_out,
            $buffer
                .column_arr::<ColumnName<'_>, StrideArrayView<'_, $ty, $m, $n>, $ty>($name, &view)
        );
    }};
}

macro_rules! generate_array_dims_branches {
    ($ty:ty, $rank:expr, $m:literal, $shape:expr, $strides:expr, $data:expr, $data_len:expr, $err_out:expr, $buffer:expr, $name:expr => $($n:literal),*) => {
        match $rank {
            0 => {
                if !$err_out.is_null() {
                    let err = fmt_error!(
                        ArrayError,
                        "Zero-dimensional arrays are not supported",
                    );
                    set_err_out_from_error($err_out, err);
                }
                return false;
            }
            $(
                $n => new_stride_array!(
                    $ty,
                    $rank,
                    $m,
                    $n,
                    $shape,
                    $strides,
                    $data,
                    $data_len,
                    $err_out,
                    $buffer,
                    $name
                ),
            )*
            other => {
                if !$err_out.is_null() {
                    let err = fmt_error!(
                        ArrayError,
                        "Array dimension mismatch: expected at most {} dimensions, but got {}",
                        32,
                        other
                    );
                    set_err_out_from_error($err_out, err);
                }
                return false;
            }
        }
    };
}

/// Update the Rust builder inside the C opts object
/// after calling a method that takes ownership of the builder.
///
/// The builder setters consume `self` (Rust move semantics), so we
/// clone the current builder, call the setter on the clone, and commit the
/// returned builder only on success. On `Err`, the live `line_sender_opts`
/// keeps its original builder untouched.
///
/// This costs one clone per setter call during one-time setup — acceptable
/// since this path is only hit from C/C++ FFI, never from pure Rust.
///
/// Alternatives considered:
/// - Private `&mut self` helpers on `SenderBuilder` called from FFI
///   directly: eliminates the clone but requires `#[doc(hidden)] pub`
///   visibility leaking across crates, and every new setter needs a
///   companion method (desync risk).
/// - Changing the public Rust API to `&mut self`: removes the problem
///   entirely but is a semver-breaking change affecting all Rust users.
/// - `ManuallyDrop`/`MaybeUninit`: these cannot reconstruct the old
///   builder after a consuming setter drops it on error — a backup
///   copy is still needed.
macro_rules! upd_opts {
    ($opts:expr, $err_out:expr, $func:ident $(, $($args:expr),*)?) => {{
        let opts_ptr: *mut line_sender_opts = $opts;
        if opts_ptr.is_null() {
            set_err_out(
                $err_out,
                ErrorCode::InvalidApiCall,
                concat!("line_sender_opts_", stringify!($func), " requires non-NULL opts")
                    .to_string(),
            );
            false
        } else {
            let builder_ref: &mut SenderBuilder = &mut (*opts_ptr).0;
            match builder_ref.clone().$func($($($args),*)?) {
                Ok(builder) => {
                    *builder_ref = builder;
                    true
                }
                Err(err) => {
                    set_err_out_from_error($err_out, err);
                    false
                }
            }
        }
    }};
}

macro_rules! upd_opts_utf8 {
    ($opts:expr, $err_out:expr, $func:ident, $value:expr) => {{
        let opts_ptr: *mut line_sender_opts = $opts;
        if opts_ptr.is_null() {
            set_err_out(
                $err_out,
                ErrorCode::InvalidApiCall,
                concat!(
                    "line_sender_opts_",
                    stringify!($func),
                    " requires non-NULL opts"
                )
                .to_string(),
            );
            false
        } else {
            let value_str = bubble_err_to_c!($err_out, ($value).validated_utf8(), false);
            upd_opts!(opts_ptr, $err_out, $func, value_str)
        }
    }};
}

/// An error that occurred when using the QuestDB client.
///
/// This is the single, unified error object for both ingest and query. New
/// cross-client APIs spell it [`questdb_error`]; the released
/// `line_sender_error` name remains the underlying ABI type.
pub struct line_sender_error {
    error: Error,
    qwp_ws_error: Option<QwpWsSenderError>,
}

/// Neutral spelling of the client-wide error object. The alias preserves the
/// released `line_sender_error` layout and ownership ABI.
#[allow(non_camel_case_types)]
pub type questdb_error = line_sender_error;

impl line_sender_error {
    /// Wrap a [`questdb::Error`] as the FFI error object, with no QWP/WS
    /// sender diagnostic attached. Used by the reader (egress) entry points,
    /// which never carry a sender-side QWP/WS rejection.
    pub(crate) fn from_error(err: Error) -> Self {
        line_sender_error {
            error: err,
            qwp_ws_error: None,
        }
    }
}

/// Category of error.
///
/// APPEND-ONLY ABI: existing discriminants are pinned (the C header at
/// `include/questdb/ingress/line_sender.h` numbers them explicitly) and
/// new variants must be appended at the end with explicit `= N`.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub enum line_sender_error_code {
    /// The host, port, or interface was incorrect.
    line_sender_error_could_not_resolve_addr = 0,

    /// Called methods in the wrong order, such as writing a symbol after a
    /// non-symbol column on an ILP buffer or calling `at` before any column.
    line_sender_error_invalid_api_call = 1,

    /// A network error connecting or flushing data out.
    line_sender_error_socket_error = 2,

    /// The string or symbol field is not encoded in valid UTF-8.
    line_sender_error_invalid_utf8 = 3,

    /// The table name or column name contains bad characters.
    line_sender_error_invalid_name = 4,

    /// The supplied timestamp is invalid.
    line_sender_error_invalid_timestamp = 5,

    /// Error during the authentication process.
    line_sender_error_auth_error = 6,

    /// Error during TLS handshake.
    line_sender_error_tls_error = 7,

    /// The server does not support ILP over HTTP.
    line_sender_error_http_not_supported = 8,

    /// Error sent back from the server during flush.
    line_sender_error_server_flush_error = 9,

    /// Bad configuration.
    line_sender_error_config_error = 10,

    /// There was an error serializing an array.
    line_sender_error_array_error = 11,

    /// Line sender protocol version error.
    line_sender_error_protocol_version_error = 12,

    /// The supplied decimal is invalid.
    line_sender_error_invalid_decimal = 13,

    /// QWP/WebSocket server rejection or terminal protocol violation.
    line_sender_error_server_rejection = 14,

    /// An Arrow column cannot be written to QuestDB because its type is not
    /// supported for ingestion. Only emitted with the `arrow` feature enabled.
    line_sender_error_arrow_unsupported_column_kind = 15,

    /// Arrow data is invalid or conflicts with its metadata or overrides. For
    /// example, a UUID claim requires 16-byte values and a LONG256 claim
    /// requires 32-byte values. Only emitted with the `arrow` feature enabled.
    line_sender_error_arrow_ingest = 16,

    /// A reconnectable failure on the column-major sender's flush/sync
    /// path (transport error, EOF, closed connection). The operation has
    /// not committed: drop the connection (`questdb_db_drop_sender`),
    /// borrow a fresh one (the pool rotates to a live endpoint), and
    /// re-drive from your source.
    line_sender_error_failover_retry = 17,

    /// Every reachable endpoint handshook but none matched the configured
    /// `target=` role filter (e.g. `target=primary` against an all-replica
    /// address list). Distinct from `socket_error` ("all endpoints
    /// unreachable") so callers can tell "no primary elected" from "all down".
    line_sender_error_role_mismatch = 18,
    /// The TCP connect (dial) to the server exceeded the configured
    /// `connect_timeout`. Distinct from `line_sender_error_socket_error` so a
    /// caller can tell a timed-out dial apart from a refused / reset
    /// connection. Produced by the QWP/WebSocket transport.
    line_sender_error_connect_timeout = 19,

    // --- Query / reader (egress) categories, appended 20..=34 ------------
    // The unified error type spans both ingest and query. These categories
    // are emitted by the query (reader) path; discriminants 0..=19 above are
    // the frozen ingress ABI, so query codes are appended here.
    /// HTTP-upgrade or WebSocket handshake failure.
    line_sender_error_handshake_error = 20,
    /// Server returned an unsupported QWP version, encoding, or capability.
    /// Also raised client-side, before anything is written, when a query
    /// carries a per-query timeout and the server does not advertise
    /// `CAP_QUERY_TIMEOUT` (see `qwp_reader_query_set_timeout_ms`); the
    /// connection is untouched by that refusal.
    line_sender_error_unsupported_server = 21,
    /// Wire-format violation: bad magic, truncated frame, unknown
    /// discriminant, invalid varint, symbol-dict reference miss, etc.
    line_sender_error_protocol_error = 22,
    /// Bind parameter index, count, or value rejected client-side (covers
    /// timestamp / decimal / geohash range failures on the query path too).
    line_sender_error_invalid_bind = 23,
    /// Server-reported QWP `SCHEMA_MISMATCH` (status `0x03`).
    line_sender_error_server_schema_mismatch = 24,
    /// Server-reported QWP `PARSE_ERROR` (status `0x05`).
    line_sender_error_server_parse_error = 25,
    /// Server-reported QWP `INTERNAL_ERROR` (status `0x06`).
    line_sender_error_server_internal_error = 26,
    /// Server-reported QWP `SECURITY_ERROR` (status `0x08`).
    line_sender_error_server_security_error = 27,
    /// Client-side limit hit (e.g. an array row exceeds the configured cap).
    line_sender_error_limit_exceeded = 28,
    /// Server-reported QWP `LIMIT_EXCEEDED` (status `0x0B`).
    line_sender_error_server_limit_exceeded = 29,
    /// Query was cancelled (locally or via server `CANCELLED` status `0x0A`).
    line_sender_error_cancelled = 30,
    /// Mid-query failover was eligible but at least one batch had already
    /// been delivered and no `on_failover_reset` callback was installed;
    /// the cursor terminated rather than silently double-deliver rows.
    line_sender_error_failover_would_duplicate = 31,
    /// Streaming Arrow adapter saw a mid-stream schema change. Only emitted
    /// with the `arrow` feature enabled.
    line_sender_error_schema_drift = 32,
    /// `*_next_arrow_batch` was called on a stream that terminated before any
    /// batch was produced — no schema to snapshot. Only emitted with the
    /// `arrow` feature enabled.
    line_sender_error_no_schema = 33,
    /// Arrow C Data Interface export failed (arrow-rs rejected the produced
    /// `ArrayData`'s invariants). Only emitted with the `arrow` feature.
    line_sender_error_arrow_export = 34,

    /// A QWP/WebSocket frame exceeds the negotiated per-frame cap (see
    /// `line_sender_qwpws_effective_frame_cap`). Chunk publication splits
    /// oversize inputs into smaller frames automatically, so there this only
    /// surfaces for an irreducible unit (the table schema plus a single row
    /// block). A sender on a connection that advertised `X-QWP-Max-Batch-Size`
    /// also sends a row buffer above the cap in several frames, in either
    /// progress mode, with its queue in memory and with `sf_dir`. A buffer that
    /// fits one frame is never refused for its size. One that does not fails
    /// the flush with this code, and publishes nothing, when the buffer is
    /// larger than `max_buf_size` by `line_sender_buffer_size()`, when one of
    /// its rows fits no frame, and when the queue (`sf_max_total_bytes`) can
    /// never hold the frames of the flush together. A sender whose server
    /// advertised no cap, and one that could not write the symbol file of its
    /// `sf_dir` slot, publishes a row buffer as one frame and never splits it,
    /// so flushing one whose encoded frame exceeds the cap fails with this code
    /// and publishes nothing. Distinct from
    /// `line_sender_error_invalid_api_call` so callers can recognise it without
    /// matching on the error message text.
    line_sender_error_batch_too_large = 35,

    /// The QWP/WebSocket store-and-forward persisted symbol dictionary is
    /// unrecoverable (a host/power crash tore the `.symbol-dict` side-file
    /// relative to the queued frames), so the queued frames cannot be replayed
    /// and the affected rows must be re-ingested from their source. Terminal.
    /// Distinct from `line_sender_error_socket_error` (a transient, retryable
    /// socket drop) so a caller can tell "resend from source" apart from
    /// "reconnect and retry" by code, without matching on the message text.
    line_sender_error_store_resend_required = 36,

    /// The QWP/WebSocket connection-scoped symbol dictionary is full: interning
    /// another distinct symbol would exceed its entry-count cap (2,000,000,
    /// matching the server's ingress ceiling) or its cumulative UTF-8 heap cap
    /// (256 MiB). The failing frame is rejected before any byte reaches the wire
    /// and the buffer is rolled back, so *that flush* loses nothing and chunks
    /// referencing only already-interned symbols keep flushing — but retrying a
    /// *new* symbol on the same sender can never succeed. A full dictionary
    /// RETIRES the connection on return: a pooled sender is dropped rather than
    /// recycled (the next borrow gets a fresh, empty-dictionary connection, not the
    /// same full one), and the frames flushed earlier on it are drained / committed
    /// best-effort on the way out. So the simplest recovery is to return the sender
    /// as usual and borrow a fresh one. If those earlier frames must not be lost,
    /// drain or commit them AND check first:
    ///
    /// - Pooled row sender: a plain `questdb_db_return_sender` now retires (does
    ///   NOT recycle) a full-dictionary connection and drains its queue best-effort
    ///   within `close_flush_timeout`; the next borrow is fresh. Call
    ///   `qwp_sender_wait` first if the queued frames must not be lost. With
    ///   `sf_dir` configured they persist in the slot, but so does the dictionary,
    ///   and the next borrower re-seeds from that slot's side-file at the same size
    ///   unless the slot drained first, so wait there too.
    /// - Pooled direct sender: a plain `questdb_db_return_direct_sender` retires
    ///   the connection and commits the deferred tail best-effort. Its flushes are
    ///   deferred, so for a CHECKED guarantee call `qwp_direct_sender_commit` (or a
    ///   waited flush) and confirm it succeeded before the return. Do NOT use
    ///   `questdb_db_drop_direct_sender` on a full dictionary: it force-drops and
    ///   skips the best-effort commit, discarding the tail.
    /// - Standalone direct sender: `qwp_direct_sender_free` commits the deferred
    ///   tail best-effort on the way out; call `qwp_direct_sender_commit` and CHECK
    ///   IT SUCCEEDED first for a guarantee, then `qwp_direct_sender_free` and
    ///   re-open.
    /// - Standalone row sender (`line_sender_from_conf` / `_from_env` /
    ///   `line_sender_build` on a `ws://` or `wss://` address, flushed with
    ///   `line_sender_flush*`):
    ///   `line_sender_qwpws_close_drain` and CHECK IT SUCCEEDED, then
    ///   `line_sender_close` and re-open. This is the MOST lossy flavour on a bare
    ///   close, not the least: `line_sender_close` does not flush, and nothing
    ///   drains the QWP/WebSocket queue on the way out, so every
    ///   published-but-unacked frame is discarded with no wait.
    ///
    /// See the symbol-column preamble in `qwp_sender.h`. Distinct from
    /// `line_sender_error_invalid_api_call` so callers can recognise it without
    /// matching on the message text.
    ///
    /// One exception to "that flush loses nothing", and it matters for resends: a chunk
    /// too large for a single frame is split into several frames, published as
    /// it goes, so earlier frames can already be durably queued
    /// (store-and-forward is at-least-once) when a later frame hits the cap.
    /// The error is then delivery-unknown rather than known-not-delivered —
    /// check `line_sender_error_in_doubt` before resending, or the rows the
    /// queued prefix already carried are duplicated.
    line_sender_error_symbol_dict_full = 37,

    /// The query ran past the timeout it carried: server-reported QWP
    /// `QUERY_TIMEOUT` (status `0x0E`), produced only for a request that
    /// supplied `timeout_ms` (see `qwp_reader_query_set_timeout_ms`). A
    /// timeout requested against a server that does not advertise
    /// `CAP_QUERY_TIMEOUT` is refused with
    /// `line_sender_error_unsupported_server` instead, so retrying a timeout
    /// with a larger budget cannot loop against a server that ignores it.
    ///
    /// Per-query, not per-connection: the connection stays open and
    /// authenticated, so the next query runs on it without reconnecting.
    ///
    /// Do not retry a write on this error. A statement that completes past its
    /// timeout is reported as `EXEC_DONE` with its row count rather than as a
    /// timeout, precisely so a retrying client cannot apply it twice; and a
    /// DDL / INSERT / UPDATE that timed out waiting for the table writer may
    /// still be applied by that writer afterwards.
    line_sender_error_query_timeout = 38,

    /// A flush of a row buffer that goes out in several frames stopped part
    /// way: some of its frames were queued, and a later one could not be. The
    /// message names the cause. From then on no frame of the flush is sent,
    /// not even after a reconnect, and the buffer still holds its rows.
    ///
    /// Check `line_sender_error_in_doubt` before you flush the buffer again:
    /// - false: no frame of the flush was sent. Nothing of it is committed,
    ///   and flushing the same buffer through a new sender stores no row twice.
    /// - true: some of its frames may have been sent. The server holds their
    ///   rows and drops them when the sender is closed, so nothing of the flush
    ///   is committed, unless one table had at least as many rows in the flush
    ///   as the server's `qwp.max.uncommitted.rows` (1,000,000 by default).
    ///   Then the server may have committed a part of that table's rows by
    ///   itself, and flushing the buffer again stores that part twice unless
    ///   the table has `DEDUP` keys.
    ///
    /// The server may still answer about the frames that were sent, and may
    /// reject one of them. Such an answer fails no call: a rejection is only
    /// reported as a server error, by `line_sender_qwpws_poll_error` and the
    /// error handler (`line_sender_opts_qwpws_error_handler`), with the policy
    /// of its status, which the sender does not apply.
    ///
    /// The sender takes no more flushes, and `line_sender_must_close` returns
    /// true. A later flush fails with this code too, not in doubt, because
    /// nothing of it is sent; or with the code of the
    /// sender's terminal error once the sender has stopped for a reason of its
    /// own since, unless its buffer is refused first for a reason of its own,
    /// which keeps its code: for example `line_sender_error_symbol_dict_full`,
    /// for a symbol that the full dictionary cannot take. A flush of an empty buffer queues nothing and
    /// succeeds.
    ///
    /// The sender still delivers the flushes before the failed one.
    /// `line_sender_qwpws_wait` covers them and succeeds once they reach the
    /// level it asks for, durable levels included.
    /// `line_sender_qwpws_published_fsn` is the last frame before the failed
    /// flush, and `line_sender_qwpws_acked_fsn` never goes above it. To lose
    /// none of these flushes, call `line_sender_qwpws_close_drain` with a
    /// `close_flush_timeout_millis` above 0, the default, and check that it
    /// succeeded: it waits for the flushes before the failed one only. With 0
    /// or less it does not wait, and without `sf_dir` the flushes that the
    /// server has not confirmed go with the sender. Then `line_sender_close`,
    /// create a new sender and flush the buffer again, as
    /// `line_sender_error_in_doubt` allows.
    ///
    /// With `sf_dir` a `line_sender_qwpws_close_drain` that waits and succeeds
    /// leaves the slot empty, and so does the pool when its wait for the
    /// sender succeeds. Otherwise the frames of the failed flush stay in the
    /// slot, and the sender that opens the slot next removes them and sends
    /// nothing of the flush. It keeps the symbols of the slot, so a flush that
    /// stopped because the symbol dictionary was full can stop the same way
    /// once more; a `line_sender_qwpws_close_drain` of that sender that waits
    /// and succeeds empties the slot.
    ///
    /// A sender borrowed from a pool (`questdb_db_borrow_sender`) is not
    /// closed by its holder. To lose none of the flushes before the failed
    /// one, call `qwp_sender_wait` and check that it succeeded. Then give the
    /// sender back with `questdb_db_return_sender`: the pool closes it instead
    /// of lending it again. Borrow a new sender and flush the buffer through
    /// it, as `line_sender_error_in_doubt` allows.
    ///
    /// A sender that stops for a reason of its own while a flush still queues
    /// its frames, such as a transport failure, a server rejection of a frame,
    /// or the network thread failing to make a segment file, fails that flush
    /// with the code of that reason, not with this one: that is the sender's
    /// usual terminal error. Its `line_sender_error_in_doubt` follows the rule
    /// above: true when a frame of the flush may have been sent.
    ///
    /// Distinct from `line_sender_error_socket_error`, so that callers can
    /// tell by code a flush that stopped part way from a failure of the
    /// connection.
    line_sender_error_flush_aborted = 39,

    /// Coordinator discovery could not reach quorum or obtain a usable
    /// topology snapshot within the timeout. Transient and retryable.
    line_sender_error_discovery_unavailable = 40,

    /// The coordinator refused the discovery request or authentication.
    /// Non-retryable configuration, policy, or authentication refusal.
    line_sender_error_discovery_refused = 41,

    /// Discovery returned a valid topology snapshot, but no server matched
    /// the configured target role, readiness, or zone policy.
    line_sender_error_no_eligible_server = 42,

    /// A QuestDB data-plane server refused a managed handshake, such as for
    /// a binding mismatch, stale epoch, or policy refusal.
    line_sender_error_managed_handshake_refused = 43,
}

/// Neutral spelling of the client-wide error category. The released
/// `line_sender_error_code` enum remains the ABI source of its discriminants.
#[allow(non_camel_case_types)]
pub type questdb_error_code = line_sender_error_code;

// The client error model is unified across ingest and query. The released
// `line_sender_error_code` enum remains the single C ABI representation;
// `questdb_error_code` is the neutral spelling used by new shared APIs.

impl From<ErrorCode> for line_sender_error_code {
    fn from(code: ErrorCode) -> Self {
        // `ErrorCode` is `#[non_exhaustive]` and defined in the *other* crate
        // (`questdb-rs`), so this match cannot be made exhaustive — the `_ =>`
        // arm is mandatory and a future upstream variant would silently route
        // to `invalid_api_call`. The real tripwire for that lives where it can
        // be enforced at compile time: the wildcard-free `#[cfg(test)]` match
        // `every_error_code_is_ffi_mapped` in `questdb-rs/src/error.rs` (the
        // defining crate, where `#[non_exhaustive]` does not force a wildcard)
        // fails to compile when a variant is added, prompting a new arm here.
        match code {
            ErrorCode::CouldNotResolveAddr => {
                line_sender_error_code::line_sender_error_could_not_resolve_addr
            }
            ErrorCode::InvalidApiCall => line_sender_error_code::line_sender_error_invalid_api_call,
            ErrorCode::SocketError => line_sender_error_code::line_sender_error_socket_error,
            ErrorCode::InvalidUtf8 => line_sender_error_code::line_sender_error_invalid_utf8,
            ErrorCode::InvalidName => line_sender_error_code::line_sender_error_invalid_name,
            ErrorCode::InvalidTimestamp => {
                line_sender_error_code::line_sender_error_invalid_timestamp
            }
            ErrorCode::AuthError => line_sender_error_code::line_sender_error_auth_error,
            ErrorCode::TlsError => line_sender_error_code::line_sender_error_tls_error,
            ErrorCode::HttpNotSupported => {
                line_sender_error_code::line_sender_error_http_not_supported
            }
            ErrorCode::ServerFlushError => {
                line_sender_error_code::line_sender_error_server_flush_error
            }
            ErrorCode::ServerRejection => {
                line_sender_error_code::line_sender_error_server_rejection
            }
            ErrorCode::ConfigError => line_sender_error_code::line_sender_error_config_error,
            ErrorCode::ArrayError => line_sender_error_code::line_sender_error_array_error,
            ErrorCode::ProtocolVersionError => {
                line_sender_error_code::line_sender_error_protocol_version_error
            }
            ErrorCode::InvalidDecimal => line_sender_error_code::line_sender_error_invalid_decimal,
            ErrorCode::ArrowUnsupportedColumnKind => {
                line_sender_error_code::line_sender_error_arrow_unsupported_column_kind
            }
            ErrorCode::ArrowIngest => line_sender_error_code::line_sender_error_arrow_ingest,
            ErrorCode::FailoverRetry => line_sender_error_code::line_sender_error_failover_retry,
            ErrorCode::RoleMismatch => line_sender_error_code::line_sender_error_role_mismatch,
            ErrorCode::ConnectTimeout => line_sender_error_code::line_sender_error_connect_timeout,
            // Query / reader (egress) categories.
            ErrorCode::HandshakeError => line_sender_error_code::line_sender_error_handshake_error,
            ErrorCode::UnsupportedServer => {
                line_sender_error_code::line_sender_error_unsupported_server
            }
            ErrorCode::ProtocolError => line_sender_error_code::line_sender_error_protocol_error,
            ErrorCode::InvalidBind => line_sender_error_code::line_sender_error_invalid_bind,
            ErrorCode::ServerSchemaMismatch => {
                line_sender_error_code::line_sender_error_server_schema_mismatch
            }
            ErrorCode::ServerParseError => {
                line_sender_error_code::line_sender_error_server_parse_error
            }
            ErrorCode::ServerInternalError => {
                line_sender_error_code::line_sender_error_server_internal_error
            }
            ErrorCode::ServerSecurityError => {
                line_sender_error_code::line_sender_error_server_security_error
            }
            ErrorCode::LimitExceeded => line_sender_error_code::line_sender_error_limit_exceeded,
            ErrorCode::ServerLimitExceeded => {
                line_sender_error_code::line_sender_error_server_limit_exceeded
            }
            ErrorCode::Cancelled => line_sender_error_code::line_sender_error_cancelled,
            ErrorCode::FailoverWouldDuplicate => {
                line_sender_error_code::line_sender_error_failover_would_duplicate
            }
            ErrorCode::SchemaDrift => line_sender_error_code::line_sender_error_schema_drift,
            ErrorCode::NoSchema => line_sender_error_code::line_sender_error_no_schema,
            ErrorCode::ArrowExport => line_sender_error_code::line_sender_error_arrow_export,
            ErrorCode::BatchTooLarge => line_sender_error_code::line_sender_error_batch_too_large,
            ErrorCode::StoreResendRequired => {
                line_sender_error_code::line_sender_error_store_resend_required
            }
            ErrorCode::SymbolDictFull => line_sender_error_code::line_sender_error_symbol_dict_full,
            ErrorCode::QueryTimeout => line_sender_error_code::line_sender_error_query_timeout,
            ErrorCode::FlushAborted => line_sender_error_code::line_sender_error_flush_aborted,
            ErrorCode::DiscoveryUnavailable => {
                line_sender_error_code::line_sender_error_discovery_unavailable
            }
            ErrorCode::DiscoveryRefused => {
                line_sender_error_code::line_sender_error_discovery_refused
            }
            ErrorCode::NoEligibleServer => {
                line_sender_error_code::line_sender_error_no_eligible_server
            }
            ErrorCode::ManagedHandshakeRefused => {
                line_sender_error_code::line_sender_error_managed_handshake_refused
            }
            _ => line_sender_error_code::line_sender_error_invalid_api_call,
        }
    }
}

/// The protocol used to connect with.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub enum line_sender_protocol {
    /// InfluxDB Line Protocol over TCP.
    line_sender_protocol_tcp,

    /// InfluxDB Line Protocol over TCP with TLS.
    line_sender_protocol_tcps,

    /// InfluxDB Line Protocol over HTTP.
    line_sender_protocol_http,

    /// InfluxDB Line Protocol over HTTP with TLS.
    line_sender_protocol_https,

    /// QuestWire Protocol over UDP.
    line_sender_protocol_udp,

    /// QuestWire Protocol over WebSocket.
    line_sender_protocol_ws,

    /// QuestWire Protocol over WebSocket Secure (TLS).
    line_sender_protocol_wss,

    /// Sentinel for a protocol the Rust `Protocol` enum knows about but this
    /// FFI build does not. Returned by `line_sender_get_protocol` for future
    /// `Protocol` variants added after this FFI was compiled; never a valid
    /// input to `line_sender_opts_new` / `line_sender_opts_new_service`
    /// (those return null when passed this value).
    line_sender_protocol_unknown,
}

impl From<Protocol> for line_sender_protocol {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::Tcp => line_sender_protocol::line_sender_protocol_tcp,
            Protocol::Tcps => line_sender_protocol::line_sender_protocol_tcps,
            Protocol::Http => line_sender_protocol::line_sender_protocol_http,
            Protocol::Https => line_sender_protocol::line_sender_protocol_https,
            Protocol::Udp => line_sender_protocol::line_sender_protocol_udp,
            Protocol::Ws => line_sender_protocol::line_sender_protocol_ws,
            Protocol::Wss => line_sender_protocol::line_sender_protocol_wss,
            _ => line_sender_protocol::line_sender_protocol_unknown,
        }
    }
}

impl TryFrom<line_sender_protocol> for Protocol {
    type Error = ();
    fn try_from(protocol: line_sender_protocol) -> Result<Self, Self::Error> {
        Ok(match protocol {
            line_sender_protocol::line_sender_protocol_tcp => Protocol::Tcp,
            line_sender_protocol::line_sender_protocol_tcps => Protocol::Tcps,
            line_sender_protocol::line_sender_protocol_http => Protocol::Http,
            line_sender_protocol::line_sender_protocol_https => Protocol::Https,
            line_sender_protocol::line_sender_protocol_udp => Protocol::Udp,
            line_sender_protocol::line_sender_protocol_ws => Protocol::Ws,
            line_sender_protocol::line_sender_protocol_wss => Protocol::Wss,
            line_sender_protocol::line_sender_protocol_unknown => return Err(()),
        })
    }
}

/// The version of InfluxDB Line Protocol used to communicate with the server.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub enum ProtocolVersion {
    /// Version 1 of InfluxDB Line Protocol.
    /// Full-text protocol.
    /// When used over HTTP, it is compatible with the InfluxDB line protocol.
    V1 = 1,

    /// Version 2 of InfluxDB Line Protocol.
    /// Uses binary format serialization for f64, and supports the array data type.
    /// This version is specific to QuestDB and is not compatible with InfluxDB.
    /// QuestDB server version 9.0.0 or later is required for `V2` support.
    V2 = 2,

    /// Version 3 of InfluxDB Line Protocol.
    /// Supports the decimal data type in text and binary formats.
    /// This version is specific to QuestDB and is not compatible with InfluxDB.
    /// QuestDB server version 9.2.0 or later is required for `V3` support.
    V3 = 3,
}

impl From<ProtocolVersion> for ingress::ProtocolVersion {
    fn from(version: ProtocolVersion) -> Self {
        match version {
            ProtocolVersion::V1 => ingress::ProtocolVersion::V1,
            ProtocolVersion::V2 => ingress::ProtocolVersion::V2,
            ProtocolVersion::V3 => ingress::ProtocolVersion::V3,
        }
    }
}

impl From<ingress::ProtocolVersion> for ProtocolVersion {
    fn from(version: ingress::ProtocolVersion) -> Self {
        match version {
            ingress::ProtocolVersion::V1 => ProtocolVersion::V1,
            ingress::ProtocolVersion::V2 => ProtocolVersion::V2,
            ingress::ProtocolVersion::V3 => ProtocolVersion::V3,
        }
    }
}

/// Possible sources of the root certificates used to validate the server's TLS certificate.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub enum line_sender_ca {
    /// Use the root certificates provided by the `webpki` crate.
    line_sender_ca_webpki_roots,

    /// Use the root certificates provided by the operating system.
    line_sender_ca_os_roots,

    /// Combine the root certificates provided by the OS and the `webpki-roots` crate.
    line_sender_ca_webpki_and_os_roots,

    /// Use the root certificates provided in a PEM-encoded file.
    line_sender_ca_pem_file,
}

impl From<CertificateAuthority> for line_sender_ca {
    fn from(ca: CertificateAuthority) -> Self {
        match ca {
            CertificateAuthority::WebpkiRoots => line_sender_ca::line_sender_ca_webpki_roots,
            CertificateAuthority::OsRoots => line_sender_ca::line_sender_ca_os_roots,
            CertificateAuthority::WebpkiAndOsRoots => {
                line_sender_ca::line_sender_ca_webpki_and_os_roots
            }
            CertificateAuthority::PemFile => line_sender_ca::line_sender_ca_pem_file,
        }
    }
}

impl From<line_sender_ca> for CertificateAuthority {
    fn from(ca: line_sender_ca) -> Self {
        match ca {
            line_sender_ca::line_sender_ca_webpki_roots => CertificateAuthority::WebpkiRoots,
            line_sender_ca::line_sender_ca_os_roots => CertificateAuthority::OsRoots,
            line_sender_ca::line_sender_ca_webpki_and_os_roots => {
                CertificateAuthority::WebpkiAndOsRoots
            }
            line_sender_ca::line_sender_ca_pem_file => CertificateAuthority::PemFile,
        }
    }
}

/// Error code categorising a client-wide error.
///
/// NULL-safe: passing `NULL` returns `line_sender_error_invalid_api_call`
/// (the caller is misusing the accessor) rather than dereferencing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_get_code(error: *const questdb_error) -> questdb_error_code {
    if error.is_null() {
        return questdb_error_code::line_sender_error_invalid_api_call;
    }
    unsafe { (*error).error.code().into() }
}

/// UTF-8 encoded error message. Never returns NULL.
/// `len_out` is set to the number of bytes; the string is NOT null-terminated.
///
/// NULL-safe on both `error` and `len_out`. A NULL `error` returns a static
/// empty string with `*len_out = 0` (when `len_out` is non-NULL); a NULL
/// `len_out` is silently ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_msg(
    error: *const questdb_error,
    len_out: *mut size_t,
) -> *const c_char {
    unsafe {
        if error.is_null() {
            if !len_out.is_null() {
                *len_out = 0;
            }
            return c"".as_ptr();
        }
        let msg: &str = (*error).error.msg();
        if !len_out.is_null() {
            *len_out = msg.len();
        }
        msg.as_ptr() as *const c_char
    }
}

/// `true` when the failed operation is *delivery-unknown* ("in doubt"): the
/// current input's bytes may already have reached the server even though the
/// call returned an error (e.g. a socket write that failed mid-frame, or a
/// post-publish ACK wait that failed).
///
/// For a low-level flush, this does not track earlier independent flushes.
///
/// This is independent of `line_sender_error_get_code`: a delivery-unknown
/// failure typically reports `line_sender_error_failover_retry` (the connection
/// may be replaced), yet that code alone does NOT mean the input is safe to
/// resend. When this returns `true`, only replay the same input if table-level
/// dedup/upsert keys make duplicate rows harmless.
///
/// For `line_sender_error_flush_aborted`, `true` means that some frames of the
/// flush may have been sent; the server commits a part of them by itself only for a
/// table with at least as many rows in the flush as its
/// `qwp.max.uncommitted.rows`: see `line_sender_error_flush_aborted`.
///
/// NULL-safe: passing `NULL` returns `false`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_in_doubt(error: *const questdb_error) -> bool {
    if error.is_null() {
        return false;
    }
    unsafe { (*error).error.in_doubt() }
}

/// Whether the error carries a QWP/WebSocket server-role rejection (including
/// a 421 whose advertised role header cannot be parsed). Unlike a plain
/// protocol-version error, the latter can be retried during role election.
/// NULL-safe: passing `NULL` returns `false`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_is_qwp_ws_role_reject(error: *const questdb_error) -> bool {
    if error.is_null() {
        return false;
    }
    unsafe { (*error).error.is_qwp_ws_role_reject() }
}

/// Whether the error was caused by a coordinator Raft history fork or
/// authority/scope pin mismatch. NULL-safe: passing `NULL` returns `false`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_is_raft_history_fork(error: *const questdb_error) -> bool {
    if error.is_null() {
        return false;
    }
    unsafe { (*error).error.is_raft_history_fork() }
}

/// Clean up the error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn questdb_error_free(error: *mut questdb_error) {
    unsafe {
        if !error.is_null() {
            drop(Box::from_raw(error));
        }
    }
}

/// Released line-sender spelling of [`questdb_error_get_code`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_error_get_code(
    error: *const line_sender_error,
) -> line_sender_error_code {
    unsafe { questdb_error_get_code(error) }
}

/// Released line-sender spelling of [`questdb_error_msg`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_error_msg(
    error: *const line_sender_error,
    len_out: *mut size_t,
) -> *const c_char {
    unsafe { questdb_error_msg(error, len_out) }
}

/// Released line-sender spelling of [`questdb_error_in_doubt`].
///
/// For a low-level flush, this does not track earlier independent flushes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_error_in_doubt(error: *const line_sender_error) -> bool {
    unsafe { questdb_error_in_doubt(error) }
}

/// Released line-sender spelling of [`questdb_error_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_error_free(error: *mut line_sender_error) {
    unsafe { questdb_error_free(error) }
}

/// Non-owning validated UTF-8 encoded string.
/// The string need not be null-terminated.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct line_sender_utf8 {
    /// Don't initialize fields directly.
    /// Call `line_sender_utf8_init` instead.
    len: size_t,
    buf: *const c_char,
}

impl line_sender_utf8 {
    pub(crate) fn as_str(&self) -> &str {
        // `slice::from_raw_parts` requires a non-null, properly aligned
        // pointer even when `len == 0`; a hand-rolled
        // `line_sender_utf8 { buf: NULL, len: 0 }` (legal-looking from C)
        // would otherwise be instant UB. Substitute an empty slice.
        if self.buf.is_null() {
            return "";
        }
        unsafe { str::from_utf8_unchecked(slice::from_raw_parts(self.buf as *const u8, self.len)) }
    }

    /// Validate pointer/length invariants and UTF-8 encoding, returning a
    /// borrowed `&str` or an `InvalidApiCall` / redacted `InvalidUtf8` error
    /// that never echoes raw bytes.
    ///
    /// Accepts `(buf == NULL, len == 0)` as `""`; rejects
    /// `(buf == NULL, len > 0)` and `len > isize::MAX` with `InvalidApiCall`.
    pub(crate) fn validated_utf8(&self) -> Result<&str, Error> {
        if self.buf.is_null() {
            if self.len == 0 {
                return Ok("");
            }
            return Err(Error::new(
                ErrorCode::InvalidApiCall,
                "line_sender_utf8 has NULL buffer with non-zero length",
            ));
        }
        if self.len > isize::MAX as usize {
            return Err(Error::new(
                ErrorCode::InvalidApiCall,
                "line_sender_utf8 length exceeds the maximum addressable size",
            ));
        }
        let bytes: &[u8] = if self.len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.buf as *const u8, self.len) }
        };
        std::str::from_utf8(bytes).map_err(|e| {
            Error::new(
                ErrorCode::InvalidUtf8,
                format!(
                    "line_sender_utf8 payload is not valid UTF-8: {} (at byte {})",
                    e,
                    e.valid_up_to()
                ),
            )
        })
    }
}

/// An ASCII-safe description of a binary buffer. Trimmed if too long.
fn describe_buf(buf: &[u8]) -> String {
    let max_len = 100usize;
    let trim = buf.len() >= max_len;
    let working_len = if trim {
        max_len - 3 // 3 here for trailing "..."
    } else {
        buf.len()
    };
    let sliced = &buf[0..working_len];
    // If every byte needs escaping we'll need to 4 times as many bytes,
    // + 1 for trailing \0 added by printf functions.
    let mut output = String::with_capacity(working_len * 4 + 1);

    for &c in sliced.iter() {
        for esc in ascii::escape_default(c) {
            output.push(esc as char);
        }
    }

    if trim {
        output.push_str("...");
    }

    output
}

#[cold]
pub(crate) unsafe fn set_err_out_from_error(err_out: *mut *mut line_sender_error, err: Error) {
    let qwp_ws_error = err.qwp_ws_rejection().cloned();
    unsafe { set_err_out_from_error_with_qwpws(err_out, err, qwp_ws_error) };
}

#[cold]
pub(crate) unsafe fn set_err_out_from_error_with_qwpws(
    err_out: *mut *mut line_sender_error,
    err: Error,
    qwp_ws_error: Option<QwpWsSenderError>,
) {
    // `err_out` is optional in the C API; avoid allocating when the caller
    // intentionally discards error details.
    if !err_out.is_null() {
        let err_ptr = Box::into_raw(Box::new(line_sender_error {
            error: err,
            qwp_ws_error,
        }));
        unsafe {
            *err_out = err_ptr;
        }
    }
}

#[cold]
unsafe fn set_err_out_from_sender_error(
    err_out: *mut *mut line_sender_error,
    sender: &Sender,
    err: Error,
) {
    if err_out.is_null() {
        return;
    }
    let qwp_ws_error = err
        .qwp_ws_rejection()
        .cloned()
        .or_else(|| sender.qwp_ws_terminal_error().ok().flatten());
    unsafe { set_err_out_from_error_with_qwpws(err_out, err, qwp_ws_error) };
}

#[cold]
unsafe fn set_err_out(err_out: *mut *mut line_sender_error, code: ErrorCode, msg: String) {
    if !err_out.is_null() {
        unsafe { set_err_out_from_error(err_out, Error::new(code, msg)) };
    }
}

fn describe_utf8_error(buf: &[u8], u8err: str::Utf8Error) -> String {
    let buf_descr = describe_buf(buf);
    if let Some(_err_len) = u8err.error_len() {
        format!(
            concat!(
                "Bad string \"{}\": Invalid UTF-8. ",
                "Illegal codepoint starting at byte index {}."
            ),
            buf_descr,
            u8err.valid_up_to()
        )
    } else {
        format!(
            concat!(
                "Bad string \"{}\": Invalid UTF-8. Incomplete ",
                "multi-byte codepoint at end of string. ",
                "Bad codepoint starting at byte index {}."
            ),
            buf_descr,
            u8err.valid_up_to()
        )
    }
}

fn unwrap_utf8_or_str(buf: &[u8]) -> Result<&str, String> {
    str::from_utf8(buf).map_err(|u8err| describe_utf8_error(buf, u8err))
}

unsafe fn unwrap_utf8(buf: &[u8], err_out: *mut *mut line_sender_error) -> Option<&str> {
    match str::from_utf8(buf) {
        Ok(str_ref) => Some(str_ref),
        Err(u8err) => {
            if !err_out.is_null() {
                let msg = describe_utf8_error(buf, u8err);
                unsafe { set_err_out(err_out, ErrorCode::InvalidUtf8, msg) };
            }
            None
        }
    }
}

unsafe fn checked_c_byte_slice<'a>(
    buf: *const c_char,
    len: size_t,
    err_out: *mut *mut line_sender_error,
) -> Option<&'a [u8]> {
    if buf.is_null() && len > 0 {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "string buffer is NULL with non-zero length".to_string(),
            );
        }
        return None;
    }
    if len > isize::MAX as usize {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "string length exceeds the maximum addressable size".to_string(),
            );
        }
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    Some(unsafe { slice::from_raw_parts(buf as *const u8, len) })
}

/// Check the provided buffer is a valid UTF-8 encoded string.
///
/// @param[out] str The object to be initialized.
/// @param[in] len Length in bytes of the buffer.
/// @param[in] buf UTF-8 encoded buffer. Need not be null-terminated.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_utf8_init(
    string: *mut line_sender_utf8,
    len: size_t,
    buf: *const c_char,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if string.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_utf8_init requires non-NULL str".to_string(),
            );
            return false;
        }
        let Some(slice) = checked_c_byte_slice(buf, len, err_out) else {
            return false;
        };
        if unwrap_utf8(slice, err_out).is_some() {
            (*string).len = len;
            (*string).buf = buf;
            true
        } else {
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_utf8_assert(
    len: size_t,
    buf: *const c_char,
) -> line_sender_utf8 {
    unsafe {
        assert!(
            !(buf.is_null() && len > 0),
            "line_sender_utf8_assert called with NULL buf and non-zero len"
        );
        assert!(
            len <= isize::MAX as usize,
            "line_sender_utf8_assert length exceeds isize::MAX"
        );
        let slice: &[u8] = if len == 0 {
            &[]
        } else {
            slice::from_raw_parts(buf as *const u8, len)
        };
        match unwrap_utf8_or_str(slice) {
            Ok(_) => line_sender_utf8 { len, buf },
            Err(msg) => {
                panic!("{}", msg);
            }
        }
    }
}

/// Non-owning validated table name. UTF-8 encoded.
/// Need not be null-terminated.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct line_sender_table_name {
    /// Don't initialize fields directly.
    /// Call `line_sender_table_name_init` instead.
    len: size_t,
    buf: *const c_char,
}

impl line_sender_table_name {
    unsafe fn as_name<'a>(&self) -> TableName<'a> {
        // NULL buf would make `from_raw_parts` UB even at len 0; degrade to
        // the empty name, matching `line_sender_utf8::as_str`.
        if self.buf.is_null() {
            return TableName::new_unchecked("");
        }
        unsafe {
            let str_name =
                str::from_utf8_unchecked(slice::from_raw_parts(self.buf as *const u8, self.len));
            TableName::new_unchecked(str_name)
        }
    }
}

/// Non-owning validated symbol or column name. UTF-8 encoded.
/// Need not be null-terminated.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct line_sender_column_name {
    /// Don't initialize fields directly.
    /// Call `line_sender_column_name_init` instead.
    len: size_t,
    buf: *const c_char,
}

impl line_sender_column_name {
    fn as_name<'a>(&self) -> ColumnName<'a> {
        // NULL-guard as in `line_sender_table_name::as_name`.
        if self.buf.is_null() {
            return ColumnName::new_unchecked("");
        }
        unsafe {
            let str_name =
                str::from_utf8_unchecked(slice::from_raw_parts(self.buf as *const u8, self.len));
            ColumnName::new_unchecked(str_name)
        }
    }
}

/// Check the provided buffer is a valid UTF-8 encoded string that can be
/// used as a table name.
///
/// @param[out] name The object to be initialized.
/// @param[in] len Length in bytes of the buffer.
/// @param[in] buf UTF-8 encoded buffer. Need not be null-terminated.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_table_name_init(
    name: *mut line_sender_table_name,
    len: size_t,
    buf: *const c_char,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if name.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_table_name_init requires non-NULL name".to_string(),
            );
            return false;
        }
        let mut u8str = line_sender_utf8 {
            len: 0usize,
            buf: ptr::null_mut(),
        };
        if !line_sender_utf8_init(&mut u8str, len, buf, err_out) {
            return false;
        }

        let str_name = u8str.as_str();

        bubble_err_to_c!(err_out, TableName::new(str_name));

        (*name).len = len;
        (*name).buf = buf;
        true
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_table_name_assert(
    len: size_t,
    buf: *const c_char,
) -> line_sender_table_name {
    unsafe {
        let u8str = line_sender_utf8_assert(len, buf);
        match TableName::new(u8str.as_str()) {
            Ok(_) => line_sender_table_name { len, buf },
            Err(msg) => {
                panic!("{}", msg);
            }
        }
    }
}

/// Check the provided buffer is a valid UTF-8 encoded string that can be
/// used as a symbol or column name.
///
/// @param[out] name The object to be initialized.
/// @param[in] len Length in bytes of the buffer.
/// @param[in] buf UTF-8 encoded buffer. Need not be null-terminated.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_column_name_init(
    name: *mut line_sender_column_name,
    len: size_t,
    buf: *const c_char,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if name.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_column_name_init requires non-NULL name".to_string(),
            );
            return false;
        }
        let mut u8str = line_sender_utf8 {
            len: 0usize,
            buf: ptr::null_mut(),
        };
        if !line_sender_utf8_init(&mut u8str, len, buf, err_out) {
            return false;
        }

        let str_name = u8str.as_str();

        bubble_err_to_c!(err_out, ColumnName::new(str_name));

        (*name).len = len;
        (*name).buf = buf;
        true
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_column_name_assert(
    len: size_t,
    buf: *const c_char,
) -> line_sender_column_name {
    unsafe {
        let u8str = line_sender_utf8_assert(len, buf);
        match ColumnName::new(u8str.as_str()) {
            Ok(_) => line_sender_column_name { len, buf },
            Err(msg) => {
                panic!("{}", msg);
            }
        }
    }
}

/// Accumulates a batch of rows to be sent via `line_sender_flush()` or its
/// variants. A buffer object can be reused after flushing and clearing.
pub struct line_sender_buffer {
    buffer: Buffer,
    empty_peek_buf_is_null: bool,
}

/// Opaque rollback handle captured from a buffer.
///
/// This is the stable C ABI v1 layout. Do not change field order or width
/// without a breaking version bump.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct line_sender_bookmark {
    origin: u64,
    generation: u64,
}

impl From<ingress::Bookmark> for line_sender_bookmark {
    fn from(bookmark: ingress::Bookmark) -> Self {
        Self {
            origin: bookmark.origin(),
            generation: bookmark.generation(),
        }
    }
}

impl From<line_sender_bookmark> for ingress::Bookmark {
    fn from(bookmark: line_sender_bookmark) -> Self {
        ingress::Bookmark::from_raw(bookmark.origin, bookmark.generation)
    }
}

/// Construct an ILP `line_sender_buffer` with a `max_name_len` of `127`, which
/// is the same as the QuestDB server default.
///
/// This constructor is ILP-only. It does not create QWP/UDP buffers.
/// For protocol-neutral construction, prefer `line_sender_buffer_new_for_sender`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new(
    version: ProtocolVersion,
) -> *mut line_sender_buffer {
    let buffer = Buffer::new(version.into());
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: false,
    }))
}

/// Construct an ILP `line_sender_buffer` with a custom maximum length for table
/// and column names. This should match the `cairo.max.file.name.length`
/// setting of the QuestDB server you're connecting to.
///
/// This constructor is ILP-only. It does not create QWP/UDP buffers.
/// For protocol-neutral construction, prefer `line_sender_buffer_new_for_sender`.
///
/// If the server does not configure it, the default is `127`, and you can
/// call `line_sender_buffer_new()` instead.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_with_max_name_len(
    version: ProtocolVersion,
    max_name_len: size_t,
) -> *mut line_sender_buffer {
    let buffer = Buffer::with_max_name_len(version.into(), max_name_len);
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: false,
    }))
}

/// Construct a QWP/UDP `line_sender_buffer` with a `max_name_len` of `127`,
/// which is the same as the QuestDB server default.
///
/// This constructor is only available when QWP/UDP support is enabled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new_qwp() -> *mut line_sender_buffer {
    let buffer = Buffer::new_qwp();
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: true,
    }))
}

/// Construct a QWP/UDP `line_sender_buffer` with a custom maximum length for
/// table and column names.
///
/// This constructor is only available when QWP/UDP support is enabled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new_qwp_with_max_name_len(
    max_name_len: size_t,
) -> *mut line_sender_buffer {
    let buffer = Buffer::qwp_with_max_name_len(max_name_len);
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: true,
    }))
}

/// Construct a QWP/WebSocket columnar `line_sender_buffer` with a
/// `max_name_len` of `127` (the QuestDB server default).
///
/// This is the buffer kind accepted by a pooled `qwp_sender`. Prefer
/// `questdb_db_new_buffer`, which uses the pool's configured name-length cap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new_qwp_ws() -> *mut line_sender_buffer {
    let buffer = Buffer::new_qwp_ws();
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: true,
    }))
}

/// Construct a QWP/WebSocket columnar `line_sender_buffer` with a custom
/// maximum length for table and column names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new_qwp_ws_with_max_name_len(
    max_name_len: size_t,
) -> *mut line_sender_buffer {
    let buffer = Buffer::qwp_ws_with_max_name_len(max_name_len);
    Box::into_raw(Box::new(line_sender_buffer {
        buffer,
        empty_peek_buf_is_null: true,
    }))
}

/// Release the `line_sender_buffer` object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_free(buffer: *mut line_sender_buffer) {
    unsafe {
        if !buffer.is_null() {
            drop(Box::from_raw(buffer));
        }
    }
}

unsafe fn unwrap_buffer<'a>(buffer: *const line_sender_buffer) -> &'a Buffer {
    unsafe { &(*buffer).buffer }
}

unsafe fn unwrap_buffer_mut<'a>(buffer: *mut line_sender_buffer) -> &'a mut Buffer {
    unsafe { &mut (*buffer).buffer }
}

/// Create a new copy of the buffer.
///
/// Returns NULL and populates `err_out` if `buffer` is NULL. If the
/// underlying clone hits an allocator failure, the process aborts per
/// the crate-wide panic policy (see the panic-policy header in
/// `lib.rs`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_clone(
    buffer: *const line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender_buffer {
    if buffer.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_buffer_clone requires a non-NULL buffer".to_owned(),
            );
        }
        return ptr::null_mut();
    }
    unsafe {
        let src = &*buffer;
        Box::into_raw(Box::new(line_sender_buffer {
            buffer: src.buffer.clone(),
            empty_peek_buf_is_null: src.empty_peek_buf_is_null,
        }))
    }
}

/// Pre-allocate to ensure the buffer has enough capacity for at least the
/// specified additional byte count. This may be rounded up.
/// This does not allocate if such additional capacity is already satisfied.
///
/// For ILP buffers this is expressed in bytes. For QWP buffers this is only a
/// best-effort hint and may be ignored.
///
/// Returns true on success. Returns false and populates `err_out` if `buffer`
/// is NULL or if the underlying allocator panics (e.g. capacity overflow).
///
/// See: `capacity`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_reserve(
    buffer: *mut line_sender_buffer,
    additional: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    if buffer.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_buffer_reserve requires a non-NULL buffer".to_owned(),
            );
        }
        return false;
    }
    // `Vec::reserve` panics if the resulting capacity exceeds
    // `isize::MAX`, which under the crate-wide `panic = "abort"`
    // policy would abort the host process. Reject the call up front
    // instead. The current capacity is included so we don't accept
    // an `additional` that overflows only because of what's already
    // buffered.
    let current = unsafe { unwrap_buffer(buffer).capacity() };
    if additional > (isize::MAX as usize).saturating_sub(current) {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_buffer_reserve: additional capacity would overflow".to_owned(),
            );
        }
        return false;
    }
    unsafe { unwrap_buffer_mut(buffer).reserve(additional) };
    true
}

/// Get the current buffer capacity.
///
/// For ILP buffers this is the number of bytes available before reallocation.
/// For QWP buffers this is an implementation-defined capacity hint and should
/// not be interpreted as byte capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_capacity(buffer: *const line_sender_buffer) -> size_t {
    unsafe { unwrap_buffer(buffer).capacity() }
}

/// Capture a bookmark for the current buffer state.
///
/// `buffer` must be non-NULL. `out` must be non-NULL on success; passing NULL
/// returns false and sets `err_out` if provided. `err_out` is optional.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_bookmark(
    buffer: *mut line_sender_buffer,
    out: *mut line_sender_bookmark,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_buffer_bookmark `out` must be non-NULL.".to_owned(),
            );
            return false;
        }
        let buffer = unwrap_buffer_mut(buffer);
        let bookmark = bubble_err_to_c!(err_out, buffer.bookmark());
        *out = bookmark.into();
        true
    }
}

/// Rewind the buffer to a previously captured bookmark.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_rewind_to_bookmark(
    buffer: *mut line_sender_buffer,
    bookmark: line_sender_bookmark,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.rewind_to_bookmark(bookmark.into()));
        true
    }
}

/// Clear a previously captured bookmark if it is still current.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_clear_bookmark(
    buffer: *mut line_sender_buffer,
    bookmark: line_sender_bookmark,
) {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        buffer.clear_bookmark(bookmark.into());
    }
}

/// Mark a rewind point.
/// This allows undoing accumulated changes to the buffer for one or more
/// rows by calling `rewind_to_marker`.
/// Any previously stored rewind point will be discarded, including one
/// established by `line_sender_buffer_bookmark`.
/// Once the marker is no longer needed, call `clear_marker`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_set_marker(
    buffer: *mut line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.set_marker());
        true
    }
}

/// Undo all changes since the currently stored rewind point was captured.
///
/// This may rewind a state established by either `line_sender_buffer_set_marker`
/// or `line_sender_buffer_bookmark`.
///
/// As a side-effect, this also clears the stored rewind point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_rewind_to_marker(
    buffer: *mut line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.rewind_to_marker());
        true
    }
}

/// Discard the marker.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_clear_marker(buffer: *mut line_sender_buffer) {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        buffer.clear_marker();
    }
}

/// Remove all accumulated data and prepare the buffer for new lines.
/// This does not affect the buffer's capacity. Any stored rewind point
/// (marker or bookmark) is discarded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_clear(buffer: *mut line_sender_buffer) {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        buffer.clear();
    }
}

/// The current encoded size of the buffered data.
///
/// For ILP buffers this is the exact pending byte length. For QWP/UDP buffers
/// this is a buffered size hint, not the exact size of an eventual datagram.
/// For QWP/WebSocket buffers it is at least the size of the frame that
/// flushing the buffer encodes, unless store-and-forward has fallen back to
/// sending full symbol dictionaries because its symbol side-file could not be
/// opened or rolled back.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_size(buffer: *const line_sender_buffer) -> size_t {
    unsafe {
        let buffer = unwrap_buffer(buffer);
        buffer.len()
    }
}

/// The number of rows accumulated in the buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_row_count(buffer: *const line_sender_buffer) -> size_t {
    unsafe {
        let buffer = unwrap_buffer(buffer);
        buffer.row_count()
    }
}

/// Tell whether the buffer is transactional.
///
/// ILP buffers are transactional iff they contain data for at most one table.
/// QWP/UDP does not support transactional flushes, so QWP buffers always return
/// `false`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_transactional(
    buffer: *const line_sender_buffer,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer(buffer);
        buffer.transactional()
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct line_sender_buffer_view {
    len: size_t,
    buf: *const u8,
}

/// Provides a read-only view into the buffer's bytes content.
///
/// This is only meaningful for ILP buffers, where rows are accumulated in
/// serialized form. For QWP buffers the return value is currently empty because
/// rows are encoded into UDP datagrams only during flush.
///
/// @param[in] buffer Line buffer object.
/// @return A [`line_sender_buffer_view`] struct containing:
/// - `buf`: Immutable pointer to the byte stream
/// - `len`: Exact byte length of the data for ILP, or zero for QWP
///
/// For QWP buffers this returns an empty view with `len == 0` and `buf == NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_peek(
    buffer: *const line_sender_buffer,
) -> line_sender_buffer_view {
    unsafe {
        let buffer = &*buffer;
        let buf: &[u8] = buffer.buffer.as_bytes();
        line_sender_buffer_view {
            len: buf.len(),
            buf: if buf.is_empty() && buffer.empty_peek_buf_is_null {
                ptr::null()
            } else {
                buf.as_ptr()
            },
        }
    }
}

/// Start recording a new row for the given table.
/// @param[in] buffer Line buffer object.
/// @param[in] name Table name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_table(
    buffer: *mut line_sender_buffer,
    name: line_sender_table_name,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.table(name.as_name()));
        true
    }
}

/// Record a symbol value for the given column.
/// For ILP buffers, record all symbol columns before any other column type.
/// QWP buffers allow symbol and non-symbol columns in any order before the
/// designated timestamp.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_symbol(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.symbol(name.as_name(), value.as_str()));
        true
    }
}

/// Record a boolean value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_bool(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: bool,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_bool(name.as_name(), value));
        true
    }
}

/// Record an integer value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i64(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_i64(name.as_name(), value));
        true
    }
}

/// Record a floating-point value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_f64(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: f64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_f64(name.as_name(), value));
        true
    }
}

/// Record an 8-bit signed integer for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i8(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: i8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_i8(name.as_name(), value));
        true
    }
}

/// Record a 16-bit signed integer for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i16(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: i16,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_i16(name.as_name(), value));
        true
    }
}

/// Record a 32-bit signed integer for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i32(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: i32,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_i32(name.as_name(), value));
        true
    }
}

/// Record a 32-bit floating-point value for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_f32(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: f32,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_f32(name.as_name(), value));
        true
    }
}

/// Record a string value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_str(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let value = value.as_str();
        bubble_err_to_c!(err_out, buffer.column_str(name, value));
        true
    }
}

/// Record a decimal string value for the given column.
///
/// When specifying a decimal as a string, use a '.' to separate the whole from the
/// fractional parts. For example, "12.20".
/// Infinity is encoded as "+Infinity" or "-Infinity", while NaN as "NaN".
/// Note that Infinity and NaN values decay to nulls when stored in the database.
///
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] value Column value.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec_str(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: *mut c_char,
    value_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    let buffer = unsafe { unwrap_buffer_mut(buffer) };
    let name = name.as_name();
    if value.is_null() && value_len != 0 {
        if !err_out.is_null() {
            unsafe {
                set_err_out_from_error(
                    err_out,
                    questdb::Error::new(
                        questdb::ErrorCode::InvalidDecimal,
                        "Decimal string pointer is NULL with non-zero length".to_string(),
                    ),
                );
            }
        }
        return false;
    }
    let value: &[u8] = if value_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value as *const u8, value_len) }
    };
    // Basic validation: ensure only numerical characters are present (accepts NaN, Inf[inity], and e-notation)
    for b in value.iter() {
        match b {
            b'0'..=b'9'
            | b'.'
            | b'-'
            | b'+'
            | b'e'
            | b'E'
            | b'N'
            | b'a'
            | b'I'
            | b'n'
            | b'f'
            | b'i'
            | b't'
            | b'y' => {}
            _ => {
                if !err_out.is_null() {
                    unsafe {
                        set_err_out_from_error(
                            err_out,
                            questdb::Error::new(
                                questdb::ErrorCode::InvalidDecimal,
                                format!("Decimal string contains invalid character {:?}", b),
                            ),
                        );
                    }
                }
                return false;
            }
        }
    }
    let value = unsafe { str::from_utf8_unchecked(value) };
    bubble_err_to_c!(
        err_out,
        buffer.column_dec(name, DecimalView::String { value })
    );
    true
}

/// Record a decimal value for the given column.
///
/// There is no equivalent of NaN or Infinity when specifying decimals in binary format.
/// Those special values have no meaning for decimals and should be encoded as nulls instead.
///
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] scale Number of digits after the decimal point
/// @param[in] data Unscaled value in two's complement format, big-endian
/// @param[in] data_len Length of the unscaled value array
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    scale: u32,
    data: *const u8,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let data = if data.is_null() {
            &[]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let decimal = bubble_err_to_c!(err_out, DecimalView::try_new_scaled(scale, data));
        bubble_err_to_c!(err_out, buffer.column_dec(name, decimal));
    }
    true
}

/// Record a 64-bit decimal string value for the given column. QWP-only.
/// Same string format as `line_sender_buffer_column_dec_str`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec64_str(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: *mut c_char,
    value_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    let buffer = unsafe { unwrap_buffer_mut(buffer) };
    let name = name.as_name();
    if value.is_null() && value_len != 0 {
        if !err_out.is_null() {
            unsafe {
                set_err_out_from_error(
                    err_out,
                    questdb::Error::new(
                        questdb::ErrorCode::InvalidDecimal,
                        "Decimal string pointer is NULL with non-zero length".to_string(),
                    ),
                );
            }
        }
        return false;
    }
    let value: &[u8] = if value_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value as *const u8, value_len) }
    };
    let value = match str::from_utf8(value) {
        Ok(value) => value,
        Err(err) => {
            if !err_out.is_null() {
                unsafe {
                    set_err_out_from_error(
                        err_out,
                        questdb::Error::new(
                            questdb::ErrorCode::InvalidDecimal,
                            format!("Decimal string is not valid UTF-8: {err}"),
                        ),
                    );
                }
            }
            return false;
        }
    };
    bubble_err_to_c!(
        err_out,
        buffer.column_dec64(name, DecimalView::String { value })
    );
    true
}

/// Record a 64-bit decimal value for the given column. QWP-only.
/// Same scaled-int format as `line_sender_buffer_column_dec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec64(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    scale: u32,
    data: *const u8,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let data = if data.is_null() {
            &[]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let decimal = bubble_err_to_c!(err_out, DecimalView::try_new_scaled(scale, data));
        bubble_err_to_c!(err_out, buffer.column_dec64(name, decimal));
    }
    true
}

/// Record a 128-bit decimal string value for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec128_str(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: *mut c_char,
    value_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    let buffer = unsafe { unwrap_buffer_mut(buffer) };
    let name = name.as_name();
    if value.is_null() && value_len != 0 {
        if !err_out.is_null() {
            unsafe {
                set_err_out_from_error(
                    err_out,
                    questdb::Error::new(
                        questdb::ErrorCode::InvalidDecimal,
                        "Decimal string pointer is NULL with non-zero length".to_string(),
                    ),
                );
            }
        }
        return false;
    }
    let value: &[u8] = if value_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value as *const u8, value_len) }
    };
    let value = match str::from_utf8(value) {
        Ok(value) => value,
        Err(err) => {
            if !err_out.is_null() {
                unsafe {
                    set_err_out_from_error(
                        err_out,
                        questdb::Error::new(
                            questdb::ErrorCode::InvalidDecimal,
                            format!("Decimal string is not valid UTF-8: {err}"),
                        ),
                    );
                }
            }
            return false;
        }
    };
    bubble_err_to_c!(
        err_out,
        buffer.column_dec128(name, DecimalView::String { value })
    );
    true
}

/// Record a 128-bit decimal value for the given column. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_dec128(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    scale: u32,
    data: *const u8,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let data = if data.is_null() {
            &[]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let decimal = bubble_err_to_c!(err_out, DecimalView::try_new_scaled(scale, data));
        bubble_err_to_c!(err_out, buffer.column_dec128(name, decimal));
    }
    true
}

/// Record a UUID column value. QWP-only.
///
/// The wire encoding writes `lo` (8 bytes LE) followed by `hi` (8 bytes LE).
/// For canonical RFC-4122 bytes, use `qwp_chunk_column_uuid` instead of
/// splitting the bytes into `lo` and `hi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_uuid(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    lo: u64,
    hi: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_uuid(name.as_name(), lo, hi));
        true
    }
}

/// Record a LONG256 column value. QWP-only.
///
/// `value` must point to exactly 32 bytes: four 64-bit limbs encoded
/// little-endian, least-significant limb first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_long256(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: *const u8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if value.is_null() {
            if !err_out.is_null() {
                set_err_out_from_error(
                    err_out,
                    questdb::Error::new(
                        questdb::ErrorCode::InvalidApiCall,
                        "column_long256 value pointer must not be NULL".to_string(),
                    ),
                );
            }
            return false;
        }
        let buffer = unwrap_buffer_mut(buffer);
        let bytes: &[u8; 32] = &*(value as *const [u8; 32]);
        bubble_err_to_c!(err_out, buffer.column_long256(name.as_name(), bytes));
        true
    }
}

/// Record an IPv4 column value. QWP-only.
///
/// `value` is the address packed as a u32 with octet 0 in the high byte:
/// `addr = ((a << 24) | (b << 16) | (c << 8) | d)`. The encoder writes
/// `value.to_le_bytes()` so the wire bytes appear as `[d, c, b, a]`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_ipv4(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: u32,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let addr = std::net::Ipv4Addr::from(value);
        bubble_err_to_c!(err_out, buffer.column_ipv4(name.as_name(), addr));
        true
    }
}

/// Record a DATE column value (milliseconds since the Unix epoch). QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_date(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    millis: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_date(name.as_name(), millis));
        true
    }
}

/// Record a CHAR column value (single UTF-16 code unit). QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_char(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    value: u16,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_char(name.as_name(), value));
        true
    }
}

/// Record a BINARY column value (opaque byte sequence). QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_binary(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    data: *const u8,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let bytes = if data.is_null() {
            &[]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.column_binary(name.as_name(), bytes));
        true
    }
}

/// Record a GEOHASH column value. QWP-only.
///
/// `precision_bits` must be in `1..=60` and is pinned per column. `bits` is a
/// raw pattern and is not checked to be less than `2^precision_bits`.
/// Supplying the wrong precision or a pattern with bits set above it can
/// succeed and store a different GEOHASH or NULL. Only the low
/// `ceil(precision_bits / 8)` bytes are encoded; the exact result is
/// unspecified. This is a semantic data-integrity risk, not a memory-safety
/// risk for an otherwise valid call. The caller must validate `bits`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_geohash(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    bits: u64,
    precision_bits: u8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(
            err_out,
            buffer.column_geohash(name.as_name(), bits, precision_bits)
        );
        true
    }
}

/// Records an int64 multidimensional array with C-major memory layout. QWP-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i64_arr_c_major(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    data: *const i64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let view = match CMajorArrayView::<i64>::new(rank, shape, data, data_len) {
            Ok(value) => value,
            Err(err) => {
                set_err_out_from_error(err_out, err);
                return false;
            }
        };
        bubble_err_to_c!(
            err_out,
            buffer.column_arr::<ColumnName<'_>, CMajorArrayView<'_, i64>, i64>(name, &view)
        );
        true
    }
}

/// Records a float64 multidimensional array with **C-MAJOR memory layout**.
///
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] rank Array dims.
/// @param[in] shape Array shape.
/// @param[in] data Array **first element** data memory ptr.
/// @param[in] data_len Array data length.
/// @param[out] err_out Set on error.
/// # Safety
/// - All pointer parameters must be valid and non-null
/// - shape must point to an array of `rank` integers
/// - data must point to a buffer of size `data_len` f64 elements.
/// - QuestDB server version 9.0.0 or later is required for array support.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_f64_arr_c_major(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    data: *const f64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        let view = match CMajorArrayView::<f64>::new(rank, shape, data, data_len) {
            Ok(value) => value,
            Err(err) => {
                set_err_out_from_error(err_out, err);
                return false;
            }
        };
        bubble_err_to_c!(
            err_out,
            buffer.column_arr::<ColumnName<'_>, CMajorArrayView<'_, f64>, f64>(name, &view)
        );
        true
    }
}

/// Records a float64 multidimensional array with **byte-level strides specification**.
///
/// The `strides` represent byte offsets between elements along each dimension.
///
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] rank Array dims.
/// @param[in] shape Array shape.
/// @param[in] strides Array strides, represent byte offsets between elements along each dimension.
/// @param[in] data Array **first element** data memory ptr.
/// @param[in] data_len Array data element length.
/// @param[out] err_out Set on error.
/// # Safety
/// - All pointer parameters must be valid and non-null
/// - shape must point to an array of `rank` integers
/// - data must point to a buffer of size `data_len` f64 elements.
/// - QuestDB server version 9.0.0 or later is required for array support.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_f64_arr_byte_strides(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    strides: *const isize,
    data: *const f64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        generate_array_dims_branches!(
            f64,
            rank,
            1,
            shape,
            strides,
            data,
            data_len,
            err_out,
            buffer,
            name
            => 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        );
        true
    }
}

/// Records a float64 multidimensional array with **element count stride specification**.
///
/// The `strides` represent element counts between elements along each dimension.
///
/// converted to byte strides using f64 size
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] rank Array dims.
/// @param[in] shape Array shape.
/// @param[in] strides Array strides, represent element counts between elements along each dimension.
/// @param[in] data Array **first element** data memory ptr.
/// @param[in] data_len Array data element length.
/// @param[out] err_out Set on error.
/// # Safety
/// - All pointer parameters must be valid and non-null
/// - shape must point to an array of `rank` integers
/// - data must point to a buffer of size `data_len` f64 elements.
/// - QuestDB server version 9.0.0 or later is required for array support.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_f64_arr_elem_strides(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    strides: *const isize,
    data: *const f64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        generate_array_dims_branches!(
            f64,
            rank,
            8,
            shape,
            strides,
            data,
            data_len,
            err_out,
            buffer,
            name
            => 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        );
        true
    }
}

/// Records an int64 multidimensional array with **byte stride specification**.
/// QWP-only. See `line_sender_buffer_column_f64_arr_byte_strides` for parameter docs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i64_arr_byte_strides(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    strides: *const isize,
    data: *const i64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        generate_array_dims_branches!(
            i64,
            rank,
            1,
            shape,
            strides,
            data,
            data_len,
            err_out,
            buffer,
            name
            => 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        );
        true
    }
}

/// Records an int64 multidimensional array with **element count stride specification**.
/// QWP-only. See `line_sender_buffer_column_f64_arr_elem_strides` for parameter docs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_i64_arr_elem_strides(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    rank: size_t,
    shape: *const usize,
    strides: *const isize,
    data: *const i64,
    data_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let name = name.as_name();
        generate_array_dims_branches!(
            i64,
            rank,
            8,
            shape,
            strides,
            data,
            data_len,
            err_out,
            buffer,
            name
            => 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        );
        true
    }
}

/// Record a nanosecond timestamp value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] nanos The timestamp in nanoseconds before or since the unix epoch.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_ts_nanos(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    nanos: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let timestamp = TimestampNanos::new(nanos);
        bubble_err_to_c!(err_out, buffer.column_ts(name.as_name(), timestamp));
        true
    }
}

/// Record a microsecond timestamp value for the given column.
/// @param[in] buffer Line buffer object.
/// @param[in] name Column name.
/// @param[in] micros The timestamp in microseconds before or since the unix epoch.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_column_ts_micros(
    buffer: *mut line_sender_buffer,
    name: line_sender_column_name,
    micros: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let timestamp = TimestampMicros::new(micros);
        bubble_err_to_c!(err_out, buffer.column_ts(name.as_name(), timestamp));
        true
    }
}

/// Complete the current row with the designated timestamp in nanoseconds.
///
/// After this call, you can start recording the next row by calling
/// `line_sender_buffer_table()` again, or you can send the accumulated batch
/// by calling `line_sender_flush()` or one of its variants.
///
/// If you want to pass the current system timestamp, see
/// `line_sender_now_nanos()`.
///
/// @param[in] buffer Line buffer object.
/// @param[in] epoch_nanos Number of nanoseconds since 1st Jan 1970 UTC.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_at_nanos(
    buffer: *mut line_sender_buffer,
    epoch_nanos: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let timestamp = TimestampNanos::new(epoch_nanos);
        bubble_err_to_c!(err_out, buffer.at(timestamp));
        true
    }
}

/// Complete the current row with the designated timestamp in microseconds.
///
/// After this call, you can start recording the next row by calling
/// `line_sender_buffer_table()` again, or you can send the accumulated batch
/// by calling `line_sender_flush()` or one of its variants.
///
/// If you want to pass the current system timestamp, see
/// `line_sender_now_micros()`.
///
/// @param[in] buffer Line buffer object.
/// @param[in] epoch_micros Number of microseconds since 1st Jan 1970 UTC.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_at_micros(
    buffer: *mut line_sender_buffer,
    epoch_micros: i64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        let timestamp = TimestampMicros::new(epoch_micros);
        bubble_err_to_c!(err_out, buffer.at(timestamp));
        true
    }
}

/// Complete the current row without providing a timestamp. The QuestDB instance
/// will insert its own timestamp.
///
/// Letting the server assign the timestamp can be faster since it a reliable way
/// to avoid out-of-order operations in the database for maximum ingestion
/// throughput. However, it removes the ability to deduplicate rows.
///
/// This is NOT equivalent to calling `line_sender_buffer_at_nanos()` or
/// `line_sender_buffer_at_micros()` with the current time: the QuestDB server
/// will set the timestamp only after receiving the row. If you're flushing
/// infrequently, the server-assigned timestamp may be significantly behind the
/// time the data was recorded in the buffer.
///
/// In almost all cases, you should prefer the `line_sender_buffer_at_*()` functions.
///
/// After this call, you can start recording the next row by calling `table()`
/// again, or you can send the accumulated batch by calling `flush()` or one of
/// its variants.
///
/// @param[in] buffer Line buffer object.
/// @param[out] err_out Set on error.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_at_now(
    buffer: *mut line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer_mut(buffer);
        bubble_err_to_c!(err_out, buffer.at_now());
        true
    }
}

/**
 * Check whether the buffer is ready to be flushed.
 * If this returns false, the buffer is incomplete and cannot be sent,
 * and an error message is set to indicate the problem.
 */
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_check_can_flush(
    buffer: *const line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let buffer = unwrap_buffer(buffer);
        bubble_err_to_c!(err_out, buffer.check_can_flush());
        true
    }
}

/// Accumulates parameters for a new `line_sender` object.
pub struct line_sender_opts(SenderBuilder);

impl line_sender_opts {
    pub(crate) fn builder(&self) -> &SenderBuilder {
        &self.0
    }
}

/// Create a new `line_sender_opts` instance from the given configuration string.
/// The format of the string is: "tcp::addr=host:port;key=value;...;"
/// Instead of "tcp" you can also specify "tcps", "http", and "https".
///
/// The accepted keys match one-for-one with the functions on `line_sender_opts`.
/// For example, this is a valid configuration string:
///
/// "https::addr=host:port;username=alice;password=secret;"
///
/// and there are matching functions `line_sender_opts_username()` and
/// `line_sender_opts_password()`. The value for `addr=` is supplied directly to
/// `line_sender_opts_new`, so there's no function with a matching name.
///
/// For the full list of keys, search this module for `fn line_sender_opts_`.
fn sender_builder_from_env_zeroized() -> Result<SenderBuilder, Error> {
    let conf = zeroize::Zeroizing::new(std::env::var("QDB_CLIENT_CONF").map_err(|e| match e {
        std::env::VarError::NotPresent => Error::new(
            ErrorCode::ConfigError,
            "Environment variable QDB_CLIENT_CONF not set.",
        ),
        std::env::VarError::NotUnicode(_) => Error::new(
            ErrorCode::InvalidUtf8,
            "Environment variable QDB_CLIENT_CONF is set but its value is not valid UTF-8.",
        ),
    })?);
    SenderBuilder::from_conf(conf.as_str())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_from_conf(
    config: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender_opts {
    let config = bubble_err_to_c!(err_out, config.validated_utf8(), ptr::null_mut());
    let builder = bubble_err_to_c!(err_out, SenderBuilder::from_conf(config), ptr::null_mut());
    let builder = with_c_qwp_ws_default_error_handler(builder);
    Box::into_raw(Box::new(line_sender_opts(builder)))
}

/// Create a new `line_sender_opts` instance from the configuration stored in the
/// `QDB_CLIENT_CONF` environment variable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_from_env(
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender_opts {
    let builder = bubble_err_to_c!(err_out, sender_builder_from_env_zeroized(), ptr::null_mut());
    let builder = with_c_qwp_ws_default_error_handler(builder);
    Box::into_raw(Box::new(line_sender_opts(builder)))
}

/// Create a new `line_sender_opts` instance with the given protocol, hostname and
/// port.
/// @param[in] protocol The protocol to use.
/// @param[in] host The QuestDB database host.
/// @param[in] port The QuestDB ILP TCP port.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_new(
    protocol: line_sender_protocol,
    host: line_sender_utf8,
    port: u16,
) -> *mut line_sender_opts {
    let Ok(protocol) = Protocol::try_from(protocol) else {
        return ptr::null_mut();
    };
    let Ok(host) = host.validated_utf8() else {
        return ptr::null_mut();
    };
    let builder = SenderBuilder::new(protocol, host, port);
    let builder = match builder.user_agent(concat!("questdb/c/", env!("CARGO_PKG_VERSION"))) {
        Ok(builder) => builder,
        Err(_) => return ptr::null_mut(),
    };
    let builder = with_c_qwp_ws_default_error_handler(builder);
    Box::into_raw(Box::new(line_sender_opts(builder)))
}

/// Create a new `line_sender_opts` instance with the given protocol, hostname and
/// service name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_new_service(
    protocol: line_sender_protocol,
    host: line_sender_utf8,
    port: line_sender_utf8,
) -> *mut line_sender_opts {
    let Ok(protocol) = Protocol::try_from(protocol) else {
        return ptr::null_mut();
    };
    let Ok(host) = host.validated_utf8() else {
        return ptr::null_mut();
    };
    let Ok(port) = port.validated_utf8() else {
        return ptr::null_mut();
    };
    let builder = SenderBuilder::new(protocol, host, port);
    let builder = match builder.user_agent(concat!("questdb/c/", env!("CARGO_PKG_VERSION"))) {
        Ok(builder) => builder,
        Err(_) => return ptr::null_mut(),
    };
    let builder = with_c_qwp_ws_default_error_handler(builder);
    Box::into_raw(Box::new(line_sender_opts(builder)))
}

/// Select local outbound network "bind" interface.
///
/// This may be relevant if your machine has multiple network interfaces.
///
/// The default is `0.0.0.0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_bind_interface(
    opts: *mut line_sender_opts,
    bind_interface: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, bind_interface, bind_interface) }
}

/// Set the maximum QWP/UDP datagram size in bytes.
///
/// `max_datagram_size` must be between 1 and 65,507 bytes, inclusive. Values
/// outside this range are rejected. The upper bound is the UDP/IPv4 payload
/// limit, not a recommended operating size. The default is 1,400 bytes, leaving
/// room for IPv4 and UDP headers under a common 1,500-byte Ethernet MTU. If you
/// raise this value, keep it within the effective UDP payload budget for the
/// path MTU. Oversized IPv4 packets may be fragmented when fragmentation is
/// allowed, or dropped when it is not; fragmented UDP is fragile because losing
/// any fragment loses the whole datagram.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_max_datagram_size(
    opts: *mut line_sender_opts,
    max_datagram_size: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, max_datagram_size, max_datagram_size) }
}

/// Set the multicast TTL used for QWP/UDP sends.
///
/// The default is 1. Use a value greater than 0 when sending to a multicast
/// address. A value of 0 prevents multicast datagrams from leaving the local
/// host.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_multicast_ttl(
    opts: *mut line_sender_opts,
    multicast_ttl: u32,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, multicast_ttl, multicast_ttl) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_qwpws_progress(
    opts: *mut line_sender_opts,
    progress: line_sender_qwpws_progress,
    err_out: *mut *mut line_sender_error,
) -> bool {
    let progress = match progress {
        line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_BACKGROUND => {
            RustQwpWsProgress::Background
        }
        line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL => RustQwpWsProgress::Manual,
    };
    unsafe { upd_opts!(opts, err_out, qwp_ws_progress, progress) }
}

/// Register a connection lifecycle listener on the sender being built.
/// One `questdb_connection_event` per connection-state transition of the
/// sender's QWP/WebSocket connection, delivered on a dedicated dispatcher
/// thread through a bounded inbox (`inbox_capacity`; `0` = default 64)
/// with a drop-oldest overflow policy. The caller guarantees `user_data`
/// is safe to use from that thread. QWP/WebSocket only; at most one
/// listener per builder.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_connection_event_handler(
    opts: *mut line_sender_opts,
    cb: Option<crate::column_sender::questdb_connection_event_cb>,
    user_data: *mut c_void,
    inbox_capacity: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if opts.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_opts_connection_event_handler requires non-NULL opts".to_string(),
            );
            return false;
        }
        let Some(cb) = cb else {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_opts_connection_event_handler requires non-NULL callback".to_string(),
            );
            return false;
        };
        let builder_ref: &mut SenderBuilder = &mut (*opts).0;
        let current = builder_ref.clone();
        let listener = crate::column_sender::connection_listener_from_c(cb, user_data);
        let new_builder = match current.connection_listener(listener, inbox_capacity) {
            Ok(builder) => builder,
            Err(err) => {
                set_err_out_from_error(err_out, err);
                return false;
            }
        };
        *builder_ref = new_builder;
        true
    }
}

/// Total connection events discarded by the sender listener inbox's
/// drop-oldest policy. `0` for a NULL sender or when no listener is
/// registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_connection_events_dropped(sender: *const line_sender) -> u64 {
    if sender.is_null() {
        return 0;
    }
    unsafe { (*sender).0.connection_events_dropped() }
}

/// Total connection events delivered to the sender listener. `0` for a
/// NULL sender or when no listener is registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_connection_events_delivered(
    sender: *const line_sender,
) -> u64 {
    if sender.is_null() {
        return 0;
    }
    unsafe { (*sender).0.connection_events_delivered() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_qwpws_error_handler(
    opts: *mut line_sender_opts,
    cb: line_sender_qwpws_error_cb,
    user_data: *mut c_void,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if opts.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_opts_qwpws_error_handler requires non-NULL opts".to_string(),
            );
            return false;
        }
        let builder_ref: &mut SenderBuilder = &mut (*opts).0;
        let current = builder_ref.clone();
        let new_builder = match cb {
            Some(cb) => {
                let user_data = user_data as usize;
                current.qwp_ws_error_handler(move |error| {
                    let view = qwp_ws_sender_error_view(error);
                    cb(user_data as *mut c_void, &view);
                })
            }
            None => current.qwp_ws_error_handler(c_default_qwp_ws_error_handler),
        };
        match new_builder {
            Ok(new_builder) => {
                *builder_ref = new_builder;
                true
            }
            Err(err) => {
                set_err_out_from_error(err_out, err);
                false
            }
        }
    }
}

/// Set the username for authentication.
///
/// For TCP, this is the `kid` part of the ECDSA key set.
/// The other fields are `token` `token_x` and `token_y`.
///
/// For HTTP, this is part of basic authentication.
/// See also: `line_sender_opts_password()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_username(
    opts: *mut line_sender_opts,
    username: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, username, username) }
}

/// Set the password for basic HTTP authentication.
/// See also: `line_sender_opts_username()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_password(
    opts: *mut line_sender_opts,
    password: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, password, password) }
}

/// Set the bearer-token authentication parameter for HTTP or QWP/WebSocket,
/// which requires QuestDB Enterprise, or set the ECDSA private key for TCP
/// authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_token(
    opts: *mut line_sender_opts,
    token: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, token, token) }
}

/// Set the ECDSA public key X for TCP authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_token_x(
    opts: *mut line_sender_opts,
    token_x: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, token_x, token_x) }
}

/// Set the ECDSA public key Y for TCP authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_token_y(
    opts: *mut line_sender_opts,
    token_y: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, token_y, token_y) }
}

/// Name the owner of the tables and columns the sender auto-creates, the way
/// `OWNED BY` does in SQL: the server grants them to this user, group or
/// service account instead of the authenticated principal. An external user,
/// such as one authenticated with an OIDC token, must name one of its groups
/// to have tables and columns auto-created at all. Requires QuestDB Enterprise
/// with access control.
///
/// The owner is sent on the WebSocket upgrade of every connection. A server
/// that refuses it fails the connection with `line_sender_error_auth_error`,
/// naming its reason, and one that does not confirm it, as a server without
/// the feature does, with `line_sender_error_protocol_version_error`. A
/// multi-host round fails with the latter only if every configured endpoint
/// answers without a confirmation the sender requires: the owner's, or that of
/// a durable ACK requested with `request_durable_ack`. A 401 or 403 from any
/// endpoint ends the round with `line_sender_error_auth_error`, which is
/// terminal before the sender's first connection and for a pool borrow; once
/// connected, a store-and-forward sender keeps retrying it. If acquiring a
/// replacement credential after a 401 fails, the round ends with the token
/// provider's error instead, ordinarily `line_sender_error_socket_error`.
/// Otherwise the round's error is retryable.
///
/// Equivalent to the `owned_by` connect-string key. QWP/WebSocket only: other
/// protocols, and an empty or blank owner, return a config error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_owned_by(
    opts: *mut line_sender_opts,
    owner: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, owned_by, owner) }
}

/// Sets the ingestion protocol version.
/// - HTTP transport automatically negotiates the protocol version by default(unset, **Strong Recommended**).
///   You can explicitly configure the protocol version to avoid the slight latency cost at connection time.
/// - TCP transport does not negotiate the protocol version and uses [`ProtocolVersion::V1`] by
///   default. You must explicitly set [`ProtocolVersion::V2`] in order to ingest
///   arrays.
///
/// QuestDB server version 9.0.0 or later is required for [`ProtocolVersion::V2`] support
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_protocol_version(
    opts: *mut line_sender_opts,
    version: ProtocolVersion,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, protocol_version, version.into()) }
}

/// Configure how long to wait for messages from the QuestDB server during
/// the TLS handshake and authentication process.
/// The value is in milliseconds, and the default is 15 seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_auth_timeout(
    opts: *mut line_sender_opts,
    timeout_millis: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let timeout = std::time::Duration::from_millis(timeout_millis);
        upd_opts!(opts, err_out, auth_timeout, timeout)
    }
}

/// Set to `false` to disable TLS certificate verification.
/// This should only be used for debugging purposes as it reduces security.
///
/// For testing consider specifying a path to a `.pem` file instead via
/// the `tls_roots` setting.
///
/// Disabling verification is always rejected for `wss::discovery=...` configs.
///
/// On builds without the `insecure-skip-verify` Cargo feature, calling
/// this with `verify=false` returns an `InvalidApiCall` error and leaves
/// the options unchanged. `verify=true` is a no-op (verification is the
/// default).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_tls_verify(
    opts: *mut line_sender_opts,
    verify: bool,
    err_out: *mut *mut line_sender_error,
) -> bool {
    if opts.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_opts_tls_verify requires non-NULL opts".to_string(),
            );
        }
        return false;
    }
    #[cfg(feature = "insecure-skip-verify")]
    {
        unsafe { upd_opts!(opts, err_out, tls_verify, verify) }
    }
    #[cfg(not(feature = "insecure-skip-verify"))]
    {
        if verify {
            true
        } else {
            unsafe {
                set_err_out(
                    err_out,
                    ErrorCode::InvalidApiCall,
                    "tls_verify=false requires the \"insecure-skip-verify\" \
                     Cargo feature, which this build was compiled without"
                        .to_string(),
                );
            }
            false
        }
    }
}

/// Specify where to find the certificate authority used to validate
/// the server's TLS certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_tls_ca(
    opts: *mut line_sender_opts,
    ca: line_sender_ca,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let ca: CertificateAuthority = ca.into();
        upd_opts!(opts, err_out, tls_ca, ca)
    }
}

/// Set the path to a custom root certificate `.pem` file.
/// This is used to validate the server's certificate during the TLS handshake.
///
/// On QWP/WebSocket (`wss::`) the same path may instead point at a JKS
/// or PKCS#12 keystore; pair it with `line_sender_opts_tls_roots_password`
/// to unlock it.
///
/// See notes on how to test with [self-signed
/// certificates](https://github.com/questdb/c-questdb-client/tree/main/tls_certs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_tls_roots(
    opts: *mut line_sender_opts,
    path: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if opts.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_opts_tls_roots requires non-NULL opts".to_string(),
            );
            return false;
        }
        let path = bubble_err_to_c!(err_out, path.validated_utf8(), false);
        let path = PathBuf::from(path);
        upd_opts!(opts, err_out, tls_roots, path)
    }
}

/// Set the password unlocking the JKS / PKCS#12 keystore named by
/// `line_sender_opts_tls_roots`.
///
/// QWP/WebSocket only (`wss::`). Setting this on an ILP/TCP or
/// ILP/HTTP sender returns an `InvalidApiCall` error: those transports
/// read unencrypted PEM via rustls and have no keystore concept.
///
/// With this set, the `tls_roots` file is interpreted as a Java
/// KeyStore (auto-detected: JKS magic `0xFEEDFEED`, or PKCS#12
/// ASN.1 SEQUENCE) and its trusted-certificate entries become the
/// rustls root store. Mirrors the Java reference client's
/// `tls_roots_password` connect-string key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_tls_roots_password(
    opts: *mut line_sender_opts,
    password: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, tls_roots_password, password) }
}

/// Set the maximum buffered size that the client will flush to the server.
/// The default is 100 MiB.
///
/// For ILP this applies to the exact pending byte length. For QWP/UDP this
/// applies to the buffer size hint returned by `line_sender_buffer_size()`. For
/// QWP/WebSocket it caps the exact encoded replay frame: a buffer whose frame
/// fits is never refused for its size. A buffer that needs several frames,
/// which a sender whose server advertised its frame limit sends, is held
/// against it by `line_sender_buffer_size()`, which counts more than the frames
/// take for symbols.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_max_buf_size(
    opts: *mut line_sender_opts,
    max_buf_size: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, max_buf_size, max_buf_size) }
}

/// Ser the maximum length of a table or column name in bytes.
/// The default is 127 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_max_name_len(
    opts: *mut line_sender_opts,
    max_name_len: size_t,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, max_name_len, max_name_len) }
}

/// Set the cumulative duration spent in retries.
/// The value is in milliseconds, and the default is 10 seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_retry_timeout(
    opts: *mut line_sender_opts,
    millis: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let retry_timeout = std::time::Duration::from_millis(millis);
        upd_opts!(opts, err_out, retry_timeout, retry_timeout)
    }
}

/// Cap on per-attempt backoff in the HTTP retry loop, in milliseconds.
/// Default is 1000 ms. The retry loop starts at 10 ms and doubles each
/// attempt up to this cap; the total retry budget is independently
/// bounded by `line_sender_opts_retry_timeout`. ILP-over-HTTP only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_retry_max_backoff(
    opts: *mut line_sender_opts,
    millis: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let retry_max_backoff = std::time::Duration::from_millis(millis);
        upd_opts!(opts, err_out, retry_max_backoff, retry_max_backoff)
    }
}

/// Set the minimum acceptable throughput while sending a buffer to the server.
/// The sender will divide the payload size by this number to determine for how
/// long to keep sending the payload before timing out.
/// The value is in bytes per second, and the default is 100 KiB/s.
/// The timeout calculated from minimum throughput is adedd to the value of
/// `request_timeout`.
///
/// See also: `line_sender_opts_request_timeout()`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_request_min_throughput(
    opts: *mut line_sender_opts,
    bytes_per_sec: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts!(opts, err_out, request_min_throughput, bytes_per_sec) }
}

/// Set the request timeout in milliseconds.
///
/// For ILP over HTTP this is the additional time to wait on top of the budget
/// calculated from `request_min_throughput` (default: 10 seconds).
/// For QWP over WebSocket (`ws::` / `wss::`) this sets the per-request socket
/// and sync timeout (default: 30 seconds).
///
/// See also: `line_sender_opts_request_min_throughput()`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_request_timeout(
    opts: *mut line_sender_opts,
    millis: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let request_timeout = std::time::Duration::from_millis(millis);
        upd_opts!(opts, err_out, request_timeout, request_timeout)
    }
}

/// Set the HTTP user agent. Internal API. Do not use.
#[doc(hidden)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_user_agent(
    opts: *mut line_sender_opts,
    user_agent: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe { upd_opts_utf8!(opts, err_out, user_agent, user_agent) }
}

/// Duplicate the `line_sender_opts` object.
/// Both old and new objects will have to be freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_clone(
    opts: *const line_sender_opts,
) -> *mut line_sender_opts {
    unsafe {
        if opts.is_null() {
            return ptr::null_mut();
        }
        let builder = &(*opts).0;
        let new_builder = builder.clone();
        Box::into_raw(Box::new(line_sender_opts(new_builder)))
    }
}

/// Release the `line_sender_opts` object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_opts_free(opts: *mut line_sender_opts) {
    unsafe {
        if !opts.is_null() {
            drop(Box::from_raw(opts));
        }
    }
}

/// Inserts data into QuestDB via the InfluxDB Line Protocol.
///
/// Batch up rows in a `line_sender_buffer`, then call `line_sender_flush()` or
/// one of its variants with this object to send them.
pub struct line_sender(Sender);

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum line_sender_qwpws_progress {
    LINE_SENDER_QWPWS_PROGRESS_BACKGROUND = 0,
    LINE_SENDER_QWPWS_PROGRESS_MANUAL = 1,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct line_sender_qwpws_fsn {
    has_value: bool,
    value: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum line_sender_qwpws_error_category {
    LINE_SENDER_QWPWS_ERROR_SCHEMA_MISMATCH = 0,
    LINE_SENDER_QWPWS_ERROR_PARSE_ERROR = 1,
    LINE_SENDER_QWPWS_ERROR_INTERNAL_ERROR = 2,
    LINE_SENDER_QWPWS_ERROR_SECURITY_ERROR = 3,
    LINE_SENDER_QWPWS_ERROR_WRITE_ERROR = 4,
    LINE_SENDER_QWPWS_ERROR_NOT_WRITABLE = 5,
    LINE_SENDER_QWPWS_ERROR_PROTOCOL_VIOLATION = 6,
    LINE_SENDER_QWPWS_ERROR_UNKNOWN = 7,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum line_sender_qwpws_error_policy {
    LINE_SENDER_QWPWS_ERROR_RETRIABLE = 0,
    LINE_SENDER_QWPWS_ERROR_RETRIABLE_OTHER = 1,
    LINE_SENDER_QWPWS_ERROR_TERMINAL = 2,
}

pub struct line_sender_qwpws_error {
    category: line_sender_qwpws_error_category,
    applied_policy: line_sender_qwpws_error_policy,
    status: Option<u8>,
    message_sequence: Option<u64>,
    from_fsn: u64,
    to_fsn: u64,
    message: Vec<u8>,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct line_sender_qwpws_error_view {
    category: line_sender_qwpws_error_category,
    /// Policy the sender applied after observing the error. A rejection that
    /// the sender only reports carries the policy of its status, which the
    /// sender does not apply: it neither stops nor reconnects for it. Such are
    /// the rejections of a frame that the server had already answered, and of
    /// a frame of a flush that stopped part way
    /// (`line_sender_error_flush_aborted`), whose frames the sender gives up.
    /// A retriable rejection of a frame that is not in the queue, such as the
    /// symbol-dictionary frame that a reconnect sends first, is reported as
    /// such also when the sender stops for it, after the server has rejected it
    /// too often without progress. The sender then also reports the stop, as a
    /// protocol violation with the terminal policy.
    applied_policy: line_sender_qwpws_error_policy,
    has_status: bool,
    status: u8,
    has_message_sequence: bool,
    message_sequence: u64,
    from_fsn: u64,
    to_fsn: u64,
    message: *const c_char,
    message_len: size_t,
}

impl From<RustQwpWsErrorCategory> for line_sender_qwpws_error_category {
    fn from(category: RustQwpWsErrorCategory) -> Self {
        match category {
            RustQwpWsErrorCategory::SchemaMismatch => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_SCHEMA_MISMATCH
            }
            RustQwpWsErrorCategory::ParseError => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_PARSE_ERROR
            }
            RustQwpWsErrorCategory::InternalError => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_INTERNAL_ERROR
            }
            RustQwpWsErrorCategory::SecurityError => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_SECURITY_ERROR
            }
            RustQwpWsErrorCategory::WriteError => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_WRITE_ERROR
            }
            RustQwpWsErrorCategory::NotWritable => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_NOT_WRITABLE
            }
            RustQwpWsErrorCategory::ProtocolViolation => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_PROTOCOL_VIOLATION
            }
            RustQwpWsErrorCategory::Unknown => {
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_UNKNOWN
            }
            _ => line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_UNKNOWN,
        }
    }
}

impl From<RustQwpWsErrorPolicy> for line_sender_qwpws_error_policy {
    fn from(policy: RustQwpWsErrorPolicy) -> Self {
        match policy {
            RustQwpWsErrorPolicy::Retriable => {
                line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_RETRIABLE
            }
            RustQwpWsErrorPolicy::RetriableOther => {
                line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_RETRIABLE_OTHER
            }
            RustQwpWsErrorPolicy::Terminal => {
                line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL
            }
            _ => line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL,
        }
    }
}

impl From<QwpWsSenderError> for line_sender_qwpws_error {
    fn from(error: QwpWsSenderError) -> Self {
        Self {
            category: error.category.into(),
            applied_policy: error.applied_policy.into(),
            status: error.status,
            message_sequence: error.message_sequence,
            from_fsn: error.from_fsn,
            to_fsn: error.to_fsn,
            message: error.message.unwrap_or_default().into_bytes(),
        }
    }
}

impl line_sender_qwpws_error {
    fn view(&self) -> line_sender_qwpws_error_view {
        let message = if self.message.is_empty() {
            ptr::null()
        } else {
            self.message.as_ptr() as *const c_char
        };
        line_sender_qwpws_error_view {
            category: self.category,
            applied_policy: self.applied_policy,
            has_status: self.status.is_some(),
            status: self.status.unwrap_or(0),
            has_message_sequence: self.message_sequence.is_some(),
            message_sequence: self.message_sequence.unwrap_or(0),
            from_fsn: self.from_fsn,
            to_fsn: self.to_fsn,
            message,
            message_len: self.message.len(),
        }
    }
}

fn qwp_ws_sender_error_view(error: &QwpWsSenderError) -> line_sender_qwpws_error_view {
    let message = error.message.as_deref();
    let message_ptr = message.map_or(ptr::null(), |message| {
        if message.is_empty() {
            ptr::null()
        } else {
            message.as_ptr() as *const c_char
        }
    });
    line_sender_qwpws_error_view {
        category: error.category.into(),
        applied_policy: error.applied_policy.into(),
        has_status: error.status.is_some(),
        status: error.status.unwrap_or(0),
        has_message_sequence: error.message_sequence.is_some(),
        message_sequence: error.message_sequence.unwrap_or(0),
        from_fsn: error.from_fsn,
        to_fsn: error.to_fsn,
        message: message_ptr,
        message_len: message.map_or(0, |message| message.len()),
    }
}

fn c_default_qwp_ws_error_handler(error: &QwpWsSenderError) {
    let level = if error.applied_policy == RustQwpWsErrorPolicy::Terminal {
        "ERROR"
    } else {
        "WARN"
    };
    let status = error
        .status
        .map(|status| format!("0x{status:02x}"))
        .unwrap_or_else(|| "none".to_string());
    let sequence = error
        .message_sequence
        .map(|sequence| sequence.to_string())
        .unwrap_or_else(|| "none".to_string());
    eprintln!(
        "[questdb {level}] QWP/WebSocket server rejected batch category={:?} policy={:?} status={} fsn=[{},{}] seq={} msg={}",
        error.category,
        error.applied_policy,
        status,
        error.from_fsn,
        error.to_fsn,
        sequence,
        error.message.as_deref().unwrap_or("")
    );
}

fn with_c_qwp_ws_default_error_handler(builder: SenderBuilder) -> SenderBuilder {
    builder
        .qwp_ws_error_handler(c_default_qwp_ws_error_handler)
        .expect("installing C default QWP/WebSocket error handler must not fail")
}

pub type line_sender_qwpws_error_cb =
    Option<unsafe extern "C" fn(*mut c_void, *const line_sender_qwpws_error_view)>;

impl line_sender_qwpws_fsn {
    fn from_option(fsn: Option<u64>) -> Self {
        Self {
            has_value: fsn.is_some(),
            value: fsn.unwrap_or(0),
        }
    }
}

unsafe fn qwpws_line_sender_ref<'a>(
    sender: *const line_sender,
    err_out: *mut *mut line_sender_error,
    function: &str,
) -> Option<&'a Sender> {
    if sender.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{function} requires a non-NULL sender"),
            );
        }
        return None;
    }
    Some(unsafe { &(*sender).0 })
}

unsafe fn qwpws_line_sender_mut<'a>(
    sender: *mut line_sender,
    err_out: *mut *mut line_sender_error,
    function: &str,
) -> Option<&'a mut Sender> {
    if sender.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{function} requires a non-NULL sender"),
            );
        }
        return None;
    }
    Some(unsafe { &mut (*sender).0 })
}

unsafe fn qwpws_buffer_ptr_ref<'a>(
    buffer: *const line_sender_buffer,
    err_out: *mut *mut line_sender_error,
    function: &str,
) -> Option<&'a Buffer> {
    if buffer.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{function} requires a non-NULL buffer"),
            );
        }
        return None;
    }
    Some(unsafe { &(*buffer).buffer })
}

unsafe fn qwpws_buffer_ptr_mut<'a>(
    buffer: *mut line_sender_buffer,
    err_out: *mut *mut line_sender_error,
    function: &str,
) -> Option<&'a mut Buffer> {
    if buffer.is_null() {
        unsafe {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{function} requires a non-NULL buffer"),
            );
        }
        return None;
    }
    Some(unsafe { &mut (*buffer).buffer })
}

/// Create a new line sender instance from the given options object.
///
/// In the case of TCP, this synchronously establishes the TCP connection, and
/// returns once the connection is fully established. If the connection
/// requires authentication or TLS, these will also be completed before
/// returning.
///
/// The sender should be accessed by only a single thread a time.
///
/// @param[in] opts Options for the connection. Must be non-NULL.
/// The caller retains ownership of `opts` and must release it with
/// `line_sender_opts_free` when it is no longer needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_build(
    opts: *const line_sender_opts,
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender {
    unsafe {
        if opts.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_build requires non-NULL opts".to_string(),
            );
            return ptr::null_mut();
        }
        let builder = &(*opts).0;
        let sender = bubble_err_to_c!(err_out, builder.build(), ptr::null_mut());
        Box::into_raw(Box::new(line_sender(sender)))
    }
}

/// Create a new line sender instance from the given configuration string.
/// The format of the string is: "tcp::addr=host:port;key=value;...;"
/// Instead of "tcp" you can also specify "tcps", "http", and "https".
///
/// The accepted keys match one-for-one with the functions on `line_sender_opts`.
/// For example, this is a valid configuration string:
///
/// "https::addr=host:port;username=alice;password=secret;"
///
/// and there are matching functions `line_sender_opts_username()` and
/// `line_sender_opts_password()`. The value for `addr=` is supplied directly to
/// `line_sender_opts_new`, so there's no function with a matching name.
///
/// For the full list of keys, search this header for `bool line_sender_opts_`.
///
/// In the case of TCP, this synchronously establishes the TCP connection, and
/// returns once the connection is fully established. If the connection
/// requires authentication or TLS, these will also be completed before
/// returning.
///
/// The sender should be accessed by only a single thread a time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_from_conf(
    config: line_sender_utf8,
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender {
    let config = bubble_err_to_c!(err_out, config.validated_utf8(), ptr::null_mut());
    let builder = bubble_err_to_c!(err_out, SenderBuilder::from_conf(config), ptr::null_mut());
    let builder = bubble_err_to_c!(
        err_out,
        builder.user_agent(concat!("questdb/c/", env!("CARGO_PKG_VERSION"))),
        ptr::null_mut()
    );
    let builder = with_c_qwp_ws_default_error_handler(builder);
    let sender = bubble_err_to_c!(err_out, builder.build(), ptr::null_mut());
    Box::into_raw(Box::new(line_sender(sender)))
}

/// Create a new `line_sender` instance from the configuration stored in the
/// `QDB_CLIENT_CONF` environment variable.
///
/// In the case of TCP, this synchronously establishes the TCP connection, and
/// returns once the connection is fully established. If the connection
/// requires authentication or TLS, these will also be completed before
/// returning.
///
/// The sender should be accessed by only a single thread a time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_from_env(
    err_out: *mut *mut line_sender_error,
) -> *mut line_sender {
    let builder = bubble_err_to_c!(err_out, sender_builder_from_env_zeroized(), ptr::null_mut());
    let builder = bubble_err_to_c!(
        err_out,
        builder.user_agent(concat!("questdb/c/", env!("CARGO_PKG_VERSION"))),
        ptr::null_mut()
    );
    let builder = with_c_qwp_ws_default_error_handler(builder);
    let sender = bubble_err_to_c!(err_out, builder.build(), ptr::null_mut());
    Box::into_raw(Box::new(line_sender(sender)))
}

unsafe fn unwrap_sender<'a>(sender: *const line_sender) -> &'a Sender {
    unsafe { &(*sender).0 }
}

unsafe fn unwrap_sender_mut<'a>(sender: *mut line_sender) -> &'a mut Sender {
    unsafe { &mut (*sender).0 }
}

/// Return the sender's configured transport protocol.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_get_protocol(
    sender: *const line_sender,
) -> line_sender_protocol {
    unsafe { unwrap_sender(sender).protocol().into() }
}

/// Returns the sender's ILP protocol version
///
/// This is meaningful for ILP senders. For protocol-neutral inspection, use
/// [`line_sender_get_protocol`]. Do not use this value to construct QWP/UDP
/// buffers; use [`line_sender_buffer_new_for_sender`] instead.
/// For QWP/UDP senders this reports the QWP datagram version, currently
/// represented as [`ProtocolVersion::V1`]; it is not an ILP feature version.
///
/// - Explicitly set version, or
/// - Auto-detected during HTTP transport, or
/// - [`ProtocolVersion::V1`] for TCP transport.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_get_protocol_version(
    sender: *const line_sender,
) -> ProtocolVersion {
    unsafe { unwrap_sender(sender).protocol_version().into() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_get_max_name_len(sender: *const line_sender) -> size_t {
    unsafe { unwrap_sender(sender).max_name_len() }
}

/// Construct a [`line_sender_buffer`] using the sender's protocol settings.
///
/// This is the preferred protocol-neutral buffer constructor. It may produce a
/// different buffer implementation than `line_sender_buffer_new(...)`, for
/// example when the sender uses QWP-over-UDP.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_buffer_new_for_sender(
    sender: *const line_sender,
) -> *mut line_sender_buffer {
    unsafe {
        let sender = unwrap_sender(sender);
        let buffer = sender.new_buffer();
        let empty_peek_buf_is_null = matches!(
            sender.protocol(),
            Protocol::Udp | Protocol::Ws | Protocol::Wss
        );
        Box::into_raw(Box::new(line_sender_buffer {
            buffer,
            empty_peek_buf_is_null,
        }))
    }
}

/// Tell whether the sender is no longer usable and must be closed.
/// Returns true after an unrecoverable failure. For ILP-over-TCP this is any
/// socket error. For QWP/WebSocket this also covers a server rejection or
/// protocol violation that latches the publication lifecycle to its terminal
/// state, and a flush that failed with `line_sender_error_flush_aborted`: that
/// sender takes no more flushes, and still delivers the ones before the failed
/// one until it is closed. ILP-over-HTTP and QWP/UDP never transition into a
/// permanently-unusable state and always return false.
/// @param[in] sender Line sender object.
/// @return true if an error occurred with a sender and it must be closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_must_close(sender: *const line_sender) -> bool {
    unsafe { unwrap_sender(sender).must_close() }
}

/// Close the connection. Does not flush. Non-idempotent.
/// @param[in] sender Line sender object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_close(sender: *mut line_sender) {
    unsafe {
        if !sender.is_null() {
            drop(Box::from_raw(sender));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_flush_and_get_fsn(
    sender: *mut line_sender,
    buffer: *mut line_sender_buffer,
    fsn_out: *mut line_sender_qwpws_fsn,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if fsn_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_flush_and_get_fsn requires non-NULL fsn_out".to_string(),
            );
            return false;
        }
        let Some(sender) =
            qwpws_line_sender_mut(sender, err_out, "line_sender_qwpws_flush_and_get_fsn")
        else {
            return false;
        };
        let Some(buffer) =
            qwpws_buffer_ptr_mut(buffer, err_out, "line_sender_qwpws_flush_and_get_fsn")
        else {
            return false;
        };
        match sender.flush_and_get_fsn(buffer) {
            Ok(fsn) => {
                *fsn_out = line_sender_qwpws_fsn::from_option(fsn);
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_flush_and_keep_and_get_fsn(
    sender: *mut line_sender,
    buffer: *const line_sender_buffer,
    fsn_out: *mut line_sender_qwpws_fsn,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if fsn_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_flush_and_keep_and_get_fsn requires non-NULL fsn_out"
                    .to_string(),
            );
            return false;
        }
        let Some(sender) = qwpws_line_sender_mut(
            sender,
            err_out,
            "line_sender_qwpws_flush_and_keep_and_get_fsn",
        ) else {
            return false;
        };
        let Some(buffer) = qwpws_buffer_ptr_ref(
            buffer,
            err_out,
            "line_sender_qwpws_flush_and_keep_and_get_fsn",
        ) else {
            return false;
        };
        match sender.flush_and_keep_and_get_fsn(buffer) {
            Ok(fsn) => {
                *fsn_out = line_sender_qwpws_fsn::from_option(fsn);
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_drive_once(
    sender: *mut line_sender,
    progressed_out: *mut bool,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if progressed_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_drive_once requires non-NULL progressed_out".to_string(),
            );
            return false;
        }
        let Some(sender) = qwpws_line_sender_mut(sender, err_out, "line_sender_qwpws_drive_once")
        else {
            return false;
        };
        match sender.drive_once() {
            Ok(progressed) => {
                *progressed_out = progressed;
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_published_fsn(
    sender: *const line_sender,
    fsn_out: *mut line_sender_qwpws_fsn,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if fsn_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_published_fsn requires non-NULL fsn_out".to_string(),
            );
            return false;
        }
        let Some(sender) =
            qwpws_line_sender_ref(sender, err_out, "line_sender_qwpws_published_fsn")
        else {
            return false;
        };
        match sender.published_fsn() {
            Ok(fsn) => {
                *fsn_out = line_sender_qwpws_fsn::from_option(fsn);
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_acked_fsn(
    sender: *const line_sender,
    fsn_out: *mut line_sender_qwpws_fsn,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if fsn_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_acked_fsn requires non-NULL fsn_out".to_string(),
            );
            return false;
        }
        let Some(sender) = qwpws_line_sender_ref(sender, err_out, "line_sender_qwpws_acked_fsn")
        else {
            return false;
        };
        match sender.acked_fsn() {
            Ok(fsn) => {
                *fsn_out = line_sender_qwpws_fsn::from_option(fsn);
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

/// Acknowledgement level for QWP/WebSocket wait/sync APIs. The FFI takes a
/// `uint32_t` so invalid values can be rejected as API errors.
#[allow(non_upper_case_globals)]
pub const qwpws_ack_level_ok: u32 = 0;
#[allow(non_upper_case_globals)]
pub const qwpws_ack_level_durable: u32 = 1;
#[allow(non_upper_case_globals)]
pub const qwpws_ack_level_local_durable: u32 = 2;

/// Wait until every QWP/WebSocket frame published so far on `sender` reaches
/// `ack_level` (a `qwpws_ack_level_*` value). This is the
/// row-major counterpart to the column-major `qwp_sender_wait`.
///
/// `timeout_millis` is a no-progress deadline (it fires only if the ack
/// watermark fails to advance for that long); `0` waits indefinitely.
/// `qwpws_ack_level_durable` requires QuestDB Enterprise and the sender to be
/// opened with `request_durable_ack=on`, `replicated`, or `local,replicated`;
/// `qwpws_ack_level_local_durable` requires a server running
/// `cairo.commit.mode=adaptive` and `request_durable_ack=local`. Otherwise
/// this returns `line_sender_error_invalid_api_call` even when nothing has
/// been published.
///
/// Returns `true` once the boundary is acknowledged. Returns `false` and sets
/// `err_out` on the no-progress timeout (`line_sender_error_failover_retry`), a
/// server rejection, a transport failure, or an invalid `ack_level`. With
/// nothing published yet it succeeds immediately.
///
/// After a flush that failed with `line_sender_error_flush_aborted` the wait
/// covers the frames published before that flush, and succeeds once they reach
/// `ack_level`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_wait(
    sender: *mut line_sender,
    ack_level: u32,
    timeout_millis: u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let ack_level = match ack_level {
            value if value == qwpws_ack_level_ok => questdb::ingress::AckLevel::Ok,
            value if value == qwpws_ack_level_durable => questdb::ingress::AckLevel::Durable,
            value if value == qwpws_ack_level_local_durable => {
                questdb::ingress::AckLevel::LocalDurable
            }
            other => {
                set_err_out(
                    err_out,
                    ErrorCode::InvalidApiCall,
                    format!(
                        "line_sender_qwpws_wait: invalid ack_level {other} (expected 0, 1, or 2)"
                    ),
                );
                return false;
            }
        };
        let Some(sender) = qwpws_line_sender_mut(sender, err_out, "line_sender_qwpws_wait") else {
            return false;
        };
        match sender.wait(ack_level, Duration::from_millis(timeout_millis)) {
            Ok(()) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_poll_error(
    sender: *mut line_sender,
    error_out: *mut *mut line_sender_qwpws_error,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if error_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_poll_error requires non-NULL error_out".to_string(),
            );
            return false;
        }
        *error_out = ptr::null_mut();
        let Some(sender) = qwpws_line_sender_mut(sender, err_out, "line_sender_qwpws_poll_error")
        else {
            return false;
        };
        match sender.poll_qwp_ws_error() {
            Ok(Some(error)) => {
                *error_out = Box::into_raw(Box::new(error.into()));
                true
            }
            Ok(None) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_error_get_view(
    error: *const line_sender_qwpws_error,
) -> line_sender_qwpws_error_view {
    let Some(error) = (unsafe { error.as_ref() }) else {
        return line_sender_qwpws_error_view {
            category: line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_UNKNOWN,
            applied_policy: line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL,
            has_status: false,
            status: 0,
            has_message_sequence: false,
            message_sequence: 0,
            from_fsn: 0,
            to_fsn: 0,
            message: ptr::null(),
            message_len: 0,
        };
    };
    error.view()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_error_qwpws_get_view(
    error: *const line_sender_error,
    view_out: *mut line_sender_qwpws_error_view,
) -> bool {
    if error.is_null() || view_out.is_null() {
        return false;
    }
    let Some(qwp_ws_error) = (unsafe { (*error).qwp_ws_error.as_ref() }) else {
        return false;
    };
    unsafe {
        *view_out = qwp_ws_sender_error_view(qwp_ws_error);
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_error_free(error: *mut line_sender_qwpws_error) {
    unsafe {
        if !error.is_null() {
            drop(Box::from_raw(error));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_errors_dropped(
    sender: *const line_sender,
    dropped_out: *mut u64,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if dropped_out.is_null() {
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                "line_sender_qwpws_errors_dropped requires non-NULL dropped_out".to_string(),
            );
            return false;
        }
        let Some(sender) =
            qwpws_line_sender_ref(sender, err_out, "line_sender_qwpws_errors_dropped")
        else {
            return false;
        };
        match sender.qwp_ws_errors_dropped() {
            Ok(dropped) => {
                *dropped_out = dropped;
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_effective_frame_cap(
    sender: *const line_sender,
    cap_out: *mut usize,
    server_cap_known_out: *mut bool,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        if cap_out.is_null() || server_cap_known_out.is_null() {
            let output = if cap_out.is_null() {
                "cap_out"
            } else {
                "server_cap_known_out"
            };
            set_err_out(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("line_sender_qwpws_effective_frame_cap requires non-NULL {output}"),
            );
            return false;
        }
        let Some(sender) =
            qwpws_line_sender_ref(sender, err_out, "line_sender_qwpws_effective_frame_cap")
        else {
            return false;
        };
        match sender.effective_frame_cap() {
            Ok((cap, server_cap_known)) => {
                *cap_out = cap;
                *server_cap_known_out = server_cap_known;
                true
            }
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_qwpws_close_drain(
    sender: *mut line_sender,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let Some(sender) = qwpws_line_sender_mut(sender, err_out, "line_sender_qwpws_close_drain")
        else {
            return false;
        };
        match sender.close_drain() {
            Ok(()) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

/// Send the given buffer of rows to the QuestDB server, clearing the buffer.
///
/// After this function returns, the buffer is empty and ready for the next batch.
/// If you want to preserve the buffer contents, call `line_sender_flush_and_keep`.
/// If you want to ensure the flush is transactional, call
/// `line_sender_flush_and_keep_with_flags`.
///
/// With ILP-over-HTTP, this function sends an HTTP request and waits for the
/// response. If the server responds with an error, it returns a descriptive error.
/// In the case of a network error, it retries until it has exhausted the retry time
/// budget.
///
/// With ILP-over-TCP, the function blocks only until the buffer is flushed to the
/// underlying OS-level network socket, without waiting to actually send it to the
/// server. In the case of an error, the server will quietly disconnect: consult the
/// server logs for error messages.
///
/// With QWP-over-UDP, the function sends one or more UDP datagrams and returns
/// local socket errors only. A successful return does not guarantee delivery, and
/// when a flush spans multiple datagrams there is no all-or-nothing guarantee for
/// the logical batch.
///
/// HTTP should be the first choice, but use TCP if you need to continuously send
/// data to the server at a high rate.
///
/// To improve the HTTP performance, send larger buffers (with more rows), and
/// consider parallelizing writes using multiple senders from multiple threads.
///
/// @param[in] sender Line sender object.
/// @param[in] buffer Line buffer object.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_flush(
    sender: *mut line_sender,
    buffer: *mut line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let sender = unwrap_sender_mut(sender);
        let buffer = unwrap_buffer_mut(buffer);
        match sender.flush(buffer) {
            Ok(()) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

/// Send the given buffer of rows to the QuestDB server.
///
/// All the data stays in the buffer. Clear the buffer before starting a new batch.
///
/// To send and clear in one step, call `line_sender_flush` instead. Also, see the docs
/// on that function for more important details on flushing.
/// @param[in] sender Line sender object.
/// @param[in] buffer Line buffer object.
/// @return true on success, false on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_flush_and_keep(
    sender: *mut line_sender,
    buffer: *const line_sender_buffer,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let sender = unwrap_sender_mut(sender);
        let buffer = unwrap_buffer(buffer);
        match sender.flush_and_keep(buffer) {
            Ok(()) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

/// Send the batch of rows in the buffer to the QuestDB server, and, if the parameter
/// `transactional` is true, ensure the flush will be transactional.
///
/// A flush is transactional iff all the rows belong to the same table. This allows
/// QuestDB to treat the flush as a single database transaction, because it doesn't
/// support transactions spanning multiple tables. Additionally, only ILP-over-HTTP
/// supports transactional flushes; QWP/UDP is a best-effort datagram transport and
/// has no flush-level atomicity guarantee.
///
/// If the flush wouldn't be transactional, this function returns an error and
/// doesn't flush any data.
///
/// The function sends an HTTP request and waits for the response. If the server
/// responds with an error, it returns a descriptive error. In the case of a network
/// error, it retries until it has exhausted the retry time budget.
///
/// All the data stays in the buffer. Clear the buffer before starting a new batch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_flush_and_keep_with_flags(
    sender: *mut line_sender,
    buffer: *const line_sender_buffer,
    transactional: bool,
    err_out: *mut *mut line_sender_error,
) -> bool {
    unsafe {
        let sender = unwrap_sender_mut(sender);
        let buffer = unwrap_buffer(buffer);
        match sender.flush_and_keep_with_flags(buffer, transactional) {
            Ok(()) => true,
            Err(err) => {
                set_err_out_from_sender_error(err_out, sender, err);
                false
            }
        }
    }
}

/// Get the current time in nanoseconds since the Unix epoch (UTC).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_now_nanos() -> i64 {
    TimestampNanos::now().as_i64()
}

/// Get the current time in microseconds since the Unix epoch (UTC).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn line_sender_now_micros() -> i64 {
    TimestampMicros::now().as_i64()
}

use crate::ndarr::CMajorArrayView;
#[cfg(feature = "confstr-ffi")]
use questdb_confstr_ffi::questdb_conf_str_parse_err;

#[cfg(feature = "confstr-ffi")]
/// A build system hack.
/// Without this, the `questdb-confstr-ffi` crate dependency is not
/// included in the final binary.
/// This is because otherwise `cargo` will optimise out the dependency.
pub unsafe fn _build_system_hack(err: *mut questdb_conf_str_parse_err) {
    unsafe {
        use questdb_confstr_ffi::questdb_conf_str_parse_err_free;
        questdb_conf_str_parse_err_free(err);
    }
}

// Crate is `panic = "abort"`; `catch_unwind` would be a no-op in
// shipped builds and harms `cargo test` diagnostics. Version-specific
// validation happens up-front in every guarded Arrow import entry point.

// Bounds for the pre-walk that protects `arrow::ffi::from_ffi` against
// adversarial FFI input. Three independent caps:
//   * `MAX_ARROW_SCHEMA_DEPTH` bounds recursion depth (children + dictionary
//     chain). arrow-rs unrolls both onto the host stack; without this cap
//     a deep schema would stack-overflow inside `from_ffi`.
//   * `MAX_ARROW_TOP_LEVEL_COLUMNS` bounds the only supported multi-child
//     shape, the root record-batch Struct envelope.
//   * `MAX_ARROW_SCHEMA_TOTAL_NODES` bounds the whole tree (depth × breadth
//     would otherwise be combinatorial under shared children / cyclic DAGs).
#[cfg(feature = "arrow")]
const MAX_ARROW_SCHEMA_DEPTH: usize = 64;
#[cfg(feature = "arrow")]
const MAX_ARROW_TOP_LEVEL_COLUMNS: i64 = 4_095;
#[cfg(feature = "arrow")]
const MAX_ARROW_SCHEMA_TOTAL_NODES: usize = 4_096;
// Arrow 59 view layouts have three fixed slots plus at most thirteen
// variadic data slots. Fixed layouts use their exact, smaller counts.
#[cfg(feature = "arrow")]
const MAX_ARROW_ARRAY_N_BUFFERS_PER_NODE: i64 = 16;
// `arrow::ffi::from_ffi` reads `(*a).length` as i64 and casts to
// usize before the inner crate gets to check the row cap, so a
// negative or `i64::MAX` length must be rejected here. Anchored on
// the shared `MAX_CHUNK_ROWS` constant so the two crates cannot
// drift.
#[cfg(feature = "arrow")]
const MAX_ARROW_ARRAY_LENGTH: i64 = questdb::ingress::column_sender::MAX_CHUNK_ROWS as i64;
// `FFI_ArrowSchema::metadata()` reads the leading entry count straight from
// the producer blob and feeds it to `HashMap::with_capacity` — an unbounded
// `i32` there is a multi-gigabyte allocation that aborts the `panic = "abort"`
// crate from ~4 bytes of input. Bound it before any node is converted.
#[cfg(feature = "arrow")]
const MAX_ARROW_SCHEMA_METADATA_ENTRIES: i32 = 65_536;
// `Field::try_from` copies every metadata key and value into owned strings,
// once for each field whose schema node references the blob. Counting each
// reference against one schema-wide budget bounds those copies, whether the
// bytes sit in one large blob (polars stores every `Enum` category in its
// field's metadata) or are spread across many fields.
#[cfg(feature = "arrow")]
const MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES: i64 = 64 * 1024 * 1024;

#[cfg(feature = "arrow")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArrowImportRootKind {
    /// The `+s` root, when present, is the record-batch envelope. A non-Struct
    /// root retains the existing one-column record-batch behavior.
    RecordBatchEnvelope,
    /// The root is itself a column. In particular, `+s` is an unsupported
    /// Struct column rather than an envelope.
    Column,
}

// Residual trust boundary: the Arrow C Data Interface carries no allocation
// lengths for child-pointer arrays, buffer-pointer arrays, metadata, format or
// name strings. The preflight bounds and validates exposed structural values
// before the Arrow 59 operations it models, but producer pointers must remain
// valid, correctly allocated and stable until their release callback runs.
#[cfg(feature = "arrow")]
fn arrow_ingest_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ArrowIngest, msg.into())
}

#[cfg(feature = "arrow")]
fn arrow_unsupported_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::ArrowUnsupportedColumnKind, msg.into())
}

// Pending DFS entries carry only their incoming edge, never a borrow of the
// current path. Popping a sibling truncates the previous branch to its parent;
// the shared breadcrumbs grow only with depth, not with the number of columns.
#[cfg(feature = "arrow")]
#[derive(Clone, Copy)]
enum ArrowPathSegment {
    Child(usize),
    Dictionary,
}

#[cfg(feature = "arrow")]
struct ArrowPath<'a>(&'a [ArrowPathSegment]);

#[cfg(feature = "arrow")]
impl std::fmt::Display for ArrowPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("root")?;
        for segment in self.0 {
            match segment {
                ArrowPathSegment::Child(index) => write!(f, ".children[{index}]")?,
                ArrowPathSegment::Dictionary => f.write_str(".dictionary")?,
            }
        }
        Ok(())
    }
}

#[cfg(feature = "arrow")]
fn arrow_path_at_depth(
    breadcrumbs: &mut Vec<ArrowPathSegment>,
    depth: usize,
    segment: Option<ArrowPathSegment>,
) -> questdb::Result<ArrowPath<'_>> {
    breadcrumbs.truncate(depth.saturating_sub(1));
    if let Some(segment) = segment {
        // Same fallible reservation policy as the pending traversal stack.
        unsafe { try_reserve_one(breadcrumbs)? };
        breadcrumbs.push(segment);
    }
    Ok(ArrowPath(breadcrumbs))
}

// Read the producer-owned format string after its pointer check. The bounded
// structural whitelist below handles arity and traversal; arrow-rs's own
// `DataType::try_from` still performs the complete semantic parse.
#[cfg(feature = "arrow")]
unsafe fn arrow_format_str<'a>(
    s: *const arrow::ffi::FFI_ArrowSchema,
    path: &(impl std::fmt::Display + ?Sized),
) -> questdb::Result<&'a str> {
    unsafe {
        let p = (*s).format;
        if p.is_null() {
            return Err(arrow_ingest_err(format!(
                "Arrow schema {path}: format pointer is NULL"
            )));
        }
        // RAW-READ AUDIT: NULL is rejected above; termination and allocation
        // remain producer-memory obligations because the ABI exposes no size.
        let cstr = std::ffi::CStr::from_ptr(p);
        cstr.to_str().map_err(|_| {
            arrow_ingest_err(format!("Arrow schema {path}: format string is not UTF-8"))
        })
    }
}

// `FFI_ArrowSchema::name()` in arrow-schema 59 calls `.expect("non-utf8
// as name")` on every import, and `TryFrom<&FFI_ArrowSchema> for Field`
// invokes it unconditionally. Under `panic = "abort"` an invalid byte in
// `name` from an Arrow producer aborts the host. NULL is allowed (treated
// as empty string by arrow-rs); only reject non-UTF-8.
#[cfg(feature = "arrow")]
unsafe fn validate_name_str<'a>(
    s: *const arrow::ffi::FFI_ArrowSchema,
    path: &(impl std::fmt::Display + ?Sized),
) -> questdb::Result<Option<&'a str>> {
    unsafe {
        let p = (*s).name;
        if p.is_null() {
            return Ok(None);
        }
        // RAW-READ AUDIT: NULL is allowed above; termination and allocation
        // remain producer-memory obligations because the ABI exposes no size.
        let cstr = std::ffi::CStr::from_ptr(p);
        let name = cstr
            .to_str()
            .map_err(|_| arrow_ingest_err(format!("Arrow schema {path}: name is not UTF-8")))?;
        Ok(Some(name))
    }
}

#[cfg(feature = "arrow")]
struct ArrowMetadataBudget {
    charged_bytes: i64,
    // Set once any field carries polars `Enum` categories, so the
    // over-budget diagnostic can name the likely cause whichever field
    // crosses the limit.
    polars_enum_seen: bool,
}

#[cfg(feature = "arrow")]
impl ArrowMetadataBudget {
    fn new() -> questdb::Result<Self> {
        Ok(Self {
            charged_bytes: 0,
            polars_enum_seen: false,
        })
    }

    /// `name` only enriches the over-budget diagnostic.
    fn charge_advance(
        &mut self,
        path: &(impl std::fmt::Display + ?Sized),
        name: Option<&str>,
        cursor: i64,
        amount: i64,
    ) -> questdb::Result<i64> {
        let end = cursor.checked_add(amount).ok_or_else(|| {
            arrow_ingest_err(format!(
                "Arrow schema {path}: metadata cursor arithmetic overflows"
            ))
        })?;
        let total = self.charged_bytes.checked_add(amount).ok_or_else(|| {
            arrow_ingest_err(format!(
                "Arrow schema {path}: schema metadata byte count overflows"
            ))
        })?;
        if total > MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES {
            let field = match name {
                Some(name) => format!("field {name:?}"),
                None => "this field".to_string(),
            };
            let hint = if self.polars_enum_seen {
                POLARS_ENUM_METADATA_HINT
            } else {
                ""
            };
            return Err(arrow_ingest_err(format!(
                "Arrow schema {path}: schema metadata exceeds {} bytes ({} MiB) summed \
                 over all fields; {field} would bring it to at least {total} bytes. \
                 A metadata blob counts once for each field that references it.{hint}",
                MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES,
                MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES / (1024 * 1024)
            )));
        }
        self.charged_bytes = total;
        Ok(end)
    }
}

// polars writes every `Enum` category into this field-metadata key
// (`_PL_ENUM_VALUES2` in current releases).
#[cfg(feature = "arrow")]
const POLARS_ENUM_METADATA_KEY_PREFIX: &[u8] = b"_PL_ENUM_VALUES";

#[cfg(feature = "arrow")]
const POLARS_ENUM_METADATA_HINT: &str = " Polars Enum columns carry every category in \
     field metadata; cast a large Enum column to pl.Categorical, which still maps to \
     SYMBOL, before sending it.";

#[cfg(feature = "arrow")]
unsafe fn read_metadata_i32(metadata: *const u8, cursor: i64) -> i32 {
    unsafe {
        // RAW-READ AUDIT: every caller first charges this exact four-byte
        // header against the schema-wide bound. The producer is
        // still responsible for allocating the declared stable blob bytes.
        let p = metadata.add(cursor as usize);
        i32::from_ne_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
    }
}

#[cfg(feature = "arrow")]
unsafe fn validate_metadata_blob(
    metadata: *const std::ffi::c_char,
    path: &(impl std::fmt::Display + ?Sized),
    name: Option<&str>,
    budget: &mut ArrowMetadataBudget,
) -> questdb::Result<()> {
    if metadata.is_null() {
        return Ok(());
    }

    unsafe {
        let metadata = metadata.cast::<u8>();
        let mut cursor = budget.charge_advance(path, name, 0, 4)?;
        let entry_count = read_metadata_i32(metadata, 0);
        if entry_count < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow schema {path}: metadata entry count {entry_count} is negative"
            )));
        }
        if entry_count > MAX_ARROW_SCHEMA_METADATA_ENTRIES {
            return Err(arrow_ingest_err(format!(
                "Arrow schema {path}: metadata declares {entry_count} entries, above maximum {}",
                MAX_ARROW_SCHEMA_METADATA_ENTRIES
            )));
        }

        for entry in 0..entry_count {
            for role in ["key", "value"] {
                let header_at = cursor;
                cursor = budget.charge_advance(path, name, cursor, 4)?;
                let len = read_metadata_i32(metadata, header_at);
                if len < 0 {
                    return Err(arrow_ingest_err(format!(
                        "Arrow schema {path}: metadata entry {entry} {role} length {len} is negative"
                    )));
                }
                let data_at = cursor;
                cursor = budget.charge_advance(path, name, cursor, i64::from(len))?;
                if role == "key" && len as usize >= POLARS_ENUM_METADATA_KEY_PREFIX.len() {
                    // RAW-READ AUDIT: the key prefix lies inside the bytes
                    // just charged; arrow-rs reads the whole key on import.
                    let prefix = std::slice::from_raw_parts(
                        metadata.add(data_at as usize),
                        POLARS_ENUM_METADATA_KEY_PREFIX.len(),
                    );
                    budget.polars_enum_seen |= prefix == POLARS_ENUM_METADATA_KEY_PREFIX;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "arrow")]
unsafe fn try_reserve_one<T>(v: &mut Vec<T>) -> questdb::Result<()> {
    v.try_reserve(1)
        .map_err(|_| arrow_ingest_err("Arrow schema pre-walk: reservation failed"))
}

#[cfg(feature = "arrow")]
unsafe fn try_reserve_many<T>(v: &mut Vec<T>, additional: usize) -> questdb::Result<()> {
    v.try_reserve(additional)
        .map_err(|_| arrow_ingest_err("Arrow schema pre-walk: reservation failed"))
}

#[cfg(feature = "arrow")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArrowConversionCategory {
    Leaf,
    List,
    FixedSizeList,
    RecordBatchStruct,
    Dictionary,
}

#[cfg(feature = "arrow")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArrowBufferLayout {
    Exact(i64),
    View,
}

#[cfg(feature = "arrow")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArrowChildArity {
    Exact(i64),
    RootEnvelope,
}

#[cfg(feature = "arrow")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ArrowNodeModel {
    child_arity: ArrowChildArity,
    buffers: ArrowBufferLayout,
    conversion: ArrowConversionCategory,
}

#[cfg(feature = "arrow")]
#[derive(Clone, Copy)]
struct ArrowFormatFamily {
    patterns: &'static [&'static str],
    prefix: bool,
    child_arity: i64,
    buffers: ArrowBufferLayout,
    conversion: ArrowConversionCategory,
}

// Pinned Arrow 59 C Data Interface families accepted by QuestDB. This table is
// shared by the structural walker and its tests. Dictionary keys reuse only
// the six integer formats checked separately below; dictionary values travel
// through the separate dictionary pointer and are limited to u/U/vu.
#[cfg(feature = "arrow")]
const ARROW_FORMAT_FAMILIES: &[ArrowFormatFamily] = &[
    ArrowFormatFamily {
        patterns: &[
            "b", "c", "C", "s", "S", "i", "I", "l", "L", "e", "f", "g", "tdD", "tdm", "tts", "ttm",
            "ttu", "ttn", "tDs", "tDm", "tDu", "tDn",
        ],
        prefix: false,
        child_arity: 0,
        buffers: ArrowBufferLayout::Exact(2),
        conversion: ArrowConversionCategory::Leaf,
    },
    ArrowFormatFamily {
        patterns: &["z", "Z", "u", "U"],
        prefix: false,
        child_arity: 0,
        buffers: ArrowBufferLayout::Exact(3),
        conversion: ArrowConversionCategory::Leaf,
    },
    ArrowFormatFamily {
        patterns: &["vz", "vu"],
        prefix: false,
        child_arity: 0,
        buffers: ArrowBufferLayout::View,
        conversion: ArrowConversionCategory::Leaf,
    },
    ArrowFormatFamily {
        patterns: &["+l", "+L"],
        prefix: false,
        child_arity: 1,
        buffers: ArrowBufferLayout::Exact(2),
        conversion: ArrowConversionCategory::List,
    },
    ArrowFormatFamily {
        patterns: &["w:", "d:", "tss:", "tsm:", "tsu:", "tsn:"],
        prefix: true,
        child_arity: 0,
        buffers: ArrowBufferLayout::Exact(2),
        conversion: ArrowConversionCategory::Leaf,
    },
    ArrowFormatFamily {
        patterns: &["+w:"],
        prefix: true,
        child_arity: 1,
        buffers: ArrowBufferLayout::Exact(1),
        conversion: ArrowConversionCategory::FixedSizeList,
    },
];

#[cfg(feature = "arrow")]
fn arrow_format_family(format: &str) -> Option<&'static ArrowFormatFamily> {
    ARROW_FORMAT_FAMILIES.iter().find(|family| {
        family.patterns.iter().any(|pattern| {
            if family.prefix {
                format.starts_with(pattern)
            } else {
                format == *pattern
            }
        })
    })
}

#[cfg(feature = "arrow")]
fn arrow_format_is_known_unsupported(format: &str) -> bool {
    matches!(
        format,
        "n" | "tiM" | "tiD" | "tin" | "+s" | "+vl" | "+vL" | "+m" | "+r"
    ) || format.starts_with("+us:")
        || format.starts_with("+ud:")
}

#[cfg(feature = "arrow")]
fn arrow_format_node_model(
    format: &str,
    path: &(impl std::fmt::Display + ?Sized),
    root_kind: ArrowImportRootKind,
    depth: usize,
    has_dictionary: bool,
    dictionary_value: bool,
) -> questdb::Result<ArrowNodeModel> {
    if dictionary_value {
        if has_dictionary || !matches!(format, "u" | "U" | "vu") {
            return Err(arrow_unsupported_err(format!(
                "Arrow schema {path}: Dictionary values require Utf8, LargeUtf8, or Utf8View without another dictionary"
            )));
        }
    } else if has_dictionary {
        if !matches!(format, "c" | "s" | "i" | "C" | "S" | "I") {
            return Err(arrow_unsupported_err(format!(
                "Arrow schema {path}: Dictionary key format '{format}' is not supported"
            )));
        }
        return Ok(ArrowNodeModel {
            child_arity: ArrowChildArity::Exact(0),
            buffers: ArrowBufferLayout::Exact(2),
            conversion: ArrowConversionCategory::Dictionary,
        });
    }

    if format == "+s" {
        if depth == 0 && root_kind == ArrowImportRootKind::RecordBatchEnvelope {
            return Ok(ArrowNodeModel {
                child_arity: ArrowChildArity::RootEnvelope,
                buffers: ArrowBufferLayout::Exact(1),
                conversion: ArrowConversionCategory::RecordBatchStruct,
            });
        }
        return Err(arrow_unsupported_err(format!(
            "Arrow schema {path}: Struct columns are not supported"
        )));
    }

    if arrow_format_is_known_unsupported(format) {
        return Err(arrow_unsupported_err(format!(
            "Arrow schema {path}: Arrow format '{format}' is not supported"
        )));
    }
    let family = arrow_format_family(format).ok_or_else(|| {
        arrow_ingest_err(format!(
            "Arrow schema {path}: format '{format}' is outside the pinned Arrow 59 whitelist"
        ))
    })?;
    Ok(ArrowNodeModel {
        child_arity: ArrowChildArity::Exact(family.child_arity),
        buffers: family.buffers,
        conversion: family.conversion,
    })
}

#[cfg(feature = "arrow")]
fn validate_arrow_child_arity(
    path: &(impl std::fmt::Display + ?Sized),
    declared: i64,
    arity: ArrowChildArity,
) -> questdb::Result<()> {
    match arity {
        ArrowChildArity::Exact(expected) if declared != expected => Err(arrow_ingest_err(format!(
            "Arrow schema {path}: format requires exactly {expected} normal child(ren) but declares {declared}"
        ))),
        ArrowChildArity::RootEnvelope if declared > MAX_ARROW_TOP_LEVEL_COLUMNS => {
            Err(arrow_ingest_err(format!(
                "Arrow schema {path}: root column count {declared} exceeds {MAX_ARROW_TOP_LEVEL_COLUMNS}"
            )))
        }
        _ => Ok(()),
    }
}

#[cfg(feature = "arrow")]
fn validate_arrow_fanout_budget(
    kind: &str,
    path: &(impl std::fmt::Display + ?Sized),
    total_visited: usize,
    pending: usize,
    additional: usize,
) -> questdb::Result<()> {
    let projected = total_visited
        .checked_add(pending)
        .and_then(|count| count.checked_add(additional))
        .ok_or_else(|| {
            arrow_ingest_err(format!(
                "Arrow {kind} {path}: total node count arithmetic overflows"
            ))
        })?;
    if projected > MAX_ARROW_SCHEMA_TOTAL_NODES {
        return Err(arrow_ingest_err(format!(
            "Arrow {kind} {path}: fan-out {additional} exceeds remaining total-node budget {}",
            MAX_ARROW_SCHEMA_TOTAL_NODES.saturating_sub(total_visited + pending)
        )));
    }
    Ok(())
}

#[cfg(all(feature = "arrow", test))]
unsafe fn validate_arrow_schema_depth(
    schema: *const arrow::ffi::FFI_ArrowSchema,
) -> questdb::Result<()> {
    let mut metadata_budget = ArrowMetadataBudget::new()?;
    unsafe {
        validate_arrow_schema_depth_with_budget(
            schema,
            ArrowImportRootKind::RecordBatchEnvelope,
            &mut metadata_budget,
        )
    }
}

#[cfg(feature = "arrow")]
unsafe fn validate_arrow_schema_depth_with_budget(
    schema: *const arrow::ffi::FFI_ArrowSchema,
    root_kind: ArrowImportRootKind,
    metadata_budget: &mut ArrowMetadataBudget,
) -> questdb::Result<()> {
    // Repeated child structures are traversed each time they are referenced.
    // The Arrow ABI does not expose allocation lengths or make aliased child
    // ownership safe to infer. Cycles are nevertheless rejected by the total
    // node and depth limits before any recursive Arrow parser is called.
    unsafe {
        let mut breadcrumbs = Vec::new();
        let mut stack: Vec<(
            *const arrow::ffi::FFI_ArrowSchema,
            usize,
            Option<ArrowPathSegment>,
            bool,
        )> = Vec::new();
        let mut total: usize = 0;
        try_reserve_one(&mut stack)?;
        stack.push((schema, 0, None, false));
        while let Some((s, depth, segment, dictionary_value)) = stack.pop() {
            let path = arrow_path_at_depth(&mut breadcrumbs, depth, segment)?;
            total += 1;
            if depth >= MAX_ARROW_SCHEMA_DEPTH {
                return Err(arrow_ingest_err(format!(
                    "Arrow schema {path}: nesting depth exceeds {}",
                    MAX_ARROW_SCHEMA_DEPTH
                )));
            }
            let format = arrow_format_str(s, &path)?;
            let name = validate_name_str(s, &path)?;
            // The record-batch envelope's own metadata is never parsed:
            // `from_ffi` builds the Struct from its children's fields, and
            // the RecordBatch schema is rebuilt from those fields alone.
            let record_batch_envelope = depth == 0
                && root_kind == ArrowImportRootKind::RecordBatchEnvelope
                && format == "+s";
            if !record_batch_envelope {
                validate_metadata_blob((*s).metadata, &path, name, metadata_budget)?;
            }
            let n = (*s).n_children;
            if n < 0 {
                return Err(arrow_ingest_err(format!(
                    "Arrow schema {path}: n_children {} is negative",
                    n
                )));
            }
            let dict = (*s).dictionary;
            let model = arrow_format_node_model(
                format,
                &path,
                root_kind,
                depth,
                !dict.is_null(),
                dictionary_value,
            )?;
            validate_arrow_child_arity(&path, n, model.child_arity)?;
            let normal_children = usize::try_from(n).map_err(|_| {
                arrow_ingest_err(format!(
                    "Arrow schema {path}: n_children {n} does not fit usize"
                ))
            })?;
            let additional = normal_children + usize::from(!dict.is_null());
            validate_arrow_fanout_budget("schema", &path, total, stack.len(), additional)?;
            try_reserve_many(&mut stack, additional)?;

            if !dict.is_null() {
                stack.push((
                    dict as *const _,
                    depth + 1,
                    Some(ArrowPathSegment::Dictionary),
                    true,
                ));
            }
            if n == 0 {
                continue;
            }
            let children = (*s).children;
            if children.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow schema {path}: declares {n} children but children pointer is NULL"
                )));
            }
            for i in 0..normal_children {
                // RAW-READ AUDIT: `i` is bounded by exact accepted arity (or
                // the 4,095-column root cap) and the total-node budget before
                // this read. Actual pointer-array allocation is producer-owned.
                let child = *children.add(i);
                if child.is_null() {
                    return Err(arrow_ingest_err(format!(
                        "Arrow schema {path}.children[{i}]: child pointer is NULL"
                    )));
                }
                stack.push((
                    child as *const _,
                    depth + 1,
                    Some(ArrowPathSegment::Child(i)),
                    false,
                ));
            }
        }
        Ok(())
    }
}

// Exhaustive Arrow 59 conversion model. Keep this match wildcard-free so an
// Arrow datatype addition fails the pinned FFI build until its child slicing,
// buffer layout, and support policy have been reviewed.
#[cfg(feature = "arrow")]
fn arrow_data_type_node_model(
    data_type: &arrow::datatypes::DataType,
    path: &(impl std::fmt::Display + ?Sized),
    allow_record_batch_struct: bool,
) -> questdb::Result<ArrowNodeModel> {
    use arrow::datatypes::{DataType, TimeUnit};
    let leaf_two = || ArrowNodeModel {
        child_arity: ArrowChildArity::Exact(0),
        buffers: ArrowBufferLayout::Exact(2),
        conversion: ArrowConversionCategory::Leaf,
    };
    let unsupported = || {
        arrow_unsupported_err(format!(
            "Arrow schema {path}: Arrow type {data_type:?} is not supported"
        ))
    };
    match data_type {
        DataType::Boolean
        | DataType::Int8
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64
        | DataType::Float16
        | DataType::Float32
        | DataType::Float64
        | DataType::Timestamp(_, _)
        | DataType::Date32
        | DataType::Date64
        | DataType::Duration(_)
        | DataType::FixedSizeBinary(_)
        | DataType::Decimal32(_, _)
        | DataType::Decimal64(_, _)
        | DataType::Decimal128(_, _)
        | DataType::Decimal256(_, _) => Ok(leaf_two()),
        DataType::Time32(TimeUnit::Second | TimeUnit::Millisecond)
        | DataType::Time64(TimeUnit::Microsecond | TimeUnit::Nanosecond) => Ok(leaf_two()),
        DataType::Time32(_) | DataType::Time64(_) => Err(unsupported()),
        DataType::Binary | DataType::LargeBinary | DataType::Utf8 | DataType::LargeUtf8 => {
            Ok(ArrowNodeModel {
                child_arity: ArrowChildArity::Exact(0),
                buffers: ArrowBufferLayout::Exact(3),
                conversion: ArrowConversionCategory::Leaf,
            })
        }
        DataType::BinaryView | DataType::Utf8View => Ok(ArrowNodeModel {
            child_arity: ArrowChildArity::Exact(0),
            buffers: ArrowBufferLayout::View,
            conversion: ArrowConversionCategory::Leaf,
        }),
        // arrow-array 59 ListArray/LargeListArray From<ArrayData> preserves
        // child data and uses the producer-owned offsets; it does not slice it.
        DataType::List(_) | DataType::LargeList(_) => Ok(ArrowNodeModel {
            child_arity: ArrowChildArity::Exact(1),
            buffers: ArrowBufferLayout::Exact(2),
            conversion: ArrowConversionCategory::List,
        }),
        // arrow-array 59 FixedSizeListArray::from requests the parent's
        // offset/length multiplied by the fixed size from its one child.
        DataType::FixedSizeList(_, _) => Ok(ArrowNodeModel {
            child_arity: ArrowChildArity::Exact(1),
            buffers: ArrowBufferLayout::Exact(1),
            conversion: ArrowConversionCategory::FixedSizeList,
        }),
        // Only the record-batch envelope may use StructArray::from, which
        // applies the root's relative view to each top-level column.
        DataType::Struct(_) if allow_record_batch_struct => Ok(ArrowNodeModel {
            child_arity: ArrowChildArity::RootEnvelope,
            buffers: ArrowBufferLayout::Exact(1),
            conversion: ArrowConversionCategory::RecordBatchStruct,
        }),
        DataType::Struct(_) => Err(unsupported()),
        // arrow-array 59 imports dictionary values through the separate
        // dictionary pointer; normal child arity stays zero and key layout
        // determines the parent buffers.
        DataType::Dictionary(key, value) => {
            let key_supported = matches!(
                key.as_ref(),
                DataType::Int8
                    | DataType::Int16
                    | DataType::Int32
                    | DataType::UInt8
                    | DataType::UInt16
                    | DataType::UInt32
            );
            let value_supported = matches!(
                value.as_ref(),
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
            );
            if !key_supported || !value_supported {
                return Err(unsupported());
            }
            Ok(ArrowNodeModel {
                child_arity: ArrowChildArity::Exact(0),
                buffers: ArrowBufferLayout::Exact(2),
                conversion: ArrowConversionCategory::Dictionary,
            })
        }
        DataType::Null
        | DataType::Interval(_)
        | DataType::ListView(_)
        | DataType::LargeListView(_)
        | DataType::Union(_, _)
        | DataType::Map(_, _)
        | DataType::RunEndEncoded(_, _) => Err(unsupported()),
    }
}

#[cfg(feature = "arrow")]
fn validate_arrow_column_data_type(
    data_type: &arrow::datatypes::DataType,
    path: &(impl std::fmt::Display + ?Sized),
) -> questdb::Result<()> {
    use arrow::datatypes::DataType;
    let model = arrow_data_type_node_model(data_type, path, false)?;
    if !matches!(
        model.conversion,
        ArrowConversionCategory::List | ArrowConversionCategory::FixedSizeList
    ) {
        return Ok(());
    }

    let mut current = data_type;
    loop {
        current = match current {
            DataType::List(field)
            | DataType::LargeList(field)
            | DataType::FixedSizeList(field, _) => field.data_type(),
            DataType::Float64 => return Ok(()),
            other => {
                return Err(arrow_unsupported_err(format!(
                    "Arrow schema {path}: nested-list leaf {other:?} is not supported; QuestDB ARRAY ingress requires Float64"
                )));
            }
        };
    }
}

// Reject the parsed Arrow `DataType`s whose declared size arrow-rs's
// `from_ffi` feeds straight into an unchecked `as usize` multiply in
// `arrow::ffi::bit_width`:
//
//     FixedSizeBinary(w)  -> w as usize * 8
//     FixedSizeList(_, n) -> child_bits * (n as usize)
//
// A negative size casts to a near-`usize::MAX` factor; a *positive* size nested
// inside another FixedSize* overflows the cumulative product (e.g. two nested
// `FixedSizeList(2^31)` over an Int64 leaf is 2^68). Under `panic = "abort"` +
// overflow-checks (dev/test) either aborts the host before `validate_full`
// runs; in release it wraps to a bogus buffer length. Recompute the cumulative
// bit-width with checked i64 arithmetic — using the widest fixed-width leaf
// (256 bits) as an upper bound — and reject anything that overflows. The caller
// runs this at every schema node, always before `from_ffi`. Keep in sync with
// `bit_width` on arrow upgrades.
#[cfg(feature = "arrow")]
fn reject_overflowing_fixed_size(dt: &arrow::datatypes::DataType) -> questdb::Result<()> {
    use arrow::datatypes::DataType;
    fn cumulative_bit_width_upper(dt: &DataType) -> questdb::Result<i64> {
        match dt {
            DataType::FixedSizeBinary(width) => {
                if *width < 0 {
                    return Err(arrow_ingest_err(format!(
                        "Arrow FixedSizeBinary width {width} is negative"
                    )));
                }
                (*width as i64).checked_mul(8)
            }
            DataType::FixedSizeList(field, size) => {
                if *size < 0 {
                    return Err(arrow_ingest_err(format!(
                        "Arrow FixedSizeList size {size} is negative"
                    )));
                }
                cumulative_bit_width_upper(field.data_type())?.checked_mul(*size as i64)
            }
            _ => Some(256),
        }
        .ok_or_else(|| arrow_ingest_err("Arrow FixedSize element bit-width overflows".to_string()))
    }
    cumulative_bit_width_upper(dt)?;
    Ok(())
}

#[cfg(feature = "arrow")]
unsafe fn validate_arrow_root_headers(
    array: *const arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
) -> questdb::Result<()> {
    unsafe {
        let _ = arrow_format_str(schema, "root")?;
        validate_name_str(schema, "root")?;

        let schema_children = (*schema).n_children;
        let array_children = (*array).n_children;
        let length = (*array).length;
        if schema_children < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow schema root: n_children {schema_children} is negative"
            )));
        }
        if array_children < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: n_children {array_children} is negative"
            )));
        }
        if array_children != schema_children {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: n_children {array_children} disagrees with schema n_children {schema_children}"
            )));
        }
        if schema_children > MAX_ARROW_TOP_LEVEL_COLUMNS {
            return Err(arrow_ingest_err(format!(
                "Arrow schema root: root column count {schema_children} exceeds {MAX_ARROW_TOP_LEVEL_COLUMNS}"
            )));
        }
        if schema_children > 0 {
            if (*schema).children.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow schema root: declares {schema_children} children but children pointer is NULL"
                )));
            }
            if (*array).children.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow array root: length {length} declares {array_children} children but children pointer is NULL"
                )));
            }
        }

        let offset = (*array).offset;
        if length < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: length {length} is negative"
            )));
        }
        if offset < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: offset {offset} is negative"
            )));
        }
        if length > MAX_ARROW_ARRAY_LENGTH {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: length {length} exceeds {MAX_ARROW_ARRAY_LENGTH}"
            )));
        }
        if offset > MAX_ARROW_ARRAY_LENGTH {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: offset {offset} exceeds {MAX_ARROW_ARRAY_LENGTH}"
            )));
        }
        let n_buffers = (*array).n_buffers;
        if n_buffers < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: n_buffers {n_buffers} is negative"
            )));
        }
        if n_buffers > 0 && (*array).buffers.is_null() {
            return Err(arrow_ingest_err(format!(
                "Arrow array root: declares {n_buffers} buffers but the buffer pointer is NULL"
            )));
        }
        Ok(())
    }
}

#[cfg(feature = "arrow")]
fn checked_arrow_parent_end(
    path: &(impl std::fmt::Display + ?Sized),
    offset: i64,
    length: i64,
) -> questdb::Result<i128> {
    i128::from(offset)
        .checked_add(i128::from(length))
        .ok_or_else(|| {
            arrow_ingest_err(format!(
                "Arrow array {path}: slice offset {offset} + length {length} is not representable"
            ))
        })
}

#[cfg(feature = "arrow")]
fn checked_fixed_size_child_end(
    path: &(impl std::fmt::Display + ?Sized),
    parent_end: i128,
    size: i32,
    platform_usize_max: u128,
) -> questdb::Result<i128> {
    if size < 0 {
        return Err(arrow_ingest_err(format!(
            "Arrow array {path}: FixedSizeList size {size} is negative"
        )));
    }
    let child_end = parent_end.checked_mul(i128::from(size)).ok_or_else(|| {
        arrow_ingest_err(format!(
            "Arrow array {path}: FixedSizeList child-range product is not representable"
        ))
    })?;
    if child_end > platform_usize_max as i128 {
        return Err(arrow_ingest_err(format!(
            "Arrow array {path}: FixedSizeList child end {child_end} does not fit platform usize"
        )));
    }
    Ok(child_end)
}

#[cfg(feature = "arrow")]
fn checked_arrow_variadic_length(
    path: &(impl std::fmt::Display + ?Sized),
    index: usize,
    length: i64,
    platform_usize_max: u128,
) -> questdb::Result<usize> {
    if length < 0 {
        return Err(arrow_ingest_err(format!(
            "Arrow array {path}: view variadic buffer {index} length {length} is negative"
        )));
    }
    if length as u128 > platform_usize_max {
        return Err(arrow_ingest_err(format!(
            "Arrow array {path}: view variadic buffer {index} length {length} does not fit platform usize"
        )));
    }
    usize::try_from(length).map_err(|_| {
        arrow_ingest_err(format!(
            "Arrow array {path}: view variadic buffer {index} length {length} does not fit usize"
        ))
    })
}

#[cfg(feature = "arrow")]
unsafe fn validate_arrow_buffer_layout(
    array: *const arrow::ffi::FFI_ArrowArray,
    data_type: &arrow::datatypes::DataType,
    model: ArrowNodeModel,
    path: &(impl std::fmt::Display + ?Sized),
) -> questdb::Result<()> {
    unsafe {
        let declared = (*array).n_buffers;
        if declared < 0 {
            return Err(arrow_ingest_err(format!(
                "Arrow array {path}: n_buffers {declared} is negative"
            )));
        }
        let variadic_count = match model.buffers {
            ArrowBufferLayout::Exact(expected) => {
                if declared != expected {
                    return Err(arrow_ingest_err(format!(
                        "Arrow array {path}: declares {declared} buffers but {data_type:?} requires exactly {expected}"
                    )));
                }
                0
            }
            ArrowBufferLayout::View => {
                if !(3..=MAX_ARROW_ARRAY_N_BUFFERS_PER_NODE).contains(&declared) {
                    return Err(arrow_ingest_err(format!(
                        "Arrow array {path}: view layout requires 3..={MAX_ARROW_ARRAY_N_BUFFERS_PER_NODE} buffers but declares {declared}"
                    )));
                }
                declared - 3
            }
        };
        if declared > 0 && (*array).buffers.is_null() {
            return Err(arrow_ingest_err(format!(
                "Arrow array {path}: declares {declared} buffers but the buffer pointer is NULL"
            )));
        }

        let buffers = (*array).buffers;
        if matches!(
            data_type,
            arrow::datatypes::DataType::Utf8
                | arrow::datatypes::DataType::LargeUtf8
                | arrow::datatypes::DataType::Binary
                | arrow::datatypes::DataType::LargeBinary
        ) && (*array).length > 0
            // RAW-READ AUDIT: accepted variable-width layouts declare exactly
            // three slots before slot 1 is read; allocation is producer-owned.
            && (*buffers.add(1)).is_null()
        {
            return Err(arrow_ingest_err(format!(
                "Arrow array {path}: variable-width offset buffer (slot 1) is NULL"
            )));
        }

        if variadic_count > 0 {
            let lengths_slot = usize::try_from(declared - 1).map_err(|_| {
                arrow_ingest_err(format!(
                    "Arrow array {path}: variadic-lengths slot does not fit usize"
                ))
            })?;
            // RAW-READ AUDIT: the view model bounds `declared` to 3..=16 and
            // derives this final slot; allocation remains producer-owned.
            let lengths = *buffers.add(lengths_slot);
            if lengths.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: view variadic-lengths buffer (slot {lengths_slot}) is NULL"
                )));
            }
            let lengths = lengths.cast::<i64>();
            let variadic_count = usize::try_from(variadic_count).map_err(|_| {
                arrow_ingest_err(format!(
                    "Arrow array {path}: view variadic count does not fit usize"
                ))
            })?;
            for i in 0..variadic_count {
                // RAW-READ AUDIT: `i` is layout-derived and capped at 13.
                // The pointed-to lengths allocation is a producer obligation.
                let length = *lengths.add(i);
                checked_arrow_variadic_length(path, i, length, usize::MAX as u128)?;
            }
        }
        Ok(())
    }
}

// Cross-walk schema + array in lockstep. arrow-rs's `from_ffi` asserts on
// mismatches between the two trees (`n_children` agreement for Struct /
// Union, `n_buffers` consistency, etc.); under `panic = "abort"` that
// assert aborts the host. We pre-check everything we can.
#[cfg(feature = "arrow")]
unsafe fn validate_arrow_array_depth_after_schema(
    array: *const arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
    root_kind: ArrowImportRootKind,
) -> questdb::Result<()> {
    // Shared children are legal — see validate_arrow_schema_depth for
    // the same rationale. Cycles are bounded by total + depth caps.
    unsafe {
        let mut breadcrumbs = Vec::new();
        let mut stack: Vec<(
            *const arrow::ffi::FFI_ArrowArray,
            *const arrow::ffi::FFI_ArrowSchema,
            usize,
            Option<ArrowPathSegment>,
            bool,
        )> = Vec::new();
        let mut total: usize = 0;
        // Each column is the root itself, or a root child of a
        // record-batch envelope.
        let envelope_root = root_kind == ArrowImportRootKind::RecordBatchEnvelope
            && arrow_format_str(schema, "root")? == "+s";
        try_reserve_one(&mut stack)?;
        stack.push((array, schema, 0, None, false));
        while let Some((a, s, depth, segment, dictionary_value)) = stack.pop() {
            let path = arrow_path_at_depth(&mut breadcrumbs, depth, segment)?;
            total += 1;
            if depth >= MAX_ARROW_SCHEMA_DEPTH {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: nesting depth exceeds {}",
                    MAX_ARROW_SCHEMA_DEPTH
                )));
            }
            let length = (*a).length;
            let offset = (*a).offset;
            if length < 0 {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: length {} is negative",
                    length
                )));
            }
            if offset < 0 {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: offset {} is negative",
                    offset
                )));
            }
            if length > MAX_ARROW_ARRAY_LENGTH {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: length {} exceeds {}",
                    length, MAX_ARROW_ARRAY_LENGTH
                )));
            }
            if offset > MAX_ARROW_ARRAY_LENGTH {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: offset {} exceeds {}",
                    offset, MAX_ARROW_ARRAY_LENGTH
                )));
            }
            let na = (*a).n_children;
            let ns = (*s).n_children;
            if na < 0 {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: n_children {} is negative",
                    na
                )));
            }
            if na != ns {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: n_children {} disagrees with schema n_children {}",
                    na, ns
                )));
            }
            let format = arrow_format_str(s, &path)?;
            let dict_a = (*a).dictionary;
            let dict_s = (*s).dictionary;
            let shallow_model = arrow_format_node_model(
                format,
                &path,
                root_kind,
                depth,
                !dict_s.is_null(),
                dictionary_value,
            )?;
            validate_arrow_child_arity(&path, ns, shallow_model.child_arity)?;
            let data_type = arrow::datatypes::DataType::try_from(&*s).map_err(|err| {
                arrow_ingest_err(format!(
                    "Arrow schema {path}: datatype conversion failed: {err}"
                ))
            })?;
            let parsed_model = arrow_data_type_node_model(
                &data_type,
                &path,
                depth == 0 && root_kind == ArrowImportRootKind::RecordBatchEnvelope,
            )?;
            if parsed_model != shallow_model {
                return Err(arrow_ingest_err(format!(
                    "Arrow schema {path}: parsed Arrow 59 model {parsed_model:?} disagrees with shallow model {shallow_model:?}"
                )));
            }
            reject_overflowing_fixed_size(&data_type)?;
            let is_column = if envelope_root {
                depth == 1 && !dictionary_value
            } else {
                depth == 0
            };
            if is_column {
                validate_arrow_column_data_type(&data_type, &path)?;
            }
            validate_arrow_buffer_layout(a, &data_type, parsed_model, &path)?;

            let expects_dictionary = parsed_model.conversion == ArrowConversionCategory::Dictionary;
            if dict_a.is_null() != dict_s.is_null() || expects_dictionary == dict_s.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: array/schema dictionary presence disagrees with the accepted datatype"
                )));
            }
            let normal_children = usize::try_from(na).map_err(|_| {
                arrow_ingest_err(format!(
                    "Arrow array {path}: n_children {na} does not fit usize"
                ))
            })?;
            let additional = normal_children + usize::from(expects_dictionary);
            validate_arrow_fanout_budget("array", &path, total, stack.len(), additional)?;
            try_reserve_many(&mut stack, additional)?;

            if expects_dictionary {
                stack.push((
                    dict_a as *const _,
                    dict_s as *const _,
                    depth + 1,
                    Some(ArrowPathSegment::Dictionary),
                    true,
                ));
            }

            if normal_children == 0 {
                continue;
            }

            let a_children = (*a).children;
            let s_children = (*s).children;
            if a_children.is_null() || s_children.is_null() {
                return Err(arrow_ingest_err(format!(
                    "Arrow array {path}: length {length} declares {na} children but the array or schema children pointer is NULL"
                )));
            }
            let parent_end = checked_arrow_parent_end(&path, offset, length)?;
            match &data_type {
                arrow::datatypes::DataType::Struct(_) => {
                    for i in 0..normal_children {
                        // RAW-READ AUDIT: root Struct fan-out is capped and
                        // budgeted before the child slot; allocation is the
                        // producer's obligation.
                        let child = *a_children.add(i);
                        if !child.is_null()
                            && (*child).length >= 0
                            && parent_end > i128::from((*child).length)
                        {
                            return Err(arrow_ingest_err(format!(
                                "Arrow array {path}: Struct slice offset {offset} + length {length} ends at {parent_end}, beyond child {i} length {}",
                                (*child).length
                            )));
                        }
                    }
                }
                arrow::datatypes::DataType::FixedSizeList(_, size) => {
                    // Negative sizes were rejected by reject_overflowing_fixed_size.
                    let child_end =
                        checked_fixed_size_child_end(&path, parent_end, *size, usize::MAX as u128)?;
                    // RAW-READ AUDIT: exact FixedSizeList arity is one and its
                    // product is checked before this sole child read.
                    let child = *a_children;
                    if !child.is_null()
                        && (*child).length >= 0
                        && child_end > i128::from((*child).length)
                    {
                        return Err(arrow_ingest_err(format!(
                            "Arrow array {path}: FixedSizeList slice offset {offset} + length {length} with size {size} ends at {child_end}, beyond child 0 length {}",
                            (*child).length
                        )));
                    }
                }
                // arrow-array 59 ListArray/LargeListArray constructors do not
                // slice their child data; offsets remain producer-owned.
                arrow::datatypes::DataType::List(_) | arrow::datatypes::DataType::LargeList(_) => {}
                arrow::datatypes::DataType::Boolean
                | arrow::datatypes::DataType::Int8
                | arrow::datatypes::DataType::Int16
                | arrow::datatypes::DataType::Int32
                | arrow::datatypes::DataType::Int64
                | arrow::datatypes::DataType::UInt8
                | arrow::datatypes::DataType::UInt16
                | arrow::datatypes::DataType::UInt32
                | arrow::datatypes::DataType::UInt64
                | arrow::datatypes::DataType::Float16
                | arrow::datatypes::DataType::Float32
                | arrow::datatypes::DataType::Float64
                | arrow::datatypes::DataType::Timestamp(_, _)
                | arrow::datatypes::DataType::Date32
                | arrow::datatypes::DataType::Date64
                | arrow::datatypes::DataType::Time32(_)
                | arrow::datatypes::DataType::Time64(_)
                | arrow::datatypes::DataType::Duration(_)
                | arrow::datatypes::DataType::Binary
                | arrow::datatypes::DataType::FixedSizeBinary(_)
                | arrow::datatypes::DataType::LargeBinary
                | arrow::datatypes::DataType::BinaryView
                | arrow::datatypes::DataType::Utf8
                | arrow::datatypes::DataType::LargeUtf8
                | arrow::datatypes::DataType::Utf8View
                | arrow::datatypes::DataType::Dictionary(_, _)
                | arrow::datatypes::DataType::Decimal32(_, _)
                | arrow::datatypes::DataType::Decimal64(_, _)
                | arrow::datatypes::DataType::Decimal128(_, _)
                | arrow::datatypes::DataType::Decimal256(_, _) => {}
                arrow::datatypes::DataType::Null
                | arrow::datatypes::DataType::Interval(_)
                | arrow::datatypes::DataType::ListView(_)
                | arrow::datatypes::DataType::LargeListView(_)
                | arrow::datatypes::DataType::Union(_, _)
                | arrow::datatypes::DataType::Map(_, _)
                | arrow::datatypes::DataType::RunEndEncoded(_, _) => {
                    return Err(arrow_unsupported_err(format!(
                        "Arrow schema {path}: unsupported datatype reached conversion model"
                    )));
                }
            }
            for i in 0..normal_children {
                // RAW-READ AUDIT: both arrays have exact accepted arity and
                // the complete fan-out fits the remaining node budget. Their
                // actual pointer-array allocations remain producer-owned.
                let child_a = *a_children.add(i);
                let child_s = *s_children.add(i);
                if child_a.is_null() || child_s.is_null() {
                    return Err(arrow_ingest_err(format!(
                        "Arrow array {path}.children[{i}]: array or schema child pointer is NULL"
                    )));
                }
                stack.push((
                    child_a as *const _,
                    child_s as *const _,
                    depth + 1,
                    Some(ArrowPathSegment::Child(i)),
                    false,
                ));
            }
        }
        Ok(())
    }
}

#[cfg(feature = "arrow")]
unsafe fn validate_arrow_preflight(
    array: *const arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
    root_kind: ArrowImportRootKind,
) -> questdb::Result<()> {
    unsafe {
        // Pass 1: root-only values. No root child slot is read here.
        validate_arrow_root_headers(array, schema)?;
        // Pass 2: shallow Arrow 59 whitelist, exact arity, and metadata for
        // every accepted node. Unsupported structural nodes stop before their
        // child/dictionary pointers are traversed.
        let mut metadata_budget = ArrowMetadataBudget::new()?;
        validate_arrow_schema_depth_with_budget(schema, root_kind, &mut metadata_budget)?;
        // Pass 3: schema/array cross-walk, supported column types, exact
        // buffers, and slice proof. No array is imported or materialized yet.
        validate_arrow_array_depth_after_schema(array, schema, root_kind)
    }
}

#[cfg(all(feature = "arrow", test))]
unsafe fn validate_arrow_array_depth(
    array: *const arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
) -> questdb::Result<()> {
    unsafe { validate_arrow_preflight(array, schema, ArrowImportRootKind::RecordBatchEnvelope) }
}

/// Validate, import (Arrow C Data Interface → arrow-rs), and bundle into
/// a `RecordBatch`. NULL array/schema or any validation failure sets
/// `*err_out` and returns `None`. On `Some`, the caller's
/// `array->release` has been consumed.
///
/// Shared by every FFI entry point that consumes a caller-built Arrow
/// C Data Interface pair (currently
/// `qwp_sender_flush_arrow_batch_at_now` / `_at_column`).
#[cfg(feature = "arrow")]
pub(crate) unsafe fn arrow_ffi_import_record_batch(
    array: *mut arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
    fn_name: &str,
    err_out: *mut *mut line_sender_error,
) -> Option<arrow::array::RecordBatch> {
    use arrow::array::{ArrayRef, RecordBatch, StructArray, make_array};
    use arrow::datatypes::{DataType, Field, Schema};
    use std::sync::Arc;
    unsafe {
        if array.is_null() || schema.is_null() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: NULL array / schema"),
            );
            return None;
        }
        if (*array).release.is_none() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: ArrowArray already consumed (release is NULL)"),
            );
            return None;
        }
        if let Err(e) =
            validate_arrow_preflight(array, schema, ArrowImportRootKind::RecordBatchEnvelope)
        {
            arrow_err_to_c_box(err_out, e.code(), e.msg().to_string());
            return None;
        }
        let imported_array = std::ptr::read(array);
        (*array).release = None;
        // DOWNSTREAM AUDIT (Arrow 59): `from_ffi` recursively builds the
        // complete tree with `ArrayData::new_unchecked` and structural-only
        // validation. The preflight above has already checked every reachable
        // schema/array node, exact arity and buffers, metadata, arithmetic, and
        // modeled slice range. `validate_full`, StructArray materialization,
        // and RecordBatch construction follow only after that complete pass.
        let array_data = match arrow::ffi::from_ffi(imported_array, &*schema) {
            Ok(d) => d,
            Err(e) => {
                arrow_err_to_c_box(
                    err_out,
                    ErrorCode::ArrowIngest,
                    format!("from_ffi failed: {}", e),
                );
                return None;
            }
        };
        if let Err(e) = array_data.validate_full() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::ArrowIngest,
                format!("Arrow array validation failed: {}", e),
            );
            return None;
        }
        let rb = if matches!(array_data.data_type(), DataType::Struct(_)) {
            if array_data.nulls().is_some_and(|n| n.null_count() > 0) {
                arrow_err_to_c_box(
                    err_out,
                    ErrorCode::ArrowIngest,
                    "top-level Struct array must have no null rows for RecordBatch ingest"
                        .to_string(),
                );
                return None;
            }
            let struct_arr = StructArray::from(array_data);
            let rb_schema = Arc::new(Schema::new(struct_arr.fields().clone()));
            let columns: Vec<ArrayRef> = struct_arr.columns().to_vec();
            match RecordBatch::try_new(rb_schema, columns) {
                Ok(rb) => rb,
                Err(e) => {
                    arrow_err_to_c_box(
                        err_out,
                        ErrorCode::ArrowIngest,
                        format!("RecordBatch::try_new failed: {}", e),
                    );
                    return None;
                }
            }
        } else {
            let field = match Field::try_from(&*schema) {
                Ok(f) => f,
                Err(e) => {
                    arrow_err_to_c_box(
                        err_out,
                        ErrorCode::ArrowIngest,
                        format!("schema conversion failed: {}", e),
                    );
                    return None;
                }
            };
            let arr_ref: ArrayRef = make_array(array_data);
            let rb_schema = Arc::new(Schema::new(vec![field]));
            match RecordBatch::try_new(rb_schema, vec![arr_ref]) {
                Ok(rb) => rb,
                Err(e) => {
                    arrow_err_to_c_box(
                        err_out,
                        ErrorCode::ArrowIngest,
                        format!("RecordBatch::try_new failed: {}", e),
                    );
                    return None;
                }
            }
        };
        Some(rb)
    }
}

/// Validate, import, and slice a single Arrow C Data Interface array
/// into an `ArrayRef`. `[row_offset, row_offset + row_count)` must lie
/// within the imported array's length. NULL pointers, depth-cap
/// violations, FFI-import failures, and out-of-range slices all set
/// `*err_out` and return `None`. On `Some`, the caller's
/// `array->release` has been consumed and the returned `ArrayRef`'s
/// Arc keeper owns the underlying buffer lifetime.
#[cfg(feature = "arrow")]
pub(crate) unsafe fn arrow_ffi_import_array_sliced(
    array: *mut arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
    row_offset: usize,
    row_count: usize,
    fn_name: &str,
    err_out: *mut *mut line_sender_error,
) -> Option<arrow::array::ArrayRef> {
    use arrow::array::make_array;
    unsafe {
        if array.is_null() || schema.is_null() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: NULL array / schema"),
            );
            return None;
        }
        if (*array).release.is_none() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: ArrowArray has already been consumed"),
            );
            return None;
        }
        if let Err(e) = validate_arrow_preflight(array, schema, ArrowImportRootKind::Column) {
            arrow_err_to_c_box(err_out, e.code(), e.msg().to_string());
            return None;
        }
        let imported_array = std::ptr::read(array);
        (*array).release = None;
        // DOWNSTREAM AUDIT (Arrow 59): the complete-tree preflight above
        // precedes `from_ffi` (`ArrayData::new_unchecked` internally), then
        // `validate_full`, `make_array`, and the caller-requested final slice.
        let array_data = match arrow::ffi::from_ffi(imported_array, &*schema) {
            Ok(d) => d,
            Err(e) => {
                arrow_err_to_c_box(
                    err_out,
                    ErrorCode::ArrowIngest,
                    format!("from_ffi failed: {}", e),
                );
                return None;
            }
        };
        if let Err(e) = array_data.validate_full() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::ArrowIngest,
                format!("Arrow array validation failed: {}", e),
            );
            return None;
        }
        let full = make_array(array_data);
        let array_len = full.len();
        let slice_end = match row_offset.checked_add(row_count) {
            Some(end) => end,
            None => {
                arrow_err_to_c_box(
                    err_out,
                    ErrorCode::InvalidApiCall,
                    format!("{fn_name}: row_offset {row_offset} + row_count {row_count} overflows",),
                );
                return None;
            }
        };
        if slice_end > array_len {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!(
                    "{fn_name}: slice [{row_offset}, {slice_end}) out of range for array length {array_len}",
                ),
            );
            return None;
        }
        Some(if row_offset == 0 && row_count == array_len {
            full
        } else {
            full.slice(row_offset, row_count)
        })
    }
}

#[cfg(feature = "arrow")]
pub(crate) unsafe fn arrow_ffi_import_column(
    array: *mut arrow::ffi::FFI_ArrowArray,
    schema: *const arrow::ffi::FFI_ArrowSchema,
    symbol: Option<bool>,
    fn_name: &str,
    err_out: *mut *mut line_sender_error,
) -> Option<questdb::ingress::column_sender::ImportedArrowColumn> {
    unsafe {
        if array.is_null() || schema.is_null() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: NULL array / schema"),
            );
            return None;
        }
        if (*array).release.is_none() {
            arrow_err_to_c_box(
                err_out,
                ErrorCode::InvalidApiCall,
                format!("{fn_name}: ArrowArray has already been consumed"),
            );
            return None;
        }
        if let Err(e) = validate_arrow_preflight(array, schema, ArrowImportRootKind::Column) {
            arrow_err_to_c_box(err_out, e.code(), e.msg().to_string());
            return None;
        }
        // SAFETY: the complete version-specific FFI preflight above is the
        // caller obligation documented by this low-level unsafe importer.
        match questdb::ingress::column_sender::ImportedArrowColumn::import_from_ffi(
            &mut *array,
            &*schema,
            symbol,
        ) {
            Ok(imported) => Some(imported),
            Err(err) => {
                set_err_out_from_error(err_out, err);
                None
            }
        }
    }
}

#[cfg(feature = "arrow")]
pub(crate) fn arrow_err_to_c_box(
    err_out: *mut *mut line_sender_error,
    code: ErrorCode,
    msg: String,
) {
    unsafe {
        if err_out.is_null() {
            return;
        }
        *err_out = Box::into_raw(Box::new(line_sender_error {
            error: Error::new(code, msg),
            qwp_ws_error: None,
        }));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };
    use std::thread;

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const FIRST_WIRE_SEQUENCE: u64 = 0;
    const QWP_STATUS_PARSE_ERROR: u8 = 0x05;

    fn free_err(err: &mut *mut line_sender_error) {
        unsafe {
            line_sender_error_free(*err);
        }
        *err = ptr::null_mut();
    }

    fn assert_err_code(actual: line_sender_error_code, expected: line_sender_error_code) {
        assert_eq!(actual as u32, expected as u32);
    }

    #[test]
    fn line_sender_error_in_doubt_is_null_safe() {
        assert!(!unsafe { line_sender_error_in_doubt(ptr::null()) });
    }

    #[test]
    fn role_reject_marker_is_null_safe_and_excludes_plain_protocol_errors() {
        assert!(!unsafe { questdb_error_is_qwp_ws_role_reject(ptr::null()) });
        let plain = Box::into_raw(Box::new(line_sender_error {
            error: Error::new(ErrorCode::ProtocolVersionError, "unsupported version"),
            qwp_ws_error: None,
        }));
        unsafe {
            assert!(!questdb_error_is_qwp_ws_role_reject(plain));
            line_sender_error_free(plain);
        }
    }

    #[test]
    fn line_sender_error_in_doubt_round_trips_the_flag() {
        use questdb::ingress::column_sender::FlushFailure;

        // A plain error is not in doubt.
        let plain = Box::into_raw(Box::new(line_sender_error {
            error: Error::new(ErrorCode::SocketError, "boom"),
            qwp_ws_error: None,
        }));
        assert!(!unsafe { line_sender_error_in_doubt(plain) });
        unsafe { line_sender_error_free(plain) };

        // A delivery-unknown failure surfaces in_doubt even though it reports
        // FailoverRetry (the publish-only manual-chunk partial-write case).
        let in_doubt_err =
            FlushFailure::DeliveryUnknown(Error::new(ErrorCode::FailoverRetry, "mid-frame"))
                .into_error();
        let in_doubt = Box::into_raw(Box::new(line_sender_error {
            error: in_doubt_err,
            qwp_ws_error: None,
        }));
        assert!(unsafe { line_sender_error_in_doubt(in_doubt) });
        assert_err_code(
            unsafe { line_sender_error_get_code(in_doubt) },
            line_sender_error_code::line_sender_error_failover_retry,
        );
        unsafe { line_sender_error_free(in_doubt) };
    }

    /// The hand-maintained, authoritative `(upstream ErrorCode, C enum
    /// variant, discriminant)` table for the unified C error enum — the single
    /// source every error-code test agrees against. New variants are appended
    /// (ingress 0..=19 frozen; query/egress 20..=34).
    fn c_error_code_abi() -> &'static [(ErrorCode, line_sender_error_code, u32)] {
        use ErrorCode as E;
        use line_sender_error_code::*;
        &[
            (
                E::CouldNotResolveAddr,
                line_sender_error_could_not_resolve_addr,
                0,
            ),
            (E::InvalidApiCall, line_sender_error_invalid_api_call, 1),
            (E::SocketError, line_sender_error_socket_error, 2),
            (E::InvalidUtf8, line_sender_error_invalid_utf8, 3),
            (E::InvalidName, line_sender_error_invalid_name, 4),
            (E::InvalidTimestamp, line_sender_error_invalid_timestamp, 5),
            (E::AuthError, line_sender_error_auth_error, 6),
            (E::TlsError, line_sender_error_tls_error, 7),
            (E::HttpNotSupported, line_sender_error_http_not_supported, 8),
            (E::ServerFlushError, line_sender_error_server_flush_error, 9),
            (E::ConfigError, line_sender_error_config_error, 10),
            (E::ArrayError, line_sender_error_array_error, 11),
            (
                E::ProtocolVersionError,
                line_sender_error_protocol_version_error,
                12,
            ),
            (E::InvalidDecimal, line_sender_error_invalid_decimal, 13),
            (E::ServerRejection, line_sender_error_server_rejection, 14),
            (
                E::ArrowUnsupportedColumnKind,
                line_sender_error_arrow_unsupported_column_kind,
                15,
            ),
            (E::ArrowIngest, line_sender_error_arrow_ingest, 16),
            (E::FailoverRetry, line_sender_error_failover_retry, 17),
            (E::RoleMismatch, line_sender_error_role_mismatch, 18),
            (E::ConnectTimeout, line_sender_error_connect_timeout, 19),
            (E::HandshakeError, line_sender_error_handshake_error, 20),
            (
                E::UnsupportedServer,
                line_sender_error_unsupported_server,
                21,
            ),
            (E::ProtocolError, line_sender_error_protocol_error, 22),
            (E::InvalidBind, line_sender_error_invalid_bind, 23),
            (
                E::ServerSchemaMismatch,
                line_sender_error_server_schema_mismatch,
                24,
            ),
            (
                E::ServerParseError,
                line_sender_error_server_parse_error,
                25,
            ),
            (
                E::ServerInternalError,
                line_sender_error_server_internal_error,
                26,
            ),
            (
                E::ServerSecurityError,
                line_sender_error_server_security_error,
                27,
            ),
            (E::LimitExceeded, line_sender_error_limit_exceeded, 28),
            (
                E::ServerLimitExceeded,
                line_sender_error_server_limit_exceeded,
                29,
            ),
            (E::Cancelled, line_sender_error_cancelled, 30),
            (
                E::FailoverWouldDuplicate,
                line_sender_error_failover_would_duplicate,
                31,
            ),
            (E::SchemaDrift, line_sender_error_schema_drift, 32),
            (E::NoSchema, line_sender_error_no_schema, 33),
            (E::ArrowExport, line_sender_error_arrow_export, 34),
            (E::BatchTooLarge, line_sender_error_batch_too_large, 35),
            (
                E::StoreResendRequired,
                line_sender_error_store_resend_required,
                36,
            ),
            (E::SymbolDictFull, line_sender_error_symbol_dict_full, 37),
            (E::QueryTimeout, line_sender_error_query_timeout, 38),
            (E::FlushAborted, line_sender_error_flush_aborted, 39),
            (
                E::DiscoveryUnavailable,
                line_sender_error_discovery_unavailable,
                40,
            ),
            (E::DiscoveryRefused, line_sender_error_discovery_refused, 41),
            (
                E::NoEligibleServer,
                line_sender_error_no_eligible_server,
                42,
            ),
            (
                E::ManagedHandshakeRefused,
                line_sender_error_managed_handshake_refused,
                43,
            ),
        ]
    }

    #[test]
    fn line_sender_error_code_discriminants_are_abi_stable() {
        // Pin the numeric values exposed to C/FFI consumers (questdb-py via
        // ctypes/cffi, Go cgo, Java FFM) that cache them. Append-only.
        for (_code, variant, want) in c_error_code_abi() {
            assert_eq!(
                *variant as u32, *want,
                "{variant:?} discriminant changed — append-only ABI broken",
            );
        }
    }

    #[test]
    fn from_error_code_maps_to_pinned_discriminants() {
        // Exercises the REAL `impl From<ErrorCode>` and pins each code to its
        // C discriminant, so a transposed or wrong-but-valid arm is caught.
        for (code, variant, want) in c_error_code_abi() {
            let got: line_sender_error_code = (*code).into();
            assert_eq!(got as u32, *want, "From mapping for {code:?}");
            assert_eq!(*variant as u32, *want);
        }
    }

    #[test]
    fn c_header_line_sender_enum_matches_rust() {
        // Cross-check against the hand-maintained C header (the source of truth
        // C / C++ / Python compile against). The trailing comma anchors the
        // match to a whole enum entry, so `= 2` cannot masquerade as a prefix
        // of `= 23`. This guard would have caught the reader-header divergence.
        let header = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../include/questdb/ingress/line_sender.h"
        ));
        for (_code, variant, disc) in c_error_code_abi() {
            let needle = format!("{variant:?} = {disc},");
            assert!(
                header.contains(&needle),
                "C header is missing or disagrees on `{needle}` \
                 (include/questdb/ingress/line_sender.h vs the Rust enum)",
            );
        }
        // The header must not declare MORE codes than Rust knows about (an
        // added header variant without a matching Rust variant). Count enum
        // entries `line_sender_error_X = <digit>...,`.
        let header_variants = header
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                t.starts_with("line_sender_error_")
                    && t.trim_end().ends_with(',')
                    && t.split(" = ")
                        .nth(1)
                        .is_some_and(|r| r.trim_start().starts_with(|c: char| c.is_ascii_digit()))
            })
            .count();
        assert_eq!(
            header_variants,
            c_error_code_abi().len(),
            "C header declares {header_variants} error-code entries but Rust has {} \
             — a variant was added on one side only",
            c_error_code_abi().len(),
        );
    }

    #[test]
    fn mirrors_of_the_c_error_code_enum_are_complete() {
        // `c_header_line_sender_enum_matches_rust` guards only `line_sender.h`.
        // Two more hand-maintained mirrors of the same enum ship alongside it and
        // had no guard at all, so a newly appended code compiled fine while a C++
        // or Python caller could not name it. Both are kept in step here.
        //
        // Compare parsed ENTRY LISTS, not substrings. A `contains` search over the
        // whole file passes on every shape this exists to catch: an enumerator
        // commented out (`// symbol_dict_full = ...` still contains the needle), a
        // constant that drifted out of `class ClientErrorCode` to module scope
        // (where `ClientErrorCode.X` then raises `AttributeError`), and ghost
        // entries Rust does not have. Comparing lists pins ORDER and VALUE too, so
        // the append-only convention is covered in the same shot -- and values do
        // matter on the Python side: `ClientErrorCode` is a hand-typed table of
        // literals the system tests compare against `e.code`
        // (`arrow_polars_per_dtype.py`, `arrow_egress_fuzz.py`), not something read
        // back from the library.
        //
        // Line endings are normalised first: `include_str!` does not normalise, the
        // repo carries no `.gitattributes`, and CI runs this crate's tests on
        // Windows -- so on a CRLF checkout an unnormalised needle fails every entry.

        /// The text between `open` and the next `close`, exclusive.
        fn slice_between<'a>(hay: &'a str, open: &str, close: &str) -> Option<&'a str> {
            let start = hay.find(open)? + open.len();
            let len = hay[start..].find(close)?;
            Some(&hay[start..start + len])
        }

        /// The indented body of a Python class: everything after the `class` line
        /// up to (not including) the next statement at column 0.
        fn python_class_body<'a>(hay: &'a str, header: &str) -> Option<&'a str> {
            let rest = &hay[hay.find(header)? + header.len()..];
            let end = rest
                .match_indices('\n')
                .find(|(i, _)| rest[i + 1..].starts_with(|c: char| !c.is_whitespace()))
                .map_or(rest.len(), |(i, _)| i);
            Some(&rest[..end])
        }

        /// `NAME = VALUE` entries in file order. Skips blank lines, `comment`
        /// lines, and anything that is not a bare assignment to an identifier of
        /// the expected case -- which is what drops the Python docstring and any
        /// prose that happens to contain ` = `.
        fn entries(body: &str, comment: &str, upper: bool) -> Vec<(String, String)> {
            body.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(comment))
                .filter_map(|l| {
                    let (name, value) = l.strip_suffix(',').unwrap_or(l).split_once(" = ")?;
                    let named = !name.is_empty()
                        && name.chars().all(|c| {
                            c == '_'
                                || c.is_ascii_digit()
                                || if upper {
                                    c.is_ascii_uppercase()
                                } else {
                                    c.is_ascii_lowercase()
                                }
                        });
                    named.then(|| (name.to_string(), value.trim().to_string()))
                })
                .collect()
        }

        let cpp = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../include/questdb/ingress/line_sender_core.hpp"
        ))
        .replace("\r\n", "\n");
        let py = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../system_test/arrow_ffi.py"
        ))
        .replace("\r\n", "\n");

        // Slicing to the declaration is load-bearing, not tidiness: it is what
        // confines the match to the enum / class a caller actually names. A missing
        // anchor fails loudly rather than silently widening the search to the file.
        let cpp_body = slice_between(&cpp, "enum class error_code : int\n{\n", "\n};")
            .expect("line_sender_core.hpp must declare `enum class error_code : int`");
        let py_body = python_class_body(&py, "\nclass ClientErrorCode:")
            .expect("arrow_ffi.py must declare `class ClientErrorCode`");

        let (mut want_cpp, mut want_py) = (Vec::new(), Vec::new());
        for (_code, variant, disc) in c_error_code_abi() {
            let full = format!("{variant:?}");
            let short = full
                .strip_prefix("line_sender_error_")
                .expect("every variant carries the ABI prefix");
            want_cpp.push((short.to_string(), format!("::{full}")));
            want_py.push((short.to_uppercase(), disc.to_string()));
        }

        /// Names what actually drifted before falling back to a full list diff, so
        /// a single missing or stray entry does not arrive as two 38-element dumps
        /// the reader has to diff by eye.
        fn check(actual: &[(String, String)], want: &[(String, String)], what: &str, shape: &str) {
            let missing: Vec<_> = want.iter().filter(|e| !actual.contains(e)).collect();
            let unexpected: Vec<_> = actual.iter().filter(|e| !want.contains(e)).collect();
            assert!(
                missing.is_empty() && unexpected.is_empty(),
                "{what} has drifted from the Rust enum.\n  \
                 missing (add these): {missing:?}\n  \
                 unexpected (remove these): {unexpected:?}\n  \
                 each code appears exactly once, as {shape}",
            );
            assert_eq!(
                actual, want,
                "{what} holds every code but out of discriminant order -- the mirror \
                 is append-only, so a reorder means an edit landed in the wrong place",
            );
        }

        check(
            &entries(cpp_body, "//", false),
            &want_cpp,
            "`enum class error_code` in include/questdb/ingress/line_sender_core.hpp",
            "`<short> = ::line_sender_error_<short>,`",
        );
        check(
            &entries(py_body, "#", true),
            &want_py,
            "`class ClientErrorCode` in system_test/arrow_ffi.py",
            "`<SHORT> = <discriminant>`, inside the class body",
        );
    }

    fn utf8(bytes: &'static [u8]) -> line_sender_utf8 {
        line_sender_utf8 {
            len: bytes.len(),
            buf: bytes.as_ptr() as *const c_char,
        }
    }

    fn table_name(bytes: &'static [u8]) -> line_sender_table_name {
        unsafe { line_sender_table_name_assert(bytes.len(), bytes.as_ptr() as *const c_char) }
    }

    fn column_name(bytes: &'static [u8]) -> line_sender_column_name {
        unsafe { line_sender_column_name_assert(bytes.len(), bytes.as_ptr() as *const c_char) }
    }

    fn read_view_message(view: line_sender_qwpws_error_view) -> Vec<u8> {
        if view.message.is_null() {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(view.message as *const u8, view.message_len).to_vec() }
    }

    fn read_error_message(err: *const line_sender_error) -> String {
        unsafe {
            let mut len = 0;
            let ptr = line_sender_error_msg(err, &mut len);
            let bytes = std::slice::from_raw_parts(ptr as *const u8, len);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    fn blank_qwpws_error_view() -> line_sender_qwpws_error_view {
        line_sender_qwpws_error_view {
            category: line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_UNKNOWN,
            applied_policy: line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL,
            has_status: false,
            status: 0,
            has_message_sequence: false,
            message_sequence: 0,
            from_fsn: 0,
            to_fsn: 0,
            message: ptr::null(),
            message_len: 0,
        }
    }

    fn assert_parse_terminal_diagnostic(view: line_sender_qwpws_error_view) {
        assert_eq!(
            view.category,
            line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_PARSE_ERROR
        );
        assert_eq!(
            view.applied_policy,
            line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL
        );
        assert!(view.has_status);
        assert_eq!(view.status, QWP_STATUS_PARSE_ERROR);
        assert!(view.has_message_sequence);
        assert_eq!(view.message_sequence, FIRST_WIRE_SEQUENCE);
        assert_eq!(view.from_fsn, 0);
        assert_eq!(view.to_fsn, 0);
        assert_eq!(read_view_message(view), b"ffi bad line");
    }

    #[derive(Default)]
    struct CallbackState {
        calls: AtomicU64,
        category: AtomicU64,
        policy: AtomicU64,
        from_fsn: AtomicU64,
        to_fsn: AtomicU64,
    }

    unsafe extern "C" fn record_qwpws_error(
        user_data: *mut libc::c_void,
        view: *const line_sender_qwpws_error_view,
    ) {
        let state = unsafe { &*(user_data as *const CallbackState) };
        let view = unsafe { &*view };
        state.calls.fetch_add(1, Ordering::SeqCst);
        state.category.store(view.category as u64, Ordering::SeqCst);
        state
            .policy
            .store(view.applied_policy as u64, Ordering::SeqCst);
        state.from_fsn.store(view.from_fsn, Ordering::SeqCst);
        state.to_fsn.store(view.to_fsn, Ordering::SeqCst);
    }

    #[derive(Default)]
    struct PoolConnectionEventState {
        calls: AtomicU64,
        saw_connected: AtomicBool,
    }

    unsafe extern "C" fn record_pool_connection_event(
        user_data: *mut libc::c_void,
        event: *const questdb_connection_event,
    ) {
        let state = unsafe { &*(user_data as *const PoolConnectionEventState) };
        let event = unsafe { &*event };
        if event.kind == questdb_connection_event_connected {
            state.saw_connected.store(true, Ordering::SeqCst);
        }
        state.calls.fetch_add(1, Ordering::SeqCst);
    }

    fn read_request_until_blank<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
        // The mock server sets a short per-read timeout (~50ms) on accepted
        // sockets so the post-handshake read loop can poll for shutdown. That
        // same timeout applies to this handshake read, so a slow CI agent can
        // surface a transient WouldBlock/TimedOut before the client finishes
        // sending its upgrade request. Tolerate those by retrying until an
        // overall deadline, rather than propagating them (which previously made
        // callers .unwrap() panic and flake the test on macOS).
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if std::time::Instant::now() >= deadline {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(buf)
    }

    fn parse_header(req: &str, name: &str) -> Option<String> {
        for line in req.split("\r\n").skip(1) {
            if let Some((key, value)) = line.split_once(':')
                && key.trim().eq_ignore_ascii_case(name)
            {
                return Some(value.trim().to_string());
            }
        }
        None
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn sha1(input: &[u8]) -> [u8; 20] {
        let (mut h0, mut h1, mut h2, mut h3, mut h4) = (
            0x67452301u32,
            0xEFCDAB89,
            0x98BADCFE,
            0x10325476,
            0xC3D2E1F0,
        );
        let bit_len = (input.len() as u64).wrapping_mul(8);
        let mut padded = Vec::with_capacity(input.len() + 64);
        padded.extend_from_slice(input);
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());

        let mut words = [0u32; 80];
        for chunk in padded.as_chunks::<64>().0 {
            for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                words[idx] = u32::from_be_bytes(*word);
            }
            for idx in 16..80 {
                words[idx] = (words[idx - 3] ^ words[idx - 8] ^ words[idx - 14] ^ words[idx - 16])
                    .rotate_left(1);
            }

            let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
            for (idx, &word) in words.iter().enumerate() {
                let (f, k) = match idx {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h0 = h0.wrapping_add(a);
            h1 = h1.wrapping_add(b);
            h2 = h2.wrapping_add(c);
            h3 = h3.wrapping_add(d);
            h4 = h4.wrapping_add(e);
        }

        let mut out = [0u8; 20];
        for (idx, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&h.to_be_bytes());
        }
        out
    }

    fn compute_accept(key_b64: &str) -> String {
        let combined = format!("{key_b64}{WS_GUID}");
        base64_encode(&sha1(combined.as_bytes()))
    }

    fn upgrade_mock_stream_with_request(stream: &mut TcpStream) -> std::io::Result<String> {
        let req_bytes = read_request_until_blank(stream).unwrap();
        let req = String::from_utf8_lossy(&req_bytes);
        let key = parse_header(&req, "Sec-WebSocket-Key").expect("missing Sec-WebSocket-Key");
        let accept = compute_accept(&key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-QWP-Version: 1\r\n\
             \r\n"
        );
        stream.write_all(response.as_bytes())?;
        Ok(req.into_owned())
    }

    fn upgrade_mock_stream(stream: &mut TcpStream) {
        upgrade_mock_stream_with_request(stream).unwrap();
    }

    fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header)?;
        let masked = (header[1] & 0x80) != 0;
        let payload_len = match header[1] & 0x7F {
            126 => {
                let mut bytes = [0u8; 2];
                stream.read_exact(&mut bytes)?;
                u16::from_be_bytes(bytes) as usize
            }
            127 => {
                let mut bytes = [0u8; 8];
                stream.read_exact(&mut bytes)?;
                u64::from_be_bytes(bytes) as usize
            }
            len => len as usize,
        };
        let mut mask = [0u8; 4];
        if masked {
            stream.read_exact(&mut mask)?;
        }
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload)?;
        if masked {
            for (idx, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[idx & 3];
            }
        }
        Ok(payload)
    }

    fn write_server_binary_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
        let mut frame = vec![0x82];
        let payload_len = payload.len();
        if payload_len <= 125 {
            frame.push(payload_len as u8);
        } else if payload_len <= 0xFFFF {
            frame.push(126);
            frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(payload_len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        stream.write_all(&frame)
    }

    fn write_qwp_error_response(
        stream: &mut TcpStream,
        status: u8,
        wire_seq: u64,
        message: &[u8],
    ) -> std::io::Result<()> {
        let mut payload = Vec::new();
        payload.push(status);
        payload.extend_from_slice(&wire_seq.to_le_bytes());
        payload.extend_from_slice(&(message.len() as u16).to_le_bytes());
        payload.extend_from_slice(message);
        write_server_binary_frame(stream, &payload)
    }

    fn write_server_info_frame(stream: &mut TcpStream) -> std::io::Result<()> {
        let mut payload = Vec::new();
        payload.push(0x18); // SERVER_INFO
        payload.push(0x00); // role = standalone
        payload.extend_from_slice(&1u64.to_le_bytes()); // epoch
        payload.extend_from_slice(&0u32.to_le_bytes()); // capabilities
        payload.extend_from_slice(&0i64.to_le_bytes()); // server_wall_ns
        payload.extend_from_slice(&0u16.to_le_bytes()); // cluster_id len
        payload.extend_from_slice(&0u16.to_le_bytes()); // node_id len

        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(b"QWP1");
        frame.push(1); // version
        frame.push(0); // flags
        frame.extend_from_slice(&0u16.to_le_bytes()); // table_count
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        write_server_binary_frame(stream, &frame)
    }

    struct PooledQwpMock {
        port: u16,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl PooledQwpMock {
        fn spawn(max_accepts: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);

            let join = thread::spawn(move || {
                let mut accepted = 0;
                let mut handlers = Vec::new();
                while accepted < max_accepts && !stop_c.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            accepted += 1;
                            stream
                                .set_read_timeout(Some(Duration::from_millis(50)))
                                .unwrap();
                            stream
                                .set_write_timeout(Some(Duration::from_secs(5)))
                                .unwrap();
                            let stop_h = Arc::clone(&stop_c);
                            handlers.push(thread::spawn(move || {
                                let _request = match upgrade_mock_stream_with_request(&mut stream) {
                                    Ok(request) => request,
                                    Err(_) => return,
                                };
                                if _request.starts_with("GET /read/v1 ") {
                                    let _ = write_server_info_frame(&mut stream);
                                }
                                let mut buf = [0u8; 256];
                                while !stop_h.load(Ordering::SeqCst) {
                                    match stream.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(_) => {}
                                        Err(err)
                                            if err.kind() == std::io::ErrorKind::WouldBlock
                                                || err.kind() == std::io::ErrorKind::TimedOut => {}
                                        Err(_) => break,
                                    }
                                }
                            }));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for handler in handlers {
                    let _ = handler.join();
                }
            });

            Self {
                port,
                stop,
                join: Some(join),
            }
        }

        fn conf(&self) -> String {
            // lazy_connect: these tests exercise the store-and-forward borrow
            // model (buffer locally, background connect), not eager startup.
            format!(
                "ws::addr=127.0.0.1:{};sender_pool_min=1;sender_pool_max=2;\
                 close_flush_timeout_millis=50;lazy_connect=true;",
                self.port
            )
        }
    }

    impl Drop for PooledQwpMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    fn connect_pool(conf: &str, err: &mut *mut questdb_error) -> *mut questdb_db {
        let db = unsafe { questdb_db_connect(conf.as_ptr() as *const c_char, conf.len(), err) };
        assert!(!db.is_null(), "pool connect failed");
        assert!(err.is_null(), "pool connect set unexpected error");
        db
    }

    fn fill_qwp_ws_row(
        buffer: *mut line_sender_buffer,
        qty: i64,
        err: &mut *mut line_sender_error,
    ) {
        unsafe {
            assert!(line_sender_buffer_table(buffer, table_name(b"trades"), err));
            assert!(err.is_null());
            assert!(line_sender_buffer_column_i64(
                buffer,
                column_name(b"qty"),
                qty,
                err
            ));
            assert!(err.is_null());
            assert!(line_sender_buffer_at_now(buffer, err));
            assert!(err.is_null());
        }
    }

    fn fill_column_chunk(chunk: *mut qwp_chunk, qty: i64, err: &mut *mut line_sender_error) {
        unsafe {
            let qtys = [qty];
            let timestamps = [1_700_000_000_000_000_000i64];
            assert!(qwp_chunk_column_i64(
                chunk,
                b"qty".as_ptr() as *const c_char,
                3,
                qtys.as_ptr(),
                qtys.len(),
                ptr::null(),
                err
            ));
            assert!(err.is_null());
            assert!(qwp_chunk_at_nanos(
                chunk,
                timestamps.as_ptr(),
                timestamps.len(),
                err
            ));
            assert!(err.is_null());
        }
    }

    #[cfg(feature = "arrow")]
    fn export_i64_arrow_array(
        values: Vec<i64>,
    ) -> (arrow::ffi::FFI_ArrowArray, arrow::ffi::FFI_ArrowSchema) {
        use std::sync::Arc;

        use arrow::array::{Array, ArrayRef, Int64Array, StructArray};
        use arrow::datatypes::{DataType, Field};

        let column = Arc::new(Int64Array::from(values)) as ArrayRef;
        let array = StructArray::from(vec![(
            Arc::new(Field::new("qty", DataType::Int64, false)),
            column,
        )]);
        arrow::ffi::to_ffi(&array.to_data()).expect("export Arrow array to C data interface")
    }

    #[cfg(feature = "arrow")]
    unsafe fn release_arrow_array_if_needed(array: &mut arrow::ffi::FFI_ArrowArray) {
        if let Some(release) = array.release {
            unsafe { release(array) };
        }
    }

    fn assert_line_error_contains(
        err: &mut *mut line_sender_error,
        code: line_sender_error_code,
        needle: &str,
    ) {
        assert!(!err.is_null(), "expected line_sender_error");
        assert_err_code(unsafe { line_sender_error_get_code(*err) }, code);
        let message = read_error_message(*err);
        assert!(
            message.contains(needle),
            "expected error message to contain {needle:?}, got: {message}"
        );
        free_err(err);
    }

    fn assert_client_error_contains(
        err: &mut *mut questdb_error,
        code: questdb_error_code,
        needle: &str,
    ) {
        assert!(!err.is_null(), "expected questdb_error");
        assert_eq!(unsafe { questdb_error_get_code(*err) } as u32, code as u32);
        let message = unsafe {
            let mut len = 0;
            let ptr = questdb_error_msg(*err, &mut len);
            let bytes = std::slice::from_raw_parts(ptr as *const u8, len);
            String::from_utf8_lossy(bytes).into_owned()
        };
        assert!(
            message.contains(needle),
            "expected client error message to contain {needle:?}, got: {message}"
        );
        unsafe { questdb_error_free(*err) };
        *err = ptr::null_mut();
    }

    fn new_udp_sender(err: &mut *mut line_sender_error) -> *mut line_sender {
        unsafe {
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_udp,
                utf8(b"127.0.0.1"),
                9009,
            );
            assert!(!opts.is_null());
            let sender = line_sender_build(opts, err);
            line_sender_opts_free(opts);
            assert!(!sender.is_null());
            assert!(err.is_null());
            sender
        }
    }

    #[test]
    fn pooled_qwp_sender_rejects_flush_after_db_close_and_returns_safely() {
        let server = PooledQwpMock::spawn(1);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let table = b"trades";
            let chunk = qwp_chunk_new(table.as_ptr() as *const c_char, table.len(), &mut err);
            assert!(!chunk.is_null());
            assert!(err.is_null());

            questdb_db_close(db);

            assert!(!qwp_sender_flush_chunk(sender, chunk, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "QuestDb pool is closed",
            );

            questdb_db_return_sender(ptr::null_mut(), sender);
            qwp_chunk_free(chunk);
        }
    }

    #[test]
    fn pooled_sfa_borrow_delivers_connection_event_through_c_abi() {
        let server = PooledQwpMock::spawn(1);
        let callback_state = PoolConnectionEventState::default();
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = questdb_db_connect_with_event_handler(
                conf.as_ptr() as *const c_char,
                conf.len(),
                Some(record_pool_connection_event),
                &callback_state as *const PoolConnectionEventState as *mut libc::c_void,
                0,
                &mut err,
            );
            assert!(!db.is_null(), "pool connect failed");
            assert!(err.is_null());

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while callback_state.calls.load(Ordering::SeqCst) == 0
                || questdb_db_connection_events_delivered(db) == 0
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for pooled SFA Connected callback"
                );
                thread::sleep(Duration::from_millis(5));
            }
            assert!(callback_state.saw_connected.load(Ordering::SeqCst));
            assert_eq!(questdb_db_connection_events_dropped(db), 0);

            // Keep the owned sender alive across pool close. close() must
            // detach and join the dispatcher before the binding may release
            // user_data; a later transport death from this runner is silent.
            questdb_db_close(db);
            let calls_after_close = callback_state.calls.load(Ordering::SeqCst);
            drop(server);
            thread::sleep(Duration::from_millis(200));
            assert_eq!(
                callback_state.calls.load(Ordering::SeqCst),
                calls_after_close,
                "callback ran after questdb_db_close returned"
            );

            questdb_db_return_sender(ptr::null_mut(), sender);
        }
    }

    #[test]
    fn pooled_qwp_sender_fsn_apis_report_publication_progress() {
        let server = PooledQwpMock::spawn(1);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let table = b"trades";
            let chunk = qwp_chunk_new(table.as_ptr() as *const c_char, table.len(), &mut err);
            assert!(!chunk.is_null());
            assert!(err.is_null());

            let mut fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };
            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);
            assert_eq!(fsn.value, 0);

            fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };
            assert!(qwp_sender_acked_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);
            assert_eq!(fsn.value, 0);

            fill_column_chunk(chunk, 42, &mut err);

            assert!(qwp_sender_flush_chunk_and_get_fsn(
                sender, chunk, &mut fsn, &mut err
            ));
            assert!(err.is_null());
            assert!(fsn.has_value);
            let first_fsn = fsn.value;
            assert_eq!(qwp_chunk_row_count(chunk, &mut err), 0);
            assert!(err.is_null());

            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(fsn.has_value);
            assert_eq!(fsn.value, first_fsn);

            assert!(qwp_sender_acked_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);

            questdb_db_return_sender(ptr::null_mut(), sender);
            qwp_chunk_free(chunk);
            questdb_db_close(db);
        }
    }

    #[test]
    fn qwp_sender_fsn_outputs_are_required() {
        unsafe {
            let mut err = ptr::null_mut();

            assert!(!qwp_sender_flush_chunk_and_get_fsn(
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_chunk_and_get_fsn requires non-NULL fsn_out",
            );

            assert!(!qwp_sender_published_fsn(
                ptr::null(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_published_fsn requires non-NULL fsn_out",
            );

            assert!(!qwp_sender_acked_fsn(
                ptr::null(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_acked_fsn requires non-NULL fsn_out",
            );
        }
    }

    #[test]
    fn qwp_sender_fsn_apis_reject_null_sender() {
        unsafe {
            let mut err = ptr::null_mut();
            let mut fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };

            assert!(!qwp_sender_flush_chunk_and_get_fsn(
                ptr::null_mut(),
                ptr::null_mut(),
                &mut fsn,
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_chunk_and_get_fsn: sender pointer is NULL",
            );

            assert!(!qwp_sender_published_fsn(ptr::null(), &mut fsn, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_published_fsn: sender pointer is NULL",
            );

            assert!(!qwp_sender_acked_fsn(ptr::null(), &mut fsn, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_acked_fsn: sender pointer is NULL",
            );
        }
    }

    #[cfg(feature = "arrow")]
    #[test]
    fn pooled_qwp_sender_arrow_fsn_api_reports_publication_progress() {
        let server = PooledQwpMock::spawn(1);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let (mut array, schema) = export_i64_arrow_array(vec![1, 2, 3]);
            let mut fsn = line_sender_qwpws_fsn {
                has_value: false,
                value: 0,
            };
            let ok = qwp_sender_flush_arrow_batch_at_now_and_get_fsn(
                sender,
                table_name(b"trades"),
                &mut array,
                &schema,
                ptr::null(),
                0,
                &mut fsn,
                &mut err,
            );
            if !ok {
                let message = if err.is_null() {
                    "<no error object>".to_string()
                } else {
                    read_error_message(err)
                };
                panic!("Arrow FSN flush failed: {message}");
            }
            assert!(err.is_null());
            assert!(
                array.release.is_none(),
                "successful Arrow FSN flush must consume the ArrowArray"
            );
            assert!(fsn.has_value);
            let first_fsn = fsn.value;

            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(fsn.has_value);
            assert_eq!(fsn.value, first_fsn);

            questdb_db_return_sender(ptr::null_mut(), sender);
            questdb_db_close(db);
        }
    }

    #[cfg(feature = "arrow")]
    #[test]
    fn qwp_sender_arrow_fsn_output_is_required_before_import() {
        let server = PooledQwpMock::spawn(1);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let (mut array, schema) = export_i64_arrow_array(vec![1, 2, 3]);
            assert!(!qwp_sender_flush_arrow_batch_at_now_and_get_fsn(
                sender,
                table_name(b"trades"),
                &mut array,
                &schema,
                ptr::null(),
                0,
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_arrow_batch_at_now_and_get_fsn requires non-NULL fsn_out",
            );
            assert!(
                array.release.is_some(),
                "NULL fsn_out must be rejected before ArrowArray import"
            );
            release_arrow_array_if_needed(&mut array);

            assert!(!qwp_sender_flush_arrow_batch_at_column_and_get_fsn(
                sender,
                table_name(b"trades"),
                ptr::null_mut(),
                ptr::null(),
                column_name(b"ts"),
                ptr::null(),
                0,
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_arrow_batch_at_column_and_get_fsn requires non-NULL fsn_out",
            );

            questdb_db_return_sender(ptr::null_mut(), sender);
            questdb_db_close(db);
        }
    }

    #[test]
    fn pooled_qwp_sender_rejects_buffer_flush_after_db_close_and_returns_safely() {
        let server = PooledQwpMock::spawn(2);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let buffer = questdb_db_new_buffer(db, &mut err);
            assert!(!buffer.is_null());

            questdb_db_close(db);

            assert!(!qwp_sender_flush_buffer(sender, buffer, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "QuestDb pool is closed",
            );

            questdb_db_return_sender(ptr::null_mut(), sender);
            line_sender_buffer_free(buffer);
        }
    }

    #[test]
    fn pooled_qwp_sender_buffer_fsn_apis_report_publication_progress() {
        let server = PooledQwpMock::spawn(1);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = connect_pool(&conf, &mut err);

            let sender = questdb_db_borrow_sender(db, &mut err);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let buffer = questdb_db_new_buffer(db, &mut err);
            assert!(!buffer.is_null());
            assert!(err.is_null());

            let mut fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };
            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);
            assert_eq!(fsn.value, 0);

            fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };
            assert!(qwp_sender_acked_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);
            assert_eq!(fsn.value, 0);

            fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };
            assert!(qwp_sender_flush_buffer_and_keep_and_get_fsn(
                sender, buffer, &mut fsn, &mut err
            ));
            assert!(err.is_null());
            assert!(!fsn.has_value);
            assert_eq!(fsn.value, 0);

            assert!(!qwp_sender_flush_buffer_and_get_fsn(
                sender,
                ptr::null_mut(),
                &mut fsn,
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "requires a non-NULL buffer",
            );
            assert!(!qwp_sender_flush_buffer_and_keep_and_get_fsn(
                sender,
                ptr::null(),
                &mut fsn,
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "requires a non-NULL buffer",
            );

            fill_qwp_ws_row(buffer, 42, &mut err);
            assert_eq!(line_sender_buffer_row_count(buffer), 1);

            assert!(qwp_sender_flush_buffer_and_keep_and_get_fsn(
                sender, buffer, &mut fsn, &mut err
            ));
            assert!(err.is_null());
            assert!(fsn.has_value);
            let first_fsn = fsn.value;
            assert_eq!(line_sender_buffer_row_count(buffer), 1);

            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(fsn.has_value);
            assert_eq!(fsn.value, first_fsn);

            assert!(qwp_sender_flush_buffer_and_get_fsn(
                sender, buffer, &mut fsn, &mut err
            ));
            assert!(err.is_null());
            assert!(fsn.has_value);
            let second_fsn = fsn.value;
            assert!(second_fsn > first_fsn);
            assert_eq!(line_sender_buffer_row_count(buffer), 0);

            assert!(qwp_sender_published_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(fsn.has_value);
            assert_eq!(fsn.value, second_fsn);

            assert!(qwp_sender_acked_fsn(sender, &mut fsn, &mut err));
            assert!(err.is_null());
            assert!(!fsn.has_value);

            questdb_db_return_sender(ptr::null_mut(), sender);
            line_sender_buffer_free(buffer);
            questdb_db_close(db);
        }
    }

    #[test]
    fn buffer_fsn_outputs_are_required() {
        unsafe {
            let mut err = ptr::null_mut();

            assert!(!qwp_sender_flush_buffer_and_get_fsn(
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_buffer_and_get_fsn requires non-NULL fsn_out",
            );

            assert!(!qwp_sender_flush_buffer_and_keep_and_get_fsn(
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_buffer_and_keep_and_get_fsn requires non-NULL fsn_out",
            );

            assert!(!qwp_sender_published_fsn(
                ptr::null(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_published_fsn requires non-NULL fsn_out",
            );

            assert!(!qwp_sender_acked_fsn(
                ptr::null(),
                ptr::null_mut(),
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_acked_fsn requires non-NULL fsn_out",
            );
        }
    }

    #[test]
    fn buffer_fsn_apis_reject_null_sender() {
        unsafe {
            let mut err = ptr::null_mut();
            let mut fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };

            assert!(!qwp_sender_flush_buffer_and_get_fsn(
                ptr::null_mut(),
                ptr::null_mut(),
                &mut fsn,
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_buffer_and_get_fsn: sender pointer is NULL",
            );

            assert!(!qwp_sender_flush_buffer_and_keep_and_get_fsn(
                ptr::null_mut(),
                ptr::null(),
                &mut fsn,
                &mut err
            ));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_flush_buffer_and_keep_and_get_fsn: sender pointer is NULL",
            );

            assert!(!qwp_sender_published_fsn(ptr::null(), &mut fsn, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_published_fsn: sender pointer is NULL",
            );

            assert!(!qwp_sender_acked_fsn(ptr::null(), &mut fsn, &mut err));
            assert_line_error_contains(
                &mut err,
                line_sender_error_code::line_sender_error_invalid_api_call,
                "qwp_sender_acked_fsn: sender pointer is NULL",
            );
        }
    }

    #[test]
    fn pooled_reader_rejects_prepare_after_db_close_and_closes_safely() {
        let server = PooledQwpMock::spawn(2);
        unsafe {
            let mut err = ptr::null_mut();
            let conf = server.conf();
            let db = questdb_db_connect(conf.as_ptr() as *const c_char, conf.len(), &mut err);
            assert!(!db.is_null());
            assert!(err.is_null());

            let reader = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(!reader.is_null());
            assert!(err.is_null());

            questdb_db_close(db);

            let query = egress::qwp_reader_prepare(reader, utf8(b"select 1"), &mut err);
            assert!(query.is_null());
            assert_client_error_contains(
                &mut err,
                questdb_error_code::line_sender_error_invalid_api_call,
                "QuestDb pool is closed",
            );

            egress::qwp_reader_close(reader);
        }
    }

    #[test]
    fn double_close_leaked_active_cursor_reader_preserves_pool_slot_cap() {
        let server = PooledQwpMock::spawn(6);
        let conf = format!(
            "ws::addr=127.0.0.1:{};sender_pool_min=0;query_pool_min=0;\
             query_pool_max=2;acquire_timeout_ms=0;pool_reap=manual;",
            server.port
        );
        unsafe {
            let mut err: *mut questdb_error = ptr::null_mut();
            let db = questdb_db_connect(conf.as_ptr() as *const c_char, conf.len(), &mut err);
            assert!(!db.is_null(), "pool connect must succeed");
            assert!(err.is_null());

            // Fill query_pool_max=2.
            let r1 = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(!r1.is_null());
            assert!(err.is_null());
            let r2 = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(!r2.is_null());
            assert!(err.is_null());

            // 3rd borrow fails while at cap=2.
            let r_over = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(r_over.is_null());
            assert!(!err.is_null());
            questdb_error_free(err);
            err = ptr::null_mut();

            // Open an active query on r1 so qwp_reader_close takes the leak path.
            let q1 = egress::qwp_reader_prepare(r1, utf8(b"select 1"), &mut err);
            assert!(!q1.is_null());
            assert!(err.is_null());
            assert_eq!(egress::qwp_reader_has_active_query(r1), 1);

            // First close leaks r1 and releases its single pool slot (in_use: 2 -> 1).
            egress::qwp_reader_close(r1);
            assert_eq!(egress::qwp_reader_has_active_query(r1), 1);

            // Second close on the leaked reader must be a no-op (must NOT
            // decrement in_use a second time).
            egress::qwp_reader_close(r1);

            // Exactly one slot should now be available (r2 still holds the other).
            let r3 = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(!r3.is_null(), "single leaked slot must be reusable");
            assert!(err.is_null());
            let r_over2 = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(
                r_over2.is_null(),
                "double-close must not release more than one pool slot"
            );
            assert!(!err.is_null());
            questdb_error_free(err);
            err = ptr::null_mut();

            // Freeing q1 must keep cursor_active latched on the leaked reader
            // so a third close cannot recycle r1 into state.free or decrement
            // in_use again, and new queries on r1 remain rejected.
            egress::qwp_reader_query_free(q1);
            assert_eq!(egress::qwp_reader_has_active_query(r1), 1);

            let q_after = egress::qwp_reader_prepare(r1, utf8(b"select 1"), &mut err);
            assert!(q_after.is_null());
            assert!(!err.is_null());
            assert_eq!(
                questdb_error_get_code(err) as u32,
                questdb_error_code::line_sender_error_invalid_api_call as u32
            );
            questdb_error_free(err);
            err = ptr::null_mut();

            egress::qwp_reader_close(r1);
            let r_over3 = egress::questdb_db_borrow_reader(db, &mut err);
            assert!(
                r_over3.is_null(),
                "close after query_free on leaked reader must not return reader to pool"
            );
            assert!(!err.is_null());
            questdb_error_free(err);

            egress::qwp_reader_close(r2);
            egress::qwp_reader_close(r3);
            questdb_db_close(db);
        }
    }

    #[test]
    fn qwpws_progress_opts_reject_non_websocket_protocol() {
        unsafe {
            let mut err = ptr::null_mut();
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_udp,
                utf8(b"127.0.0.1"),
                9009,
            );
            assert!(!opts.is_null());

            assert!(!line_sender_opts_qwpws_progress(
                opts,
                line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL,
                &mut err
            ));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_config_error,
            );

            free_err(&mut err);
            line_sender_opts_free(opts);
        }
    }

    #[test]
    fn owned_by_opts_accept_only_a_websocket_owner() {
        unsafe {
            let mut err = ptr::null_mut();
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_ws,
                utf8(b"127.0.0.1"),
                9000,
            );
            assert!(!opts.is_null());
            assert!(line_sender_opts_owned_by(
                opts,
                utf8("caf\u{e9} team".as_bytes()),
                &mut err
            ));
            assert!(err.is_null());
            // Naming another owner is refused.
            assert!(!line_sender_opts_owned_by(opts, utf8(b"team_b"), &mut err));
            assert_client_error_contains(
                &mut err,
                questdb_error_code::line_sender_error_config_error,
                "\"owned_by\" is already specified",
            );
            line_sender_opts_free(opts);

            // So is a blank owner, a NULL one included, on opts that name none
            // yet.
            let null_owner = line_sender_utf8 {
                len: 0,
                buf: ptr::null(),
            };
            for owner in [utf8(b""), utf8(b" "), null_owner] {
                let opts = line_sender_opts_new(
                    line_sender_protocol::line_sender_protocol_ws,
                    utf8(b"127.0.0.1"),
                    9000,
                );
                assert!(!opts.is_null());
                assert!(!line_sender_opts_owned_by(opts, owner, &mut err));
                assert_client_error_contains(
                    &mut err,
                    questdb_error_code::line_sender_error_config_error,
                    "\"owned_by\" cannot be empty or blank.",
                );
                line_sender_opts_free(opts);
            }

            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_tcp,
                utf8(b"127.0.0.1"),
                9009,
            );
            assert!(!opts.is_null());
            assert!(!line_sender_opts_owned_by(opts, utf8(b"team_a"), &mut err));
            assert_client_error_contains(
                &mut err,
                questdb_error_code::line_sender_error_config_error,
                "The \"owned_by\" setting is only supported for QWP/WebSocket.",
            );
            line_sender_opts_free(opts);
        }
    }

    #[test]
    fn qwpws_fsn_outputs_are_required() {
        unsafe {
            let mut err = ptr::null_mut();
            let sender = new_udp_sender(&mut err);

            assert!(!line_sender_qwpws_published_fsn(
                sender,
                ptr::null_mut(),
                &mut err
            ));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );

            free_err(&mut err);
            line_sender_close(sender);
        }
    }

    #[test]
    fn qwpws_extensions_reject_non_websocket_sender() {
        unsafe {
            let mut err = ptr::null_mut();
            let sender = new_udp_sender(&mut err);
            let mut fsn = line_sender_qwpws_fsn {
                has_value: true,
                value: u64::MAX,
            };

            assert!(!line_sender_qwpws_published_fsn(sender, &mut fsn, &mut err));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            free_err(&mut err);

            let mut progressed = true;
            assert!(!line_sender_qwpws_drive_once(
                sender,
                &mut progressed,
                &mut err
            ));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            free_err(&mut err);

            assert!(!line_sender_qwpws_wait(sender, 0, 0, &mut err));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            free_err(&mut err);

            let mut dropped = u64::MAX;
            assert!(!line_sender_qwpws_errors_dropped(
                sender,
                &mut dropped,
                &mut err
            ));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            free_err(&mut err);

            assert!(!line_sender_qwpws_close_drain(sender, &mut err));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            free_err(&mut err);

            line_sender_close(sender);
        }
    }

    #[test]
    fn qwpws_poll_error_uses_owned_object_view() {
        let owned = Box::new(line_sender_qwpws_error {
            category: line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_NOT_WRITABLE,
            applied_policy: line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_RETRIABLE_OTHER,
            status: Some(0x0c),
            message_sequence: Some(42),
            from_fsn: 7,
            to_fsn: 9,
            message: b"complete diagnostic".to_vec(),
        });
        let raw = Box::into_raw(owned);

        unsafe {
            let view = line_sender_qwpws_error_get_view(raw);
            assert_eq!(
                view.category,
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_NOT_WRITABLE
            );
            assert_eq!(
                view.applied_policy,
                line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_RETRIABLE_OTHER
            );
            assert!(view.has_status);
            assert_eq!(view.status, 0x0c);
            assert!(view.has_message_sequence);
            assert_eq!(view.message_sequence, 42);
            assert_eq!(view.from_fsn, 7);
            assert_eq!(view.to_fsn, 9);
            assert_eq!(view.message_len, "complete diagnostic".len());
            let message = std::slice::from_raw_parts(view.message as *const u8, view.message_len);
            assert_eq!(message, b"complete diagnostic");

            line_sender_qwpws_error_free(raw);
        }
    }

    /// Reads the ClientHello a TLS client sends first, and returns the groups
    /// of its `supported_groups` and `key_share` extensions, each in the
    /// client's order of preference.
    fn read_client_hello_groups(stream: &mut TcpStream) -> (Vec<u16>, Vec<u16>) {
        fn split<'a>(buf: &mut &'a [u8], len: usize) -> &'a [u8] {
            let (head, tail) = buf.split_at(len);
            *buf = tail;
            head
        }
        fn read_u16(buf: &mut &[u8]) -> u16 {
            let bytes = split(buf, 2);
            u16::from_be_bytes([bytes[0], bytes[1]])
        }
        fn read_u16_list(buf: &mut &[u8]) -> Vec<u16> {
            let len = read_u16(buf).into();
            let mut list = split(buf, len);
            let mut values = Vec::new();
            while !list.is_empty() {
                values.push(read_u16(&mut list));
            }
            values
        }

        let mut header = [0u8; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0x16, "expected a TLS handshake record");
        let mut record = vec![0u8; u16::from_be_bytes([header[3], header[4]]).into()];
        stream.read_exact(&mut record).unwrap();
        let mut hello = &record[..];
        assert_eq!(split(&mut hello, 4)[0], 0x01, "expected a ClientHello");
        split(&mut hello, 2 + 32); // legacy_version, random
        let len = split(&mut hello, 1)[0].into();
        split(&mut hello, len); // legacy_session_id
        let len = read_u16(&mut hello).into();
        split(&mut hello, len); // cipher_suites
        let len = split(&mut hello, 1)[0].into();
        split(&mut hello, len); // legacy_compression_methods
        let len = read_u16(&mut hello).into();
        let mut extensions = split(&mut hello, len);
        let mut groups = Vec::new();
        let mut key_share_groups = Vec::new();
        while !extensions.is_empty() {
            let extension_type = read_u16(&mut extensions);
            let len = read_u16(&mut extensions).into();
            let mut data = split(&mut extensions, len);
            match extension_type {
                0x000a => groups = read_u16_list(&mut data), // supported_groups
                0x0033 => {
                    // key_share: entries of group, key_exchange<1..2^16-1>
                    let len = read_u16(&mut data).into();
                    let mut entries = split(&mut data, len);
                    while !entries.is_empty() {
                        key_share_groups.push(read_u16(&mut entries));
                        let len = read_u16(&mut entries).into();
                        split(&mut entries, len);
                    }
                }
                _ => {}
            }
        }
        (groups, key_share_groups)
    }

    /// The C ABI pins `questdb-rs` to aws-lc-rs, the one rustls provider with
    /// ML-KEM. Its TLS connections offer the X25519MLKEM768 hybrid first and
    /// send a key share for it, so a server that supports it can select it
    /// without a HelloRetryRequest. On ring, the first group is classical.
    #[test]
    fn tls_client_hello_offers_post_quantum_key_exchange_first() {
        const X25519MLKEM768: u16 = 0x11ec;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            // Returning drops the connection, which fails the handshake.
            read_client_hello_groups(&mut stream)
        });

        unsafe {
            let mut err = ptr::null_mut();
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_tcps,
                utf8(b"127.0.0.1"),
                port,
            );
            assert!(!opts.is_null());
            let sender = line_sender_build(opts, &mut err);
            line_sender_opts_free(opts);
            assert!(sender.is_null());
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_tls_error,
            );
            free_err(&mut err);
        }

        let (groups, key_share_groups) = server.join().unwrap();
        assert_eq!(
            groups.first(),
            Some(&X25519MLKEM768),
            "supported_groups: {groups:04x?}"
        );
        assert_eq!(
            key_share_groups.first(),
            Some(&X25519MLKEM768),
            "key_share groups: {key_share_groups:04x?}"
        );
    }

    #[test]
    fn qwpws_wait_refuses_local_durable_level_without_local_opt_in() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_mock_stream(&mut stream);
            // Hold the connection until the client closes it.
            let mut sink = [0u8; 256];
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
        });

        unsafe {
            let mut err = ptr::null_mut();
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_ws,
                utf8(b"127.0.0.1"),
                port,
            );
            assert!(!opts.is_null());
            let sender = line_sender_build(opts, &mut err);
            line_sender_opts_free(opts);
            assert!(!sender.is_null());
            assert!(err.is_null());

            // Level 2 must reach the local durable level, which a sender
            // opened without `request_durable_ack=local` refuses; read as the
            // OK level, the wait would succeed on acceptance alone.
            assert!(!line_sender_qwpws_wait(
                sender,
                qwpws_ack_level_local_durable,
                0,
                &mut err
            ));
            assert!(!err.is_null());
            assert_err_code(
                line_sender_error_get_code(err),
                line_sender_error_code::line_sender_error_invalid_api_call,
            );
            let msg = read_error_message(err);
            assert!(
                msg.contains("AckLevel::LocalDurable requires `request_durable_ack=local`"),
                "got: {msg}"
            );
            free_err(&mut err);

            line_sender_close(sender);
        }
        server.join().unwrap();
    }

    #[test]
    fn qwpws_terminal_diagnostic_remains_visible_after_poll() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            upgrade_mock_stream(&mut stream);
            let _ = read_frame(&mut stream).unwrap();
            write_qwp_error_response(
                &mut stream,
                QWP_STATUS_PARSE_ERROR,
                FIRST_WIRE_SEQUENCE,
                b"ffi bad line",
            )
            .unwrap();
            thread::sleep(Duration::from_millis(50));
        });

        unsafe {
            let mut err = ptr::null_mut();
            let callback_state = CallbackState::default();
            let opts = line_sender_opts_new(
                line_sender_protocol::line_sender_protocol_ws,
                utf8(b"127.0.0.1"),
                port,
            );
            assert!(!opts.is_null());
            assert!(line_sender_opts_qwpws_error_handler(
                opts,
                Some(record_qwpws_error),
                &callback_state as *const CallbackState as *mut libc::c_void,
                &mut err
            ));
            assert!(err.is_null());
            let sender = line_sender_build(opts, &mut err);
            line_sender_opts_free(opts);
            assert!(!sender.is_null());
            assert!(err.is_null());

            let buffer = line_sender_buffer_new_for_sender(sender);
            assert!(!buffer.is_null());
            assert!(line_sender_buffer_table(
                buffer,
                table_name(b"trades"),
                &mut err
            ));
            assert!(err.is_null());
            assert!(line_sender_buffer_column_i64(
                buffer,
                column_name(b"price"),
                42,
                &mut err
            ));
            assert!(err.is_null());
            assert!(line_sender_buffer_at_now(buffer, &mut err));
            assert!(err.is_null());
            assert!(line_sender_flush(sender, buffer, &mut err));
            assert!(err.is_null());

            let mut polled = false;
            for _ in 0..500 {
                let mut qwp_error = ptr::null_mut();
                assert!(line_sender_qwpws_poll_error(
                    sender,
                    &mut qwp_error,
                    &mut err
                ));
                assert!(err.is_null());
                if !qwp_error.is_null() {
                    let view = line_sender_qwpws_error_get_view(qwp_error);
                    assert_parse_terminal_diagnostic(view);
                    line_sender_qwpws_error_free(qwp_error);
                    polled = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(polled);

            assert!(!line_sender_flush(sender, buffer, &mut err));
            assert!(!err.is_null());
            assert_eq!(callback_state.calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                callback_state.category.load(Ordering::SeqCst),
                line_sender_qwpws_error_category::LINE_SENDER_QWPWS_ERROR_PARSE_ERROR as u64
            );
            assert_eq!(
                callback_state.policy.load(Ordering::SeqCst),
                line_sender_qwpws_error_policy::LINE_SENDER_QWPWS_ERROR_TERMINAL as u64
            );
            assert_eq!(callback_state.from_fsn.load(Ordering::SeqCst), 0);
            assert_eq!(callback_state.to_fsn.load(Ordering::SeqCst), 0);
            let mut view = blank_qwpws_error_view();
            assert!(line_sender_error_qwpws_get_view(err, &mut view));
            assert_parse_terminal_diagnostic(view);
            free_err(&mut err);

            assert!(line_sender_buffer_table(
                buffer,
                table_name(b"trades"),
                &mut err
            ));
            assert!(err.is_null());
            assert!(line_sender_buffer_column_i64(
                buffer,
                column_name(b"price"),
                43,
                &mut err
            ));
            assert!(err.is_null());
            assert!(!line_sender_flush(sender, buffer, &mut err));
            assert!(!err.is_null());
            let message = read_error_message(err);
            assert!(
                message.contains("ffi bad line"),
                "terminal error should dominate local buffer validation, got: {message}"
            );
            assert!(
                !message.contains("Bad call to `flush`"),
                "local buffer validation should not mask terminal error: {message}"
            );
            let mut view = blank_qwpws_error_view();
            assert!(line_sender_error_qwpws_get_view(err, &mut view));
            assert_parse_terminal_diagnostic(view);
            free_err(&mut err);

            line_sender_buffer_free(buffer);
            line_sender_close(sender);
        }

        server.join().unwrap();
    }

    #[test]
    fn qwpws_terminal_diagnostic_view_rejects_plain_error() {
        let owned = Box::new(line_sender_error {
            error: Error::new(ErrorCode::SocketError, "plain error"),
            qwp_ws_error: None,
        });
        let raw = Box::into_raw(owned);

        unsafe {
            let mut view = blank_qwpws_error_view();
            assert!(!line_sender_error_qwpws_get_view(raw, &mut view));
            assert!(!line_sender_error_qwpws_get_view(raw, ptr::null_mut()));

            line_sender_error_free(raw);
        }
    }

    #[cfg(feature = "arrow")]
    mod arrow_validator_tests {
        use super::super::*;
        use arrow::ffi::{FFI_ArrowArray, FFI_ArrowSchema};
        use std::ffi::CString;

        #[test]
        fn arrow_path_breadcrumbs_restore_parent_on_sibling_pop() {
            use ArrowPathSegment::{Child, Dictionary};
            let mut breadcrumbs = Vec::new();
            for (depth, segment, expected) in [
                (0, None, "root"),
                (1, Some(Child(2)), "root.children[2]"),
                (2, Some(Child(0)), "root.children[2].children[0]"),
                (1, Some(Child(1)), "root.children[1]"),
                (2, Some(Dictionary), "root.children[1].dictionary"),
                (1, Some(Child(0)), "root.children[0]"),
                (0, None, "root"),
            ] {
                let path = arrow_path_at_depth(&mut breadcrumbs, depth, segment).unwrap();
                assert_eq!(path.to_string(), expected);
            }
        }

        #[test]
        fn arrow_preflight_nested_dictionary_and_sibling_error_paths() {
            use arrow::array::{Array, StructArray, new_empty_array};
            use arrow::datatypes::{DataType, Field};
            use std::sync::Arc;

            let dictionary =
                DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8));
            let list = DataType::List(Arc::new(Field::new("item", DataType::Float64, true)));
            // DFS visits child 2's nested branch, then child 1's dictionary,
            // then child 0. Failures must not retain a previous sibling's path.
            let types = [DataType::Int64, dictionary, list];
            let fields = types
                .iter()
                .enumerate()
                .map(|(i, dt)| Arc::new(Field::new(format!("c{i}"), dt.clone(), true)))
                .collect::<Vec<_>>();
            let producer = StructArray::new(
                fields.into(),
                types.iter().map(new_empty_array).collect(),
                None,
            );
            let schema = FFI_ArrowSchema::try_from(producer.data_type()).unwrap();
            let array = FFI_ArrowArray::new(&producer.to_data());
            unsafe {
                let schema_nodes = [
                    *schema.children,
                    (**schema.children.add(1)).dictionary,
                    *(**schema.children.add(2)).children,
                ];
                let array_nodes = [
                    *array.children,
                    (**array.children.add(1)).dictionary,
                    *(**array.children.add(2)).children,
                ];
                let paths = [
                    "root.children[0]",
                    "root.children[1].dictionary",
                    "root.children[2].children[0]",
                ];
                for ((s, a), path) in schema_nodes.into_iter().zip(array_nodes).zip(paths) {
                    let format = (*s).format;
                    (*s).format = std::ptr::null();
                    let result = validate_arrow_array_depth(&array, &schema);
                    (*s).format = format;
                    assert_eq!(
                        result.unwrap_err().msg(),
                        format!("Arrow schema {path}: format pointer is NULL")
                    );

                    (*a).offset = -1;
                    let result = validate_arrow_array_depth(&array, &schema);
                    (*a).offset = 0;
                    assert_eq!(
                        result.unwrap_err().msg(),
                        format!("Arrow array {path}: offset -1 is negative")
                    );
                    assert!(array.release.is_some(), "preflight retains array ownership");
                    assert!(
                        schema.release.is_some(),
                        "preflight retains schema ownership"
                    );
                }
                // The semantic pass reports the column path, not its leaf.
                let leaf = schema_nodes[2];
                let format = (*leaf).format;
                (*leaf).format = c"l".as_ptr();
                let result = validate_arrow_array_depth(&array, &schema);
                (*leaf).format = format;
                assert_eq!(
                    result.unwrap_err().msg(),
                    "Arrow schema root.children[2]: nested-list leaf Int64 is not supported; QuestDB ARRAY ingress requires Float64"
                );
                validate_arrow_array_depth(&array, &schema).unwrap();
            }
        }

        // Build an accepted List chain of exactly `depth` schema nodes, ending
        // in Float64. The shallow walker reaches its depth cap before semantic
        // ARRAY-dimension classification.
        unsafe fn build_list_chain(depth: usize) -> *mut FFI_ArrowSchema {
            let mut head: *mut FFI_ArrowSchema = std::ptr::null_mut();
            for i in 0..depth {
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = unsafe { std::alloc::alloc_zeroed(layout) } as *mut FFI_ArrowSchema;
                unsafe {
                    (*raw).format = if i == 0 {
                        c"g".as_ptr()
                    } else {
                        c"+l".as_ptr()
                    };
                    if !head.is_null() {
                        let children = Box::new([head]);
                        (*raw).n_children = 1;
                        (*raw).children = Box::into_raw(children).cast::<*mut FFI_ArrowSchema>();
                    }
                }
                head = raw;
            }
            head
        }

        unsafe fn drop_list_chain(mut node: *mut FFI_ArrowSchema) {
            while !node.is_null() {
                let next = if unsafe { (*node).n_children } == 1 {
                    let children = unsafe {
                        Box::from_raw((*node).children.cast::<[*mut FFI_ArrowSchema; 1]>())
                    };
                    children[0]
                } else {
                    std::ptr::null_mut()
                };
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                unsafe { std::alloc::dealloc(node as *mut u8, layout) };
                node = next;
            }
        }

        unsafe fn validate_one_child_tree(
            formats: &[&str],
            lengths: &[i64],
            offsets: &[i64],
        ) -> questdb::Result<()> {
            assert_eq!(formats.len(), lengths.len());
            assert_eq!(formats.len(), offsets.len());
            let format_strings: Vec<CString> = formats
                .iter()
                .map(|format| CString::new(*format).unwrap())
                .collect();
            let mut schemas: Vec<Box<FFI_ArrowSchema>> = formats
                .iter()
                .map(|_| Box::new(FFI_ArrowSchema::empty()))
                .collect();
            let mut arrays: Vec<Box<FFI_ArrowArray>> = formats
                .iter()
                .map(|_| Box::new(FFI_ArrowArray::empty()))
                .collect();
            let mut schema_children: Vec<Vec<*mut FFI_ArrowSchema>> =
                (0..formats.len()).map(|_| Vec::new()).collect();
            let mut array_children: Vec<Vec<*mut FFI_ArrowArray>> =
                (0..formats.len()).map(|_| Vec::new()).collect();
            let mut buffers: Vec<Vec<*const std::ffi::c_void>> = formats
                .iter()
                .enumerate()
                .map(|(depth, format)| {
                    let model = arrow_format_node_model(
                        format,
                        "test",
                        ArrowImportRootKind::RecordBatchEnvelope,
                        depth,
                        false,
                        false,
                    );
                    let count = match model {
                        Ok(ArrowNodeModel {
                            buffers: ArrowBufferLayout::Exact(count),
                            ..
                        }) => count,
                        Ok(ArrowNodeModel {
                            buffers: ArrowBufferLayout::View,
                            ..
                        }) => 3,
                        Err(_) if *format == "+s" => 1,
                        Err(err) => panic!("test format {format}: {err}"),
                    };
                    vec![std::ptr::null(); usize::try_from(count).unwrap()]
                })
                .collect();

            for i in 0..formats.len() {
                schemas[i].format = format_strings[i].as_ptr();
                arrays[i].length = lengths[i];
                arrays[i].offset = offsets[i];
                arrays[i].n_buffers = buffers[i].len() as i64;
                arrays[i].buffers = buffers[i].as_mut_ptr();
                if i + 1 < formats.len() {
                    schema_children[i].push(&mut *schemas[i + 1]);
                    schemas[i].n_children = 1;
                    schemas[i].children = schema_children[i].as_mut_ptr();
                    array_children[i].push(&mut *arrays[i + 1]);
                    arrays[i].n_children = 1;
                    arrays[i].children = array_children[i].as_mut_ptr();
                }
            }

            unsafe { validate_arrow_array_depth(&*arrays[0], &*schemas[0]) }
        }

        unsafe extern "C" fn test_release_array(array: *mut FFI_ArrowArray) {
            unsafe { (*array).release = None };
        }

        unsafe fn assert_nested_struct_entrypoint_rejected(root_offset: i64, root_length: i64) {
            let root_format = CString::new("+s").unwrap();
            let struct_format = CString::new("+s").unwrap();
            let int_format = CString::new("i").unwrap();

            let mut root_schema = Box::new(FFI_ArrowSchema::empty());
            let mut struct_schema = Box::new(FFI_ArrowSchema::empty());
            let mut int_schema = Box::new(FFI_ArrowSchema::empty());
            root_schema.format = root_format.as_ptr();
            struct_schema.format = struct_format.as_ptr();
            int_schema.format = int_format.as_ptr();
            let mut struct_schema_children = [&mut *int_schema as *mut FFI_ArrowSchema];
            struct_schema.n_children = 1;
            struct_schema.children = struct_schema_children.as_mut_ptr();
            let mut root_schema_children = [&mut *struct_schema as *mut FFI_ArrowSchema];
            root_schema.n_children = 1;
            root_schema.children = root_schema_children.as_mut_ptr();

            let mut root_array = Box::new(FFI_ArrowArray::empty());
            let mut struct_array = Box::new(FFI_ArrowArray::empty());
            let mut int_array = Box::new(FFI_ArrowArray::empty());
            root_array.length = root_length;
            root_array.offset = root_offset;
            root_array.null_count = 0;
            root_array.release = Some(test_release_array);
            struct_array.length = 2;
            struct_array.null_count = 0;
            struct_array.release = Some(test_release_array);
            int_array.length = 2;
            int_array.null_count = 0;
            int_array.release = Some(test_release_array);

            let mut root_buffers = [std::ptr::null()];
            root_array.n_buffers = 1;
            root_array.buffers = root_buffers.as_mut_ptr();
            let mut struct_buffers = [std::ptr::null()];
            struct_array.n_buffers = 1;
            struct_array.buffers = struct_buffers.as_mut_ptr();
            let int_values = [11_i32, 22_i32];
            let mut int_buffers = [
                std::ptr::null(),
                int_values.as_ptr().cast::<std::ffi::c_void>(),
            ];
            int_array.n_buffers = 2;
            int_array.buffers = int_buffers.as_mut_ptr();

            let mut struct_array_children = [&mut *int_array as *mut FFI_ArrowArray];
            struct_array.n_children = 1;
            struct_array.children = struct_array_children.as_mut_ptr();
            let mut root_array_children = [&mut *struct_array as *mut FFI_ArrowArray];
            root_array.n_children = 1;
            root_array.children = root_array_children.as_mut_ptr();

            let mut err = std::ptr::null_mut();
            let imported = unsafe {
                arrow_ffi_import_record_batch(
                    &mut *root_array,
                    &*root_schema,
                    "nested_struct_test",
                    &mut err,
                )
            };
            assert!(imported.is_none());
            assert!(
                root_array.release.is_some(),
                "unsupported Struct must be rejected before FFI ownership is consumed"
            );
            assert!(!err.is_null());
            assert_eq!(
                unsafe { (*err).error.code() },
                ErrorCode::ArrowUnsupportedColumnKind
            );
            let message = unsafe { (*err).error.msg().to_string() };
            assert!(
                message.contains("root.children[0]")
                    && message.contains("Struct columns are not supported"),
                "unexpected nested-Struct diagnostic: {message}"
            );
            unsafe { line_sender_error_free(err) };
        }

        unsafe fn raw_nested_struct_materialization(root_offset: i64) {
            use arrow::array::StructArray;

            let mut root_schema = Box::new(FFI_ArrowSchema::empty());
            let mut struct_schema = Box::new(FFI_ArrowSchema::empty());
            let mut int_schema = Box::new(FFI_ArrowSchema::empty());
            root_schema.format = c"+s".as_ptr();
            struct_schema.format = c"+s".as_ptr();
            int_schema.format = c"i".as_ptr();
            let mut struct_schema_children = [&mut *int_schema as *mut FFI_ArrowSchema];
            struct_schema.n_children = 1;
            struct_schema.children = struct_schema_children.as_mut_ptr();
            let mut root_schema_children = [&mut *struct_schema as *mut FFI_ArrowSchema];
            root_schema.n_children = 1;
            root_schema.children = root_schema_children.as_mut_ptr();

            let mut root_array = Box::new(FFI_ArrowArray::empty());
            let mut struct_array = Box::new(FFI_ArrowArray::empty());
            let mut int_array = Box::new(FFI_ArrowArray::empty());
            root_array.length = 1;
            root_array.offset = root_offset;
            root_array.release = Some(test_release_array);
            struct_array.length = 2;
            struct_array.release = Some(test_release_array);
            int_array.length = 2;
            int_array.release = Some(test_release_array);
            let mut root_buffers = [std::ptr::null()];
            root_array.n_buffers = 1;
            root_array.buffers = root_buffers.as_mut_ptr();
            let mut struct_buffers = [std::ptr::null()];
            struct_array.n_buffers = 1;
            struct_array.buffers = struct_buffers.as_mut_ptr();
            let values = [11_i32, 22_i32];
            let mut int_buffers = [std::ptr::null(), values.as_ptr().cast::<std::ffi::c_void>()];
            int_array.n_buffers = 2;
            int_array.buffers = int_buffers.as_mut_ptr();
            let mut struct_array_children = [&mut *int_array as *mut FFI_ArrowArray];
            struct_array.n_children = 1;
            struct_array.children = struct_array_children.as_mut_ptr();
            let mut root_array_children = [&mut *struct_array as *mut FFI_ArrowArray];
            root_array.n_children = 1;
            root_array.children = root_array_children.as_mut_ptr();

            let owned = unsafe { std::ptr::read(&*root_array) };
            root_array.release = None;
            let data = unsafe { arrow::ffi::from_ffi(owned, &root_schema) }.unwrap();
            let _ = StructArray::from(data);
        }

        unsafe fn assert_three_level_nested_struct_entrypoint_rejected() {
            const NODE_COUNT: usize = 4;
            let mut schemas: Vec<Box<FFI_ArrowSchema>> = (0..NODE_COUNT)
                .map(|_| Box::new(FFI_ArrowSchema::empty()))
                .collect();
            let mut arrays: Vec<Box<FFI_ArrowArray>> = (0..NODE_COUNT)
                .map(|_| Box::new(FFI_ArrowArray::empty()))
                .collect();
            let mut schema_children: Vec<Vec<*mut FFI_ArrowSchema>> =
                (0..NODE_COUNT).map(|_| Vec::new()).collect();
            let mut array_children: Vec<Vec<*mut FFI_ArrowArray>> =
                (0..NODE_COUNT).map(|_| Vec::new()).collect();
            let mut buffers: Vec<Vec<*const std::ffi::c_void>> =
                vec![vec![std::ptr::null()]; NODE_COUNT];
            let values = [11_i32, 22_i32];
            buffers[NODE_COUNT - 1] =
                vec![std::ptr::null(), values.as_ptr().cast::<std::ffi::c_void>()];

            for i in 0..NODE_COUNT {
                schemas[i].format = if i + 1 == NODE_COUNT {
                    c"i".as_ptr()
                } else {
                    c"+s".as_ptr()
                };
                arrays[i].length = if i == 0 { 1 } else { 2 };
                arrays[i].release = Some(test_release_array);
                arrays[i].n_buffers = buffers[i].len() as i64;
                arrays[i].buffers = buffers[i].as_mut_ptr();
            }
            for i in 0..NODE_COUNT - 1 {
                schema_children[i].push(&mut *schemas[i + 1]);
                schemas[i].n_children = 1;
                schemas[i].children = schema_children[i].as_mut_ptr();
                array_children[i].push(&mut *arrays[i + 1]);
                arrays[i].n_children = 1;
                arrays[i].children = array_children[i].as_mut_ptr();
            }

            let mut err = std::ptr::null_mut();
            unsafe {
                assert!(
                    arrow_ffi_import_record_batch(
                        &mut *arrays[0],
                        &*schemas[0],
                        "three_level_nested_struct_test",
                        &mut err,
                    )
                    .is_none()
                );
                assert!(arrays[0].release.is_some());
                assert_eq!((*err).error.code(), ErrorCode::ArrowUnsupportedColumnKind);
                assert!(
                    (*err).error.msg().contains(
                        "Arrow schema root.children[0]: Struct columns are not supported"
                    )
                );
                line_sender_error_free(err);
            }
        }

        unsafe fn with_fixed_size_list_fixture<R>(
            root_offset: i64,
            root_length: i64,
            child_length: i64,
            action: impl FnOnce(*mut FFI_ArrowArray, *const FFI_ArrowSchema) -> R,
        ) -> R {
            let mut root_schema = Box::new(FFI_ArrowSchema::empty());
            let mut list_schema = Box::new(FFI_ArrowSchema::empty());
            let mut value_schema = Box::new(FFI_ArrowSchema::empty());
            root_schema.format = c"+s".as_ptr();
            list_schema.format = c"+w:2".as_ptr();
            value_schema.format = c"g".as_ptr();
            let mut list_schema_children = [&mut *value_schema as *mut FFI_ArrowSchema];
            list_schema.n_children = 1;
            list_schema.children = list_schema_children.as_mut_ptr();
            let mut root_schema_children = [&mut *list_schema as *mut FFI_ArrowSchema];
            root_schema.n_children = 1;
            root_schema.children = root_schema_children.as_mut_ptr();

            let mut root_array = Box::new(FFI_ArrowArray::empty());
            let mut list_array = Box::new(FFI_ArrowArray::empty());
            let mut value_array = Box::new(FFI_ArrowArray::empty());
            root_array.length = root_length;
            root_array.offset = root_offset;
            root_array.release = Some(test_release_array);
            list_array.length = 2;
            list_array.release = Some(test_release_array);
            value_array.length = child_length;
            value_array.release = Some(test_release_array);
            let mut root_buffers = [std::ptr::null()];
            root_array.n_buffers = 1;
            root_array.buffers = root_buffers.as_mut_ptr();
            let mut list_buffers = [std::ptr::null()];
            list_array.n_buffers = 1;
            list_array.buffers = list_buffers.as_mut_ptr();
            let values = [1.0_f64, 2.0, 3.0, 4.0];
            let mut value_buffers = [std::ptr::null(), values.as_ptr().cast::<std::ffi::c_void>()];
            value_array.n_buffers = 2;
            value_array.buffers = value_buffers.as_mut_ptr();
            let mut list_array_children = [&mut *value_array as *mut FFI_ArrowArray];
            list_array.n_children = 1;
            list_array.children = list_array_children.as_mut_ptr();
            let mut root_array_children = [&mut *list_array as *mut FFI_ArrowArray];
            root_array.n_children = 1;
            root_array.children = root_array_children.as_mut_ptr();

            action(&mut *root_array, &*root_schema)
        }

        #[test]
        fn record_batch_entrypoint_rejects_nested_struct_at_offsets_zero_and_one() {
            unsafe {
                assert_nested_struct_entrypoint_rejected(0, 1);
                assert_nested_struct_entrypoint_rejected(1, 1);
                assert_nested_struct_entrypoint_rejected(0, 0);
                assert_three_level_nested_struct_entrypoint_rejected();
            }
        }

        #[test]
        fn differential_nested_struct_matches_pinned_arrow_59_behavior() {
            unsafe {
                raw_nested_struct_materialization(0);
                let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    raw_nested_struct_materialization(1)
                }));
                assert!(raw.is_err(), "Arrow 59 raw offset-1 conversion must panic");

                assert_nested_struct_entrypoint_rejected(0, 1);
                assert_nested_struct_entrypoint_rejected(1, 1);
            }
        }

        #[test]
        fn differential_fixed_size_list_boundaries_match_pinned_arrow_59() {
            use arrow::array::StructArray;

            unsafe {
                for root_offset in [0, 1] {
                    with_fixed_size_list_fixture(root_offset, 1, 4, |array, schema| {
                        validate_arrow_array_depth(array, schema).unwrap();
                    });
                    with_fixed_size_list_fixture(root_offset, 1, 4, |array, schema| {
                        let mut err = std::ptr::null_mut();
                        let batch = arrow_ffi_import_record_batch(
                            array,
                            schema,
                            "fixed_size_list_boundary_test",
                            &mut err,
                        )
                        .expect("valid FixedSizeList must reach materialization");
                        assert!(err.is_null());
                        assert_eq!(batch.num_rows(), 1);
                        assert_eq!(batch.num_columns(), 1);
                    });
                    with_fixed_size_list_fixture(root_offset, 1, 4, |array, schema| {
                        let owned = std::ptr::read(array);
                        (*array).release = None;
                        let data = arrow::ffi::from_ffi(owned, &*schema).unwrap();
                        let _ = StructArray::from(data);
                    });
                }

                let guarded = with_fixed_size_list_fixture(1, 1, 3, |array, schema| {
                    validate_arrow_array_depth(array, schema)
                });
                let err = guarded.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(err.msg().contains("ends at 4, beyond child 0 length 3"));

                with_fixed_size_list_fixture(1, 1, 3, |array, schema| {
                    let mut err = std::ptr::null_mut();
                    assert!(
                        arrow_ffi_import_record_batch(
                            array,
                            schema,
                            "fixed_size_list_short_child_test",
                            &mut err,
                        )
                        .is_none()
                    );
                    assert!(
                        (*array).release.is_some(),
                        "short FixedSizeList child must be rejected before materialization"
                    );
                    assert_eq!((*err).error.code(), ErrorCode::ArrowIngest);
                    assert!(
                        (*err)
                            .error
                            .msg()
                            .contains("ends at 4, beyond child 0 length 3")
                    );
                    line_sender_error_free(err);
                });

                let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    with_fixed_size_list_fixture(1, 1, 3, |array, schema| {
                        let owned = std::ptr::read(array);
                        (*array).release = None;
                        let data = arrow::ffi::from_ffi(owned, &*schema).unwrap();
                        let _ = StructArray::from(data);
                    });
                }));
                assert!(
                    raw.is_err(),
                    "Arrow 59 must reject/panic on the short child"
                );
            }
        }

        #[test]
        fn single_column_entrypoints_reject_struct_before_materialization() {
            unsafe {
                let struct_format = CString::new("+s").unwrap();
                let int_format = CString::new("i").unwrap();
                let mut schema = Box::new(FFI_ArrowSchema::empty());
                let mut child_schema = Box::new(FFI_ArrowSchema::empty());
                schema.format = struct_format.as_ptr();
                child_schema.format = int_format.as_ptr();
                let mut schema_children = [&mut *child_schema as *mut FFI_ArrowSchema];
                schema.n_children = 1;
                schema.children = schema_children.as_mut_ptr();

                let mut array = Box::new(FFI_ArrowArray::empty());
                let mut child_array = Box::new(FFI_ArrowArray::empty());
                array.length = 1;
                array.release = Some(test_release_array);
                child_array.length = 1;
                child_array.release = Some(test_release_array);
                let value = 7_i32;
                let mut child_buffers = [
                    std::ptr::null(),
                    (&value as *const i32).cast::<std::ffi::c_void>(),
                ];
                child_array.n_buffers = 2;
                child_array.buffers = child_buffers.as_mut_ptr();
                let mut buffers = [std::ptr::null()];
                array.n_buffers = 1;
                array.buffers = buffers.as_mut_ptr();
                let mut array_children = [&mut *child_array as *mut FFI_ArrowArray];
                array.n_children = 1;
                array.children = array_children.as_mut_ptr();

                let mut sliced_err = std::ptr::null_mut();
                assert!(
                    arrow_ffi_import_array_sliced(
                        &mut *array,
                        &*schema,
                        0,
                        1,
                        "struct_slice_test",
                        &mut sliced_err,
                    )
                    .is_none()
                );
                assert_eq!(
                    (*sliced_err).error.code(),
                    ErrorCode::ArrowUnsupportedColumnKind
                );
                assert!((*sliced_err).error.msg().contains("Arrow schema root"));
                line_sender_error_free(sliced_err);

                let mut column_err = std::ptr::null_mut();
                assert!(
                    arrow_ffi_import_column(
                        &mut *array,
                        &*schema,
                        Some(true),
                        "struct_column_test",
                        &mut column_err,
                    )
                    .is_none()
                );
                assert_eq!(
                    (*column_err).error.code(),
                    ErrorCode::ArrowUnsupportedColumnKind
                );
                assert!((*column_err).error.msg().contains("Arrow schema root"));
                line_sender_error_free(column_err);
            }
        }

        unsafe fn assert_oversized_metadata_length_rejected(oversized_key: bool) {
            let format = CString::new("i").unwrap();
            let mut schema = Box::new(FFI_ArrowSchema::empty());
            schema.format = format.as_ptr();
            let mut metadata = Vec::new();
            metadata.extend_from_slice(&1_i32.to_ne_bytes());
            if oversized_key {
                metadata.extend_from_slice(&i32::MAX.to_ne_bytes());
            } else {
                metadata.extend_from_slice(&0_i32.to_ne_bytes());
                metadata.extend_from_slice(&i32::MAX.to_ne_bytes());
            }
            schema.metadata = metadata.as_ptr().cast::<std::ffi::c_char>();

            let mut array = Box::new(FFI_ArrowArray::empty());
            array.release = Some(test_release_array);
            let mut buffers = [std::ptr::null(), std::ptr::null()];
            array.n_buffers = 2;
            array.buffers = buffers.as_mut_ptr();

            let mut err = std::ptr::null_mut();
            let imported = unsafe {
                arrow_ffi_import_column(
                    &mut *array,
                    &*schema,
                    None,
                    "oversized_metadata_test",
                    &mut err,
                )
            };
            assert!(imported.is_none());
            assert!(!err.is_null());
            assert_eq!(unsafe { (*err).error.code() }, ErrorCode::ArrowIngest);
            let message = unsafe { (*err).error.msg().to_string() };
            assert!(
                message.contains("schema metadata exceeds 67108864 bytes"),
                "unexpected metadata diagnostic: {message}"
            );
            unsafe { line_sender_error_free(err) };
        }

        #[test]
        fn column_entrypoint_rejects_oversized_metadata_key_and_value_lengths() {
            unsafe {
                assert_oversized_metadata_length_rejected(true);
                assert_oversized_metadata_length_rejected(false);
            }
        }

        #[test]
        fn record_batch_envelope_metadata_is_not_charged() {
            use arrow::array::{Array, ArrayRef, Int64Array, StructArray};
            use arrow::datatypes::{DataType, Field, Schema};
            use std::collections::HashMap;
            use std::sync::Arc;

            // The value alone fills the schema budget; the key and length
            // headers take the blob past it.
            let oversized = HashMap::from([(
                "pandas".to_string(),
                "x".repeat(MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize),
            )]);
            let values: ArrayRef = Arc::new(Int64Array::from(vec![1, 2]));
            for on_envelope in [true, false] {
                let field = Field::new("v", DataType::Int64, true);
                let schema = if on_envelope {
                    Schema::new(vec![field]).with_metadata(oversized.clone())
                } else {
                    Schema::new(vec![field.with_metadata(oversized.clone())])
                };
                let producer =
                    StructArray::new(schema.fields().clone(), vec![values.clone()], None);
                let ffi_schema = FFI_ArrowSchema::try_from(&schema).unwrap();
                let mut ffi_array = FFI_ArrowArray::new(&producer.to_data());
                let mut err = std::ptr::null_mut();
                let batch = unsafe {
                    arrow_ffi_import_record_batch(
                        &mut ffi_array,
                        &ffi_schema,
                        "envelope_metadata_test",
                        &mut err,
                    )
                };
                if on_envelope {
                    let batch = batch.expect("envelope metadata must not be charged");
                    assert!(err.is_null());
                    assert_eq!(batch.num_rows(), 2);
                    assert!(batch.schema().metadata().is_empty());
                } else {
                    assert!(batch.is_none());
                    assert!(
                        ffi_array.release.is_some(),
                        "field metadata is rejected before import"
                    );
                    assert_eq!(unsafe { (*err).error.code() }, ErrorCode::ArrowIngest);
                    assert_eq!(
                        unsafe { (*err).error.msg() },
                        "Arrow schema root.children[0]: schema metadata exceeds 67108864 \
                         bytes (64 MiB) summed over all fields; field \"v\" would bring it \
                         to at least 67108882 bytes. A metadata blob counts once for each \
                         field that references it."
                    );
                    unsafe { line_sender_error_free(err) };
                }
            }
        }

        #[test]
        fn oversized_polars_enum_metadata_suggests_cast() {
            use arrow::array::{Array, ArrayRef, Int64Array, StructArray};
            use arrow::datatypes::{DataType, Field, Schema};
            use std::collections::HashMap;
            use std::sync::Arc;

            let categories = HashMap::from([(
                "_PL_ENUM_VALUES2".to_string(),
                "x".repeat(MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize),
            )]);
            let field = Field::new("side", DataType::Int64, true).with_metadata(categories);
            let schema = Schema::new(vec![field]);
            let values: ArrayRef = Arc::new(Int64Array::from(vec![1, 2]));
            let producer = StructArray::new(schema.fields().clone(), vec![values], None);
            let ffi_schema = FFI_ArrowSchema::try_from(&schema).unwrap();
            let mut ffi_array = FFI_ArrowArray::new(&producer.to_data());
            let mut err = std::ptr::null_mut();
            let batch = unsafe {
                arrow_ffi_import_record_batch(
                    &mut ffi_array,
                    &ffi_schema,
                    "polars_enum_metadata_test",
                    &mut err,
                )
            };
            assert!(batch.is_none());
            assert!(ffi_array.release.is_some());
            let message = unsafe { (*err).error.msg().to_string() };
            assert!(
                message.starts_with(
                    "Arrow schema root.children[0]: schema metadata exceeds 67108864 bytes"
                ) && message.contains("field \"side\"")
                    && message.ends_with(POLARS_ENUM_METADATA_HINT),
                "unexpected polars Enum diagnostic: {message}"
            );
            unsafe { line_sender_error_free(err) };
        }

        #[test]
        fn polars_enum_hint_survives_overflow_on_a_later_field() {
            fn blob(key: &str, value_len: usize) -> Vec<u8> {
                let mut blob = Vec::with_capacity(12 + key.len() + value_len);
                blob.extend_from_slice(&1_i32.to_ne_bytes());
                blob.extend_from_slice(&(key.len() as i32).to_ne_bytes());
                blob.extend_from_slice(key.as_bytes());
                blob.extend_from_slice(&(value_len as i32).to_ne_bytes());
                blob.resize(blob.len() + value_len, b'x');
                blob
            }
            let enum_blob = blob("_PL_ENUM_VALUES2", 1024);
            let other_blob = blob("pandas", MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize);
            let mut budget = ArrowMetadataBudget::new().unwrap();
            unsafe {
                validate_metadata_blob(
                    enum_blob.as_ptr().cast::<std::ffi::c_char>(),
                    "root.children[0]",
                    Some("side"),
                    &mut budget,
                )
                .unwrap();
                let err = validate_metadata_blob(
                    other_blob.as_ptr().cast::<std::ffi::c_char>(),
                    "root.children[1]",
                    Some("notes"),
                    &mut budget,
                )
                .unwrap_err();
                assert!(
                    err.msg().contains("field \"notes\"")
                        && err.msg().ends_with(POLARS_ENUM_METADATA_HINT),
                    "unexpected diagnostic: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn polars_enum_field_metadata_above_one_mebibyte_is_imported() {
            use arrow::array::UInt32Array;
            use arrow::array::{Array, ArrayRef, DictionaryArray, StringViewArray, StructArray};
            use arrow::datatypes::{Field, Schema};
            use std::collections::HashMap;
            use std::sync::Arc;

            // polars exports `pl.Enum` as Dictionary(UInt32, Utf8View) and
            // lists every category, as `{len};{category}`, in this key.
            let categories: String = (0..100_000).map(|i| format!("12;cat_{i:08}")).collect();
            assert!(categories.len() > 1024 * 1024);
            let dictionary = DictionaryArray::try_new(
                UInt32Array::from(vec![0, 1, 0]),
                Arc::new(StringViewArray::from(vec!["cat_00000000", "cat_00000001"])),
            )
            .unwrap();
            let column: ArrayRef = Arc::new(dictionary);
            let field = Field::new("e", column.data_type().clone(), true).with_metadata(
                HashMap::from([("_PL_ENUM_VALUES2".to_string(), categories.clone())]),
            );
            let schema = Schema::new(vec![field]);
            let producer = StructArray::new(schema.fields().clone(), vec![column], None);
            let ffi_schema = FFI_ArrowSchema::try_from(&schema).unwrap();
            let mut ffi_array = FFI_ArrowArray::new(&producer.to_data());
            let mut err = std::ptr::null_mut();
            let batch = unsafe {
                arrow_ffi_import_record_batch(
                    &mut ffi_array,
                    &ffi_schema,
                    "polars_enum_metadata_test",
                    &mut err,
                )
            }
            .expect("field metadata within the schema budget must import");
            assert!(err.is_null());
            assert_eq!(batch.num_rows(), 3);
            assert_eq!(
                batch.schema().field(0).metadata()["_PL_ENUM_VALUES2"],
                categories
            );
        }

        #[test]
        fn dictionary_presence_mismatch_is_rejected_before_import() {
            use arrow::array::{Array, ArrayRef, DictionaryArray, StructArray};
            use arrow::datatypes::{Field, Int32Type};
            use std::sync::Arc;

            let dictionary: DictionaryArray<Int32Type> = ["a", "b", "a"].into_iter().collect();
            let column: ArrayRef = Arc::new(dictionary);
            let batch = StructArray::new(
                vec![Arc::new(Field::new("d", column.data_type().clone(), true))].into(),
                vec![column.clone()],
                None,
            );
            for record_batch in [true, false] {
                // Remove the dictionary from the array (the schema still
                // declares one), then from the schema (the array still has one).
                for strip_array in [true, false] {
                    let producer: &dyn Array = if record_batch {
                        &batch
                    } else {
                        column.as_ref()
                    };
                    let mut ffi_schema = FFI_ArrowSchema::try_from(producer.data_type()).unwrap();
                    let mut ffi_array = FFI_ArrowArray::new(&producer.to_data());
                    let array = &raw mut ffi_array;
                    let schema = &raw mut ffi_schema;
                    let mut err = std::ptr::null_mut();
                    unsafe {
                        let (array_node, schema_node) = if record_batch {
                            (*(*array).children, *(*schema).children)
                        } else {
                            (array, schema)
                        };
                        let array_dictionary = (*array_node).dictionary;
                        let schema_dictionary = (*schema_node).dictionary;
                        if strip_array {
                            (*array_node).dictionary = std::ptr::null_mut();
                        } else {
                            (*schema_node).dictionary = std::ptr::null_mut();
                        }
                        let rejected = if record_batch {
                            arrow_ffi_import_record_batch(
                                array,
                                schema,
                                "dictionary_test",
                                &mut err,
                            )
                            .is_none()
                        } else {
                            arrow_ffi_import_column(
                                array,
                                schema,
                                None,
                                "dictionary_test",
                                &mut err,
                            )
                            .is_none()
                        };
                        // Restore the producer's tree so its release callbacks
                        // free every node.
                        (*array_node).dictionary = array_dictionary;
                        (*schema_node).dictionary = schema_dictionary;
                        assert!(
                            rejected,
                            "record_batch={record_batch}, strip_array={strip_array}"
                        );
                        assert!(
                            (*array).release.is_some(),
                            "the mismatch is rejected before import"
                        );
                        assert_eq!((*err).error.code(), ErrorCode::ArrowIngest);
                        let path = if record_batch {
                            "root.children[0]"
                        } else {
                            "root"
                        };
                        assert_eq!(
                            (*err).error.msg(),
                            format!(
                                "Arrow array {path}: array/schema dictionary presence disagrees with the accepted datatype"
                            )
                        );
                        line_sender_error_free(err);
                    }
                }
            }
        }

        #[test]
        fn shared_metadata_blob_is_charged_per_field() {
            unsafe fn validate_shared(
                metadata: &[u8],
            ) -> (ArrowMetadataBudget, questdb::Result<()>) {
                let root_format = CString::new("+s").unwrap();
                let int_format = CString::new("i").unwrap();
                let mut root = Box::new(FFI_ArrowSchema::empty());
                let mut left = Box::new(FFI_ArrowSchema::empty());
                let mut right = Box::new(FFI_ArrowSchema::empty());
                root.format = root_format.as_ptr();
                left.format = int_format.as_ptr();
                right.format = int_format.as_ptr();
                left.metadata = metadata.as_ptr().cast::<std::ffi::c_char>();
                right.metadata = metadata.as_ptr().cast::<std::ffi::c_char>();
                let mut children = [
                    &mut *left as *mut FFI_ArrowSchema,
                    &mut *right as *mut FFI_ArrowSchema,
                ];
                root.n_children = 2;
                root.children = children.as_mut_ptr();

                let mut budget = ArrowMetadataBudget::new().unwrap();
                let result = unsafe {
                    validate_arrow_schema_depth_with_budget(
                        &*root,
                        ArrowImportRootKind::RecordBatchEnvelope,
                        &mut budget,
                    )
                };
                (budget, result)
            }

            unsafe {
                let (budget, result) = validate_shared(&0_i32.to_ne_bytes());
                result.unwrap();
                assert_eq!(budget.charged_bytes, 8);

                // One entry with an empty key: each reference alone fits the
                // budget, and the two together exceed it.
                let value_len = MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize / 2;
                let mut metadata = Vec::with_capacity(12 + value_len);
                metadata.extend_from_slice(&1_i32.to_ne_bytes());
                metadata.extend_from_slice(&0_i32.to_ne_bytes());
                metadata.extend_from_slice(&(value_len as i32).to_ne_bytes());
                metadata.resize(12 + value_len, b'x');
                let (_, result) = validate_shared(&metadata);
                let err = result.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                // The field charged second depends on the walk order.
                assert!(
                    err.msg().starts_with("Arrow schema root.children[")
                        && err
                            .msg()
                            .contains("]: schema metadata exceeds 67108864 bytes"),
                    "unexpected shared-blob diagnostic: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn metadata_entry_count_boundary_is_inclusive() {
            unsafe {
                let mut metadata =
                    Vec::with_capacity(4 + (MAX_ARROW_SCHEMA_METADATA_ENTRIES as usize * 8));
                metadata.extend_from_slice(&MAX_ARROW_SCHEMA_METADATA_ENTRIES.to_ne_bytes());
                for _ in 0..MAX_ARROW_SCHEMA_METADATA_ENTRIES {
                    metadata.extend_from_slice(&0_i32.to_ne_bytes());
                    metadata.extend_from_slice(&0_i32.to_ne_bytes());
                }
                let mut budget = ArrowMetadataBudget::new().unwrap();
                validate_metadata_blob(
                    metadata.as_ptr().cast::<std::ffi::c_char>(),
                    "root",
                    None,
                    &mut budget,
                )
                .unwrap();

                let too_many = (MAX_ARROW_SCHEMA_METADATA_ENTRIES + 1).to_ne_bytes();
                let mut budget = ArrowMetadataBudget::new().unwrap();
                let err = validate_metadata_blob(
                    too_many.as_ptr().cast::<std::ffi::c_char>(),
                    "root",
                    None,
                    &mut budget,
                )
                .unwrap_err();
                assert!(
                    err.msg()
                        .contains("metadata declares 65537 entries, above maximum 65536")
                );
            }
        }

        #[test]
        fn metadata_signed_and_arithmetic_failures_have_stable_diagnostics() {
            unsafe fn reject(blob: &[u8], needle: &str) {
                let mut budget = ArrowMetadataBudget::new().unwrap();
                let err = unsafe {
                    validate_metadata_blob(
                        blob.as_ptr().cast::<std::ffi::c_char>(),
                        "root.children[7]",
                        None,
                        &mut budget,
                    )
                }
                .unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains(needle),
                    "expected {needle:?}, got: {}",
                    err.msg()
                );
            }

            unsafe {
                reject(
                    &(-1_i32).to_ne_bytes(),
                    "root.children[7]: metadata entry count -1 is negative",
                );
                reject(
                    &[1_i32.to_ne_bytes(), (-2_i32).to_ne_bytes()].concat(),
                    "metadata entry 0 key length -2 is negative",
                );
                reject(
                    &[
                        1_i32.to_ne_bytes(),
                        0_i32.to_ne_bytes(),
                        (-3_i32).to_ne_bytes(),
                    ]
                    .concat(),
                    "metadata entry 0 value length -3 is negative",
                );
                reject(
                    &[1_i32.to_ne_bytes(), i32::MAX.to_ne_bytes()].concat(),
                    "schema metadata exceeds 67108864 bytes",
                );
            }

            let mut budget = ArrowMetadataBudget::new().unwrap();
            let err = budget
                .charge_advance("root", None, i64::MAX, 1)
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ArrowIngest);
            assert!(err.msg().contains("metadata cursor arithmetic overflows"));
        }

        #[test]
        fn accepted_arrow_59_format_table_round_trips_through_model() {
            for family in ARROW_FORMAT_FAMILIES {
                for pattern in family.patterns {
                    let format = if family.prefix {
                        match *pattern {
                            "w:" => "w:16".to_string(),
                            "d:" => "d:10,2,64".to_string(),
                            "+w:" => "+w:2".to_string(),
                            timestamp => format!("{timestamp}UTC"),
                        }
                    } else {
                        (*pattern).to_string()
                    };
                    let model = arrow_format_node_model(
                        &format,
                        "root",
                        ArrowImportRootKind::Column,
                        0,
                        false,
                        false,
                    )
                    .unwrap();
                    assert_eq!(
                        model.child_arity,
                        ArrowChildArity::Exact(family.child_arity)
                    );
                    assert_eq!(model.buffers, family.buffers);
                    assert_eq!(model.conversion, family.conversion);
                }
            }
        }

        fn assert_empty_arrow_type_reaches_materialization(
            label: &str,
            data_type: arrow::datatypes::DataType,
        ) {
            let array = arrow::array::new_empty_array(&data_type);
            let (mut ffi_array, ffi_schema) =
                arrow::ffi::to_ffi(&array.to_data()).expect("empty Arrow export");
            let mut err = std::ptr::null_mut();
            let imported = unsafe {
                arrow_ffi_import_array_sliced(
                    &mut ffi_array,
                    &ffi_schema,
                    0,
                    0,
                    "accepted_arrow_59_layout_test",
                    &mut err,
                )
            };
            if imported.is_none() {
                let message = if err.is_null() {
                    "no native error".to_string()
                } else {
                    unsafe { (*err).error.msg().to_string() }
                };
                if !err.is_null() {
                    unsafe { line_sender_error_free(err) };
                }
                panic!("{label} ({data_type:?}) failed guarded materialization: {message}");
            }
            assert!(err.is_null(), "{label}: success returned an error");
            assert_eq!(imported.unwrap().data_type(), &data_type, "{label}");
        }

        #[test]
        fn accepted_arrow_59_layout_families_reach_real_import_and_materialization() {
            use arrow::datatypes::{DataType, Field, TimeUnit};
            use std::sync::Arc;

            let mut cases = vec![
                ("Boolean", DataType::Boolean),
                ("Int8", DataType::Int8),
                ("Int16", DataType::Int16),
                ("Int32", DataType::Int32),
                ("Int64", DataType::Int64),
                ("UInt8", DataType::UInt8),
                ("UInt16", DataType::UInt16),
                ("UInt32", DataType::UInt32),
                ("UInt64", DataType::UInt64),
                ("Float16", DataType::Float16),
                ("Float32", DataType::Float32),
                ("Float64", DataType::Float64),
                ("Date32", DataType::Date32),
                ("Date64", DataType::Date64),
                ("Binary", DataType::Binary),
                ("LargeBinary", DataType::LargeBinary),
                ("BinaryView", DataType::BinaryView),
                ("Utf8", DataType::Utf8),
                ("LargeUtf8", DataType::LargeUtf8),
                ("Utf8View", DataType::Utf8View),
                ("FixedSizeBinary(1)", DataType::FixedSizeBinary(1)),
                ("FixedSizeBinary(16)", DataType::FixedSizeBinary(16)),
                ("FixedSizeBinary(32)", DataType::FixedSizeBinary(32)),
                ("FixedSizeBinary(33)", DataType::FixedSizeBinary(33)),
                ("Decimal32", DataType::Decimal32(7, 2)),
                ("Decimal64", DataType::Decimal64(16, 3)),
                ("Decimal128", DataType::Decimal128(30, 4)),
                ("Decimal256", DataType::Decimal256(60, 5)),
            ];
            for unit in [
                TimeUnit::Second,
                TimeUnit::Millisecond,
                TimeUnit::Microsecond,
                TimeUnit::Nanosecond,
            ] {
                cases.push(("Timestamp", DataType::Timestamp(unit, None)));
                cases.push(("Duration", DataType::Duration(unit)));
            }
            cases.extend([
                (
                    "Timestamp(UTC)",
                    DataType::Timestamp(TimeUnit::Microsecond, Some(Arc::from("UTC"))),
                ),
                ("Time32(s)", DataType::Time32(TimeUnit::Second)),
                ("Time32(ms)", DataType::Time32(TimeUnit::Millisecond)),
                ("Time64(us)", DataType::Time64(TimeUnit::Microsecond)),
                ("Time64(ns)", DataType::Time64(TimeUnit::Nanosecond)),
            ]);

            let item = Arc::new(Field::new("item", DataType::Float64, true));
            cases.extend([
                ("List<Float64>", DataType::List(item.clone())),
                ("LargeList<Float64>", DataType::LargeList(item.clone())),
                ("FixedSizeList<Float64,2>", DataType::FixedSizeList(item, 2)),
            ]);
            for key in [
                DataType::Int8,
                DataType::Int16,
                DataType::Int32,
                DataType::UInt8,
                DataType::UInt16,
                DataType::UInt32,
            ] {
                for value in [DataType::Utf8, DataType::LargeUtf8, DataType::Utf8View] {
                    cases.push((
                        "Dictionary",
                        DataType::Dictionary(Box::new(key.clone()), Box::new(value)),
                    ));
                }
            }

            for (label, data_type) in cases {
                assert_empty_arrow_type_reaches_materialization(label, data_type);
            }
        }

        #[test]
        fn invalid_time_unit_combinations_are_explicitly_rejected() {
            use arrow::datatypes::{DataType, TimeUnit};

            for data_type in [
                DataType::Time32(TimeUnit::Microsecond),
                DataType::Time32(TimeUnit::Nanosecond),
                DataType::Time64(TimeUnit::Second),
                DataType::Time64(TimeUnit::Millisecond),
            ] {
                let err = arrow_data_type_node_model(&data_type, "root", false).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowUnsupportedColumnKind);
                assert!(err.msg().contains("Arrow schema root:"));
            }
        }

        #[test]
        fn scalar_root_column_boundaries_are_checked_before_pointer_traversal() {
            unsafe {
                let mut fields: Vec<Box<FFI_ArrowSchema>> = (0..MAX_ARROW_TOP_LEVEL_COLUMNS)
                    .map(|_| {
                        let mut field = Box::new(FFI_ArrowSchema::empty());
                        field.format = c"l".as_ptr();
                        field
                    })
                    .collect();
                let mut children: Vec<*mut FFI_ArrowSchema> = fields
                    .iter_mut()
                    .map(|field| &mut **field as *mut _)
                    .collect();
                let mut root = Box::new(FFI_ArrowSchema::empty());
                root.format = c"+s".as_ptr();
                root.n_children = MAX_ARROW_TOP_LEVEL_COLUMNS;
                root.children = children.as_mut_ptr();
                validate_arrow_schema_depth(&*root).unwrap();

                let mut above = Box::new(FFI_ArrowSchema::empty());
                above.format = c"+s".as_ptr();
                above.n_children = MAX_ARROW_TOP_LEVEL_COLUMNS + 1;
                above.children = std::ptr::dangling_mut();
                let err = validate_arrow_schema_depth(&*above).unwrap_err();
                assert!(err.msg().contains("root column count 4096 exceeds 4095"));
            }
        }

        unsafe fn dictionary_schema(column_count: usize) -> questdb::Result<()> {
            let mut values: Vec<Box<FFI_ArrowSchema>> = (0..column_count)
                .map(|_| {
                    let mut value = Box::new(FFI_ArrowSchema::empty());
                    value.format = c"u".as_ptr();
                    value
                })
                .collect();
            let mut keys: Vec<Box<FFI_ArrowSchema>> = values
                .iter_mut()
                .map(|value| {
                    let mut key = Box::new(FFI_ArrowSchema::empty());
                    key.format = c"i".as_ptr();
                    key.dictionary = &mut **value;
                    key
                })
                .collect();
            let mut children: Vec<*mut FFI_ArrowSchema> =
                keys.iter_mut().map(|key| &mut **key as *mut _).collect();
            let mut root = Box::new(FFI_ArrowSchema::empty());
            root.format = c"+s".as_ptr();
            root.n_children = column_count as i64;
            root.children = children.as_mut_ptr();
            unsafe { validate_arrow_schema_depth(&*root) }
        }

        #[test]
        fn dictionary_root_column_boundaries_follow_total_node_budget() {
            unsafe {
                dictionary_schema(2_047).unwrap();
                let err = dictionary_schema(2_048).unwrap_err();
                assert!(
                    err.msg()
                        .contains("fan-out 1 exceeds remaining total-node budget"),
                    "unexpected Dictionary total-node diagnostic: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn exact_non_root_arity_rejects_before_child_pointer_traversal() {
            unsafe {
                let mut leaf = Box::new(FFI_ArrowSchema::empty());
                leaf.format = c"i".as_ptr();
                leaf.n_children = 1;
                leaf.children = std::ptr::dangling_mut();
                let err = validate_arrow_schema_depth(&*leaf).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains(
                        "root: format requires exactly 0 normal child(ren) but declares 1"
                    )
                );

                let mut list = Box::new(FFI_ArrowSchema::empty());
                list.format = c"+l".as_ptr();
                list.n_children = 2;
                list.children = std::ptr::dangling_mut();
                let err = validate_arrow_schema_depth(&*list).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains(
                        "root: format requires exactly 1 normal child(ren) but declares 2"
                    )
                );
            }
        }

        #[test]
        fn schema_and_array_fanout_budget_diagnostics_are_distinct() {
            for kind in ["schema", "array"] {
                let err =
                    validate_arrow_fanout_budget(kind, "root.children[2047]", 2_049, 2_047, 1)
                        .unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(err.msg().contains(&format!(
                    "Arrow {kind} root.children[2047]: fan-out 1 exceeds remaining total-node budget 0"
                )));
            }
        }

        #[test]
        fn i686_representative_arithmetic_is_rejected_before_usize_conversion() {
            let i686_max = u32::MAX as u128;
            let at_limit =
                checked_fixed_size_child_end("root", i128::from(u32::MAX / 2), 2, i686_max)
                    .unwrap();
            assert_eq!(at_limit, i128::from((u32::MAX / 2) * 2));
            let err =
                checked_fixed_size_child_end("root", i128::from(u32::MAX / 2 + 1), 2, i686_max)
                    .unwrap_err();
            assert!(err.msg().contains("does not fit platform usize"));

            checked_arrow_variadic_length("root", 0, i64::from(u32::MAX), i686_max).unwrap();
            let err = checked_arrow_variadic_length("root", 0, i64::from(u32::MAX) + 1, i686_max)
                .unwrap_err();
            assert!(err.msg().contains("does not fit platform usize"));

            let parent_end =
                checked_arrow_parent_end("root", MAX_ARROW_ARRAY_LENGTH, MAX_ARROW_ARRAY_LENGTH)
                    .unwrap();
            assert_eq!(parent_end, i128::from(MAX_ARROW_ARRAY_LENGTH) * 2);
        }

        #[test]
        fn single_metadata_blob_may_fill_schema_budget() {
            unsafe {
                let payload_len = MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize - 12;
                let mut metadata =
                    Vec::with_capacity(MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize);
                metadata.extend_from_slice(&1_i32.to_ne_bytes());
                metadata.extend_from_slice(&(payload_len as i32).to_ne_bytes());
                metadata.resize(metadata.len() + payload_len, 0);
                metadata.extend_from_slice(&0_i32.to_ne_bytes());
                assert_eq!(
                    metadata.len(),
                    MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES as usize
                );

                let mut budget = ArrowMetadataBudget::new().unwrap();
                validate_metadata_blob(
                    metadata.as_ptr().cast::<std::ffi::c_char>(),
                    "root",
                    None,
                    &mut budget,
                )
                .unwrap();
                assert_eq!(budget.charged_bytes, MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES);

                let mut budget = ArrowMetadataBudget::new().unwrap();
                let err = budget
                    .charge_advance("root", None, 0, MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES + 1)
                    .unwrap_err();
                assert!(err.msg().contains("schema metadata exceeds 67108864 bytes"));
            }
        }

        #[test]
        fn schema_metadata_byte_boundary_is_inclusive() {
            let mut budget = ArrowMetadataBudget::new().unwrap();
            let blob_bytes = 1024 * 1024;
            for _ in 0..MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES / blob_bytes {
                budget.charge_advance("root", None, 0, blob_bytes).unwrap();
            }
            assert_eq!(budget.charged_bytes, MAX_ARROW_SCHEMA_METADATA_TOTAL_BYTES);
            let err = budget.charge_advance("root", None, 0, 1).unwrap_err();
            assert!(err.msg().contains("schema metadata exceeds 67108864 bytes"));
        }

        type ListStructSchemaFixture = (
            Box<FFI_ArrowSchema>,
            Box<FFI_ArrowSchema>,
            Box<FFI_ArrowSchema>,
            Box<FFI_ArrowSchema>,
            Vec<CString>,
            Box<[*mut FFI_ArrowSchema; 1]>,
            Box<[*mut FFI_ArrowSchema; 1]>,
            Box<[*mut FFI_ArrowSchema; 1]>,
        );

        unsafe fn list_struct_schema(
            struct_metadata: *const std::ffi::c_char,
        ) -> ListStructSchemaFixture {
            let formats = vec![
                CString::new("+s").unwrap(),
                CString::new("+l").unwrap(),
                CString::new("+s").unwrap(),
                CString::new("i").unwrap(),
            ];
            let mut root = Box::new(FFI_ArrowSchema::empty());
            let mut list = Box::new(FFI_ArrowSchema::empty());
            let mut structure = Box::new(FFI_ArrowSchema::empty());
            let mut leaf = Box::new(FFI_ArrowSchema::empty());
            root.format = formats[0].as_ptr();
            list.format = formats[1].as_ptr();
            structure.format = formats[2].as_ptr();
            leaf.format = formats[3].as_ptr();
            structure.metadata = struct_metadata;
            let mut structure_children = Box::new([&mut *leaf as *mut FFI_ArrowSchema]);
            structure.n_children = 1;
            structure.children = structure_children.as_mut_ptr();
            let mut list_children = Box::new([&mut *structure as *mut FFI_ArrowSchema]);
            list.n_children = 1;
            list.children = list_children.as_mut_ptr();
            let mut root_children = Box::new([&mut *list as *mut FFI_ArrowSchema]);
            root.n_children = 1;
            root.children = root_children.as_mut_ptr();
            (
                root,
                list,
                structure,
                leaf,
                formats,
                root_children,
                list_children,
                structure_children,
            )
        }

        #[test]
        fn list_struct_is_rejected_by_shallow_schema_model() {
            unsafe {
                let (root, _list, _structure, _leaf, _formats, _r, _l, _s) =
                    list_struct_schema(std::ptr::null());
                let err = validate_arrow_schema_depth(&*root).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowUnsupportedColumnKind);
                assert!(
                    err.msg().contains("root.children[0].children[0]"),
                    "unexpected List<Struct> path: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn malformed_list_struct_metadata_wins_before_unsupported_type() {
            unsafe {
                let metadata = [1_i32.to_ne_bytes(), i32::MAX.to_ne_bytes()].concat();
                let (root, _list, _structure, _leaf, _formats, _r, _l, _s) =
                    list_struct_schema(metadata.as_ptr().cast::<std::ffi::c_char>());
                let err = validate_arrow_schema_depth(&*root).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg()
                        .contains("root.children[0].children[0]: schema metadata exceeds"),
                    "unexpected precedence diagnostic: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_list_chain_at_depth_cap_succeeds() {
            unsafe {
                let head = build_list_chain(MAX_ARROW_SCHEMA_DEPTH);
                let res = validate_arrow_schema_depth(head);
                drop_list_chain(head);
                assert!(res.is_ok(), "depth = cap should be accepted: {:?}", res);
            }
        }

        #[test]
        fn schema_list_chain_above_depth_cap_rejected() {
            unsafe {
                let head = build_list_chain(MAX_ARROW_SCHEMA_DEPTH + 2);
                let res = validate_arrow_schema_depth(head);
                drop_list_chain(head);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("depth"),
                    "expected depth-cap error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_null_format_rejected() {
            unsafe {
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                let res = validate_arrow_schema_depth(raw);
                std::alloc::dealloc(raw as *mut u8, layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("format"),
                    "expected format-NULL error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_negative_n_children_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                (*raw).format = format.as_ptr();
                (*raw).n_children = -1;
                let res = validate_arrow_schema_depth(raw);
                std::alloc::dealloc(raw as *mut u8, layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("negative"),
                    "expected negative-n_children error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_root_column_count_above_cap_rejected() {
            unsafe {
                let format = CString::new("+s").unwrap();
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                (*raw).format = format.as_ptr();
                (*raw).n_children = MAX_ARROW_TOP_LEVEL_COLUMNS + 1;
                let res = validate_arrow_schema_depth(raw);
                std::alloc::dealloc(raw as *mut u8, layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("root column count 4096 exceeds 4095"),
                    "expected n_children-cap error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_n_buffers_negative_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_buffers = -1;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("n_buffers"),
                    "expected n_buffers-negative error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn fixed_layout_rejects_buffer_count_above_view_cap() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_buffers = MAX_ARROW_ARRAY_N_BUFFERS_PER_NODE + 1;
                (*a_raw).buffers = std::ptr::dangling_mut();
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("Int32 requires exactly 2"),
                    "expected exact fixed-layout error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_null_buffers_pointer_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_buffers = 2;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("buffer pointer is NULL"),
                    "expected NULL-buffers error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_null_offset_buffer_slot_rejected() {
            // Utf8 with a non-NULL buffers array but a NULL offsets slot
            // (index 1) — the slot arrow-rs `from_ffi` dereferences before
            // `validate_full`, which would abort under `panic = "abort"`.
            unsafe {
                let format = CString::new("u").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                let validity: u8 = 0;
                let data: u8 = 0;
                let mut slots: [*const std::ffi::c_void; 3] = [
                    &validity as *const u8 as *const std::ffi::c_void,
                    std::ptr::null(),
                    &data as *const u8 as *const std::ffi::c_void,
                ];
                (*a_raw).length = 1;
                (*a_raw).n_buffers = 3;
                (*a_raw).buffers = slots.as_mut_ptr();
                let res = validate_arrow_array_depth(a_raw, s_raw);
                (*a_raw).buffers = std::ptr::null_mut();
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("offset buffer"),
                    "expected NULL offset-buffer rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_too_few_buffers_for_view_rejected() {
            unsafe {
                let format = CString::new("vu").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_buffers = 0;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("view layout requires 3..=16"),
                    "expected too-few-buffers error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn fixed_layout_rejects_counts_below_and_above_exact_layout() {
            unsafe {
                let mut schema = Box::new(FFI_ArrowSchema::empty());
                schema.format = c"i".as_ptr();
                for declared in [1, 3] {
                    let mut array = Box::new(FFI_ArrowArray::empty());
                    let mut buffers = [std::ptr::null(), std::ptr::null(), std::ptr::null()];
                    array.n_buffers = declared;
                    array.buffers = buffers.as_mut_ptr();
                    let err = validate_arrow_array_depth(&*array, &*schema).unwrap_err();
                    assert_eq!(err.code(), ErrorCode::ArrowIngest);
                    assert!(
                        err.msg().contains(&format!(
                            "declares {declared} buffers but Int32 requires exactly 2"
                        )),
                        "unexpected exact-layout diagnostic: {}",
                        err.msg()
                    );
                }
            }
        }

        #[test]
        fn view_buffer_range_is_inclusive_and_variadic_lengths_are_signed() {
            unsafe {
                let mut schema = Box::new(FFI_ArrowSchema::empty());
                schema.format = c"vu".as_ptr();

                let mut minimum = Box::new(FFI_ArrowArray::empty());
                let mut minimum_buffers = [std::ptr::null(); 3];
                minimum.n_buffers = 3;
                minimum.buffers = minimum_buffers.as_mut_ptr();
                validate_arrow_array_depth(&*minimum, &*schema).unwrap();

                let lengths = [0_i64; 13];
                let mut maximum = Box::new(FFI_ArrowArray::empty());
                let mut maximum_buffers = [std::ptr::null(); 16];
                maximum_buffers[15] = lengths.as_ptr().cast::<std::ffi::c_void>();
                maximum.n_buffers = 16;
                maximum.buffers = maximum_buffers.as_mut_ptr();
                validate_arrow_array_depth(&*maximum, &*schema).unwrap();

                let mut above = Box::new(FFI_ArrowArray::empty());
                above.n_buffers = 17;
                above.buffers = std::ptr::dangling_mut();
                let err = validate_arrow_array_depth(&*above, &*schema).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(err.msg().contains("view layout requires 3..=16"));

                let negative = [-1_i64];
                let mut malformed = Box::new(FFI_ArrowArray::empty());
                let mut malformed_buffers = [std::ptr::null(); 4];
                malformed_buffers[3] = negative.as_ptr().cast::<std::ffi::c_void>();
                malformed.n_buffers = 4;
                malformed.buffers = malformed_buffers.as_mut_ptr();
                let err = validate_arrow_array_depth(&*malformed, &*schema).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg()
                        .contains("variadic buffer 0 length -1 is negative")
                );
            }
        }

        #[test]
        fn array_view_null_variadic_lengths_buffer_rejected() {
            unsafe {
                let format = CString::new("vu").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                let dummy: u8 = 0;
                let p = &dummy as *const u8 as *const std::ffi::c_void;
                let mut slots: [*const std::ffi::c_void; 4] = [p, p, p, std::ptr::null()];
                (*a_raw).length = 1;
                (*a_raw).n_buffers = 4;
                (*a_raw).buffers = slots.as_mut_ptr();
                let res = validate_arrow_array_depth(a_raw, s_raw);
                (*a_raw).buffers = std::ptr::null_mut();
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg()
                        .contains("variadic-lengths buffer (slot 3) is NULL"),
                    "expected NULL variadic-lengths rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_metadata_entry_count_above_cap_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let blob = (MAX_ARROW_SCHEMA_METADATA_ENTRIES + 1).to_ne_bytes();
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                (*raw).format = format.as_ptr();
                (*raw).metadata = blob.as_ptr() as *const std::ffi::c_char;
                let res = validate_arrow_schema_depth(raw);
                (*raw).metadata = std::ptr::null();
                std::alloc::dealloc(raw as *mut u8, layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("metadata"),
                    "expected metadata entry-count rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_negative_fixed_size_binary_width_rejected() {
            unsafe {
                let format = CString::new("w:-4").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_buffers = 0;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("negative"),
                    "expected negative-width error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_negative_fixed_size_list_size_rejected() {
            unsafe {
                // Child schema Int32 ("i"): DataType::try_from("+w:-1") calls
                // child(0)/Field::try_from, so the parent needs a valid child.
                let child_fmt = CString::new("i").unwrap();
                let cs_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let cs_raw = std::alloc::alloc_zeroed(cs_layout) as *mut FFI_ArrowSchema;
                (*cs_raw).format = child_fmt.as_ptr();

                // Parent schema: FixedSizeList with negative list size.
                let format = CString::new("+w:-1").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                (*s_raw).n_children = 1;
                let mut s_children: [*mut FFI_ArrowSchema; 1] = [cs_raw];
                (*s_raw).children = s_children.as_mut_ptr();

                // Array: n_buffers = 2 (>= the FixedSizeList floor of 1) with a
                // non-NULL buffers array, so the only defect is the negative
                // size. Without a guard, arrow-rs `from_ffi` would compute
                // `child_bits * (size as usize)` with `size == -1`, overflowing
                // and aborting under `panic = "abort"` + overflow-checks.
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                let child_a = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_children = 1;
                let mut a_children: [*mut FFI_ArrowArray; 1] = [child_a];
                (*a_raw).children = a_children.as_mut_ptr();
                let b0: u8 = 0;
                let b1: u8 = 0;
                let mut slots: [*const std::ffi::c_void; 2] = [
                    &b0 as *const u8 as *const std::ffi::c_void,
                    &b1 as *const u8 as *const std::ffi::c_void,
                ];
                (*a_raw).n_buffers = 2;
                (*a_raw).buffers = slots.as_mut_ptr();

                let res = validate_arrow_array_depth(a_raw, s_raw);
                (*a_raw).buffers = std::ptr::null_mut();
                (*a_raw).children = std::ptr::null_mut();
                (*s_raw).children = std::ptr::null_mut();
                std::alloc::dealloc(cs_raw as *mut u8, cs_layout);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(child_a as *mut u8, a_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("negative"),
                    "expected negative FixedSizeList size error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_nested_negative_fixed_size_list_size_rejected() {
            // FixedSizeList(FixedSizeList(Int32, -1), 3). arrow-rs would
            // overflow while sizing the *outer* list's buffer (its `bit_width`
            // recurses into the inner type inline). The validator's per-node
            // walk reaches the inner node and `reject_overflowing_fixed_size`
            // rejects it before `from_ffi` is ever called.
            unsafe {
                let leaf_fmt = CString::new("i").unwrap();
                let inner_fmt = CString::new("+w:-1").unwrap();
                let outer_fmt = CString::new("+w:3").unwrap();

                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let leaf_s = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*leaf_s).format = leaf_fmt.as_ptr();
                let inner_s = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*inner_s).format = inner_fmt.as_ptr();
                (*inner_s).n_children = 1;
                let mut inner_s_children: [*mut FFI_ArrowSchema; 1] = [leaf_s];
                (*inner_s).children = inner_s_children.as_mut_ptr();
                let outer_s = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*outer_s).format = outer_fmt.as_ptr();
                (*outer_s).n_children = 1;
                let mut outer_s_children: [*mut FFI_ArrowSchema; 1] = [inner_s];
                (*outer_s).children = outer_s_children.as_mut_ptr();

                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                // Inner array: only n_children must agree (1); it is rejected
                // before its buffers/children are ever read.
                let inner_a = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*inner_a).n_children = 1;
                let outer_a = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*outer_a).n_children = 1;
                let b: u8 = 0;
                let mut outer_slots: [*const std::ffi::c_void; 1] =
                    [&b as *const u8 as *const std::ffi::c_void];
                (*outer_a).n_buffers = 1; // FixedSizeList floor
                (*outer_a).buffers = outer_slots.as_mut_ptr();
                let mut outer_a_children: [*mut FFI_ArrowArray; 1] = [inner_a];
                (*outer_a).children = outer_a_children.as_mut_ptr();

                let res = validate_arrow_array_depth(outer_a, outer_s);

                (*outer_a).buffers = std::ptr::null_mut();
                (*outer_a).children = std::ptr::null_mut();
                (*outer_s).children = std::ptr::null_mut();
                (*inner_s).children = std::ptr::null_mut();
                std::alloc::dealloc(leaf_s as *mut u8, s_layout);
                std::alloc::dealloc(inner_s as *mut u8, s_layout);
                std::alloc::dealloc(outer_s as *mut u8, s_layout);
                std::alloc::dealloc(inner_a as *mut u8, a_layout);
                std::alloc::dealloc(outer_a as *mut u8, a_layout);

                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("FixedSizeList size -1 is negative"),
                    "expected nested negative FixedSizeList rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_schema_n_children_mismatch_rejected() {
            unsafe {
                let format = CString::new("+s").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                (*s_raw).n_children = 0;
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).n_children = 5;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("disagrees"),
                    "expected n_children-disagreement error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn schema_nested_format_missing_children_rejected() {
            for fmt in ["+l", "+L", "+w:3"] {
                unsafe {
                    let format = CString::new(fmt).unwrap();
                    let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                    let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                    (*raw).format = format.as_ptr();
                    let res = validate_arrow_schema_depth(raw);
                    std::alloc::dealloc(raw as *mut u8, layout);
                    let err = res.unwrap_err();
                    assert!(
                        err.msg().contains("requires exactly 1"),
                        "format {fmt}: expected exact-arity rejection, got: {}",
                        err.msg()
                    );
                }
            }

            for fmt in ["+vl", "+vL", "+m", "+r"] {
                unsafe {
                    let format = CString::new(fmt).unwrap();
                    let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                    let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                    (*raw).format = format.as_ptr();
                    (*raw).n_children = 1;
                    let res = validate_arrow_schema_depth(raw);
                    std::alloc::dealloc(raw as *mut u8, layout);
                    let err = res.unwrap_err();
                    assert_eq!(err.code(), ErrorCode::ArrowUnsupportedColumnKind);
                    assert!(err.msg().contains("is not supported"));
                }
            }
        }

        #[test]
        fn schema_self_list_cycle_rejected() {
            unsafe {
                let format = CString::new("+l").unwrap();
                let layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let raw = std::alloc::alloc_zeroed(layout) as *mut FFI_ArrowSchema;
                (*raw).format = format.as_ptr();
                let mut children = [raw];
                (*raw).n_children = 1;
                (*raw).children = children.as_mut_ptr();
                let res = validate_arrow_schema_depth(raw);
                (*raw).children = std::ptr::null_mut();
                std::alloc::dealloc(raw as *mut u8, layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("depth") || err.msg().contains("total"),
                    "expected depth/total cap rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_self_list_cycle_rejected() {
            unsafe {
                let format = CString::new("+l").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let mut schema_children = [s_raw];
                (*s_raw).n_children = 1;
                (*s_raw).children = schema_children.as_mut_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                let mut array_children = [a_raw];
                (*a_raw).n_children = 1;
                (*a_raw).children = array_children.as_mut_ptr();
                let mut buffers = [std::ptr::null(), std::ptr::null()];
                (*a_raw).n_buffers = 2;
                (*a_raw).buffers = buffers.as_mut_ptr();
                let res = validate_arrow_array_depth(a_raw, s_raw);
                (*s_raw).children = std::ptr::null_mut();
                (*a_raw).children = std::ptr::null_mut();
                (*a_raw).buffers = std::ptr::null_mut();
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("depth") || err.msg().contains("total"),
                    "expected depth/total cap rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_negative_length_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).length = -1;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("length"),
                    "expected negative-length error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn nested_array_structural_defects_are_rejected_before_import() {
            use arrow::array::{Array, ArrayRef, ListArray, StructArray};
            use arrow::datatypes::{Field, Float64Type};
            use std::sync::Arc;

            // The root-header pass answers these defects on the envelope, so
            // each one sits on the column to reach the per-node checks.
            let column: ArrayRef = Arc::new(ListArray::from_iter_primitive::<Float64Type, _, _>([
                Some(vec![Some(1.0)]),
                Some(vec![Some(2.0), Some(3.0)]),
            ]));
            let batch = StructArray::new(
                vec![Arc::new(Field::new("l", column.data_type().clone(), true))].into(),
                vec![column],
                None,
            );
            for (defect, expected) in [
                (
                    "n_children",
                    "n_children 0 disagrees with schema n_children 1",
                ),
                ("length", "length -1 is negative"),
                (
                    "buffers",
                    "declares 2 buffers but the buffer pointer is NULL",
                ),
            ] {
                let ffi_schema = FFI_ArrowSchema::try_from(batch.data_type()).unwrap();
                let mut ffi_array = FFI_ArrowArray::new(&batch.to_data());
                let mut err = std::ptr::null_mut();
                unsafe {
                    let column = *ffi_array.children;
                    let (n_children, length, buffers) =
                        ((*column).n_children, (*column).length, (*column).buffers);
                    match defect {
                        "n_children" => (*column).n_children = 0,
                        "length" => (*column).length = -1,
                        "buffers" => (*column).buffers = std::ptr::null_mut(),
                        _ => unreachable!(),
                    }
                    let imported = arrow_ffi_import_record_batch(
                        &mut ffi_array,
                        &ffi_schema,
                        "nested_defect_test",
                        &mut err,
                    );
                    // Restore the producer's tree so its release callbacks
                    // free every node.
                    (*column).n_children = n_children;
                    (*column).length = length;
                    (*column).buffers = buffers;
                    assert!(imported.is_none(), "{defect}");
                    assert!(
                        ffi_array.release.is_some(),
                        "{defect} is rejected before import"
                    );
                    assert_eq!((*err).error.code(), ErrorCode::ArrowIngest);
                    assert_eq!(
                        (*err).error.msg(),
                        format!("Arrow array root.children[0]: {expected}")
                    );
                    line_sender_error_free(err);
                }
            }
        }

        #[test]
        fn array_negative_offset_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).offset = -1;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert!(
                    err.msg().contains("offset"),
                    "expected negative-offset error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_length_above_cap_rejected() {
            unsafe {
                let format = CString::new("i").unwrap();
                let s_layout = std::alloc::Layout::new::<FFI_ArrowSchema>();
                let s_raw = std::alloc::alloc_zeroed(s_layout) as *mut FFI_ArrowSchema;
                (*s_raw).format = format.as_ptr();
                let a_layout = std::alloc::Layout::new::<FFI_ArrowArray>();
                let a_raw = std::alloc::alloc_zeroed(a_layout) as *mut FFI_ArrowArray;
                (*a_raw).length = MAX_ARROW_ARRAY_LENGTH + 1;
                let res = validate_arrow_array_depth(a_raw, s_raw);
                std::alloc::dealloc(s_raw as *mut u8, s_layout);
                std::alloc::dealloc(a_raw as *mut u8, a_layout);
                let err = res.unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains("length 16777217 exceeds 16777216"),
                    "expected length-cap error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_row_and_offset_caps_are_inclusive_and_distinct() {
            unsafe {
                let mut schema = Box::new(FFI_ArrowSchema::empty());
                schema.format = c"i".as_ptr();
                let mut array = Box::new(FFI_ArrowArray::empty());
                let mut buffers = [std::ptr::null(), std::ptr::null()];
                array.length = MAX_ARROW_ARRAY_LENGTH;
                array.offset = MAX_ARROW_ARRAY_LENGTH;
                array.n_buffers = 2;
                array.buffers = buffers.as_mut_ptr();
                validate_arrow_array_depth(&*array, &*schema).unwrap();

                array.length = 0;
                array.offset = MAX_ARROW_ARRAY_LENGTH + 1;
                let err = validate_arrow_array_depth(&*array, &*schema).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(err.msg().contains("offset 16777217 exceeds 16777216"));
            }
        }

        #[test]
        fn array_struct_slice_past_child_rejected() {
            unsafe {
                let err = validate_one_child_tree(&["+s", "i"], &[2, 2], &[1, 0]).unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains(
                        "Struct slice offset 1 + length 2 ends at 3, beyond child 0 length 2"
                    ),
                    "expected Struct child-slice error, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_struct_slice_ending_at_child_length_succeeds() {
            unsafe {
                let res = validate_one_child_tree(&["+s", "i"], &[2, 3], &[1, 0]);
                assert!(res.is_ok(), "exact-end Struct slice should pass: {res:?}");
            }
        }

        #[test]
        fn array_nested_struct_rejected_before_slice_validation() {
            unsafe {
                let err = validate_one_child_tree(&["+s", "+s", "i"], &[1, 2, 2], &[0, 1, 0])
                    .unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowUnsupportedColumnKind);
                assert!(
                    err.msg().contains("root.children[0]")
                        && err.msg().contains("Struct columns are not supported"),
                    "expected nested Struct rejection, got: {}",
                    err.msg()
                );
            }
        }

        #[test]
        fn array_nested_fixed_size_list_slice_past_child_rejected() {
            unsafe {
                let err = validate_one_child_tree(&["+s", "+w:2", "g"], &[1, 2, 4], &[0, 1, 0])
                    .unwrap_err();
                assert_eq!(err.code(), ErrorCode::ArrowIngest);
                assert!(
                    err.msg().contains(
                        "FixedSizeList slice offset 1 + length 2 with size 2 ends at 6, beyond child 0 length 4"
                    ),
                    "expected nested FixedSizeList child-slice error, got: {}",
                    err.msg()
                );
            }
        }
    }

    mod discovery_ffi_guards {
        use super::*;

        unsafe fn take_err_code_and_msg(err: *mut line_sender_error) -> (u32, String) {
            assert!(!err.is_null(), "expected non-NULL error");
            let code = unsafe { questdb_error_get_code(err) as u32 };
            let mut len: size_t = 0;
            let ptr = unsafe { questdb_error_msg(err, &mut len) };
            let msg = if len == 0 {
                String::new()
            } else {
                unsafe {
                    std::str::from_utf8(slice::from_raw_parts(ptr as *const u8, len))
                        .unwrap()
                        .to_string()
                }
            };
            unsafe { questdb_error_free(err) };
            (code, msg)
        }

        fn utf8_raw(bytes: &[u8]) -> line_sender_utf8 {
            line_sender_utf8 {
                len: bytes.len(),
                buf: bytes.as_ptr() as *const c_char,
            }
        }

        #[test]
        fn raft_history_fork_accessor_is_null_safe_and_header_mirrored() {
            assert!(!unsafe { questdb_error_is_raft_history_fork(ptr::null()) });

            for code in [
                ErrorCode::ProtocolError,
                ErrorCode::DiscoveryUnavailable,
                ErrorCode::DiscoveryRefused,
                ErrorCode::NoEligibleServer,
                ErrorCode::ManagedHandshakeRefused,
            ] {
                let err = Box::into_raw(Box::new(line_sender_error::from_error(Error::new(
                    code,
                    "plain error",
                ))));
                unsafe {
                    assert!(!questdb_error_is_raft_history_fork(err));
                    questdb_error_free(err);
                }
            }

            let c_header = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../include/questdb/ingress/line_sender.h"
            ));
            assert!(
                c_header.contains("bool questdb_error_is_raft_history_fork("),
                "line_sender.h must declare questdb_error_is_raft_history_fork"
            );

            let cpp_header = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../include/questdb/ingress/line_sender_core.hpp"
            ));
            assert!(
                cpp_header.contains("bool is_raft_history_fork() const noexcept"),
                "line_sender_core.hpp must declare questdb::error::is_raft_history_fork()"
            );
            assert!(
                cpp_header.contains("::questdb_error_is_raft_history_fork("),
                "line_sender_core.hpp must populate _is_raft_history_fork from C ABI"
            );
        }

        #[test]
        fn raft_history_fork_accessor_returns_true_on_101_authority_mismatch() {
            use rustls_pki_types::pem::PemObject;
            use rustls_pki_types::{CertificateDer, PrivateKeyDer};
            use std::path::PathBuf;

            const EXPECTED_AUTH: &str = "11111111-1111-4111-8111-111111111111";
            const FORKED_AUTH: &str = "99999999-9999-4999-8999-999999999999";

            let mut cert_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            cert_dir.pop();
            cert_dir.push("tls_certs");
            let cert_bytes = std::fs::read(cert_dir.join("server.crt")).expect("read server.crt");
            let key_bytes = std::fs::read(cert_dir.join("server.key")).expect("read server.key");
            let ca_path = cert_dir.join("server_rootCA.pem");

            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<std::result::Result<Vec<_>, _>>()
                .expect("parse server.crt");
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse server.key");
            let tls_cfg = Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 protocol versions")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert/key"),
            );

            let (listener_v4, listener_v6) =
                super::managed_failover_test_support::bind_dual_loopback();
            let v4_addr = listener_v4.local_addr().expect("v4 local_addr");
            let v6_addr = listener_v6.as_ref().and_then(|l| l.local_addr().ok());
            let stop = Arc::new(AtomicBool::new(false));

            struct ServerGuard {
                v4_addr: std::net::SocketAddr,
                v6_addr: Option<std::net::SocketAddr>,
                stop: Arc<AtomicBool>,
                handles: Vec<std::thread::JoinHandle<()>>,
            }
            impl Drop for ServerGuard {
                fn drop(&mut self) {
                    self.stop.store(true, Ordering::Release);
                    let _ = TcpStream::connect_timeout(&self.v4_addr, Duration::from_millis(200));
                    if let Some(a) = self.v6_addr {
                        let _ = TcpStream::connect_timeout(&a, Duration::from_millis(200));
                    }
                    for h in self.handles.drain(..) {
                        let _ = h.join();
                    }
                }
            }

            let spawn_accept = |listener: TcpListener| {
                let stop_srv = Arc::clone(&stop);
                let tls_cfg_srv = Arc::clone(&tls_cfg);
                std::thread::spawn(move || {
                    while !stop_srv.load(Ordering::Acquire) {
                        let Ok((mut tcp, _)) = listener.accept() else {
                            break;
                        };
                        if stop_srv.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(mut conn) = rustls::ServerConnection::new(Arc::clone(&tls_cfg_srv))
                        else {
                            continue;
                        };
                        let mut hs_ok = true;
                        while conn.is_handshaking() {
                            if conn.complete_io(&mut tcp).is_err() {
                                hs_ok = false;
                                break;
                            }
                        }
                        if !hs_ok {
                            continue;
                        }
                        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                        let Ok(req_bytes) = read_request_until_blank(&mut tls) else {
                            continue;
                        };
                        let req = String::from_utf8_lossy(&req_bytes);
                        let Some(ws_key) = parse_header(&req, "Sec-WebSocket-Key") else {
                            continue;
                        };
                        let accept = compute_accept(&ws_key);
                        let response = format!(
                            "HTTP/1.1 101 Switching Protocols\r\n\
                             Upgrade: websocket\r\n\
                             Connection: Upgrade\r\n\
                             Sec-WebSocket-Accept: {accept}\r\n\
                             X-QuestDB-Authority: {FORKED_AUTH}\r\n\
                             \r\n"
                        );
                        let _ = tls.write_all(response.as_bytes());
                        let _ = tls.flush();
                        super::managed_failover_test_support::graceful_close_tls(
                            &mut conn, &mut tcp,
                        );
                    }
                })
            };
            let mut handles = vec![spawn_accept(listener_v4)];
            if let Some(l6) = listener_v6 {
                handles.push(spawn_accept(l6));
            }
            let _guard = ServerGuard {
                v4_addr,
                v6_addr,
                stop,
                handles,
            };

            let conf = format!(
                "wss::discovery=localhost:{};tls_roots={};discovery_authority={EXPECTED_AUTH};",
                v4_addr.port(),
                ca_path.display()
            );
            let mut err: *mut questdb_error = ptr::null_mut();
            unsafe {
                let reader = egress::qwp_reader_from_conf(utf8_raw(conf.as_bytes()), &mut err);
                assert!(
                    reader.is_null(),
                    "qwp_reader_from_conf must fail on 101 X-QuestDB-Authority mismatch"
                );
                assert!(!err.is_null(), "expected non-NULL error on Raft fork");
                assert_eq!(
                    questdb_error_get_code(err) as u32,
                    line_sender_error_code::line_sender_error_protocol_error as u32,
                    "Raft history fork must surface ProtocolError"
                );
                assert!(
                    questdb_error_is_raft_history_fork(err),
                    "questdb_error_is_raft_history_fork must return true on 101 authority mismatch"
                );
                questdb_error_free(err);
            }
        }

        #[test]
        fn utf8_init_guards_null_oversized_and_preserves_legacy_bad_utf8() {
            unsafe {
                let mut err = ptr::null_mut();
                let mut view = line_sender_utf8 {
                    len: 99,
                    buf: ptr::null(),
                };

                // NULL output struct -> InvalidApiCall
                assert!(!line_sender_utf8_init(
                    ptr::null_mut(),
                    0,
                    ptr::null(),
                    &mut err
                ));
                let (code, _) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                // (buf == NULL, len > 0) -> InvalidApiCall
                err = ptr::null_mut();
                assert!(!line_sender_utf8_init(&mut view, 4, ptr::null(), &mut err));
                let (code, _) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                // len > isize::MAX -> InvalidApiCall
                err = ptr::null_mut();
                let ok_buf = b"abc";
                assert!(!line_sender_utf8_init(
                    &mut view,
                    (isize::MAX as usize) + 1,
                    ok_buf.as_ptr() as *const c_char,
                    &mut err,
                ));
                let (code, _) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                // (buf == NULL, len == 0) -> accepted as empty ""
                err = ptr::null_mut();
                assert!(line_sender_utf8_init(&mut view, 0, ptr::null(), &mut err));
                assert!(err.is_null());
                assert_eq!(view.len, 0);
                assert!(view.buf.is_null());
                assert_eq!(view.validated_utf8().unwrap(), "");

                // Invalid UTF-8 keeps legacy "Bad string" diagnostic text
                err = ptr::null_mut();
                let bad = [0xffu8, 0xffu8];
                assert!(!line_sender_utf8_init(
                    &mut view,
                    bad.len(),
                    bad.as_ptr() as *const c_char,
                    &mut err,
                ));
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_utf8 as u32
                );
                assert!(
                    msg.starts_with("Bad string \"\\xff\\xff\": Invalid UTF-8."),
                    "legacy diagnostic changed: {msg}"
                );

                // table_name_init and column_name_init reject NULL output pointers
                err = ptr::null_mut();
                assert!(!line_sender_table_name_init(
                    ptr::null_mut(),
                    1,
                    b"t".as_ptr() as *const c_char,
                    &mut err,
                ));
                let (code, _) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                err = ptr::null_mut();
                assert!(!line_sender_column_name_init(
                    ptr::null_mut(),
                    1,
                    b"c".as_ptr() as *const c_char,
                    &mut err,
                ));
                let (code, _) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );
            }
        }

        #[test]
        fn discovery_entry_points_guard_null_oversized_and_redact_utf8() {
            let null_nonzero = line_sender_utf8 {
                len: 5,
                buf: ptr::null(),
            };
            let oversized = line_sender_utf8 {
                len: (isize::MAX as usize) + 1,
                buf: b"x".as_ptr() as *const c_char,
            };
            let secret_bad_utf8 = b"token=TOPSECRET_FFI_LEAK_987\xff";
            let bad_view = utf8_raw(secret_bad_utf8);

            unsafe {
                // line_sender_opts_from_conf and line_sender_from_conf reject bad pointer/length
                for bad in [null_nonzero, oversized] {
                    let mut err = ptr::null_mut();
                    assert!(line_sender_opts_from_conf(bad, &mut err).is_null());
                    let (code, _) = take_err_code_and_msg(err);
                    assert_eq!(
                        code,
                        line_sender_error_code::line_sender_error_invalid_api_call as u32
                    );

                    err = ptr::null_mut();
                    assert!(line_sender_from_conf(bad, &mut err).is_null());
                    let (code, _) = take_err_code_and_msg(err);
                    assert_eq!(
                        code,
                        line_sender_error_code::line_sender_error_invalid_api_call as u32
                    );
                }

                // Invalid UTF-8 echoes zero raw secret bytes
                let mut err = ptr::null_mut();
                assert!(line_sender_opts_from_conf(bad_view, &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_utf8 as u32
                );
                assert!(
                    !msg.contains("TOPSECRET_FFI_LEAK_987"),
                    "leaked secret: {msg}"
                );

                err = ptr::null_mut();
                assert!(line_sender_from_conf(bad_view, &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_utf8 as u32
                );
                assert!(
                    !msg.contains("TOPSECRET_FFI_LEAK_987"),
                    "leaked secret: {msg}"
                );

                // NULL opts rejected across setters and line_sender_build
                let ok_val = utf8_raw(b"val");
                let mut err = ptr::null_mut();
                assert!(line_sender_build(ptr::null(), &mut err).is_null());
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                let assert_invalid_api = |call: &dyn Fn(*mut *mut line_sender_error) -> bool| {
                    let mut e = ptr::null_mut();
                    assert!(!call(&mut e));
                    assert_eq!(
                        take_err_code_and_msg(e).0,
                        line_sender_error_code::line_sender_error_invalid_api_call as u32
                    );
                };
                assert_invalid_api(&|e| line_sender_opts_username(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_password(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_token(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_token_x(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_token_y(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_owned_by(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| line_sender_opts_tls_verify(ptr::null_mut(), true, e));
                assert_invalid_api(&|e| {
                    line_sender_opts_tls_ca(
                        ptr::null_mut(),
                        line_sender_ca::line_sender_ca_webpki_roots,
                        e,
                    )
                });
                assert_invalid_api(&|e| line_sender_opts_tls_roots(ptr::null_mut(), ok_val, e));
                assert_invalid_api(&|e| {
                    line_sender_opts_tls_roots_password(ptr::null_mut(), ok_val, e)
                });
                assert_invalid_api(&|e| {
                    line_sender_opts_qwpws_progress(
                        ptr::null_mut(),
                        line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL,
                        e,
                    )
                });
                assert_invalid_api(&|e| line_sender_opts_auth_timeout(ptr::null_mut(), 1000, e));
                assert_invalid_api(&|e| line_sender_opts_request_timeout(ptr::null_mut(), 1000, e));
                assert_invalid_api(&|e| {
                    line_sender_opts_connection_event_handler(
                        ptr::null_mut(),
                        None,
                        ptr::null_mut(),
                        0,
                        e,
                    )
                });

                // NULL err_out is safely ignored across failure paths
                assert!(line_sender_opts_from_conf(null_nonzero, ptr::null_mut()).is_null());
                assert!(line_sender_from_conf(bad_view, ptr::null_mut()).is_null());
                assert!(line_sender_build(ptr::null(), ptr::null_mut()).is_null());
                assert!(!line_sender_opts_qwpws_progress(
                    ptr::null_mut(),
                    line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL,
                    ptr::null_mut(),
                ));
                assert!(!line_sender_opts_tls_verify(
                    ptr::null_mut(),
                    false,
                    ptr::null_mut()
                ));

                // Live discovery opts: invalid UTF-8 on setters echoes zero secrets and leaves opts intact
                let disc_conf = utf8_raw(b"wss::discovery=coord1.internal:9093;");
                err = ptr::null_mut();
                let opts = line_sender_opts_from_conf(disc_conf, &mut err);
                assert!(!opts.is_null());
                assert!(err.is_null());

                let assert_redacted_utf8 = |call: &dyn Fn(*mut *mut line_sender_error) -> bool| {
                    let mut e = ptr::null_mut();
                    assert!(!call(&mut e));
                    let (code, msg) = take_err_code_and_msg(e);
                    assert_eq!(
                        code,
                        line_sender_error_code::line_sender_error_invalid_utf8 as u32
                    );
                    assert!(
                        !msg.contains("TOPSECRET_FFI_LEAK_987"),
                        "leaked secret: {msg}"
                    );
                };
                assert_redacted_utf8(&|e| line_sender_opts_username(opts, bad_view, e));
                assert_redacted_utf8(&|e| line_sender_opts_password(opts, bad_view, e));
                assert_redacted_utf8(&|e| line_sender_opts_token(opts, bad_view, e));
                assert_redacted_utf8(&|e| line_sender_opts_tls_roots(opts, bad_view, e));
                assert_redacted_utf8(&|e| line_sender_opts_tls_roots_password(opts, bad_view, e));
                assert_redacted_utf8(&|e| line_sender_opts_owned_by(opts, bad_view, e));

                // NULL callback rejected on live opts
                err = ptr::null_mut();
                assert!(!line_sender_opts_connection_event_handler(
                    opts,
                    None,
                    ptr::null_mut(),
                    0,
                    &mut err,
                ));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                // Programmatic tls_roots_password without both explicit root paths fails at
                // line_sender_build with ConfigError, opening zero sockets and echoing no secret.
                let secret_pw = utf8_raw(b"SECRET_KEYSTORE_PW_881");
                err = ptr::null_mut();
                assert!(line_sender_opts_tls_roots_password(
                    opts, secret_pw, &mut err
                ));
                assert!(err.is_null());
                assert!(line_sender_build(opts, &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                assert!(
                    !msg.contains("SECRET_KEYSTORE_PW_881"),
                    "leaked password: {msg}"
                );

                line_sender_opts_free(opts);
            }
        }

        #[test]
        fn discovery_write_mode_security_guards_on_opts_and_build() {
            use super::managed_failover_test_support::AcceptCounterProbe;

            let probe = AcceptCounterProbe::bind();
            let port = probe.port();

            unsafe {
                // Option setter guards on a live discovery opts handle.
                let base_conf = format!("wss::discovery=127.0.0.1:{port};connect_timeout=500;");
                let mut err = ptr::null_mut();
                let opts = line_sender_opts_from_conf(utf8_raw(base_conf.as_bytes()), &mut err);
                assert!(!opts.is_null());
                assert!(err.is_null());

                // manual progress -> ConfigError, opts left intact
                assert!(!line_sender_opts_qwpws_progress(
                    opts,
                    line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL,
                    &mut err,
                ));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                err = ptr::null_mut();
                assert!(line_sender_opts_qwpws_progress(
                    opts,
                    line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_BACKGROUND,
                    &mut err,
                ));
                assert!(err.is_null());

                // tls_verify=false -> InvalidApiCall without feature, ConfigError with feature
                assert!(!line_sender_opts_tls_verify(opts, false, &mut err));
                let (code, _) = take_err_code_and_msg(err);
                #[cfg(feature = "insecure-skip-verify")]
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                #[cfg(not(feature = "insecure-skip-verify"))]
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                // zero auth_timeout / request_timeout -> ConfigError; u64::MAX -> overflow-safe Ok
                err = ptr::null_mut();
                assert!(!line_sender_opts_auth_timeout(opts, 0, &mut err));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                err = ptr::null_mut();
                assert!(line_sender_opts_auth_timeout(opts, u64::MAX, &mut err));
                assert!(err.is_null());

                err = ptr::null_mut();
                assert!(!line_sender_opts_request_timeout(opts, 0, &mut err));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                err = ptr::null_mut();
                assert!(line_sender_opts_request_timeout(opts, u64::MAX, &mut err));
                assert!(err.is_null());

                // Empty or control-byte tls_roots path rejected without echoing path
                err = ptr::null_mut();
                assert!(!line_sender_opts_tls_roots(opts, utf8_raw(b""), &mut err));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                err = ptr::null_mut();
                let bad_path = b"/secret/path\nwith_ctrl.pem";
                assert!(!line_sender_opts_tls_roots(
                    opts,
                    utf8_raw(bad_path),
                    &mut err
                ));
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                assert!(!msg.contains("/secret/path"), "leaked path: {msg}");

                // tls_roots + tls_roots_password without discovery_tls_roots fails at build
                // without opening any socket and without echoing secret path or password.
                err = ptr::null_mut();
                assert!(line_sender_opts_tls_roots(
                    opts,
                    utf8_raw(b"/private/secret_keystore.p12"),
                    &mut err,
                ));
                assert!(err.is_null());
                assert!(line_sender_opts_tls_roots_password(
                    opts,
                    utf8_raw(b"SECRET_P12_PW_441"),
                    &mut err,
                ));
                assert!(err.is_null());
                assert!(line_sender_build(opts, &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                assert!(!msg.contains("SECRET_P12_PW_441"), "leaked password: {msg}");
                assert!(
                    !msg.contains("/private/secret_keystore.p12"),
                    "leaked path: {msg}"
                );
                line_sender_opts_free(opts);

                // tls_ca=pem_file without roots fails at build with 0 sockets opened
                err = ptr::null_mut();
                let opts2 = line_sender_opts_from_conf(utf8_raw(base_conf.as_bytes()), &mut err);
                assert!(!opts2.is_null());
                assert!(line_sender_opts_tls_ca(
                    opts2,
                    line_sender_ca::line_sender_ca_pem_file,
                    &mut err,
                ));
                assert!(err.is_null());
                assert!(line_sender_build(opts2, &mut err).is_null());
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                line_sender_opts_free(opts2);

                // Connect-string guards across both line_sender_opts_from_conf and
                // line_sender_from_conf: zero sockets opened and zero secret/path echo.
                let bad_configs = [
                    format!("ws::discovery=127.0.0.1:{port};token=TOK_SECRET_01;"),
                    format!(
                        "wss::discovery=127.0.0.1:{port};tls_verify=unsafe_off;token=TOK_SECRET_01;"
                    ),
                    format!("wss::discovery=127.0.0.1:{port};path=/custom;token=TOK_SECRET_01;"),
                    format!(
                        "wss::discovery=127.0.0.1:{port};qwp_ws_progress=manual;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};request_durable_ack=off;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};request_durable_ack=local;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};request_durable_ack=local,replicated;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};durable_ack_keepalive_interval_millis=0;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};connect_timeout=0;token=TOK_SECRET_01;"
                    ),
                    format!("wss::discovery=127.0.0.1:{port};auth_timeout=0;token=TOK_SECRET_01;"),
                    format!(
                        "wss::discovery=127.0.0.1:{port};auth_timeout_ms=0;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};request_timeout=0;token=TOK_SECRET_01;"
                    ),
                    format!(
                        "wss::discovery=127.0.0.1:{port};tls_roots=/secret/ks.p12;tls_roots_password=TOK_SECRET_01;"
                    ),
                ];

                for conf in &bad_configs {
                    let view = utf8_raw(conf.as_bytes());
                    err = ptr::null_mut();
                    let opts_res = line_sender_opts_from_conf(view, &mut err);
                    if !opts_res.is_null() {
                        assert!(err.is_null());
                        assert!(line_sender_build(opts_res, &mut err).is_null());
                        line_sender_opts_free(opts_res);
                    }
                    let (code, msg) = take_err_code_and_msg(err);
                    assert_eq!(
                        code,
                        line_sender_error_code::line_sender_error_config_error as u32,
                        "opts/build config {conf} -> {msg}"
                    );
                    assert!(!msg.contains("TOK_SECRET_01"), "leaked secret in: {msg}");
                    assert!(!msg.contains("/secret/ks.p12"), "leaked path in: {msg}");

                    err = ptr::null_mut();
                    assert!(line_sender_from_conf(view, &mut err).is_null());
                    let (code, msg) = take_err_code_and_msg(err);
                    assert_eq!(
                        code,
                        line_sender_error_code::line_sender_error_config_error as u32,
                        "from_conf config {conf} -> {msg}"
                    );
                    assert!(!msg.contains("TOK_SECRET_01"), "leaked secret in: {msg}");
                    assert!(!msg.contains("/secret/ks.p12"), "leaked path in: {msg}");
                }

                // Static parity: ws::addr= and wss::addr= still accept manual progress,
                // request_durable_ack=off/local, and (when feature enabled) tls_verify=false.
                for static_conf in [
                    b"ws::addr=localhost:9000;request_durable_ack=off;" as &[u8],
                    b"wss::addr=localhost:9000;request_durable_ack=local;",
                ] {
                    err = ptr::null_mut();
                    let s_opts = line_sender_opts_from_conf(utf8_raw(static_conf), &mut err);
                    assert!(!s_opts.is_null(), "static parity broken");
                    assert!(err.is_null());
                    assert!(line_sender_opts_qwpws_progress(
                        s_opts,
                        line_sender_qwpws_progress::LINE_SENDER_QWPWS_PROGRESS_MANUAL,
                        &mut err,
                    ));
                    assert!(err.is_null());
                    #[cfg(feature = "insecure-skip-verify")]
                    if static_conf.starts_with(b"wss::") {
                        assert!(line_sender_opts_tls_verify(s_opts, false, &mut err));
                        assert!(err.is_null());
                    }
                    line_sender_opts_free(s_opts);
                }
            }

            assert_eq!(
                probe.accepted(),
                0,
                "config guards must fail before opening any TCP socket"
            );
        }

        #[test]
        fn managed_handshake_refused_43_formats_refusal_details_across_ffi() {
            use super::managed_failover_test_support::{
                CoordReply, DataPlaneBehavior, MockManagedCluster,
            };

            let cluster = MockManagedCluster::start();
            let ca_path = cluster.ca_path();

            unsafe {
                // 1. Non-retriable 503 unsupported_configuration -> fails fast with code 43.
                cluster.set_dp_behavior(DataPlaneBehavior::Reject {
                    status: 503,
                    reason: "Service Unavailable".to_string(),
                    error_code_raw: Some(b"unsupported_configuration".to_vec()),
                });
                cluster.reset_counts();
                let conf = format!(
                    "wss::discovery=localhost:{};tls_roots={};connect_timeout=5000;",
                    cluster.coord_port(),
                    ca_path.display()
                );
                let mut err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32,
                    "msg: {msg}"
                );
                assert!(msg.is_ascii(), "error must be ASCII: {msg}");
                assert!(msg.contains("status=503"), "missing status=503: {msg}");
                assert!(
                    msg.contains("retriable=false"),
                    "missing retriable=false: {msg}"
                );
                assert!(
                    msg.contains("error_code=unsupported_configuration"),
                    "missing error_code: {msg}"
                );
                assert_eq!(
                    cluster.dp_dials(),
                    1,
                    "503 unsupported_configuration must not retry"
                );

                // 2. Non-retriable 500 unsupported_configuration -> fails fast with code 43.
                cluster.set_dp_behavior(DataPlaneBehavior::Reject {
                    status: 500,
                    reason: "Internal Server Error".to_string(),
                    error_code_raw: Some(b"unsupported_configuration".to_vec()),
                });
                cluster.reset_counts();
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32
                );
                assert!(msg.contains("status=500"), "missing status=500: {msg}");
                assert!(
                    msg.contains("retriable=false"),
                    "missing retriable=false: {msg}"
                );
                assert!(
                    msg.contains("error_code=unsupported_configuration"),
                    "missing error_code: {msg}"
                );
                assert_eq!(
                    cluster.dp_dials(),
                    1,
                    "500 unsupported_configuration must not retry"
                );

                // 3. Non-retriable 400 with dirty non-ASCII and >128B X-QuestDB-Error-Code ->
                // sanitized printable ASCII capped at 128 bytes.
                let mut dirty_code = b"invalid_msg_\xc3\xa9_".to_vec();
                dirty_code.extend(std::iter::repeat_n(b'z', 180));
                cluster.set_dp_behavior(DataPlaneBehavior::Reject {
                    status: 400,
                    reason: "Bad Request".to_string(),
                    error_code_raw: Some(dirty_code),
                });
                cluster.reset_counts();
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32
                );
                assert!(msg.is_ascii(), "must strip non-ASCII bytes: {msg}");
                assert!(msg.contains("status=400"), "missing status=400: {msg}");
                assert!(
                    msg.contains("retriable=false"),
                    "missing retriable=false: {msg}"
                );
                let ec_start = msg.find("error_code=").expect("missing error_code=") + 11;
                let ec_end = msg[ec_start..]
                    .find([',', ']'])
                    .map_or(msg.len(), |i| ec_start + i);
                let ec_val = &msg[ec_start..ec_end];
                assert!(ec_val.starts_with("invalid_msg__"), "ec_val: {ec_val}");
                assert_eq!(ec_val.len(), 128, "error_code must be capped at 128 B");
                assert_eq!(cluster.dp_dials(), 1);

                // 4a. Retriable 429 overloaded -> deterministically retries with a fresh
                // coordinator lookup and succeeds when attempt 2 accepts.
                cluster.set_dp_behavior(DataPlaneBehavior::Accept);
                cluster.reset_counts();
                cluster.set_dp_script([
                    DataPlaneBehavior::Reject {
                        status: 429,
                        reason: "Too Many Requests".to_string(),
                        error_code_raw: Some(b"overloaded".to_vec()),
                    },
                    DataPlaneBehavior::Accept,
                ]);
                err = ptr::null_mut();
                let recovered_429 = line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err);
                assert!(
                    !recovered_429.is_null(),
                    "429 overloaded must retry and succeed on attempt 2"
                );
                assert!(err.is_null());
                assert_eq!(
                    cluster.coord_lookups(),
                    2,
                    "retriable 429 must perform a fresh coordinator lookup before retrying"
                );
                assert_eq!(cluster.dp_dials(), 2);
                line_sender_close(recovered_429);

                // 4b. Persistent retriable 429 overloaded -> exhausts budget with code 43,
                // status=429, retriable=true, error_code=overloaded.
                cluster.set_dp_behavior(DataPlaneBehavior::Reject {
                    status: 429,
                    reason: "Too Many Requests".to_string(),
                    error_code_raw: Some(b"overloaded".to_vec()),
                });
                cluster.reset_counts();
                let short_conf = format!(
                    "wss::discovery=localhost:{};tls_roots={};connect_timeout=1200;",
                    cluster.coord_port(),
                    ca_path.display()
                );
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(short_conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32,
                    "msg: {msg}"
                );
                assert!(msg.contains("status=429"), "missing status=429: {msg}");
                assert!(
                    msg.contains("retriable=true"),
                    "missing retriable=true: {msg}"
                );
                assert!(
                    msg.contains("error_code=overloaded"),
                    "missing error_code=overloaded: {msg}"
                );
                assert!(
                    cluster.coord_lookups() >= 2,
                    "retriable 429 must retry with fresh coordinator lookup"
                );

                // 5a. Retriable HTTP 101 binding mismatch -> retries via fresh lookup and succeeds
                // once the server echoes the matching binding.
                cluster.set_dp_behavior(DataPlaneBehavior::Accept);
                cluster.reset_counts();
                cluster.set_dp_script([
                    DataPlaneBehavior::MismatchEpoch101,
                    DataPlaneBehavior::Accept,
                ]);
                err = ptr::null_mut();
                let recovered_101 = line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err);
                assert!(
                    !recovered_101.is_null(),
                    "retriable 101 mismatch must retry and succeed on attempt 2"
                );
                assert!(err.is_null());
                assert_eq!(cluster.coord_lookups(), 2);
                assert_eq!(cluster.dp_dials(), 2);
                line_sender_close(recovered_101);

                // 5b. Persistent HTTP 101 binding mismatch -> exhausts budget with code 43 and
                // reports mismatch_field=epoch.
                cluster.set_dp_behavior(DataPlaneBehavior::MismatchEpoch101);
                cluster.reset_counts();
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(short_conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32,
                    "msg: {msg}"
                );
                assert!(msg.contains("status=101"), "missing status=101: {msg}");
                assert!(
                    msg.contains("retriable=true"),
                    "missing retriable=true: {msg}"
                );
                assert!(
                    msg.contains("error_code=binding_mismatch"),
                    "missing error_code=binding_mismatch: {msg}"
                );
                assert!(
                    msg.contains("mismatch_field=epoch"),
                    "missing mismatch_field=epoch: {msg}"
                );

                // 6. Non-retriable HTTP 302 redirect -> fails fast with code 43, retriable=false.
                cluster.set_dp_behavior(DataPlaneBehavior::Reject {
                    status: 302,
                    reason: "Found".to_string(),
                    error_code_raw: Some(b"redirect_blocked".to_vec()),
                });
                cluster.reset_counts();
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32,
                    "msg: {msg}"
                );
                assert!(msg.contains("status=302"), "missing status=302: {msg}");
                assert!(
                    msg.contains("retriable=false"),
                    "missing retriable=false: {msg}"
                );
                assert!(
                    msg.contains("error_code=redirect_blocked"),
                    "missing error_code=redirect_blocked: {msg}"
                );
                assert_eq!(cluster.dp_dials(), 1, "3xx redirect must not retry");

                // 6b. Wire oversized qwp_origin (> 2,048 B) fails closed before any QuestDB dial.
                cluster.set_dp_behavior(DataPlaneBehavior::Accept);
                cluster.set_coord_default(CoordReply::OversizedBinding);
                cluster.reset_counts();
                err = ptr::null_mut();
                assert!(line_sender_from_conf(utf8_raw(conf.as_bytes()), &mut err).is_null());
                let (code, msg) = take_err_code_and_msg(err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_protocol_error as u32,
                    "msg: {msg}"
                );
                assert_eq!(
                    cluster.dp_dials(),
                    0,
                    "oversized wire binding must open 0 data-plane sockets"
                );

                // 6c. Pre-dial ManagedHandshakeRefused (no HTTP status) is unreachable over the
                // wire via line_sender_from_conf (decode_primary_projection caps canonical JSON at
                // 4,096 B and MAX_RESPONSE_HEADER_BYTES is compile-time 32,768), so directly pin
                // the ErrorCode::ManagedHandshakeRefused -> 43 FFI enum bridge.
                let pre_dial_err =
                    Box::into_raw(Box::new(line_sender_error::from_error(Error::new(
                        ErrorCode::ManagedHandshakeRefused,
                        "Managed QWP handshake refused before dial",
                    ))));
                assert!(!questdb_error_is_raft_history_fork(pre_dial_err));
                let (code, msg) = take_err_code_and_msg(pre_dial_err);
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_managed_handshake_refused as u32
                );
                assert!(!msg.is_empty());

                // 7. Valid managed 101 via line_sender_opts_from_conf + line_sender_opts_token +
                // line_sender_build: connects cleanly, keeps token off coordinator :9093, and
                // rejects LocalDurable waits with InvalidApiCall.
                cluster.set_coord_default(CoordReply::Active);
                cluster.set_dp_behavior(DataPlaneBehavior::Accept);
                cluster.reset_counts();
                err = ptr::null_mut();
                let opts = line_sender_opts_from_conf(utf8_raw(conf.as_bytes()), &mut err);
                assert!(!opts.is_null());
                assert!(err.is_null());
                assert!(line_sender_opts_token(
                    opts,
                    utf8_raw(b"MANAGED_WRITE_BEARER_TOKEN"),
                    &mut err,
                ));
                assert!(err.is_null());
                let sender = line_sender_build(opts, &mut err);
                line_sender_opts_free(opts);
                assert!(!sender.is_null(), "managed line_sender_build must succeed");
                assert!(err.is_null());
                assert!(!cluster.coord_saw_forbidden_header());
                assert!(!cluster.dp_saw_forbidden_header());
                assert_eq!(
                    cluster.last_dp_auth().as_deref(),
                    Some("Bearer MANAGED_WRITE_BEARER_TOKEN")
                );

                // LocalDurable wait is rejected in discovery mode with InvalidApiCall.
                assert!(!line_sender_qwpws_wait(
                    sender,
                    qwpws_ack_level_local_durable,
                    1_000,
                    &mut err,
                ));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );
                line_sender_close(sender);
            }
        }

        #[test]
        fn tls_verify_enforces_feature_gate_and_discovery_policy() {
            unsafe {
                let disc_conf = utf8_raw(b"wss::discovery=coord1.internal:9093;");
                let mut err = ptr::null_mut();
                let opts = line_sender_opts_from_conf(disc_conf, &mut err);
                assert!(!opts.is_null());
                assert!(err.is_null());

                assert!(!line_sender_opts_tls_verify(opts, false, &mut err));
                let (code, _) = take_err_code_and_msg(err);
                #[cfg(feature = "insecure-skip-verify")]
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                #[cfg(not(feature = "insecure-skip-verify"))]
                assert_eq!(
                    code,
                    line_sender_error_code::line_sender_error_invalid_api_call as u32
                );

                err = ptr::null_mut();
                assert!(line_sender_opts_tls_verify(opts, true, &mut err));
                assert!(err.is_null());

                line_sender_opts_free(opts);
            }
        }

        #[test]
        fn request_timeout_widened_to_ws_and_wss_and_rejects_zero_or_tcp() {
            unsafe {
                for conf in [
                    b"ws::addr=localhost:9000;" as &[u8],
                    b"wss::addr=localhost:9000;",
                    b"wss::discovery=coord1.internal:9093;",
                ] {
                    let mut err = ptr::null_mut();
                    let opts = line_sender_opts_from_conf(utf8_raw(conf), &mut err);
                    assert!(!opts.is_null());
                    assert!(err.is_null());

                    assert!(line_sender_opts_request_timeout(opts, 45_000, &mut err));
                    assert!(err.is_null());

                    assert!(!line_sender_opts_request_timeout(opts, 0, &mut err));
                    assert_eq!(
                        take_err_code_and_msg(err).0,
                        line_sender_error_code::line_sender_error_config_error as u32
                    );

                    line_sender_opts_free(opts);
                }

                // TCP still rejects request_timeout with ConfigError
                let mut err = ptr::null_mut();
                let tcp_opts =
                    line_sender_opts_from_conf(utf8_raw(b"tcp::addr=localhost:9009;"), &mut err);
                assert!(!tcp_opts.is_null());
                assert!(err.is_null());
                assert!(!line_sender_opts_request_timeout(tcp_opts, 5_000, &mut err));
                assert_eq!(
                    take_err_code_and_msg(err).0,
                    line_sender_error_code::line_sender_error_config_error as u32
                );
                line_sender_opts_free(tcp_opts);
            }
        }

        #[test]
        fn discovery_from_env_smoke_connects_and_enforces_guards() {
            const CHILD_MODE_ENV: &str = "QUESTDB_TEST_DISCOVERY_FROM_ENV_CHILD_MODE";
            const TEST_NAME: &str = "tests::discovery_ffi_guards::discovery_from_env_smoke_connects_and_enforces_guards";

            if let Ok(mode) = std::env::var(CHILD_MODE_ENV) {
                unsafe {
                    match mode.as_str() {
                        "opts_from_env" => {
                            let mut err = ptr::null_mut();
                            let opts = line_sender_opts_from_env(&mut err);
                            if !err.is_null() {
                                let (code, msg) = take_err_code_and_msg(err);
                                panic!("line_sender_opts_from_env failed (code={code}): {msg}");
                            }
                            assert!(!opts.is_null(), "line_sender_opts_from_env returned NULL");
                            let sender = line_sender_build(opts, &mut err);
                            line_sender_opts_free(opts);
                            if !err.is_null() {
                                let (code, msg) = take_err_code_and_msg(err);
                                panic!(
                                    "line_sender_build(opts_from_env) failed (code={code}): {msg}"
                                );
                            }
                            assert!(
                                !sender.is_null(),
                                "line_sender_build(opts_from_env) returned NULL"
                            );
                            line_sender_close(sender);
                        }
                        "sender_from_env" => {
                            let mut err = ptr::null_mut();
                            let sender = line_sender_from_env(&mut err);
                            if !err.is_null() {
                                let (code, msg) = take_err_code_and_msg(err);
                                panic!("line_sender_from_env failed (code={code}): {msg}");
                            }
                            assert!(!sender.is_null(), "line_sender_from_env returned NULL");
                            line_sender_close(sender);
                        }
                        "invalid_conf" => {
                            let mut err = ptr::null_mut();
                            assert!(line_sender_from_env(&mut err).is_null());
                            let (code, msg) = take_err_code_and_msg(err);
                            assert_eq!(
                                code,
                                line_sender_error_code::line_sender_error_config_error as u32
                            );
                            assert!(!msg.contains("ENV_SECRET_999"), "leaked secret: {msg}");
                        }
                        other => panic!("unexpected child mode: {other}"),
                    }
                }
                return;
            }

            use super::managed_failover_test_support::{
                CoordReply, DataPlaneBehavior, MockManagedCluster,
            };

            let run_child = |mode: &str, conf: &str| {
                // Do not mutate process-global environment while other tests run.
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST_NAME, "--test-threads=1"])
                    .env(CHILD_MODE_ENV, mode)
                    .env("QDB_CLIENT_CONF", conf)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    output.status.success(),
                    "child mode `{mode}` failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    output.status
                );
                assert!(
                    stdout.contains("1 passed"),
                    "child mode `{mode}` did not run test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
                );
            };

            let cluster = MockManagedCluster::start();
            cluster.set_coord_default(CoordReply::Active);
            cluster.set_dp_behavior(DataPlaneBehavior::Accept);

            let conf = format!(
                "wss::discovery=localhost:{};tls_roots={};token=ENV_DISC_TOK_77;connect_timeout=5000;",
                cluster.coord_port(),
                cluster.ca_path().display()
            );

            // 1. line_sender_opts_from_env + line_sender_build activates managed discovery
            // write mode and keeps the bearer token off the coordinator.
            cluster.reset_counts();
            run_child("opts_from_env", &conf);
            assert!(cluster.dp_dials() >= 1);
            assert!(!cluster.coord_saw_forbidden_header());
            assert!(!cluster.dp_saw_forbidden_header());
            assert_eq!(
                cluster.last_dp_auth().as_deref(),
                Some("Bearer ENV_DISC_TOK_77")
            );

            // 2. line_sender_from_env directly connects in discovery write mode.
            cluster.reset_counts();
            run_child("sender_from_env", &conf);
            assert!(cluster.dp_dials() >= 1);
            assert!(!cluster.coord_saw_forbidden_header());
            assert!(!cluster.dp_saw_forbidden_header());
            assert_eq!(
                cluster.last_dp_auth().as_deref(),
                Some("Bearer ENV_DISC_TOK_77")
            );

            // 3. Invalid discovery config in QDB_CLIENT_CONF fails with ConfigError and zero
            // secret echo.
            run_child(
                "invalid_conf",
                "ws::discovery=127.0.0.1:1;token=ENV_SECRET_999;",
            );
        }
    }

    pub(crate) mod managed_failover_test_support {
        use super::{compute_accept, parse_header, read_request_until_blank};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};
        use std::collections::VecDeque;
        use std::io::{Read, Write};
        use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::Duration;

        const AUTH_ID: &str = "11111111-1111-4111-8111-111111111111";
        const DB_ID: &str = "22222222-2222-4222-8222-222222222222";
        const NODE_ID: &str = "33333333-3333-4333-8333-333333333333";
        const STORAGE_NS: &str =
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const INTENT_DIGEST: &str =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        pub(crate) struct AcceptCounterProbe {
            addr: SocketAddr,
            stop: Arc<AtomicBool>,
            accepted: Arc<AtomicUsize>,
            handle: Option<thread::JoinHandle<()>>,
        }

        impl AcceptCounterProbe {
            pub(crate) fn bind() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe");
                let addr = listener.local_addr().expect("probe addr");
                let stop = Arc::new(AtomicBool::new(false));
                let accepted = Arc::new(AtomicUsize::new(0));
                let stop_t = Arc::clone(&stop);
                let accepted_t = Arc::clone(&accepted);
                let handle = thread::spawn(move || {
                    while let Ok((stream, _)) = listener.accept() {
                        if stop_t.load(Ordering::Acquire) {
                            break;
                        }
                        accepted_t.fetch_add(1, Ordering::AcqRel);
                        drop(stream);
                    }
                });
                Self {
                    addr,
                    stop,
                    accepted,
                    handle: Some(handle),
                }
            }

            pub(crate) fn port(&self) -> u16 {
                self.addr.port()
            }

            pub(crate) fn accepted(&self) -> usize {
                self.accepted.load(Ordering::Acquire)
            }
        }

        impl Drop for AcceptCounterProbe {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Release);
                let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
        }

        #[derive(Clone, Debug)]
        pub(crate) enum CoordReply {
            Active,
            NoActive,
            BindingRefused,
            OversizedBinding,
        }

        #[derive(Clone, Debug)]
        pub(crate) enum DataPlaneBehavior {
            Accept,
            Reject {
                status: u16,
                reason: String,
                error_code_raw: Option<Vec<u8>>,
            },
            MismatchEpoch101,
        }

        struct ClusterState {
            generation: u64,
            dp_port: u16,
            next_index: u64,
            coord_default: CoordReply,
            coord_script: VecDeque<CoordReply>,
            dp_behavior: DataPlaneBehavior,
            dp_script: VecDeque<DataPlaneBehavior>,
            last_dp_auth: Option<String>,
        }

        pub(crate) struct MockManagedCluster {
            coord_addr: SocketAddr,
            coord_v6_addr: Option<SocketAddr>,
            dp_addr: SocketAddr,
            ca_path: PathBuf,
            stop: Arc<AtomicBool>,
            state: Arc<Mutex<ClusterState>>,
            coord_lookups: Arc<AtomicUsize>,
            dp_dials: Arc<AtomicUsize>,
            coord_forbidden: Arc<AtomicBool>,
            dp_forbidden: Arc<AtomicBool>,
            coord_handle: Option<thread::JoinHandle<()>>,
            coord_v6_handle: Option<thread::JoinHandle<()>>,
            dp_handle: Option<thread::JoinHandle<()>>,
        }

        pub(crate) fn bind_dual_loopback() -> (TcpListener, Option<TcpListener>) {
            for _ in 0..32 {
                let v4 = TcpListener::bind("127.0.0.1:0").expect("bind coord v4");
                let port = v4.local_addr().expect("coord v4 addr").port();
                match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
                    Ok(v6) => return (v4, Some(v6)),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return (v4, None),
                }
            }
            (
                TcpListener::bind("127.0.0.1:0").expect("bind coord v4 fallback"),
                None,
            )
        }

        pub(crate) fn graceful_close_tls(conn: &mut rustls::ServerConnection, tcp: &mut TcpStream) {
            conn.send_close_notify();
            while conn.wants_write() {
                if conn.write_tls(tcp).is_err() {
                    break;
                }
            }
            let _ = tcp.flush();
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            let deadline = std::time::Instant::now() + Duration::from_millis(200);
            let mut drain = [0u8; 256];
            while let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) {
                if rem.is_zero() {
                    break;
                }
                let _ = tcp.set_read_timeout(Some(rem));
                match tcp.read(&mut drain) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        impl MockManagedCluster {
            pub(crate) fn start() -> Self {
                let mut cert_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
                cert_dir.pop();
                cert_dir.push("tls_certs");
                let cert_bytes =
                    std::fs::read(cert_dir.join("server.crt")).expect("read server.crt");
                let key_bytes =
                    std::fs::read(cert_dir.join("server.key")).expect("read server.key");
                let ca_path = cert_dir.join("server_rootCA.pem");

                let certs: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(&cert_bytes)
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .expect("parse server.crt");
                let key = PrivateKeyDer::from_pem_slice(&key_bytes).expect("parse server.key");
                let tls_cfg = Arc::new(
                    rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .expect("TLS 1.3")
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .expect("server cert/key"),
                );

                // Bind both 127.0.0.1 and [::1] on the same coordinator port so dual-stack
                // `localhost` resolution connects immediately on Windows and POSIX.
                let (coord_listener, coord_v6_listener) = bind_dual_loopback();
                let coord_addr = coord_listener.local_addr().expect("coord addr");
                let coord_v6_addr = coord_v6_listener.as_ref().and_then(|l| l.local_addr().ok());
                let dp_listener = TcpListener::bind("127.0.0.1:0").expect("bind dp");
                let dp_addr = dp_listener.local_addr().expect("dp addr");

                let stop = Arc::new(AtomicBool::new(false));
                let state = Arc::new(Mutex::new(ClusterState {
                    generation: 0,
                    dp_port: dp_addr.port(),
                    next_index: 1,
                    coord_default: CoordReply::Active,
                    coord_script: VecDeque::new(),
                    dp_behavior: DataPlaneBehavior::Accept,
                    dp_script: VecDeque::new(),
                    last_dp_auth: None,
                }));
                let coord_lookups = Arc::new(AtomicUsize::new(0));
                let dp_dials = Arc::new(AtomicUsize::new(0));
                let coord_forbidden = Arc::new(AtomicBool::new(false));
                let dp_forbidden = Arc::new(AtomicBool::new(false));

                let spawn_coord_accept = |listener: TcpListener| {
                    let stop = Arc::clone(&stop);
                    let tls_cfg = Arc::clone(&tls_cfg);
                    let state = Arc::clone(&state);
                    let lookups = Arc::clone(&coord_lookups);
                    let forbidden = Arc::clone(&coord_forbidden);
                    thread::spawn(move || {
                        let mut workers = Vec::new();
                        while let Ok((tcp, _)) = listener.accept() {
                            if stop.load(Ordering::Acquire) {
                                break;
                            }
                            let conn_gen =
                                state.lock().unwrap_or_else(|e| e.into_inner()).generation;
                            let stop_w = Arc::clone(&stop);
                            let tls_cfg_w = Arc::clone(&tls_cfg);
                            let state_w = Arc::clone(&state);
                            let lookups_w = Arc::clone(&lookups);
                            let forbidden_w = Arc::clone(&forbidden);
                            workers.push(thread::spawn(move || {
                                handle_coord_conn(
                                    tcp,
                                    tls_cfg_w,
                                    stop_w,
                                    state_w,
                                    lookups_w,
                                    forbidden_w,
                                    conn_gen,
                                );
                            }));
                        }
                        for w in workers {
                            let _ = w.join();
                        }
                    })
                };
                let coord_handle = spawn_coord_accept(coord_listener);
                let coord_v6_handle = coord_v6_listener.map(spawn_coord_accept);

                let dp_handle = {
                    let stop = Arc::clone(&stop);
                    let tls_cfg = Arc::clone(&tls_cfg);
                    let state = Arc::clone(&state);
                    let dials = Arc::clone(&dp_dials);
                    let forbidden = Arc::clone(&dp_forbidden);
                    thread::spawn(move || {
                        let mut workers = Vec::new();
                        while let Ok((tcp, _)) = dp_listener.accept() {
                            if stop.load(Ordering::Acquire) {
                                break;
                            }
                            let conn_gen = {
                                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                                dials.fetch_add(1, Ordering::AcqRel);
                                st.generation
                            };
                            let stop_w = Arc::clone(&stop);
                            let tls_cfg_w = Arc::clone(&tls_cfg);
                            let state_w = Arc::clone(&state);
                            let forbidden_w = Arc::clone(&forbidden);
                            workers.push(thread::spawn(move || {
                                handle_dp_conn(
                                    tcp,
                                    tls_cfg_w,
                                    stop_w,
                                    state_w,
                                    forbidden_w,
                                    conn_gen,
                                );
                            }));
                        }
                        for w in workers {
                            let _ = w.join();
                        }
                    })
                };

                Self {
                    coord_addr,
                    coord_v6_addr,
                    dp_addr,
                    ca_path,
                    stop,
                    state,
                    coord_lookups,
                    dp_dials,
                    coord_forbidden,
                    dp_forbidden,
                    coord_handle: Some(coord_handle),
                    coord_v6_handle,
                    dp_handle: Some(dp_handle),
                }
            }

            pub(crate) fn coord_port(&self) -> u16 {
                self.coord_addr.port()
            }

            pub(crate) fn ca_path(&self) -> &PathBuf {
                &self.ca_path
            }

            pub(crate) fn set_coord_default(&self, reply: CoordReply) {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.coord_default = reply;
            }

            pub(crate) fn set_coord_script(&self, replies: impl IntoIterator<Item = CoordReply>) {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.coord_script = replies.into_iter().collect();
            }

            pub(crate) fn set_dp_behavior(&self, behavior: DataPlaneBehavior) {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.dp_behavior = behavior;
            }

            pub(crate) fn set_dp_script(
                &self,
                behaviors: impl IntoIterator<Item = DataPlaneBehavior>,
            ) {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.dp_script = behaviors.into_iter().collect();
            }

            pub(crate) fn reset_counts(&self) {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.generation = st.generation.wrapping_add(1);
                self.coord_lookups.store(0, Ordering::Release);
                self.dp_dials.store(0, Ordering::Release);
                self.coord_forbidden.store(false, Ordering::Release);
                self.dp_forbidden.store(false, Ordering::Release);
                st.last_dp_auth = None;
                st.coord_script.clear();
                st.dp_script.clear();
            }

            pub(crate) fn coord_lookups(&self) -> usize {
                self.coord_lookups.load(Ordering::Acquire)
            }

            pub(crate) fn dp_dials(&self) -> usize {
                self.dp_dials.load(Ordering::Acquire)
            }

            pub(crate) fn coord_saw_forbidden_header(&self) -> bool {
                self.coord_forbidden.load(Ordering::Acquire)
            }

            pub(crate) fn dp_saw_forbidden_header(&self) -> bool {
                self.dp_forbidden.load(Ordering::Acquire)
            }

            pub(crate) fn last_dp_auth(&self) -> Option<String> {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .last_dp_auth
                    .clone()
            }
        }

        impl Drop for MockManagedCluster {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Release);
                let _ = TcpStream::connect_timeout(&self.coord_addr, Duration::from_millis(200));
                if let Some(v6_addr) = self.coord_v6_addr {
                    let _ = TcpStream::connect_timeout(&v6_addr, Duration::from_millis(200));
                }
                let _ = TcpStream::connect_timeout(&self.dp_addr, Duration::from_millis(200));
                if let Some(h) = self.coord_handle.take() {
                    let _ = h.join();
                }
                if let Some(h) = self.coord_v6_handle.take() {
                    let _ = h.join();
                }
                if let Some(h) = self.dp_handle.take() {
                    let _ = h.join();
                }
            }
        }

        fn binding_json(dp_port: u16, epoch: u64, extra_path: &str) -> String {
            format!(
                r#"{{"active_intent":{{"intent_digest":"{INTENT_DIGEST}","operation_id":"op-1"}},"database_id":"{DB_ID}","endpoint_revision":"1","epoch":"{epoch}","grant":{{"operation_id":"op-1","order":"1","owner":{{"generation":"1","node_id":"{NODE_ID}"}}}},"qwp_origin":"wss://127.0.0.1:{dp_port}/{extra_path}","scope":{{"authority_id":"{AUTH_ID}","cluster":"prod","storage_namespace":"{STORAGE_NS}"}},"tls_identity":"localhost"}}"#
            )
        }

        fn projection_json(dp_port: u16, reply: &CoordReply) -> (Option<&'static str>, String) {
            match reply {
                CoordReply::Active => {
                    let binding = binding_json(dp_port, 1, "");
                    (
                        Some(DB_ID),
                        format!(
                            r#"{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{{"endpoint_revision":"1","generation":"1","node_id":"{NODE_ID}","qwp_origin":"wss://127.0.0.1:{dp_port}/","read_ready":true,"role":"primary","tls_identity":"localhost","zone":null}}]}}"#
                        ),
                    )
                }
                CoordReply::OversizedBinding => {
                    let huge = "a".repeat(4_200);
                    let binding = binding_json(dp_port, 1, &huge);
                    (
                        Some(DB_ID),
                        format!(
                            r#"{{"primary":{{"binding":{binding},"outcome":"active"}},"servers":[{{"endpoint_revision":"1","generation":"1","node_id":"{NODE_ID}","qwp_origin":"wss://127.0.0.1:{dp_port}/{huge}","read_ready":true,"role":"primary","tls_identity":"localhost","zone":null}}]}}"#
                        ),
                    )
                }
                CoordReply::NoActive => (
                    Some(DB_ID),
                    r#"{"primary":{"outcome":"no_active","reason":"boot_pending"},"servers":[]}"#
                        .to_string(),
                ),
                CoordReply::BindingRefused => (
                    Some(DB_ID),
                    r#"{"primary":{"outcome":"binding_refused","reason":"catchup_refused"},"servers":[]}"#
                        .to_string(),
                ),
            }
        }

        fn cursor_json(db_id: Option<&str>, index: u64) -> String {
            let db = match db_id {
                Some(id) => format!(r#""{id}""#),
                None => "null".to_string(),
            };
            format!(
                r#"{{"authority_id":"{AUTH_ID}","database_id":{db},"index":"{index}","leader_id":"1","term":"1"}}"#
            )
        }

        fn extract_json_str(payload: &str, key: &str) -> Option<String> {
            let needle = format!(r#""{key}":"#);
            let start = payload.find(&needle)? + needle.len();
            let rest = payload[start..].trim_start();
            let rest = rest.strip_prefix('"')?;
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        }

        fn encode_server_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(payload.len() + 10);
            out.push(0x80 | (opcode & 0x0F));
            let len = payload.len();
            if len < 126 {
                out.push(len as u8);
            } else if len <= u16::MAX as usize {
                out.push(126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
            out.extend_from_slice(payload);
            out
        }

        fn read_exact_until_stop<R: Read>(
            r: &mut R,
            mut dst: &mut [u8],
            stop: &AtomicBool,
        ) -> std::io::Result<()> {
            while !dst.is_empty() {
                match r.read(dst) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof mid-frame",
                        ));
                    }
                    Ok(n) => dst = &mut dst[n..],
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        if stop.load(Ordering::Acquire) {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "stopped",
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        fn read_client_ws_frame<R: Read>(
            r: &mut R,
            stop: &AtomicBool,
        ) -> std::io::Result<Option<(u8, Vec<u8>)>> {
            let mut hdr = [0u8; 2];
            loop {
                match r.read(&mut hdr[..1]) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof",
                        ));
                    }
                    Ok(_) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            read_exact_until_stop(r, &mut hdr[1..], stop)?;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7F) as u64;
            if len == 126 {
                let mut ext = [0u8; 2];
                read_exact_until_stop(r, &mut ext, stop)?;
                len = u16::from_be_bytes(ext) as u64;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                read_exact_until_stop(r, &mut ext, stop)?;
                len = u64::from_be_bytes(ext);
            }
            let mask = if masked {
                let mut m = [0u8; 4];
                read_exact_until_stop(r, &mut m, stop)?;
                Some(m)
            } else {
                None
            };
            let mut buf = vec![0u8; len as usize];
            if !buf.is_empty() {
                read_exact_until_stop(r, &mut buf, stop)?;
            }
            if let Some(m) = mask {
                for (i, b) in buf.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
            Ok(Some((opcode, buf)))
        }

        fn base64url_encode_unpadded(input: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
            let mut i = 0;
            while i + 3 <= input.len() {
                let n = ((input[i] as u32) << 16)
                    | ((input[i + 1] as u32) << 8)
                    | (input[i + 2] as u32);
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
                out.push(TABLE[(n & 63) as usize] as char);
                i += 3;
            }
            let rem = input.len() - i;
            if rem == 1 {
                let n = (input[i] as u32) << 16;
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
            } else if rem == 2 {
                let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            out
        }

        fn handle_coord_conn(
            mut tcp: TcpStream,
            tls_cfg: Arc<rustls::ServerConfig>,
            stop: Arc<AtomicBool>,
            state: Arc<Mutex<ClusterState>>,
            lookups: Arc<AtomicUsize>,
            forbidden: Arc<AtomicBool>,
            conn_gen: u64,
        ) {
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
            let Ok(mut conn) = rustls::ServerConnection::new(tls_cfg) else {
                return;
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    return;
                }
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let Ok(req_bytes) = read_request_until_blank(&mut tls) else {
                return;
            };
            let req = String::from_utf8_lossy(&req_bytes);
            let mut saw_forbidden = false;
            for line in req.lines().skip(1) {
                if let Some((name, _)) = line.split_once(':') {
                    let lower = name.trim().to_ascii_lowercase();
                    if lower == "authorization" || lower.starts_with("x-qwp-") {
                        saw_forbidden = true;
                    }
                }
            }
            {
                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                if st.generation != conn_gen {
                    return;
                }
                if saw_forbidden {
                    forbidden.store(true, Ordering::Release);
                }
            }
            let Some(ws_key) = parse_header(&req, "Sec-WebSocket-Key") else {
                return;
            };
            let accept = compute_accept(&ws_key);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 X-QuestDB-Authority: {AUTH_ID}\r\n\
                 \r\n"
            );
            if tls.write_all(response.as_bytes()).is_err() || tls.flush().is_err() {
                return;
            }
            while conn.wants_write() {
                if conn.write_tls(&mut tcp).is_err() {
                    return;
                }
            }
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(100)));
            while !stop.load(Ordering::Acquire) {
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                match read_client_ws_frame(&mut tls, &stop) {
                    Ok(Some((0x01, payload))) => {
                        let text = String::from_utf8_lossy(&payload);
                        let req_id =
                            extract_json_str(&text, "request_id").unwrap_or_else(|| "1".into());
                        let is_watch = text.contains("\"resume_after\":");
                        if !is_watch {
                            let Some((dp_port, index, reply)) = ({
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                if st.generation != conn_gen {
                                    None
                                } else {
                                    lookups.fetch_add(1, Ordering::AcqRel);
                                    let r = st
                                        .coord_script
                                        .pop_front()
                                        .unwrap_or_else(|| st.coord_default.clone());
                                    let idx = st.next_index;
                                    st.next_index = st.next_index.saturating_add(1);
                                    Some((st.dp_port, idx, r))
                                }
                            }) else {
                                break;
                            };
                            let (db_id, proj) = projection_json(dp_port, &reply);
                            let cur = cursor_json(db_id, index);
                            let body = format!(
                                r#"{{"cursor":{cur},"format":"mc/1","outcome":"ok","projection":{proj},"reason":"none","request_id":"{req_id}"}}"#
                            );
                            let frame = encode_server_ws_frame(0x01, body.as_bytes());
                            let _ = tls.write_all(&frame);
                            let _ = tls.flush();
                            graceful_close_tls(&mut conn, &mut tcp);
                            break;
                        } else {
                            let Some((dp_port, index, reply)) = ({
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                if st.generation != conn_gen {
                                    None
                                } else {
                                    let idx = st.next_index;
                                    st.next_index = st.next_index.saturating_add(1);
                                    Some((st.dp_port, idx, st.coord_default.clone()))
                                }
                            }) else {
                                break;
                            };
                            let (db_id, proj) = projection_json(dp_port, &reply);
                            let cur = cursor_json(db_id, index);
                            let body = format!(
                                r#"{{"cursor":{cur},"format":"mc/1","kind":"snapshot","projection":{proj},"request_id":"{req_id}"}}"#
                            );
                            let frame = encode_server_ws_frame(0x01, body.as_bytes());
                            if tls.write_all(&frame).is_err() || tls.flush().is_err() {
                                break;
                            }
                            while conn.wants_write() {
                                if conn.write_tls(&mut tcp).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    Ok(Some((0x09, payload))) => {
                        let pong = encode_server_ws_frame(0x0A, &payload);
                        let _ = tls.write_all(&pong);
                        let _ = tls.flush();
                    }
                    Ok(Some((0x08, _))) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }

        fn handle_dp_conn(
            mut tcp: TcpStream,
            tls_cfg: Arc<rustls::ServerConfig>,
            stop: Arc<AtomicBool>,
            state: Arc<Mutex<ClusterState>>,
            forbidden: Arc<AtomicBool>,
            conn_gen: u64,
        ) {
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
            let Ok(mut conn) = rustls::ServerConnection::new(tls_cfg) else {
                return;
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    return;
                }
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let Ok(req_bytes) = read_request_until_blank(&mut tls) else {
                return;
            };
            let req = String::from_utf8_lossy(&req_bytes);
            let mut saw_forbidden = false;
            for line in req.lines().skip(1) {
                if let Some((name, _)) = line.split_once(':') {
                    let lower = name.trim().to_ascii_lowercase();
                    if lower == "x-questdb-identity" || lower == "x-questdb-authority" {
                        saw_forbidden = true;
                    }
                }
            }
            let auth = parse_header(&req, "Authorization");
            let Some((dp_port, behavior)) = ({
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                if st.generation != conn_gen {
                    None
                } else {
                    if saw_forbidden {
                        forbidden.store(true, Ordering::Release);
                    }
                    st.last_dp_auth = auth;
                    let beh = st
                        .dp_script
                        .pop_front()
                        .unwrap_or_else(|| st.dp_behavior.clone());
                    Some((st.dp_port, beh))
                }
            }) else {
                return;
            };
            let Some(ws_key) = parse_header(&req, "Sec-WebSocket-Key") else {
                return;
            };
            let accept = compute_accept(&ws_key);
            match behavior {
                DataPlaneBehavior::Reject {
                    status,
                    reason,
                    error_code_raw,
                } => {
                    let mut resp = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
                    if let Some(ec) = error_code_raw {
                        resp.extend_from_slice(b"X-QuestDB-Error-Code: ");
                        resp.extend_from_slice(&ec);
                        resp.extend_from_slice(b"\r\n");
                    }
                    resp.extend_from_slice(b"Content-Length: 0\r\n\r\n");
                    let _ = tls.write_all(&resp);
                    let _ = tls.flush();
                    graceful_close_tls(&mut conn, &mut tcp);
                }
                DataPlaneBehavior::MismatchEpoch101 => {
                    let mutated_json = binding_json(dp_port, 2, "");
                    let mutated_b64 = base64url_encode_unpadded(mutated_json.as_bytes());
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         X-QWP-Managed-Format: mc/1\r\n\
                         X-QWP-Durable-Ack: enabled\r\n\
                         X-QWP-Managed-Binding: {mutated_b64}\r\n\
                         \r\n"
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                    graceful_close_tls(&mut conn, &mut tcp);
                }
                DataPlaneBehavior::Accept => {
                    let Some(binding) = parse_header(&req, "X-QWP-Managed-Binding") else {
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\
                         X-QWP-Managed-Format: mc/1\r\n\
                         X-QWP-Durable-Ack: enabled\r\n\
                         X-QWP-Managed-Binding: {binding}\r\n\
                         X-QWP-Version: 1\r\n\
                         \r\n"
                    );
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        return;
                    }
                    let _ = tcp.set_read_timeout(Some(Duration::from_millis(100)));
                    while !stop.load(Ordering::Acquire) {
                        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                        match read_client_ws_frame(&mut tls, &stop) {
                            Ok(Some((0x09, payload))) => {
                                let pong = encode_server_ws_frame(0x0A, &payload);
                                let _ = tls.write_all(&pong);
                                let _ = tls.flush();
                            }
                            Ok(Some((0x08, _))) => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
}
