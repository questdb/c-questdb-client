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
use std::convert::Infallible;
use std::fmt::{Display, Formatter};

macro_rules! fmt {
    ($code:ident, $($arg:tt)*) => {
        crate::error::Error::new(
            crate::error::ErrorCode::$code,
            format!($($arg)*))
    }
}

/// Category of error.
///
/// This is the single, unified error category for the whole client: it spans
/// both ingestion (writing into QuestDB) and queries (reading out). Not every
/// variant can arise from every operation — the ingest path never emits the
/// reader-only wire/cursor categories, and a query never emits the
/// sender-only encode categories — but a caller handling errors from a
/// `QuestDb` pool, which spans both directions, sees one category enum.
///
/// Accessible via Error's [`code`](Error::code) method.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The host, port, or interface was incorrect.
    CouldNotResolveAddr,

    /// Called methods in the wrong order, such as writing a symbol after a
    /// non-symbol column on an ILP buffer or calling `at` before any column.
    InvalidApiCall,

    /// A network error connecting or flushing data out. **Transient** — obtain a
    /// fresh connection (or let the pool rotate) and retry.
    ///
    /// The terminal, resend-required failure of the QWP/WebSocket
    /// store-and-forward persisted symbol dictionary is a *distinct* code,
    /// [`StoreResendRequired`](Self::StoreResendRequired), so a caller can tell it
    /// apart from a retryable socket drop **by code**, without matching on the
    /// error message text.
    SocketError,

    /// The TCP connect (dial) to the server exceeded the configured
    /// `connect_timeout`. Distinct from [`SocketError`](Self::SocketError)
    /// so a caller can tell a timed-out dial apart from a refused / reset
    /// connection. Currently produced only by the QWP/WebSocket transport.
    ConnectTimeout,

    /// The string or symbol field is not encoded in valid UTF-8.
    ///
    /// *This error is reserved for the
    /// [C and C++ API](https://github.com/questdb/c-questdb-client/).*
    InvalidUtf8,

    /// The table name or column name contains bad characters.
    InvalidName,

    /// The supplied timestamp is invalid.
    InvalidTimestamp,

    /// Error during the authentication process.
    AuthError,

    /// Error during TLS handshake.
    TlsError,

    /// The server does not support ILP-over-HTTP.
    HttpNotSupported,

    /// Error sent back from the server during flush.
    ServerFlushError,

    /// Bad configuration.
    ConfigError,

    /// There was an error serializing an array.
    ArrayError,

    /// Validate protocol version error.
    ProtocolVersionError,

    /// The supplied decimal is invalid.
    InvalidDecimal,

    /// QWP/WebSocket server rejection or terminal protocol violation.
    ServerRejection,

    /// An Arrow column cannot be written to QuestDB because its type is not
    /// supported for ingestion. Only emitted on the `arrow` feature.
    ArrowUnsupportedColumnKind,

    /// Arrow data is invalid or conflicts with its metadata or overrides. For
    /// example, a UUID claim requires 16-byte values and a LONG256 claim
    /// requires 32-byte values. Only emitted on the `arrow` feature.
    ArrowIngest,

    /// A reconnectable failure on the column-major sender's flush/sync path
    /// (transport error, EOF, or a closed connection). The operation has not
    /// committed; the caller should obtain a fresh connection from the pool
    /// (which rotates to a live endpoint) and re-drive from its source. Distinct
    /// from terminal failures (auth / protocol / schema / server rejection),
    /// which must not be retried.
    FailoverRetry,

    /// Every reachable endpoint completed its handshake but none advertised
    /// a role matching the configured `target=` filter (e.g. `target=primary`
    /// against an all-replica address list, or a 421 + `X-QuestDB-Role:
    /// REPLICA` upgrade reject). Distinct from `SocketError` ("all endpoints
    /// unreachable") so callers can tell "no primary elected yet" from
    /// "everything is down".
    RoleMismatch,

    // --- Query / reader (egress) categories -----------------------------
    // The categories below are emitted by the query path. They never arise
    // from ingestion, but live in the same enum so a `QuestDb` handle (which
    // spans both directions) speaks a single error vocabulary.
    /// HTTP-upgrade or WebSocket handshake failure.
    HandshakeError,

    /// Server returned an unsupported QWP version, encoding, or capability.
    ///
    /// Also raised client-side, before anything is written, when a query
    /// carries a per-query timeout and the server does not advertise
    /// `CAP_QUERY_TIMEOUT` — see
    /// [`ReaderQuery::timeout`](crate::egress::ReaderQuery::timeout). The
    /// connection is untouched by that refusal.
    UnsupportedServer,

    /// Wire-format violation: bad magic, truncated frame, unknown discriminant,
    /// invalid varint, symbol-dict reference miss, etc.
    ProtocolError,

    /// Bind parameter index, count, or value rejected client-side
    /// (before the QUERY_REQUEST hits the wire). On the query path this
    /// covers timestamp / decimal / geohash range failures alongside
    /// everything else caught at bind time.
    InvalidBind,

    /// Server-reported QWP `SCHEMA_MISMATCH` (status `0x03`).
    ServerSchemaMismatch,

    /// Server-reported QWP `PARSE_ERROR` (status `0x05`).
    ServerParseError,

    /// Server-reported QWP `INTERNAL_ERROR` (status `0x06`).
    ServerInternalError,

    /// Server-reported QWP `SECURITY_ERROR` (status `0x08`).
    ServerSecurityError,

    /// Client-side limit hit (e.g. an array row exceeds the configured
    /// per-row element cap).
    LimitExceeded,

    /// Server-reported QWP `LIMIT_EXCEEDED` (status `0x0B`).
    ServerLimitExceeded,

    /// Query was cancelled (locally or via server `CANCELLED` status `0x0A`).
    Cancelled,

    /// The query ran past the timeout it carried: server-reported QWP
    /// `QUERY_TIMEOUT` (status `0x0E`), produced only for a request that
    /// supplied `timeout_ms`. Per-query, so the connection stays usable and
    /// a pooled client runs its next query on it.
    ///
    /// A timeout requested against a server that does not advertise
    /// `CAP_QUERY_TIMEOUT` is refused with [`Self::UnsupportedServer`]
    /// instead, so a caller that retries a timeout with a larger budget
    /// does not loop against a server that ignores every budget — see
    /// [`ReaderQuery::timeout`](crate::egress::ReaderQuery::timeout).
    ///
    /// **Do not retry a write on this error.** A DDL / `INSERT` / `UPDATE`
    /// that timed out waiting for the table writer may still be applied
    /// afterwards, and a statement that completes past its timeout is
    /// reported as `EXEC_DONE` rather than a timeout precisely so a
    /// retrying client cannot apply it twice.
    QueryTimeout,

    /// Mid-query failover was eligible but at least one batch had already
    /// been delivered to the caller, and the cursor's `on_failover_reset`
    /// callback was not installed. Failover would replay the query from the
    /// start on the new endpoint, re-delivering already-consumed rows, so the
    /// cursor terminates with this error instead of silently duplicating.
    /// The caller must install `on_failover_reset` (and discard partial state
    /// on each invocation) or re-run the query from scratch.
    FailoverWouldDuplicate,

    /// Streaming Arrow adapter saw a mid-stream schema change: a later
    /// `RESULT_BATCH` decoded into an Arrow schema that differs from the
    /// snapshot captured at adapter construction. The adapter is poisoned;
    /// the underlying cursor remains usable and the caller may re-wrap it
    /// with a fresh `as_arrow_reader()` call. Only emitted on the `arrow`
    /// feature.
    SchemaDrift,

    /// `Cursor::as_arrow_reader()` was called on a stream that terminated
    /// before any `RESULT_BATCH` was decoded — there is no schema to
    /// snapshot. Recoverable: treat as a "no rows" result, or re-execute.
    /// Only emitted on the `arrow` feature.
    NoSchema,

    /// Arrow C Data Interface export failed (e.g. arrow-rs rejected an
    /// internal invariant on the produced `ArrayData`). Indicates a crate
    /// bug; not user-recoverable. Only emitted on the `arrow` feature.
    ArrowExport,

    /// A QWP/WebSocket frame exceeds the negotiated per-frame cap
    /// (`min(max_buf_size, server X-QWP-Max-Batch-Size)`, further bounded by
    /// the store-and-forward segment payload capacity). Chunk publication
    /// splits oversize inputs into smaller frames automatically, so there this
    /// only surfaces for an irreducible unit (the table schema plus a single
    /// row block). A sender on a connection that advertised
    /// `X-QWP-Max-Batch-Size` also sends a row
    /// [`Buffer`](crate::ingress::Buffer) above the cap in several frames, in
    /// either progress mode, with its queue in memory and with `sf_dir`. A
    /// buffer that fits one frame is never refused for its size. One that does
    /// not fails the flush with this code, and publishes nothing, when the
    /// buffer is larger than `max_buf_size` by
    /// [`Buffer::len`](crate::ingress::Buffer::len), when one of its rows fits
    /// no frame, and when the queue (`sf_max_total_bytes`) can never hold the
    /// frames of the flush together. A sender whose server advertised no cap,
    /// and one that could not write the symbol file of its `sf_dir` slot,
    /// publishes a row buffer as one frame and never splits it, so flushing one
    /// whose encoded frame exceeds the cap fails with this code and publishes
    /// nothing. Distinct from [`InvalidApiCall`](Self::InvalidApiCall) so
    /// callers can recognise it without matching on the error message text.
    BatchTooLarge,

    /// The QWP/WebSocket store-and-forward persisted symbol dictionary is
    /// unrecoverable, so the queued frames that reference it cannot be replayed:
    /// a host/power crash tore the `.symbol-dict` side-file relative to the
    /// queued frames, or it could not be written ahead of them. Retrying the
    /// connection will not help — the affected rows must be **re-ingested from
    /// their source**.
    ///
    /// Terminal, and **distinct from [`SocketError`](Self::SocketError)** (a
    /// transient, retryable socket drop) so a caller can tell "resend from
    /// source" apart from "reconnect and retry" **by code**, without matching on
    /// the error message text. The sender's own reconnect/failover loops treat it
    /// as terminal (they stop) rather than retrying it to their deadline.
    StoreResendRequired,

    /// The QWP/WebSocket connection-scoped symbol dictionary is full: interning
    /// another distinct symbol would push it past its entry-count cap
    /// (2,000,000, matching the server's ingress ceiling) or its cumulative
    /// UTF-8 heap cap (256 MiB). The dictionary accumulates every distinct
    /// symbol referenced across every column, chunk, and row-buffer flush on
    /// one connection, and is only reset by discarding that connection.
    ///
    /// The failing frame is rejected before any byte reaches the wire and the
    /// buffer is rolled back, so *that flush* loses nothing and already-interned
    /// symbols keep flushing — but retrying a *new* symbol on the same sender can
    /// never succeed. A full dictionary therefore **retires the connection on
    /// return**: a pooled sender is dropped rather than recycled (so the next
    /// borrow gets a fresh, empty-dictionary connection, not the same full one),
    /// and the frames flushed *earlier* on it are drained / committed best-effort
    /// on the way out. So the simplest recovery is to return or drop the sender as
    /// usual and continue on a fresh borrow. If those earlier frames must not be
    /// lost, drain or commit them *and check* first, as below.
    ///
    /// - **Pooled row sender** (`QuestDb::borrow_sender`): a full dictionary marks
    ///   the connection for retirement, so a plain drop (which *is* the pool
    ///   return) drains the queue best-effort within `close_flush_timeout` and
    ///   drops the connection instead of recycling it — the next borrow gets a
    ///   fresh one. (Nothing extra to call: an explicit `drop_on_return()` does the
    ///   same and is redundant here.) `wait()` first if the queued frames must not
    ///   be lost. With `sf_dir` configured they persist in the slot, but so does
    ///   the dictionary, and the next borrower re-seeds from that slot's side-file
    ///   at the same size unless the slot drained first — so `wait()` there too, so
    ///   the slot drains and the next borrower starts clean.
    /// - **Pooled direct column sender**
    ///   (`QuestDb::borrow_direct_column_sender`): a full dictionary marks the
    ///   connection **spent** — retired on return, but its transport is healthy and
    ///   still drainable — so a plain drop commits the deferred tail best-effort
    ///   *and* retires the connection. Its `flush` is *deferred* (nothing is
    ///   committed until [`commit`](crate::db::BorrowedDirectColumnSender::commit)
    ///   or `flush_and_wait`), so for a *checked* guarantee call `commit(..)` (or
    ///   `flush_and_wait(..)` on the final chunk) and confirm it succeeded before
    ///   the drop — `commit` still goes through on a spent connection. Do **not**
    ///   reach for `drop_on_return()` on a full dictionary: it hard-latches the
    ///   connection, which makes the drop **skip** the best-effort commit and
    ///   discard the tail. `reborrow_from_pool()` likewise discards the in-flight
    ///   tail (its failover contract), so `commit`/`wait()` before it if that tail
    ///   matters.
    /// - **Standalone** (`Sender`): call
    ///   [`close_drain`](crate::ingress::Sender::close_drain) and check it
    ///   succeeded, then drop and reconnect. Unlike the pooled guards above, a
    ///   plain drop drains **nothing** here — `SyncProtocolHandler`'s `Drop`
    ///   shuts down the ILP-over-TCP socket and has no QWP/WebSocket arm at all,
    ///   so every published-but-unacked frame is discarded with no wait. This is
    ///   the most lossy of the three flavours on a bare drop, not the least.
    ///   `close_drain` is bounded by `close_flush_timeout`.
    /// - **C ABI**: a plain `questdb_db_return_sender` /
    ///   `questdb_db_return_direct_sender` now retires (does not recycle) a
    ///   full-dictionary connection and drains / commits its pending frames
    ///   best-effort — call `qwp_sender_wait` / `qwp_direct_sender_commit` first
    ///   for a checked guarantee. `questdb_db_drop_direct_sender` force-drops and
    ///   **skips** the direct sender's tail commit, so on a full dictionary prefer
    ///   the plain return unless you mean to discard the tail.
    ///
    /// **One exception to "that flush loses nothing", and it matters for
    /// resends.** A chunk too large for a single frame is split into several
    /// frames, published as it goes; store-and-forward is at-least-once, so
    /// earlier frames can already be durably queued when a later frame hits
    /// the cap. Nothing is lost then either, but the operation is no longer
    /// known-not-delivered: it is reported as delivery-unknown, so **check
    /// [`in_doubt`](Error::in_doubt) before resending** — a blind resend of
    /// the whole chunk duplicates the rows the queued prefix already carried.
    ///
    /// Distinct from [`InvalidApiCall`](Self::InvalidApiCall) — a caller
    /// mistake with no recovery — so callers can recognise a full dictionary
    /// **by code** and take that specific action, without matching on the error
    /// message text.
    SymbolDictFull,

    /// A [`Sender::flush`](crate::ingress::Sender::flush) of a row buffer
    /// that goes out in several frames stopped part way: some of its frames
    /// were queued, and a later one could not be. The message names the
    /// cause. From then on no frame of the flush is sent, not even after a
    /// reconnect, and the buffer still holds its rows.
    ///
    /// Check [`in_doubt`](Error::in_doubt) before you flush the buffer again:
    ///
    /// - `false`: no frame of the flush was sent. Nothing of it is committed,
    ///   and flushing the same buffer through a new sender stores no row
    ///   twice.
    /// - `true`: some of its frames may have been sent. The server holds
    ///   their rows and drops them when the sender is closed, so nothing of the flush is
    ///   committed, unless one table had at least as many rows in the flush as
    ///   the server's `qwp.max.uncommitted.rows` (1,000,000 by default). Then the
    ///   server may have committed a part of that table's rows by itself, and
    ///   flushing the buffer again stores that part twice unless the table
    ///   has `DEDUP` keys.
    ///
    /// The server may still answer about the frames that were sent, and may
    /// reject one of them. Such an answer fails no call: a rejection is only
    /// reported as a server error, by
    /// [`poll_qwp_ws_error`](crate::ingress::Sender::poll_qwp_ws_error) and
    /// the
    /// [`qwp_ws_error_handler`](crate::ingress::SenderBuilder::qwp_ws_error_handler),
    /// with the policy of its status, which the sender does not apply
    /// ([`QwpWsSenderError::applied_policy`](crate::ingress::QwpWsSenderError::applied_policy)).
    ///
    /// The sender takes no more flushes, and
    /// [`must_close`](crate::ingress::Sender::must_close) returns `true`. A
    /// later flush fails with this code too, with `in_doubt` `false`, because
    /// nothing of it is sent; or with the sender's terminal error
    /// once the sender has stopped for a reason of its own since, unless its
    /// buffer is refused first for a reason of its own, which keeps its code:
    /// for example [`SymbolDictFull`](Self::SymbolDictFull), for a symbol that
    /// the full dictionary cannot take. A flush of an empty buffer queues nothing and
    /// returns `Ok`.
    ///
    /// The sender still delivers the flushes before the failed one.
    /// [`wait`](crate::ingress::Sender::wait) covers them and succeeds once
    /// they reach the level it asks for, durable levels included.
    /// [`published_fsn`](crate::ingress::Sender::published_fsn) is the last
    /// frame before the failed flush, and
    /// [`acked_fsn`](crate::ingress::Sender::acked_fsn) and
    /// [`completed_fsn`](crate::ingress::Sender::completed_fsn) never go
    /// above it. To lose none of these flushes, call
    /// [`close_drain`](crate::ingress::Sender::close_drain) with a
    /// `close_flush_timeout` above 0, the default, and check that it
    /// succeeded: it waits for the flushes before the failed one only. With 0
    /// or less it does not wait, and without `sf_dir` the flushes that the
    /// server has not confirmed go with the sender. Then drop the sender,
    /// create a new one and flush the buffer again, as `in_doubt` allows.
    ///
    /// With `sf_dir` a `close_drain` that waits and succeeds leaves the slot
    /// empty, and so does the pool when its wait for the sender succeeds.
    /// Otherwise the frames of the failed flush stay in the slot, and the
    /// sender that opens the slot next removes them and sends nothing of the
    /// flush. It keeps the symbols of the slot, so a flush that stopped
    /// because the symbol dictionary was full can stop the same way once
    /// more; a `close_drain` of that sender that waits and succeeds empties
    /// the slot.
    ///
    /// A sender borrowed from the pool of a `QuestDb` is not closed by its
    /// holder. To lose none of the flushes before the failed one, call its
    /// `wait` and check that it succeeded. Then give the sender back: the
    /// pool closes it instead of lending it again. Borrow a new sender and
    /// flush the buffer through it, as `in_doubt` allows.
    ///
    /// A sender that stops for a reason of its own while a flush still
    /// queues its frames, such as a transport failure, a server rejection of
    /// a frame, or the network thread failing to make a segment file, fails
    /// that flush with the code of that reason, not with this one: that is
    /// the sender's usual terminal error. Its `in_doubt` follows the rule
    /// above: `true` when a frame of the flush may have been sent.
    ///
    /// Distinct from [`SocketError`](Self::SocketError), so that callers can
    /// tell **by code** a flush that stopped part way from a failure of the
    /// connection.
    FlushAborted,

    /// Coordinator discovery could not reach quorum or obtain a usable
    /// topology snapshot within the timeout. Transient and retryable.
    DiscoveryUnavailable,

    /// The coordinator refused the discovery request or authentication.
    /// Non-retryable configuration, policy, or authentication refusal.
    DiscoveryRefused,

    /// Discovery returned a valid topology snapshot, but no server matched
    /// the configured target role, readiness, or zone policy.
    NoEligibleServer,

    /// A QuestDB data-plane server refused a managed handshake, such as for
    /// a binding mismatch, stale epoch, or policy refusal. Call
    /// [`Error::managed_handshake_refusal`] for structured refusal details.
    ManagedHandshakeRefused,
}

const MAX_MANAGED_REFUSAL_ERROR_CODE_LEN: usize = 128;

fn sanitize_managed_refusal_error_code(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_MANAGED_REFUSAL_ERROR_CODE_LEN));
    for b in trimmed.bytes() {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
            if out.len() >= MAX_MANAGED_REFUSAL_ERROR_CODE_LEN {
                break;
            }
        }
    }
    let final_trimmed = out.trim();
    if final_trimmed.is_empty() {
        None
    } else if final_trimmed.len() == out.len() {
        Some(out)
    } else {
        Some(final_trimmed.to_string())
    }
}

/// Structured details for a [`ErrorCode::ManagedHandshakeRefused`] error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedHandshakeRefusal {
    retriable: bool,
    status_code: Option<u16>,
    error_code: Option<String>,
    mismatch_field: Option<String>,
}

impl ManagedHandshakeRefusal {
    #[allow(dead_code)]
    pub(crate) fn new(
        retriable: bool,
        status_code: Option<u16>,
        error_code: Option<String>,
        mismatch_field: Option<String>,
    ) -> Self {
        Self {
            retriable,
            status_code,
            error_code: error_code.and_then(sanitize_managed_refusal_error_code),
            mismatch_field,
        }
    }

    /// Whether retrying after refreshing topology can succeed.
    pub fn is_retriable(&self) -> bool {
        self.retriable
    }

    /// HTTP status code returned by the server, if available.
    pub fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    /// Sanitized printable-ASCII error code reported by the server (at most
    /// 128 bytes), if available.
    pub fn error_code(&self) -> Option<&str> {
        self.error_code.as_deref()
    }

    /// First mismatched binding field name when the refusal resulted from a
    /// binding comparison mismatch, if available.
    pub fn mismatch_field(&self) -> Option<&str> {
        self.mismatch_field.as_deref()
    }
}

/// How a token source or token provider classified a failure to supply a
/// token: the *token-unavailable* error of the dynamic-credential
/// specification (design/qwp-token-provider-spec.md §4, §5.3).
///
/// Attach one with [`Error::token_unavailable`] and read it with
/// [`Error::as_token_unavailable`]. A connect the caller waits for -- the
/// synchronous initial connect and a pool borrow with retry -- retries a
/// provider failure only when it is classified retryable; any other provider
/// failure ends that connect at once. Background reconnects keep retrying
/// whatever the classification.
#[cfg(any(
    feature = "_sender-http",
    feature = "_sender-qwp-ws",
    feature = "_egress"
))]
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct TokenUnavailable {
    retryable: bool,
    retry_after: Option<std::time::Duration>,
    provider_closed: bool,
}

#[cfg(any(
    feature = "_sender-http",
    feature = "_sender-qwp-ws",
    feature = "_egress"
))]
impl TokenUnavailable {
    pub(crate) fn new(retryable: bool, retry_after: Option<std::time::Duration>) -> Self {
        Self {
            retryable,
            retry_after,
            provider_closed: false,
        }
    }

    /// Whether retrying can succeed: network failures, timeouts, throttling
    /// and 5xx responses are retryable; missing or wrong configuration is not.
    pub fn retryable(&self) -> bool {
        self.retryable
    }

    /// How long the source suggested waiting before retrying, if it said.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.retry_after
    }

    /// Whether the provider was closed. A closed provider never supplies a
    /// token again, so every client using it stops reconnecting, including a
    /// client whose own provider passes this failure on.
    pub fn provider_closed(&self) -> bool {
        self.provider_closed
    }
}

/// An error that occurred when using the QuestDB client library.
///
/// The payload lives behind a `Box` so `Result<T, Error>` stays pointer-sized
/// on the happy path: the optional query-side `ServerInfo` and the diagnostic
/// strings would otherwise push the struct past the `clippy::result_large_err`
/// threshold.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Error(Box<ErrorInner>);

#[derive(Debug, PartialEq, Eq, Clone)]
struct ErrorInner {
    code: ErrorCode,
    msg: String,
    in_doubt: bool,
    raft_history_fork: bool,
    discovery_protocol_error: bool,
    coordinator_tls_error: bool,
    managed_handshake_refusal: Option<Box<ManagedHandshakeRefusal>>,
    /// A provider's InvalidApiCall stays terminal even when a transport adds
    /// context to its message (notably after a WebSocket upgrade 401).
    #[cfg(feature = "_sender-qwp-ws")]
    terminal_token_provider_failure: bool,
    /// Set when a managed write `DiscoveryUnavailable` error originated purely
    /// from a client-side `lookup_fresh` `RequestTimeout` at overall connect
    /// budget expiry (as opposed to an explicit coordinator unavailability
    /// refusal/quorum loss). Prevents tail-end budget exhaustion during a retry
    /// lookup from clobbering an earlier data-plane error (`ConnectTimeout`,
    /// `SocketError`, etc.).
    #[cfg(feature = "_sender-qwp-ws")]
    discovery_lookup_budget_timeout: bool,
    /// Structured OIDC failure details retained across conversion into the
    /// client-wide error type. OIDC-only.
    #[cfg(feature = "_oidc")]
    oidc_error: Option<Box<crate::oidc::OidcError>>,
    /// Structured QWP/WebSocket sender rejection diagnostic.
    /// Sender-only.
    #[cfg(feature = "_sender-qwp-ws")]
    qwp_ws_rejection: Option<Box<crate::ingress::QwpWsSenderError>>,
    /// `421 + X-QuestDB-Role` topology reject seen on the QWP/WebSocket
    /// *sender* upgrade. Sender-only; kept distinct from the query-side
    /// [`UpgradeReject`](crate::egress::UpgradeReject), which
    /// carries the richer `SERVER_INFO` role byte.
    #[cfg(feature = "_sender-qwp-ws")]
    qwp_ws_role_reject: Option<crate::ingress::QwpWsRoleReject>,
    /// Server-advertised role + zone from a query-side `421 + X-QuestDB-Role`
    /// upgrade reject or `SERVER_INFO` target-filter mismatch. Query-only.
    #[cfg(feature = "_egress")]
    upgrade_reject: Option<crate::egress::server_event::UpgradeReject>,
    /// Full last-observed `SERVER_INFO` from a query-side target-filter
    /// mismatch. Query-only.
    #[cfg(feature = "_egress")]
    server_info: Option<crate::egress::server_event::ServerInfo>,
    /// HTTP status from a WebSocket upgrade rejection. Kept structured so
    /// rotating-auth callers can distinguish a replayable 401 from 403 and
    /// other terminal errors without parsing diagnostic text.
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    ws_http_status: Option<u16>,
    /// The `error` parameter of a `WWW-Authenticate: Bearer` challenge on a
    /// rejected WebSocket upgrade, sanitized (and redacted when carrying
    /// managed-write diagnostics).
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    bearer_challenge_error: Option<String>,
    /// Pre-redaction token-refresh eligibility decision for a 401 Bearer
    /// challenge, kept separate from `bearer_challenge_error` so credential
    /// redaction of short tokens (e.g. `"token"`) cannot turn an eligible
    /// `invalid_token` challenge into a non-refreshable error.
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    bearer_challenge_allows_refresh: Option<bool>,
    /// How a token source or provider classified its failure.
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    token_unavailable: Option<TokenUnavailable>,
    /// Set when a token provider failed while a transport was getting its
    /// credential: the spec's *credential-unavailable* class (§8.1).
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    provider_failure: bool,
}

impl Error {
    /// Create an error with the given code and message.
    pub fn new<S: Into<String>>(code: ErrorCode, msg: S) -> Error {
        Error(Box::new(ErrorInner {
            code,
            msg: msg.into(),
            in_doubt: false,
            raft_history_fork: false,
            discovery_protocol_error: false,
            coordinator_tls_error: false,
            managed_handshake_refusal: None,
            #[cfg(feature = "_sender-qwp-ws")]
            terminal_token_provider_failure: false,
            #[cfg(feature = "_sender-qwp-ws")]
            discovery_lookup_budget_timeout: false,
            #[cfg(feature = "_oidc")]
            oidc_error: None,
            #[cfg(feature = "_sender-qwp-ws")]
            qwp_ws_rejection: None,
            #[cfg(feature = "_sender-qwp-ws")]
            qwp_ws_role_reject: None,
            #[cfg(feature = "_egress")]
            upgrade_reject: None,
            #[cfg(feature = "_egress")]
            server_info: None,
            #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
            ws_http_status: None,
            #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
            bearer_challenge_error: None,
            #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
            bearer_challenge_allows_refresh: None,
            #[cfg(any(
                feature = "_sender-http",
                feature = "_sender-qwp-ws",
                feature = "_egress"
            ))]
            token_unavailable: None,
            #[cfg(any(
                feature = "_sender-http",
                feature = "_sender-qwp-ws",
                feature = "_egress"
            ))]
            provider_failure: false,
        }))
    }

    /// A *token-unavailable* error, for token sources and providers to report
    /// why they cannot supply a token (design/qwp-token-provider-spec.md §4).
    ///
    /// `retryable` says whether retrying can succeed: network failures,
    /// timeouts, HTTP 429 and 5xx are retryable; configuration that is missing
    /// or wrong is not. When unsure, report it as retryable. `retry_after` is
    /// the platform's suggested wait, such as a `Retry-After` header.
    ///
    /// The message must not contain a token or a raw response body.
    ///
    /// The code is [`SocketError`](ErrorCode::SocketError) for a retryable
    /// failure and [`AuthError`](ErrorCode::AuthError) for a permanent one.
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    pub fn token_unavailable<S: Into<String>>(
        retryable: bool,
        retry_after: Option<std::time::Duration>,
        msg: S,
    ) -> Error {
        let code = if retryable {
            ErrorCode::SocketError
        } else {
            ErrorCode::AuthError
        };
        Error::new(code, msg).with_token_unavailable(TokenUnavailable::new(retryable, retry_after))
    }

    /// The error a closed token provider reports: permanent, and terminal for
    /// every client that uses the provider.
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    pub(crate) fn token_provider_closed<S: Into<String>>(msg: S) -> Error {
        Error::new(ErrorCode::AuthError, msg).with_token_unavailable(TokenUnavailable {
            retryable: false,
            retry_after: None,
            provider_closed: true,
        })
    }

    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    pub(crate) fn with_token_unavailable(mut self, classification: TokenUnavailable) -> Self {
        self.0.token_unavailable = Some(classification);
        self
    }

    /// The token-unavailable classification of this error, when a token
    /// source or token provider reported one with
    /// [`token_unavailable`](Self::token_unavailable).
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    pub fn as_token_unavailable(&self) -> Option<&TokenUnavailable> {
        self.0.token_unavailable.as_ref()
    }

    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    pub(crate) fn with_provider_failure(mut self) -> Self {
        self.0.provider_failure = true;
        self
    }

    /// Whether a token provider failed while a transport was getting its
    /// credential. Survives [`reclassified`](Self::reclassified).
    #[cfg(any(
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_egress"
    ))]
    #[cfg_attr(not(feature = "_sender-qwp-ws"), allow(dead_code))]
    pub(crate) fn is_provider_failure(&self) -> bool {
        self.0.provider_failure
    }

    /// Mark this error as *delivery-unknown* ("in doubt"): the current input's
    /// bytes may already have reached the server even though the operation
    /// reported failure (e.g. a socket write that failed mid-frame, or a
    /// post-publish ACK wait that failed). Surfaced to callers via
    /// [`Error::in_doubt`]. See `PooledSenderCore::flush` and the `FlushFailure`
    /// delivery classification.
    #[must_use]
    #[cfg(any(feature = "sync-sender-qwp-ws", feature = "sync-sender-http"))]
    pub(crate) fn with_in_doubt(mut self, in_doubt: bool) -> Self {
        self.0.in_doubt = in_doubt;
        self
    }

    /// `true` when the operation that produced this error is *delivery-unknown*
    /// ("in doubt"): the current input may already have reached the server, so
    /// blindly replaying it on a fresh connection can duplicate rows.
    ///
    /// For a high-level DataFrame ingestion call, the input is the entire
    /// DataFrame, including any batches already committed by that call. For a
    /// low-level flush, this does not track earlier independent flushes.
    ///
    /// This is independent of the [`code`](Error::code): a delivery-unknown
    /// failure typically reports [`ErrorCode::FailoverRetry`] (the connection
    /// can be replaced), yet `FailoverRetry` alone does **not** mean the input
    /// is safe to retry. Use `in_doubt() == false` together with a retryable
    /// code to decide whether re-sending the same input is safe; when
    /// `in_doubt()` is `true`, only replay if table-level dedup/upsert keys
    /// make duplicates harmless.
    ///
    /// For [`ErrorCode::FlushAborted`], `true` means that some frames of the
    /// flush may have been sent; the server commits a part of them by itself only for
    /// a table with at least as many rows in the flush as its
    /// `qwp.max.uncommitted.rows`: see [`ErrorCode::FlushAborted`].
    #[must_use]
    pub fn in_doubt(&self) -> bool {
        self.0.in_doubt
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn with_terminal_token_provider_failure(mut self) -> Self {
        self.0.terminal_token_provider_failure = true;
        self
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn is_terminal_token_provider_failure(&self) -> bool {
        self.0.terminal_token_provider_failure
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn with_discovery_lookup_budget_timeout(mut self) -> Self {
        self.0.discovery_lookup_budget_timeout = true;
        self
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn is_discovery_lookup_budget_timeout(&self) -> bool {
        self.0.discovery_lookup_budget_timeout
    }

    /// Attach the structured OIDC failure that produced this client-wide
    /// error. This preserves device-flow diagnostics for FFI and other generic
    /// error consumers without adding OIDC-specific variants to [`ErrorCode`].
    #[cfg(feature = "_oidc")]
    pub(crate) fn with_oidc_error(mut self, oidc_error: crate::oidc::OidcError) -> Self {
        self.0.oidc_error = Some(Box::new(oidc_error));
        self
    }

    /// Replace the broad error classification and user-facing context while
    /// retaining every structured diagnostic attached by the original source.
    ///
    /// Transport adapters use this when an error must become retryable or gain
    /// endpoint context. Constructing a fresh [`Error`] there would silently
    /// discard OIDC, QWP, and query-side diagnostic payloads.
    #[cfg_attr(
        not(any(
            feature = "_sender-http",
            feature = "_sender-qwp-ws",
            feature = "_egress"
        )),
        allow(dead_code)
    )]
    pub(crate) fn reclassified<S: Into<String>>(mut self, code: ErrorCode, msg: S) -> Self {
        self.0.code = code;
        self.0.msg = msg.into();
        if code != ErrorCode::ManagedHandshakeRefused {
            self.0.managed_handshake_refusal = None;
        }
        #[cfg(feature = "_sender-qwp-ws")]
        if code != ErrorCode::DiscoveryUnavailable {
            self.0.discovery_lookup_budget_timeout = false;
        }
        self
    }

    /// Whether this error indicates a Raft history fork detected during
    /// coordinator discovery.
    #[must_use]
    pub fn is_raft_history_fork(&self) -> bool {
        self.0.raft_history_fork
    }

    /// Structured refusal details for a [`ErrorCode::ManagedHandshakeRefused`]
    /// error, if present.
    pub fn managed_handshake_refusal(&self) -> Option<&ManagedHandshakeRefusal> {
        self.0.managed_handshake_refusal.as_deref()
    }

    /// Mark this error as a coordinator Raft history fork.
    ///
    /// Also sets `discovery_protocol_error` because every Raft history fork is
    /// a discovery protocol failure.
    #[allow(dead_code)]
    pub(crate) fn with_raft_history_fork(mut self) -> Self {
        self.0.raft_history_fork = true;
        self.0.discovery_protocol_error = true;
        self
    }

    /// Mark this error as a discovery protocol error (distinct from a QuestDB
    /// data-plane protocol error).
    #[allow(dead_code)]
    pub(crate) fn with_discovery_protocol_error(mut self) -> Self {
        self.0.discovery_protocol_error = true;
        self
    }

    /// Whether this error originated as a discovery protocol error.
    #[allow(dead_code)]
    pub(crate) fn is_discovery_protocol_error(&self) -> bool {
        self.0.discovery_protocol_error
    }

    /// Mark this error as a coordinator TLS error (distinct from a QuestDB
    /// data-plane TLS error).
    #[allow(dead_code)]
    pub(crate) fn with_coordinator_tls_error(mut self) -> Self {
        self.0.coordinator_tls_error = true;
        self
    }

    /// Whether this error originated on the coordinator TLS plane.
    #[allow(dead_code)]
    pub(crate) fn is_coordinator_tls_error(&self) -> bool {
        self.0.coordinator_tls_error
    }

    /// Attach structured refusal details for a managed handshake refusal.
    #[allow(dead_code)]
    pub(crate) fn with_managed_handshake_refusal(
        mut self,
        refusal: ManagedHandshakeRefusal,
    ) -> Self {
        self.0.managed_handshake_refusal = Some(Box::new(refusal));
        self
    }

    /// The structured OIDC failure in this error's causal chain, if any.
    ///
    /// `Some` means an OIDC failure *caused* this error, not that this error
    /// is one: `reclassified` deliberately preserves the
    /// payload, so a token-provider failure re-coded to a retryable
    /// [`SocketError`](crate::ErrorCode::SocketError), or a failover that then
    /// exhausted its budget, both still answer `Some` while [`code`](Self::code)
    /// and [`msg`](Self::msg) describe the outer failure. Read this for the auth
    /// detail; keep using `code`/`msg` for what actually went wrong.
    #[cfg(feature = "_oidc")]
    pub fn oidc_error(&self) -> Option<&crate::oidc::OidcError> {
        self.0.oidc_error.as_deref()
    }

    /// Attach a structured QWP/WebSocket rejection to this error.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn with_qwp_ws_rejection(mut self, rejection: crate::ingress::QwpWsSenderError) -> Self {
        self.0.qwp_ws_rejection = Some(Box::new(rejection));
        self
    }

    /// Drop the structured QWP/WebSocket rejection, keeping every other
    /// diagnostic. That rejection marks the error that halted a sender
    /// (`line_sender_error_qwpws_get_view`), so a wrapper reporting a
    /// retryable condition must not carry one over from its cause.
    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn without_qwp_ws_rejection(mut self) -> Self {
        self.0.qwp_ws_rejection = None;
        self
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn with_qwp_ws_role_reject(
        mut self,
        role_reject: crate::ingress::QwpWsRoleReject,
    ) -> Self {
        self.0.qwp_ws_role_reject = Some(role_reject);
        self
    }

    /// Builder: attach a query-side [`UpgradeReject`](crate::egress::UpgradeReject)
    /// (HTTP `421 + X-QuestDB-Role` or `SERVER_INFO` target mismatch) so the
    /// host-health tracker can read the role + zone without re-parsing.
    #[cfg(feature = "_egress")]
    pub fn with_upgrade_reject(
        mut self,
        reject: crate::egress::server_event::UpgradeReject,
    ) -> Self {
        self.0.upgrade_reject = Some(reject);
        self
    }

    /// Builder: attach the full last-observed `SERVER_INFO` to a
    /// `RoleMismatch` produced from the `SERVER_INFO` target-mismatch path.
    #[cfg(feature = "_egress")]
    pub fn with_server_info(mut self, info: crate::egress::server_event::ServerInfo) -> Self {
        self.0.server_info = Some(info);
        self
    }

    #[cfg(feature = "sync-sender-http")]
    pub(crate) fn from_ureq_error(err: ureq::Error, url: &str) -> Error {
        match err {
            ureq::Error::StatusCode(code) => {
                if code == 404 {
                    fmt!(
                        HttpNotSupported,
                        "Could not flush buffer: HTTP endpoint does not support ILP."
                    )
                } else if [401, 403].contains(&code) {
                    fmt!(
                        AuthError,
                        "Could not flush buffer: HTTP endpoint authentication error [code: {}]",
                        code
                    )
                } else {
                    fmt!(SocketError, "Could not flush buffer: {}: {}", url, err)
                }
            }
            e => {
                fmt!(SocketError, "Could not flush buffer: {}: {}", url, e)
            }
        }
    }

    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    pub(crate) fn with_ws_http_status(mut self, status: u16) -> Self {
        self.0.ws_http_status = Some(status);
        self
    }

    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    pub(crate) fn ws_http_status(&self) -> Option<u16> {
        self.0.ws_http_status
    }

    /// Attach the `error` parameter of a rejected upgrade's
    /// `WWW-Authenticate: Bearer` challenge, if it carried one.
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    pub(crate) fn with_bearer_challenge_error(mut self, error: Option<String>) -> Self {
        self.0.bearer_challenge_error = error;
        self
    }

    /// Record the pre-redaction token-refresh decision for a 401 Bearer
    /// challenge so redaction of the diagnostic `bearer_challenge_error`
    /// text cannot suppress a valid `invalid_token` refresh.
    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn with_bearer_challenge_allows_refresh(mut self, allows_refresh: bool) -> Self {
        self.0.bearer_challenge_allows_refresh = Some(allows_refresh);
        self
    }

    #[cfg(all(test, any(feature = "_sender-qwp-ws", feature = "_egress")))]
    pub(crate) fn bearer_challenge_error(&self) -> Option<&str> {
        self.0.bearer_challenge_error.as_deref()
    }

    /// Whether a 401 on a WebSocket upgrade is worth a token refresh: there is
    /// no Bearer challenge with an `error` parameter, or its error is
    /// `invalid_token` (design/qwp-token-provider-spec.md §8.2).
    #[cfg(any(feature = "_sender-qwp-ws", feature = "_egress"))]
    pub(crate) fn upgrade_401_allows_token_refresh(&self) -> bool {
        self.ws_http_status() == Some(401)
            && self.0.bearer_challenge_allows_refresh.unwrap_or_else(|| {
                crate::token_provider::bearer_challenge::allows_token_refresh(
                    self.0.bearer_challenge_error.as_deref(),
                )
            })
    }

    /// Get the error code (category) of this error.
    pub fn code(&self) -> ErrorCode {
        self.0.code
    }

    /// Get the string message of this error.
    pub fn msg(&self) -> &str {
        &self.0.msg
    }

    /// Return the structured QWP/WebSocket rejection that made this error
    /// terminal, if one is available.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn qwp_ws_rejection(&self) -> Option<&crate::ingress::QwpWsSenderError> {
        self.0.qwp_ws_rejection.as_deref()
    }

    #[cfg(feature = "_sender-qwp-ws")]
    pub(crate) fn qwp_ws_role_reject(&self) -> Option<&crate::ingress::QwpWsRoleReject> {
        self.0.qwp_ws_role_reject.as_ref()
    }

    /// Whether a QWP/WebSocket upgrade was rejected by a server advertising
    /// its role. Unlike a plain protocol-version failure, this rejection can
    /// be retried against another endpoint while the role changes.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn is_qwp_ws_role_reject(&self) -> bool {
        self.0.qwp_ws_role_reject.is_some()
    }

    /// Server-advertised role + zone carried alongside a query-side error.
    /// `Some` when the error originated from an HTTP `421 + X-QuestDB-Role`
    /// upgrade reject or a `SERVER_INFO` role / `target=` filter mismatch;
    /// `None` for all other failure paths.
    #[cfg(feature = "_egress")]
    pub fn upgrade_reject(&self) -> Option<&crate::egress::server_event::UpgradeReject> {
        self.0.upgrade_reject.as_ref()
    }

    /// Full last-observed `SERVER_INFO` carried alongside this error. `Some`
    /// only when the rejection came from the `SERVER_INFO` target-mismatch
    /// path; `None` everywhere else. Lets callers distinguish "no endpoint
    /// matched `target=`" (this is `Some`) from "all endpoints unreachable"
    /// (this is `None`).
    #[cfg(feature = "_egress")]
    pub fn server_info(&self) -> Option<&crate::egress::server_event::ServerInfo> {
        self.0.server_info.as_ref()
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.msg)
    }
}

impl std::error::Error for Error {}

impl From<Infallible> for Error {
    fn from(_: Infallible) -> Self {
        unreachable!()
    }
}

/// A specialized `Result` type for the crate's [`Error`] type.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) use fmt;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_not_in_doubt_by_default() {
        let err = Error::new(ErrorCode::SocketError, "boom");
        assert!(!err.in_doubt());
    }

    #[test]
    #[cfg(feature = "sync-sender-qwp-ws")]
    fn with_in_doubt_sets_and_preserves_code_and_msg() {
        let err =
            Error::new(ErrorCode::FailoverRetry, "mid-frame write failed").with_in_doubt(true);
        assert!(err.in_doubt());
        assert_eq!(err.code(), ErrorCode::FailoverRetry);
        assert_eq!(err.msg(), "mid-frame write failed");
        // The flag is a flat boolean, not a one-way latch.
        assert!(!err.with_in_doubt(false).in_doubt());
    }

    #[test]
    fn display_matches_msg() {
        let err = Error::new(ErrorCode::ProtocolError, "boom");
        assert_eq!(format!("{}", err), "boom");
    }

    #[test]
    fn fmt_macro_builds_error() {
        let err = fmt!(ProtocolError, "bad code 0x{:02X}", 0xAB);
        assert_eq!(err.code(), ErrorCode::ProtocolError);
        assert_eq!(err.msg(), "bad code 0xAB");
    }

    #[cfg(feature = "_oidc")]
    #[test]
    fn reclassification_preserves_structured_oidc_error() {
        let oidc = crate::oidc::OidcError::interaction_required("sign in");
        let err = Error::from(oidc)
            .reclassified(ErrorCode::SocketError, "Token provider failed: sign in");

        assert_eq!(err.code(), ErrorCode::SocketError);
        assert_eq!(err.msg(), "Token provider failed: sign in");
        assert_eq!(
            err.oidc_error().map(crate::oidc::OidcError::kind),
            Some(crate::oidc::OidcErrorKind::InteractionRequired)
        );
    }

    #[cfg(feature = "_egress")]
    #[test]
    fn server_info_and_upgrade_reject_round_trip() {
        use crate::egress::server_event::{ServerInfo, ServerRole, UpgradeReject};
        let err_plain = Error::new(ErrorCode::SocketError, "x");
        assert!(err_plain.server_info().is_none());
        assert!(err_plain.upgrade_reject().is_none());

        let info = ServerInfo {
            role: ServerRole::Replica,
            epoch: 7,
            capabilities: 0,
            server_wall_ns: 1_700_000_000_000_000_000,
            cluster_id: "c-1".into(),
            node_id: "n-2".into(),
            zone_id: Some("eu-west-1a".into()),
        };
        let reject = UpgradeReject::new(0x02, "REPLICA", Some("eu-west-1a".into()));
        let err = Error::new(ErrorCode::RoleMismatch, "no match")
            .with_server_info(info.clone())
            .with_upgrade_reject(reject.clone());
        assert_eq!(err.server_info(), Some(&info));
        assert_eq!(err.upgrade_reject(), Some(&reject));
    }

    #[test]
    fn error_code_is_exhaustively_known() {
        // Compile-time tripwire. This match is WILDCARD-FREE, which the
        // *defining* crate is allowed to write over its own `#[non_exhaustive]`
        // enum (the attribute only forces a `_` arm in downstream crates).
        // Adding a new `ErrorCode` variant breaks THIS compile — a forcing
        // reminder to also map it in the FFI `impl From<ErrorCode> for
        // line_sender_error_code` (questdb-rs-ffi/src/lib.rs) and the C/C++
        // headers, none of which the compiler can check cross-crate.
        fn _exhaustive(code: ErrorCode) {
            match code {
                ErrorCode::CouldNotResolveAddr => {}
                ErrorCode::InvalidApiCall => {}
                ErrorCode::SocketError => {}
                ErrorCode::ConnectTimeout => {}
                ErrorCode::InvalidUtf8 => {}
                ErrorCode::InvalidName => {}
                ErrorCode::InvalidTimestamp => {}
                ErrorCode::AuthError => {}
                ErrorCode::TlsError => {}
                ErrorCode::HttpNotSupported => {}
                ErrorCode::ServerFlushError => {}
                ErrorCode::ConfigError => {}
                ErrorCode::ArrayError => {}
                ErrorCode::ProtocolVersionError => {}
                ErrorCode::InvalidDecimal => {}
                ErrorCode::ServerRejection => {}
                ErrorCode::ArrowUnsupportedColumnKind => {}
                ErrorCode::ArrowIngest => {}
                ErrorCode::FailoverRetry => {}
                ErrorCode::RoleMismatch => {}
                ErrorCode::HandshakeError => {}
                ErrorCode::UnsupportedServer => {}
                ErrorCode::ProtocolError => {}
                ErrorCode::InvalidBind => {}
                ErrorCode::ServerSchemaMismatch => {}
                ErrorCode::ServerParseError => {}
                ErrorCode::ServerInternalError => {}
                ErrorCode::ServerSecurityError => {}
                ErrorCode::LimitExceeded => {}
                ErrorCode::ServerLimitExceeded => {}
                ErrorCode::Cancelled => {}
                ErrorCode::QueryTimeout => {}
                ErrorCode::FailoverWouldDuplicate => {}
                ErrorCode::SchemaDrift => {}
                ErrorCode::NoSchema => {}
                ErrorCode::ArrowExport => {}
                ErrorCode::BatchTooLarge => {}
                ErrorCode::StoreResendRequired => {}
                ErrorCode::SymbolDictFull => {}
                ErrorCode::FlushAborted => {}
                ErrorCode::DiscoveryUnavailable => {}
                ErrorCode::DiscoveryRefused => {}
                ErrorCode::NoEligibleServer => {}
                ErrorCode::ManagedHandshakeRefused => {}
            }
        }
        let _ = _exhaustive;
    }

    #[test]
    fn all_44_error_codes_are_distinct() {
        use std::collections::HashSet;

        let all = [
            ErrorCode::CouldNotResolveAddr,
            ErrorCode::InvalidApiCall,
            ErrorCode::SocketError,
            ErrorCode::ConnectTimeout,
            ErrorCode::InvalidUtf8,
            ErrorCode::InvalidName,
            ErrorCode::InvalidTimestamp,
            ErrorCode::AuthError,
            ErrorCode::TlsError,
            ErrorCode::HttpNotSupported,
            ErrorCode::ServerFlushError,
            ErrorCode::ConfigError,
            ErrorCode::ArrayError,
            ErrorCode::ProtocolVersionError,
            ErrorCode::InvalidDecimal,
            ErrorCode::ServerRejection,
            ErrorCode::ArrowUnsupportedColumnKind,
            ErrorCode::ArrowIngest,
            ErrorCode::FailoverRetry,
            ErrorCode::RoleMismatch,
            ErrorCode::HandshakeError,
            ErrorCode::UnsupportedServer,
            ErrorCode::ProtocolError,
            ErrorCode::InvalidBind,
            ErrorCode::ServerSchemaMismatch,
            ErrorCode::ServerParseError,
            ErrorCode::ServerInternalError,
            ErrorCode::ServerSecurityError,
            ErrorCode::LimitExceeded,
            ErrorCode::ServerLimitExceeded,
            ErrorCode::Cancelled,
            ErrorCode::QueryTimeout,
            ErrorCode::FailoverWouldDuplicate,
            ErrorCode::SchemaDrift,
            ErrorCode::NoSchema,
            ErrorCode::ArrowExport,
            ErrorCode::BatchTooLarge,
            ErrorCode::StoreResendRequired,
            ErrorCode::SymbolDictFull,
            ErrorCode::FlushAborted,
            ErrorCode::DiscoveryUnavailable,
            ErrorCode::DiscoveryRefused,
            ErrorCode::NoEligibleServer,
            ErrorCode::ManagedHandshakeRefused,
        ];
        assert_eq!(all.len(), 44);
        let unique: HashSet<ErrorCode> = all.into_iter().collect();
        assert_eq!(unique.len(), 44);
    }

    #[test]
    fn discovery_provenance_flags_default_false_and_set_independently() {
        let plain = Error::new(ErrorCode::ProtocolError, "plain");
        assert!(!plain.is_raft_history_fork());
        assert!(!plain.is_discovery_protocol_error());
        assert!(!plain.is_coordinator_tls_error());
        assert!(plain.managed_handshake_refusal().is_none());

        let proto =
            Error::new(ErrorCode::ProtocolError, "bad wire").with_discovery_protocol_error();
        assert!(!proto.is_raft_history_fork());
        assert!(proto.is_discovery_protocol_error());
        assert!(!proto.is_coordinator_tls_error());

        let fork = Error::new(ErrorCode::ProtocolError, "fork detected").with_raft_history_fork();
        assert!(fork.is_raft_history_fork());
        assert!(fork.is_discovery_protocol_error());
        assert!(!fork.is_coordinator_tls_error());

        let tls = Error::new(ErrorCode::TlsError, "coord tls").with_coordinator_tls_error();
        assert!(!tls.is_raft_history_fork());
        assert!(!tls.is_discovery_protocol_error());
        assert!(tls.is_coordinator_tls_error());
    }

    #[test]
    fn managed_handshake_refusal_sanitizes_and_exposes_fields() {
        let exact_128 = "A".repeat(128);
        let refusal = ManagedHandshakeRefusal::new(
            true,
            Some(421),
            Some(exact_128.clone()),
            Some("epoch".to_string()),
        );
        assert!(refusal.is_retriable());
        assert_eq!(refusal.status_code(), Some(421));
        assert_eq!(refusal.error_code(), Some(exact_128.as_str()));
        assert_eq!(refusal.mismatch_field(), Some("epoch"));

        let overlong = format!("{}Z", "B".repeat(128));
        let truncated = ManagedHandshakeRefusal::new(false, Some(409), Some(overlong), None);
        assert!(!truncated.is_retriable());
        assert_eq!(truncated.status_code(), Some(409));
        assert_eq!(truncated.error_code(), Some("B".repeat(128).as_str()));
        assert_eq!(truncated.mismatch_field(), None);

        let dirty = ManagedHandshakeRefusal::new(
            true,
            None,
            Some("  STALE\r\n\x00\x1b_EPOCH\u{00E9}\x7f  ".to_string()),
            Some("grant.order".to_string()),
        );
        assert_eq!(dirty.error_code(), Some("STALE_EPOCH"));
        assert!(
            dirty
                .error_code()
                .unwrap()
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b))
        );

        let empty_after_sanitize = ManagedHandshakeRefusal::new(
            false,
            Some(403),
            Some(" \r\n\t\x00\x7f ".to_string()),
            None,
        );
        assert_eq!(empty_after_sanitize.error_code(), None);
    }

    #[test]
    fn reclassified_preserves_provenance_flags_and_clears_refusal_when_code_changes() {
        let refusal = ManagedHandshakeRefusal::new(
            true,
            Some(421),
            Some("STALE_BINDING".to_string()),
            Some("endpoint_revision".to_string()),
        );
        let err = Error::new(ErrorCode::ManagedHandshakeRefused, "initial")
            .with_raft_history_fork()
            .with_coordinator_tls_error()
            .with_managed_handshake_refusal(refusal.clone());

        assert_eq!(err.code(), ErrorCode::ManagedHandshakeRefused);
        assert_eq!(err.managed_handshake_refusal(), Some(&refusal));

        // Reclassifying while staying ManagedHandshakeRefused preserves the refusal payload.
        let same_code = err
            .clone()
            .reclassified(ErrorCode::ManagedHandshakeRefused, "with endpoint context");
        assert_eq!(same_code.code(), ErrorCode::ManagedHandshakeRefused);
        assert_eq!(same_code.msg(), "with endpoint context");
        assert_eq!(same_code.managed_handshake_refusal(), Some(&refusal));
        assert!(same_code.is_raft_history_fork());
        assert!(same_code.is_discovery_protocol_error());
        assert!(same_code.is_coordinator_tls_error());

        // Reclassifying to any other ErrorCode clears managed_handshake_refusal while keeping
        // all three boolean provenance flags.
        for target_code in [
            ErrorCode::SocketError,
            ErrorCode::ProtocolError,
            ErrorCode::DiscoveryUnavailable,
            ErrorCode::DiscoveryRefused,
            ErrorCode::NoEligibleServer,
        ] {
            let other = err.clone().reclassified(target_code, "reclassified");
            assert_eq!(other.code(), target_code);
            assert_eq!(other.msg(), "reclassified");
            assert_eq!(other.managed_handshake_refusal(), None);
            assert!(other.is_raft_history_fork());
            assert!(other.is_discovery_protocol_error());
            assert!(other.is_coordinator_tls_error());
        }
    }
}
