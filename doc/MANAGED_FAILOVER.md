# Coordinator discovery and managed failover

QuestDB Enterprise clusters run a Raft-backed coordinator on port `:9093` that
publishes cluster topology over TLS 1.3 `WSS /v1/discovery` using the `mc/1`
protocol. QWP clients opt into coordinator-backed discovery by setting
`wss::discovery=...` in the connection string instead of a static `addr=` list.
Static `ws::addr=...` and `wss::addr=...` connections remain unchanged.

Coordinator discovery requires QuestDB Enterprise and TLS (`wss::`). Plaintext
`ws::discovery=...` and `tls_verify=unsafe_off` are rejected with
`ConfigError`.

## Connect-string reference

A discovery connection string has a maximum length of 16,384 bytes and cannot
set `addr` or `path`. Unknown `discovery_*` keys fail with `ConfigError`.

| Key | Type and bounds | Default | Notes |
| --- | --- | --- | --- |
| `discovery` | 1 to 16 comma-separated `host:port` endpoints | Required | Requires `wss::`. Rejects schemes, paths, missing ports, `:0`, leading-zero ports, unbracketed IPv6, and duplicates after host/IPv6 normalization. |
| `discovery_cluster` | 1 to 256 bytes printable non-whitespace ASCII | Unset | Pins the expected cluster name. Mismatch fails closed as a Raft history fork. |
| `discovery_authority` | 36-character lowercase hyphenated UUID | Unset | Pins the expected coordinator authority ID. When omitted, the first verified reply pins `cursor.authority_id` atomically for the client's lifetime. |
| `discovery_tls_roots` | Filesystem path (`<= 1,024` bytes) | Falls back to `tls_roots`, then `tls_ca` | PEM CA bundle for `:9093` (`<= 8 MiB` regular file). Rejects inline PEM markers and control bytes. |
| `discovery_tls_cert` | Filesystem path (`<= 1,024` bytes) | Unset | Client certificate chain PEM for coordinator mTLS (`<= 1 MiB` regular file). Must pair with `discovery_tls_key`. |
| `discovery_tls_key` | Filesystem path (`<= 1,024` bytes) | Unset | Client private key PEM for coordinator mTLS (`<= 1 MiB` regular file). Must pair with `discovery_tls_cert`. |
| `discovery_identity` | 1 to 1,028 bytes printable non-whitespace ASCII | Auto-extracted from leaf SAN in mTLS mode | Sent in `X-QuestDB-Identity` on `:9093`. Requires both `discovery_tls_cert` and `discovery_tls_key`. |
| `discovery_stale_after_ms` | Positive integer milliseconds (`> 0`) | `30000` | Staleness threshold for shared pool discovery views. Rejects `0`. |
| `zone` | Trimmed 1 to 64 bytes printable non-whitespace ASCII | Unset | Case-insensitive client zone. Empty or whitespace-only values are unset under `zone_policy=prefer` and rejected under `zone_policy=strict`. |
| `zone_policy` | `prefer` or `strict` | `prefer` | `strict` requires `wss::discovery=...` and a non-empty `zone`. `prefer` is accepted as a no-op on static `addr=`. |
| `connect_timeout` | Positive integer milliseconds (`> 0`; `<= 3,600,000` on readers and `QuestDb` pools) | `15000` | Monotonic connect-walk budget for discovery readers and managed writers. Rejects `0`, and rejects values above `3,600,000` ms (1 hour) on readers and `QuestDb` pools. |
| `auth_timeout_ms` / `auth_timeout` | Positive integer milliseconds (`> 0`; `<= 3,600,000` on readers and `QuestDb` pools) | `15000` | WebSocket upgrade read timeout. `auth_timeout_ms` configures both readers and senders (capped at `3,600,000` ms on readers and `QuestDb` pools); `auth_timeout` configures senders only (validated `> 0` and ignored by readers). Rejects `0` in discovery mode. |
| `request_timeout` | Positive integer milliseconds (`> 0`) | `30000` | Per-request socket timeout and direct-column durable wait bound. Rejects `0` in discovery mode. |
| `request_durable_ack` | Omitted, `on`, or `replicated` | Replicated (`on`) | Managed writes require replicated durable acknowledgements. `off`, `local`, and `local,replicated` fail with `ConfigError`. |
| `qwp_ws_progress` | `background` | `background` | `manual` is rejected with `ConfigError` in discovery mode. |
| `durable_ack_keepalive_interval_millis` | Positive integer milliseconds (`> 0`) | `200` | Rejects `0` in discovery mode. |
| `tls_verify` | `on` | `on` | `unsafe_off` is forbidden across connect strings, builders, and FFI setters. |
| `tls_ca` | `webpki_roots`, `os_roots`, `webpki_and_os_roots`, `pem_file` | Feature default | `pem_file` requires `tls_roots` or `discovery_tls_roots`. |
| `tls_roots` | Filesystem path (`<= 1,024` bytes) | Falls back to `discovery_tls_roots` when `tls_ca` is unset or `pem_file` | QuestDB data-plane PEM, JKS, or PKCS#12 truststore (`<= 8 MiB` regular file). |
| `tls_roots_password` | Keystore password | Unset | Unlocks a JKS or PKCS#12 `tls_roots` file. In discovery mode, requires both explicit `tls_roots` and explicit `discovery_tls_roots`. |
| `sender_pool_min` | Non-negative integer | `1` | Shared pool default matches static pools. Read-only discovery pools should set `sender_pool_min=0` explicitly. |

### Coordinator timeouts and DNS resilience

Coordinator operations use decoupled internal timeouts clamped by any tighter
caller deadline:

- Lookup timeout: `5,000 ms`
- Watch attach timeout: `2,000 ms`
- Watch idle Ping interval: `15,000 ms` (with a `5,000 ms` Pong and Ping write
  timeout)

Each client selects a random starting coordinator using cryptographic
randomness and rolls forward across retries and watch reconnects. IP literals
bypass OS DNS. Hostnames resolve fresh on every attempt using separate
on-demand worker caps for coordinator (`16`) and data-plane (`16`) lookups,
leaving zero persistent background DNS threads when idle. The dialer scans up
to `1,024` answers, collects up to `64` deduplicated IPv6 and `64` deduplicated
IPv4 addresses, rotates both families by a wrapping per-client offset,
interleaves `[IPv6, IPv4, ...]`, and truncates to `64` candidates. Per-endpoint
and per-IP budgets split linearly via
`clamp(remaining / n, min(remaining, 250 ms), 5,000 ms)` with a `1 ms` minimum
socket timeout floor.

## Managed read routing

Dynamic QWP readers route queries over coordinator-published servers using a
6-level ranking lattice:

1. Non-penalized (`Healthy`, `Unknown`) ahead of penalized (`TransientReject`,
   `TransportError`, `TopologyReject`).
2. Within non-penalized: `read_ready = true` ahead of `false`. Within
   penalized: `TransientReject`, then `TransportError`, then `TopologyReject`.
3. Within non-penalized: `Healthy` ahead of `Unknown`. Within penalized:
   `read_ready = true` ahead of `false`.
4. Zone tier (`Same`, then `Unknown`, then `Other`), collapsed to `Same` when
   `zone` is unset or when `target=primary` with `zone_policy=prefer`.
5. Role preference for `target=any`: `Replica` ahead of `Primary`.
6. A per-worker cryptographic random permutation rebuilt on each snapshot
   update.

Per-server health state is keyed by `(node_id, generation, endpoint_revision)`.
Penalties expire after `60 s`, and a server's `TopologyReject` penalty clears
when its `(role, zone)` changes. If servers exist and only `target` excludes
them, the reader returns `RoleMismatch`. If the server list is empty or
`zone_policy=strict` excludes every server, the reader returns
`NoEligibleServer`.

- **Standalone readers**: One-shot standalone queries skip connect-time watch
  registration and open zero background threads. The reader attaches a delayed
  watch (`1,000 ms` attach delay) lazily on the second query or first
  reconnect.
- **Pooled readers**: A `QuestDb` pool creates one shared discovery hub owning
  at most one active coordinator watch stream shared by all pooled readers,
  writers, and pooled orphan drainers. Concurrent reader refreshes coalesce
  behind one single-flight lookup while bounding each waiter to its own
  deadline. Periodic (`5 s`, `pool_reap=auto`) and manual (`pool_reap=manual`)
  idle reaping evicts parked readers on draining (`read_ready=false`) servers
  whenever another eligible ready server exists.
- **Coordinator quorum loss on reads**: A reader with a prior valid snapshot
  caps refresh to `min(lookup_timeout, remaining_failover_budget / 2)`, logs a
  60-second-throttled `quorum_loss_fallback` warning, and routes against the
  cached snapshot. If no prior snapshot exists, or if discovery returns
  `DiscoveryRefused`, coordinator `TlsError`, `Cancelled`, or a discovery
  `ProtocolError`, the reader fails closed immediately.

## Managed write failover

Managed QWP writes (standalone row and store-and-forward senders, direct column
senders, and pooled senders) enforce strict primary fencing and replicated
durability:

- **Fresh linearizable lookup**: Every write dial requires a fresh linearizable
  coordinator lookup returning an `Active` primary binding. Watch snapshots
  never authorize dialing, and write routing never falls back to a cached
  primary address when the coordinator loses quorum.
- **Write fencing and post-`101` commit check**: One shared write fencer tracks
  in-flight dials against the high-water Raft cursor. When a newer observation
  withdraws or supersedes the primary, the fencer cancels only the superseded
  attempt so the next retry runs cleanly. After HTTP `101` validation and
  before sending the first QWP byte, the fencer executes an atomic commit check
  and closes the socket with zero QWP bytes sent if the attempt was superseded,
  forked, or shut down.
- **Delayed watch on standalone connects**: Standalone write connects start a
  coordinator watch with a `1,000 ms` attach delay, so fast connects open zero
  coordinator watches while stalled connects cancel superseded primaries
  promptly. Pooled writers subscribe in-process to the pool hub's single watch
  stream with zero extra coordinator connections.
- **Managed HTTP upgrade (`/api/v4/write`)**: Before dialing, the client
  checks pre-dial limits (`>= 16,384 B` HTTP header buffer capacity,
  `<= 4,096 B` canonical binding JSON, and `<= 5,462 B` unpadded base64url
  binding header). The upgrade sends `X-QWP-Managed-Format: mc/1`,
  `X-QWP-Managed-Binding`, and `X-QWP-Request-Durable-Ack: true` alongside
  standard QuestDB headers (`X-QWP-Max-Version`, optional `X-QWP-Client-Id`,
  `X-QWP-Owned-By`, and `Authorization`). On HTTP `101`, the client requires
  strict HTTP/1.1 framing and unique echoes of `X-QWP-Managed-Format: mc/1`,
  `X-QWP-Durable-Ack: enabled`, verbatim unpadded `X-QWP-Managed-Binding`, and
  matching `X-QWP-Owned-By` when `owned_by` is configured.
- **Non-`101` upgrade classification**:

| HTTP status / condition | Client error code | Retriable | Notes |
| --- | --- | --- | --- |
| `401` | `AuthError` | Via token refresh (eligible Bearer challenge) | Preserves rotating OIDC / `TokenProvider` single refresh when `WWW-Authenticate` omits `error` or specifies `error="invalid_token"` (never on `error="insufficient_scope"`). |
| `403` | `AuthError` | `false` | Authorization failure; fails fast without token refresh. |
| `300..=399` | `ManagedHandshakeRefused` | `false` | HTTP redirects are never followed. |
| `409`, `421`, `429`, `500..=599` without `X-QuestDB-Error-Code: unsupported_configuration` | `ManagedHandshakeRefused` | `true` | Retries after a fresh coordinator lookup within budget. |
| Any status with `X-QuestDB-Error-Code: unsupported_configuration`, or other `4xx` (`400`, `404`, `422`, etc.) | `ManagedHandshakeRefused` | `false` | Fails fast without silent downgrade. |
| HTTP `101` framing or echo mismatch | `ManagedHandshakeRefused` | `true` | Closes with zero QWP bytes sent; reports the first mismatched binding field when decodable. |

## Store-and-forward, durable ACKs, and orphan preservation

- **Replicated durable ACK enforcement**: Managed writes normalize omitted,
  `on`, and `replicated` `request_durable_ack` to replicated durable
  acknowledgements. Retained batches prune strictly on `WS_STATUS_DURABLE_ACK`
  (`0x02`), never on `WS_STATUS_OK` (`0x00`) or `WS_STATUS_LOCAL_DURABLE_ACK`
  (`0x0E`). Waiting for `AckLevel::LocalDurable` fails with `InvalidApiCall`.
- **Primary demotion (`0x0C`)**: On `WS_STATUS_NOT_WRITABLE` (`0x0C`) or a
  transport failure, both store-and-forward and direct column senders close and
  drop the socket immediately before any reconnect sleep or lookup, retaining
  unacknowledged batches.
- **Quorum loss on live sockets**: An established store-and-forward write
  socket stays open indefinitely under backpressure during coordinator quorum
  loss until quorum returns and `0x02` arrives. Single-threaded direct column
  writers bound durable waits to one monotonic `request_timeout` (checked on
  every inbound frame including `Ping`/`Pong`, capped on close by
  `min(request_timeout, close_flush_timeout)` when `close_flush_timeout > 0`),
  returning `FailoverRetry` on timeout and never recycling connections with
  pending durable targets.
- **Pooled default ACK level**: In discovery mode, the pool shifts its internal
  default ACK level to `Durable` for Arrow and Polars flushes and direct-writer
  drop commits. Existing C++ wait and flush methods retain `ok` as their
  default argument for backward compatibility; pass
  `questdb::ingress::qwpws_ack_level::durable` explicitly in C++ when waiting
  for replicated durability.
- **Orphan `.sfa` preservation and `sf_dir` isolation**: Orphan drainers never
  write `.failed` quarantine markers on remote, policy, or discovery-protocol
  failures. `DiscoveryRefused`, non-retriable `ManagedHandshakeRefused`, and
  discovery `ProtocolError` retire the orphan slot as terminal with
  `[terminal, preserved]` in a symlink-safe, printable-ASCII `.last_error`
  file while leaving queued `.sfa` rows intact on disk. `Cancelled` stops
  cleanly without writing `.last_error`. Isolate `sf_dir` per cluster and pin
  `discovery_authority` or `discovery_cluster` (plus Rust standalone
  `managed_database_id` / `managed_storage_namespace` pins where needed). After
  a permanent cluster rebuild with a new cluster identity, drain or archive old
  `.sfa` slots before pointing writers at the rebuilt cluster.

## TLS, security isolation, and certificate reload

- **Strict TLS 1.3 on `:9093`**: Discovery connections enforce TLS 1.3 only,
  never export session keys to `SSLKEYLOGFILE`, and prefer `X25519MLKEM768`
  when supported by the active crypto provider (logging a once-per-process
  warning when only classical groups are available).
- **Symmetric cross-plane isolation**:
  - Coordinator `:9093` requests send only the allowlisted headers (`Host`,
    `Upgrade`, `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`,
    UUID v4 `X-Request-ID`, optional `X-QuestDB-Authority`, optional
    `X-QuestDB-Identity`). They never send `Authorization`, static credentials,
    OIDC or `TokenProvider` tokens, or any `X-QWP-*` header, and never follow
    HTTP `3xx` redirects.
  - QuestDB data-plane connections unconditionally disable TLS client
    authentication, never load `discovery_tls_cert` or `discovery_tls_key`,
    verify server certificate SANs strictly against the coordinator-supplied
    `tls_identity` (not the dialed IP or hostname), never send
    `X-QuestDB-Identity` or `X-QuestDB-Authority`, and never follow HTTP `3xx`
    redirects.
- **Split-CA and trust boundary guidance**: When `tls_roots` is omitted,
  data-plane roots fall back to `discovery_tls_roots` unless `tls_ca` selects
  an explicit trust source (`os_roots`, `webpki_roots`, or
  `webpki_and_os_roots`). When `tls_roots_password` is used with a JKS or
  PKCS#12 truststore, configure both `tls_roots` and a PEM
  `discovery_tls_roots`. Using QuestDB authentication with `webpki_roots` or
  `webpki_and_os_roots` in discovery mode logs a once-per-process warning
  recommending a dedicated QuestDB CA (`tls_roots`) and explicit
  `discovery_authority`.
- **Zero-restart certificate reload**: Before each coordinator or data-plane
  reconnect, the client re-reads configured regular TLS files (`<= 1 MiB`
  cert/key, `<= 8 MiB` CA roots or truststore, rejecting FIFOs, pipes, and
  device paths) outside the active-bundle lock using streaming 32-byte SHA-256
  digests and one abortable `min(50 ms, remaining_budget)` retry on transient
  rotation errors. Active state stores no plaintext private keys, and transient
  buffers, decoded keys, and keystore passwords are scrubbed from memory after
  use. On Unix, world-writable (`0666`) keys fail closed, and group- or
  other-readable (`0644`) keys log a 60-second-throttled warning. Dual-CA
  bundles containing an expired CA alongside a valid CA reload cleanly while
  TLS 1.3 enforces peer certificate expiry. Initial startup failures fail
  closed with `TlsError`; subsequent reload errors retain the last working
  bundle and log a 5-second-throttled warning with paths and secrets redacted.
- **mTLS leaf SAN and `X-QuestDB-Identity`**: The client sends the full PEM
  certificate chain and parses SANs strictly from the leaf certificate. If
  `discovery_identity` is omitted, the leaf certificate must contain exactly
  one DNS or URI SAN (ignoring IP and other RFC 5280 SAN types), which is
  re-extracted automatically when the certificate rotates. If
  `discovery_identity` is set, it must match a leaf IP SAN (canonical IP), URI
  SAN (exact bytes), or DNS SAN (ASCII case-insensitive, sending the
  certificate's exact SAN spelling and rejecting ambiguous case-duplicate DNS
  SANs).
- **Operational warnings**: Operational warnings emit strictly printable-ASCII
  `log::warn!` messages prefixed with `questdb: discovery: ` and write nothing
  directly to `stderr`.

## Error codes and Raft history-fork detection

Four additive error codes are appended after existing codes (`0..=39`) across
Rust, C, C++, and Python without renumbering:

| Code | Rust (`questdb::ErrorCode`) | C (`line_sender_error_code` / `questdb_error_*`) | C++ (`questdb::error_code`) | Meaning |
| --- | --- | --- | --- | --- |
| `40` | `DiscoveryUnavailable` | `line_sender_error_discovery_unavailable` / `questdb_error_discovery_unavailable` | `discovery_unavailable` | Coordinator could not reach quorum or return a usable topology within timeout (transient). |
| `41` | `DiscoveryRefused` | `line_sender_error_discovery_refused` / `questdb_error_discovery_refused` | `discovery_refused` | Coordinator refused discovery or authentication (`401`/`403`/`409`, WS `1008`, or non-retryable `mc/1` error). |
| `42` | `NoEligibleServer` | `line_sender_error_no_eligible_server` / `questdb_error_no_eligible_server` | `no_eligible_server` | Valid topology returned, but either no servers were listed or none matched `zone_policy=strict` (target-only exclusions return `RoleMismatch`; readiness is a ranking preference rather than an exclusion). |
| `43` | `ManagedHandshakeRefused` | `line_sender_error_managed_handshake_refused` / `questdb_error_managed_handshake_refused` | `managed_handshake_refused` | QuestDB server refused a managed write upgrade (binding mismatch, stale epoch, `3xx`, or server policy). |

Raft history forks and authority or scope pin mismatches surface as
`ProtocolError` (`22`) with the fork indicator set to `true`:

- Rust: `err.is_raft_history_fork()` (and `err.managed_handshake_refusal()` for
  structured `ManagedHandshakeRefused` fields: `is_retriable()`,
  `status_code()`, `error_code()`, and `mismatch_field()`).
- C: `questdb_error_is_raft_history_fork(const questdb_error* err)` (NULL-safe,
  returns `false` on `NULL`).
- C++: `err.is_raft_history_fork()` on `questdb::error` and derived exceptions.

Across C and C++, `ManagedHandshakeRefused` (`43`) includes the HTTP status
code (when present), retriable flag, sanitized `X-QuestDB-Error-Code`, and
first mismatched binding field in the formatted error message.

## Usage examples

### Rust

Shared pool for managed writes and zone-aware reads, plus a standalone writer
with programmatic scope pins:

```rust ignore
use questdb::ingress::{AckLevel, SenderBuilder, TimestampNanos};
use questdb::{ErrorCode, QuestDb};
use std::time::Duration;

fn main() -> questdb::Result<()> {
    let conf = "wss::discovery=coord1.internal:9093,coord2.internal:9093;\
                discovery_authority=11111111-2222-4333-8444-555555555555;\
                discovery_tls_roots=/etc/questdb/coord-ca.pem;\
                tls_roots=/etc/questdb/qdb-ca.pem;\
                zone=eu-west-1a;zone_policy=prefer;\
                sf_dir=/var/lib/my-app/cluster-a-sf;";

    // Shared pool: shares at most one coordinator watch across senders and readers.
    let db = QuestDb::connect(conf)?;
    {
        let mut sender = db.borrow_sender()?;
        let mut buf = sender.new_buffer();
        buf.table("trades")?
            .symbol("symbol", "BTC-USD")?
            .column_f64("price", 64250.5)?
            .at(TimestampNanos::now())?;
        sender.flush_buffer_and_wait(&mut buf, AckLevel::Durable)?;
    }
    {
        let mut reader = db.borrow_reader()?;
        let mut cursor = reader.execute("SELECT count() FROM trades")?;
        while let Some(_batch) = cursor.next_batch()? {}
    }
    db.close();

    // Standalone writer with optional programmatic database and storage namespace pins.
    let mut standalone = SenderBuilder::from_conf(conf)?
        .managed_database_id("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")?
        .managed_storage_namespace(
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )?
        .build()?;
    if let Err(err) = standalone.wait(AckLevel::Durable, Duration::from_secs(5)) {
        if err.is_raft_history_fork() {
            eprintln!("Raft history fork detected: {err}");
        } else if err.code() == ErrorCode::ManagedHandshakeRefused {
            if let Some(refusal) = err.managed_handshake_refusal() {
                eprintln!(
                    "Managed refusal (status={:?}, retriable={}, code={:?}, field={:?})",
                    refusal.status_code(),
                    refusal.is_retriable(),
                    refusal.error_code(),
                    refusal.mismatch_field(),
                );
            }
        }
    }
    Ok(())
}
```

### C

```c
#include <questdb/egress/qwp_reader.h>
#include <questdb/ingress/qwp_sender.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const char* conf =
        "wss::discovery=coord1.internal:9093,coord2.internal:9093;"
        "discovery_tls_roots=/etc/questdb/coord-ca.pem;"
        "tls_roots=/etc/questdb/qdb-ca.pem;"
        "zone=eu-west-1a;zone_policy=strict;"
        "sender_pool_min=0;";

    questdb_error* err = NULL;
    questdb_db* db = questdb_db_connect(conf, strlen(conf), &err);
    if (!db) {
        size_t len = 0;
        const char* msg = questdb_error_msg(err, &len);
        fprintf(
            stderr,
            "connect failed (code=%d, raft_fork=%d): %.*s\n",
            (int)questdb_error_get_code(err),
            questdb_error_is_raft_history_fork(err) ? 1 : 0,
            (int)len,
            msg);
        questdb_error_free(err);
        return 1;
    }

    qwp_reader* reader = questdb_db_borrow_reader(db, &err);
    if (reader) {
        qwp_reader_close(reader);
    } else if (err) {
        questdb_error_free(err);
    }
    questdb_db_close(db);
    return 0;
}
```

### C++

```cpp
#include <questdb/egress/qwp_reader.hpp>
#include <questdb/ingress/qwp_sender.hpp>
#include <iostream>

int main()
{
    try {
        questdb::pool db{
            "wss::discovery=coord1.internal:9093,coord2.internal:9093;"
            "discovery_tls_roots=/etc/questdb/coord-ca.pem;"
            "tls_roots=/etc/questdb/qdb-ca.pem;"
            "zone=eu-west-1a;zone_policy=prefer;"
            "sf_dir=/var/lib/my-app/cluster-a-sf;"};

        {
            auto sender = db.borrow_sender();
            questdb::ingress::column_chunk chunk{"trades"};
            // Append columns and timestamp, then wait explicitly for replicated durability.
            sender.flush_and_wait(
                chunk, questdb::ingress::qwpws_ack_level::durable);
        }

        {
            auto reader = db.borrow_reader();
            auto cursor = reader.prepare("SELECT count() FROM trades").execute();
            while (auto batch = cursor.next_batch()) {
                (void)batch;
            }
        }
    } catch (const questdb::error& e) {
        if (e.is_raft_history_fork()) {
            std::cerr << "Raft history fork: " << e.what() << '\n';
        } else if (e.code() == questdb::error_code::managed_handshake_refused) {
            std::cerr << "Managed handshake refused: " << e.what() << '\n';
        } else {
            std::cerr << "QuestDB error: " << e.what() << '\n';
        }
        return 1;
    }
    return 0;
}
```

## Related guides

- [Authentication and TLS](SECURITY.md)
- [Threading, delivery, and data considerations](CONSIDERATIONS.md)
- [Compatibility](COMPATIBILITY.md)
- [Use the client from C](C.md)
- [Use the client from C++](CPP.md)
- [Rust crate guide](../questdb-rs/README.md)
