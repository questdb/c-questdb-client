# Operational considerations

The client supports ILP over TCP/HTTP and QWP over UDP/WebSocket. Their
delivery, threading, and error contracts differ; choose a transport based on
the guarantee your application needs.

## Threading and ownership

| Object | Concurrent-use contract |
| --- | --- |
| `questdb_db` / C++ `questdb::pool` / Rust `QuestDb` | Thread-safe for borrow, return, and reap while the owning pool remains open |
| Borrowed QWP sender | Single-threaded; keep it on the borrowing thread until it is returned or dropped |
| Reader, query, cursor, or batch handle | One thread at a time; a reader may move between threads when no operation overlaps |
| Row sender and buffer | One thread at a time |
| Column chunk | One thread at a time; referenced column arrays must remain valid until the flush call returns |

Use one long-lived pool per process or service and take short-lived sender or
reader borrows per unit of work. Do not close the pool while another thread is
borrowing, returning, reaping, or otherwise using the owner handle. Existing
borrows become detached leases after close and must still be returned or
dropped, but cannot start new operations.

The pool does create internal threads by default:

- each active QWP/WebSocket store-and-forward sender may drive delivery in the
  background;
- `pool_reap=auto` runs a reaper for idle pooled connections; and
- configured connection/rejection callbacks are dispatched outside the
  caller's critical path.

Applications that cannot host those threads can select manual QWP progress and
`pool_reap=manual`, then call the documented drive and reap APIs regularly.
Manual progress changes when connection failures and server rejections become
observable, so it must be integrated into the application's event loop.

## Process exit

With TLS or OIDC, flush and close senders, readers and pools before `main`
returns. The C ABI runs TLS on AWS-LC, which locks its random generator at
process exit. In a C++ program that links the client statically, that can
happen before the destructors of namespace-scope objects run. A TLS handshake
after it aborts the process, or, on the background thread of a QWP/WebSocket
sender that already ran a handshake, never finishes: closing that sender then
waits 30 seconds and its unsent rows are not delivered. Such a destructor must
not flush, close or drain a client that may have to open a connection; see
[TLS](SECURITY.md#tls). An OIDC token refresh, whether a client or a
`device_auth::token()` call needs it, opens a TLS connection to the identity
provider, even for a client on plain `http::` or `ws::`.

## Delivery semantics

| Transport | What a successful flush means | Server feedback |
| --- | --- | --- |
| ILP/HTTP(S) | The HTTP write request succeeded | HTTP status and response body report ingestion errors |
| ILP/TCP(S) | Bytes were written to the connection | No per-batch acknowledgement; inspect server logs after disconnects |
| QWP/UDP | Datagrams were handed to the local socket | No acknowledgement; datagrams may be lost, reordered, or partly delivered |
| QWP/WebSocket | The frame was published to the local store-and-forward queue | FSN progress, `ok`, local-durable, and replicated-durable ACK barriers, plus structured rejection events |

For QWP/WebSocket, `flush` is a local publication boundary, not a server
acknowledgement. Use `flush_and_wait` or `wait` when the caller needs a barrier:

- `ok` waits until the server accepts every frame published through that
  sender up to the captured frame-sequence boundary;
- `local_durable` waits until the server has flushed the frames to its own
  disk. It requires a server running `cairo.commit.mode=adaptive` and
  `request_durable_ack=local`. It survives a server power loss, not the loss
  of that disk or a failover to another node;
- `durable` requires QuestDB Enterprise and `request_durable_ack=on`,
  `replicated`, or `local,replicated` (which also needs a server running
  `cairo.commit.mode=adaptive`), and waits until the frames reached
  replication storage, so they survive the loss of the server; and
- neither ACK guarantees that a WAL table row is immediately query-visible.
  WAL application remains asynchronous, so read-after-write workflows should
  poll or otherwise wait for visibility.

ACK timeouts are no-progress deadlines. Published frames remain owned by the
store-and-forward queue and may continue through reconnect and replay.
Transient connection failures and retriable server states are retried;
terminal schema, parse, security, or protocol rejections make that sender
unusable and must be handled explicitly.

With `sf_dir`, the QWP/WebSocket publication log can be recovered after a
producer-process restart. The default `sf_durability=memory` mode relies on the
OS page cache, so it does not protect the newest published frames from host
power loss. Configure
`sf_durability=periodic;sf_sync_interval_millis=5000;` for background
memory-map/file-sync checkpoints. The interval defaults to 5000 ms and is a
target cadence, not a hard upper bound: sender scheduling and storage latency
extend the actual recovery window. If a segment fills before its published
data is durable, rotation waits for a requested checkpoint and publication
sees the normal store-and-forward backpressure response.

In manual QWP progress mode, periodic checkpoints advance only when the
application calls a progress-driving API such as `drive_once` or `wait`.

A periodic checkpoint protects only the client's local replay log.
`request_durable_ack` is orthogonal. It accepts `off` (default), `local`,
`replicated`, `local,replicated`, and `on`. The server must grant the whole
requested set or the connection fails, so `local,replicated` needs both
QuestDB Enterprise and `cairo.commit.mode=adaptive`, which a replicating
Enterprise primary runs only when the mode is set explicitly. With `local` the
sender trims its replay log on the local acknowledgement; with any set that
contains `replicated` it trims only on the replicated one, and
`local_durable` waits are refused. `on` is the original name of the
replicated level: it sends the request every QuestDB Enterprise release
understands, while servers that do not know the explicit names refuse them, so
keep `on` for older servers.

Returning a borrowed QWP sender does not discard already-published frames. For
in-memory store-and-forward, pool shutdown drains best-effort within
`close_flush_timeout`; call `wait` before close when delivery must be confirmed,
or configure `sf_dir` for crash-recoverable disk-backed replay. Never assume
that destroying an unflushed row buffer or column chunk publishes its contents.

## Buffering and backpressure

Batch rows and flush periodically based on elapsed time and data volume.
Flushing every row increases overhead, while unbounded buffers increase memory
use and recovery time.

For ILP, the buffer length is the exact pending encoded byte length. For
QWP/UDP it is a size hint rather than an eventual datagram size. For a
QWP/WebSocket row buffer it is at least the size of the frame a flush encodes,
unless store-and-forward has fallen back to full symbol dictionaries, so a
buffer whose length is within the frame limit fits in one frame.
QWP/WebSocket column and row senders encode frames at publication time and
apply their own store-and-forward limits.

Pool limits (`sender_pool_max`, `query_pool_max`) bound concurrent connections.
At capacity, borrow operations wait up to `acquire_timeout_ms` or fail
immediately when it is zero. Keep borrows short and size these limits against
both application concurrency and server connection capacity.

## Data types and validation

Names and string values must be valid UTF-8; C APIs take explicit lengths and
do not require NUL termination. Table and column names must satisfy QuestDB's
naming rules. Keep a column's type consistent across rows.

For ILP row ingestion, symbols must be added before fields and the designated
timestamp ends a row. Prefer `SYMBOL` for frequently repeated categorical
values and `STRING`/`VARCHAR` for free-form text. The QWP column APIs support a
broader native type set, dictionary-encoded symbols, arrays, and Arrow/Polars
paths; validate equal row counts and keep all borrowed input arrays alive until
the flush returns. QWP rows allow symbol and non-symbol columns in any order
before the designated timestamp.

Client-side validation failures are returned as Rust `Result` errors, C error
out-pointers, or C++ exceptions. Server-side data errors follow the transport
contracts above. See the [QuestDB data type reference](https://questdb.com/docs/reference/sql/datatypes/)
and [server logs](https://questdb.com/docs/troubleshooting/log/) when diagnosing
rejected or disconnected writes.
