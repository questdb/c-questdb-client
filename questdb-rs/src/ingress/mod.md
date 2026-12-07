# Fast Ingestion of Data into QuestDB

The `ingress` module implements QuestDB's variant of the
[InfluxDB Line Protocol](https://questdb.io/docs/reference/api/ilp/overview/)
(ILP).

To get started:

* Use [`Sender::from_conf()`] to get the [`Sender`] object
* Populate a [`Buffer`] with one or more rows of data
* Send the buffer using [`sender.flush()`](Sender::flush)

```rust no_run
use questdb::{
    Result,
    ingress::{
        Sender,
        Buffer,
        TimestampNanos}};
fn main() -> Result<()> {
   let mut sender = Sender::from_conf("http::addr=localhost:9000;")?;
  let mut buffer = sender.new_buffer();
   buffer
       .table("trades")?
       .symbol("symbol", "ETH-USD")?
       .symbol("side", "sell")?
       .column_f64("price", 2615.54)?
       .column_f64("amount", 0.00044)?
       .at(TimestampNanos::now())?;
   sender.flush(&mut buffer)?;
   Ok(())
}
```

# Configuration String

The easiest way to configure all the available parameters on a line sender is
the configuration string. The general structure is:

```plain
<transport>::addr=host:port;param1=val1;param2=val2;...
```

`transport` can be `http`, `https`, `tcp`, or `tcps`. See the full details on
supported parameters in a dedicated section below.

# Don't Forget to Flush

The sender and buffer objects are entirely decoupled. This means that the sender
won't get access to the data in the buffer until you explicitly call
[`sender.flush(&mut buffer)`](Sender::flush) or a variant. This may lead to a
pitfall where you drop a buffer that still has some data in it, resulting in
permanent data loss.

A common technique is to flush periodically on a timer and/or once the buffer
exceeds a certain size. You can check the buffer's size by the calling
[`buffer.len()`](Buffer::len).

The default `flush()` method clears the buffer after sending its data. If you
want to preserve its contents (for example, to send the same data to multiple
QuestDB instances), call
[`sender.flush_and_keep(&mut buffer)`](Sender::flush_and_keep) instead.

# Error Handling

The supported transport modes handle errors very differently. In a nutshell,
HTTP is much better at error handling.

## TCP

TCP doesn't report errors at all to the sender; instead, the server quietly
disconnects and you'll have to inspect the server logs to get more information
on the reason. When this has happened, the sender transitions into an error
state, and it is permanently unusable. You must drop it and create a new sender.
You can inspect the sender's error state by calling
[`sender.must_close()`](Sender::must_close).

## QWP/UDP

QWP/UDP is a best-effort datagram transport. A `flush()` call sends one or more
UDP datagrams and can report only local socket errors. A successful return does
not guarantee delivery, server-side processing, or flush-level atomicity.

When one logical flush spans multiple datagrams, some datagrams may already
have been emitted before a later send fails. In that case, retrying the same
buffer may duplicate rows that were already sent.

## QWP/WebSocket

QWP/WebSocket is a reliable, in-order transport. Each published frame is
assigned a frame sequence number (FSN) and tracked through a publication
lifecycle until the server acknowledges or rejects it. Transient socket
errors and reconnects are absorbed by the driver and do not surface to the
caller; only server rejections and terminal protocol violations are
reported.

Server rejections are classified as `Retriable`, `RetriableOther`, or
`Terminal`. Retriable rejections (e.g. write error, internal error, unknown
future status) reconnect and replay from the local store-and-forward
watermark. `RetriableOther` is reserved for server states such as
`NOT_WRITABLE`; it uses the same replay path but immediately rotates away
from the read-only endpoint when another configured endpoint is available.
Structured diagnostics are available with
[`sender.poll_qwp_ws_error()`](Sender::poll_qwp_ws_error), or through a
callback installed with
[`SenderBuilder::qwp_ws_error_handler`](SenderBuilder::qwp_ws_error_handler).

Terminal rejections (e.g. schema mismatch, parse error, security error) and
terminal WebSocket protocol violations latch the sender into a
permanently-unusable state. The next `flush()` call returns
  `ErrorCode::ServerRejection` carrying the structured diagnostic, and
  [`sender.must_close()`](Sender::must_close) returns `true`. The sender
  must be dropped and a new one constructed. The buffer passed to that
  final `flush()` is left unmodified, so its contents can be recovered
  before dropping the sender.

`flush()` returns once the frame has been appended to the local publication
log; the FSN is also available via
[`flush_and_get_fsn()`](Sender::flush_and_get_fsn). To wait for the server
to acknowledge every frame published so far, call
[`sender.wait()`](Sender::wait) with the desired
[`AckLevel`](crate::ingress::AckLevel) — the row-major counterpart to the
column-major store-and-forward `wait`.
[`sender.published_fsn()`](Sender::published_fsn),
[`sender.acked_fsn()`](Sender::acked_fsn) and
[`sender.completed_fsn()`](Sender::completed_fsn) provide non-blocking polls;
`completed_fsn` is the only one that can report the server-accepted
([`AckLevel::Ok`](crate::ingress::AckLevel::Ok)) watermark separately from
durable coverage, in background progress mode; in manual progress mode both
report the completed watermark.
[`AckLevel::LocalDurable`](crate::ingress::AckLevel::LocalDurable) needs a
server running `cairo.commit.mode=adaptive` and `request_durable_ack=local`;
[`AckLevel::Durable`](crate::ingress::AckLevel::Durable) needs QuestDB
Enterprise and `request_durable_ack=on`, `replicated`, or `local,replicated`
(which also needs a server running `cairo.commit.mode=adaptive`).
A durable poll or wait the sender was not opened for is rejected;
`acked_fsn` reports the watermark at the sender's configured level and is
never rejected on that account.

A buffer larger than one frame (see
[`sender.effective_frame_cap()`](Sender::effective_frame_cap)) is published as
several frames that the server commits together, one commit per table, when
the server advertised its frame limit, with the queue in memory and with
`sf_dir`. The FSN that such a flush returns is the one of its last frame, and
the server confirms the flush once, at its end. A sender whose server
advertised no frame limit, and one that could not write the symbol file of its
`sf_dir` slot, refuses such a buffer with
[`ErrorCode::BatchTooLarge`](crate::ErrorCode::BatchTooLarge) and sends nothing
of it. A flush that stops after some of its frames were queued fails with
[`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted): the buffer keeps
its rows, and the sender must be replaced. With `sf_dir`, a sender that opens
a slot removes a flush whose last frame was never written: after a process
was killed inside a flush nothing of that flush is sent, so flush the buffer
again. A flush with at least as many rows of one table as the server's
`qwp.max.uncommitted.rows` may have had a part committed, which flushing again
stores twice unless the table has `DEDUP` keys. The memory such a flush needs,
the server's row limit, the timeouts to mind, what a large flush costs with
`sf_dir` and what an older client does with such a slot are in the section
"Row buffers larger than one frame" of the
[Library considerations](https://github.com/questdb/c-questdb-client/blob/main/doc/CONSIDERATIONS.md#row-buffers-larger-than-one-frame).

Configure `sf_dir` to recover the local publication log after reconnects and
producer-process restarts. The default `sf_durability=memory` mode relies on
the OS page cache and does not cover host power loss.
`sf_durability=periodic` checkpoints published mmap data in the background;
`sf_sync_interval_millis` defaults to `5000` in that mode. The interval is a
target cadence rather than a hard recovery-window guarantee because runner
scheduling and storage-sync latency add to it. At a segment boundary,
publication may receive normal store-and-forward backpressure until a
checkpoint makes the segment safe to rotate.

Periodic durability protects the local replay log. It is independent of the
server-side barrier selected by `request_durable_ack`: `local` covers the
server's own disk, `replicated` (or its original name `on`, the only value
servers older than the durability tiers accept) covers replication storage,
and `local,replicated` trims on the replicated acknowledgement. The server
must grant the whole set, so `local,replicated` needs both QuestDB Enterprise
and `cairo.commit.mode=adaptive`, which a replicating primary runs only when
the mode is set explicitly. Configure client and server durability
independently for the failure modes you need to survive.

In `manual` progress mode no background thread observes the transport.
Server-side state — including terminal diagnostics — only becomes visible when the user
calls [`sender.drive_once()`](Sender::drive_once) or any sender method
that drives the transport (such as `flush` or `wait`). As a
consequence, `must_close()` on an otherwise-idle manual sender does not
reflect a terminal diagnostic until the next drive.

## HTTP

HTTP distinguishes between recoverable and non-recoverable errors. For
recoverable ones, it enters a retry loop with exponential backoff, and reports
the error to the caller only after it has exhausted the retry time budget
(configuration parameter: `retry_timeout`).

`sender.flush()` and variant methods communicate the error in the `Result`
return value. The category of the error is signalled through the
[`ErrorCode`](crate::error::ErrorCode) enum, and it's accompanied with an error
message.

After the sender has signalled an error, it remains usable. You can handle the
error as appropriate and continue using it.

# Health Check

The QuestDB server has a "ping" endpoint you can access to see if it's alive,
and confirm the version of the InfluxDB that it is compatible with at a protocol
level.

```shell
curl -I http://localhost:9000/ping
```

Example of the expected response:

```plain
HTTP/1.1 204 OK
Server: questDB/1.0
Date: Fri, 2 Feb 2024 17:09:38 GMT
Transfer-Encoding: chunked
Content-Type: text/plain; charset=utf-8
X-Influxdb-Version: v2.7.4
```

# Configuration Parameters

In the examples below, we'll use configuration strings. We also provide the
[`SenderBuilder`] to programmatically configure the sender. The methods on
[`SenderBuilder`] match one-for-one with the keys in the configuration string.

## Authentication

To establish an
[authenticated](https://questdb.io/docs/reference/api/ilp/overview/#authentication)
and TLS-encrypted connection, use the `https` or `tcps` protocol, and use the
configuration options appropriate for the authentication method.

Here are quick examples of configuration strings for each authentication method
we support:

### HTTP Token Bearer Authentication

```no_run
# use questdb::{Result, ingress::Sender};
# fn main() -> Result<()> {
let mut sender = Sender::from_conf(
    "https::addr=localhost:9000;token=Yfym3fgMv0B9;"
)?;
# Ok(())
# }
```

* `token`: the authentication token

### HTTP Bearer Token via a Provider (rotating / OIDC)

For a token that rotates — such as one obtained by interactive OIDC sign-in —
pass a **token provider** to the builder instead of a fixed `token=` string, so a
long-lived sender keeps working as the token rotates:

```ignore
use std::sync::Arc;
use questdb::oidc::OidcDeviceAuth;
use questdb::ingress::{Protocol, SenderBuilder};

// Interactive OIDC device-flow sign-in (requires the `oidc` feature):
let auth = Arc::new(
    OidcDeviceAuth::from_questdb("https://questdb.example.com:9000").build()?);
auth.sign_in()?;

let mut sender = SenderBuilder::new(Protocol::Https, "questdb.example.com", 9000)
    .http_token_provider({ let auth = Arc::clone(&auth); move || auth.token() })?
    .build()?;
```

A flush normally calls the provider once and reuses the token for its retry
requests. It calls the provider again in two cases, so a provider can run more
than once per flush:

* After a provider failure that can clear on its own, such as a transient
  identity-provider error, the flush calls the provider again with backoff
  until it succeeds or `retry_timeout` expires.
* After the server answers a request with HTTP 401 and its `WWW-Authenticate`
  Bearer challenge names no error, or `invalid_token`, the flush tells the
  provider which token was rejected and calls it again. If the token changed,
  the flush replays the request once with it. This happens at most once per
  flush.

The provider is any `Fn() -> Result<String, E>`; see
[`SenderBuilder::http_token_provider`](crate::ingress::SenderBuilder::http_token_provider)
and the `oidc` module. Prefer this over embedding a token in a
`from_conf(...)` string, which is easily logged or persisted. Mutually exclusive
with `username`/`password`/`token`.

### HTTP Basic Authentication

```no_run
# use questdb::{Result, ingress::Sender};
# fn main() -> Result<()> {
let mut sender = Sender::from_conf(
    "https::addr=localhost:9000;username=testUser1;password=Yfym3fgMv0B9;"
)?;
# Ok(())
# }
```

* `username`: the username
* `password`: the password

### TCP Elliptic Curve Digital Signature Algorithm (ECDSA)

```no_run
# use questdb::{Result, ingress::Sender};
# fn main() -> Result<()> {
let mut sender = Sender::from_conf(
    "tcps::addr=localhost:9009;username=testUser1;token=5UjEA0;token_x=fLKYa9;token_y=bS1dEfy;"
)?;
# Ok(())
# }
```

The four ECDSA components are:

* `username`, aka. _kid_
* `token`, aka. _d_
* `token_x`, aka. _x_
* `token_y`, aka. _y_

### Authentication Timeout

You can specify how long the client should wait for the authentication request
to resolve. The configuration parameter is:

* `auth_timeout` (milliseconds, default 15 seconds)

For QWP/WebSocket configuration strings, the Java-compatible spelling is also
accepted:

* `auth_timeout_ms` (milliseconds, default 15 seconds)

### Owner of Auto-Created Tables

QWP/WebSocket ingestion creates the tables and columns a sender writes that
do not exist yet, and QuestDB Enterprise grants the owner permissions on them
to the principal that created them. `owned_by` names another user, group or
service account to receive them, the way `OWNED BY` does in SQL. The
principal may name itself or one of its groups. The built-in admin may name
any existing user, group or service account except an external user. External
users authenticated with OIDC cannot hold permissions themselves and must name
one of their groups for auto-creation:

```no_run
# use questdb::{Result, ingress::Sender};
# fn main() -> Result<()> {
let mut sender = Sender::from_conf(
    "wss::addr=localhost:9000;token=<OIDC token>;owned_by=fxIngest;"
)?;
# Ok(())
# }
```

The builder equivalent is
[`SenderBuilder::owned_by`](crate::ingress::SenderBuilder::owned_by). The
owner is sent on the WebSocket upgrade of every connection, reconnects and
orphan drainers included. A server that refuses it fails the connection with
[`ErrorCode::AuthError`](crate::ErrorCode::AuthError), naming the server's
reason: QuestDB Open Source refuses every owner, as it cannot set one. If a
server does not confirm the owner, the client rejects that upgrade with
[`ErrorCode::ProtocolVersionError`](crate::ErrorCode::ProtocolVersionError)
rather than write without the owner. A multi-host round fails with that code
only if every configured endpoint answers without a confirmation the sender
requires: the owner's, or that of a durable ACK requested with
`request_durable_ack`. A 401 or 403 from any endpoint ends the round with an
[`ErrorCode::AuthError`](crate::ErrorCode::AuthError), which is terminal
before the sender's first connection and for a pool borrow; once connected, a
store-and-forward sender keeps retrying it. If acquiring a replacement
credential after a 401 fails, the round ends with the token provider's error
instead, ordinarily an
[`ErrorCode::SocketError`](crate::ErrorCode::SocketError) (see
[`ConnectionEventKind::CredentialUnavailable`](crate::ingress::ConnectionEventKind::CredentialUnavailable)).
Otherwise the round's error is retryable: a role or transport error from
another endpoint, or, when a reconnect or pool borrow tried only part of the
list, an [`ErrorCode::SocketError`](crate::ErrorCode::SocketError) naming the
last endpoint it tried and the missing confirmation. Other transports reject
`owned_by`.

## Encryption on the Wire: TLS

To enable TLS on the QuestDB Enterprise server, refer to the [QuestDB Enterprise
TLS documentation](https://questdb.io/docs/operations/tls/).

*Note*: QuestDB Open Source does not support TLS natively. To use TLS with
QuestDB Open Source, use a TLS proxy such as
[HAProxy](http://www.haproxy.org/).

We support several certification authorities (sources of PKI root certificates).
To select one, use the `tls_ca` config option. These are the supported variants:

* `tls_ca=webpki_roots;` use the roots provided in the standard Rust crate
  [webpki-roots](https://crates.io/crates/webpki-roots)

* `tls_ca=os_roots;` use the OS-provided certificate store

* `tls_ca=webpki_and_os_roots;` combine both of the above

* `tls_roots=/path/to/root-ca.pem;` get the root certificates from the specified
  file. Main purpose is for testing with self-signed certificates. _Note:_ this
  automatically sets `tls_ca=pem_file`.

* `tls_roots_password=<secret>;` unlocks a JKS / PKCS#12 keystore named by
  `tls_roots`. QWP/WebSocket (`wss::`) **only** — ILP/TCP and ILP/HTTP read
  unencrypted PEM via rustls and reject this key. With the password set, the
  `tls_roots` file is interpreted as a Java KeyStore (auto-detected: JKS magic
  `0xFEEDFEED`, or PKCS#12 ASN.1 SEQUENCE) and its trusted-certificate entries
  become the rustls root store. Mirrors the Java reference client's
  `tls_roots_password` connect-string key.

See our notes on [how to generate a self-signed
certificate](https://github.com/questdb/c-questdb-client/tree/main/tls_certs).

* `tls_verify=unsafe_off;` tells the QuestDB client to ignore all CA roots and
  accept any server certificate without checking. You can use it as a last
  resort, when you weren't able to apply the above approach with a self-signed
  certificate. You should **never use it in production** as it defeats security
  and allows a man-in-the middle attack.

## HTTP Timeouts

Instead of a fixed timeout value, we use a flexible timeout that depends on the
size of the HTTP request payload (how much data is in the buffer that you're
flushing). You can configure it using two options:

* `request_min_throughput` (bytes per second, default 100 KiB/s): divide the
  payload size by this number to determine for how long to keep sending the
  payload before timing out.
* `request_timeout` (milliseconds, default 10 seconds): additional time
  allowance to account for the fixed latency of the request-response roundtrip.

Finally, the client will keep retrying the request if it experiences errors. You
can configure the total time budget for retrying:

* `retry_timeout` (milliseconds, default 10 seconds)

# Usage Considerations

## Transactional Flush

When using HTTP, you can arrange that each `flush()` call happens within its own
transaction. For this to work, your buffer must contain data that targets only
one table. This is because QuestDB doesn't support multi-table transactions.

In order to ensure in advance that a flush will be transactional, call
[`sender.flush_and_keep_with_flags(&mut buffer, true)`](Sender::flush_and_keep_with_flags).
This call will refuse to flush a buffer if the flush wouldn't be transactional.

With QWP/WebSocket, the rows that one `flush()` brings for a table are one
commit, also when the buffer is larger than one frame and goes out in several
(see [QWP/WebSocket](#qwpwebsocket) above). A flush with rows of several
tables commits each table by itself, and one with at least as many rows of a
table as the server's `qwp.max.uncommitted.rows` is committed in parts.

## When to Choose the TCP Transport?

As discussed above, the TCP transport mode is raw and simplistic: it doesn't
report any errors to the caller (the server just disconnects), has no automatic
retries, requires manual handling of connection failures, and doesn't support
transactional flushing.

However, TCP has a lower overhead than HTTP and it's worthwhile to try out as an
alternative in a scenario where you have a constantly high data rate and/or deal
with a high-latency network connection.

## Array Datatype

The [`Buffer::column_arr`](Buffer::column_arr) method supports efficient ingestion of N-dimensional
arrays using several convenient types:

- native Rust arrays and slices (up to 3-dimensional)
- native Rust vectors (up to 3-dimensional)
- arrays from the [`ndarray`](https://docs.rs/ndarray) crate

You must use protocol version 2 to ingest arrays. The HTTP transport will
automatically enable it as long as you're connecting to an up-to-date QuestDB
server (version 9.0.0 or later), but with TCP you must explicitly specify it in
the configuration string: `protocol_version=2;`.

**Note**: QuestDB server version 9.0.0 or later is required for array support.

## Timestamp Column Name

The InfluxDB Line Protocol (ILP) does not give a name to the designated timestamp,
so if you let this client auto-create the table, it will have the default `timestamp` name.
To use a custom name, say `my_ts`, pre-create the table with the desired
timestamp column name:

To address this, issue a `CREATE TABLE` statement to create the table in advance.
Note the `timestamp(my_ts)` clause at the end specifies the designated timestamp.

```sql
CREATE TABLE IF NOT EXISTS 'trades' (
  symbol SYMBOL capacity 256 CACHE,
  side SYMBOL capacity 256 CACHE,
  price DOUBLE,
  amount DOUBLE,
  my_ts TIMESTAMP
) timestamp (my_ts) PARTITION BY DAY WAL;
```

You can use the `CREATE TABLE IF NOT EXISTS` construct to make sure the table is
created, but without raising an error if the table already exists.

## Sequential Coupling in the Buffer API

The fluent API of [`Buffer`] has sequential coupling: there's a certain order in
which you are expected to call the methods. For ILP, you must write the symbols
before the columns. QWP allows symbols and non-symbol columns in any order. For
both protocols, you must terminate each row by calling either
[`at`](Buffer::at) or [`at_now`](Buffer::at_now). Refer to the [`Buffer`] doc
for the full rules and a flowchart.

## Optimization: Avoid Revalidating Names

The client validates every name you provide. To avoid the redundant CPU work of
re-validating the same names on every row, create pre-validated [`ColumnName`]
and [`TableName`] values:

```no_run
# use questdb::Result;
use questdb::ingress::{
    TableName,
    ColumnName,
    Buffer,
    SenderBuilder,
    TimestampNanos};
# fn main() -> Result<()> {
let mut sender = SenderBuilder::from_conf("https::addr=localhost:9000;")?.build()?;
let mut buffer = sender.new_buffer();
let table_name = TableName::new("trades")?;
let price_name = ColumnName::new("price")?;
buffer.table(table_name)?.column_f64(price_name, 2615.54)?.at(TimestampNanos::now())?;
buffer.table(table_name)?.column_f64(price_name, 39269.98)?.at(TimestampNanos::now())?;
# Ok(())
# }
```

## Handling Optional Data (NULLs)

In QuestDB, `NULL` values are represented by simply omitting the column for that specific row.

To make working with Rust's `Option<T>` ergonomic and keep the fluent builder chain unbroken, the [`Buffer`] API provides `_opt` variants for all column methods (e.g., [`column_str_opt`](Buffer::column_str_opt), [`column_f64_opt`](Buffer::column_f64_opt)).

If the provided value is `Some(v)`, the column is written normally. If the value is `None`, the method acts as a no-op and skips the column.

**Note on ownership:** For types that implement `Copy` (like `i64`, `f64`, `bool`), you can pass the `Option` directly. For heap-allocated types like `String` or `Vec`, use `.as_ref()` or `.as_deref()` to pass a reference without consuming the original value.

```rust no_run
# use questdb::Result;
use questdb::ingress::{Buffer, SenderBuilder, TimestampNanos};

# fn main() -> Result<()> {
  let mut sender = SenderBuilder::from_conf("https::addr=localhost:9000;")?.build()?;
  let mut buffer = sender.new_buffer();
  struct SensorData {
      sensor_id: Option<String>,
      temperature: Option<f64>,
      humidity: Option<f64>,
  }

  let data = SensorData { sensor_id: Some("sensor-1".to_string()), temperature: Some(22.5), humidity: None };

  buffer
      .table("sensors")?
      .symbol("location", "factory-1")?
      // Writes the sensor_id column if it's Some, otherwise skips it (stored as NULL in QuestDB)
      .symbol_opt("sensor_id", data.sensor_id.as_deref())?
      // Writes the temperature column
      .column_f64_opt("temperature", data.temperature)?
      // Silently skips the humidity column (stored as NULL in QuestDB)
      .column_f64_opt("humidity", data.humidity)?
      .at(TimestampNanos::now())?;
#   Ok(())
# }
```

## Decimal Datatype

The [`Buffer::column_dec`](Buffer::column_dec) method supports efficient ingestion of decimal values using several convenient types:

- native Rust String slices
- decimals from the [`rust_decimal`](https://docs.rs/rust_decimal) crate
- decimals from the [`bigdecimal`](https://docs.rs/bigdecimal) crate

You must use protocol version 3 to ingest decimals. The HTTP transport will
automatically enable it as long as you're connecting to an up-to-date QuestDB
server (version 9.2.0 or later), but with TCP you must explicitly specify it in
the configuration string: `protocol_version=3;`.

**Note**: QuestDB server version 9.2.0 or later is required for decimal support.

## Check out the CONSIDERATIONS Document

The [Library
considerations](https://github.com/questdb/c-questdb-client/blob/main/doc/CONSIDERATIONS.md)
document covers these topics:

* Threading
* Differences between the InfluxDB Line Protocol and QuestDB Data Types
* Data Quality
* Client-side checks and server errors
* Flushing
* Row buffers larger than one QWP/WebSocket frame
* Disconnections, data errors and troubleshooting

# Troubleshooting Common Issues

## Infrequent Flushing

If the data doesn't appear in the database in a timely manner, you may not be
calling [`flush()`](Sender::flush) often enough.

## Debug disconnects and inspect errors

If you're using ILP-over-TCP, it doesn't report any errors to the client.
Instead, on error, the server terminates the connection, and logs any error
messages in [server logs](https://questdb.io/docs/troubleshooting/log/).

To inspect or log a buffer's contents before you send it, call
[`buffer.as_bytes()`](Buffer::as_bytes).

This byte-level inspection is only meaningful for ILP buffers. QWP buffers are
encoded into UDP datagrams during [`flush()`](Sender::flush), so
[`buffer.as_bytes()`](Buffer::as_bytes) is not useful there.
