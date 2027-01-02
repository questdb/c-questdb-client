# Connection security

Use an encrypted transport whenever credentials or data cross an untrusted
network. The configuration string selects both the wire protocol and its
security properties.

## Authentication by transport

| Transport | Authentication | Configuration |
| --- | --- | --- |
| ILP/TCP(S) | ECDSA P-256/SHA-256 challenge signing | `username`, `token`, `token_x`, and `token_y` together |
| ILP/HTTP(S) | HTTP Basic (OSS and Enterprise); bearer token (Enterprise) | `username` plus `password`, or `token` alone |
| QWP/WebSocket(S) | HTTP Basic (OSS and Enterprise); bearer token (Enterprise) during WebSocket upgrade | `username` plus `password`, or `token` alone |
| QWP/UDP | None | Authentication settings are rejected |

Follow the [QuestDB Open Source authentication
guide](https://questdb.com/docs/query/rest-api/#authentication-in-questdb-open-source)
for HTTP Basic authentication or the [Enterprise RBAC authentication
guide](https://questdb.com/docs/security/rbac/#authentication)
for bearer tokens and OIDC. Do not combine the authentication forms for one
connection, log configuration strings containing secrets, or commit
credentials to source control. Prefer a secret manager or protected
environment variable and restrict tokens to the intended environment.

Authentication does not encrypt traffic. Pair it with `tcps::`, `https::`, or
`wss::` outside a trusted private network.

## Rotating bearer tokens

A fixed `token` is captured once, and stops working when it expires. For
tokens that rotate -- Microsoft Entra ID managed identities and service
principals, OAuth2 client credentials, an OIDC device flow -- attach a token
provider in code instead. Every HTTP(S) and QWP/WebSocket sender, reader and
pool accepts one, and pulls a token on each (re)connect, or per request for
ILP/HTTP.

- A **refreshing provider** wraps a token *source*, a callback that fetches a
  token and its expiry however you like: Azure Identity, an OAuth2 flow, a
  secrets vault. It caches the token, refreshes it on its own thread at about
  half its lifetime, retries failures with backoff, and refreshes early when a
  server rejects the token with HTTP 401.
- An **application provider** returns the current token itself. Prefer a
  refreshing provider unless you already cache tokens.

When a server answers HTTP 401, the client tells the provider which token was
rejected, pulls again, and retries the same endpoint once if the token changed
-- unless the `WWW-Authenticate` challenge names an error other than
`invalid_token`. A source classifies each failure as retryable (network,
throttling, 5xx) or permanent (missing or wrong configuration); a connect the
caller waits for retries only retryable failures, while background reconnects
retry both. The OIDC device-flow auth classifies none of its failures that
way, so a connect the caller waits for -- a synchronous initial connect, or a
pool borrow with retry -- ends at once even on a transient identity-provider
failure, and retries only an acquisition busy on another thread; an ILP/HTTP
flush retries a transient failure within its `retry_timeout`. No secret ever
appears in errors or logs: at most a token's length and an 8-hex-digit SHA-256
fingerprint.

A rejection can persist: during an identity-provider or signing-key outage a
server answers 401 or 403 even to a fresh token. What happens then depends on
the phase:

- Before a sender's first connection, and for a connect the caller waits for
  (a pool borrow), the connect fails.
- Once connected, a QWP/WebSocket sender keeps reconnecting with capped
  backoff, keeps its unacknowledged data, and reports each failed round as an
  `auth_failed` connection event. Static credentials are treated the same way.
  Close the sender to give up instead.
- An orphan store-and-forward drainer rides out the rejections of a token
  provider's tokens, then gives the slot up for the session: after at least 6
  rejections that have persisted for `min(reconnect_max_duration_millis, 5
  min)`, or after 256. With a static credential it gives the slot up at the
  first rejection. The slot stays on disk, with the reason in its
  `.last_error`, and the next session tries it again.
- An ILP/HTTP flush and a query fail. If a mid-query failover gives up, the
  reader's next query reconnects.

This client selects no provider from a connection string: `token_provider` and
the `azure_*` keys are rejected. Use a provider only over `https::` or `wss::`:
the Rust crate logs a warning, once per process, when one is used without TLS.
See [`token_provider.h`](../include/questdb/token_provider.h),
[`token_provider.hpp`](../include/questdb/token_provider.hpp), the Rust
`questdb::token_provider` module, and
[`token_provider_c_example.c`](../examples/token_provider_c_example.c); for
the OIDC device flow, [`oidc.h`](../include/questdb/oidc.h),
[`oidc.hpp`](../include/questdb/oidc.hpp),
[`oidc_c_example.c`](../examples/oidc_c_example.c) and
[`oidc_cpp_example.cpp`](../examples/oidc_cpp_example.cpp). The
behaviour follows the cross-language dynamic-credential specification
(`design/qwp-token-provider-spec.md` in the Java client).

## Owner of auto-created tables

QWP/WebSocket ingestion creates the tables and columns a sender writes that
do not exist yet, and QuestDB Enterprise grants the owner permissions on them
to the principal that created them. `owned_by` names another user, group or
service account to receive them, the way `OWNED BY` does in SQL. The
principal may name itself or one of its groups. The built-in admin may name
any existing user, group or service account except an external user. External
users, such as Entra ID managed identities authenticated with OIDC, cannot
hold permissions themselves and must name one of their groups for auto-creation:

```text
wss::addr=db.example.com:9000;owned_by=fxIngest;
```

Set it in the connection string, which covers a pool too, or with
`SenderBuilder::owned_by` in Rust, `line_sender_opts_owned_by` in C, or
`opts::owned_by` in C++. The client names the owner on the WebSocket upgrade
of every connection, reconnects, failovers and orphan store-and-forward
drainers included, and the server checks it there:

- An owner the principal may not name fails the connection with HTTP 403: an
  `auth_error` whose message carries the server's reason, such as
  `owned_by refused: fxIngest does not exist`. QuestDB Open Source, and
  Enterprise with access control disabled, cannot set an owner, so they
  refuse every owner the same way.
- A server that predates `owned_by` ignores it. The client rejects that
  upgrade with `protocol_version_error` rather than write without the owner.
  A multi-host round fails with that code only if every configured endpoint
  answers without a confirmation the sender requires: the owner's, or that of a
  durable ACK requested with `request_durable_ack`. A 401 or 403 from any
  endpoint ends the round with `auth_error`, which is terminal before the
  sender's first connection and for a pool borrow; once connected, a
  store-and-forward sender keeps retrying it. If acquiring a replacement
  credential after a 401 fails, the round ends with the token provider's error
  instead, ordinarily `socket_error` (see
  [Rotating bearer tokens](#rotating-bearer-tokens)). Otherwise the round's
  error is retryable. See the [compatibility matrix](COMPATIBILITY.md).

An orphan drainer replays queued data with the adopting sender's credentials
and `owned_by`, not the original publisher's. If the adopter leaves `owned_by`
unset, it requests no owner even if the publisher named one. With
`drain_orphans=on`, use separate `sf_dir` directories for backlogs that must
retain different owners. Distinct `sender_id` values name separate slots but
do not prevent one sender from adopting another's slot.

The server checks the owner again before it creates each table or column: if
the principal may no longer name it, the write is rejected with a security
error and nothing is created. Writing to existing tables and columns needs no
owner. Other transports reject `owned_by`, and the query reader ignores it, so
one connection string serves both directions.

## TLS

The secure schemes are:

- `tcps::` for ILP/TCP;
- `https::` for ILP/HTTP; and
- `wss::` for QWP/WebSocket.

Certificate verification is enabled by default. `tls_ca` selects the trust
source supported by the compiled feature set:

- `webpki_roots` for the bundled public WebPKI roots;
- `os_roots` for the operating-system trust store;
- `webpki_and_os_roots` for both; or
- `pem_file`, with `tls_roots=/path/to/ca.pem`, for a custom CA bundle.

For QWP/WebSocket only, `tls_roots` may instead name a JKS or PKCS#12 trust
store when `tls_roots_password` is supplied. ILP transports accept PEM custom
roots only.

The Rust crate exposes trust sources according to its TLS features. The C ABI
ships the configured Rust TLS implementation; native distributors can disable
the certificate-verification escape hatch with
`-DQUESTDB_ENABLE_INSECURE_SKIP_VERIFY=OFF`.

The C ABI and the Rust crate's default build run TLS on AWS-LC. They offer
the X25519MLKEM768 post-quantum hybrid key exchange first, then the classical
groups: P-384, X25519 and P-256. TLS 1.3 connections also send a key share for
the hybrid, so a server that supports it can select it without a
HelloRetryRequest. The offer does not guarantee the hybrid: the server picks
the group by its own policy, and one that prefers a classical group negotiates
that group instead. Servers without the hybrid, and TLS 1.2 connections,
negotiate a classical group. A Rust build with the `ring-crypto` feature
offers only the classical groups.

A Rust application that installs a process-wide rustls `CryptoProvider`
overrides the crypto feature: TLS then runs on that provider and offers its
groups. To keep the hybrid, install
`rustls::crypto::aws_lc_rs::default_provider()`. The library never installs
a provider itself, and the C ABI offers no way to install one. When the
provider that TLS runs on, an installed one or that of the `ring-crypto`
feature, offers no post-quantum group, the Rust crate logs a warning through
the `log` crate, once per process.

An application that installs a provider should do so at the start of `main`
and check that `install_default()` returned `Ok`: an ILP/HTTP sender and
`OidcDeviceAuth` keep the provider they were created with, and with no
provider installed, rustls' `ClientConfig::builder()` installs one itself, or
panics if rustls' `ring` and `aws-lc-rs` features are both enabled.

AWS-LC clears its random generator at process exit and locks it for good. Every
TLS handshake draws from that generator. After the exit hook has run, a
handshake aborts the process with SIGABRT, except on a thread other than the
exiting one that drew from the generator before the hook: that thread blocks
forever instead. In a C++ program that links the client statically, the CMake
default, the hook can run before the destructors of namespace-scope objects; on
macOS it does. Flush and close TLS senders, readers and pools before `main`
returns, not from such a destructor. There, a flush aborts whenever it needs a
new connection, for example after the server or a proxy closed an idle ILP/HTTP
connection, and its rows are lost. A QWP/WebSocket sender that delivers in the
background, the default, reconnects on its own thread. If that thread has not
yet run a TLS handshake, the reconnect aborts the process. If it has, the
reconnect never finishes: closing the sender, or the pool that holds it, waits
30 seconds for the thread and then abandons it, and the process exits normally
without delivering the sender's unsent rows. A client that uses OIDC is
affected even on plain `http::` or `ws::`: refreshing an expired token opens a
TLS connection to the identity provider, so a flush or reconnect that needs a
fresh token fails in the same way, as does a `device_auth::token()` call that
refreshes. Closing a client whose connection is still open is safe. A Rust
build with the `ring-crypto` feature is not affected.

`tls_verify=unsafe_off` disables certificate and hostname verification. It is
available only when the `insecure-skip-verify` feature was compiled in and is
intended for isolated diagnostics, not production. Install the relevant CA
instead. The certificates under [`tls_certs`](../tls_certs/README.md) are test
fixtures and must not be deployed as production trust material. Coordinator
discovery (`wss::discovery=...`) forbids `tls_verify=unsafe_off`, enforces
TLS 1.3 on `:9093`, isolates coordinator mTLS from QuestDB data-plane
connections, and supports zero-restart certificate reload; see
[Coordinator discovery and managed failover](MANAGED_FAILOVER.md).

## QWP/UDP posture

`udp::` provides neither authentication nor TLS and has no `udps::` form. Its
datagrams are readable and forgeable by any party with network access, and the
protocol cannot verify delivery. Use it only on a controlled, isolated network
segment with appropriate host and network access controls. Use authenticated
`wss::` or `https::` for public or otherwise untrusted paths.

## Examples and API reference

- Rust: [`SenderBuilder`](https://docs.rs/questdb-rs/latest/questdb/ingress/struct.SenderBuilder.html)
- C: [`line_sender_c_example_auth.c`](../examples/line_sender_c_example_auth.c)
  and [`line_sender_c_example_auth_tls.c`](../examples/line_sender_c_example_auth_tls.c)
- C++: [`line_sender_cpp_example_auth.cpp`](../examples/line_sender_cpp_example_auth.cpp)
  and [`line_sender_cpp_example_auth_tls.cpp`](../examples/line_sender_cpp_example_auth_tls.cpp)
