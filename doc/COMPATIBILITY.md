# Compatibility

This page records the supported versions and toolchains for the 7.3.0 client
release. It is the repository source of truth; language guides should link here
instead of inventing their own compatibility claims.

## Server compatibility

| Client path | Minimum QuestDB version | Notes |
| --- | --- | --- |
| QWP over WebSocket (`ws::` / `wss::`) | 10.0 | Shared ingestion/query pool, automatic reconnect, `ok` acknowledgements, Arrow, and Polars |
| QWP over UDP (`udp::`) | A server release with QWP/UDP enabled | Best effort; no acknowledgement, authentication, or TLS |
| ILP over HTTP/TCP | Unchanged from the 6.x client | Legacy compatibility transports; QWP additions do not change their server requirements |

Store-and-forward without `sf_dir` splits an oversize chunk into
deferred-commit frames and relies on the server withholding those frames'
acknowledgements until the chunk commits, which first shipped in QuestDB
10.0.0 ([questdb#7366](https://github.com/questdb/questdb/pull/7366)).
QuestDB 9.4.1 through 9.4.3 accept the flag but acknowledge deferred frames,
so a reconnect mid-chunk can silently drop the acknowledged prefix. Those
releases are below the supported floor and must not be used with this client.
A row buffer whose one frame would be above the per-frame cap is sent in
deferred-commit frames in the same way, with and without `sf_dir`, to a server
that advertises its frame limit (`X-QWP-Max-Batch-Size`), and relies on the
same server behaviour; see
[Row buffers larger than one frame](CONSIDERATIONS.md#row-buffers-larger-than-one-frame).

With `sf_dir`, a process that is killed inside such a flush leaves frames in
its slot that no frame commits. This release removes them when it opens the
slot. Client releases 7.0.0 to 7.3.0 do not and would send them, so open such
a slot with this release before an older one reads it; see
[With `sf_dir`](CONSIDERATIONS.md#with-sf_dir).

HTTP Basic authentication and reconnect to one configured endpoint work with
QuestDB Open Source and Enterprise. Bearer-token and OIDC authentication,
multi-host failover, coordinator-backed discovery (`wss::discovery=...`; see
[Coordinator discovery and managed failover](MANAGED_FAILOVER.md)), and
replicated durable acknowledgement (`request_durable_ack=on` or `replicated`)
require QuestDB Enterprise. Local durable acknowledgement
(`request_durable_ack=local`) needs a server running
`cairo.commit.mode=adaptive`, which QuestDB 10.1.0, QuestDB Enterprise 4.1.0
and earlier releases do not have. QuestDB Enterprise 4.1.0 and earlier also
refuse the explicit names `replicated` and `local,replicated`; use `on` with
them.
`local,replicated` needs both: QuestDB Enterprise and
`cairo.commit.mode=adaptive`. QuestDB Enterprise runs a replicating primary in
nosync mode unless `cairo.commit.mode` is set, so set it explicitly.

`owned_by`, which names the owner of the tables and columns a QWP/WebSocket
sender auto-creates, needs QuestDB Enterprise with access control, on a server
that confirms the owner in its `X-QWP-Owned-By` upgrade response
([questdb#8504](https://github.com/questdb/questdb/pull/8504)). With that
support, QuestDB Open Source and Enterprise with access control disabled refuse
every owner with HTTP 403 (`auth_error`). A server without that support ignores
the owner; the client rejects its upgrade rather than write without the owner.
A multi-host connect round returns `protocol_version_error` for this capability
gap only if every configured endpoint reports a protocol-version error. For
example, in a two-host round where an old primary omits the echo, the round
returns `role_mismatch` if the other host is a replica or `socket_error` if
it is unreachable. Both mixed failures remain retryable. If a reconnect or
pool borrow tries only part of the list and each endpoint it tries lacks the
capability, it returns a retryable `socket_error` naming the last endpoint
and its upgrade failure.

Before the server release is published, QWP/WebSocket release qualification
must include a full system-test pass against the approved QuestDB 10.0
release-candidate SHA as well as the current QuestDB development branch. Rerun
the compatibility suite against the exact downloadable 10.0 release artifact
as soon as it exists.

## Build compatibility

| Surface | Minimum or supported version |
| --- | --- |
| Rust toolchain | 1.91.0 |
| C language | C11 |
| C++ language | C++17 |
| CMake | 3.15 |
| Published `questdb-rs` Arrow crate | `>=58, <60` |
| `questdb-rs-ffi` artifact Arrow crate | `=59.0.0` |
| Polars crates | `>=0.52, <0.55` |

Rust 1.91.0 applies to `questdb-rs`, all features advertised on docs.rs, and
the Rust FFI crate used by C and C++. CI also tests current stable, beta, and
nightly Rust.

The published Rust library keeps its compatible Arrow range for downstream
resolution. The unpublished FFI crate used by C/Python artifacts requires
Arrow 59.0.0, and its tracked lockfile pins the complete Arrow implementation
family to that version. Artifact builds use the lockfile so the version-specific
C Data Interface preflight cannot silently resolve a different implementation.

The supported native platforms are Linux, macOS, and Windows. CI covers GCC or
Clang on Linux, Apple Clang on macOS, and the MSVC toolsets installed on the
Microsoft-hosted `windows-2022` and `windows-2025` images. Those names identify
Windows Server images, not MSVC releases; record the compiler version printed
by each final Windows build. The C and C++ client is distributed as source;
releases do not contain pre-built native libraries.

Python, Java, Maven, and a local QuestDB checkout are needed only for the
repository's live-server test harness. They are not runtime dependencies of the
client library.

## Arrow input limits

Arrow data passed through the C, C++, or Python API may carry at most 64 MiB
of field metadata in total across all columns of one batch. A batch over the
limit is rejected with an error and nothing is sent. Earlier releases did not
enforce this limit.

In practice only Polars `Enum` columns come near it, because each one carries
its full category list. That means several million categories in one column,
or a large category list shared by several columns. Cast such columns to
`pl.Categorical` before ingestion.
