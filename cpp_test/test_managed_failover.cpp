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
 ******************************************************************************/

// C and C++ integration tests for slim v1 managed write-failover FFI parity:
//   - Discovery write connect strings (`wss::discovery=...`) across standalone
//     row/SF (`line_sender`), direct column (`qwp_direct_sender`), and pooled
//     (`questdb_db` / `questdb::pool`) entry points in both C and C++.
//   - `ErrorCode::ManagedHandshakeRefused` (43) ABI pinning and formatted
//     ASCII error details (503/500 `unsupported_configuration` non-retriable,
//     429 retriable, 302 redirect, 400 sanitized error code, 101 binding /
//     durable-ack / owned-by mismatches, and pre-dial oversized wire binding).
//   - Discovery write-mode option setter & build security guards (0 sockets
//     opened, zero secret or path echoes).
//   - Saturating borrow retry clamping (`budget_ms == 0` -> 1 attempt;
//     `UINT64_MAX` overflow-safe) across C and C++ pool APIs.
//   - NULL, `(ptr == NULL && len > 0)`, `len > PTRDIFF_MAX`, `err_out == NULL`,
//     and redacted invalid-UTF-8 safety across touched C entry points.
//   - Static `ws::addr=` and `wss::addr=` parity.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "qwp_mock_server.hpp"

#include <questdb/client.h>
#include <questdb/client.hpp>
#include <questdb/ingress/line_sender.h>
#include <questdb/ingress/line_sender.hpp>
#include <questdb/ingress/qwp_sender.h>
#include <questdb/ingress/qwp_sender.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#ifdef _WIN32
#    include <process.h>
#    include <winsock2.h>
#    include <ws2tcpip.h>
#    pragma comment(lib, "Ws2_32.lib")
using test_socket_t = SOCKET;
#    define TEST_INVALID_SOCKET INVALID_SOCKET
#    define test_close_socket(s) ::closesocket(s)
#    define TEST_MSG_NOSIGNAL 0
#    define test_popen _popen
#    define test_pclose _pclose
#    define test_getpid _getpid
#else
#    include <arpa/inet.h>
#    include <netinet/in.h>
#    include <sys/socket.h>
#    include <sys/time.h>
#    include <unistd.h>
using test_socket_t = int;
#    define TEST_INVALID_SOCKET (-1)
#    define test_close_socket(s) ::close(s)
#    ifdef MSG_NOSIGNAL
#        define TEST_MSG_NOSIGNAL MSG_NOSIGNAL
#    else
#        define TEST_MSG_NOSIGNAL 0
#    endif
#    define test_popen popen
#    define test_pclose pclose
#    define test_getpid getpid
#endif

// ---------------------------------------------------------------------------
// Compile-time ABI pinning: discriminants 0..=43 must not shift.
// ---------------------------------------------------------------------------

static_assert(
    line_sender_error_could_not_resolve_addr == 0,
    "error code 0 must not shift");
static_assert(
    line_sender_error_flush_aborted == 39, "error code 39 must not shift");
static_assert(
    line_sender_error_discovery_unavailable == 40,
    "discovery_unavailable must stay 40");
static_assert(
    line_sender_error_discovery_refused == 41,
    "discovery_refused must stay 41");
static_assert(
    line_sender_error_no_eligible_server == 42,
    "no_eligible_server must stay 42");
static_assert(
    line_sender_error_managed_handshake_refused == 43,
    "managed_handshake_refused must stay 43");
static_assert(
    questdb_error_managed_handshake_refused == 43,
    "questdb_error_managed_handshake_refused alias must stay 43");
static_assert(
    static_cast<int>(questdb::error_code::managed_handshake_refused) == 43,
    "C++ managed_handshake_refused must stay 43");
static_assert(
    std::is_same_v<
        questdb::ingress::line_sender_error_code,
        questdb::error_code>,
    "line_sender_error_code must alias questdb::error_code");
static_assert(
    noexcept(std::declval<const questdb::error&>().is_raft_history_fork()),
    "is_raft_history_fork must be noexcept");

using namespace questdb::ingress::literals;

namespace
{

#ifdef _WIN32
struct WinsockGuard
{
    WinsockGuard()
    {
        WSADATA wsa{};
        (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
    }
};
const WinsockGuard g_winsock_guard{};
#endif

inline void set_no_sigpipe([[maybe_unused]] test_socket_t fd)
{
#if defined(SO_NOSIGPIPE)
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

std::string take_err_and_check_code(
    questdb_error*& err,
    line_sender_error_code expected_code,
    bool expected_fork = false)
{
    REQUIRE(err != nullptr);
    std::unique_ptr<questdb_error, decltype(&questdb_error_free)> owned{
        err, &questdb_error_free};
    err = nullptr;
    const auto got_code = ::questdb_error_get_code(owned.get());
    size_t len = 0;
    const char* msg = ::questdb_error_msg(owned.get(), &len);
    REQUIRE(msg != nullptr);
    std::string text{msg, len};
    INFO("error message: " << text);
    CHECK(got_code == expected_code);
    CHECK(::questdb_error_is_raft_history_fork(owned.get()) == expected_fork);
    CHECK(len > 0);
    return text;
}

bool is_all_ascii(std::string_view s)
{
    for (unsigned char c : s)
    {
        if (c > 0x7Fu)
            return false;
    }
    return true;
}

void dummy_conn_event_cb(void*, const questdb_connection_event*)
{
}

using OptsPtr =
    std::unique_ptr<line_sender_opts, decltype(&::line_sender_opts_free)>;
using SenderPtr = std::unique_ptr<line_sender, decltype(&::line_sender_close)>;
using BufferPtr =
    std::unique_ptr<line_sender_buffer, decltype(&::line_sender_buffer_free)>;
using DirectSenderPtr =
    std::unique_ptr<qwp_direct_sender, decltype(&::qwp_direct_sender_free)>;
using ChunkPtr = std::unique_ptr<qwp_chunk, decltype(&::qwp_chunk_free)>;
using DbPtr = std::unique_ptr<questdb_db, decltype(&::questdb_db_close)>;

struct BorrowedSenderGuard
{
    questdb_db* db{nullptr};
    qwp_sender* sender{nullptr};
    bool drop_on_exit{false};

    BorrowedSenderGuard(
        questdb_db* db_in, qwp_sender* sender_in, bool drop_in) noexcept
        : db(db_in)
        , sender(sender_in)
        , drop_on_exit(drop_in)
    {
    }

    ~BorrowedSenderGuard()
    {
        reset();
    }

    void reset() noexcept
    {
        if (db && sender)
        {
            if (drop_on_exit)
                ::questdb_db_drop_sender(db, sender);
            else
                ::questdb_db_return_sender(db, sender);
            sender = nullptr;
        }
    }

    BorrowedSenderGuard(const BorrowedSenderGuard&) = delete;
    BorrowedSenderGuard& operator=(const BorrowedSenderGuard&) = delete;
};

struct BorrowedDirectSenderGuard
{
    questdb_db* db{nullptr};
    qwp_direct_sender* sender{nullptr};
    bool drop_on_exit{false};

    BorrowedDirectSenderGuard(
        questdb_db* db_in, qwp_direct_sender* sender_in, bool drop_in) noexcept
        : db(db_in)
        , sender(sender_in)
        , drop_on_exit(drop_in)
    {
    }

    ~BorrowedDirectSenderGuard()
    {
        reset();
    }

    void reset() noexcept
    {
        if (db && sender)
        {
            if (drop_on_exit)
                ::questdb_db_drop_direct_sender(db, sender);
            else
                ::questdb_db_return_direct_sender(db, sender);
            sender = nullptr;
        }
    }

    BorrowedDirectSenderGuard(const BorrowedDirectSenderGuard&) = delete;
    BorrowedDirectSenderGuard& operator=(const BorrowedDirectSenderGuard&) =
        delete;
};

// ---------------------------------------------------------------------------
// Minimal TCP accept counter proving config guards open 0 sockets.
// ---------------------------------------------------------------------------

class AcceptCounterProbe
{
public:
    AcceptCounterProbe()
    {
        _listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(_listen_fd != TEST_INVALID_SOCKET);
        int one = 1;
        (void)::setsockopt(
            _listen_fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            reinterpret_cast<const char*>(&one),
            sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        REQUIRE(
            ::bind(
                _listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
            0);
        REQUIRE(::listen(_listen_fd, 16) == 0);

        sockaddr_in bound{};
#ifdef _WIN32
        int bound_len = sizeof(bound);
#else
        socklen_t bound_len = sizeof(bound);
#endif
        REQUIRE(
            ::getsockname(
                _listen_fd, reinterpret_cast<sockaddr*>(&bound), &bound_len) ==
            0);
        _port = ntohs(bound.sin_port);

        _thread = std::thread([this]() {
            while (!_stop.load(std::memory_order_acquire))
            {
                test_socket_t c = ::accept(_listen_fd, nullptr, nullptr);
                if (c == TEST_INVALID_SOCKET)
                    break;
                if (!_stop.load(std::memory_order_acquire))
                {
                    _accepted.fetch_add(1, std::memory_order_acq_rel);
                }
                test_close_socket(c);
            }
        });
    }

    ~AcceptCounterProbe()
    {
        _stop.store(true, std::memory_order_release);
        test_socket_t wake = ::socket(AF_INET, SOCK_STREAM, 0);
        if (wake != TEST_INVALID_SOCKET)
        {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(_port);
            (void)::connect(
                wake, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            test_close_socket(wake);
        }
        if (_thread.joinable())
            _thread.join();
        if (_listen_fd != TEST_INVALID_SOCKET)
            test_close_socket(_listen_fd);
    }

    AcceptCounterProbe(const AcceptCounterProbe&) = delete;
    AcceptCounterProbe& operator=(const AcceptCounterProbe&) = delete;

    uint16_t port() const noexcept
    {
        return _port;
    }

    size_t accepted() const noexcept
    {
        return _accepted.load(std::memory_order_acquire);
    }

    // Open and drain one sentinel loopback connection through the accept
    // thread. Because the TCP listen backlog is FIFO and the accept thread
    // increments `_accepted` before closing the socket, observing EOF on the
    // sentinel guarantees every preceding connection attempt has already been
    // accepted and counted.
    size_t sync_and_count_prior()
    {
        test_socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(s != TEST_INVALID_SOCKET);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(_port);
        REQUIRE(
            ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
            0);
        char b = 0;
        (void)::recv(s, &b, 1, 0);
        test_close_socket(s);
        const size_t total = _accepted.load(std::memory_order_acquire);
        REQUIRE(total >= 1);
        return total - 1;
    }

private:
    test_socket_t _listen_fd{TEST_INVALID_SOCKET};
    uint16_t _port{0};
    std::atomic<bool> _stop{false};
    std::atomic<size_t> _accepted{0};
    std::thread _thread;
};

// ---------------------------------------------------------------------------
// Stdlib-only Python 3 loopback TLS 1.3 Mock Managed Cluster:
//   - Coordinator WSS `/v1/discovery` (`mc/1` lookup + watch)
//   - Data-plane WSS `/api/v4/write` (Seam 2 handshake, 0x00 OK + 0x02
//     replicated durable ACK, scripted non-101 refusals and 101 mismatches)
//   - Loopback TCP control port accepting single-line JSON commands.
// Split across small string literals to stay well below MSVC's 16 KiB limit.
// ---------------------------------------------------------------------------

std::string build_mock_cluster_python_script()
{
    static constexpr const char* PART_1 = R"PY(
import base64
import errno
import hashlib
import json
import os
import pathlib
import socket
import ssl
import struct
import sys
import threading
import time

AUTH_ID = "11111111-1111-4111-8111-111111111111"
DB_ID = "22222222-2222-4222-8222-222222222222"
NODE_ID = "33333333-3333-4333-8333-333333333333"
NODE_ID_ALT = "44444444-4444-4444-8444-444444444444"
STORAGE_NS = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
INTENT_DIGEST = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

cert_dir = pathlib.Path(sys.argv[1])
ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ssl_ctx.load_cert_chain(str(cert_dir / "server.crt"), str(cert_dir / "server.key"))

lock = threading.Lock()
stop_event = threading.Event()
state = {
    "generation": 0,
    "dp_port": 0,
    "next_index": 1,
    "coord_default": "active",
    "coord_script": [],
    "dp_mode": "accept",
    "dp_status": 503,
    "dp_reason": "Service Unavailable",
    "dp_error_code_hex": "",
    "dp_mismatch": "epoch",
    "dp_script": [],
    "coord_lookups": 0,
    "dp_dials": 0,
    "coord_forbidden": False,
    "dp_forbidden": False,
    "last_dp_auth": "",
    "dp_data_frames": 0,
}

def b64url_unpadded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

def ws_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")

def read_exact_until_stop(sock, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        try:
            chunk = sock.recv(n - len(out))
        except (socket.timeout, ssl.SSLWantReadError):
            if stop_event.is_set():
                raise EOFError("stopped")
            continue
        if not chunk:
            raise EOFError("eof")
        out.extend(chunk)
    return bytes(out)

def read_http_req(sock) -> str:
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        b = sock.recv(1)
        if not b:
            raise EOFError("eof")
        buf.extend(b)
        if len(buf) > 32768:
            raise ValueError("too big")
    return buf.decode("utf-8", errors="replace")

def parse_headers(req: str):
    hdrs = {}
    for line in req.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return hdrs

def read_ws_frame(sock):
    try:
        b0 = sock.recv(1)
    except (socket.timeout, ssl.SSLWantReadError):
        return None
    if not b0:
        raise EOFError("eof")
    b1 = read_exact_until_stop(sock, 1)
    opcode = b0[0] & 0x0F
    masked = (b1[0] & 0x80) != 0
    length = b1[0] & 0x7F
    if length == 126:
        length = struct.unpack("!H", read_exact_until_stop(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", read_exact_until_stop(sock, 8))[0]
    mask = read_exact_until_stop(sock, 4) if masked else None
    payload = bytearray(read_exact_until_stop(sock, length)) if length else bytearray()
    if mask is not None:
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)

def write_ws_frame(sock, opcode: int, payload: bytes):
    out = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        out.append(n)
    elif n <= 65535:
        out.append(126)
        out.extend(struct.pack("!H", n))
    else:
        out.append(127)
        out.extend(struct.pack("!Q", n))
    out.extend(payload)
    sock.sendall(bytes(out))
)PY";

    static constexpr const char* PART_2 = R"PY(
def make_binding_obj(dp_port: int, epoch: int = 1, node_id: str = NODE_ID, extra_path: str = ""):
    return {
        "active_intent": {"intent_digest": INTENT_DIGEST, "operation_id": "op-1"},
        "database_id": DB_ID,
        "endpoint_revision": "1",
        "epoch": str(epoch),
        "grant": {
            "operation_id": "op-1",
            "order": "1",
            "owner": {"generation": "1", "node_id": node_id},
        },
        "qwp_origin": f"wss://127.0.0.1:{dp_port}/{extra_path}",
        "scope": {
            "authority_id": AUTH_ID,
            "cluster": "prod",
            "storage_namespace": STORAGE_NS,
        },
        "tls_identity": "localhost",
    }

def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))

def make_projection(dp_port: int, reply: str):
    if reply == "active":
        binding = make_binding_obj(dp_port)
        return {
            "primary": {"binding": binding, "outcome": "active"},
            "servers": [{
                "endpoint_revision": "1",
                "generation": "1",
                "node_id": NODE_ID,
                "qwp_origin": f"wss://127.0.0.1:{dp_port}/",
                "read_ready": True,
                "role": "primary",
                "tls_identity": "localhost",
                "zone": None,
            }],
        }
    if reply == "oversized_binding":
        huge = "a" * 4200
        binding = make_binding_obj(dp_port, extra_path=huge)
        return {
            "primary": {"binding": binding, "outcome": "active"},
            "servers": [{
                "endpoint_revision": "1",
                "generation": "1",
                "node_id": NODE_ID,
                "qwp_origin": f"wss://127.0.0.1:{dp_port}/{huge}",
                "read_ready": True,
                "role": "primary",
                "tls_identity": "localhost",
                "zone": None,
            }],
        }
    if reply == "binding_refused":
        return {"primary": {"outcome": "binding_refused", "reason": "catchup_refused"}, "servers": []}
    return {"primary": {"outcome": "no_active", "reason": "boot_pending"}, "servers": []}

def make_cursor(index: int):
    return {
        "authority_id": AUTH_ID,
        "database_id": DB_ID,
        "index": str(index),
        "leader_id": "1",
        "term": "1",
    }

def qwp_ok_frame(seq: int, table: str, txn: int) -> bytes:
    tb = table.encode("utf-8")
    return struct.pack("<BQHH", 0x00, seq, 1, len(tb)) + tb + struct.pack("<q", txn)

def qwp_durable_ack_frame(table: str, txn: int) -> bytes:
    tb = table.encode("utf-8")
    return struct.pack("<BHH", 0x02, 1, len(tb)) + tb + struct.pack("<q", txn)

def graceful_close_tls(tls_sock, raw_sock):
    deadline = time.monotonic() + 0.2
    sock_for_drain = raw_sock
    if tls_sock is not None:
        try:
            tls_sock.settimeout(0.2)
            unwrapped = tls_sock.unwrap()
            if unwrapped is not None:
                sock_for_drain = unwrapped
        except Exception:
            pass
    try:
        sock_for_drain.shutdown(socket.SHUT_WR)
    except Exception:
        pass
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            sock_for_drain.settimeout(rem)
            chunk = sock_for_drain.recv(256)
            if not chunk:
                break
        except Exception:
            break

def handle_coord(raw_sock, conn_gen):
    tls_sock = None
    try:
        raw_sock.settimeout(2.0)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_side=True)
        req = read_http_req(tls_sock)
        hdrs = parse_headers(req)
        saw_forbidden = any(k == "authorization" or k.startswith("x-qwp-") for k in hdrs)
        with lock:
            if state["generation"] != conn_gen:
                return
            if saw_forbidden:
                state["coord_forbidden"] = True
        ws_key = hdrs.get("sec-websocket-key")
        if not ws_key:
            return
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {ws_accept(ws_key)}\r\n"
            f"X-QuestDB-Authority: {AUTH_ID}\r\n\r\n"
        )
        tls_sock.sendall(resp.encode("ascii"))
        tls_sock.settimeout(0.1)
        while not stop_event.is_set():
            frame = read_ws_frame(tls_sock)
            if frame is None:
                continue
            op, payload = frame
            if op == 0x09:
                write_ws_frame(tls_sock, 0x0A, payload)
                continue
            if op == 0x08:
                break
            if op != 0x01:
                continue
            msg = json.loads(payload.decode("utf-8"))
            req_id = msg.get("request_id", "1")
            payload_obj = msg.get("payload")
            if not isinstance(payload_obj, dict) or "resume_after" not in payload_obj:
                with lock:
                    if state["generation"] != conn_gen:
                        break
                    state["coord_lookups"] += 1
                    reply = state["coord_script"].pop(0) if state["coord_script"] else state["coord_default"]
                    idx = state["next_index"]
                    state["next_index"] += 1
                    dp_port = state["dp_port"]
                body = canonical_json({
                    "cursor": make_cursor(idx),
                    "format": "mc/1",
                    "outcome": "ok",
                    "projection": make_projection(dp_port, reply),
                    "reason": "none",
                    "request_id": req_id,
                })
                write_ws_frame(tls_sock, 0x01, body.encode("utf-8"))
                graceful_close_tls(tls_sock, raw_sock)
                break
            else:
                with lock:
                    if state["generation"] != conn_gen:
                        break
                    idx = state["next_index"]
                    state["next_index"] += 1
                    dp_port = state["dp_port"]
                    reply = state["coord_default"]
                body = canonical_json({
                    "cursor": make_cursor(idx),
                    "format": "mc/1",
                    "kind": "snapshot",
                    "projection": make_projection(dp_port, reply),
                    "request_id": req_id,
                })
                write_ws_frame(tls_sock, 0x01, body.encode("utf-8"))
    except Exception:
        pass
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        try:
            raw_sock.close()
        except Exception:
            pass
)PY";

    static constexpr const char* PART_3 = R"PY(
def handle_dp(raw_sock, conn_gen):
    tls_sock = None
    try:
        raw_sock.settimeout(2.0)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_side=True)
        req = read_http_req(tls_sock)
        hdrs = parse_headers(req)
        saw_forbidden = any(k in ("x-questdb-identity", "x-questdb-authority") for k in hdrs)
        with lock:
            if state["generation"] != conn_gen:
                return
            if saw_forbidden:
                state["dp_forbidden"] = True
            state["last_dp_auth"] = hdrs.get("authorization", "")
            step = state["dp_script"].pop(0) if state["dp_script"] else None
            if step is not None:
                dp_mode = step.get("mode", "accept")
                dp_status = step.get("status", state["dp_status"])
                dp_reason = step.get("reason", state["dp_reason"])
                dp_error_code_hex = step.get("error_code_hex", "")
                dp_mismatch = step.get("mismatch", state["dp_mismatch"])
            else:
                dp_mode = state["dp_mode"]
                dp_status = state["dp_status"]
                dp_reason = state["dp_reason"]
                dp_error_code_hex = state["dp_error_code_hex"]
                dp_mismatch = state["dp_mismatch"]
            dp_port = state["dp_port"]
        ws_key = hdrs.get("sec-websocket-key")
        if not ws_key:
            return
        acc = ws_accept(ws_key)
        if dp_mode == "reject":
            resp = bytearray(f"HTTP/1.1 {dp_status} {dp_reason}\r\n".encode("ascii"))
            if dp_error_code_hex:
                resp.extend(b"X-QuestDB-Error-Code: ")
                resp.extend(bytes.fromhex(dp_error_code_hex))
                resp.extend(b"\r\n")
            resp.extend(b"Content-Length: 0\r\n\r\n")
            tls_sock.sendall(bytes(resp))
            graceful_close_tls(tls_sock, raw_sock)
            return
        if dp_mode == "mismatch_101":
            echoed = hdrs.get("x-qwp-managed-binding", "")
            fmt_hdr = "X-QWP-Managed-Format: mc/1\r\n"
            dur_hdr = "X-QWP-Durable-Ack: enabled\r\n"
            own_hdr = ""
            if dp_mismatch == "epoch":
                echoed = b64url_unpadded(canonical_json(make_binding_obj(dp_port, epoch=2)).encode("utf-8"))
            elif dp_mismatch == "node_id":
                echoed = b64url_unpadded(canonical_json(make_binding_obj(dp_port, node_id=NODE_ID_ALT)).encode("utf-8"))
            elif dp_mismatch == "durable_ack":
                dur_hdr = "X-QWP-Durable-Ack: local\r\n"
            elif dp_mismatch == "managed_format":
                fmt_hdr = ""
            elif dp_mismatch == "owned_by":
                own_hdr = "X-QWP-Owned-By: wrong_owner\r\n"
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {acc}\r\n"
                f"{fmt_hdr}{dur_hdr}"
                f"X-QWP-Managed-Binding: {echoed}\r\n"
                f"{own_hdr}\r\n"
            )
            tls_sock.sendall(resp.encode("ascii"))
            graceful_close_tls(tls_sock, raw_sock)
            return
        binding = hdrs.get("x-qwp-managed-binding", "")
        if not binding or hdrs.get("x-qwp-managed-format") != "mc/1" or hdrs.get("x-qwp-request-durable-ack") != "true":
            tls_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nX-QuestDB-Error-Code: invalid_message\r\nContent-Length: 0\r\n\r\n")
            graceful_close_tls(tls_sock, raw_sock)
            return
        own_line = f"X-QWP-Owned-By: {hdrs['x-qwp-owned-by']}\r\n" if "x-qwp-owned-by" in hdrs else ""
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {acc}\r\n"
            "X-QWP-Managed-Format: mc/1\r\n"
            "X-QWP-Durable-Ack: enabled\r\n"
            f"X-QWP-Managed-Binding: {binding}\r\n"
            f"{own_line}"
            "X-QWP-Version: 1\r\n\r\n"
        )
        tls_sock.sendall(resp.encode("ascii"))
        tls_sock.settimeout(0.1)
        seq = 0
        while not stop_event.is_set():
            frame = read_ws_frame(tls_sock)
            if frame is None:
                continue
            op, payload = frame
            if op == 0x09:
                write_ws_frame(tls_sock, 0x0A, payload)
            elif op == 0x08:
                break
            elif op == 0x02:
                with lock:
                    if state["generation"] != conn_gen:
                        break
                    state["dp_data_frames"] += 1
                txn = seq + 1
                write_ws_frame(tls_sock, 0x02, qwp_ok_frame(seq, "trades", txn))
                write_ws_frame(tls_sock, 0x02, qwp_durable_ack_frame("trades", txn))
                seq += 1
    except Exception:
        pass
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        try:
            raw_sock.close()
        except Exception:
            pass

def accept_loop(srv_sock, handler, count_dial: bool):
    while not stop_event.is_set():
        try:
            conn, _ = srv_sock.accept()
        except Exception:
            break
        if stop_event.is_set():
            conn.close()
            break
        with lock:
            conn_gen = state["generation"]
            if count_dial:
                state["dp_dials"] += 1
        t = threading.Thread(target=handler, args=(conn, conn_gen), daemon=True)
        t.start()

def set_reuseaddr(sock):
    if os.name != "nt":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

RETRY_BIND_ERRNOS = {errno.EADDRINUSE, errno.EACCES, 10013, 10048}
RETRY_BIND_WINERRORS = {10013, 10048}

def bind_dual_loopback():
    for _ in range(32):
        v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        set_reuseaddr(v4)
        v4.bind(("127.0.0.1", 0))
        v4.listen(64)
        port = v4.getsockname()[1]
        if not getattr(socket, "has_ipv6", False):
            return v4, None, port
        v6 = None
        try:
            v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            set_reuseaddr(v6)
            if hasattr(socket, "IPV6_V6ONLY"):
                v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(("::1", port))
            v6.listen(64)
            return v4, v6, port
        except OSError as exc:
            if v6 is not None:
                v6.close()
            if exc.errno in RETRY_BIND_ERRNOS or getattr(exc, "winerror", None) in RETRY_BIND_WINERRORS:
                v4.close()
                continue
            return v4, None, port
    v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    set_reuseaddr(v4)
    v4.bind(("127.0.0.1", 0))
    v4.listen(64)
    return v4, None, v4.getsockname()[1]

coord_srv, coord_srv6, coord_port = bind_dual_loopback()

dp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
set_reuseaddr(dp_srv)
dp_srv.bind(("127.0.0.1", 0))
dp_srv.listen(64)
dp_port = dp_srv.getsockname()[1]
state["dp_port"] = dp_port

ctrl_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
set_reuseaddr(ctrl_srv)
ctrl_srv.bind(("127.0.0.1", 0))
ctrl_srv.listen(16)
ctrl_port = ctrl_srv.getsockname()[1]

t_coord = threading.Thread(target=accept_loop, args=(coord_srv, handle_coord, False), daemon=True)
t_dp = threading.Thread(target=accept_loop, args=(dp_srv, handle_dp, True), daemon=True)
t_coord.start()
if coord_srv6 is not None:
    threading.Thread(target=accept_loop, args=(coord_srv6, handle_coord, False), daemon=True).start()
t_dp.start()

sys.stdout.write(f"{coord_port} {dp_port} {ctrl_port}\n")
sys.stdout.flush()

while not stop_event.is_set():
    try:
        conn, _ = ctrl_srv.accept()
    except Exception:
        break
    try:
        line = b""
        while not line.endswith(b"\n"):
            ch = conn.recv(1024)
            if not ch:
                break
            line += ch
        cmd = json.loads(line.decode("utf-8"))
        c = cmd.get("cmd")
        reply = {"ok": True}
        with lock:
            if c == "set":
                for k in ("coord_default", "coord_script", "dp_mode", "dp_status", "dp_reason", "dp_error_code_hex", "dp_mismatch", "dp_script"):
                    if k in cmd:
                        state[k] = cmd[k]
            elif c == "reset":
                state["generation"] += 1
                state["coord_lookups"] = 0
                state["dp_dials"] = 0
                state["coord_forbidden"] = False
                state["dp_forbidden"] = False
                state["last_dp_auth"] = ""
                state["dp_data_frames"] = 0
                state["coord_script"] = []
                state["dp_script"] = []
            elif c == "stats":
                reply = {
                    "coord_lookups": state["coord_lookups"],
                    "dp_dials": state["dp_dials"],
                    "coord_forbidden": state["coord_forbidden"],
                    "dp_forbidden": state["dp_forbidden"],
                    "last_dp_auth": state["last_dp_auth"],
                    "dp_data_frames": state["dp_data_frames"],
                }
            elif c == "quit":
                stop_event.set()
        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
    except Exception:
        pass
    finally:
        conn.close()

for host, port in (("127.0.0.1", coord_port), ("127.0.0.1", dp_port)):
    try:
        s = socket.create_connection((host, port), timeout=0.2)
        s.close()
    except Exception:
        pass
if coord_srv6 is not None:
    try:
        s = socket.create_connection(("::1", coord_port), timeout=0.2)
        s.close()
    except Exception:
        pass
    coord_srv6.close()
coord_srv.close()
dp_srv.close()
ctrl_srv.close()
os._exit(0)
)PY";

    std::string out;
    out.reserve(
        std::strlen(PART_1) + std::strlen(PART_2) + std::strlen(PART_3));
    out += PART_1;
    out += PART_2;
    out += PART_3;
    return out;
}

std::string hex_encode(std::string_view raw)
{
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2);
    for (unsigned char b : raw)
    {
        out.push_back(HEX[(b >> 4) & 0x0Fu]);
        out.push_back(HEX[b & 0x0Fu]);
    }
    return out;
}

struct ClusterStats
{
    size_t coord_lookups{0};
    size_t dp_dials{0};
    bool coord_forbidden{false};
    bool dp_forbidden{false};
    std::string last_dp_auth;
    size_t dp_data_frames{0};
};

size_t find_json_value_start(const std::string& json, const char* key)
{
    const std::string needle = std::string{"\""} + key + "\":";
    const size_t pos = json.find(needle);
    REQUIRE(pos != std::string::npos);
    size_t i = pos + needle.size();
    while (i < json.size() && json[i] == ' ')
        ++i;
    REQUIRE(i < json.size());
    return i;
}

size_t parse_json_uint(const std::string& json, const char* key)
{
    return static_cast<size_t>(
        std::stoull(json.substr(find_json_value_start(json, key))));
}

bool parse_json_bool(const std::string& json, const char* key)
{
    return json.compare(find_json_value_start(json, key), 4, "true") == 0;
}

std::string parse_json_string(const std::string& json, const char* key)
{
    size_t i = find_json_value_start(json, key);
    REQUIRE(json[i] == '"');
    ++i;
    const size_t end = json.find('"', i);
    REQUIRE(end != std::string::npos);
    return json.substr(i, end - i);
}

class MockManagedCluster
{
public:
    MockManagedCluster()
    {
        static std::atomic<uint64_t> counter{0};
        const std::filesystem::path this_file{__FILE__};
        const std::filesystem::path cert_dir =
            this_file.parent_path().parent_path() / "tls_certs";
        REQUIRE(std::filesystem::exists(cert_dir / "server_rootCA.pem"));
        _ca_path = (cert_dir / "server_rootCA.pem").generic_string();

        const auto id = counter.fetch_add(1, std::memory_order_relaxed);
        _script_path = std::filesystem::temp_directory_path() /
                       ("qdb_managed_mock_" + std::to_string(test_getpid()) +
                        "_" + std::to_string(id) + ".py");
        {
            std::ofstream ofs(_script_path, std::ios::binary | std::ios::trunc);
            REQUIRE(ofs.good());
            const std::string script = build_mock_cluster_python_script();
            ofs.write(
                script.data(), static_cast<std::streamsize>(script.size()));
            REQUIRE(ofs.good());
        }

        const std::string cert_arg = cert_dir.generic_string();
        const std::string script_arg = _script_path.generic_string();
        if (!launch("python3", script_arg, cert_arg))
        {
            REQUIRE(launch("python", script_arg, cert_arg));
        }
    }

    ~MockManagedCluster()
    {
        if (_ctrl_port != 0)
        {
            (void)send_ctrl_nothrow(R"({"cmd":"quit"})");
        }
        if (_pipe != nullptr)
        {
            (void)test_pclose(_pipe);
            _pipe = nullptr;
        }
        std::error_code ec;
        std::filesystem::remove(_script_path, ec);
    }

    MockManagedCluster(const MockManagedCluster&) = delete;
    MockManagedCluster& operator=(const MockManagedCluster&) = delete;

    uint16_t coord_port() const noexcept
    {
        return _coord_port;
    }

    uint16_t dp_port() const noexcept
    {
        return _dp_port;
    }

    const std::string& ca_path() const noexcept
    {
        return _ca_path;
    }

    std::string conf(const std::string& extra = {}) const
    {
        return "wss::discovery=localhost:" + std::to_string(_coord_port) +
               ";tls_roots=" + _ca_path + ";" + extra;
    }

    void reset()
    {
        (void)send_ctrl(R"({"cmd":"reset"})");
    }

    void set_coord_default(std::string_view reply)
    {
        (void)send_ctrl(
            std::string{R"({"cmd":"set","coord_default":")"} +
            std::string{reply} + R"("})");
    }

    void set_coord_script(const std::vector<std::string>& replies)
    {
        std::string payload = R"({"cmd":"set","coord_script":[)";
        for (size_t i = 0; i < replies.size(); ++i)
        {
            if (i > 0)
                payload += ',';
            payload += '"';
            payload += replies[i];
            payload += '"';
        }
        payload += "]}";
        (void)send_ctrl(payload);
    }

    void set_dp_accept()
    {
        (void)send_ctrl(R"({"cmd":"set","dp_mode":"accept"})");
    }

    void set_dp_reject(
        uint16_t status,
        std::string_view reason,
        std::string_view error_code_raw = {})
    {
        std::ostringstream oss;
        oss << R"({"cmd":"set","dp_mode":"reject","dp_status":)" << status
            << R"(,"dp_reason":")" << reason << R"(","dp_error_code_hex":")"
            << hex_encode(error_code_raw) << R"("})";
        (void)send_ctrl(oss.str());
    }

    void set_dp_mismatch_101(std::string_view kind)
    {
        (void)send_ctrl(
            std::string{
                R"({"cmd":"set","dp_mode":"mismatch_101","dp_mismatch":")"} +
            std::string{kind} + R"("})");
    }

    void set_dp_script_reject_then_accept(
        uint16_t status,
        std::string_view reason,
        std::string_view error_code_raw = {})
    {
        std::ostringstream oss;
        oss << R"({"cmd":"set","dp_script":[{"mode":"reject","status":)"
            << status << R"(,"reason":")" << reason << R"(","error_code_hex":")"
            << hex_encode(error_code_raw) << R"("},{"mode":"accept"}]})";
        (void)send_ctrl(oss.str());
    }

    void set_dp_script_mismatch_then_accept(std::string_view kind)
    {
        (void)send_ctrl(
            std::string{
                R"({"cmd":"set","dp_script":[{"mode":"mismatch_101","mismatch":")"} +
            std::string{kind} + R"("},{"mode":"accept"}]})");
    }

    ClusterStats stats()
    {
        const std::string reply = send_ctrl(R"({"cmd":"stats"})");
        ClusterStats s{};
        s.coord_lookups = parse_json_uint(reply, "coord_lookups");
        s.dp_dials = parse_json_uint(reply, "dp_dials");
        s.coord_forbidden = parse_json_bool(reply, "coord_forbidden");
        s.dp_forbidden = parse_json_bool(reply, "dp_forbidden");
        s.last_dp_auth = parse_json_string(reply, "last_dp_auth");
        s.dp_data_frames = parse_json_uint(reply, "dp_data_frames");
        return s;
    }

private:
    bool launch(
        const char* python_bin,
        const std::string& script_arg,
        const std::string& cert_arg)
    {
        const std::string cmd = std::string{python_bin} + " -u \"" +
                                script_arg + "\" \"" + cert_arg + "\"";
        _pipe = test_popen(cmd.c_str(), "r");
        if (_pipe == nullptr)
            return false;
        char line[128]{};
        if (std::fgets(line, sizeof(line), _pipe) == nullptr)
        {
            (void)test_pclose(_pipe);
            _pipe = nullptr;
            return false;
        }
        unsigned int c = 0;
        unsigned int d = 0;
        unsigned int k = 0;
        std::istringstream iss{line};
        if (!(iss >> c >> d >> k) || c == 0 || d == 0 || k == 0 || c > 65535u ||
            d > 65535u || k > 65535u)
        {
            (void)test_pclose(_pipe);
            _pipe = nullptr;
            return false;
        }
        _coord_port = static_cast<uint16_t>(c);
        _dp_port = static_cast<uint16_t>(d);
        _ctrl_port = static_cast<uint16_t>(k);
        return true;
    }

    std::optional<std::string> send_ctrl_nothrow(
        const std::string& json_line) noexcept
    {
        test_socket_t fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd == TEST_INVALID_SOCKET)
            return std::nullopt;
        set_no_sigpipe(fd);

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(_ctrl_port);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) !=
            0)
        {
            test_close_socket(fd);
            return std::nullopt;
        }

        const std::string wire = json_line + "\n";
        size_t sent = 0;
        while (sent < wire.size())
        {
#ifdef _WIN32
            const int n = ::send(
                fd,
                wire.data() + sent,
                static_cast<int>(wire.size() - sent),
                TEST_MSG_NOSIGNAL);
#else
            const ssize_t n = ::send(
                fd, wire.data() + sent, wire.size() - sent, TEST_MSG_NOSIGNAL);
#endif
            if (n <= 0)
            {
                test_close_socket(fd);
                return std::nullopt;
            }
            sent += static_cast<size_t>(n);
        }

        std::string out;
        char buf[512];
        while (out.find('\n') == std::string::npos)
        {
#ifdef _WIN32
            const int n = ::recv(fd, buf, static_cast<int>(sizeof(buf)), 0);
#else
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
#endif
            if (n <= 0)
                break;
            out.append(buf, static_cast<size_t>(n));
        }
        test_close_socket(fd);
        return out;
    }

    std::string send_ctrl(const std::string& json_line)
    {
        auto reply = send_ctrl_nothrow(json_line);
        REQUIRE(reply.has_value());
        return std::move(*reply);
    }

    std::filesystem::path _script_path;
    std::string _ca_path;
    FILE* _pipe{nullptr};
    uint16_t _coord_port{0};
    uint16_t _dp_port{0};
    uint16_t _ctrl_port{0};
};

struct CapturedConnEvents
{
    std::mutex mu;
    std::condition_variable cv;
    bool saw_connected{false};
    std::string connected_host;
    std::string connected_port;
};

void capture_conn_event_cb(void* user_data, const questdb_connection_event* ev)
{
    if (!user_data || !ev)
        return;
    auto* cap = static_cast<CapturedConnEvents*>(user_data);
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock{cap->mu};
        if (ev->kind == questdb_connection_event_connected)
        {
            cap->saw_connected = true;
            cap->connected_host.assign(ev->host ? ev->host : "", ev->host_len);
            cap->connected_port.assign(ev->port ? ev->port : "", ev->port_len);
            notify = true;
        }
    }
    if (notify)
        cap->cv.notify_all();
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Discovery write activation across row/SF, direct column, and pool APIs.
// ---------------------------------------------------------------------------

TEST_CASE(
    "discovery write connect strings activate row, direct column, and pool "
    "entry points in C and C++")
{
    MockManagedCluster cluster{};
    cluster.set_coord_default("active");
    cluster.set_dp_accept();

    // 1a. C standalone line_sender_from_conf + line_sender_opts_from_conf ->
    // line_sender_build, token isolation from :9093, and LocalDurable reject.
    {
        cluster.reset();
        const std::string conf = cluster.conf("connect_timeout=5000;");
        const line_sender_utf8 view{conf.size(), conf.c_str()};
        questdb_error* err = nullptr;

        OptsPtr opts{
            ::line_sender_opts_from_conf(view, &err), &::line_sender_opts_free};
        REQUIRE(err == nullptr);
        REQUIRE(opts != nullptr);
        const line_sender_utf8 tok =
            QDB_UTF8_LITERAL("MANAGED_ROW_BEARER_TOKEN_11");
        REQUIRE(::line_sender_opts_token(opts.get(), tok, &err));
        CHECK(err == nullptr);

        SenderPtr sender{
            ::line_sender_build(opts.get(), &err), &::line_sender_close};
        opts.reset();
        REQUIRE(err == nullptr);
        REQUIRE(sender != nullptr);

        BufferPtr buf{
            ::line_sender_buffer_new_for_sender(sender.get()),
            &::line_sender_buffer_free};
        REQUIRE(buf != nullptr);
        const line_sender_table_name tbl = QDB_TABLE_NAME_LITERAL("trades");
        const line_sender_column_name col = QDB_COLUMN_NAME_LITERAL("price");
        REQUIRE(::line_sender_buffer_table(buf.get(), tbl, &err));
        REQUIRE(::line_sender_buffer_column_i64(buf.get(), col, 42, &err));
        REQUIRE(::line_sender_buffer_at_now(buf.get(), &err));
        REQUIRE(::line_sender_flush(sender.get(), buf.get(), &err));
        REQUIRE(
            ::line_sender_qwpws_wait(
                sender.get(), qwpws_ack_level_durable, 5000, &err));
        CHECK(err == nullptr);

        // LocalDurable wait is forbidden in discovery mode -> InvalidApiCall.
        CHECK_FALSE(
            ::line_sender_qwpws_wait(
                sender.get(), qwpws_ack_level_local_durable, 1000, &err));
        take_err_and_check_code(err, line_sender_error_invalid_api_call);

        buf.reset();
        sender.reset();

        const auto st = cluster.stats();
        CHECK(st.coord_lookups >= 1);
        CHECK(st.dp_dials >= 1);
        CHECK(st.dp_data_frames >= 1);
        CHECK_FALSE(st.coord_forbidden);
        CHECK_FALSE(st.dp_forbidden);
        CHECK(st.last_dp_auth == "Bearer MANAGED_ROW_BEARER_TOKEN_11");
    }

    // 1b. C++ standalone line_sender::from_conf and opts::from_conf.
    {
        cluster.reset();
        const std::string conf =
            cluster.conf("token=CPP_ROW_TOK_22;connect_timeout=5000;");
        auto sender = questdb::ingress::line_sender::from_conf(conf);
        auto buf = questdb::ingress::line_sender_buffer::qwp_ws();
        buf.table("trades"_tn).column("price"_cn, int64_t{7}).at_now();
        sender.flush(buf);
        sender.wait(
            questdb::ingress::qwpws_ack_level::durable,
            std::chrono::milliseconds{5000});

        bool local_threw = false;
        try
        {
            sender.wait(
                questdb::ingress::qwpws_ack_level::local_durable,
                std::chrono::milliseconds{1000});
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            local_threw = true;
            CHECK(e.code() == questdb::error_code::invalid_api_call);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(local_threw);

        const auto st = cluster.stats();
        CHECK_FALSE(st.coord_forbidden);
        CHECK_FALSE(st.dp_forbidden);
        CHECK(st.last_dp_auth == "Bearer CPP_ROW_TOK_22");
        CHECK(st.dp_data_frames >= 1);
    }

    // 1c. C standalone direct column sender (from_conf and from_opts).
    {
        cluster.reset();
        const std::string conf =
            cluster.conf("token=DIRECT_COL_TOK_33;connect_timeout=5000;");
        questdb_error* err = nullptr;
        DirectSenderPtr ds{
            ::qwp_direct_sender_from_conf(conf.c_str(), conf.size(), &err),
            &::qwp_direct_sender_free};
        REQUIRE(err == nullptr);
        REQUIRE(ds != nullptr);

        ChunkPtr chunk{::qwp_chunk_new("trades", 6, &err), &::qwp_chunk_free};
        REQUIRE(err == nullptr);
        REQUIRE(chunk != nullptr);
        const int64_t vals[] = {101, 202};
        const int64_t ts[] = {1000, 2000};
        REQUIRE(
            ::qwp_chunk_column_i64(
                chunk.get(), "price", 5, vals, 2, nullptr, &err));
        REQUIRE(::qwp_chunk_at_micros(chunk.get(), ts, 2, &err));
        REQUIRE(::qwp_direct_sender_flush(ds.get(), chunk.get(), &err));
        REQUIRE(
            ::qwp_direct_sender_commit(
                ds.get(), qwpws_ack_level_durable, &err));
        CHECK(err == nullptr);

        CHECK_FALSE(
            ::qwp_direct_sender_commit(
                ds.get(), qwpws_ack_level_local_durable, &err));
        take_err_and_check_code(err, line_sender_error_invalid_api_call);

        chunk.reset();
        ds.reset();

        // Also activate through qwp_direct_sender_from_opts.
        const line_sender_utf8 view{conf.size(), conf.c_str()};
        OptsPtr opts{
            ::line_sender_opts_from_conf(view, &err), &::line_sender_opts_free};
        REQUIRE(err == nullptr);
        REQUIRE(opts != nullptr);
        DirectSenderPtr ds2{
            ::qwp_direct_sender_from_opts(opts.get(), &err),
            &::qwp_direct_sender_free};
        opts.reset();
        REQUIRE(err == nullptr);
        REQUIRE(ds2 != nullptr);
        ds2.reset();

        const auto st = cluster.stats();
        CHECK_FALSE(st.coord_forbidden);
        CHECK_FALSE(st.dp_forbidden);
        CHECK(st.last_dp_auth == "Bearer DIRECT_COL_TOK_33");
        CHECK(st.dp_data_frames >= 1);
    }

    // 1d. C and C++ pooled writers (questdb_db_connect_ex with event handler,
    // questdb_db_connect_with_event_handler, questdb_db_connect_with_handlers,
    // borrow_sender, borrow_direct_sender, and questdb::pool).
    {
        cluster.reset();
        const std::string conf = cluster.conf(
            "token=POOL_WRITE_TOK_44;query_pool_min=0;sender_pool_min=1;"
            "pool_reap=manual;connect_timeout=5000;");

        // Declare cap BEFORE db so RAII always closes db (joining the
        // connection-event dispatcher thread) before cap is destroyed even if
        // a REQUIRE throws.
        CapturedConnEvents cap{};
        questdb_db_connect_options opts{};
        ::questdb_db_connect_options_init(&opts, sizeof(opts));
        opts.event_callback = &capture_conn_event_cb;
        opts.event_user_data = &cap;

        questdb_error* err = nullptr;
        DbPtr db{
            ::questdb_db_connect_ex(conf.c_str(), conf.size(), &opts, &err),
            &::questdb_db_close};
        REQUIRE(err == nullptr);
        REQUIRE(db != nullptr);

        {
            BorrowedSenderGuard ps{
                db.get(), ::questdb_db_borrow_sender(db.get(), &err), false};
            REQUIRE(err == nullptr);
            REQUIRE(ps.sender != nullptr);
            ChunkPtr chunk{
                ::qwp_chunk_new("trades", 6, &err), &::qwp_chunk_free};
            REQUIRE(chunk != nullptr);
            const int64_t vals[] = {9};
            const int64_t ts[] = {3000};
            REQUIRE(
                ::qwp_chunk_column_i64(
                    chunk.get(), "price", 5, vals, 1, nullptr, &err));
            REQUIRE(::qwp_chunk_at_micros(chunk.get(), ts, 1, &err));
            REQUIRE(
                ::qwp_sender_flush_chunk_and_wait(
                    ps.sender, chunk.get(), qwpws_ack_level_durable, &err));
            CHECK(err == nullptr);
        }

        {
            BorrowedDirectSenderGuard pds{
                db.get(),
                ::questdb_db_borrow_direct_sender(db.get(), &err),
                false};
            REQUIRE(err == nullptr);
            REQUIRE(pds.sender != nullptr);
        }

        {
            std::unique_lock<std::mutex> lock{cap.mu};
            cap.cv.wait_for(lock, std::chrono::seconds{5}, [&]() {
                return cap.saw_connected;
            });
        }

        db.reset();

        {
            std::lock_guard<std::mutex> lock{cap.mu};
            CHECK(cap.saw_connected);
            CHECK(cap.connected_host == "127.0.0.1");
            CHECK(cap.connected_port == std::to_string(cluster.dp_port()));
        }

        // Verify questdb_db_connect_with_event_handler and _with_handlers.
        {
            DbPtr db_ev{
                ::questdb_db_connect_with_event_handler(
                    conf.c_str(),
                    conf.size(),
                    &dummy_conn_event_cb,
                    nullptr,
                    0,
                    &err),
                &::questdb_db_close};
            REQUIRE(err == nullptr);
            REQUIRE(db_ev != nullptr);
        }

        {
            DbPtr db_h{
                ::questdb_db_connect_with_handlers(
                    conf.c_str(),
                    conf.size(),
                    &dummy_conn_event_cb,
                    nullptr,
                    0,
                    nullptr,
                    nullptr,
                    0,
                    &err),
                &::questdb_db_close};
            REQUIRE(err == nullptr);
            REQUIRE(db_h != nullptr);
        }

        // C++ questdb::pool write activation.
        questdb::pool pool{conf};
        auto borrowed = pool.borrow_sender();
        auto buf = borrowed.new_buffer();
        buf.table("trades"_tn).column("price"_cn, int64_t{55}).at_now();
        borrowed.flush_and_wait(
            buf, questdb::ingress::qwpws_ack_level::durable);

        const auto st = cluster.stats();
        CHECK_FALSE(st.coord_forbidden);
        CHECK_FALSE(st.dp_forbidden);
        CHECK(st.last_dp_auth == "Bearer POOL_WRITE_TOK_44");
    }

    // 1e. Coordinator BindingRefused -> fail-fast DiscoveryRefused (41) with 0
    // data-plane dials.
    {
        cluster.set_coord_default("binding_refused");
        cluster.set_dp_accept();
        cluster.reset();
        const std::string conf = cluster.conf("connect_timeout=5000;");
        const line_sender_utf8 view{conf.size(), conf.c_str()};
        questdb_error* err = nullptr;
        CHECK(::line_sender_from_conf(view, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_refused);
        const auto st = cluster.stats();
        CHECK(st.dp_dials == 0);
    }
}

// ---------------------------------------------------------------------------
// 2. ErrorCode::ManagedHandshakeRefused (43) formatted error details.
// ---------------------------------------------------------------------------

TEST_CASE(
    "error_code::managed_handshake_refused (43) formats refusal details across "
    "C and C++")
{
    MockManagedCluster cluster{};
    cluster.set_coord_default("active");

    const std::string conf = cluster.conf("connect_timeout=5000;");
    // 1,200 ms gives cold Debug TLS 1.3 handshakes ample headroom to perform
    // >= 2 lookup+dial retry rounds while still expiring promptly with code 43
    // on persistent retriable refusals.
    const std::string short_conf = cluster.conf("connect_timeout=1200;");
    const line_sender_utf8 conf_view{conf.size(), conf.c_str()};
    const line_sender_utf8 short_view{short_conf.size(), short_conf.c_str()};
    questdb_error* err = nullptr;

    // 2a. Non-retriable 503 unsupported_configuration -> code 43, 1 dial,
    // verified across C row, C direct column, C++ line_sender, and C++ pool.
    {
        cluster.set_dp_reject(
            503, "Service Unavailable", "unsupported_configuration");
        cluster.reset();

        CHECK(::line_sender_from_conf(conf_view, &err) == nullptr);
        const std::string msg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(is_all_ascii(msg));
        CHECK(msg.find("status=503") != std::string::npos);
        CHECK(msg.find("retriable=false") != std::string::npos);
        CHECK(
            msg.find("error_code=unsupported_configuration") !=
            std::string::npos);
        CHECK(cluster.stats().dp_dials == 1);

        cluster.reset();
        CHECK(
            ::qwp_direct_sender_from_conf(conf.c_str(), conf.size(), &err) ==
            nullptr);
        const std::string dmsg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(dmsg.find("status=503") != std::string::npos);
        CHECK(dmsg.find("retriable=false") != std::string::npos);
        CHECK(cluster.stats().dp_dials == 1);

        // C++ line_sender::from_conf surfaces
        // error_code::managed_handshake_refused.
        cluster.reset();
        bool cpp_sender_threw = false;
        try
        {
            (void)questdb::ingress::line_sender::from_conf(conf);
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            cpp_sender_threw = true;
            CHECK(e.code() == questdb::error_code::managed_handshake_refused);
            CHECK(e.code() == line_sender_error_managed_handshake_refused);
            CHECK_FALSE(e.is_raft_history_fork());
            const std::string what_str{e.what()};
            CHECK(what_str.find("status=503") != std::string::npos);
            CHECK(what_str.find("retriable=false") != std::string::npos);
        }
        CHECK(cpp_sender_threw);
        CHECK(cluster.stats().dp_dials == 1);

        // C++ questdb::pool surfaces error_code::managed_handshake_refused.
        cluster.reset();
        const std::string pool_conf = cluster.conf(
            "query_pool_min=0;sender_pool_min=1;connect_timeout=5000;");
        bool cpp_pool_threw = false;
        try
        {
            questdb::pool p{pool_conf};
            (void)p;
        }
        catch (const questdb::error& e)
        {
            cpp_pool_threw = true;
            CHECK(e.code() == questdb::error_code::managed_handshake_refused);
            CHECK_FALSE(e.is_raft_history_fork());
            const std::string what_str{e.what()};
            CHECK(what_str.find("status=503") != std::string::npos);
            CHECK(
                what_str.find("error_code=unsupported_configuration") !=
                std::string::npos);
        }
        CHECK(cpp_pool_threw);
        CHECK(cluster.stats().dp_dials == 1);
    }

    // 2b. Non-retriable 500 unsupported_configuration -> code 43, 1 dial.
    {
        cluster.set_dp_reject(
            500, "Internal Server Error", "unsupported_configuration");
        cluster.reset();

        CHECK(::line_sender_from_conf(conf_view, &err) == nullptr);
        const std::string msg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(is_all_ascii(msg));
        CHECK(msg.find("status=500") != std::string::npos);
        CHECK(msg.find("retriable=false") != std::string::npos);
        CHECK(
            msg.find("error_code=unsupported_configuration") !=
            std::string::npos);
        CHECK(cluster.stats().dp_dials == 1);
    }

    // 2c. Retriable 429 overloaded: deterministic [429, Accept] recovery with
    // fresh coordinator lookup, plus persistent 429 budget exhaustion -> 43.
    {
        cluster.set_dp_accept();
        cluster.reset();
        cluster.set_dp_script_reject_then_accept(
            429, "Too Many Requests", "overloaded");

        SenderPtr recovered{
            ::line_sender_from_conf(conf_view, &err), &::line_sender_close};
        REQUIRE(err == nullptr);
        REQUIRE(recovered != nullptr);
        recovered.reset();
        const auto st = cluster.stats();
        CHECK(st.coord_lookups == 2);
        CHECK(st.dp_dials == 2);
    }
    {
        cluster.set_dp_reject(429, "Too Many Requests", "overloaded");
        cluster.reset();

        CHECK(::line_sender_from_conf(short_view, &err) == nullptr);
        const std::string msg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(is_all_ascii(msg));
        CHECK(msg.find("status=429") != std::string::npos);
        CHECK(msg.find("retriable=true") != std::string::npos);
        CHECK(msg.find("error_code=overloaded") != std::string::npos);
        CHECK(cluster.stats().coord_lookups >= 2);
    }

    // 2d. Non-retriable 302 redirect -> code 43, 1 dial, never followed.
    {
        cluster.set_dp_reject(302, "Found", "redirect_blocked");
        cluster.reset();

        CHECK(::line_sender_from_conf(conf_view, &err) == nullptr);
        const std::string msg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(msg.find("status=302") != std::string::npos);
        CHECK(msg.find("retriable=false") != std::string::npos);
        CHECK(msg.find("error_code=redirect_blocked") != std::string::npos);
        CHECK(cluster.stats().dp_dials == 1);
    }

    // 2e. Non-retriable 400 with dirty non-ASCII + >128B X-QuestDB-Error-Code
    // -> sanitized printable ASCII capped at 128 bytes.
    {
        std::string dirty = "invalid_msg_";
        dirty.push_back(static_cast<char>(0xC3));
        dirty.push_back(static_cast<char>(0xA9));
        dirty.push_back('_');
        dirty.append(180, 'z');
        cluster.set_dp_reject(400, "Bad Request", dirty);
        cluster.reset();

        CHECK(::line_sender_from_conf(conf_view, &err) == nullptr);
        const std::string msg = take_err_and_check_code(
            err, line_sender_error_managed_handshake_refused);
        CHECK(is_all_ascii(msg));
        CHECK(msg.find("status=400") != std::string::npos);
        CHECK(msg.find("retriable=false") != std::string::npos);
        const size_t ec_pos = msg.find("error_code=");
        REQUIRE(ec_pos != std::string::npos);
        const size_t val_start = ec_pos + 11;
        const size_t val_end = msg.find_first_of(",]", val_start);
        const std::string ec_val = msg.substr(
            val_start,
            val_end == std::string::npos ? std::string::npos
                                         : (val_end - val_start));
        CHECK(ec_val.rfind("invalid_msg__", 0) == 0);
        CHECK(ec_val.size() == 128);
        CHECK(cluster.stats().dp_dials == 1);
    }

    // 2f. Retriable HTTP 101 mismatches: deterministic recovery on epoch
    // mismatch, plus persistent refusal details for all 5 mismatch kinds.
    {
        cluster.set_dp_accept();
        cluster.reset();
        cluster.set_dp_script_mismatch_then_accept("epoch");
        SenderPtr recovered{
            ::line_sender_from_conf(conf_view, &err), &::line_sender_close};
        REQUIRE(err == nullptr);
        REQUIRE(recovered != nullptr);
        recovered.reset();
        const auto st = cluster.stats();
        CHECK(st.coord_lookups == 2);
        CHECK(st.dp_dials == 2);
    }
    {
        struct MismatchCase
        {
            const char* kind;
            const char* extra_conf;
            const char* expected_error_code;
            const char* expected_mismatch_field;
        };
        static constexpr MismatchCase kMismatchCases[] = {
            {"epoch",
             "connect_timeout=1200;",
             "error_code=binding_mismatch",
             "mismatch_field=epoch"},
            {"node_id",
             "connect_timeout=1200;",
             "error_code=binding_mismatch",
             "mismatch_field=grant.owner.node_id"},
            {"durable_ack",
             "connect_timeout=1200;",
             "error_code=durable_ack_not_enabled",
             nullptr},
            {"managed_format",
             "connect_timeout=1200;",
             "error_code=missing_managed_format",
             nullptr},
            {"owned_by",
             "owned_by=alice;connect_timeout=1200;",
             "error_code=owned_by_mismatch",
             nullptr},
        };

        for (const auto& tc : kMismatchCases)
        {
            CAPTURE(tc.kind);
            cluster.set_dp_mismatch_101(tc.kind);
            cluster.reset();
            const std::string case_conf = cluster.conf(tc.extra_conf);
            const line_sender_utf8 case_view{
                case_conf.size(), case_conf.c_str()};
            CHECK(::line_sender_from_conf(case_view, &err) == nullptr);
            const std::string msg = take_err_and_check_code(
                err, line_sender_error_managed_handshake_refused);
            CHECK(msg.find("status=101") != std::string::npos);
            CHECK(msg.find("retriable=true") != std::string::npos);
            CHECK(msg.find(tc.expected_error_code) != std::string::npos);
            if (tc.expected_mismatch_field != nullptr)
            {
                CHECK(
                    msg.find(tc.expected_mismatch_field) != std::string::npos);
            }
        }
    }

    // 2g. Pre-dial oversized wire binding fails closed before opening any
    // data-plane socket (`dp_dials == 0`).
    {
        cluster.set_coord_default("oversized_binding");
        cluster.set_dp_accept();
        cluster.reset();

        CHECK(::line_sender_from_conf(conf_view, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_protocol_error);
        CHECK(cluster.stats().dp_dials == 0);
    }

    // 2h. Direct C++ questdb::error_code::managed_handshake_refused enum/ABI
    // bridge check (pre-dial ManagedHandshakeRefused is unreachable over the
    // wire because decode_primary_projection caps canonical JSON at 4,096 B
    // and MAX_RESPONSE_HEADER_BYTES is compile-time 32,768).
    {
        const questdb::error local_refusal{
            questdb::error_code::managed_handshake_refused,
            "Managed QWP handshake refused before dial"};
        CHECK(
            local_refusal.code() ==
            questdb::error_code::managed_handshake_refused);
        CHECK(
            local_refusal.code() ==
            line_sender_error_managed_handshake_refused);
        CHECK_FALSE(local_refusal.is_raft_history_fork());
        CHECK(std::string_view{local_refusal.what()}.size() > 0);
    }
}

// ---------------------------------------------------------------------------
// 3. Discovery write-mode setter and build security guards (0 sockets opened).
// ---------------------------------------------------------------------------

TEST_CASE(
    "discovery write-mode setter and build guards open zero sockets and redact "
    "secrets")
{
    AcceptCounterProbe probe{};
    const std::string base_conf =
        "wss::discovery=127.0.0.1:" + std::to_string(probe.port()) +
        ";connect_timeout=500;";
    const line_sender_utf8 base_view{base_conf.size(), base_conf.c_str()};
    questdb_error* err = nullptr;

    // Detect insecure-skip-verify compile feature via a static wss:: opts.
    const line_sender_utf8 static_wss =
        QDB_UTF8_LITERAL("wss::addr=127.0.0.1:9000;");
    OptsPtr probe_opts{
        ::line_sender_opts_from_conf(static_wss, &err),
        &::line_sender_opts_free};
    REQUIRE(err == nullptr);
    REQUIRE(probe_opts != nullptr);
    const bool has_insecure_skip_verify =
        ::line_sender_opts_tls_verify(probe_opts.get(), false, &err);
    if (!has_insecure_skip_verify)
    {
        take_err_and_check_code(err, line_sender_error_invalid_api_call);
    }
    else
    {
        CHECK(err == nullptr);
    }
    probe_opts.reset();

    // 3a. Live discovery opts setter guards.
    {
        OptsPtr opts{
            ::line_sender_opts_from_conf(base_view, &err),
            &::line_sender_opts_free};
        REQUIRE(err == nullptr);
        REQUIRE(opts != nullptr);

        // manual progress -> ConfigError; background remains valid.
        CHECK_FALSE(
            ::line_sender_opts_qwpws_progress(
                opts.get(), LINE_SENDER_QWPWS_PROGRESS_MANUAL, &err));
        take_err_and_check_code(err, line_sender_error_config_error);
        CHECK(
            ::line_sender_opts_qwpws_progress(
                opts.get(), LINE_SENDER_QWPWS_PROGRESS_BACKGROUND, &err));
        CHECK(err == nullptr);

        // tls_verify(false) -> ConfigError with feature, InvalidApiCall
        // without.
        CHECK_FALSE(::line_sender_opts_tls_verify(opts.get(), false, &err));
        take_err_and_check_code(
            err,
            has_insecure_skip_verify ? line_sender_error_config_error
                                     : line_sender_error_invalid_api_call);
        CHECK(::line_sender_opts_tls_verify(opts.get(), true, &err));
        CHECK(err == nullptr);

        // Zero timeouts -> ConfigError; UINT64_MAX -> overflow-safe Ok.
        CHECK_FALSE(::line_sender_opts_auth_timeout(opts.get(), 0, &err));
        take_err_and_check_code(err, line_sender_error_config_error);
        CHECK(
            ::line_sender_opts_auth_timeout(
                opts.get(), std::numeric_limits<uint64_t>::max(), &err));
        CHECK(err == nullptr);

        CHECK_FALSE(::line_sender_opts_request_timeout(opts.get(), 0, &err));
        take_err_and_check_code(err, line_sender_error_config_error);
        CHECK(
            ::line_sender_opts_request_timeout(
                opts.get(), std::numeric_limits<uint64_t>::max(), &err));
        CHECK(err == nullptr);

        // Programmatic tls_roots_password without both explicit root paths
        // fails at line_sender_build and qwp_direct_sender_from_opts without
        // opening sockets or echoing the password.
        const line_sender_utf8 pw = QDB_UTF8_LITERAL("SECRET_KS_PW_901");
        CHECK(::line_sender_opts_tls_roots_password(opts.get(), pw, &err));
        CHECK(err == nullptr);

        CHECK(::line_sender_build(opts.get(), &err) == nullptr);
        {
            const std::string msg =
                take_err_and_check_code(err, line_sender_error_config_error);
            CHECK(msg.find("SECRET_KS_PW_901") == std::string::npos);
        }

        CHECK(::qwp_direct_sender_from_opts(opts.get(), &err) == nullptr);
        {
            const std::string msg =
                take_err_and_check_code(err, line_sender_error_config_error);
            CHECK(msg.find("SECRET_KS_PW_901") == std::string::npos);
        }
    }

    // 3b. C++ opts::from_conf setter guards.
    {
        auto cpp_opts = questdb::ingress::opts::from_conf(base_conf);

        bool manual_threw = false;
        try
        {
            cpp_opts.qwp_ws_progress(questdb::ingress::qwp_ws_progress::manual);
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            manual_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
        }
        CHECK(manual_threw);

        bool tls_threw = false;
        try
        {
            cpp_opts.tls_verify(false);
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            tls_threw = true;
            CHECK(
                e.code() == (has_insecure_skip_verify
                                 ? questdb::error_code::config_error
                                 : questdb::error_code::invalid_api_call));
        }
        CHECK(tls_threw);

        bool req_zero_threw = false;
        try
        {
            cpp_opts.request_timeout(0);
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            req_zero_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
        }
        CHECK(req_zero_threw);

        bool auth_zero_threw = false;
        try
        {
            cpp_opts.auth_timeout(0);
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            auth_zero_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
        }
        CHECK(auth_zero_threw);
    }

    // 3c. Forbidden discovery write connect strings across all write entry
    // points with secret and path redaction checks.
    const std::string p = std::to_string(probe.port());
    const std::vector<std::string> bad_configs = {
        "ws::discovery=127.0.0.1:" + p + ";token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";request_durable_ack=off;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";request_durable_ack=local;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";request_durable_ack=local,replicated;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";qwp_ws_progress=manual;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";connect_timeout=0;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";request_timeout=0;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";auth_timeout=0;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";durable_ack_keepalive_interval_millis=0;"
            "token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";path=/custom;token=GUARD_TOK_SECRET_77;",
        "wss::discovery=127.0.0.1:" + p +
            ";tls_roots=/secret/ks.p12;tls_roots_password=GUARD_TOK_SECRET_77;",
    };

    for (const auto& bad : bad_configs)
    {
        CAPTURE(bad);
        const line_sender_utf8 v{bad.size(), bad.c_str()};

        CHECK(::line_sender_from_conf(v, &err) == nullptr);
        {
            const std::string msg =
                take_err_and_check_code(err, line_sender_error_config_error);
            CHECK(msg.find("GUARD_TOK_SECRET_77") == std::string::npos);
            CHECK(msg.find("/secret/ks.p12") == std::string::npos);
        }

        CHECK(
            ::qwp_direct_sender_from_conf(bad.c_str(), bad.size(), &err) ==
            nullptr);
        {
            const std::string msg =
                take_err_and_check_code(err, line_sender_error_config_error);
            CHECK(msg.find("GUARD_TOK_SECRET_77") == std::string::npos);
            CHECK(msg.find("/secret/ks.p12") == std::string::npos);
        }

        CHECK(::questdb_db_connect(bad.c_str(), bad.size(), &err) == nullptr);
        {
            const std::string msg =
                take_err_and_check_code(err, questdb_error_config_error);
            CHECK(msg.find("GUARD_TOK_SECRET_77") == std::string::npos);
            CHECK(msg.find("/secret/ks.p12") == std::string::npos);
        }
    }

    CHECK(probe.sync_and_count_prior() == 0);
}

// ---------------------------------------------------------------------------
// 4. Saturating borrow retry clamping (budget_ms == 0 and UINT64_MAX).
// ---------------------------------------------------------------------------

TEST_CASE(
    "saturating borrow retry clamping handles budget_ms=0, tight budgets, and "
    "UINT64_MAX in C and C++")
{
    MockManagedCluster cluster{};
    cluster.set_dp_accept();

    // Use a generous 5 s connect_timeout pool for single-lookup Active and
    // BindingRefused checks so cold Debug TLS 1.3 handshakes never time out.
    const std::string single_conf = cluster.conf(
        "sender_pool_min=0;sender_pool_max=2;query_pool_min=0;"
        "pool_reap=manual;connect_timeout=5000;");
    // With connect_timeout=1000 ms, a single pick() round sleeps
    // 50 + [50..100] + [100..200] + [200..400] + [250..500] + [250..500] +
    // [250..500] >= 1150 ms after 7 attempts and can execute at most 7 lookups
    // (<= 8). Scripting 9x no_active + active guarantees:
    //   - budget_ms == 0 stops after 1 pick() (1..=8 lookups, zero outer loop)
    //   - budget_ms == UINT64_MAX crosses reconnect_pick's backoff/deadline
    //     branch and succeeds after >= 10 lookups without Instant overflow.
    const std::string short_conf = cluster.conf(
        "sender_pool_min=0;sender_pool_max=2;query_pool_min=0;"
        "pool_reap=manual;connect_timeout=1000;"
        "reconnect_initial_backoff_millis=25;reconnect_max_backoff_millis=50;");
    const std::string default_conf = cluster.conf(
        "sender_pool_min=0;sender_pool_max=2;query_pool_min=0;"
        "pool_reap=manual;");
    const std::vector<std::string> nine_no_active_then_active = {
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "no_active",
        "active",
    };
    const uint64_t huge = std::numeric_limits<uint64_t>::max();

    questdb_error* err = nullptr;
    DbPtr db_single{
        ::questdb_db_connect(single_conf.c_str(), single_conf.size(), &err),
        &::questdb_db_close};
    REQUIRE(err == nullptr);
    REQUIRE(db_single != nullptr);

    DbPtr db{
        ::questdb_db_connect(short_conf.c_str(), short_conf.size(), &err),
        &::questdb_db_close};
    REQUIRE(err == nullptr);
    REQUIRE(db != nullptr);

    // 4a. budget_ms == 0 runs a single attempt bounded by connect_timeout
    // with zero outer retry loop (fails within <= 8 lookups on [no_active x 9,
    // active], succeeds in 1 lookup on active).
    {
        cluster.set_coord_default("active");

        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(
            ::questdb_db_borrow_sender_with_retry(db.get(), 0, &err) ==
            nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_unavailable);
        const auto st_s = cluster.stats();
        CHECK(st_s.coord_lookups >= 1);
        CHECK(st_s.coord_lookups <= 8);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds{5});

        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        const auto t1 = std::chrono::steady_clock::now();
        CHECK(
            ::questdb_db_borrow_direct_sender_with_retry(db.get(), 0, &err) ==
            nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_unavailable);
        const auto st_d = cluster.stats();
        CHECK(st_d.coord_lookups >= 1);
        CHECK(st_d.coord_lookups <= 8);
        CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::seconds{5});

        cluster.set_coord_default("active");
        cluster.reset();
        {
            BorrowedSenderGuard ps{
                db_single.get(),
                ::questdb_db_borrow_sender_with_retry(db_single.get(), 0, &err),
                true};
            REQUIRE(err == nullptr);
            REQUIRE(ps.sender != nullptr);
            CHECK(cluster.stats().coord_lookups == 1);
        }

        cluster.reset();
        {
            BorrowedDirectSenderGuard pds{
                db_single.get(),
                ::questdb_db_borrow_direct_sender_with_retry(
                    db_single.get(), 0, &err),
                true};
            REQUIRE(err == nullptr);
            REQUIRE(pds.sender != nullptr);
            CHECK(cluster.stats().coord_lookups == 1);
        }
    }

    // 4b. budget_ms == UINT64_MAX with terminal BindingRefused fails fast in
    // 1 lookup without overflowing or hanging.
    {
        cluster.set_coord_default("binding_refused");

        cluster.reset();
        CHECK(
            ::questdb_db_borrow_sender_with_retry(
                db_single.get(), huge, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_refused);
        CHECK(cluster.stats().coord_lookups == 1);

        cluster.reset();
        CHECK(
            ::questdb_db_borrow_direct_sender_with_retry(
                db_single.get(), huge, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_refused);
        CHECK(cluster.stats().coord_lookups == 1);
    }

    db_single.reset();

    // 4c. budget_ms == UINT64_MAX with [no_active x 9, active] exhausts
    // attempt 1's 1,000 ms connect_timeout, crosses reconnect_pick's backoff
    // and saturating deadline branch, and succeeds after >= 10 lookups.
    {
        cluster.set_coord_default("active");

        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        {
            BorrowedSenderGuard ps{
                db.get(),
                ::questdb_db_borrow_sender_with_retry(db.get(), huge, &err),
                true};
            REQUIRE(err == nullptr);
            REQUIRE(ps.sender != nullptr);
            CHECK(cluster.stats().coord_lookups >= 10);
        }

        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        {
            BorrowedDirectSenderGuard pds{
                db.get(),
                ::questdb_db_borrow_direct_sender_with_retry(
                    db.get(), huge, &err),
                true};
            REQUIRE(err == nullptr);
            REQUIRE(pds.sender != nullptr);
            CHECK(cluster.stats().coord_lookups >= 10);
        }
    }

    db.reset();

    // 4d. Tight positive budget (200 ms) clamps the default 15 s
    // connect_timeout on persistent no_active across both C borrow APIs.
    {
        DbPtr db_def{
            ::questdb_db_connect(
                default_conf.c_str(), default_conf.size(), &err),
            &::questdb_db_close};
        REQUIRE(err == nullptr);
        REQUIRE(db_def != nullptr);

        cluster.set_coord_default("no_active");

        cluster.reset();
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(
            ::questdb_db_borrow_sender_with_retry(db_def.get(), 200, &err) ==
            nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_unavailable);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds{5});

        cluster.reset();
        const auto t1 = std::chrono::steady_clock::now();
        CHECK(
            ::questdb_db_borrow_direct_sender_with_retry(
                db_def.get(), 200, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_discovery_unavailable);
        CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::seconds{5});
    }

    // 4e. C++ questdb::pool::borrow_sender_with_retry parity (budget 0, tight
    // 200 ms clamping 15 s default connect_timeout, and UINT64_MAX across
    // reconnect_pick rounds).
    {
        questdb::pool single_pool{single_conf};
        questdb::pool pool{short_conf};

        cluster.set_coord_default("active");
        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        const auto t0 = std::chrono::steady_clock::now();
        bool zero_threw = false;
        try
        {
            auto s = pool.borrow_sender_with_retry(0);
            (void)s;
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            zero_threw = true;
            CHECK(e.code() == questdb::error_code::discovery_unavailable);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(zero_threw);
        const auto st0 = cluster.stats();
        CHECK(st0.coord_lookups >= 1);
        CHECK(st0.coord_lookups <= 8);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds{5});

        cluster.reset();
        {
            auto s0 = single_pool.borrow_sender_with_retry(0);
            CHECK(static_cast<bool>(s0));
            CHECK(cluster.stats().coord_lookups == 1);
            s0.drop_on_return();
        }

        cluster.reset();
        cluster.set_coord_script(nine_no_active_then_active);
        {
            auto s = pool.borrow_sender_with_retry(huge);
            CHECK(static_cast<bool>(s));
            CHECK(cluster.stats().coord_lookups >= 10);
            s.drop_on_return();
        }

        questdb::pool default_pool{default_conf};
        cluster.set_coord_default("no_active");
        cluster.reset();
        const auto t_clamp = std::chrono::steady_clock::now();
        bool clamp_threw = false;
        try
        {
            auto s = default_pool.borrow_sender_with_retry(200);
            (void)s;
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            clamp_threw = true;
            CHECK(e.code() == questdb::error_code::discovery_unavailable);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(clamp_threw);
        CHECK(
            std::chrono::steady_clock::now() - t_clamp <
            std::chrono::seconds{5});
    }
}

// ---------------------------------------------------------------------------
// 5. NULL, (ptr == NULL && len > 0), len > PTRDIFF_MAX, NULL err_out, and
//    redacted invalid-UTF-8 safety across touched C entry points.
// ---------------------------------------------------------------------------

TEST_CASE(
    "touched C entry points validate NULL, bounds, NULL err_out, and redact "
    "invalid UTF-8")
{
    const size_t oversized_len =
        static_cast<size_t>(std::numeric_limits<std::ptrdiff_t>::max()) + 1u;
    const char dummy = 'x';
    questdb_error* err = nullptr;

    // NULL handle and NULL err_out safety.
    CHECK(::line_sender_build(nullptr, nullptr) == nullptr);
    CHECK(::line_sender_build(nullptr, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK_FALSE(
        ::line_sender_opts_qwpws_progress(
            nullptr, LINE_SENDER_QWPWS_PROGRESS_MANUAL, nullptr));
    CHECK_FALSE(
        ::line_sender_opts_qwpws_progress(
            nullptr, LINE_SENDER_QWPWS_PROGRESS_MANUAL, &err));
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK_FALSE(::line_sender_opts_tls_verify(nullptr, false, nullptr));
    CHECK_FALSE(::line_sender_opts_tls_verify(nullptr, false, &err));
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK_FALSE(::line_sender_opts_auth_timeout(nullptr, 1000, nullptr));
    CHECK_FALSE(::line_sender_opts_request_timeout(nullptr, 1000, nullptr));

    CHECK(::qwp_direct_sender_from_opts(nullptr, nullptr) == nullptr);
    CHECK(::qwp_direct_sender_from_opts(nullptr, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK(::questdb_db_borrow_sender(nullptr, nullptr) == nullptr);
    CHECK(::questdb_db_borrow_sender(nullptr, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK(::questdb_db_borrow_direct_sender(nullptr, nullptr) == nullptr);
    CHECK(::questdb_db_borrow_direct_sender(nullptr, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK(
        ::questdb_db_borrow_sender_with_retry(
            nullptr, std::numeric_limits<uint64_t>::max(), nullptr) == nullptr);
    CHECK(
        ::questdb_db_borrow_sender_with_retry(
            nullptr, std::numeric_limits<uint64_t>::max(), &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    CHECK(
        ::questdb_db_borrow_direct_sender_with_retry(nullptr, 0, nullptr) ==
        nullptr);
    CHECK(
        ::questdb_db_borrow_direct_sender_with_retry(nullptr, 0, &err) ==
        nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    // (NULL, len > 0) and len > PTRDIFF_MAX across C string entry points.
    struct bad_buf_t
    {
        const char* ptr;
        size_t len;
    };
    const bad_buf_t bad_bufs[] = {
        {nullptr, 4},
        {&dummy, oversized_len},
    };
    questdb_db_connect_options conn_opts{};
    ::questdb_db_connect_options_init(&conn_opts, sizeof(conn_opts));

    for (const auto& b : bad_bufs)
    {
        const line_sender_utf8 bad_view{b.len, b.ptr};
        CHECK(::line_sender_opts_from_conf(bad_view, nullptr) == nullptr);
        CHECK(::line_sender_opts_from_conf(bad_view, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_invalid_api_call);

        CHECK(::line_sender_from_conf(bad_view, nullptr) == nullptr);
        CHECK(::line_sender_from_conf(bad_view, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_invalid_api_call);

        CHECK(::qwp_direct_sender_from_conf(b.ptr, b.len, nullptr) == nullptr);
        CHECK(::qwp_direct_sender_from_conf(b.ptr, b.len, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_invalid_api_call);

        CHECK(::questdb_db_connect(b.ptr, b.len, nullptr) == nullptr);
        CHECK(::questdb_db_connect(b.ptr, b.len, &err) == nullptr);
        take_err_and_check_code(err, questdb_error_invalid_api_call);

        CHECK(
            ::questdb_db_connect_ex(b.ptr, b.len, &conn_opts, nullptr) ==
            nullptr);
        CHECK(
            ::questdb_db_connect_ex(b.ptr, b.len, &conn_opts, &err) == nullptr);
        take_err_and_check_code(err, questdb_error_invalid_api_call);

        CHECK(
            ::questdb_db_connect_with_event_handler(
                b.ptr, b.len, &dummy_conn_event_cb, nullptr, 0, &err) ==
            nullptr);
        take_err_and_check_code(err, questdb_error_invalid_api_call);

        CHECK(
            ::questdb_db_connect_with_handlers(
                b.ptr, b.len, nullptr, nullptr, 0, nullptr, nullptr, 0, &err) ==
            nullptr);
        take_err_and_check_code(err, questdb_error_invalid_api_call);
    }

    // Invalid UTF-8 echoes zero raw secret bytes across entry points and opts
    // setters.
    static const unsigned char bad_utf8[] = {
        'w', 's', 's', ':', ':', 'd', 'i', 's', 'c', 'o', 'v', 'e',
        'r', 'y', '=', 'c', 'o', 'o', 'r', 'd', ':', '9', '0', '9',
        '3', ';', 't', 'o', 'k', 'e', 'n', '=', 'S', 'E', 'C', 'R',
        'E', 'T', '_', 'U', 'T', 'F', '8', '_', '7', '7', 0xFF};
    const char* bad_ptr = reinterpret_cast<const char*>(bad_utf8);
    const size_t bad_len = sizeof(bad_utf8);
    const line_sender_utf8 bad_view{bad_len, bad_ptr};

    CHECK(::line_sender_from_conf(bad_view, nullptr) == nullptr);
    CHECK(::line_sender_from_conf(bad_view, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, line_sender_error_invalid_utf8);
        CHECK(msg.find("SECRET_UTF8_77") == std::string::npos);
    }

    CHECK(::qwp_direct_sender_from_conf(bad_ptr, bad_len, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, line_sender_error_invalid_utf8);
        CHECK(msg.find("SECRET_UTF8_77") == std::string::npos);
    }

    CHECK(::questdb_db_connect(bad_ptr, bad_len, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, questdb_error_invalid_utf8);
        CHECK(msg.find("SECRET_UTF8_77") == std::string::npos);
    }

    // Setters on a live discovery opts redact invalid UTF-8 and keep opts
    // valid.
    const line_sender_utf8 disc_view =
        QDB_UTF8_LITERAL("wss::discovery=coord1.internal:9093;");
    OptsPtr opts{
        ::line_sender_opts_from_conf(disc_view, &err),
        &::line_sender_opts_free};
    REQUIRE(err == nullptr);
    REQUIRE(opts != nullptr);

    CHECK_FALSE(::line_sender_opts_token(opts.get(), bad_view, &err));
    CHECK(
        take_err_and_check_code(err, line_sender_error_invalid_utf8)
            .find("SECRET_UTF8_77") == std::string::npos);

    CHECK_FALSE(::line_sender_opts_tls_roots(opts.get(), bad_view, &err));
    CHECK(
        take_err_and_check_code(err, line_sender_error_invalid_utf8)
            .find("SECRET_UTF8_77") == std::string::npos);

    CHECK_FALSE(
        ::line_sender_opts_tls_roots_password(opts.get(), bad_view, &err));
    CHECK(
        take_err_and_check_code(err, line_sender_error_invalid_utf8)
            .find("SECRET_UTF8_77") == std::string::npos);
}

// ---------------------------------------------------------------------------
// 6. Static ws::addr= and wss::addr= parity.
// ---------------------------------------------------------------------------

TEST_CASE("static ws::addr= and wss::addr= parity stays intact")
{
    questdb_error* err = nullptr;

    // Static opts still permit manual progress and non-replicated durable ACK.
    const line_sender_utf8 static_ws =
        QDB_UTF8_LITERAL("ws::addr=127.0.0.1:9000;request_durable_ack=off;");
    const line_sender_utf8 static_wss =
        QDB_UTF8_LITERAL("wss::addr=127.0.0.1:9000;request_durable_ack=local;");

    for (const auto& view : {static_ws, static_wss})
    {
        OptsPtr opts{
            ::line_sender_opts_from_conf(view, &err), &::line_sender_opts_free};
        REQUIRE(err == nullptr);
        REQUIRE(opts != nullptr);
        CHECK(
            ::line_sender_opts_qwpws_progress(
                opts.get(), LINE_SENDER_QWPWS_PROGRESS_MANUAL, &err));
        CHECK(err == nullptr);
    }

    // End-to-end static ws::addr= ingest across standalone line_sender,
    // direct column sender, and questdb::pool against qwp_mock::MockServer.
    qwp_mock::MockServer server{{
        {qwp_mock::ActionServeIngress{0}},
        {qwp_mock::ActionServeIngress{0}},
        {qwp_mock::ActionServeIngress{0}},
    }};

    const std::string ws_conf =
        "ws::addr=" + server.addr() +
        ";sender_pool_min=1;query_pool_min=0;pool_reap=manual;"
        "close_flush_timeout_millis=1000;";

    // Standalone C++ line_sender over static ws::addr=.
    {
        auto sender = questdb::ingress::line_sender::from_conf(
            "ws::addr=" + server.addr() + ";");
        auto buf = questdb::ingress::line_sender_buffer::qwp_ws();
        buf.table("static_tbl"_tn).column("v"_cn, int64_t{1}).at_now();
        sender.flush(buf);
        sender.wait(
            questdb::ingress::qwpws_ack_level::ok,
            std::chrono::milliseconds{5000});
    }

    // Direct column sender over static ws::addr=.
    {
        DirectSenderPtr ds{
            ::qwp_direct_sender_from_conf(
                ws_conf.c_str(), ws_conf.size(), &err),
            &::qwp_direct_sender_free};
        REQUIRE(err == nullptr);
        REQUIRE(ds != nullptr);
        ChunkPtr chunk{
            ::qwp_chunk_new("static_tbl", 10, &err), &::qwp_chunk_free};
        REQUIRE(chunk != nullptr);
        const int64_t v[] = {2};
        const int64_t ts[] = {4000};
        REQUIRE(
            ::qwp_chunk_column_i64(chunk.get(), "v", 1, v, 1, nullptr, &err));
        REQUIRE(::qwp_chunk_at_micros(chunk.get(), ts, 1, &err));
        REQUIRE(::qwp_direct_sender_flush(ds.get(), chunk.get(), &err));
        REQUIRE(::qwp_direct_sender_commit(ds.get(), qwpws_ack_level_ok, &err));
    }

    // Pool over static ws::addr=.
    {
        questdb::pool pool{ws_conf};
        auto borrowed = pool.borrow_sender();
        auto buf = borrowed.new_buffer();
        buf.table("static_tbl"_tn).column("v"_cn, int64_t{3}).at_now();
        borrowed.flush_and_wait(buf, questdb::ingress::qwpws_ack_level::ok);
    }

    REQUIRE(server.wait_for_ingress_closed(3));
    CHECK(server.ingress_frames().size() >= 3);
}
