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

// Broker-independent C and C++ tests for the additive discovery FFI surface:
//   - ErrorCode 40..=43 lockstep discriminants across C and C++
//   - `questdb_error_is_raft_history_fork` (C) and
//     `questdb::error::is_raft_history_fork()` across all three C++ error
//     constructors (`from_c`, `throw_from_c` for base and OIDC errors, and
//     `line_sender_error::from_c`)
//   - Discovery pool, sender, and reader FFI guards (`sender_pool_min=0` vs
//     default `1`, `tls_verify` rejection, NULL/oversized/redacted-UTF-8
//     guards).

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <questdb/client.h>
#include <questdb/client.hpp>
#include <questdb/egress/qwp_reader.h>
#include <questdb/egress/qwp_reader.hpp>
#include <questdb/ingress/line_sender.h>
#include <questdb/ingress/line_sender.hpp>
#include <questdb/ingress/qwp_sender.h>
#include <questdb/ingress/qwp_sender.hpp>
#include <questdb/oidc.hpp>

#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

// ---------------------------------------------------------------------------
// Compile-time ABI pinning for additive discovery error codes 40..=43.
// ---------------------------------------------------------------------------

static_assert(
    line_sender_error_could_not_resolve_addr == 0,
    "existing error code 0 must not shift");
static_assert(
    line_sender_error_flush_aborted == 39,
    "existing error code 39 must not shift");

static_assert(
    line_sender_error_discovery_unavailable == 40,
    "discovery_unavailable discriminant drift");
static_assert(
    line_sender_error_discovery_refused == 41,
    "discovery_refused discriminant drift");
static_assert(
    line_sender_error_no_eligible_server == 42,
    "no_eligible_server discriminant drift");
static_assert(
    line_sender_error_managed_handshake_refused == 43,
    "managed_handshake_refused discriminant drift");

static_assert(
    questdb_error_discovery_unavailable == 40,
    "questdb_error_discovery_unavailable alias drift");
static_assert(
    questdb_error_discovery_refused == 41,
    "questdb_error_discovery_refused alias drift");
static_assert(
    questdb_error_no_eligible_server == 42,
    "questdb_error_no_eligible_server alias drift");
static_assert(
    questdb_error_managed_handshake_refused == 43,
    "questdb_error_managed_handshake_refused alias drift");

static_assert(
    static_cast<int>(questdb::error_code::discovery_unavailable) == 40,
    "C++ discovery_unavailable discriminant drift");
static_assert(
    static_cast<int>(questdb::error_code::discovery_refused) == 41,
    "C++ discovery_refused discriminant drift");
static_assert(
    static_cast<int>(questdb::error_code::no_eligible_server) == 42,
    "C++ no_eligible_server discriminant drift");
static_assert(
    static_cast<int>(questdb::error_code::managed_handshake_refused) == 43,
    "C++ managed_handshake_refused discriminant drift");

static_assert(
    std::is_same_v<
        questdb::ingress::line_sender_error_code,
        questdb::error_code>,
    "line_sender_error_code must alias questdb::error_code");

static_assert(
    std::is_same_v<
        decltype(std::declval<const questdb::error&>().is_raft_history_fork()),
        bool>,
    "is_raft_history_fork must return bool");
static_assert(
    noexcept(std::declval<const questdb::error&>().is_raft_history_fork()),
    "is_raft_history_fork must be noexcept");

using namespace questdb::ingress::literals;

namespace
{

std::string take_err_and_check_code(
    questdb_error*& err,
    line_sender_error_code expected_code,
    bool expected_fork = false)
{
    REQUIRE(err != nullptr);
    std::unique_ptr<questdb_error, decltype(&questdb_error_free)> owned{
        err, &questdb_error_free};
    err = nullptr;
    CHECK(::questdb_error_get_code(owned.get()) == expected_code);
    CHECK(::questdb_error_is_raft_history_fork(owned.get()) == expected_fork);
    size_t len = 0;
    const char* msg = ::questdb_error_msg(owned.get(), &len);
    REQUIRE(msg != nullptr);
    CHECK(len > 0);
    return std::string{msg, len};
}

void dummy_conn_event_cb(void*, const questdb_connection_event*)
{
}

} // namespace

// ---------------------------------------------------------------------------
// ErrorCode 40..=43 C/C++ runtime parity and bridge comparisons.
// ---------------------------------------------------------------------------

TEST_CASE("discovery error codes 40..=43 bridge cleanly between C and C++")
{
    struct pair_t
    {
        questdb::error_code cpp_code;
        line_sender_error_code c_code;
        const char* label;
    };
    const pair_t pairs[] = {
        {questdb::error_code::discovery_unavailable,
         questdb_error_discovery_unavailable,
         "discovery_unavailable"},
        {questdb::error_code::discovery_refused,
         questdb_error_discovery_refused,
         "discovery_refused"},
        {questdb::error_code::no_eligible_server,
         questdb_error_no_eligible_server,
         "no_eligible_server"},
        {questdb::error_code::managed_handshake_refused,
         questdb_error_managed_handshake_refused,
         "managed_handshake_refused"},
    };

    for (const auto& p : pairs)
    {
        CAPTURE(p.label);
        CHECK(p.cpp_code == p.c_code);
        CHECK(p.c_code == p.cpp_code);
        CHECK_FALSE(p.cpp_code != p.c_code);
        CHECK_FALSE(p.c_code != p.cpp_code);
        CHECK(p.cpp_code != questdb_error_config_error);
        CHECK(questdb_error_config_error != p.cpp_code);

        const questdb::error err{p.cpp_code, p.label};
        CHECK(err.code() == p.cpp_code);
        CHECK(err.code() == p.c_code);
        CHECK(std::string{err.what()} == p.label);
        CHECK_FALSE(err.is_raft_history_fork());
    }
}

// ---------------------------------------------------------------------------
// `questdb_error_is_raft_history_fork` (C) and all three C++ error paths.
// ---------------------------------------------------------------------------

TEST_CASE(
    "questdb_error_is_raft_history_fork is NULL-safe and wired through all "
    "three C++ error constructors")
{
    // C ABI: NULL returns false without crashing.
    CHECK_FALSE(::questdb_error_is_raft_history_fork(nullptr));

    const char* bad_disc_conf = "ws::discovery=coord1.internal:9093;";
    const line_sender_utf8 bad_disc_view{
        std::strlen(bad_disc_conf), bad_disc_conf};

    // Path 1: questdb::error::from_c(questdb_error*) with a real C error.
    {
        questdb_error* c_err = nullptr;
        CHECK(::qwp_reader_from_conf(bad_disc_view, &c_err) == nullptr);
        REQUIRE(c_err != nullptr);
        CHECK_FALSE(::questdb_error_is_raft_history_fork(c_err));

        const questdb::error err = questdb::error::from_c(c_err);
        CHECK(err.code() == questdb::error_code::config_error);
        CHECK_FALSE(err.is_raft_history_fork());
        CHECK(std::strlen(err.what()) > 0);
    }

    // Path 1b: questdb::error::from_c(nullptr) handles NULL cleanly.
    {
        const questdb::error err = questdb::error::from_c(nullptr);
        CHECK(err.code() == questdb::error_code::invalid_api_call);
        CHECK_FALSE(err.is_raft_history_fork());
    }

    // Path 2a: questdb::error::throw_from_c(questdb_error*) -> base
    // questdb::error (invoked directly and via reader/pool C++ wrappers).
    {
        questdb_error* c_err = nullptr;
        CHECK(
            ::questdb_db_connect(
                bad_disc_conf, std::strlen(bad_disc_conf), &c_err) == nullptr);
        REQUIRE(c_err != nullptr);
        CHECK_FALSE(::questdb_error_is_raft_history_fork(c_err));

        bool threw = false;
        try
        {
            questdb::error::throw_from_c(c_err);
        }
        catch (const questdb::error& e)
        {
            threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
            CHECK_FALSE(e.is_raft_history_fork());
            CHECK(std::strlen(e.what()) > 0);
        }
        CHECK(threw);
    }
    {
        bool reader_threw = false;
        try
        {
            questdb::egress::reader r{
                "ws::discovery=coord1.internal:9093;"_utf8};
            (void)r;
        }
        catch (const questdb::error& e)
        {
            reader_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(reader_threw);
    }

    // Path 2b: questdb::error::throw_from_c(questdb_error*) -> derived
    // questdb::oidc::error branch.
    {
        bool oidc_threw = false;
        try
        {
            (void)questdb::oidc::builder{}.build();
        }
        catch (const questdb::oidc::error& e)
        {
            oidc_threw = true;
            CHECK(e.kind() == questdb::oidc::error_kind::config);
            CHECK(e.code() == questdb::error_code::config_error);
            CHECK_FALSE(e.is_raft_history_fork());
            const questdb::error& base = e;
            CHECK_FALSE(base.is_raft_history_fork());
        }
        CHECK(oidc_threw);
    }

    // Path 3: questdb::ingress::line_sender_error::from_c(line_sender_error*)
    // via opts::from_conf and line_sender::from_conf.
    {
        bool opts_threw = false;
        try
        {
            (void)questdb::ingress::opts::from_conf(
                std::string_view{bad_disc_conf});
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            opts_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
            CHECK_FALSE(e.is_raft_history_fork());
            const questdb::error& base = e;
            CHECK_FALSE(base.is_raft_history_fork());
        }
        CHECK(opts_threw);
    }
    {
        bool sender_threw = false;
        try
        {
            (void)questdb::ingress::line_sender::from_conf(
                std::string_view{bad_disc_conf});
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            sender_threw = true;
            CHECK(e.code() == questdb::error_code::config_error);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(sender_threw);
    }
}

// ---------------------------------------------------------------------------
// Discovery pool (`sender_pool_min=0` vs default `1`), standalone sender
// activation, and `tls_verify` policy enforcement.
// ---------------------------------------------------------------------------

TEST_CASE("discovery pool enforces sender_pool_min=0 vs default 1 in C and C++")
{
    // Default sender_pool_min=1 (omitted) is permitted in discovery mode:
    // lazy_connect=true opens cleanly in both C and C++ with zero blocking I/O.
    {
        const std::string conf =
            "wss::discovery=127.0.0.1:1;lazy_connect=true;pool_reap=manual;"
            "connect_timeout=150;";
        questdb_error* err = nullptr;
        questdb_db* db = ::questdb_db_connect(conf.c_str(), conf.size(), &err);
        REQUIRE(err == nullptr);
        REQUIRE(db != nullptr);
        CHECK(::questdb_db_reap_idle(db) == 0);
        ::questdb_db_close(db);

        questdb::pool pool{conf};
        CHECK(pool.reap_idle() == 0);
    }

    // Eager connect with omitted sender_pool_min (=1) or explicit
    // sender_pool_min=1 dials the coordinator and fails with
    // DiscoveryUnavailable on the closed port (not ConfigError).
    for (const char* min_opt : {"", "sender_pool_min=1;"})
    {
        const std::string conf = std::string{"wss::discovery=127.0.0.1:1;"} +
                                 min_opt +
                                 "query_pool_min=0;pool_reap=manual;"
                                 "connect_timeout=150;";
        questdb_error* err = nullptr;
        CHECK(::questdb_db_connect(conf.c_str(), conf.size(), &err) == nullptr);
        take_err_and_check_code(err, questdb_error_discovery_unavailable);

        bool cpp_threw = false;
        try
        {
            questdb::pool p{conf};
            (void)p;
        }
        catch (const questdb::error& e)
        {
            cpp_threw = true;
            CHECK(e.code() == questdb::error_code::discovery_unavailable);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(cpp_threw);
    }

    // Explicit sender_pool_min=0 remains supported for read-only pools; eager
    // writer borrows attempt discovery and fail with DiscoveryUnavailable
    // (not ConfigError) in both C and C++.
    {
        const std::string conf =
            "wss::discovery=127.0.0.1:1;sender_pool_min=0;query_pool_min=0;"
            "pool_reap=manual;connect_timeout=150;";
        questdb_error* err = nullptr;
        questdb_db* db = ::questdb_db_connect(conf.c_str(), conf.size(), &err);
        REQUIRE(err == nullptr);
        REQUIRE(db != nullptr);

        CHECK(::questdb_db_reap_idle(db) == 0);

        CHECK(::questdb_db_borrow_sender(db, &err) == nullptr);
        take_err_and_check_code(err, questdb_error_discovery_unavailable);

        CHECK(::questdb_db_borrow_direct_sender(db, &err) == nullptr);
        take_err_and_check_code(err, questdb_error_discovery_unavailable);

        ::questdb_db_close(db);
    }

    // C++ pool parity: opens with sender_pool_min=0 and borrow_sender throws
    // line_sender_error (DiscoveryUnavailable, is_raft_history_fork == false).
    {
        const std::string conf =
            "wss::discovery=127.0.0.1:1;sender_pool_min=0;query_pool_min=0;"
            "pool_reap=manual;connect_timeout=150;";
        questdb::pool pool{conf};
        CHECK(pool.reap_idle() == 0);

        bool borrow_threw = false;
        try
        {
            auto s = pool.borrow_sender();
            (void)s;
        }
        catch (const questdb::ingress::line_sender_error& e)
        {
            borrow_threw = true;
            CHECK(e.code() == questdb::error_code::discovery_unavailable);
            CHECK_FALSE(e.is_raft_history_fork());
        }
        CHECK(borrow_threw);
    }
}

TEST_CASE(
    "discovery standalone senders and tls_verify enforce fail-closed rules")
{
    const char* disc_cstr = "wss::discovery=127.0.0.1:1;connect_timeout=150;";
    const line_sender_utf8 disc_view{std::strlen(disc_cstr), disc_cstr};

    questdb_error* err = nullptr;

    // Standalone line_sender_from_conf and line_sender_build attempt discovery
    // and report DiscoveryUnavailable on the closed port (not ConfigError).
    CHECK(::line_sender_from_conf(disc_view, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_discovery_unavailable);

    line_sender_opts* disc_opts = ::line_sender_opts_from_conf(disc_view, &err);
    REQUIRE(err == nullptr);
    REQUIRE(disc_opts != nullptr);

    CHECK(::line_sender_build(disc_opts, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_discovery_unavailable);

    // Standalone direct sender also attempts discovery on both from_conf and
    // from_opts instead of failing with ConfigError.
    CHECK(
        ::qwp_direct_sender_from_conf(
            disc_cstr, std::strlen(disc_cstr), &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_discovery_unavailable);

    CHECK(::qwp_direct_sender_from_opts(disc_opts, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_discovery_unavailable);

    // Detect whether the FFI library was built with `insecure-skip-verify` via
    // a static wss:: opts, then verify exact error code on discovery opts.
    const line_sender_utf8 static_wss =
        QDB_UTF8_LITERAL("wss::addr=127.0.0.1:9000;");
    line_sender_opts* static_opts =
        ::line_sender_opts_from_conf(static_wss, &err);
    REQUIRE(err == nullptr);
    REQUIRE(static_opts != nullptr);

    const bool has_insecure_skip_verify =
        ::line_sender_opts_tls_verify(static_opts, false, &err);
    if (!has_insecure_skip_verify)
    {
        take_err_and_check_code(err, line_sender_error_invalid_api_call);
    }
    else
    {
        CHECK(err == nullptr);
    }
    ::line_sender_opts_free(static_opts);

    // Discovery opts ALWAYS rejects tls_verify(false): ConfigError when
    // insecure-skip-verify is compiled in, InvalidApiCall otherwise.
    CHECK_FALSE(::line_sender_opts_tls_verify(disc_opts, false, &err));
    take_err_and_check_code(
        err,
        has_insecure_skip_verify ? line_sender_error_config_error
                                 : line_sender_error_invalid_api_call);

    // Discovery opts accepts tls_verify(true).
    CHECK(::line_sender_opts_tls_verify(disc_opts, true, &err));
    CHECK(err == nullptr);

    ::line_sender_opts_free(disc_opts);
}

TEST_CASE(
    "discovery pool and direct sender FFI entry points guard NULL, oversized, "
    "and redact UTF-8 or config secrets")
{
    const size_t oversized_len =
        static_cast<size_t>(std::numeric_limits<std::ptrdiff_t>::max()) + 1u;
    const char dummy = 'x';
    const char* valid_conf =
        "wss::discovery=coord1.internal:9093;sender_pool_min=0;";

    // NULL pool handle guards
    CHECK(::questdb_db_reap_idle(nullptr) == 0);
    ::questdb_db_close(nullptr);

    questdb_error* err = nullptr;

    // NULL opts on qwp_direct_sender_from_opts -> InvalidApiCall
    CHECK(::qwp_direct_sender_from_opts(nullptr, &err) == nullptr);
    take_err_and_check_code(err, line_sender_error_invalid_api_call);

    // NULL callback on questdb_db_connect_with_event_handler -> InvalidApiCall
    CHECK(
        ::questdb_db_connect_with_event_handler(
            valid_conf, std::strlen(valid_conf), nullptr, nullptr, 0, &err) ==
        nullptr);
    take_err_and_check_code(err, questdb_error_invalid_api_call);

    // (NULL, len > 0) and len > isize::MAX across pool and direct sender
    // entry points -> InvalidApiCall
    struct bad_buf_t
    {
        const char* ptr;
        size_t len;
    };
    const bad_buf_t bad_bufs[] = {
        {nullptr, 4},
        {&dummy, oversized_len},
    };
    questdb_db_connect_options opts{};
    ::questdb_db_connect_options_init(&opts, sizeof(opts));

    for (const auto& b : bad_bufs)
    {
        CHECK(::questdb_db_connect(b.ptr, b.len, &err) == nullptr);
        take_err_and_check_code(err, questdb_error_invalid_api_call);

        CHECK(::questdb_db_connect_ex(b.ptr, b.len, &opts, &err) == nullptr);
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

        CHECK(::qwp_direct_sender_from_conf(b.ptr, b.len, &err) == nullptr);
        take_err_and_check_code(err, line_sender_error_invalid_api_call);
    }

    // Invalid UTF-8 echoes zero raw secret bytes across pool and direct sender.
    static const unsigned char bad_utf8[] = {
        'w', 's', 's', ':', ':', 'd', 'i', 's', 'c', 'o', 'v', 'e',
        'r', 'y', '=', 'c', 'o', 'o', 'r', 'd', ':', '9', '0', '9',
        '3', ';', 't', 'o', 'k', 'e', 'n', '=', 'P', 'O', 'O', 'L',
        '_', 'S', 'E', 'C', 'R', 'E', 'T', '_', '5', '5', 0xff};
    const char* bad_ptr = reinterpret_cast<const char*>(bad_utf8);
    const size_t bad_len = sizeof(bad_utf8);

    CHECK(::questdb_db_connect(bad_ptr, bad_len, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, questdb_error_invalid_utf8);
        CHECK(msg.find("POOL_SECRET_55") == std::string::npos);
    }

    CHECK(::questdb_db_connect_ex(bad_ptr, bad_len, &opts, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, questdb_error_invalid_utf8);
        CHECK(msg.find("POOL_SECRET_55") == std::string::npos);
    }

    CHECK(::qwp_direct_sender_from_conf(bad_ptr, bad_len, &err) == nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, line_sender_error_invalid_utf8);
        CHECK(msg.find("POOL_SECRET_55") == std::string::npos);
    }

    // Discovery config error redacts secret token in questdb_db_connect.
    const std::string bad_disc =
        "ws::discovery=coord1.internal:9093;token=POOL_CONF_SECRET_66;";
    CHECK(
        ::questdb_db_connect(bad_disc.c_str(), bad_disc.size(), &err) ==
        nullptr);
    {
        const std::string msg =
            take_err_and_check_code(err, questdb_error_config_error);
        CHECK(msg.find("POOL_CONF_SECRET_66") == std::string::npos);
    }
}
