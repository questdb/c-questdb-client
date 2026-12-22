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

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "qwp_mock_server.hpp"

#include <questdb/ingress/qwp_sender.h>
#include <questdb/ingress/qwp_sender.hpp>
#include <questdb/ingress/line_sender.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace qdb = questdb::ingress;
namespace qm = qwp_mock;

namespace
{

std::unique_ptr<qm::MockServer> spawn_mock(int slot_count)
{
    qm::Script accept_one_frame = {qm::ActionAwaitClientFrame{0x51}};
    std::vector<qm::Script> scripts(
        static_cast<size_t>(slot_count), accept_one_frame);
    return std::make_unique<qm::MockServer>(std::move(scripts));
}

std::unique_ptr<qm::MockServer> spawn_acking_mock(int slot_count)
{
    qm::Script ack_one_frame = {
        qm::ActionAwaitClientFrame{0x51},
        qm::ActionSendRaw{qm::ingress_ok_frame()}};
    std::vector<qm::Script> scripts(
        static_cast<size_t>(slot_count), ack_one_frame);
    return std::make_unique<qm::MockServer>(std::move(scripts));
}

std::string conf_for(const std::string& addr, const std::string& extras = {})
{
    return "ws::addr=" + addr +
           ";lazy_connect=true;sender_pool_min=1;pool_reap=manual;close_flush_"
           "timeout_millis=0;" +
           extras;
}

void check_db_config_error(
    const std::string& conf, const std::string& expected_message)
{
    questdb_error* err = nullptr;
    questdb_db* db = questdb_db_connect(conf.c_str(), conf.size(), &err);
    if (db != nullptr)
    {
        questdb_db_close(db);
    }
    REQUIRE(db == nullptr);
    REQUIRE(err != nullptr);
    std::unique_ptr<questdb_error, decltype(&questdb_error_free)> owned_err{
        err, &questdb_error_free};

    CHECK(questdb_error_get_code(err) == questdb_error_config_error);
    size_t message_len = 0;
    const char* message = questdb_error_msg(err, &message_len);
    REQUIRE(message != nullptr);
    CHECK(
        std::string{message, message_len}.find(expected_message) !=
        std::string::npos);
}

} // namespace

TEST_CASE("column_chunk is move-constructible and move-assignable")
{
    qdb::column_chunk a{"trades"};
    REQUIRE(a.c_ptr() != nullptr);

    qdb::column_chunk b{std::move(a)};
    CHECK(a.c_ptr() == nullptr);
    CHECK(b.c_ptr() != nullptr);

    qdb::column_chunk c{"other"};
    c = std::move(b);
    CHECK(b.c_ptr() == nullptr);
    CHECK(c.c_ptr() != nullptr);
}

TEST_CASE("column_chunk row_count starts at 0 and is_empty after clear")
{
    qdb::column_chunk chunk{"t"};
    CHECK(chunk.row_count() == 0);
    int64_t data[] = {1, 2, 3};
    chunk.column_i64("v", data, 3);
    CHECK(chunk.row_count() == 3);
    chunk.clear();
    CHECK(chunk.row_count() == 0);
}

TEST_CASE("column_chunk native decimals and arrays flush through C ABI")
{
    auto mock = spawn_acking_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();
    const int64_t d64[] = {12345, 0, -12345};
    std::array<uint8_t, 48> d128{};
    std::array<uint8_t, 96> d256{};
    d128[0] = 1;
    d256[0] = 1;
    std::fill(d128.begin() + 32, d128.end(), uint8_t{0xff});
    std::fill(d256.begin() + 64, d256.end(), uint8_t{0xff});
    const double values[] = {
        100.25,
        std::numeric_limits<double>::quiet_NaN(),
        10,
        20,
        0,
        0,
        0,
        0,
        101,
        100.5,
        30,
        40};
    const uint32_t shape[] = {2, 2};
    const uint8_t bits[] = {5};
    qdb::validity_view valid{bits, 3};
    const int64_t ts[] = {1, 2, 3};
    qdb::column_chunk chunk{"native_columns"};
    auto& ref = chunk.column_decimal64("d64", d64, 3, 2, &valid)
                    .column_decimal128("d128", d128.data(), 3, 9, &valid)
                    .column_decimal256("d256", d256.data(), 3, 76, &valid)
                    .column_f64_array("a", values, 12, 3, shape, 2, &valid)
                    .at_nanos(ts, 3);
    CHECK(&ref == &chunk);
    conn.flush_and_wait(chunk);
    const auto frames = mock->captured_requests();
    REQUIRE_FALSE(frames.empty());
    const auto check_body = [&](const char* column,
                                const std::vector<uint8_t>& body) {
        INFO("column: ", column);
        CHECK(std::any_of(frames.begin(), frames.end(), [&](const auto& frame) {
            return std::search(
                       frame.begin(), frame.end(), body.begin(), body.end()) !=
                   frame.end();
        }));
    };
    const auto append_u64_le = [](std::vector<uint8_t>& body, uint64_t value) {
        for (unsigned shift = 0; shift < 64; shift += 8)
            body.push_back(static_cast<uint8_t>(value >> shift));
    };
    // Null flag, bitmap, scale, then only the non-null mantissas in LE.
    std::vector<uint8_t> body{1, 2, 2};
    append_u64_le(body, 12345);
    append_u64_le(body, static_cast<uint64_t>(-12345));
    check_body("d64", body);
    body = {1, 2, 9};
    body.insert(body.end(), d128.begin(), d128.begin() + 16);
    body.insert(body.end(), d128.begin() + 32, d128.end());
    check_body("d128", body);
    body = {1, 2, 76};
    body.insert(body.end(), d256.begin(), d256.begin() + 32);
    body.insert(body.end(), d256.begin() + 64, d256.end());
    check_body("d256", body);

    body = {1, 2};
    for (size_t row : {size_t{0}, size_t{2}})
    {
        // Each non-null array has ndim=2, shape=[2, 2], then four doubles.
        body.insert(body.end(), {2, 2, 0, 0, 0, 2, 0, 0, 0});
        for (size_t i = 0; i < 4; ++i)
        {
            uint64_t value_bits;
            std::memcpy(&value_bits, &values[row * 4 + i], sizeof(value_bits));
            append_u64_le(body, value_bits);
        }
    }
    check_body("a", body);
    CHECK(chunk.row_count() == 0);
    conn.drop_on_return();
}

TEST_CASE("column_chunk native columns report validation errors")
{
    const int64_t d64[] = {1};
    const uint8_t wide[32] = {};
    const double values[] = {1, 2, 3, 4};
    const uint32_t shape[] = {2, 2};
    const uint32_t zero_shape[] = {0};
    const uint8_t bits[] = {3};
    const qdb::validity_view wrong_validity{bits, 2};
    qdb::column_chunk chunk{"t"};
    CHECK_THROWS_AS(
        chunk.column_decimal64("d64", d64, 1, 0, &wrong_validity),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal128("d128", wide, 1, 0, &wrong_validity),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal256("d256", wide, 1, 0, &wrong_validity),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_f64_array("a", values, 4, 1, shape, 2, &wrong_validity),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal64("d64", d64, 1, 19), qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal128("d128", wide, 1, 39), qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal256("d256", wide, 1, 77), qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_f64_array("a", values, 3, 1, shape, 2),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_f64_array("a", values, 4, 1, zero_shape, 1),
        qdb::line_sender_error);
    CHECK(chunk.row_count() == 0);
    chunk.column_decimal64("d64", d64, 1, 0);
    CHECK_THROWS_AS(
        chunk.column_f64_array("a", values, 4, 2, shape, 2),
        qdb::line_sender_error);
    CHECK_THROWS_AS(
        chunk.column_decimal128("d64", wide, 1, 0), qdb::line_sender_error);
}

TEST_CASE("column_chunk native arrays enforce the row limit at append")
{
    constexpr size_t max_rows = 16 * 1024 * 1024;
    const std::vector<double> data(max_rows + 1);
    const uint32_t shape[] = {1};
    qdb::column_chunk chunk{"t"};
    // The FFI must check the row limit before borrowing the data buffer.
    CHECK_THROWS_WITH_AS(
        chunk.column_f64_array(
            "a", nullptr, max_rows + 1, max_rows + 1, shape, 1),
        doctest::Contains("MAX_CHUNK_ROWS"),
        qdb::line_sender_error);
    CHECK_THROWS_WITH_AS(
        chunk.column_f64_array(
            "a", data.data(), data.size(), max_rows + 1, shape, 1),
        doctest::Contains("MAX_CHUNK_ROWS"),
        qdb::line_sender_error);
    CHECK(chunk.row_count() == 0);
    chunk.column_f64_array("a", data.data(), max_rows, max_rows, shape, 1);
    CHECK(chunk.row_count() == max_rows);
}

TEST_CASE("column_chunk fluent chaining returns the same chunk")
{
    qdb::column_chunk chunk{"t"};
    int64_t v[] = {1, 2, 3};
    double f[] = {1.5, 2.5, 3.5};
    int64_t ts[] = {1, 2, 3};
    auto& ref =
        chunk.column_i64("v", v, 3).column_f64("f", f, 3).at_nanos(ts, 3);
    CHECK(&ref == &chunk);
    CHECK(chunk.row_count() == 3);
}

TEST_CASE("pool construction throws on invalid connect string")
{
    CHECK_THROWS_AS(questdb::pool{"http::not-a-qwp-string;"}, questdb::error);
}

TEST_CASE("periodic durability config errors cross the C API as ConfigError")
{
    check_db_config_error(
        "ws::addr=127.0.0.1:1;lazy_connect=true;"
        "sf_dir=unused-periodic-config-test;sf_durability=periodic;"
        "sf_sync_interval_millis=0;",
        "\"sf_sync_interval_millis\" must be greater than 0.");
    check_db_config_error(
        "ws::addr=127.0.0.1:1;lazy_connect=true;"
        "sf_sync_interval_millis=5000;",
        "sf_sync_interval_millis requires sf_durability=periodic");
}

TEST_CASE("valid periodic durability config crosses the C API")
{
    const std::string conf =
        "ws::addr=127.0.0.1:1;lazy_connect=true;"
        "sender_pool_min=0;query_pool_min=0;"
        "sf_dir=unused-periodic-config-test;sf_durability=periodic;"
        "sf_sync_interval_millis=123;";
    questdb_error* err = nullptr;
    questdb_db* raw_db = questdb_db_connect(conf.c_str(), conf.size(), &err);
    std::unique_ptr<questdb_error, decltype(&questdb_error_free)> owned_err{
        err, &questdb_error_free};
    REQUIRE(raw_db != nullptr);
    std::unique_ptr<questdb_db, decltype(&questdb_db_close)> db{
        raw_db, &questdb_db_close};
    CHECK(err == nullptr);
}

TEST_CASE("borrowed_sender returns conn to pool on destructor")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};

    {
        auto conn = db.borrow_sender();
        CHECK(static_cast<bool>(conn));
        // The background runner opens one connection; wait for it to land.
        REQUIRE(mock->wait_for_accepts(1));
    }
    // Drop returns the sender to the pool (recycled, not dropped).
    {
        auto conn = db.borrow_sender();
        CHECK(static_cast<bool>(conn));
    }
    // The re-borrow reused the recycled connection: the mock only ever
    // accepted one connection, never a second.
    CHECK(mock->accepts() == 1);
}

TEST_CASE("borrowed_sender move transfers ownership without double-return")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto a = db.borrow_sender();
    REQUIRE(static_cast<bool>(a));

    auto b = std::move(a);
    CHECK_FALSE(static_cast<bool>(a));
    CHECK(static_cast<bool>(b));
}

TEST_CASE("column_chunk flush round-trips through the mock")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    qdb::column_chunk chunk{"trades"};
    int64_t qty[] = {10, 20, 30};
    int64_t ts[] = {
        1'700'000'000'000'000'000LL,
        1'700'000'000'000'000'001LL,
        1'700'000'000'000'000'002LL};
    chunk.column_i64("qty", qty, 3).at_nanos(ts, 3);

    CHECK_FALSE(conn.published_fsn().has_value());
    CHECK_FALSE(conn.acked_fsn().has_value());

    const auto fsn = conn.flush_and_get_fsn(chunk);
    REQUIRE(fsn.has_value());
    CHECK(chunk.row_count() == 0);
    CHECK(conn.published_fsn() == fsn);
    CHECK_FALSE(conn.acked_fsn().has_value());

    // The mock graceful-closes after one frame, so sync() would hang.
    conn.drop_on_return();
}

TEST_CASE("column_chunk symbol column round-trips through the mock")
{
    // Exercises the columnar symbol FFI (qwp_chunk_symbol_i32) end to
    // end: append a dictionary-encoded SYMBOL column, flush, and confirm the
    // frame reaches the mock. Previously only the row API's .symbol() was
    // covered in C/C++; the column-major symbol appender had no test on the C
    // ABI.
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    qdb::column_chunk chunk{"trades"};
    const int32_t codes[] = {0, 1, 0};
    const int32_t dict_offsets[] = {0, 4, 8};
    const uint8_t dict_bytes[] = {'A', 'A', 'P', 'L', 'M', 'S', 'F', 'T'};
    int64_t ts[] = {
        1'700'000'000'000'000'000LL,
        1'700'000'000'000'000'001LL,
        1'700'000'000'000'000'002LL};
    chunk.symbol_i32("sym", codes, 3, dict_offsets, 3, dict_bytes, 8)
        .at_nanos(ts, 3);
    CHECK(chunk.row_count() == 3);

    const auto fsn = conn.flush_and_get_fsn(chunk);
    REQUIRE(fsn.has_value());
    CHECK(chunk.row_count() == 0);
    CHECK(conn.published_fsn() == fsn);
    conn.drop_on_return();
}

TEST_CASE("column_chunk symbol_i8 / symbol_i16 round-trip through the mock")
{
    // The i32 case is covered above; the narrow-width appenders
    // (qwp_chunk_symbol_i8 / _i16) do their own code -> global-id
    // conversion and range check at the C boundary, so exercise them end to end
    // too. Under the FFI `panic = "abort"` profile a width-specific bug (a bad
    // cast or an out-of-range slot index) would abort the host rather than
    // error.
    const int32_t dict_offsets[] = {0, 4, 8};
    const uint8_t dict_bytes[] = {'A', 'A', 'P', 'L', 'M', 'S', 'F', 'T'};
    int64_t ts[] = {
        1'700'000'000'000'000'000LL,
        1'700'000'000'000'000'001LL,
        1'700'000'000'000'000'002LL};

    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    SUBCASE("i8 codes")
    {
        qdb::column_chunk chunk{"trades"};
        const int8_t codes[] = {0, 1, 0};
        chunk.symbol_i8("sym", codes, 3, dict_offsets, 3, dict_bytes, 8)
            .at_nanos(ts, 3);
        CHECK(chunk.row_count() == 3);
        const auto fsn = conn.flush_and_get_fsn(chunk);
        REQUIRE(fsn.has_value());
        CHECK(chunk.row_count() == 0);
    }

    SUBCASE("i16 codes")
    {
        qdb::column_chunk chunk{"trades"};
        const int16_t codes[] = {1, 0, 1};
        chunk.symbol_i16("sym", codes, 3, dict_offsets, 3, dict_bytes, 8)
            .at_nanos(ts, 3);
        CHECK(chunk.row_count() == 3);
        const auto fsn = conn.flush_and_get_fsn(chunk);
        REQUIRE(fsn.has_value());
        CHECK(chunk.row_count() == 0);
    }

    conn.drop_on_return();
}

TEST_CASE("column_chunk symbol append validates codes and UTF-8 at the C ABI")
{
    // The encoder relies on every non-null code being a valid dict index, and
    // QuestDB SYMBOLs are UTF-8, so both are rejected eagerly at append -- a
    // bad value would otherwise be interned, persisted to the store-and-forward
    // side-file, and locally ACKed, then rejected by the server, stranding the
    // dependent queued frame.
    SUBCASE("out-of-range code is rejected")
    {
        qdb::column_chunk chunk{"trades"};
        const int32_t bad_codes[] = {0, 99};
        const int32_t dict_offsets[] = {0, 5};
        const uint8_t dict_bytes[] = {'a', 'l', 'p', 'h', 'a'};
        CHECK_THROWS_AS(
            chunk.symbol_i32(
                "sym", bad_codes, 2, dict_offsets, 2, dict_bytes, 5),
            qdb::line_sender_error);
    }
    SUBCASE("non-UTF-8 dictionary bytes are rejected")
    {
        qdb::column_chunk chunk{"trades"};
        const int32_t codes[] = {0};
        const int32_t dict_offsets[] = {0, 2};
        const uint8_t bad_bytes[] = {0xff, 0xfe};
        CHECK_THROWS_AS(
            chunk.symbol_i32("sym", codes, 1, dict_offsets, 2, bad_bytes, 2),
            qdb::line_sender_error);
    }
}

TEST_CASE("column_chunk flush_and_wait round-trips through the mock")
{
    auto mock = spawn_acking_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    qdb::column_chunk chunk{"trades"};
    int64_t qty[] = {10, 20, 30};
    int64_t ts[] = {
        1'700'000'000'000'000'000LL,
        1'700'000'000'000'000'001LL,
        1'700'000'000'000'000'002LL};
    chunk.column_i64("qty", qty, 3).at_nanos(ts, 3);

    conn.flush_and_wait(chunk);
    CHECK(chunk.row_count() == 0);
    conn.drop_on_return();
}

TEST_CASE("one borrowed_sender sends a Buffer and a Chunk")
{
    qm::Script ack_two_frames = {
        qm::ActionAwaitClientFrame{0x51},
        qm::ActionSendRaw{qm::ingress_ok_frame()},
        qm::ActionAwaitClientFrame{0x51},
        qm::ActionSendRaw{qm::ingress_ok_frame(1)}};
    auto mock = std::make_unique<qm::MockServer>(
        std::vector<qm::Script>{std::move(ack_two_frames)});
    questdb::pool db{conf_for(mock->addr())};
    auto sender = db.borrow_sender();
    CHECK(sender);

    auto empty = sender.new_buffer();
    CHECK_FALSE(sender.published_fsn().has_value());
    CHECK_FALSE(sender.acked_fsn().has_value());
    CHECK_FALSE(sender.flush_and_keep_and_get_fsn(empty).has_value());

    auto buf = sender.new_buffer();
    buf.table("trades")
        .symbol("sym", "ETH-USD")
        .column("price", 2615.54)
        .at(qdb::timestamp_nanos::now());
    const auto buffer_fsn = sender.flush_and_get_fsn(buf);
    REQUIRE(buffer_fsn.has_value());

    qdb::column_chunk chunk{"trades"};
    const int64_t qty[] = {10};
    const int64_t ts[] = {1'700'000'000'000'000'000LL};
    chunk.column_i64("qty", qty, 1).at_nanos(ts, 1);
    const auto chunk_fsn = sender.flush_and_get_fsn(chunk);
    REQUIRE(chunk_fsn.has_value());
    CHECK(*chunk_fsn > *buffer_fsn);
    sender.wait(qdb::qwpws_ack_level::ok, std::chrono::seconds{2});
    CHECK(sender.acked_fsn().value_or(0) >= *chunk_fsn);

    sender.drop_on_return();
}

// The QWP/WS row buffer reaches C and C++ through the pool, and its rewind
// records lengths rather than copying what it discards. On a real connection
// the discarded rows' symbols would ride in the published frame's dictionary
// if the rewind left their cells behind.
TEST_CASE("borrowed_sender publishes only the rows a bookmark rewind kept")
{
    auto mock = spawn_acking_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto sender = db.borrow_sender();

    auto buf = sender.new_buffer();
    buf.table("trades")
        .symbol("sym", "keep")
        .column("qty", int64_t{1})
        .at_now();

    auto bm = buf.bookmark();
    // Several rows past the bookmark: unwinding one is the case a single-row
    // rollback happens to cover, unwinding several is not.
    for (int i = 0; i < 3; ++i)
    {
        buf.table("trades")
            .symbol("sym", "drop-" + std::to_string(i))
            .column("qty", static_cast<int64_t>(100 + i))
            .at_now();
    }
    CHECK(buf.row_count() == 4);

    buf.rewind_to_bookmark(bm);
    CHECK(buf.row_count() == 1);

    sender.flush_and_wait(buf);

    auto requests = mock->captured_requests();
    REQUIRE(requests.size() == 1);
    const std::string frame{
        reinterpret_cast<const char*>(requests[0].data()), requests[0].size()};
    CHECK(frame.find("keep") != std::string::npos);
    CHECK(frame.find("drop-") == std::string::npos);

    sender.drop_on_return();
}

TEST_CASE("borrowed_sender flush_and_wait round-trips through the mock")
{
    auto mock = spawn_acking_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto rs = db.borrow_sender();

    auto buf = rs.new_buffer();
    buf.table("trades")
        .symbol("sym", "ETH-USD")
        .column("price", 2615.54)
        .at(qdb::timestamp_nanos::now());
    rs.flush_and_wait(buf);
    const auto published = rs.published_fsn();
    REQUIRE(published.has_value());
    const auto acked = rs.acked_fsn();
    REQUIRE(acked.has_value());
    CHECK(*acked >= *published);
    rs.drop_on_return();
}

TEST_CASE("qwp_sender_flush_buffer_and_wait: NULL buffer -> invalid_api_call")
{
    // Raw C-ABI guard: a NULL buffer must report invalid_api_call, not
    // dereference the pointer.
    auto mock = spawn_mock(1);
    const std::string conf = conf_for(mock->addr());
    line_sender_error* err = nullptr;
    questdb_db* db = questdb_db_connect(conf.c_str(), conf.size(), &err);
    REQUIRE(db != nullptr);
    REQUIRE(err == nullptr);
    qwp_sender* rs = questdb_db_borrow_sender(db, &err);
    REQUIRE(rs != nullptr);
    REQUIRE(err == nullptr);

    const bool ok =
        qwp_sender_flush_buffer_and_wait(rs, nullptr, qwpws_ack_level_ok, &err);
    CHECK_FALSE(ok);
    REQUIRE(err != nullptr);
    CHECK(
        line_sender_error_get_code(err) == line_sender_error_invalid_api_call);
    line_sender_error_free(err);

    questdb_db_drop_sender(db, rs);
    questdb_db_close(db);
}

TEST_CASE("borrowed_sender::new_buffer preserves max_name_len on lazy reinit")
{
    // A buffer minted from a unified sender configured with `max_name_len=16`
    // must, after a move nulls its impl, lazily re-init with that same cap —
    // not the default 127. The cap check is `name.len() > max_name_len`, so
    // the boundary is exact: 16 chars is accepted, 17 rejected. Pinning both
    // sides proves the sender's cap (not the 127 default) was carried over.
    // Each case needs a fresh buffer: a second `table()` on a buffer that
    // already accepted one would fail with a *state* error, masking the cap.
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr(), "max_name_len=16;")};
    auto rs = db.borrow_sender();

    {
        // 17 chars: rejected by the cap-16 re-init (pins cap <= 16).
        auto buf = rs.new_buffer();
        auto moved =
            std::move(buf); // nulls buf._impl; table() triggers may_init
        CHECK(moved.row_count() == 0);
        try
        {
            buf.table("table_name_len_17");
            FAIL("17-char name must exceed the cap-16 re-init");
        }
        catch (const qdb::line_sender_error& e)
        {
            CHECK(e.code() == qdb::line_sender_error_code::invalid_name);
        }
    }

    {
        // 16 chars: accepted (pins cap >= 16).
        auto buf = rs.new_buffer();
        auto moved = std::move(buf);
        CHECK_NOTHROW(buf.table("table_name_len16"));
    }

    rs.drop_on_return();
}

TEST_CASE("borrowed_sender::wait rejects a negative timeout")
{
    // The negative-timeout guard throws before any FFI call, so it is safe to
    // exercise against the one-shot mock: nothing is published, so there is no
    // ack to wait for and no hang risk.
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto rs = db.borrow_sender();

    CHECK_THROWS_AS(
        rs.wait(qdb::qwpws_ack_level::ok, std::chrono::milliseconds{-1}),
        qdb::line_sender_error);

    rs.drop_on_return();
}

TEST_CASE("borrowed_sender::wait rejects durable ACK without opt-in")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto rs = db.borrow_sender();

    try
    {
        rs.wait(qdb::qwpws_ack_level::durable);
        FAIL("durable without opt-in must throw");
    }
    catch (const qdb::line_sender_error& e)
    {
        CHECK(e.code() == qdb::line_sender_error_code::invalid_api_call);
        CHECK(
            std::string{e.what()}.find("request_durable_ack=on") !=
            std::string::npos);
    }

    rs.drop_on_return();
}

TEST_CASE("borrowed_sender::wait rejects local durable ACK without opt-in")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto rs = db.borrow_sender();

    try
    {
        rs.wait(qdb::qwpws_ack_level::local_durable);
        FAIL("local durable without opt-in must throw");
    }
    catch (const qdb::line_sender_error& e)
    {
        CHECK(e.code() == qdb::line_sender_error_code::invalid_api_call);
        CHECK(
            std::string{e.what()}.find("request_durable_ack=local") !=
            std::string::npos);
    }

    rs.drop_on_return();
}

TEST_CASE("borrowed_sender::wait completes on a local durable ACK")
{
    auto mock = std::make_unique<qm::MockServer>(
        std::vector<qm::Script>{{qm::ActionServeLocalDurableAck{"trades"}}});
    questdb::pool db{conf_for(mock->addr(), "request_durable_ack=local;")};
    auto rs = db.borrow_sender();

    qdb::column_chunk chunk{"trades"};
    const int64_t qty[] = {10};
    const int64_t ts[] = {1'700'000'000'000'000'000LL};
    chunk.column_i64("qty", qty, 1).at_nanos(ts, 1);
    const auto fsn = rs.flush_and_get_fsn(chunk);
    REQUIRE(fsn.has_value());

    rs.wait(qdb::qwpws_ack_level::local_durable, std::chrono::seconds{5});
    const auto acked = rs.acked_fsn();
    REQUIRE(acked.has_value());
    CHECK(*acked >= *fsn);

    rs.drop_on_return();
}

namespace
{

// A mock that takes ingress frames as a server with a frame limit of
// `frame_limit` bytes does, on every connection.
std::unique_ptr<qm::MockServer> spawn_ingress_mock(size_t frame_limit)
{
    return std::make_unique<qm::MockServer>(
        std::vector<qm::Script>{{qm::ActionServeIngress{frame_limit}}});
}

// A pool that keeps its queue in memory and is connected when it is built, so
// that a borrowed sender knows the frame limit of its server. The mock
// serves no queries.
std::string ingress_conf_for(const std::string& addr)
{
    return "ws::addr=" + addr + ";query_pool_min=0;";
}

} // namespace

TEST_CASE("borrowed_sender sends a Buffer above the frame cap in frames")
{
    const size_t frame_limit = 64 * 1024;
    auto mock = spawn_ingress_mock(frame_limit);
    questdb::pool db{ingress_conf_for(mock->addr())};
    auto rs = db.borrow_sender();

    auto buffer = rs.new_buffer();
    for (int64_t i = 0; i < 20000; ++i)
        buffer.table("cpp_large_flush")
            .column("id", i)
            .at(qdb::timestamp_nanos{1'700'000'000'000'000'000LL + i});
    REQUIRE(buffer.size() > 4 * frame_limit);

    const auto fsn = rs.flush_and_get_fsn(buffer);
    REQUIRE(fsn.has_value());
    CHECK(buffer.row_count() == 0);
    rs.wait(qdb::qwpws_ack_level::ok, std::chrono::seconds{5});
    const auto acked = rs.acked_fsn();
    REQUIRE(acked.has_value());
    CHECK(*acked == *fsn);

    // The server answered the last frame, so it has counted them all: every
    // frame but the last has the defer flag, and the flush returns the number
    // of its last frame.
    const auto frames = mock->ingress_frames();
    REQUIRE(frames.size() > 4);
    CHECK(*fsn + 1 == frames.size());
    for (size_t i = 0; i < frames.size(); ++i)
    {
        CHECK(frames[i].size <= frame_limit);
        CHECK(frames[i].deferred == (i + 1 < frames.size()));
    }
}

TEST_CASE(
    "borrowed_sender whose Buffer flush stops part way throws "
    "flush_aborted and is closed by the pool")
{
    const size_t frame_limit = 1024 * 1024;
    // With the symbol of the first flush, one more than the symbol dictionary
    // of a connection holds (2,000,000 entries).
    const size_t symbols = 2'000'000;
    auto mock = spawn_ingress_mock(frame_limit);
    questdb::pool db{ingress_conf_for(mock->addr())};
    // Whether the error says that a frame of the failed flush may have been
    // sent: the network thread sends frames while the flush still cuts them,
    // so that depends on timing.
    bool in_doubt = false;
    auto large = [&] {
        auto rs = db.borrow_sender();
        auto buffer = rs.new_buffer();
        buffer.table("cpp_aborted_flush")
            .symbol("sym", "first")
            .at(qdb::timestamp_nanos{1'700'000'000'000'000'000LL});
        const auto before = rs.flush_and_get_fsn(buffer);
        REQUIRE(before.has_value());

        for (size_t i = 0; i < symbols; ++i)
            buffer.table("cpp_aborted_flush")
                .symbol("sym", std::to_string(i))
                .at(qdb::timestamp_nanos{
                    1'700'000'000'000'000'000LL + int64_t(i)});

        // The sender takes no more flushes either: not of that Buffer, and not
        // of a row whose symbol the dictionary holds, which would fit.
        auto small = rs.new_buffer();
        small.table("cpp_aborted_flush")
            .symbol("sym", "first")
            .at(qdb::timestamp_nanos{1'700'000'000'000'000'000LL});
        for (auto* flushed : {&buffer, &small})
        {
            const size_t rows = flushed->row_count();
            try
            {
                rs.flush(*flushed);
                FAIL("the flush must throw");
            }
            catch (const qdb::line_sender_error& e)
            {
                CHECK(e.code() == qdb::line_sender_error_code::flush_aborted);
                // A later flush fails with the code of the failed one, and
                // is not in doubt: nothing of it is sent.
                if (flushed == &buffer)
                {
                    in_doubt = e.in_doubt();
                    CHECK(
                        std::string{e.what()}.find(
                            "the flush stopped part way") != std::string::npos);
                }
                else
                {
                    CHECK_FALSE(e.in_doubt());
                    CHECK(
                        std::string{e.what()}.find(
                            "Nothing of this flush was sent") !=
                        std::string::npos);
                }
            }
            CHECK(flushed->row_count() == rows);
            CHECK(rs.published_fsn() == before);
        }
        CHECK(buffer.row_count() == symbols);

        // The sender still delivers the flush before the failed one.
        rs.wait(qdb::qwpws_ack_level::ok, std::chrono::seconds{5});
        CHECK(rs.acked_fsn() == before);
        return buffer;
    }();

    // The guard is gone: the pool closed the sender instead of keeping it.
    // The server took the flush before, and of the failed flush only frames
    // with the defer flag, never the frame that commits it, and any only if
    // the error said that some may have been sent.
    REQUIRE(mock->wait_for_ingress_closed(1));
    const auto frames = mock->ingress_frames();
    REQUIRE(frames.size() >= 1);
    for (size_t i = 0; i < frames.size(); ++i)
        CHECK(frames[i].deferred == (i > 0));
    CHECK((frames.size() == 1 || in_doubt));

    // The next borrower gets a new connection, which takes a flush.
    auto rs = db.borrow_sender();
    CHECK(mock->accepts() == 2);
    auto buffer = rs.new_buffer();
    buffer.table("cpp_aborted_flush")
        .symbol("sym", "first")
        .at(qdb::timestamp_nanos{1'700'000'000'000'000'000LL});
    rs.flush(buffer);
    rs.wait(qdb::qwpws_ack_level::ok, std::chrono::seconds{5});
    const auto later = mock->ingress_frames();
    REQUIRE(later.size() == frames.size() + 1);
    CHECK_FALSE(later.back().deferred);
    CHECK(large.row_count() == symbols);
}

TEST_CASE("flush rejects oversized table name")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    std::string oversized(200, 'x');
    qdb::column_chunk chunk{oversized};
    int64_t v[] = {1};
    int64_t t[] = {1};
    chunk.column_i64("v", v, 1).at_nanos(t, 1);

    CHECK_THROWS_AS(conn.flush(chunk), qdb::line_sender_error);
    CHECK(chunk.row_count() == 1);
    conn.drop_on_return();
}

TEST_CASE("wait rejects durable ACK without opt-in and keeps the chunk")
{
    auto mock = spawn_mock(1);
    questdb::pool db{conf_for(mock->addr())};
    auto conn = db.borrow_sender();

    qdb::column_chunk chunk{"trades"};
    int64_t qty[] = {10};
    int64_t ts[] = {1'700'000'000'000'000'000LL};
    chunk.column_i64("qty", qty, 1).at_nanos(ts, 1);

    // Durable is validated by `wait` (the ack barrier); with no `flush` no
    // frame is published, so the chunk is left intact and the exception
    // preserves the underlying `invalid_api_call` code.
    try
    {
        conn.wait(qdb::qwpws_ack_level::durable);
        FAIL("durable without opt-in must throw");
    }
    catch (const qdb::line_sender_error& e)
    {
        CHECK(e.code() == qdb::line_sender_error_code::invalid_api_call);
    }
    CHECK(chunk.row_count() == 1);
    conn.drop_on_return();
}

TEST_CASE("drop_on_return drops the conn instead of recycling it")
{
    auto mock = spawn_mock(2);
    questdb::pool db{conf_for(mock->addr())};

    {
        auto conn = db.borrow_sender();
        REQUIRE(mock->wait_for_accepts(1)); // first borrow opens conn #1
        conn.drop_on_return();              // force drop instead of recycle
    }
    {
        auto conn = db.borrow_sender();
        CHECK(static_cast<bool>(conn));
        // The slot was dropped (not recycled), so the re-borrow must open a
        // fresh conn #2 rather than reuse the first.
        REQUIRE(mock->wait_for_accepts(2));
    }
    CHECK(mock->accepts() == 2);
}

TEST_CASE("pool is move-constructible and move-assignable")
{
    auto mock = spawn_mock(1);
    questdb::pool a{conf_for(mock->addr())};
    REQUIRE(a.c_ptr() != nullptr);

    questdb::pool b{std::move(a)};
    CHECK(a.c_ptr() == nullptr);
    CHECK(b.c_ptr() != nullptr);
}

TEST_CASE("pool reap_idle is callable")
{
    auto mock = spawn_mock(2);
    questdb::pool db{conf_for(mock->addr(), "idle_timeout_ms=1;")};
    {
        auto conn = db.borrow_sender();
        (void)conn;
    }
    [[maybe_unused]] size_t closed = db.reap_idle();
}

namespace
{
// An owner name outside ASCII, and its `X-QWP-Owned-By` encoding.
const std::string owned_by_owner = "caf\xc3\xa9 team";
const std::string owned_by_encoded = "caf%C3%A9%20team";

using owned_by_requests = std::vector<std::optional<std::string>>;

// Acks the first frame, then keeps the connection until the client closes it.
qm::Script ack_one_frame_then_wait()
{
    return {
        qm::ActionAwaitClientFrame{0x51},
        qm::ActionSendRaw{qm::ingress_ok_frame()},
        qm::ActionAwaitClientFrame{0x51}};
}

// The error that building a standalone sender with `owner` throws.
qdb::line_sender_error owned_by_connect_error(
    const qm::MockServer& mock, const std::string& owner)
{
    auto opts = qdb::opts::from_conf("ws::addr=" + mock.addr() + ";");
    opts.owned_by(owner);
    try
    {
        qdb::line_sender sender{opts};
    }
    catch (const qdb::line_sender_error& e)
    {
        return e;
    }
    FAIL("the sender connected where the owner was not confirmed");
    return qdb::line_sender_error{
        qdb::line_sender_error_code::invalid_api_call, ""};
}
} // namespace

TEST_CASE("line_sender names its owner percent-encoded and accepts the echo")
{
    qm::MockServer mock{std::vector<qm::Script>{ack_one_frame_then_wait()}};
    auto opts = qdb::opts::from_conf("ws::addr=" + mock.addr() + ";");
    opts.owned_by(owned_by_owner);
    {
        // Connects, which takes an upgrade that confirms the owner.
        qdb::line_sender sender{opts};
        CHECK_FALSE(sender.must_close());
    }
    CHECK(mock.captured_owned_by() == owned_by_requests{owned_by_encoded});
}

TEST_CASE("owned_by in the connect string reaches the upgrade")
{
    qm::MockServer mock{std::vector<qm::Script>{ack_one_frame_then_wait()}};
    {
        qdb::line_sender sender{qdb::opts::from_conf(
            "ws::addr=" + mock.addr() + ";owned_by=team_a;")};
    }
    {
        // No owner, no header.
        qdb::line_sender sender{
            qdb::opts::from_conf("ws::addr=" + mock.addr() + ";")};
    }
    CHECK(
        mock.captured_owned_by() ==
        owned_by_requests{std::string{"team_a"}, std::nullopt});
}

TEST_CASE("line_sender fails to connect where its owner is not confirmed")
{
    // A server that predates `owned_by` ignores the header; the tables it
    // auto-created would not get the owner.
    qm::MockServer mock{std::vector<qm::Script>{
        {qm::ActionIgnoreOwnedBy{}, qm::ActionAwaitClientFrame{0x51}}}};
    const auto e = owned_by_connect_error(mock, owned_by_owner);
    CHECK(e.code() == qdb::line_sender_error_code::protocol_version_error);
    CHECK(
        std::string{e.what()} ==
        "WebSocket upgrade failed: server did not confirm owned_by, it cannot "
        "set the owner of auto-created tables and columns [host=127.0.0.1, "
        "port=" +
            mock.addr().substr(mock.addr().find(':') + 1) + ", owned_by=" +
            owned_by_owner + ", echoed=<no X-QWP-Owned-By header>]");
    CHECK(mock.captured_owned_by() == owned_by_requests{owned_by_encoded});
    // The client hung up without sending a frame the server would apply
    // without the owner.
    REQUIRE(mock.wait_for_finished(1));
    CHECK(mock.captured_requests().empty());
}

TEST_CASE("a 401 upgrade still captures the requested owner")
{
    qm::MockServer mock{std::vector<qm::Script>{{qm::ActionReject401{}}}};
    const auto e = owned_by_connect_error(mock, owned_by_owner);
    CHECK(e.code() == qdb::line_sender_error_code::auth_error);
    CHECK(mock.captured_owned_by() == owned_by_requests{owned_by_encoded});
}

TEST_CASE("line_sender reports the reason the server refused its owner")
{
    qm::MockServer mock{std::vector<qm::Script>{{qm::ActionRefuseOwnedBy{
        "owned_by refused: bob is not part of group team"}}}};
    const auto e = owned_by_connect_error(mock, "team");
    CHECK(e.code() == qdb::line_sender_error_code::auth_error);
    CHECK(
        std::string{e.what()} ==
        "WebSocket upgrade authentication failed: HTTP status 403 "
        "[reason=owned_by refused: bob is not part of group team]");
}

TEST_CASE("owned_by is supported for QWP/WebSocket only")
{
    for (const auto protocol :
         {qdb::protocol::tcp, qdb::protocol::http, qdb::protocol::udp})
    {
        qdb::opts opts{protocol, "127.0.0.1", 9009};
        CHECK_THROWS_WITH_AS(
            opts.owned_by("team_a"),
            "The \"owned_by\" setting is only supported for QWP/WebSocket.",
            qdb::line_sender_error);
    }
    CHECK_THROWS_WITH_AS(
        qdb::opts::from_conf("http::addr=127.0.0.1:9000;owned_by=team_a;"),
        "The \"owned_by\" setting is only supported for QWP/WebSocket.",
        qdb::line_sender_error);
    qdb::opts ws{qdb::protocol::ws, "127.0.0.1", 9000};
    CHECK_THROWS_WITH_AS(
        ws.owned_by(" "),
        "\"owned_by\" cannot be empty or blank.",
        qdb::line_sender_error);
}

TEST_CASE("line_sender_opts_owned_by reports errors through err_out")
{
    line_sender_utf8 host{};
    REQUIRE(::line_sender_utf8_init(&host, 9, "127.0.0.1", nullptr));
    line_sender_utf8 owner{};
    REQUIRE(::line_sender_utf8_init(&owner, 6, "team_a", nullptr));

    ::line_sender_opts* ws =
        ::line_sender_opts_new(::line_sender_protocol_ws, host, 9000);
    REQUIRE(ws != nullptr);
    line_sender_error* err = nullptr;
    CHECK(::line_sender_opts_owned_by(ws, owner, &err));
    CHECK(err == nullptr);
    ::line_sender_opts_free(ws);

    ::line_sender_opts* tcp =
        ::line_sender_opts_new(::line_sender_protocol_tcp, host, 9009);
    REQUIRE(tcp != nullptr);
    CHECK_FALSE(::line_sender_opts_owned_by(tcp, owner, &err));
    REQUIRE(err != nullptr);
    CHECK(::line_sender_error_get_code(err) == line_sender_error_config_error);
    ::line_sender_error_free(err);
    ::line_sender_opts_free(tcp);
}

TEST_CASE("pool names the owner on its sender connections")
{
    qm::MockServer mock{std::vector<qm::Script>{ack_one_frame_then_wait()}};
    questdb::pool db{conf_for(mock.addr(), "owned_by=team_a;")};
    auto sender = db.borrow_sender();
    auto buf = sender.new_buffer();
    buf.table("trades").column("qty", int64_t{7}).at_now();
    sender.flush_and_wait(buf);
    CHECK(mock.captured_owned_by() == owned_by_requests{std::string{"team_a"}});
    sender.drop_on_return();
}
