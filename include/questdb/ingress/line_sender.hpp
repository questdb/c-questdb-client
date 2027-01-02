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

#pragma once

#include "line_sender_array.hpp"
#include "line_sender_decimal.hpp"
#include "../oidc.hpp"
#include "../token_provider.hpp"

namespace questdb::ingress
{
class buffer_bookmark
{
public:
    /** Default-constructed bookmarks are intentionally invalid. */
    buffer_bookmark() noexcept
        : _impl{0, 0}
    {
    }

private:
    explicit buffer_bookmark(::line_sender_bookmark impl) noexcept
        : _impl{impl}
    {
    }

    ::line_sender_bookmark _impl;

    friend class line_sender_buffer;
};

class line_sender_buffer
{
public:
    /**
     * Construct an ILP buffer with the given ILP protocol version.
     *
     * This constructor is ILP-only. It does not create QWP/UDP buffers.
     * For protocol-neutral construction, especially when using QWP/UDP, prefer
     * `line_sender::new_buffer()`.
     */
    explicit line_sender_buffer(
        protocol_version version,
        size_t init_buf_size = 64 * 1024,
        size_t max_name_len = 127) noexcept
        : _impl{nullptr}
        , _protocol_version{version}
        , _init_buf_size{init_buf_size}
        , _max_name_len{max_name_len}
    {
    }

    /**
     * Construct a standalone QWP/UDP buffer.
     *
     * This is the QWP counterpart to the ILP-only constructor above.
     * For protocol-neutral construction tied to a sender instance, prefer
     * `line_sender::new_buffer()`.
     */
    static line_sender_buffer qwp_udp(
        size_t init_buf_size = 64 * 1024, size_t max_name_len = 127)
    {
        auto* raw_buffer =
            ::line_sender_buffer_new_qwp_with_max_name_len(max_name_len);
        try
        {
            line_sender_error::wrapped_call(
                ::line_sender_buffer_reserve, raw_buffer, init_buf_size);
        }
        catch (...)
        {
            ::line_sender_buffer_free(raw_buffer);
            throw;
        }
        return line_sender_buffer{
            raw_buffer,
            protocol_version::v1,
            init_buf_size,
            max_name_len,
            _backend_kind::qwp_udp};
    }

    /**
     * Construct a standalone QWP/WebSocket columnar buffer.
     *
     * This is the buffer kind a pooled `borrowed_sender` requires. Prefer
     * `borrowed_sender::new_buffer()`, which uses the pool configuration.
     */
    static line_sender_buffer qwp_ws(
        size_t init_buf_size = 64 * 1024, size_t max_name_len = 127)
    {
        auto* raw_buffer =
            ::line_sender_buffer_new_qwp_ws_with_max_name_len(max_name_len);
        try
        {
            line_sender_error::wrapped_call(
                ::line_sender_buffer_reserve, raw_buffer, init_buf_size);
        }
        catch (...)
        {
            ::line_sender_buffer_free(raw_buffer);
            throw;
        }
        return line_sender_buffer{
            raw_buffer,
            protocol_version::v1,
            init_buf_size,
            max_name_len,
            _backend_kind::qwp_ws};
    }

    line_sender_buffer(const line_sender_buffer& other)
        : _impl{
              other._impl
                  ? line_sender_error::wrapped_call(
                        ::line_sender_buffer_clone, other._impl)
                  : nullptr}
        , _protocol_version{other._protocol_version}
        , _init_buf_size{other._init_buf_size}
        , _max_name_len{other._max_name_len}
        , _backend{other._backend}

    {
    }

    line_sender_buffer(line_sender_buffer&& other) noexcept
        : _impl{other._impl}
        , _protocol_version{other._protocol_version}
        , _init_buf_size{other._init_buf_size}
        , _max_name_len{other._max_name_len}
        , _backend{other._backend}

    {
        other._impl = nullptr;
    }

    line_sender_buffer& operator=(const line_sender_buffer& other)
    {
        if (this != &other)
        {
            // Clone before freeing the old buffer so a clone failure leaves
            // *this unchanged (strong exception guarantee).
            ::line_sender_buffer* new_impl =
                other._impl ? line_sender_error::wrapped_call(
                                  ::line_sender_buffer_clone, other._impl)
                            : nullptr;
            ::line_sender_buffer_free(_impl);
            _impl = new_impl;
            _init_buf_size = other._init_buf_size;
            _max_name_len = other._max_name_len;
            _protocol_version = other._protocol_version;
            _backend = other._backend;
        }
        return *this;
    }

    line_sender_buffer& operator=(line_sender_buffer&& other) noexcept
    {
        if (this != &other)
        {
            ::line_sender_buffer_free(_impl);
            _impl = other._impl;
            _init_buf_size = other._init_buf_size;
            _max_name_len = other._max_name_len;
            _protocol_version = other._protocol_version;
            _backend = other._backend;
            other._impl = nullptr;
        }
        return *this;
    }

    /**
     * Pre-allocate to ensure the buffer has enough capacity for at least
     * the specified additional byte count. This may be rounded up.
     * This does not allocate if such additional capacity is already
     * satisfied.
     *
     * For ILP buffers this is expressed in bytes. For QWP buffers this is
     * only a best-effort hint and may be ignored.
     * See: `capacity`.
     */
    void reserve(size_t additional)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_reserve, _impl, additional);
    }

    /**
     * Get the current buffer capacity.
     *
     * For ILP buffers this is byte capacity. For QWP buffers this is an
     * implementation-defined capacity hint and should not be interpreted as
     * byte capacity.
     */
    size_t capacity() const noexcept
    {
        if (_impl)
            return ::line_sender_buffer_capacity(_impl);
        else
            return 0;
    }

    /**
     * The current encoded size of the buffered data.
     *
     * For ILP buffers this is the exact pending byte length. For QWP/UDP
     * buffers this is a buffered size hint, not the exact size of any
     * eventual datagram. For QWP/WebSocket buffers it is at least the size of
     * the frame that flushing the buffer encodes, unless store-and-forward
     * has fallen back to sending full symbol dictionaries because its symbol
     * side-file could not be opened or rolled back.
     */
    size_t size() const noexcept
    {
        if (_impl)
            return ::line_sender_buffer_size(_impl);
        else
            return 0;
    }

    /** The number of rows accumulated in the buffer. */
    size_t row_count() const noexcept
    {
        if (_impl)
            return ::line_sender_buffer_row_count(_impl);
        else
            return 0;
    }

    /**
     * Tell whether the buffer is transactional.
     *
     * ILP buffers are transactional iff they contain data for at most one
     * table. QWP/UDP does not support transactional flushes, so QWP buffers
     * always return `false`.
     */
    bool transactional() const noexcept
    {
        if (_impl)
            return ::line_sender_buffer_transactional(_impl);
        else
            return 0;
    }

#if __cplusplus >= 202002L
    using buffer_view = std::span<const std::byte>;
#endif

    /**
     * Get a bytes view of the contents of the buffer
     * (not guaranteed to be an encoded string).
     *
     * This is only meaningful for ILP buffers. For QWP buffers the returned
     * view is currently empty because rows are encoded into UDP datagrams only
     * during `flush()`.
     */
    buffer_view peek() const noexcept
    {
        if (_impl)
        {
            auto view = ::line_sender_buffer_peek(_impl);
            return {reinterpret_cast<const std::byte*>(view.buf), view.len};
        }
        return {};
    }

    /**
     * Capture a bookmark for the current buffer state.
     *
     * Capturing a new bookmark replaces the previously stored bookmark or
     * marker.
     */
    buffer_bookmark bookmark()
    {
        may_init();
        ::line_sender_bookmark out{};
        ::line_sender_error* c_err{nullptr};
        if (::line_sender_buffer_bookmark(_impl, &out, &c_err))
            return buffer_bookmark{out};
        line_sender_error::throw_from_c(c_err);
    }

    /**
     * Rewind the buffer to a previously captured bookmark.
     *
     * On success, the stored bookmark is consumed.
     */
    void rewind_to_bookmark(buffer_bookmark bookmark)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_rewind_to_bookmark, _impl, bookmark._impl);
    }

    /**
     * Discard a previously captured bookmark if it is still current.
     */
    void clear_bookmark(buffer_bookmark bookmark) noexcept
    {
        if (_impl)
            ::line_sender_buffer_clear_bookmark(_impl, bookmark._impl);
    }

    /**
     * Mark a rewind point.
     * This allows undoing accumulated changes to the buffer for one or more
     * rows by calling `rewind_to_marker`.
     * Any previously stored rewind point will be discarded, including one
     * established by `bookmark()`.
     * Once the marker is no longer needed, call `clear_marker`.
     */
    void set_marker()
    {
        may_init();
        line_sender_error::wrapped_call(::line_sender_buffer_set_marker, _impl);
    }

    /**
     * Undo all changes since the currently stored rewind point was captured.
     *
     * This may rewind a state established by either `set_marker()` or
     * `bookmark()`.
     *
     * As a side-effect, this also clears the stored rewind point.
     */
    void rewind_to_marker()
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_rewind_to_marker, _impl);
    }

    /**
     * Discard the current stored rewind point, including one established by
     * `bookmark()`.
     */
    void clear_marker() noexcept
    {
        if (_impl)
            ::line_sender_buffer_clear_marker(_impl);
    }

    /**
     * Remove all accumulated data and prepare the buffer for new lines.
     * This does not affect the buffer's capacity. Any stored rewind point
     * (marker or bookmark) is discarded.
     */
    void clear() noexcept
    {
        if (_impl)
            ::line_sender_buffer_clear(_impl);
    }

    /**
     * Start recording a new row for the given table.
     * @param name Table name.
     */
    line_sender_buffer& table(table_name_view name)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_table, _impl, name._impl);
        return *this;
    }

    /**
     * Record a symbol value for the given column.
     * For ILP buffers, record all symbol columns before any other column type.
     * QWP buffers allow symbol and non-symbol columns in any order before the
     * designated timestamp.
     *
     * When the buffer is flushed over QWP/WebSocket — whether by a pooled
     * sender or by `line_sender::flush*` on a `line_sender` opened against a
     * `ws://` / `wss://` address — every distinct symbol recorded here is
     * interned into the *same* connection-scoped dictionary the chunk API uses:
     * capped at 2,000,000 entries and 256 MiB of UTF-8 across the whole
     * connection, not per buffer or per flush. Exceeding it throws
     * `error_code::symbol_dict_full`, and the dictionary is only reset by
     * retiring the connection that owns it. For a standalone `line_sender` that
     * means `close_drain()` — checked — and only then letting the sender go;
     * the destructor and `close()` drain nothing, so every
     * published-but-unacked frame would be discarded with no wait. See the
     * symbol-column preamble in `qwp_sender.h` for the per-flavour list. ILP
     * (TCP/HTTP) and QWP/UDP flushes carry no such dictionary and are
     * unaffected.
     *
     * @param name Column name.
     * @param value Column value.
     */
    line_sender_buffer& symbol(column_name_view name, utf8_view value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_symbol, _impl, name._impl, value._impl);
        return *this;
    }

    // Require specific overloads of `column` to avoid
    // involuntary usage of the `bool` overload or similar.
    template <
        typename T,
        typename std::enable_if_t<
            // Integral types that are NOT bool or int64_t
            (std::is_integral_v<std::decay_t<T>> &&
             !std::is_same_v<std::decay_t<T>, bool> &&
             !std::is_same_v<std::decay_t<T>, int64_t>) ||

                // Floating-point types that are NOT double
                (std::is_floating_point_v<std::decay_t<T>> &&
                 !std::is_same_v<std::decay_t<T>, double>) ||

                // Pointer types (which can implicitly convert to bool)
                std::is_pointer_v<std::decay_t<T>>

            ,
            int> = 0>
    line_sender_buffer& column(column_name_view name, T value) = delete;

    /**
     * Record a boolean value for the given column.
     * @param name Column name.
     * @param value Column value.
     */
    line_sender_buffer& column(column_name_view name, bool value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_bool, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record an integer value for the given column.
     * @param name Column name.
     * @param value Column value.
     */
    line_sender_buffer& column(column_name_view name, int64_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i64, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a floating-point value for the given column.
     * @param name Column name.
     * @param value Column value.
     */
    line_sender_buffer& column(column_name_view name, double value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_f64, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record an 8-bit signed integer (BYTE on the wire). QWP-only.
     *
     * On ILP buffers this throws line_sender_error_invalid_api_call.
     */
    line_sender_buffer& column_i8(column_name_view name, int8_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i8, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a 16-bit signed integer (SHORT on the wire). QWP-only.
     */
    line_sender_buffer& column_i16(column_name_view name, int16_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i16, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a 32-bit signed integer (INT on the wire). QWP-only.
     */
    line_sender_buffer& column_i32(column_name_view name, int32_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i32, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a 32-bit floating-point value (FLOAT on the wire). QWP-only.
     */
    line_sender_buffer& column_f32(column_name_view name, float value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_f32, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a multidimensional array of `double` values.
     *
     * QuestDB server version 9.0.0 or later is required for array support.
     *
     * @tparam T    Element type (current only `double` is supported).
     * @tparam M    Array stride size mode (bytes or elements).
     *
     * @param name    Column name.
     * @param data    Multi-dimensional array.
     */
    template <typename T, array::strides_mode M>
    line_sender_buffer& column(
        column_name_view name, const array::strided_view<T, M>& array)
    {
        static_assert(
            std::is_same_v<T, double> || std::is_same_v<T, int64_t>,
            "Only double and int64_t types are supported for arrays");
        may_init();
        if constexpr (std::is_same_v<T, double>)
        {
            switch (M)
            {
            case array::strides_mode::bytes:
                line_sender_error::wrapped_call(
                    ::line_sender_buffer_column_f64_arr_byte_strides,
                    _impl,
                    name._impl,
                    array.rank(),
                    array.shape(),
                    array.strides(),
                    array.data(),
                    array.data_size());
                break;
            case array::strides_mode::elements:
                line_sender_error::wrapped_call(
                    ::line_sender_buffer_column_f64_arr_elem_strides,
                    _impl,
                    name._impl,
                    array.rank(),
                    array.shape(),
                    array.strides(),
                    array.data(),
                    array.data_size());
                break;
            }
        }
        else
        {
            switch (M)
            {
            case array::strides_mode::bytes:
                line_sender_error::wrapped_call(
                    ::line_sender_buffer_column_i64_arr_byte_strides,
                    _impl,
                    name._impl,
                    array.rank(),
                    array.shape(),
                    array.strides(),
                    array.data(),
                    array.data_size());
                break;
            case array::strides_mode::elements:
                line_sender_error::wrapped_call(
                    ::line_sender_buffer_column_i64_arr_elem_strides,
                    _impl,
                    name._impl,
                    array.rank(),
                    array.shape(),
                    array.strides(),
                    array.data(),
                    array.data_size());
                break;
            }
        }
        return *this;
    }

    /**
     * Records a multidimensional array of double-precision values with c_major
     * layout.
     *
     * QuestDB server version 9.0.0 or later is required for array support.
     *
     * @tparam T    Element type (current only `double` is supported).
     * @tparam N    Number of elements in the flat data array
     *
     * @param name    Column name.
     * @param array   Multi-dimensional array.
     */
    template <typename T>
    line_sender_buffer& column(
        column_name_view name, const array::row_major_view<T>& array)
    {
        static_assert(
            std::is_same_v<T, double> || std::is_same_v<T, int64_t>,
            "Only double and int64_t types are supported for arrays");
        may_init();
        if constexpr (std::is_same_v<T, double>)
        {
            line_sender_error::wrapped_call(
                ::line_sender_buffer_column_f64_arr_c_major,
                _impl,
                name._impl,
                array.rank(),
                array.shape(),
                array.data(),
                array.data_size());
        }
        else
        {
            line_sender_error::wrapped_call(
                ::line_sender_buffer_column_i64_arr_c_major,
                _impl,
                name._impl,
                array.rank(),
                array.shape(),
                array.data(),
                array.data_size());
        }
        return *this;
    }

    /**
     * Record a multidimensional array of double-precision values.
     *
     * QuestDB server version 9.0.0 or later is required for array support.
     *
     * Use this method to record arrays of common or custom types such as
     * `std::vector`, `std::span`, `std::array`, or custom types that can be
     * converted to an array view.
     *
     * This overload uses a customization point to support additional types:
     * If you need to support your additional types you may implement a
     * `to_array_view_state_impl` function in the object's namespace (via ADL)
     * or in the `questdb::ingress::array` namespace.
     * Ensure that any additional customization points are included before
     * `line_sender.hpp`.
     *
     * @tparam ToArrayViewT  Type convertible to a custom object instance which
     *                       can be converted to an array view.
     * @param name           Column name.
     * @param array          Multi-dimensional array.
     */
    template <
        typename ToArrayViewT,
        std::enable_if_t<
            questdb::ingress::array::has_array_view_state_v<ToArrayViewT>,
            int> = 0>
    line_sender_buffer& column(column_name_view name, ToArrayViewT array)
    {
        may_init();
        const auto array_view_state =
            questdb::ingress::array::to_array_view_state(array);
        return column(name, array_view_state.view());
    }

    /**
     * Record a string value for the given column.
     * @param name Column name.
     * @param value Column value.
     */
    line_sender_buffer& column(column_name_view name, utf8_view value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_str, _impl, name._impl, value._impl);
        return *this;
    }

    template <size_t N>
    line_sender_buffer& column(column_name_view name, const char (&value)[N])
    {
        return column(name, utf8_view{value});
    }

    line_sender_buffer& column(column_name_view name, std::string_view value)
    {
        return column(name, utf8_view{value});
    }

    line_sender_buffer& column(column_name_view name, const std::string& value)
    {
        return column(name, utf8_view{value});
    }

    /**
     * Record an arbitrary-precision decimal value from a text representation.
     *
     * When specifying a decimal as a string, use a '.' to separate the whole
     * from the fractional parts. For example, "12.20".
     * Infinity is encoded as "+Infinity" or "-Infinity", while NaN as "NaN".
     * Note that Infinity and NaN values decay to nulls when stored in the
     * database.
     *
     * For better performance and precision control, consider using the binary
     * format via `decimal::decimal_view` instead.
     *
     * QuestDB server version 9.2.0 or later is required for decimal support.
     *
     * @param name  Column name.
     * @param value Decimal value as a validated UTF-8 string.
     */
    line_sender_buffer& column(
        column_name_view name, decimal::decimal_str_view value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec_str,
            _impl,
            name._impl,
            value.data(),
            value.size());
        return *this;
    }

    /**
     * Record an arbitrary-precision decimal value in binary format.
     *
     * The decimal is represented as an unscaled integer (mantissa) and a scale.
     * This provides precise control over the decimal representation and is more
     * efficient than text-based serialization.
     *
     * QuestDB server version 9.2.0 or later is required for decimal support.
     *
     * # Constraints
     *
     * - Maximum scale: 76 (QuestDB server limitation)
     * - Maximum mantissa size: 32 bytes (protocol limitation)
     *
     * @param name    Column name.
     * @param decimal Binary decimal view with scale and mantissa bytes.
     */
    line_sender_buffer& column(
        column_name_view name, const decimal::decimal_view& decimal)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec,
            _impl,
            name._impl,
            decimal.scale(),
            decimal.data(),
            decimal.data_size());
        return *this;
    }

    /**
     * Record a decimal string value as DECIMAL64 on the wire. QWP-only.
     */
    line_sender_buffer& column_dec64(
        column_name_view name, decimal::decimal_str_view value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec64_str,
            _impl,
            name._impl,
            value.data(),
            value.size());
        return *this;
    }

    /**
     * Record an unscaled-int decimal value as DECIMAL64 on the wire. QWP-only.
     */
    line_sender_buffer& column_dec64(
        column_name_view name, const decimal::decimal_view& decimal)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec64,
            _impl,
            name._impl,
            decimal.scale(),
            decimal.data(),
            decimal.data_size());
        return *this;
    }

    /**
     * Record a decimal string value as DECIMAL128 on the wire. QWP-only.
     */
    line_sender_buffer& column_dec128(
        column_name_view name, decimal::decimal_str_view value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec128_str,
            _impl,
            name._impl,
            value.data(),
            value.size());
        return *this;
    }

    /**
     * Record an unscaled-int decimal value as DECIMAL128 on the wire. QWP-only.
     */
    line_sender_buffer& column_dec128(
        column_name_view name, const decimal::decimal_view& decimal)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_dec128,
            _impl,
            name._impl,
            decimal.scale(),
            decimal.data(),
            decimal.data_size());
        return *this;
    }

    /**
     * Record a UUID column value. QWP-only.
     * For canonical RFC-4122 bytes, use `column_chunk::column_uuid` instead of
     * splitting the bytes into `lo` and `hi`.
     */
    line_sender_buffer& column_uuid(
        column_name_view name, uint64_t lo, uint64_t hi)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_uuid, _impl, name._impl, lo, hi);
        return *this;
    }

    /**
     * Record a LONG256 column value. QWP-only.
     *
     * `value` is 32 bytes: four 64-bit limbs encoded little-endian,
     * least-significant limb first.
     */
    line_sender_buffer& column_long256(
        column_name_view name, const uint8_t (&value)[32])
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_long256, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record an IPv4 column value. QWP-only.
     *
     * `value` is the address packed as a u32 with octet 0 in the high byte.
     */
    line_sender_buffer& column_ipv4(column_name_view name, uint32_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_ipv4, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a DATE column value (milliseconds since Unix epoch). QWP-only.
     */
    line_sender_buffer& column_date(column_name_view name, int64_t millis)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_date, _impl, name._impl, millis);
        return *this;
    }

    /**
     * Record a CHAR column value (single UTF-16 code unit). QWP-only.
     */
    line_sender_buffer& column_char(column_name_view name, uint16_t value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_char, _impl, name._impl, value);
        return *this;
    }

    /**
     * Record a BINARY column value. QWP-only.
     */
    line_sender_buffer& column_binary(
        column_name_view name, const uint8_t* data, size_t data_len)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_binary,
            _impl,
            name._impl,
            data,
            data_len);
        return *this;
    }

    /**
     * Record a GEOHASH column value. QWP-only.
     *
     * `precision_bits` must be in 1..=60 and is pinned per column. `bits` is
     * a raw pattern and is not checked to be less than 2^precision_bits.
     * Supplying the wrong precision or a pattern with bits set above it can
     * succeed and store a different GEOHASH or NULL. Only the low
     * ceil(precision_bits / 8) bytes are encoded; the exact result is
     * unspecified. This is a semantic data-integrity risk, not a memory-safety
     * risk for an otherwise valid call. The caller must validate `bits`.
     */
    line_sender_buffer& column_geohash(
        column_name_view name, uint64_t bits, uint8_t precision_bits)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_geohash,
            _impl,
            name._impl,
            bits,
            precision_bits);
        return *this;
    }

    /**
     * Record an int64 multidimensional array (C-major layout). QWP-only.
     *
     * LONG_ARRAY (`0x12`) is part of the QWP v1 spec. Server-side ingest
     * does not currently implement this wire type; batches using it will
     * be rejected with a descriptive error. This may change in future
     * server releases.
     */
    line_sender_buffer& column_i64_arr(
        column_name_view name,
        size_t rank,
        const uintptr_t* shape,
        const int64_t* data,
        size_t data_len)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i64_arr_c_major,
            _impl,
            name._impl,
            rank,
            shape,
            data,
            data_len);
        return *this;
    }

    /**
     * Record an int64 multidimensional array with byte strides. QWP-only.
     *
     * LONG_ARRAY (`0x12`) is part of the QWP v1 spec. Server-side ingest
     * does not currently implement this wire type; batches using it will
     * be rejected with a descriptive error. This may change in future
     * server releases.
     */
    line_sender_buffer& column_i64_arr_byte_strides(
        column_name_view name,
        size_t rank,
        const uintptr_t* shape,
        const intptr_t* strides,
        const int64_t* data,
        size_t data_len)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i64_arr_byte_strides,
            _impl,
            name._impl,
            rank,
            shape,
            strides,
            data,
            data_len);
        return *this;
    }

    /**
     * Record an int64 multidimensional array with element strides. QWP-only.
     *
     * LONG_ARRAY (`0x12`) is part of the QWP v1 spec. Server-side ingest
     * does not currently implement this wire type; batches using it will
     * be rejected with a descriptive error. This may change in future
     * server releases.
     */
    line_sender_buffer& column_i64_arr_elem_strides(
        column_name_view name,
        size_t rank,
        const uintptr_t* shape,
        const intptr_t* strides,
        const int64_t* data,
        size_t data_len)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_i64_arr_elem_strides,
            _impl,
            name._impl,
            rank,
            shape,
            strides,
            data,
            data_len);
        return *this;
    }

    /**
     * Record a decimal value using a custom type via a customization point.
     *
     * This overload allows you to serialize custom decimal types by
     * implementing a `to_decimal_view_state_impl` function for your type.
     *
     * QuestDB server version 9.2.0 or later is required for decimal support.
     *
     * # Customization
     *
     * To support your custom decimal type, implement
     * `to_decimal_view_state_impl` in either:
     * - The namespace of your type (ADL/Koenig lookup)
     * - The `questdb::ingress::decimal` namespace
     *
     * The function should return either:
     * - A `decimal::decimal_view` directly, or
     * - An object with a `.view()` method returning `const
     * decimal::decimal_view&`
     *
     * Include your customization point before including `line_sender.hpp`.
     *
     * @tparam ToDecimalViewT Type convertible to decimal::decimal_view.
     * @param name            Column name.
     * @param decimal         Custom decimal value.
     */
    template <
        typename ToDecimalViewT,
        std::enable_if_t<
            questdb::ingress::decimal::has_decimal_view_state_v<ToDecimalViewT>,
            int> = 0>
    line_sender_buffer& column(column_name_view name, ToDecimalViewT decimal)
    {
        may_init();
        const auto decimal_view_state =
            questdb::ingress::decimal::to_decimal_view_state(decimal);
        return column(name, decimal_view_state.view());
    }

    /** Record a nanosecond timestamp value for the given column. */
    template <typename ClockT>
    line_sender_buffer& column(
        column_name_view name,
        std::chrono::time_point<ClockT, std::chrono::nanoseconds> tp)
    {
        timestamp_nanos nanos{tp};
        return column(name, nanos);
    }

    /** Record a timestamp value for the given column, specified as a
     * `DurationT`. */
    template <typename ClockT, typename DurationT>
    line_sender_buffer& column(
        column_name_view name, std::chrono::time_point<ClockT, DurationT> tp)
    {
        timestamp_micros micros{tp};
        return column(name, micros);
    }

    line_sender_buffer& column(column_name_view name, timestamp_nanos value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_ts_nanos,
            _impl,
            name._impl,
            value.as_nanos());
        return *this;
    }

    line_sender_buffer& column(column_name_view name, timestamp_micros value)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_column_ts_micros,
            _impl,
            name._impl,
            value.as_micros());
        return *this;
    }

    /**
     * Complete the current row with the designated timestamp in nanoseconds.
     *
     * After this call, you can start recording the next row by calling
     * `table()` again, or you can send the accumulated batch by calling
     * `flush()` or one of its variants.
     *
     * If you want to pass the current system timestamp, call `at_now()`.
     *
     * @param timestamp Number of nanoseconds since the Unix epoch.
     */
    void at(timestamp_nanos timestamp)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_at_nanos, _impl, timestamp.as_nanos());
    }

    /**
     * Complete the current row with the designated timestamp in microseconds.
     *
     * After this call, you can start recording the next row by calling
     * `table()` again, or you can send the accumulated batch by calling
     * `flush()` or one of its variants.
     *
     * @param timestamp Number of microseconds since the Unix epoch.
     */
    void at(timestamp_micros timestamp)
    {
        may_init();
        line_sender_error::wrapped_call(
            ::line_sender_buffer_at_micros, _impl, timestamp.as_micros());
    }

    /**
     * Complete the current row without providing a timestamp. The QuestDB
     * instance will insert its own timestamp.
     *
     * Letting the server assign the timestamp can be faster since it a reliable
     * way to avoid out-of-order operations in the database for maximum
     * ingestion throughput. However, it removes the ability to deduplicate
     * rows.
     *
     * This is NOT equivalent to calling `line_sender_buffer_at_nanos()` or
     * `line_sender_buffer_at_micros()` with the current time: the QuestDB
     * server will set the timestamp only after receiving the row. If you're
     * flushing infrequently, the server-assigned timestamp may be significantly
     * behind the time the data was recorded in the buffer.
     *
     * In almost all cases, you should prefer the `at()`/`at_now()` methods.
     *
     * After this call, you can start recording the next row by calling
     * `table()` again, or you can send the accumulated batch by calling
     * `flush()` or one of its variants.
     */
    void at_now()
    {
        may_init();
        line_sender_error::wrapped_call(::line_sender_buffer_at_now, _impl);
    }

    void check_can_flush() const
    {
        if (!_impl)
        {
            throw line_sender_error{
                line_sender_error_code::invalid_api_call,
                "State error: Bad call to `flush`, should have called `table` "
                "instead."};
        }
        line_sender_error::wrapped_call(
            ::line_sender_buffer_check_can_flush, _impl);
    }

    ~line_sender_buffer() noexcept
    {
        if (_impl)
            ::line_sender_buffer_free(_impl);
    }

private:
    enum class _backend_kind
    {
        ilp,
        qwp_udp,
        qwp_ws
    };

    line_sender_buffer(
        ::line_sender_buffer* impl,
        protocol_version version,
        size_t init_buf_size,
        size_t max_name_len,
        _backend_kind backend = _backend_kind::ilp) noexcept
        : _impl{impl}
        , _protocol_version{version}
        , _init_buf_size{init_buf_size}
        , _max_name_len{max_name_len}
        , _backend{backend}
    {
    }

    inline void may_init()
    {
        if (!_impl)
        {
            ::line_sender_buffer* tmp = nullptr;
            switch (_backend)
            {
            case _backend_kind::qwp_udp:
                tmp = ::line_sender_buffer_new_qwp_with_max_name_len(
                    _max_name_len);
                break;
            case _backend_kind::qwp_ws:
                tmp = ::line_sender_buffer_new_qwp_ws_with_max_name_len(
                    _max_name_len);
                break;
            case _backend_kind::ilp:
                tmp = ::line_sender_buffer_with_max_name_len(
                    static_cast<::line_sender_protocol_version>(
                        static_cast<int>(_protocol_version)),
                    _max_name_len);
                break;
            }
            try
            {
                line_sender_error::wrapped_call(
                    ::line_sender_buffer_reserve, tmp, _init_buf_size);
            }
            catch (...)
            {
                ::line_sender_buffer_free(tmp);
                throw;
            }
            _impl = tmp;
        }
    }

    ::line_sender_buffer* _impl;
    protocol_version _protocol_version;
    size_t _init_buf_size;
    size_t _max_name_len;
    _backend_kind _backend{_backend_kind::ilp};

    friend class line_sender;
    // Pool-borrowed QWP sender (defined in qwp_sender.hpp) flushes this
    // buffer through `qwp_sender_flush_buffer`, so it needs the same `_impl`
    // access as `line_sender`.
    friend class borrowed_sender;
};

class _user_agent
{
private:
    static inline ::line_sender_utf8 name()
    {
        // Maintained by .bumpversion.cfg
        static const char user_agent[] = "questdb/c++/7.3.0";
        ::line_sender_utf8 utf8 =
            ::line_sender_utf8_assert(sizeof(user_agent) - 1, user_agent);
        return utf8;
    }

    friend class opts;
};

class opts
{
public:
    /**
     * Create a new `opts` instance from the given configuration string.
     * The format of the string is: "tcp::addr=host:port;key=value;...;"
     * Instead of "tcp" you can also specify "tcps", "http", "https",
     * "udp", "ws", and "wss".
     *
     * The accepted keys match one-for-one with the methods on `opts`.
     * For example, this is a valid configuration string:
     *
     * "https::addr=host:port;username=alice;password=secret;"
     *
     * and there are matching methods `opts.username()` and `opts.password()`.
     * The value for `addr=` is supplied directly to `opts()`, so there's no
     * function with a matching name.
     */
    static inline opts from_conf(utf8_view conf)
    {
        return {line_sender_error::wrapped_call(
            ::line_sender_opts_from_conf, conf._impl)};
    }

    /**
     * Create a new `opts` instance from the configuration stored in the
     * `QDB_CLIENT_CONF` environment variable.
     */
    static inline opts from_env()
    {
        opts impl{line_sender_error::wrapped_call(::line_sender_opts_from_env)};
        line_sender_error::wrapped_call(
            ::line_sender_opts_user_agent, impl._impl, _user_agent::name());
        return impl;
    }

    /**
     * Create a new `opts` instance with the given protocol, hostname and port.
     * @param[in] protocol The protocol to use.
     * @param[in] host The QuestDB database host.
     * @param[in] port The QuestDB port for the selected protocol.
     * validation.
     */
    opts(protocol protocol, utf8_view host, uint16_t port) noexcept
        : _impl{::line_sender_opts_new(
              static_cast<::line_sender_protocol>(protocol), host._impl, port)}
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_user_agent, _impl, _user_agent::name());
    }

    /**
     * Create a new `opts` instance with the given protocol, hostname and
     * service name.
     * @param[in] protocol The protocol to use.
     * @param[in] host The QuestDB database host.
     * @param[in] port The QuestDB port as service name for the selected
     * protocol.
     */
    opts(protocol protocol, utf8_view host, utf8_view port) noexcept
        : _impl{::line_sender_opts_new_service(
              static_cast<::line_sender_protocol>(protocol),
              host._impl,
              port._impl)}
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_user_agent, _impl, _user_agent::name());
    }

    opts(const opts& other) noexcept
        : _impl{other._impl ? ::line_sender_opts_clone(other._impl) : nullptr}
        , _qwp_ws_error_handler{other._qwp_ws_error_handler}
    {
    }

    opts(opts&& other) noexcept
        : _impl{other._impl}
        , _qwp_ws_error_handler{std::move(other._qwp_ws_error_handler)}
    {
        other._impl = nullptr;
    }

    opts& operator=(const opts& other) noexcept
    {
        if (this != &other)
        {
            reset();
            _impl =
                other._impl ? ::line_sender_opts_clone(other._impl) : nullptr;
            _qwp_ws_error_handler = other._qwp_ws_error_handler;
        }
        return *this;
    }

    opts& operator=(opts&& other) noexcept
    {
        if (this != &other)
        {
            reset();
            _impl = other._impl;
            _qwp_ws_error_handler = std::move(other._qwp_ws_error_handler);
            other._impl = nullptr;
        }
        return *this;
    }

    /**
     * Select local outbound network "bind" interface.
     *
     * This may be relevant if your machine has multiple network interfaces.
     *
     * The default is `0.0.0.0`.
     */
    opts& bind_interface(utf8_view bind_interface)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_bind_interface, _impl, bind_interface._impl);
        return *this;
    }

    /**
     * Set the maximum QWP/UDP datagram size in bytes.
     *
     * `max_datagram_size` must be between 1 and 65,507 bytes, inclusive.
     * Values outside this range are rejected.
     * The upper bound is the UDP/IPv4 payload limit, not a recommended
     * operating size. The default is 1,400 bytes, leaving room for IPv4 and
     * UDP headers under a common 1,500-byte Ethernet MTU. If you raise this
     * value, keep it within the effective UDP payload budget for the path MTU.
     * Oversized IPv4 packets may be fragmented when fragmentation is allowed,
     * or dropped when it is not; fragmented UDP is fragile because losing any
     * fragment loses the whole datagram.
     *
     * This setting is only supported for `protocol::udp`.
     */
    opts& max_datagram_size(size_t max_datagram_size)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_max_datagram_size, _impl, max_datagram_size);
        return *this;
    }

    /**
     * Set the multicast TTL used for QWP/UDP sends.
     *
     * The default is 1. Use a value greater than 0 when sending to a multicast
     * address. A value of 0 prevents multicast datagrams from leaving the local
     * host.
     *
     * This setting is only supported for `protocol::udp`.
     */
    opts& multicast_ttl(uint32_t multicast_ttl)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_multicast_ttl, _impl, multicast_ttl);
        return *this;
    }

    /**
     * Control whether QWP/WebSocket progress is driven by a background thread
     * or manually by the caller. The default is background progress.
     *
     * This setting is only supported for `protocol::ws` and
     * `protocol::wss`.
     */
    opts& qwp_ws_progress(qwp_ws_progress progress)
    {
        const auto c_progress = static_cast<::line_sender_qwpws_progress>(
            static_cast<int>(progress));
        line_sender_error::wrapped_call(
            ::line_sender_opts_qwpws_progress, _impl, c_progress);
        return *this;
    }

    /**
     * Install a QWP/WebSocket server-diagnostic callback. The callback runs
     * synchronously from sender API calls such as `flush` and must not call
     * methods on the same sender.
     */
    opts& qwp_ws_error_handler(std::function<void(const qwp_ws_error&)> handler)
    {
        _qwp_ws_error_handler =
            std::make_shared<std::function<void(const qwp_ws_error&)>>(
                std::move(handler));
        line_sender_error::wrapped_call(
            ::line_sender_opts_qwpws_error_handler,
            _impl,
            &opts::qwp_ws_error_trampoline,
            _qwp_ws_error_handler.get());
        return *this;
    }

    /**
     * Set the username for authentication.
     *
     * For TCP this is the `kid` part of the ECDSA key set.
     * The other fields are `token` `token_x` and `token_y`.
     *
     * For HTTP this is part of basic authentication.
     * See also: `password()`.
     */
    opts& username(utf8_view username)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_username, _impl, username._impl);
        return *this;
    }

    /**
     * Set the password for basic HTTP authentication.
     * See also: `username()`.
     */
    opts& password(utf8_view password)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_password, _impl, password._impl);
        return *this;
    }

    /**
     * Set the bearer-token authentication parameter for HTTP or QWP/WebSocket,
     * which requires QuestDB Enterprise, or set the ECDSA private key for TCP
     * authentication.
     */
    opts& token(utf8_view token)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_token, _impl, token._impl);
        return *this;
    }

    /**
     * Use an OIDC device-flow auth state as a rotating Bearer-token provider.
     * Supported by HTTP(S) and QWP/WebSocket senders. The Rust builder retains
     * shared ownership, so `auth` does not need to outlive these options.
     * Provider calls may silently refresh but never prompt from flush/connect;
     * call auth.sign_in() explicitly before starting the sender.
     * A QWP/WebSocket initial connect with `initial_connect_retry=sync`
     * retries only a busy acquisition: any other OIDC failure, a transient
     * refresh failure included, fails it at once. An HTTP flush retries a
     * transient failure within its `retry_timeout`. See
     * `line_sender_opts_oidc_auth`.
     * Mutually exclusive with static credentials: these opts must not also
     * carry `username`/`password` or `token`, from the config string or from
     * `username()` and friends.
     * Use `https::` or `wss::` (TLS): over plain `http::` or `ws::` to a
     * non-loopback host the Bearer token is sent in cleartext on every flush
     * or connect and can be captured in transit.
     * @throws questdb::oidc::error if `auth` is empty or moved from.
     * @throws line_sender_error if the sender configuration cannot use OIDC,
     *         including when static credentials or another rotating provider
     *         (`token_provider()`) are already set, or if `auth` was already
     *         closed (OIDC kind `cancelled`).
     * @note After attaching, a token-acquisition failure surfaces from
     *       `flush()` (and other sender calls) as a `line_sender_error`, with
     *       the structured OIDC detail on its `oidc_diagnostic()` member — not
     *       as a `questdb::oidc::error`. Catch `const questdb::error&` to
     *       handle both. See `questdb::oidc::error` for the cross-surface
     *       model.
     */
    opts& oidc_auth(const ::questdb::oidc::device_auth& auth)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_oidc_auth, _impl, auth.raw());
        return *this;
    }

    /**
     * Attach a rotating Bearer-token provider (see `questdb::token_provider`)
     * to an HTTP(S) or QWP/WebSocket sender. The options keep their own
     * reference. A QWP/WebSocket sender pulls the token once per connect
     * round; an HTTP(S) sender pulls it on every flush, on the flushing
     * thread. On a 401 the sender tells the provider which token was
     * rejected, pulls again, and retries once if the token changed and the
     * `WWW-Authenticate` challenge allows it (no Bearer error, or
     * `invalid_token`).
     * Mutually exclusive with `username()`/`password()`, `token()` and
     * `oidc_auth()`: one opts take one rotating provider. Use `https::` or
     * `wss::`.
     * @throws line_sender_error if the configuration cannot use a provider,
     *         including when static credentials or another rotating provider
     *         are already set (`config_error`), if `provider` is empty or
     *         moved from (`invalid_api_call`), or if it is a refreshing
     *         provider that was already closed (`auth_error`).
     */
    opts& token_provider(const ::questdb::token_provider& provider)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_token_provider, _impl, provider.raw());
        return *this;
    }

    /**
     * Set the ECDSA public key X for TCP authentication.
     */
    opts& token_x(utf8_view token_x)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_token_x, _impl, token_x._impl);
        return *this;
    }

    /**
     * Set the ECDSA public key Y for TCP authentication.
     */
    opts& token_y(utf8_view token_y)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_token_y, _impl, token_y._impl);
        return *this;
    }

    /**
     * Name the owner of the tables and columns the sender auto-creates, the
     * way `OWNED BY` does in SQL: the server grants them to this user, group
     * or service account instead of the authenticated principal. The
     * principal may name itself or one of its groups. The built-in admin may
     * name any existing user, group or service account except an external
     * user. An external user authenticated with OIDC cannot own tables or
     * columns and must name one of its groups for auto-creation. Requires
     * QuestDB Enterprise with access control.
     *
     * The owner is sent on the WebSocket upgrade of every connection,
     * reconnects and orphan drainers included, and checked there. A server
     * that refuses it fails the connection with `error_code::auth_error`,
     * whose message carries the server's reason. If a server does not confirm
     * the owner, the client rejects that upgrade with
     * `error_code::protocol_version_error` rather than write without the owner.
     * A multi-host round fails with that code only if every configured
     * endpoint answers without a confirmation the sender requires: the
     * owner's, or that of a durable ACK requested with `request_durable_ack`.
     * A 401 or 403 from any endpoint ends the round with
     * `error_code::auth_error`, which is terminal before the sender's first
     * connection and for a pool borrow; once connected, a store-and-forward
     * sender keeps retrying it. If acquiring a replacement credential after a
     * 401 fails, the round ends with the token provider's error instead,
     * ordinarily `error_code::socket_error`. Otherwise the round's error is
     * retryable: a role or transport error from another endpoint, or, when a
     * reconnect or pool borrow tried only part of the list, an
     * `error_code::socket_error` naming the last endpoint it tried and the
     * missing confirmation.
     *
     * Equivalent to the `owned_by` connect-string key. This setting is only
     * supported for `protocol::ws` and `protocol::wss`: other protocols, and
     * an empty or blank owner, throw.
     */
    opts& owned_by(utf8_view owner)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_owned_by, _impl, owner._impl);
        return *this;
    }

    /**
     * Configure how long to wait for messages from the QuestDB server during
     * the TLS handshake and authentication process.
     * The value is in milliseconds, and the default is 15 seconds.
     */
    opts& auth_timeout(uint64_t millis)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_auth_timeout, _impl, millis);
        return *this;
    }

    /**
     * Set to `false` to disable TLS certificate verification.
     * This should only be used for debugging purposes as it reduces security.
     *
     * For testing, consider specifying a path to a `.pem` file instead via
     * the `tls_roots` setting.
     *
     * Disabling verification is always rejected for `wss::discovery=...`
     * configs.
     */
    opts& tls_verify(bool verify)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_tls_verify, _impl, verify);
        return *this;
    }

    /**
     * Specify where to find the certificate authority used to validate the
     * server's TLS certificate.
     */
    opts& tls_ca(ca ca)
    {
        ::line_sender_ca ca_impl = static_cast<::line_sender_ca>(ca);
        line_sender_error::wrapped_call(
            ::line_sender_opts_tls_ca, _impl, ca_impl);
        return *this;
    }

    /**
     * Set the path to a custom root certificate `.pem` file.
     * This is used to validate the server's certificate during the TLS
     * handshake.
     *
     * On QWP/WebSocket (`wss::`) the same path may instead point at
     * a JKS or PKCS#12 keystore; pair it with `tls_roots_password()` to
     * unlock it.
     *
     * See notes on how to test with self-signed certificates:
     * https://github.com/questdb/c-questdb-client/tree/main/tls_certs.
     */
    opts& tls_roots(utf8_view path)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_tls_roots, _impl, path._impl);
        return *this;
    }

    /**
     * Password unlocking the JKS / PKCS#12 keystore named by
     * `tls_roots()`. QWP/WebSocket only — calling on an ILP/TCP or
     * ILP/HTTP sender throws.
     *
     * The file's format is auto-detected (JKS magic `0xFEEDFEED` or
     * PKCS#12 ASN.1 SEQUENCE). Mirrors the Java reference client's
     * `tls_roots_password` connect-string key.
     */
    opts& tls_roots_password(utf8_view password)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_tls_roots_password, _impl, password._impl);
        return *this;
    }

    /**
     * The maximum buffered size that the client will flush to the server.
     * The default is 100 MiB.
     *
     * For ILP this applies to the exact pending byte length. For QWP/UDP this
     * applies to the buffer size hint returned by
     * `line_sender_buffer::size()`. For QWP/WebSocket it caps the exact
     * encoded replay frame: a buffer whose frame fits is never refused for its
     * size. A buffer that needs several frames, which a sender whose server
     * advertised its frame limit sends, is held against it by
     * `line_sender_buffer::size()`, which counts more than the frames take for
     * symbols.
     */
    opts& max_buf_size(size_t max_buf_size)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_max_buf_size, _impl, max_buf_size);
        return *this;
    }

    /**
     * The maximum length of a table or column name in bytes.
     * The default is 127 bytes.
     */
    opts& max_name_len(size_t max_name_len)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_max_name_len, _impl, max_name_len);
        return *this;
    }

    /**
     * Set the cumulative duration spent in retries.
     * The value is in milliseconds, and the default is 10 seconds.
     */
    opts& retry_timeout(uint64_t millis)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_retry_timeout, _impl, millis);
        return *this;
    }

    /**
     * Cap on per-attempt backoff in the HTTP retry loop, in milliseconds.
     * Default is 1000 ms. The retry loop starts at 10 ms and doubles each
     * attempt up to this cap; the total retry budget is independently
     * bounded by `retry_timeout()`. ILP-over-HTTP only.
     */
    opts& retry_max_backoff(uint64_t millis)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_retry_max_backoff, _impl, millis);
        return *this;
    }

    /**
     * Set the minimum acceptable throughput while sending a buffer to the
     * server. The sender will divide the payload size by this number to
     * determine for how long to keep sending the payload before timing out. The
     * value is in bytes per second, and the default is 100 KiB/s. The timeout
     * calculated from minimum throughput is adedd to the value of
     * `request_timeout`.
     *
     * See also: `request_timeout()`
     */
    opts& request_min_throughput(uint64_t bytes_per_sec)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_request_min_throughput, _impl, bytes_per_sec);
        return *this;
    }

    /**
     * Set the request timeout in milliseconds.
     *
     * For ILP over HTTP this is the additional time to wait on top of that
     * calculated from `request_min_throughput` (default: 10 seconds).
     * For QWP over WebSocket (`ws::` / `wss::`) this sets the per-request
     * socket and sync timeout (default: 30 seconds).
     *
     * See also: `request_min_throughput()`
     */
    opts& request_timeout(uint64_t millis)
    {
        line_sender_error::wrapped_call(
            ::line_sender_opts_request_timeout, _impl, millis);
        return *this;
    }

    /**
     * Sets the ingestion protocol version.
     *
     * HTTP transport automatically negotiates the protocol version by
     * default(unset, strong recommended). You can explicitlyconfigure the
     * protocol version to avoid the slight latency cost at connection time.
     *
     * TCP transport does not negotiate the protocol version and uses
     * `protocol_version::v1` by default. You must explicitly set
     * `protocol_version::v2` in order to ingest arrays.
     *
     * QWP/UDP does not support explicit protocol version configuration.
     * Calling this method on a QWP/UDP opts will throw.
     *
     * QuestDB server version 9.0.0 or later is required for
     * `protocol_version::v2` support.
     */
    opts& protocol_version(protocol_version version)
    {
        const auto c_protocol_version =
            static_cast<::line_sender_protocol_version>(
                static_cast<int>(version));
        line_sender_error::wrapped_call(
            ::line_sender_opts_protocol_version, _impl, c_protocol_version);
        return *this;
    }

    ~opts() noexcept
    {
        reset();
    }

private:
    opts(::line_sender_opts* impl)
        : _impl{impl}
    {
    }

    static void qwp_ws_error_trampoline(
        void* user_data, const ::line_sender_qwpws_error_view* view) noexcept
    {
        auto* handler =
            static_cast<std::function<void(const qwp_ws_error&)>*>(user_data);
        if (handler && view)
        {
            (*handler)(qwp_ws_error_from_view(*view));
        }
    }

    void reset() noexcept
    {
        if (_impl)
        {
            ::line_sender_opts_free(_impl);
            _impl = nullptr;
        }
    }

    friend class line_sender;

    ::line_sender_opts* _impl;
    std::shared_ptr<std::function<void(const qwp_ws_error&)>>
        _qwp_ws_error_handler;
};

/**
 * Acknowledgement level for QWP/WebSocket wait/sync APIs. Mirrors the C
 * `qwpws_ack_level` values.
 */
enum class qwpws_ack_level : uint32_t
{
    /** Wait for the server to accept every published frame. */
    ok = ::qwpws_ack_level_ok,

    /** Wait until the frames reached replication storage. This level requires
     * QuestDB Enterprise; APIs accepting it also require
     * `request_durable_ack=on`, `replicated`, or `local,replicated`.
     * `local,replicated` also needs a server running
     * `cairo.commit.mode=adaptive`. */
    durable = ::qwpws_ack_level_durable,

    /** Wait until the server flushed the frames to its own disk. This level
     * requires a server running `cairo.commit.mode=adaptive`; APIs accepting
     * it also require `request_durable_ack=local`. It survives a server power
     * loss, not the loss of that disk. */
    local_durable = ::qwpws_ack_level_local_durable,
};

/**
 * Inserts data into QuestDB via the InfluxDB Line Protocol.
 *
 * Batch up rows in a `line_sender_buffer` object, then call
 * `.flush()` or one of its variants to send.
 *
 * When you use ILP-over-TCP, the `line_sender` object connects on construction.
 * If you want to connect later, wrap it in an std::optional.
 *
 * With TLS or OIDC, flush and close the sender before `main` returns, not from
 * the destructor of a namespace-scope object: during static destruction, a
 * flush that needs a new TLS connection aborts the process. With OIDC, a flush
 * that refreshes an expired token opens one to the identity provider, even on
 * plain `http::` or `ws::`. See doc/SECURITY.md.
 */
class line_sender
{
public:
    /**
     * Create a new line sender instance from the given configuration string.
     * The format of the string is: "tcp::addr=host:port;key=value;...;"
     * Instead of "tcp" you can also specify "tcps", "http", "https",
     * "udp", "ws", and "wss".
     *
     * The accepted keys match one-for-one with the methods on `opts`.
     * For example, this is a valid configuration string:
     *
     * "https::addr=host:port;username=alice;password=secret;"
     *
     * and there are matching methods `opts.username()` and `opts.password()`.
     * The value for `addr=` is supplied directly to `opts()`, so there's no
     * function with a matching name.
     *
     * In the case of TCP, this synchronously establishes the TCP connection,
     * and returns once the connection is fully established. If the connection
     * requires authentication or TLS, these will also be completed before
     * returning.
     *
     * The sender should be accessed by only a single thread a time.
     */
    static inline line_sender from_conf(utf8_view conf)
    {
        return {opts::from_conf(conf)};
    }

    /**
     * Create a new `line_sender` instance from the configuration stored in the
     * `QDB_CLIENT_CONF` environment variable.
     *
     * In the case of TCP, this synchronously establishes the TCP connection,
     * and returns once the connection is fully established. If the connection
     * requires authentication or TLS, these will also be completed before
     * returning.
     *
     * The sender should be accessed by only a single thread a time.
     */
    static inline line_sender from_env()
    {
        return {opts::from_env()};
    }

    line_sender(const opts& opts)
        : _impl{line_sender_error::wrapped_call(
              ::line_sender_build, opts._impl)}
        , _qwp_ws_error_handler{opts._qwp_ws_error_handler}
    {
    }

    line_sender(const line_sender&) = delete;

    line_sender(line_sender&& other) noexcept
        : _impl{other._impl}
        , _qwp_ws_error_handler{std::move(other._qwp_ws_error_handler)}
    {
        other._impl = nullptr;
    }

    line_sender& operator=(const line_sender&) = delete;

    line_sender& operator=(line_sender&& other) noexcept
    {
        if (this != &other)
        {
            close();
            _impl = other._impl;
            _qwp_ws_error_handler = std::move(other._qwp_ws_error_handler);
            other._impl = nullptr;
        }
        return *this;
    }

    /**
     * Get the configured transport protocol used by the sender.
     */
    questdb::ingress::protocol protocol() const
    {
        ensure_impl();
        return static_cast<enum protocol>(
            static_cast<int>(::line_sender_get_protocol(_impl)));
    }

    /**
     * Get the current protocol version used by the sender.
     *
     * This is meaningful for ILP senders. For protocol-neutral inspection, use
     * `protocol()`. Do not use this value to construct QWP/UDP buffers; use
     * `new_buffer()` instead.
     * For QWP/UDP senders this reports the QWP datagram version, currently
     * represented as `protocol_version::v1`; it is not an ILP feature version.
     */
    questdb::ingress::protocol_version protocol_version() const
    {
        ensure_impl();
        return static_cast<enum protocol_version>(
            static_cast<int>(::line_sender_get_protocol_version(_impl)));
    }

    /**
     * Construct a new line buffer with the sender's configured settings.
     *
     * Returns an ILP buffer for the ILP/TCP and ILP/HTTP transports, and a
     * QWP/UDP buffer for the QWP-over-UDP transport. Throws
     * `invalid_api_call` for QWP-over-WebSocket transports — those senders
     * publish through the column-major `qwp_chunk` API instead;
     * see `<questdb/ingress/qwp_sender.hpp>`.
     */
    line_sender_buffer new_buffer(size_t init_buf_size = 64 * 1024)
    {
        ensure_impl();
        auto version = this->protocol_version();
        auto max_name_len = ::line_sender_get_max_name_len(_impl);
        auto sender_protocol = this->protocol();
        if (sender_protocol == protocol::ws || sender_protocol == protocol::wss)
        {
            throw line_sender_error{
                line_sender_error_code::invalid_api_call,
                "QWP/WebSocket senders do not produce row-by-row buffers; "
                "use the qwp_chunk API instead."};
        }
        auto backend = line_sender_buffer::_backend_kind::ilp;
        if (sender_protocol == protocol::udp)
            backend = line_sender_buffer::_backend_kind::qwp_udp;
        auto* raw_buffer = ::line_sender_buffer_new_for_sender(_impl);
        try
        {
            line_sender_error::wrapped_call(
                ::line_sender_buffer_reserve, raw_buffer, init_buf_size);
        }
        catch (...)
        {
            ::line_sender_buffer_free(raw_buffer);
            throw;
        }
        return line_sender_buffer{
            raw_buffer, version, init_buf_size, max_name_len, backend};
    }

    /**
     * Send the given buffer of rows to the QuestDB server, clearing the buffer.
     *
     * After this function returns, the buffer is empty and ready for the next
     * batch. If you want to preserve the buffer contents, call
     * `flush_and_keep()`. If you want to ensure the flush is transactional,
     * call `flush_and_keep_with_flags()`.
     *
     * With ILP-over-HTTP, this function sends an HTTP request and waits for the
     * response. If the server responds with an error, it returns a descriptive
     * error. In the case of a network error, it retries until it has exhausted
     * the retry time budget.
     *
     * With ILP-over-TCP, the function blocks only until the buffer is flushed
     * to the underlying OS-level network socket, without waiting to actually
     * send it to the server. In the case of an error, the server will quietly
     * disconnect: consult the server logs for error messages.
     *
     * With QWP-over-UDP, the function sends one or more UDP datagrams and
     * returns local socket errors only. A successful return does not
     * guarantee delivery, and when a flush spans multiple datagrams there is
     * no all-or-nothing guarantee for the logical batch.
     *
     * With QWP-over-WebSocket, the function publishes the buffer into the
     * local sender queue and returns before the server necessarily ACKs the
     * frame. A buffer larger than one frame is published as several frames
     * that the server commits together, where the sender supports it: see
     * `line_sender_qwpws_effective_frame_cap`. Later terminal diagnostics fail
     * subsequent sender calls and are also observable through the
     * QWP/WebSocket diagnostic polling API. Such a failure can also fail a
     * flush that is still queuing its frames, for example when the server
     * rejects one of them: the flush throws with the code of that failure,
     * and the buffer keeps its rows. A flush in several frames that stops for
     * any other reason after some of them were published throws
     * `line_sender_error_code::flush_aborted`; the buffer keeps its rows. What
     * of the flush may be committed and what to do next is told at
     * `line_sender_error_flush_aborted` in `line_sender.h`.
     *
     * HTTP should be the first choice, but use TCP if you need to continuously
     * send data to the server at a high rate.
     *
     * To improve the HTTP performance, send larger buffers (with more rows),
     * and consider parallelizing writes using multiple senders from multiple
     * threads.
     */
    void flush(line_sender_buffer& buffer)
    {
        buffer.may_init();
        ensure_impl();
        line_sender_error::wrapped_call(
            ::line_sender_flush, _impl, buffer._impl);
    }

    /**
     * Send the given buffer of rows to the QuestDB server.
     *
     * All the data stays in the buffer. Clear the buffer before starting a new
     * batch.
     *
     * To send and clear in one step, call `flush()` instead. Also, see the docs
     * on that method for more important details on flushing.
     */
    void flush_and_keep(const line_sender_buffer& buffer)
    {
        if (buffer._impl)
        {
            ensure_impl();
            line_sender_error::wrapped_call(
                ::line_sender_flush_and_keep, _impl, buffer._impl);
        }
        else
        {
            ensure_impl();
            auto sender_protocol = this->protocol();
            // A WebSocket sender has no row buffer (new_buffer() rejects it),
            // so an absent buffer here is simply nothing to flush.
            if (sender_protocol == protocol::ws ||
                sender_protocol == protocol::wss)
                return;
            line_sender_buffer buffer2 = this->new_buffer(0);
            line_sender_error::wrapped_call(
                ::line_sender_flush_and_keep, _impl, buffer2._impl);
        }
    }

    /**
     * Send the batch of rows in the buffer to the QuestDB server, and, if the
     * parameter `transactional` is true, ensure the flush will be
     * transactional.
     *
     * A flush is transactional iff all the rows belong to the same table. This
     * allows QuestDB to treat the flush as a single database transaction,
     * because it doesn't support transactions spanning multiple tables.
     * Additionally, only ILP-over-HTTP supports transactional flushes;
     * QWP/UDP is a best-effort datagram transport and has no flush-level
     * atomicity guarantee.
     *
     * If the flush wouldn't be transactional, this function returns an error
     * and doesn't flush any data.
     *
     * The function sends an HTTP request and waits for the response. If the
     * server responds with an error, it returns a descriptive error. In the
     * case of a network error, it retries until it has exhausted the retry time
     * budget.
     *
     * All the data stays in the buffer. Clear the buffer before starting a new
     * batch.
     */
    void flush_and_keep_with_flags(
        const line_sender_buffer& buffer, bool transactional)
    {
        if (buffer._impl)
        {
            ensure_impl();
            line_sender_error::wrapped_call(
                ::line_sender_flush_and_keep_with_flags,
                _impl,
                buffer._impl,
                transactional);
        }
        else
        {
            ensure_impl();
            auto sender_protocol = this->protocol();
            // A WebSocket sender has no row buffer (new_buffer() rejects it),
            // so an absent buffer here is simply nothing to flush.
            if (sender_protocol == protocol::ws ||
                sender_protocol == protocol::wss)
                return;
            line_sender_buffer buffer2 = this->new_buffer(0);
            line_sender_error::wrapped_call(
                ::line_sender_flush_and_keep_with_flags,
                _impl,
                buffer2._impl,
                transactional);
        }
    }

    /**
     * Publish a QWP/WebSocket buffer locally, clear it on success, and return
     * the assigned frame sequence number. Empty buffers return `std::nullopt`.
     * A buffer that goes out in several frames (see `flush()`) returns the
     * number of its last frame.
     */
    std::optional<uint64_t> flush_and_get_fsn(line_sender_buffer& buffer)
    {
        buffer.may_init();
        ensure_impl();
        ::line_sender_qwpws_fsn fsn{};
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_flush_and_get_fsn, _impl, buffer._impl, &fsn);
        return optional_fsn(fsn);
    }

    /**
     * Publish a QWP/WebSocket buffer locally without clearing it and return the
     * assigned frame sequence number. Empty buffers return `std::nullopt`.
     * A buffer that goes out in several frames (see `flush()`) returns the
     * number of its last frame.
     */
    std::optional<uint64_t> flush_and_keep_and_get_fsn(
        const line_sender_buffer& buffer)
    {
        ensure_impl();
        ::line_sender_qwpws_fsn fsn{};
        if (buffer._impl)
        {
            line_sender_error::wrapped_call(
                ::line_sender_qwpws_flush_and_keep_and_get_fsn,
                _impl,
                buffer._impl,
                &fsn);
        }
        else
        {
            // Mirror flush_and_get_fsn's may_init path; new_buffer() rejects
            // WebSocket senders.
            line_sender_buffer buffer2{
                this->protocol_version(),
                0,
                ::line_sender_get_max_name_len(_impl)};
            buffer2.may_init();
            line_sender_error::wrapped_call(
                ::line_sender_qwpws_flush_and_keep_and_get_fsn,
                _impl,
                buffer2._impl,
                &fsn);
        }
        return optional_fsn(fsn);
    }

    /**
     * Return the highest QWP/WebSocket frame sequence number published locally,
     * or `std::nullopt` if no frame has been published. After a flush that
     * failed with `line_sender_error_code::flush_aborted` this is the last
     * frame published before that flush, or `std::nullopt` if there was none:
     * the frames of the failed flush are never reported as confirmed.
     * `acked_fsn()` stays at or below it, also when the server commits a part
     * of that flush by itself (at least as many rows of one table as its
     * `qwp.max.uncommitted.rows`).
     */
    std::optional<uint64_t> published_fsn() const
    {
        ensure_impl();
        ::line_sender_qwpws_fsn fsn{};
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_published_fsn, _impl, &fsn);
        return optional_fsn(fsn);
    }

    /**
     * Return the highest QWP/WebSocket frame sequence number completed by ACK,
     * or `std::nullopt` if none has completed.
     */
    std::optional<uint64_t> acked_fsn() const
    {
        ensure_impl();
        ::line_sender_qwpws_fsn fsn{};
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_acked_fsn, _impl, &fsn);
        return optional_fsn(fsn);
    }

    /**
     * Wait until every QWP/WebSocket frame published so far reaches
     * `ack_level`. Row-major counterpart to the column-major
     * store-and-forward wait. `timeout` is a no-progress deadline (it fires
     * only if the ack watermark fails to advance for that long); the default
     * of zero waits indefinitely. `qwpws_ack_level::durable` requires QuestDB
     * Enterprise and `request_durable_ack=on`, `replicated`, or
     * `local,replicated`; `qwpws_ack_level::local_durable` requires
     * `request_durable_ack=local`; otherwise this throws `invalid_api_call`
     * even when nothing has been published. Throws on the
     * no-progress timeout, a server rejection, or a transport failure; returns
     * immediately when nothing has been published yet. After a flush that
     * failed with `line_sender_error_code::flush_aborted` the wait covers the
     * frames published before that flush, and returns once they reach
     * `ack_level`.
     */
    void wait(
        qwpws_ack_level ack_level = qwpws_ack_level::ok,
        std::chrono::milliseconds timeout = std::chrono::milliseconds::zero())
    {
        ensure_impl();
        if (timeout.count() < 0)
            throw line_sender_error{
                line_sender_error_code::invalid_api_call,
                "QWP/WebSocket wait timeout must not be negative."};
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_wait,
            _impl,
            static_cast<uint32_t>(ack_level),
            static_cast<uint64_t>(timeout.count()));
    }

    /**
     * Drive one QWP/WebSocket progress step when the sender was built with
     * manual progress mode. Returns false when no immediate progress is
     * available.
     */
    bool drive_once()
    {
        ensure_impl();
        bool progressed = false;
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_drive_once, _impl, &progressed);
        return progressed;
    }

    /**
     * Poll the next structured QWP/WebSocket diagnostic.
     */
    std::optional<qwp_ws_error> poll_qwp_ws_error()
    {
        ensure_impl();
        ::line_sender_qwpws_error* c_error{nullptr};
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_poll_error, _impl, &c_error);
        if (!c_error)
            return std::nullopt;

        const std::unique_ptr<
            ::line_sender_qwpws_error,
            decltype(&::line_sender_qwpws_error_free)>
            owned_error{c_error, ::line_sender_qwpws_error_free};
        const auto view = ::line_sender_qwpws_error_get_view(owned_error.get());
        return qwp_ws_error_from_view(view);
    }

    /**
     * Return how many QWP/WebSocket diagnostics were dropped because the
     * unified bounded diagnostic log was full.
     *
     * The same log feeds poll_qwp_ws_error() and error-handler notification
     * delivery through independent cursors. A lagging cursor can keep entries
     * live long enough for later diagnostics to overwrite them and increment
     * this count.
     */
    uint64_t qwp_ws_errors_dropped() const
    {
        ensure_impl();
        uint64_t dropped = 0;
        line_sender_error::wrapped_call(
            ::line_sender_qwpws_errors_dropped, _impl, &dropped);
        return dropped;
    }

    /**
     * Stop accepting new QWP/WebSocket publications and wait for already
     * published frames to resolve. After a flush that failed with
     * `line_sender_error_code::flush_aborted` these are the frames published
     * before that flush: the frames of the failed flush are dropped. What of
     * the failed flush may still be committed, and how to flush its buffer
     * again, is told at `line_sender_error_flush_aborted` in `line_sender.h`.
     * The timeout is configured with `close_flush_timeout_millis`; the
     * default is 5000 ms, and values less than or equal to 0 configure a
     * zero-timeout fast close. Throws on timeout or terminal failure. The
     * timeout error says how many published frames are not confirmed. Without
     * `sf_dir` they are dropped with the sender: call `wait()` before closing,
     * raise `close_flush_timeout_millis`, or use `sf_dir`. With `sf_dir` they
     * stay in the slot and the next sender on the slot sends them. After a
     * flush that failed with `flush_aborted`, in background progress mode, the
     * error can instead say that the flushes before it are confirmed and the
     * connection was still closing: destroy the sender then.
     */
    void close_drain()
    {
        ensure_impl();
        line_sender_error::wrapped_call(::line_sender_qwpws_close_drain, _impl);
    }

    /**
     * Check if an error occurred previously and the sender must be closed.
     * Returns true after an unrecoverable failure. For ILP-over-TCP this is
     * any socket error. For QWP/WebSocket this also covers a server
     * rejection or protocol violation that latches the publication
     * lifecycle to its terminal state, and a flush that failed with
     * `line_sender_error_code::flush_aborted`: that sender takes no more
     * flushes, and still delivers the ones before the failed one until it is
     * closed. ILP-over-HTTP and QWP/UDP never transition into a
     * permanently-unusable state and always return false.
     * @return true if an error occurred with a sender and it must be
     * closed.
     */
    bool must_close() const noexcept
    {
        return _impl ? ::line_sender_must_close(_impl) : false;
    }

    /**
     * Close the connection. Does not flush. Idempotent.
     */
    void close() noexcept
    {
        if (_impl)
        {
            ::line_sender_close(_impl);
            _impl = nullptr;
        }
    }

    ~line_sender() noexcept
    {
        close();
    }

private:
    static std::optional<uint64_t> optional_fsn(
        const ::line_sender_qwpws_fsn& fsn)
    {
        if (fsn.has_value)
            return fsn.value;
        return std::nullopt;
    }

    void ensure_impl() const
    {
        if (!_impl)
            throw line_sender_error{
                line_sender_error_code::invalid_api_call, "Sender closed."};
    }

    ::line_sender* _impl;
    std::shared_ptr<std::function<void(const qwp_ws_error&)>>
        _qwp_ws_error_handler;
};

} // namespace questdb::ingress
