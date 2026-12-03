// SPDX-License-Identifier: Apache-2.0
#include "common/protocol.hpp"
#include "host/worker.hpp"
#include <stdlib.h>
#include <string.h>
#include "wasm3.h"

namespace {
struct Channel {
    wani::host::Channel connection;
    std::uint32_t sequence = 0;
    unsigned char payload[WANI_MAX_TRANSFER_BYTES];
};
Channel channel;
char diagnostic[1024];
char argument_data[WANI_MAX_ARGUMENT_BYTES];
char environment_data[WANI_MAX_ENVIRONMENT_BYTES];
alignas(std::uint16_t) unsigned char text_source[WANI_MAX_TRANSFER_BYTES];
alignas(std::uint16_t) unsigned char text_destination[WANI_MAX_TRANSFER_BYTES];
std::uint32_t argument_count, argument_bytes;
std::uint32_t environment_bytes;
std::uint32_t application_exit;
constexpr auto invalid_memory = "WANI: invalid guest memory";
constexpr auto failed_channel = "WANI: broker connection failed";

bool exchange(wani::Request request, wani::Response& response)
{
    if (channel.sequence == UINT32_MAX) return false;
    request.magic = wani::protocol_magic;
    request.version = wani::transport_version;
    request.sequence = ++channel.sequence;
    if (!channel.connection.send(&request, sizeof(request))) return false;
    if (wani::request_has_payload(request.operation) &&
        !channel.connection.send(channel.payload, request.length)) return false;
    if (!channel.connection.receive(&response, sizeof(response))) return false;
    if (response.magic != wani::protocol_magic || response.version != wani::transport_version ||
        response.sequence != request.sequence || response.payload_bytes > WANI_MAX_TRANSFER_BYTES) return false;
    if (request.operation == wani::Operation::read || request.operation == wani::Operation::stream_read) {
        if (response.value > request.length || response.payload_bytes != response.value ||
            (response.status != 0 && response.value != 0)) return false;
        if (request.operation == wani::Operation::stream_read &&
            response.value % wani::stream_read_unit(request.flags)) return false;
    } else if (request.operation == wani::Operation::directory_query) {
        if (response.value > request.offset || response.payload_bytes != response.value ||
            (response.status != 0 && response.status != 0x80000005 && response.value)) return false;
    } else if (request.operation == wani::Operation::file_allocated_ranges) {
        if (response.value > request.flags || response.payload_bytes != response.value ||
            response.value % sizeof(wani_file_range) ||
            (response.status && response.status != WANI_STATUS_BUFFER_OVERFLOW && response.value) ||
            (response.status == WANI_STATUS_BUFFER_OVERFLOW && !response.value)) return false;
    } else if (request.operation == wani::Operation::file_name) {
        if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
            const bool fits = response.value <= request.length;
            if (response.value < 2 || response.value > WANI_MAX_FILE_NAME_BYTES || (response.value & 1) ||
                fits != (response.status == WANI_STATUS_SUCCESS) ||
                response.payload_bytes != (fits ? response.value : request.length)) return false;
        } else if (response.value || response.payload_bytes) return false;
    } else if (request.operation == wani::Operation::clock_zone) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_time_zone))) return false;
    } else if (request.operation == wani::Operation::clock_calendar) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_calendar_time))) return false;
    } else if (request.operation == wani::Operation::clock_zone_lookup) {
        if (response.payload_bytes != (response.status ? 0 : wani::zone_lookup_result_bytes(request.flags))) return false;
    } else if (request.operation == wani::Operation::random_bytes) {
        if (response.value || response.payload_bytes != (response.status ? 0 : request.length)) return false;
    } else if (request.operation == wani::Operation::text_code_page) {
        if (response.status && response.value) return false;
        if (request.offset && response.value > request.offset) return false;
        if (response.payload_bytes != (request.offset ? response.value : 0)) return false;
    } else if (request.operation == wani::Operation::terminal_query) {
        const auto size = wani::terminal_query_size(request.handle, request.flags);
        if (response.payload_bytes != (response.status || size == sizeof(std::uint32_t) ? 0 : size)) return false;
    } else if (request.operation == wani::Operation::path_info || request.operation == wani::Operation::file_query ||
        request.operation == wani::Operation::volume_query) {
        if (response.payload_bytes != (response.status ? 0 : wani::metadata_size(request.operation, request.flags)))
            return false;
    } else if (response.payload_bytes != 0) return false;
    if ((request.operation == wani::Operation::write || request.operation == wani::Operation::stream_write) &&
        response.value > request.length) return false;
    return channel.connection.receive(channel.payload, response.payload_bytes);
}

bool range(void* memory, std::uint32_t offset, std::uint32_t length)
{
    return wani::valid_range(m3_GetMemorySizeAt(memory), offset, length);
}
void result_word(void* memory, std::uint32_t offset, std::uint32_t value)
{
    memcpy(static_cast<unsigned char*>(memory) + offset, &value, sizeof(value));
}

m3ApiRawFunction(arguments_size)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, count);
    m3ApiGetArg(std::uint32_t, bytes);
    if (!range(_mem, count, 4) || !range(_mem, bytes, 4)) return invalid_memory;
    result_word(_mem, count, argument_count);
    result_word(_mem, bytes, argument_bytes);
    m3ApiReturn(WANI_STATUS_SUCCESS);
}
m3ApiRawFunction(arguments_get)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    if (!range(_mem, buffer, capacity)) return invalid_memory;
    if (capacity < argument_bytes) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(static_cast<unsigned char*>(_mem) + buffer, argument_data, argument_bytes);
    m3ApiReturn(WANI_STATUS_SUCCESS);
}

m3ApiRawFunction(environment_get)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, capacity) || !range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    if (capacity) {
        if (capacity < environment_bytes) m3ApiReturn(WANI_STATUS_BUFFER_TOO_SMALL);
        memcpy(static_cast<unsigned char*>(_mem) + buffer, environment_data, environment_bytes);
    }
    result_word(_mem, result, environment_bytes);
    m3ApiReturn(WANI_STATUS_SUCCESS);
}

m3ApiRawFunction(process_id)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    std::uint32_t id;
    const auto status = wani::host::current_process_id(id);
    if (!status) result_word(_mem, result, id);
    m3ApiReturn(status);
}

m3ApiRawFunction(process_exit)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiGetArg(std::uint32_t, code);
    application_exit = code;
    return m3Err_trapExit;
}

m3ApiRawFunction(process_times)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, result);
    wani_process_times times;
    static_assert(sizeof(times) == 24 && offsetof(wani_process_times, user) == 16);
    if (!range(_mem, result, sizeof(times))) return invalid_memory;
    const auto status = wani::host::current_process_times(times);
    if (!status) memcpy(static_cast<unsigned char*>(_mem) + result, &times, sizeof(times));
    m3ApiReturn(status);
}

m3ApiRawFunction(process_cycles)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, result);
    wani_process_cycles cycles;
    static_assert(sizeof(cycles) == 16 && offsetof(wani_process_cycles, sample) == 8);
    if (!range(_mem, result, sizeof(cycles))) return invalid_memory;
    const auto status = wani::host::current_process_cycles(cycles);
    if (!status) memcpy(static_cast<unsigned char*>(_mem) + result, &cycles, sizeof(cycles));
    m3ApiReturn(status);
}

m3ApiRawFunction(memory_usage)
{
    (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, result);
    static_assert(sizeof(wani_memory_usage) == 8);
    if (!range(_mem, result, sizeof(wani_memory_usage))) return invalid_memory;
    const wani_memory_usage usage{
        static_cast<std::uint32_t>(m3_GetResourceLimit(runtime, c_m3Limit_MemoryBytes)),
        static_cast<std::uint32_t>(m3_GetResourceUsage(runtime, c_m3Limit_MemoryBytes))};
    memcpy(static_cast<unsigned char*>(_mem) + result, &usage, sizeof(usage));
    m3ApiReturn(WANI_STATUS_SUCCESS);
}

m3ApiRawFunction(random_bytes)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, length);
    if (length > WANI_MAX_TRANSFER_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    if (!range(_mem, buffer, length)) return invalid_memory;
    if (!length) m3ApiReturn(WANI_STATUS_SUCCESS);
    wani::Request request{};
    request.operation = wani::Operation::random_bytes;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, length);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(clock_read)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, clock);
    m3ApiGetArg(std::uint32_t, result);
    wani_clock_reading reading;
    static_assert(sizeof(reading) == 16 && offsetof(wani_clock_reading, ticks_per_second) == 8);
    if (!range(_mem, result, sizeof(reading))) return invalid_memory;
    const auto status = wani::host::read_clock(clock, reading);
    if (!status) memcpy(static_cast<unsigned char*>(_mem) + result, &reading, sizeof(reading));
    m3ApiReturn(status);
}

m3ApiRawFunction(clock_wait)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint64_t, ticks);
    m3ApiReturn(wani::host::wait_clock(mode, ticks));
}

m3ApiRawFunction(clock_adjustment)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, precision);
    m3ApiGetArg(std::uint32_t, result);
    wani_clock_adjustment adjustment;
    static_assert(sizeof(adjustment) == 24 && offsetof(wani_clock_adjustment, disabled) == 16);
    if (!range(_mem, result, sizeof(adjustment))) return invalid_memory;
    const auto status = wani::host::read_clock_adjustment(precision, adjustment);
    if (!status) memcpy(static_cast<unsigned char*>(_mem) + result, &adjustment, sizeof(adjustment));
    m3ApiReturn(status);
}

m3ApiRawFunction(clock_convert)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, direction);
    m3ApiGetArg(std::int64_t, ticks);
    m3ApiGetArg(std::uint32_t, result);
    std::int64_t converted;
    if (!range(_mem, result, sizeof(converted))) return invalid_memory;
    const auto status = wani::host::convert_clock(direction, ticks, converted);
    if (!status) memcpy(static_cast<unsigned char*>(_mem) + result, &converted, sizeof(converted));
    m3ApiReturn(status);
}

m3ApiRawFunction(clock_zone)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, sizeof(wani_time_zone))) return invalid_memory;
    if (mode & ~(WANI_CLOCK_ZONE_DYNAMIC | WANI_CLOCK_ZONE_DISPLAY)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    auto* output = static_cast<unsigned char*>(_mem) + result;
    if (mode & WANI_CLOCK_ZONE_DISPLAY) {
        wani::Request request{};
        request.operation = wani::Operation::clock_zone;
        request.flags = mode;
        wani::Response response{};
        if (!exchange(request, response)) return failed_channel;
        if (!response.status) memcpy(output, channel.payload, sizeof(wani_time_zone));
        m3ApiReturn(response.status);
    }
    wani_time_zone zone{};
    const auto status = wani::host::read_system_time_zone((mode & WANI_CLOCK_ZONE_DYNAMIC) != 0, zone);
    if (!status) memcpy(output, &zone, sizeof(zone));
    m3ApiReturn(status);
}

m3ApiRawFunction(clock_zone_lookup)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, kind);
    m3ApiGetArg(std::uint32_t, index_or_year);
    m3ApiGetArg(std::uint32_t, zone);
    m3ApiGetArg(std::uint32_t, result);
    if (!wani::valid_zone_lookup(kind, index_or_year)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    const auto input_size = wani::zone_lookup_input_bytes(kind);
    const auto output_size = wani::zone_lookup_result_bytes(kind);
    if ((input_size && !range(_mem, zone, input_size)) || !range(_mem, result, output_size)) return invalid_memory;
    auto* memory = static_cast<unsigned char*>(_mem);
    if (input_size) memcpy(channel.payload, memory + zone, input_size);
    wani::Request request{};
    request.operation = wani::Operation::clock_zone_lookup;
    request.flags = kind;
    request.handle = index_or_year;
    request.length = input_size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(memory + result, channel.payload, output_size);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(clock_calendar)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, input);
    m3ApiGetArg(std::uint32_t, zone);
    m3ApiGetArg(std::uint32_t, result);
    if (!wani::valid_calendar_mode(mode)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    constexpr auto size = sizeof(wani_calendar_time);
    const auto zone_size = wani::calendar_zone_bytes(mode);
    if (!range(_mem, input, size) || (zone_size && !range(_mem, zone, zone_size)) ||
        !range(_mem, result, size)) return invalid_memory;
    auto* memory = static_cast<unsigned char*>(_mem);
    memcpy(channel.payload, memory + input, size);
    if (zone_size) memcpy(channel.payload + size, memory + zone, zone_size);
    wani::Request request{};
    request.operation = wani::Operation::clock_calendar;
    request.flags = mode;
    request.length = size + zone_size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(memory + result, channel.payload, size);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(text_convert)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, direction);
    m3ApiGetArg(std::uint32_t, source);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, destination);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, source, length) || !range(_mem, destination, capacity) ||
        !range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    const auto encoding = direction & ~WANI_TEXT_STRICT;
    const bool to_wide = encoding == WANI_ANSI_TO_UTF16 || encoding == WANI_OEM_TO_UTF16 ||
        encoding == WANI_UTF8_TO_UTF16;
    if (length > UINT16_MAX || capacity > UINT16_MAX || (to_wide ? capacity & 1 : length & 1))
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    auto* memory = static_cast<unsigned char*>(_mem);
    if (encoding >= WANI_ANSI_TO_UTF16 && encoding <= WANI_UTF16_TO_OEM) {
        memcpy(channel.payload, memory + source, length);
        wani::Request request{};
        request.operation = wani::Operation::text_code_page;
        request.flags = encoding;
        request.length = length;
        request.offset = capacity;
        wani::Response response{};
        if (!exchange(request, response)) return failed_channel;
        if (!response.status) {
            if (capacity) memcpy(memory + destination, channel.payload, response.payload_bytes);
            result_word(_mem, result, response.value);
        }
        m3ApiReturn(response.status);
    }
    memcpy(text_source, memory + source, length);
    std::uint32_t count = 0;
    const auto status = wani::host::convert_utf8(direction, text_source, length, text_destination, capacity, count);
    if (!status) {
        if (capacity && count > capacity) m3ApiReturn(0xc0000023u); // STATUS_BUFFER_TOO_SMALL
        if (capacity) memcpy(memory + destination, text_destination, count);
        result_word(_mem, result, count);
    }
    m3ApiReturn(status);
}

m3ApiRawFunction(text_compare)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, ignore_case);
    m3ApiGetArg(std::uint32_t, left);
    m3ApiGetArg(std::uint32_t, left_units);
    m3ApiGetArg(std::uint32_t, right);
    m3ApiGetArg(std::uint32_t, right_units);
    m3ApiGetArg(std::uint32_t, result);
    if (left_units > WANI_MAX_TRANSFER_BYTES / 2 || right_units > WANI_MAX_TRANSFER_BYTES / 2 || ignore_case > 1)
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    const auto left_bytes = left_units * 2, right_bytes = right_units * 2;
    if (!range(_mem, left, left_bytes) || !range(_mem, right, right_bytes) ||
        !range(_mem, result, sizeof(std::int32_t))) return invalid_memory;
    auto* memory = static_cast<unsigned char*>(_mem);
    memcpy(text_source, memory + left, left_bytes);
    memcpy(text_destination, memory + right, right_bytes);
    const auto order = wani::host::compare_text(ignore_case != 0, text_source, left_units, text_destination, right_units);
    memcpy(memory + result, &order, sizeof(order));
    m3ApiReturn(WANI_STATUS_SUCCESS);
}

M3Result write_stream(void* memory, std::uint32_t stream, std::uint32_t encoding, std::uint32_t buffer,
    std::uint32_t length, std::uint32_t result, std::uint32_t& status)
{
    if (!range(memory, buffer, length) || !range(memory, result, 4)) return invalid_memory;
    if ((stream != 1 && stream != 2) || !wani::valid_stream_transfer(encoding, length)) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    memcpy(channel.payload, static_cast<unsigned char*>(memory) + buffer, length);
    wani::Request request{};
    request.operation = wani::Operation::stream_write;
    request.handle = stream;
    request.flags = encoding;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response) || (encoding == WANI_TERMINAL_UTF16 && (response.value & 1))) return failed_channel;
    if (!response.status) result_word(memory, result, response.value);
    status = response.status;
    return nullptr;
}

m3ApiRawFunction(stream_write)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    std::uint32_t status;
    if (const auto error = write_stream(_mem, stream, 0, buffer, length, result, status)) return error;
    m3ApiReturn(status);
}

m3ApiRawFunction(terminal_write)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, encoding);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    if (!encoding) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    std::uint32_t status;
    if (const auto error = write_stream(_mem, stream, encoding, buffer, length, result, status)) return error;
    m3ApiReturn(status);
}

m3ApiRawFunction(terminal_query)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, kind);
    m3ApiGetArg(std::uint32_t, result);
    const auto size = wani::terminal_query_size(stream, kind);
    if (!size) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    if (!range(_mem, result, size)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::terminal_query;
    request.handle = stream;
    request.flags = kind;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) {
        if (size == sizeof(std::uint32_t)) result_word(_mem, result, response.value);
        else memcpy(static_cast<unsigned char*>(_mem) + result, channel.payload, size);
    }
    m3ApiReturn(response.status);
}

M3Result read_stream(void* memory, std::uint32_t mode, std::uint32_t buffer, std::uint32_t capacity,
    std::uint32_t result, std::uint32_t& status)
{
    if (!range(memory, buffer, capacity) || !range(memory, result, sizeof(std::uint32_t))) return invalid_memory;
    const auto unit = wani::stream_read_unit(mode);
    if (!unit || capacity > WANI_MAX_TRANSFER_BYTES || capacity % unit) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    wani::Request request{};
    request.operation = wani::Operation::stream_read;
    request.flags = mode;
    request.length = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == WANI_STATUS_SUCCESS || response.status == WANI_STATUS_END_OF_FILE) {
        memcpy(static_cast<unsigned char*>(memory) + buffer, channel.payload, response.value);
        result_word(memory, result, response.value);
    }
    status = response.status;
    return nullptr;
}

m3ApiRawFunction(stream_read)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    std::uint32_t status;
    if (const auto error = read_stream(_mem, 0, buffer, capacity, result, status)) return error;
    m3ApiReturn(status);
}

m3ApiRawFunction(terminal_read)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!mode) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    std::uint32_t status;
    if (const auto error = read_stream(_mem, mode, buffer, capacity, result, status)) return error;
    m3ApiReturn(status);
}

m3ApiRawFunction(stream_kind)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    if (stream > 2) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);

    wani::Request request{};
    request.operation = wani::Operation::stream_kind;
    request.handle = stream;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) {
        if (response.value < WANI_STREAM_DISK || response.value > WANI_STREAM_PIPE) return failed_channel;
        result_word(_mem, result, response.value);
    }
    m3ApiReturn(response.status);
}

m3ApiRawFunction(open_file)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, directory);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, path, length) || !range(_mem, result, 4)) return invalid_memory;
    if (!wani::valid_open(mode, length)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + path, length);
    wani::Request request{};
    request.operation = wani::Operation::open;
    request.handle = directory;
    request.flags = mode;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(file_duplicate)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, 4)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::file_duplicate;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(file_reopen)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, 4)) return invalid_memory;
    if (!wani::valid_reopen_mode(mode)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_reopen;
    request.handle = handle;
    request.flags = mode;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

M3Result query_path(void* memory, std::uint32_t directory, std::uint32_t kind, std::uint32_t path,
    std::uint32_t length, std::uint32_t result, bool relative, std::uint32_t& status)
{
    const auto size = wani::metadata_size(wani::Operation::path_info, kind);
    if (!size) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (!range(memory, path, length) || !range(memory, result, size)) return invalid_memory;
    if (length > WANI_MAX_PATH_BYTES) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    memcpy(channel.payload, static_cast<unsigned char*>(memory) + path, length);
    wani::Request request{};
    request.operation = wani::Operation::path_info;
    request.handle = directory;
    request.flags = kind;
    request.offset = relative;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(memory) + result, channel.payload, size);
    status = response.status;
    return nullptr;
}

m3ApiRawFunction(path_info)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, options);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    std::uint32_t status;
    if (const auto error = query_path(_mem, options & WANI_PATH_GRANT_MASK, options >> WANI_PATH_QUERY_SHIFT,
        path, length, result, false, status)) return error;
    m3ApiReturn(status);
}

m3ApiRawFunction(path_info_at)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, directory);
    m3ApiGetArg(std::uint32_t, kind);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    std::uint32_t status;
    if (const auto error = query_path(_mem, directory, kind, path, length, result, true, status)) return error;
    m3ApiReturn(status);
}

const void* file_io(std::uint64_t* stack, void* memory, bool writing)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto offset = stack[2];
    const auto buffer = static_cast<std::uint32_t>(stack[3]);
    const auto length = static_cast<std::uint32_t>(stack[4]);
    const auto result = static_cast<std::uint32_t>(stack[5]);
    if (!range(memory, buffer, length) || !range(memory, result, 4)) return invalid_memory;
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset) {
        stack[0] = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (writing) memcpy(channel.payload, static_cast<unsigned char*>(memory) + buffer, length);
    wani::Request request{};
    request.operation = writing ? wani::Operation::write : wani::Operation::read;
    request.handle = handle;
    request.offset = offset;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0 || (!writing && response.status == WANI_STATUS_END_OF_FILE)) {
        if (!writing) memcpy(static_cast<unsigned char*>(memory) + buffer, channel.payload, response.value);
        result_word(memory, result, response.value);
    }
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(read_file)
{
    (void)runtime; (void)_ctx;
    return file_io(_sp, _mem, false);
}
m3ApiRawFunction(write_file)
{
    (void)runtime; (void)_ctx;
    return file_io(_sp, _mem, true);
}
m3ApiRawFunction(directory_query)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, options);
    m3ApiGetArg(std::uint32_t, mask);
    m3ApiGetArg(std::uint32_t, mask_bytes);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, mask, mask_bytes) || !range(_mem, buffer, capacity) || !range(_mem, result, 4))
        return invalid_memory;
    if (mask_bytes > 510 || (mask_bytes & 1) || capacity > WANI_MAX_TRANSFER_BYTES ||
        (options & ~0xff07u) || (!(options & WANI_DIRECTORY_MASK) && mask_bytes))
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + mask, mask_bytes);
    wani::Request request{};
    request.operation = wani::Operation::directory_query;
    request.handle = handle;
    request.flags = options;
    request.length = mask_bytes;
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, response.value);
    result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_name)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, capacity) || !range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    if (capacity > WANI_MAX_FILE_NAME_BYTES || (capacity & 1)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_name;
    request.handle = handle;
    request.length = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
        memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, response.payload_bytes);
        result_word(_mem, result, response.value);
    }
    m3ApiReturn(response.status);
}
const void* query_metadata(std::uint64_t* stack, void* memory, wani::Operation operation)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto kind = static_cast<std::uint32_t>(stack[2]);
    const auto result = static_cast<std::uint32_t>(stack[3]);
    const auto size = wani::metadata_size(operation, kind);
    if (!size) {
        stack[0] = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (!range(memory, result, size)) return invalid_memory;
    wani::Request request{};
    request.operation = operation;
    request.handle = handle;
    request.flags = kind;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(memory) + result, channel.payload, size);
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(file_query)
{
    (void)runtime; (void)_ctx;
    return query_metadata(_sp, _mem, wani::Operation::file_query);
}
m3ApiRawFunction(volume_query)
{
    (void)runtime; (void)_ctx;
    return query_metadata(_sp, _mem, wani::Operation::volume_query);
}
const void* set_file_size(std::uint64_t* stack, wani::Operation operation)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto size = stack[2];
    if (size > INT64_MAX) {
        stack[0] = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    wani::Request request{};
    request.operation = operation;
    request.handle = handle;
    request.offset = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(resize_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    return set_file_size(_sp, wani::Operation::resize);
}
m3ApiRawFunction(file_allocate)
{
    (void)runtime; (void)_ctx; (void)_mem;
    return set_file_size(_sp, wani::Operation::file_allocate);
}
M3Result set_file_sparse(std::uint64_t* stack, bool enabled)
{
    wani::Request request{};
    request.operation = wani::Operation::file_make_sparse;
    request.handle = static_cast<std::uint32_t>(stack[1]);
    request.flags = enabled ? 0 : 1;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    stack[0] = response.status;
    return nullptr;
}

m3ApiRawFunction(file_make_sparse)
{
    (void)runtime; (void)_ctx; (void)_mem;
    return set_file_sparse(_sp, true);
}

m3ApiRawFunction(file_clear_sparse)
{
    (void)runtime; (void)_ctx; (void)_mem;
    return set_file_sparse(_sp, false);
}
m3ApiRawFunction(file_zero_range)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint64_t, begin);
    m3ApiGetArg(std::uint64_t, end);
    if (!wani::valid_zero_range(begin, end)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &end, sizeof(end));
    wani::Request request{};
    request.operation = wani::Operation::file_zero_range;
    request.handle = handle;
    request.offset = begin;
    request.length = sizeof(end);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_allocated_ranges)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint64_t, offset);
    m3ApiGetArg(std::uint64_t, length);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, capacity) || !range(_mem, result, sizeof(std::uint32_t))) return invalid_memory;
    if (!wani::valid_allocation_query(offset, length, capacity)) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &length, sizeof(length));
    wani::Request request{};
    request.operation = wani::Operation::file_allocated_ranges;
    request.handle = handle;
    request.offset = offset;
    request.flags = capacity;
    request.length = sizeof(length);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
        memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, response.value);
        result_word(_mem, result, response.value);
    }
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_lock)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint64_t, offset);
    m3ApiGetArg(std::uint64_t, length);
    m3ApiGetArg(std::uint32_t, mode);
    if (!wani::valid_lock_mode(mode) || !wani::valid_lock_range(offset, length))
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &length, sizeof(length));
    wani::Request request{};
    request.operation = wani::Operation::file_lock;
    request.handle = handle;
    request.flags = mode;
    request.offset = offset;
    request.length = sizeof(length);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_set_basic)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, update);
    constexpr auto size = sizeof(wani_file_basic_update);
    if (!range(_mem, update, size)) return invalid_memory;
    memcpy(channel.payload, static_cast<const unsigned char*>(_mem) + update, size);
    wani::Request request{};
    request.operation = wani::Operation::file_set_basic;
    request.handle = handle;
    request.length = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_delete_pending)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, pending);
    if (pending > 1) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_delete_pending;
    request.handle = handle;
    request.flags = pending;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_rename)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    if (!range(_mem, path, length)) return invalid_memory;
    if (!length || length > WANI_MAX_PATH_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<const unsigned char*>(_mem) + path, length);
    wani::Request request{};
    request.operation = wani::Operation::file_rename;
    request.handle = handle;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(flush_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    wani::Request request{};
    request.operation = wani::Operation::flush;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_flush_cache)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, mode);
    if (!mode || mode > WANI_FLUSH_DATA_TO_STORAGE) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::flush;
    request.handle = handle;
    request.flags = mode;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(close_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    wani::Request request{};
    request.operation = wani::Operation::close;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}

std::uint32_t execute()
{
    wani::Startup startup{};
    if (!channel.connection.receive(&startup, sizeof(startup)) || startup.magic != wani::protocol_magic ||
        startup.version != wani::transport_version || !startup.module_bytes || startup.module_bytes > wani::max_module_bytes ||
        startup.memory_bytes < WANI_PAGE_BYTES || startup.memory_bytes > WANI_MAX_MEMORY_BYTES ||
        !startup.gas || startup.gas > INT64_MAX || !startup.argument_count || startup.argument_count > WANI_MAX_ARGUMENTS ||
        !startup.argument_bytes || startup.argument_bytes > WANI_MAX_ARGUMENT_BYTES ||
        startup.environment_bytes == 1 || startup.environment_bytes > WANI_MAX_ENVIRONMENT_BYTES ||
        startup.reserved) return 10;
    auto bytes = static_cast<unsigned char*>(calloc(startup.module_bytes, 1));
    if (!bytes) return 11;
    if (!channel.connection.receive(bytes, startup.module_bytes) ||
        !channel.connection.receive(argument_data, startup.argument_bytes) ||
        !channel.connection.receive(environment_data, startup.environment_bytes)) { free(bytes); return 10; }
    argument_count = 0;
    argument_bytes = startup.argument_bytes;
    for (std::uint32_t index = 0; index < argument_bytes; ++index)
        if (!argument_data[index]) ++argument_count;
    if (argument_data[argument_bytes - 1] || argument_count != startup.argument_count) { free(bytes); return 10; }
    environment_bytes = startup.environment_bytes;
    if (environment_bytes && (environment_data[environment_bytes - 2] || environment_data[environment_bytes - 1])) {
        free(bytes);
        return 10;
    }
    const auto environment = m3_NewEnvironment();
    if (!environment) { free(bytes); return 11; }
    const auto runtime = m3_NewRuntime(environment, 1024 * 1024, nullptr);
    if (!runtime) { m3_FreeEnvironment(environment); free(bytes); return 11; }
    auto error = m3_SetResourceLimit(runtime, c_m3Limit_MemoryBytes, startup.memory_bytes);
    if (!error) error = m3_SetResourceLimit(runtime, c_m3Limit_GasUnits, startup.gas);
    if (!error) error = m3_SetResourceLimit(runtime, c_m3Limit_TableElements, 65536);
    IM3Module module = nullptr;
    if (!error) error = m3_ParseModule(environment, &module, bytes, startup.module_bytes);
    if (!error) error = m3_LoadModule(runtime, module);
    struct Import { const char* name; const char* signature; M3RawCall function; };
    const Import imports[] = {{"open", "i(iiiii)", open_file}, {"read", "i(iIiii)", read_file},
        {"write", "i(iIiii)", write_file}, {"close", "i(i)", close_file},
        {"file_duplicate", "i(ii)", file_duplicate}, {"file_reopen", "i(iii)", file_reopen},
        {"arguments_size", "i(ii)", arguments_size}, {"arguments_get", "i(ii)", arguments_get},
        {"environment_get", "i(iii)", environment_get},
        {"process_id", "i(i)", process_id}, {"process_exit", "v(i)", process_exit},
        {"process_times", "i(i)", process_times}, {"process_cycles", "i(i)", process_cycles},
        {"memory_usage", "i(i)", memory_usage},
        {"random_bytes", "i(ii)", random_bytes},
        {"stream_write", "i(iiii)", stream_write},
        {"path_info", "i(iiii)", path_info}, {"path_info_at", "i(iiiii)", path_info_at},
        {"file_name", "i(iiii)", file_name},
        {"resize", "i(iI)", resize_file}, {"flush", "i(i)", flush_file},
        {"file_flush_cache", "i(ii)", file_flush_cache},
        {"file_allocate", "i(iI)", file_allocate},
        {"file_make_sparse", "i(i)", file_make_sparse}, {"file_clear_sparse", "i(i)", file_clear_sparse},
        {"file_zero_range", "i(iII)", file_zero_range},
        {"file_allocated_ranges", "i(iIIiii)", file_allocated_ranges},
        {"file_lock", "i(iIIi)", file_lock},
        {"directory_query", "i(iiiiiii)", directory_query},
        {"file_query", "i(iii)", file_query}, {"volume_query", "i(iii)", volume_query},
        {"clock_read", "i(ii)", clock_read}, {"clock_wait", "i(iI)", clock_wait},
        {"clock_adjustment", "i(ii)", clock_adjustment},
        {"clock_convert", "i(iIi)", clock_convert},
        {"clock_zone", "i(ii)", clock_zone},
        {"clock_zone_lookup", "i(iiii)", clock_zone_lookup},
        {"clock_calendar", "i(iiii)", clock_calendar},
        {"text_convert", "i(iiiiii)", text_convert}, {"text_compare", "i(iiiiii)", text_compare},
        {"file_set_basic", "i(ii)", file_set_basic},
        {"file_delete_pending", "i(ii)", file_delete_pending},
        {"file_rename", "i(iii)", file_rename},
        {"stream_read", "i(iii)", stream_read},
        {"stream_kind", "i(ii)", stream_kind}, {"terminal_query", "i(iii)", terminal_query},
        {"terminal_write", "i(iiiii)", terminal_write}, {"terminal_read", "i(iiii)", terminal_read}};
    for (const auto& import : imports) {
        if (error) break;
        error = m3_LinkRawFunction(module, WANI_ABI_MODULE, import.name, import.signature, import.function);
        if (error == m3Err_functionLookupFailed) error = nullptr;
    }
    IM3Function entry = nullptr;
    if (!error) error = m3_FindFunction(&entry, runtime, "wani_main");
    if (!error && (m3_GetArgCount(entry) != 0 || m3_GetRetCount(entry) != 1 ||
        m3_GetRetType(entry, 0) != c_m3Type_i32)) error = "Invalid entry signature";
    if (!error) error = m3_CallV(entry);
    if (error == m3Err_trapExit) error = nullptr;
    else if (!error) error = m3_GetResultsV(entry, &application_exit);
    const std::uint32_t status = error == m3Err_trapOutOfGas ? 16 : error ? 12 : 0;
    if (error) {
        unsigned index = 0;
        while (error[index] && index + 1 < sizeof(diagnostic)) {
            diagnostic[index] = error[index];
            ++index;
        }
        diagnostic[index] = 0;
    }
    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(environment);
    free(bytes);
    return status;
}
}

extern "C" WANI_NOINLINE void worker_main()
{
    std::uint32_t status = 14;
    if (wani::host::initialize_worker(channel.connection)) {
        status = execute();
        if (!wani::host::worker_modules_valid()) status = 14;
        wani::Request request{};
        request.operation = wani::Operation::finish;
        request.handle = status;
        request.offset = application_exit;
        while (diagnostic[request.length]) ++request.length;
        memcpy(channel.payload, diagnostic, request.length);
        wani::Response response{};
        if (!exchange(request, response)) status = 10;
        wani::host::destroy_worker();
    }
    wani::host::exit_worker(status);
}
