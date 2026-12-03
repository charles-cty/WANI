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
alignas(std::uint16_t) unsigned char text_source[WANI_MAX_TRANSFER_BYTES];
alignas(std::uint16_t) unsigned char text_destination[WANI_MAX_TRANSFER_BYTES];
std::uint32_t argument_count, argument_bytes;
std::uint32_t application_exit;
constexpr auto invalid_memory = "WANI: invalid guest memory";
constexpr auto failed_channel = "WANI: broker connection failed";

bool exchange(wani::Request request, wani::Response& response)
{
    if (channel.sequence == UINT32_MAX) return false;
    request.magic = wani::protocol_magic;
    request.version = WANI_ABI_VERSION;
    request.sequence = ++channel.sequence;
    if (!channel.connection.send(&request, sizeof(request))) return false;
    if (wani::request_has_payload(request.operation) &&
        !channel.connection.send(channel.payload, request.length)) return false;
    if (!channel.connection.receive(&response, sizeof(response))) return false;
    if (response.magic != wani::protocol_magic || response.version != WANI_ABI_VERSION ||
        response.sequence != request.sequence || response.payload_bytes > WANI_MAX_TRANSFER_BYTES) return false;
    if (request.operation == wani::Operation::read || request.operation == wani::Operation::stream_read) {
        if (response.value > request.length || response.payload_bytes != response.value ||
            (response.status != 0 && response.value != 0)) return false;
    } else if (request.operation == wani::Operation::directory_query) {
        if (response.value > request.offset || response.payload_bytes != response.value ||
            (response.status != 0 && response.status != 0x80000005 && response.value)) return false;
    } else if (request.operation == wani::Operation::file_name) {
        if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
            const bool fits = response.value <= request.length;
            if (response.value < 2 || response.value > WANI_MAX_FILE_NAME_BYTES || (response.value & 1) ||
                fits != (response.status == WANI_STATUS_SUCCESS) ||
                response.payload_bytes != (fits ? response.value : request.length)) return false;
        } else if (response.value || response.payload_bytes) return false;
    } else if (request.operation == wani::Operation::file_info || request.operation == wani::Operation::path_info) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_file_info))) return false;
    } else if (request.operation == wani::Operation::file_identity) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_file_identity))) return false;
    } else if (request.operation == wani::Operation::file_index) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(std::uint64_t))) return false;
    } else if (request.operation == wani::Operation::volume_info) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_volume_info))) return false;
    } else if (request.operation == wani::Operation::filesystem_info) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_filesystem_info))) return false;
    } else if (request.operation == wani::Operation::volume_space) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_volume_space))) return false;
    } else if (request.operation == wani::Operation::volume_usage) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_volume_usage))) return false;
    } else if (request.operation == wani::Operation::volume_device) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_volume_device))) return false;
    } else if (request.operation == wani::Operation::volume_sectors) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_volume_sectors))) return false;
    } else if (request.operation == wani::Operation::file_storage) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_file_storage))) return false;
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
    memcpy(text_source, memory + source, length);
    std::uint32_t count = 0;
    const auto status = wani::host::convert_text(direction, text_source, length, text_destination, capacity, count);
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

m3ApiRawFunction(stream_write)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, length) || !range(_mem, result, 4)) return invalid_memory;
    if ((stream != 1 && stream != 2) || length > WANI_MAX_TRANSFER_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + buffer, length);
    wani::Request request{};
    request.operation = wani::Operation::stream_write;
    request.handle = stream;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(stream_read)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, capacity) || !range(_mem, result, sizeof(std::uint32_t)))
        return invalid_memory;
    if (capacity > WANI_MAX_TRANSFER_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);

    wani::Request request{};
    request.operation = wani::Operation::stream_read;
    request.length = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == WANI_STATUS_SUCCESS || response.status == WANI_STATUS_END_OF_FILE) {
        memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, response.value);
        result_word(_mem, result, response.value);
    }
    m3ApiReturn(response.status);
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

m3ApiRawFunction(path_info)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, directory);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, path, length) || !range(_mem, result, sizeof(wani_file_info))) return invalid_memory;
    if (length > WANI_MAX_PATH_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + path, length);
    wani::Request request{};
    request.operation = wani::Operation::path_info;
    request.handle = directory;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status)
        memcpy(static_cast<unsigned char*>(_mem) + result, channel.payload, sizeof(wani_file_info));
    m3ApiReturn(response.status);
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
const void* file_metadata(std::uint64_t* stack, void* memory, wani::Operation operation, std::uint32_t size)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto result = static_cast<std::uint32_t>(stack[2]);
    if (!range(memory, result, size)) return invalid_memory;
    wani::Request request{};
    request.operation = operation;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(memory) + result, channel.payload, size);
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(file_info)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::file_info, sizeof(wani_file_info));
}
m3ApiRawFunction(file_identity)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::file_identity, sizeof(wani_file_identity));
}
m3ApiRawFunction(file_index)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::file_index, sizeof(std::uint64_t));
}
m3ApiRawFunction(volume_info)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::volume_info, sizeof(wani_volume_info));
}
m3ApiRawFunction(filesystem_info)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::filesystem_info, sizeof(wani_filesystem_info));
}
m3ApiRawFunction(volume_space)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::volume_space, sizeof(wani_volume_space));
}
m3ApiRawFunction(volume_usage)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::volume_usage, sizeof(wani_volume_usage));
}
m3ApiRawFunction(volume_device)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::volume_device, sizeof(wani_volume_device));
}
m3ApiRawFunction(volume_sectors)
{
    (void)runtime; (void)_ctx;
    return file_metadata(_sp, _mem, wani::Operation::volume_sectors, sizeof(wani_volume_sectors));
}
m3ApiRawFunction(file_storage)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, kind);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, sizeof(wani_file_storage))) return invalid_memory;
    if (kind != WANI_STORAGE_ALIGNMENT && kind != WANI_STORAGE_COMPRESSION)
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_storage;
    request.handle = handle;
    request.flags = kind;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(_mem) + result, channel.payload, sizeof(wani_file_storage));
    m3ApiReturn(response.status);
}
m3ApiRawFunction(resize_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint64_t, size);
    if (size > INT64_MAX) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::resize;
    request.handle = handle;
    request.offset = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
const void* update_file_metadata(std::uint64_t* stack, void* memory, wani::Operation operation, std::uint32_t length)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto update = static_cast<std::uint32_t>(stack[2]);
    if (!range(memory, update, length)) return invalid_memory;
    memcpy(channel.payload, static_cast<const unsigned char*>(memory) + update, length);
    wani::Request request{};
    request.operation = operation;
    request.handle = handle;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(file_set_times)
{
    (void)runtime; (void)_ctx;
    return update_file_metadata(_sp, _mem, wani::Operation::file_set_times, sizeof(wani_file_times));
}
m3ApiRawFunction(file_set_basic)
{
    (void)runtime; (void)_ctx;
    return update_file_metadata(_sp, _mem, wani::Operation::file_set_basic, sizeof(wani_file_basic_update));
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
        startup.memory_bytes < 65536 || startup.memory_bytes > 256 * 1024 * 1024 ||
        !startup.gas || startup.gas > INT64_MAX || !startup.argument_count || startup.argument_count > WANI_MAX_ARGUMENTS ||
        !startup.argument_bytes || startup.argument_bytes > WANI_MAX_ARGUMENT_BYTES) return 10;
    auto bytes = static_cast<unsigned char*>(calloc(startup.module_bytes, 1));
    if (!bytes) return 11;
    if (!channel.connection.receive(bytes, startup.module_bytes)) { free(bytes); return 10; }
    if (!channel.connection.receive(argument_data, startup.argument_bytes)) { free(bytes); return 10; }
    argument_count = 0;
    argument_bytes = startup.argument_bytes;
    for (std::uint32_t index = 0; index < argument_bytes; ++index)
        if (!argument_data[index]) ++argument_count;
    if (argument_data[argument_bytes - 1] || argument_count != startup.argument_count) { free(bytes); return 10; }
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
        {"process_id", "i(i)", process_id}, {"process_exit", "v(i)", process_exit},
        {"process_times", "i(i)", process_times}, {"memory_usage", "i(i)", memory_usage},
        {"stream_write", "i(iiii)", stream_write}, {"file_info", "i(ii)", file_info},
        {"path_info", "i(iiii)", path_info}, {"file_name", "i(iiii)", file_name},
        {"resize", "i(iI)", resize_file}, {"flush", "i(i)", flush_file},
        {"directory_query", "i(iiiiiii)", directory_query}, {"file_identity", "i(ii)", file_identity},
        {"file_index", "i(ii)", file_index}, {"volume_info", "i(ii)", volume_info},
        {"filesystem_info", "i(ii)", filesystem_info}, {"volume_space", "i(ii)", volume_space},
        {"volume_usage", "i(ii)", volume_usage}, {"volume_device", "i(ii)", volume_device},
        {"volume_sectors", "i(ii)", volume_sectors},
        {"clock_read", "i(ii)", clock_read}, {"clock_wait", "i(iI)", clock_wait},
        {"clock_adjustment", "i(ii)", clock_adjustment},
        {"clock_convert", "i(iIi)", clock_convert},
        {"text_convert", "i(iiiiii)", text_convert}, {"text_compare", "i(iiiiii)", text_compare},
        {"file_storage", "i(iii)", file_storage},
        {"file_set_times", "i(ii)", file_set_times}, {"file_set_basic", "i(ii)", file_set_basic},
        {"file_delete_pending", "i(ii)", file_delete_pending},
        {"file_rename", "i(iii)", file_rename},
        {"stream_read", "i(iii)", stream_read},
        {"stream_kind", "i(ii)", stream_kind}};
    for (const auto& import : imports) {
        if (error) break;
        error = m3_LinkRawFunction(module, "wani_v1", import.name, import.signature, import.function);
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
