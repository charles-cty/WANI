// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstddef>
#include <type_traits>
#include "common/guest_abi.h"

namespace wani {
constexpr std::uint32_t protocol_magic = 0x494e4157;
constexpr std::uint32_t transport_version = 7;
constexpr std::uint32_t max_module_bytes = 16 * 1024 * 1024;
constexpr std::uint32_t max_artifact_bytes = 64 * 1024 * 1024;
enum class Operation : std::uint32_t {
    open = 1, read, write, close, finish, stream_write, resize, flush, directory_query, stream_read, stream_kind,
    path_info, file_duplicate, file_set_basic, file_delete_pending, file_rename, file_name, file_reopen,
    file_query, volume_query, file_lock, file_allocate, file_make_sparse, file_zero_range, file_allocated_ranges,
    clock_zone, clock_calendar, clock_zone_lookup, random_bytes, terminal_query, text_code_page, file_section, file_copy_range
};
static_assert(sizeof(wani_calendar_time) == 16);
static_assert(sizeof(wani_zone_years) == 8);
static_assert(sizeof(wani_time_zone) == 436 && offsetof(wani_time_zone, key_name) == 172 &&
    offsetof(wani_time_zone, dynamic_daylight_disabled) == 428 && offsetof(wani_time_zone, active_rule) == 432);
static_assert(sizeof(wani_file_range) == 16 && offsetof(wani_file_range, length) == 8);
static_assert(sizeof(wani_terminal_event) == 20 && offsetof(wani_terminal_event, payload) == 4);
static_assert(sizeof(wani_terminal_extent) == 4 && sizeof(wani_terminal_cursor) == 8);
static_assert(sizeof(wani_terminal_screen) == 24 && sizeof(wani_terminal_screen_ex) == 92 &&
    offsetof(wani_terminal_screen_ex, colors) == 28);
static_assert(sizeof(wani_file_info) == 56);
static_assert(sizeof(wani_file_standard) == 24 && offsetof(wani_file_standard, delete_pending) == 20);
static_assert(sizeof(wani_file_stat) == 104 && offsetof(wani_file_stat, volume_serial) == 80);
static_assert(sizeof(wani_file_stat_lx) == 96 && offsetof(wani_file_stat_lx, flags) == 68);
static_assert(sizeof(wani_file_identity) == 24 && offsetof(wani_file_identity, file) == 8);
static_assert(sizeof(wani_volume_info) == 528 && offsetof(wani_volume_info, label) == 16);
static_assert(sizeof(wani_filesystem_info) == 524 && offsetof(wani_filesystem_info, name) == 12);
static_assert(sizeof(wani_volume_space) == 24 && offsetof(wani_volume_space, sectors_per_unit) == 16);
static_assert(sizeof(wani_volume_full_space) == 32 && offsetof(wani_volume_full_space, sectors_per_unit) == 24);
static_assert(sizeof(wani_volume_usage) == 96 && offsetof(wani_volume_usage, sectors_per_unit) == 88);
static_assert(sizeof(wani_volume_device) == 8);
static_assert(sizeof(wani_volume_sectors) == 28 && offsetof(wani_volume_sectors, flags) == 16);
static_assert(sizeof(wani_file_storage) == 24 && offsetof(wani_file_storage, compression_format) == 16);
static_assert(sizeof(wani_file_summary) == 80 && offsetof(wani_file_summary, serial) == 72);
static_assert(sizeof(wani_file_links) == 12 && offsetof(wani_file_links, delete_pending) == 8);
static_assert(sizeof(wani_file_remote_protocol) == 28 && offsetof(wani_file_remote_protocol, version) == 8);
static_assert(sizeof(wani_volume_attributes) == 1056 && offsetof(wani_volume_attributes, filesystem_status) == 1052);
static_assert(sizeof(wani_file_basic_update) == 40 && offsetof(wani_file_basic_update, change) == 24 &&
    offsetof(wani_file_basic_update, attributes) == 32);

// Fixed-width, little-endian records. Requests carry only guest object IDs.
// A file_section response transfers a handle already installed in the worker.
struct FileSectionGrant {
    std::uint64_t bytes;
    std::uint64_t worker_handle;
};
static_assert(sizeof(FileSectionGrant) == 16 && offsetof(FileSectionGrant, worker_handle) == 8);

struct FileCopyRange {
    std::uint64_t destination_offset;
    std::uint32_t length;
    std::uint32_t reserved;
};
static_assert(sizeof(FileCopyRange) == 16);

inline bool valid_file_copy_range(std::uint64_t source_offset, const FileCopyRange& range)
{
    constexpr auto maximum = static_cast<std::uint64_t>(INT64_MAX);
    return !range.reserved && source_offset <= maximum - range.length &&
        range.destination_offset <= maximum - range.length;
}

struct Request {
    std::uint32_t magic;
    std::uint32_t version;
    Operation operation;
    std::uint32_t sequence;
    std::uint32_t handle;
    std::uint32_t flags;
    std::uint64_t offset;
    std::uint32_t length;
    std::uint32_t reserved;
};
struct Response {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t sequence;
    std::uint32_t status;
    std::uint32_t value;
    std::uint32_t payload_bytes;
};
struct Startup {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t artifact_bytes;
    std::uint32_t memory_bytes;
    std::uint64_t gas;
    std::uint32_t argument_count;
    std::uint32_t argument_bytes;
    std::uint32_t environment_bytes;
    std::uint32_t address_bits;
};
inline bool request_has_payload(Operation operation)
{
    return operation == Operation::open || operation == Operation::path_info || operation == Operation::directory_query ||
        operation == Operation::write || operation == Operation::stream_write ||
        operation == Operation::file_set_basic || operation == Operation::file_lock ||
        operation == Operation::file_zero_range || operation == Operation::file_allocated_ranges ||
        operation == Operation::file_copy_range ||
        operation == Operation::file_rename || operation == Operation::clock_calendar ||
        operation == Operation::clock_zone_lookup || operation == Operation::text_code_page || operation == Operation::finish;
}
inline std::uint32_t zone_lookup_input_bytes(std::uint32_t kind)
{
    return kind == WANI_ZONE_NAMED_YEAR_RULES || kind == WANI_ZONE_EFFECTIVE_YEARS
        ? offsetof(wani_time_zone, reserved) : 0;
}
inline std::uint32_t zone_lookup_result_bytes(std::uint32_t kind)
{
    switch (kind) {
    case WANI_ZONE_ENUMERATE: return sizeof(wani_time_zone);
    case WANI_ZONE_CURRENT_YEAR_RULES:
    case WANI_ZONE_NAMED_YEAR_RULES: return offsetof(wani_time_zone, key_name);
    case WANI_ZONE_EFFECTIVE_YEARS: return sizeof(wani_zone_years);
    default: return 0;
    }
}
inline bool valid_zone_lookup(std::uint32_t kind, std::uint32_t index_or_year)
{
    switch (kind) {
    case WANI_ZONE_ENUMERATE: return true;
    case WANI_ZONE_CURRENT_YEAR_RULES:
    case WANI_ZONE_NAMED_YEAR_RULES: return index_or_year <= UINT16_MAX;
    case WANI_ZONE_EFFECTIVE_YEARS: return index_or_year == 0;
    default: return false;
    }
}
inline std::uint32_t calendar_zone_bytes(std::uint32_t mode)
{
    if (!(mode & WANI_CALENDAR_EXPLICIT_ZONE)) return 0;
    return mode & WANI_CALENDAR_DYNAMIC ? offsetof(wani_time_zone, reserved) : offsetof(wani_time_zone, key_name);
}
inline bool valid_calendar_mode(std::uint32_t mode)
{
    return !(mode & ~(WANI_CALENDAR_TO_UTC | WANI_CALENDAR_DYNAMIC | WANI_CALENDAR_EXPLICIT_ZONE));
}
static_assert(sizeof(Request) == 40 && offsetof(Request, offset) == 24);
static_assert(sizeof(Response) == 24 && sizeof(Startup) == 40);
static_assert(std::is_trivially_copyable_v<Request>);

inline bool valid_range(std::uint64_t size, std::uint32_t offset, std::uint32_t length)
{
    return offset <= size && length <= size - offset;
}
inline bool valid_open_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const auto flags = open_mode & WANI_OPEN_FLAGS;
    const auto disposition = flags & WANI_OUTPUT_DISPOSITION_MASK;
    switch (mode) {
    case WANI_OPEN_READ:
    case WANI_OPEN_METADATA:
    case WANI_OPEN_DIRECTORY_METADATA: {
        const auto sharing = flags & WANI_OPEN_SHARE_FLAGS;
        if (mode == WANI_OPEN_DIRECTORY_METADATA && (flags & WANI_OPEN_IO_FLAGS)) return false;
        return !(flags & WANI_CREATE_FLAGS) &&
            (!disposition || (mode == WANI_OPEN_READ && disposition == WANI_OPEN_OR_CREATE_OUTPUT)) &&
            (!sharing || (sharing & WANI_OPEN_SHARING));
    }
    case WANI_CREATE_NEW:
    case WANI_CREATE_READ_WRITE:
        return !(flags & WANI_OPEN_SHARE_FLAGS) && disposition <= WANI_TRUNCATE_OUTPUT &&
            (disposition < WANI_OVERWRITE_OUTPUT || !(flags & WANI_CREATE_APPEND_ONLY));
    case WANI_OPEN_DELETE_FILE:
        return !(flags & ~WANI_CREATE_DELETE_ON_CLOSE);
    case WANI_OPEN_DELETE_DIRECTORY:
    case WANI_OPEN_DELETE_PATH:
    case WANI_OPEN_DIRECTORY:
    case WANI_CREATE_DIRECTORY:
        return !flags;
    }
    return false;
}
inline bool valid_open(std::uint32_t open_mode, std::uint32_t length)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    return length <= WANI_MAX_PATH_BYTES && valid_open_mode(open_mode) &&
        (length || mode == WANI_OPEN_DIRECTORY || mode == WANI_OPEN_DIRECTORY_METADATA);
}
inline bool valid_reopen_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    return (mode == WANI_OPEN_READ || mode == WANI_OPEN_METADATA) &&
        !(open_mode & WANI_OUTPUT_DISPOSITION_MASK) && valid_open_mode(open_mode);
}
inline bool valid_lock_mode(std::uint32_t mode)
{
    return mode >= WANI_LOCK_SHARED && mode <= WANI_UNLOCK;
}
inline bool valid_lock_range(std::uint64_t offset, std::uint64_t length)
{
    return length && offset <= INT64_MAX && length <= INT64_MAX - offset;
}
inline bool valid_zero_range(std::uint64_t begin, std::uint64_t end)
{
    return begin <= end && end <= INT64_MAX;
}
inline bool valid_allocation_query(std::uint64_t offset, std::uint64_t length, std::uint32_t capacity)
{
    return offset <= INT64_MAX && length <= INT64_MAX - offset && capacity <= WANI_MAX_TRANSFER_BYTES;
}
inline std::uint32_t metadata_size(Operation operation, std::uint32_t kind)
{
    if (operation == Operation::path_info) {
        switch (kind) {
        case WANI_PATH_BASIC: return sizeof(wani_file_info);
        case WANI_FILE_COMPRESSION: return sizeof(wani_file_storage);
        case WANI_FILE_STAT: return sizeof(wani_file_stat);
        case WANI_FILE_STAT_LX: return sizeof(wani_file_stat_lx);
        case WANI_FILE_CASE_SENSITIVITY: return sizeof(std::uint32_t);
        }
    } else if (operation == Operation::file_query) {
        switch (kind) {
        case WANI_FILE_BASIC: return sizeof(wani_file_info);
        case WANI_FILE_IDENTITY: return sizeof(wani_file_identity);
        case WANI_FILE_INDEX: return sizeof(std::uint64_t);
        case WANI_FILE_ALIGNMENT:
        case WANI_FILE_COMPRESSION: return sizeof(wani_file_storage);
        case WANI_FILE_SUMMARY:
        case WANI_FILE_SUMMARY_WITH_VOLUME: return sizeof(wani_file_summary);
        case WANI_FILE_STAT: return sizeof(wani_file_stat);
        case WANI_FILE_STAT_LX: return sizeof(wani_file_stat_lx);
        case WANI_FILE_CASE_SENSITIVITY: return sizeof(std::uint32_t);
        case WANI_FILE_REMOTE: return sizeof(std::uint8_t);
        case WANI_FILE_LINKS: return sizeof(wani_file_links);
        case WANI_FILE_EA_SIZE: return sizeof(std::uint32_t);
        case WANI_FILE_REMOTE_PROTOCOL: return sizeof(wani_file_remote_protocol);
        case WANI_FILE_STANDARD: return sizeof(wani_file_standard);
        case WANI_FILE_POSITION: return sizeof(std::uint64_t);
        }
    } else if (operation == Operation::volume_query) {
        switch (kind) {
        case WANI_VOLUME_INFO: return sizeof(wani_volume_info);
        case WANI_VOLUME_FILESYSTEM: return sizeof(wani_filesystem_info);
        case WANI_VOLUME_SPACE: return sizeof(wani_volume_space);
        case WANI_VOLUME_FULL_SPACE: return sizeof(wani_volume_full_space);
        case WANI_VOLUME_USAGE: return sizeof(wani_volume_usage);
        case WANI_VOLUME_DEVICE: return sizeof(wani_volume_device);
        case WANI_VOLUME_SECTORS: return sizeof(wani_volume_sectors);
        case WANI_VOLUME_ATTRIBUTES: return sizeof(wani_volume_attributes);
        }
    }
    return 0;
}
inline bool valid_stream_transfer(std::uint32_t encoding, std::uint32_t length)
{
    return length <= WANI_MAX_TRANSFER_BYTES &&
        (encoding == 0 || encoding == WANI_TERMINAL_ANSI ||
         (encoding == WANI_TERMINAL_UTF16 && !(length & 1)));
}

inline std::uint32_t stream_read_unit(std::uint32_t mode)
{
    switch (mode) {
    case 0:
    case WANI_TERMINAL_ANSI: return 1;
    case WANI_TERMINAL_UTF16: return sizeof(std::uint16_t);
    case WANI_TERMINAL_EVENT | WANI_TERMINAL_ANSI:
    case WANI_TERMINAL_EVENT | WANI_TERMINAL_UTF16:
    case WANI_TERMINAL_EVENT | WANI_TERMINAL_ANSI | WANI_TERMINAL_PEEK:
    case WANI_TERMINAL_EVENT | WANI_TERMINAL_UTF16 | WANI_TERMINAL_PEEK:
        return sizeof(wani_terminal_event);
    default: return 0;
    }
}

inline std::uint32_t terminal_query_size(std::uint32_t stream, std::uint32_t kind)
{
    if (stream > 2) return 0;
    switch (kind) {
    case WANI_TERMINAL_MODE:
    case WANI_TERMINAL_CODE_PAGE: return sizeof(std::uint32_t);
    case WANI_TERMINAL_EVENT_COUNT: return stream == 0 ? sizeof(std::uint32_t) : 0;
    case WANI_TERMINAL_SCREEN: return stream ? sizeof(wani_terminal_screen) : 0;
    case WANI_TERMINAL_SCREEN_EX: return stream ? sizeof(wani_terminal_screen_ex) : 0;
    case WANI_TERMINAL_CURSOR: return stream ? sizeof(wani_terminal_cursor) : 0;
    case WANI_TERMINAL_LARGEST_WINDOW: return stream ? sizeof(wani_terminal_extent) : 0;
    default: return 0;
    }
}

inline bool valid_request(const Request& request, std::uint32_t expected_sequence)
{
    if (request.magic != protocol_magic || request.version != transport_version ||
        request.sequence != expected_sequence || request.reserved != 0) return false;
    switch (request.operation) {
    case Operation::open:
        return request.offset == 0 && valid_open(request.flags, request.length);
    case Operation::file_reopen:
        return request.offset == 0 && request.length == 0 && valid_reopen_mode(request.flags);
    case Operation::file_section:
        return request.flags == 0 && request.length == 0 && request.offset <= WANI_MAX_MEMORY_BYTES;
    case Operation::file_copy_range:
        return request.offset <= INT64_MAX && request.length == sizeof(FileCopyRange);
    case Operation::path_info:
        return request.offset <= 1 && request.length <= WANI_MAX_PATH_BYTES &&
            metadata_size(request.operation, request.flags) != 0;
    case Operation::file_name:
        return request.flags == 0 && request.offset == 0 && request.length <= WANI_MAX_FILE_NAME_BYTES &&
            !(request.length & 1);
    case Operation::directory_query:
        return request.offset <= WANI_MAX_TRANSFER_BYTES && request.length <= 510 &&
            !(request.length & 1) && !(request.flags & ~(0xff00u | WANI_DIRECTORY_FLAGS)) &&
            ((request.flags & WANI_DIRECTORY_MASK) || !request.length);
    case Operation::read:
    case Operation::write:
        return request.flags == 0 && request.length <= WANI_MAX_TRANSFER_BYTES &&
            request.offset <= INT64_MAX && request.length <= INT64_MAX - request.offset;
    case Operation::close:
    case Operation::file_duplicate:
        return request.flags == 0 && request.offset == 0 && request.length == 0;
    case Operation::file_make_sparse:
        return request.flags <= 1 && request.offset == 0 && request.length == 0;
    case Operation::flush:
        return request.flags <= WANI_FLUSH_DATA_TO_STORAGE && request.offset == 0 && request.length == 0;
    case Operation::resize:
    case Operation::file_allocate:
        return request.flags == 0 && request.offset <= INT64_MAX && request.length == 0;
    case Operation::file_lock:
        return valid_lock_mode(request.flags) && request.offset <= INT64_MAX &&
            request.length == sizeof(std::uint64_t);
    case Operation::file_zero_range:
        return request.flags == 0 && request.offset <= INT64_MAX && request.length == sizeof(std::uint64_t);
    case Operation::file_allocated_ranges:
        return request.flags <= WANI_MAX_TRANSFER_BYTES && request.offset <= INT64_MAX &&
            request.length == sizeof(std::uint64_t);
    case Operation::file_query:
    case Operation::volume_query:
        return request.offset == 0 && request.length == 0 && metadata_size(request.operation, request.flags) != 0;
    case Operation::file_set_basic:
        return request.flags == 0 && request.offset == 0 && request.length == sizeof(wani_file_basic_update);
    case Operation::file_delete_pending:
        return request.flags <= WANI_DELETE_ON_OPEN_RELEASE && request.offset == 0 && request.length == 0;
    case Operation::file_rename:
        return request.flags <= 1 && request.offset == 0 && request.length && request.length <= WANI_MAX_PATH_BYTES;
    case Operation::stream_write:
        return (request.handle == 1 || request.handle == 2) && request.offset == 0 &&
            valid_stream_transfer(request.flags, request.length);
    case Operation::stream_read: {
        const auto unit = stream_read_unit(request.flags);
        return request.handle == 0 && request.offset == 0 && request.length <= WANI_MAX_TRANSFER_BYTES &&
            unit && request.length % unit == 0;
    }
    case Operation::random_bytes:
        return request.handle == 0 && request.flags == 0 && request.offset == 0 &&
            request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::stream_kind:
        return request.handle <= 2 && request.flags == 0 && request.offset == 0 && request.length == 0;
    case Operation::terminal_query:
        return request.offset == 0 && request.length == 0 && terminal_query_size(request.handle, request.flags) != 0;
    case Operation::clock_zone:
        return request.handle == 0 && request.offset == 0 && request.length == 0 &&
            (request.flags == WANI_CLOCK_ZONE_DISPLAY ||
             request.flags == (WANI_CLOCK_ZONE_DISPLAY | WANI_CLOCK_ZONE_DYNAMIC));
    case Operation::clock_calendar:
        return request.handle == 0 && request.offset == 0 && valid_calendar_mode(request.flags) &&
            request.length == sizeof(wani_calendar_time) + calendar_zone_bytes(request.flags);
    case Operation::clock_zone_lookup:
        return request.offset == 0 && valid_zone_lookup(request.flags, request.handle) &&
            request.length == zone_lookup_input_bytes(request.flags);
    case Operation::text_code_page:
        return request.handle == 0 && request.flags >= WANI_ANSI_TO_UTF16 && request.flags <= WANI_UTF16_TO_OEM &&
            request.offset <= UINT16_MAX && request.length <= UINT16_MAX &&
            !((request.flags <= WANI_OEM_TO_UTF16 ? request.offset : request.length) & 1);
    case Operation::finish:
        return request.flags == 0 && request.offset <= UINT32_MAX && request.length <= 1024;
    }
    return false;
}
}
