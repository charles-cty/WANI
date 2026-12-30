// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstddef>
#include <type_traits>
#include "common/guest_abi.h"
#include "common/text_service.h"
#include "common/registry_service.h"
#include "common/file_modes.h"
#include "common/native_bridge.h"

namespace wani {
constexpr std::uint32_t protocol_magic = 0x494e4157;
constexpr std::uint32_t transport_version = 32;
constexpr std::uint32_t max_module_bytes = 256 * 1024 * 1024;
constexpr std::uint32_t max_artifact_bytes = 64 * 1024 * 1024;
enum class Operation : std::uint32_t {
    open = 1, read, write, close, finish, terminal_write, resize, flush, directory_query, terminal_read,
    path_info, io_duplicate, file_set_basic, file_delete_pending, file_rename, file_name, file_reopen,
    io_query, file_lock, file_allocate, file_set_sparse, file_zero_range, file_allocated_ranges,
    clock_zone, clock_calendar, clock_zone_lookup, random_bytes, terminal_query, text_code_page, file_section, file_copy_range,
    translation_compile, translation_read, text_service, terminal_set_attributes,
    process_spawn, process_query, process_resume, process_terminate, process_close, io_seek, object_service, process_fuel, pipe_service,
    terminal_set_mode, registry_service, async_read, async_write, async_collect, async_cancel,
    console_title_read, console_title_set, machine_query
};
static_assert(sizeof(wani_calendar_time) == 16);
static_assert(sizeof(wani_process_start) == 28 && sizeof(wani_process_created) == 12 && sizeof(wani_process_state) == 20);
static_assert(sizeof(wani_inherited_record) == 36 && sizeof(wani_inherited_handles) == 24);
static_assert(sizeof(wani_registry_request) == 24 && sizeof(wani_registry_result) == 8);
static_assert(sizeof(wani_object_request) == 20 && sizeof(wani_object_state) == 16);
static_assert(sizeof(wani_text_request) == 32 && sizeof(wani_text_result) == 16 && sizeof(wani_locale_entry) == 8);
static_assert(sizeof(wani_zone_years) == 8);
static_assert(sizeof(wani_time_zone) == 436 && offsetof(wani_time_zone, key_name) == 172 &&
    offsetof(wani_time_zone, dynamic_daylight_disabled) == 428 && offsetof(wani_time_zone, active_rule) == 432);
static_assert(sizeof(wani_file_range) == 16 && offsetof(wani_file_range, length) == 8);
static_assert(sizeof(wani_terminal_extent) == 4);
static_assert(sizeof(wani_console_title_result) == 8);
static_assert(sizeof(wani_terminal_screen) == 24);
static_assert(sizeof(wani_file_info) == 56);
static_assert(sizeof(wani_directory_entry) == 112 && offsetof(wani_directory_entry, short_name) == 84);
static_assert(sizeof(wani_file_standard) == 24 && offsetof(wani_file_standard, delete_pending) == 20);
static_assert(sizeof(wani_file_stat) == 88 && offsetof(wani_file_stat, identity) == 56 &&
    offsetof(wani_file_stat, index) == 80);
static_assert(sizeof(wani_file_identity) == 24 && offsetof(wani_file_identity, file) == 8);
static_assert(sizeof(wani_filesystem_info) == 528 && offsetof(wani_filesystem_info, name) == 16);
static_assert(sizeof(wani_volume_space) == 40 && offsetof(wani_volume_space, sectors_per_unit) == 32);
static_assert(sizeof(wani_volume_sectors) == 28 && offsetof(wani_volume_sectors, flags) == 16);
static_assert(sizeof(wani_volume_device) == 12 && offsetof(wani_volume_device, characteristics) == 4 &&
    offsetof(wani_volume_device, drive_type) == 8);
static_assert(sizeof(wani_file_storage) == 24 && offsetof(wani_file_storage, compression_format) == 16);
static_assert(sizeof(wani_file_summary) == 80 && offsetof(wani_file_summary, serial) == 72);
static_assert(sizeof(wani_file_links) == 12 && offsetof(wani_file_links, delete_pending) == 8);
static_assert(sizeof(wani_volume_attributes) == 536 && offsetof(wani_volume_attributes, filesystem) == 8);
static_assert(sizeof(wani_file_basic_update) == 40 && offsetof(wani_file_basic_update, change) == 24 &&
    offsetof(wani_file_basic_update, attributes) == 32);

// Fixed-width, little-endian records. Requests carry only guest object IDs.
// A file_section response transfers a handle already installed in the worker.
constexpr std::uint32_t file_section_write = 1;
// Only the worker acknowledges initial ownership before name publication.
constexpr std::uint32_t publish_mutant = 13;
struct WaitGrant {
    wani_object_state state;
    std::uint64_t handle;
    std::uint32_t kind, reserved;
};
struct ChildGrant {
    wani_process_created created;
    std::uint32_t reserved;
    std::uint64_t handle;
};
static_assert(sizeof(WaitGrant) == 32 && sizeof(ChildGrant) == 24 && sizeof(wani_wait_target) == 8);
constexpr bool grants_wait_handle(std::uint32_t op)
{
    return op == WANI_EVENT_CREATE || op == WANI_EVENT_OPEN || op == WANI_SEMAPHORE_CREATE ||
        op == WANI_SEMAPHORE_OPEN || op == WANI_MUTANT_CREATE || op == WANI_MUTANT_OPEN ||
        op == WANI_TIMER_CREATE || op == WANI_OBJECT_IMPORT;
}
struct NamedSectionGrant {
    std::uint64_t worker_handle;
    std::uint32_t bytes, object, existed, access;
};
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
    std::uint64_t sdk_abi = 0;
    std::uint32_t namespace_bytes = 0;
    std::uint32_t inherited_bytes = 0;
    wani_standard_handles standard{};
    std::uint32_t process_id = 0;
    std::uint64_t console_events[2]{};
    std::uint64_t async_event = 0;
    std::uint32_t console_access = 0;
    wani_machine machine{};
    std::uint64_t ntapi_trace_handle = 0;
};
inline bool request_has_payload(Operation operation)
{
    return operation == Operation::console_title_set || operation == Operation::async_write || operation == Operation::translation_compile || operation == Operation::open || operation == Operation::path_info || operation == Operation::directory_query ||
        operation == Operation::write || operation == Operation::terminal_write ||
        operation == Operation::file_set_basic || operation == Operation::file_lock ||
        operation == Operation::file_zero_range || operation == Operation::file_allocated_ranges ||
        operation == Operation::file_copy_range ||
        operation == Operation::file_rename || operation == Operation::clock_calendar ||
        operation == Operation::clock_zone_lookup || operation == Operation::text_code_page ||
        operation == Operation::text_service || operation == Operation::process_spawn || operation == Operation::object_service ||
        operation == Operation::pipe_service || operation == Operation::registry_service || operation == Operation::finish;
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
static_assert(sizeof(Response) == 24 && offsetof(Startup, machine) == 104 && offsetof(Startup, sdk_abi) == 40);
static_assert(sizeof(Startup) < 8192 && sizeof(wani_machine) % 4 == 0);
static_assert(std::is_trivially_copyable_v<Request>);

inline bool valid_range(std::uint64_t size, std::uint32_t offset, std::uint32_t length)
{
    return offset <= size && length <= size - offset;
}
inline bool valid_open_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const auto flags = open_mode & WANI_OPEN_FLAGS;
    const auto disposition = flags & WANI_DISPOSITION_MASK;
    if ((flags & WANI_OPEN_ASYNC) && mode != WANI_OPEN_READ && mode != WANI_CREATE_NEW &&
        mode != WANI_CREATE_READ_WRITE) return false;
    switch (mode) {
    case WANI_OPEN_READ:
    case WANI_OPEN_METADATA:
    case WANI_OPEN_WRITE_METADATA:
    case WANI_OPEN_DIRECTORY_WRITE_METADATA:
    case WANI_OPEN_DIRECTORY_METADATA: {
        const auto sharing = flags & WANI_OPEN_SHARE_FLAGS;
        if ((mode == WANI_OPEN_DIRECTORY_METADATA || mode == WANI_OPEN_DIRECTORY_WRITE_METADATA) &&
            (flags & WANI_OPEN_IO_FLAGS)) return false;
        return !(flags & WANI_CREATE_FLAGS) &&
            (!disposition || (mode == WANI_OPEN_READ && disposition == WANI_OPEN_OR_CREATE)) &&
            (!sharing || (sharing & WANI_OPEN_SHARING));
    }
    case WANI_CREATE_NEW:
    case WANI_CREATE_READ_WRITE: {
        const auto sharing = flags & WANI_OPEN_SHARE_FLAGS;
        return (!sharing || ((sharing & WANI_OPEN_SHARING) && !(flags & WANI_CREATE_NO_SHARING))) &&
            disposition <= WANI_TRUNCATE_EXISTING &&
            (disposition < WANI_OVERWRITE_EXISTING || !(flags & WANI_CREATE_APPEND_ONLY));
    }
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
        (length || mode == WANI_OPEN_DIRECTORY || mode == WANI_OPEN_DIRECTORY_METADATA ||
            mode == WANI_OPEN_DIRECTORY_WRITE_METADATA);
}
inline bool valid_reopen_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    return (mode == WANI_OPEN_READ || mode == WANI_OPEN_METADATA) &&
        !(open_mode & WANI_DISPOSITION_MASK) && valid_open_mode(open_mode);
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
inline std::uint32_t metadata_size(Operation operation, std::uint32_t kind, std::uint32_t domain = WANI_QUERY_FILE)
{
    if (operation == Operation::path_info) {
        if (kind != WANI_FILE_BASIC && kind != WANI_FILE_COMPRESSION &&
            kind != WANI_FILE_STAT && kind != WANI_FILE_CASE_SENSITIVITY) return 0;
    }
    if (operation == Operation::path_info || (operation == Operation::io_query && domain == WANI_QUERY_FILE)) {
        switch (kind) {
        case WANI_FILE_BASIC: return sizeof(wani_file_info);
        case WANI_FILE_IDENTITY: return sizeof(wani_file_identity);
        case WANI_FILE_INDEX: return sizeof(std::uint64_t);
        case WANI_FILE_ALIGNMENT:
        case WANI_FILE_COMPRESSION: return sizeof(wani_file_storage);
        case WANI_FILE_SUMMARY:
        case WANI_FILE_SUMMARY_WITH_VOLUME: return sizeof(wani_file_summary);
        case WANI_FILE_STAT: return sizeof(wani_file_stat);
        case WANI_FILE_CASE_SENSITIVITY: return sizeof(std::uint32_t);
        case WANI_FILE_LINKS: return sizeof(wani_file_links);
        case WANI_FILE_STANDARD: return sizeof(wani_file_standard);
        case WANI_FILE_POSITION: return sizeof(std::uint64_t);
        }
    } else if (operation == Operation::io_query && domain == WANI_QUERY_VOLUME) {
        switch (kind) {
        case WANI_VOLUME_WRITABLE:
        case WANI_VOLUME_SERIAL: return sizeof(std::uint32_t);
        case WANI_VOLUME_FILESYSTEM: return sizeof(wani_filesystem_info);
        case WANI_VOLUME_SPACE: return sizeof(wani_volume_space);
        case WANI_VOLUME_SECTORS: return sizeof(wani_volume_sectors);
        case WANI_VOLUME_DEVICE: return sizeof(wani_volume_device);
        case WANI_VOLUME_ATTRIBUTES: return sizeof(wani_volume_attributes);
        }
    }
    if (operation == Operation::io_query && domain == WANI_QUERY_OBJECT && kind == WANI_OBJECT_KIND) return 4;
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
    case WANI_STREAM_BYTES:
    case WANI_TERMINAL_ANSI: return 1;
    case WANI_TERMINAL_UTF16: return sizeof(std::uint16_t);
    case WANI_TERMINAL_RECORDS_ANSI:
    case WANI_TERMINAL_RECORDS_UTF16: return WANI_TERMINAL_RECORD_BYTES;
    default: return 0;
    }
}

inline std::uint32_t terminal_query_size(std::uint32_t stream, std::uint32_t kind)
{
    (void)stream;
    switch (kind) {
    case WANI_TERMINAL_MODE:
    case WANI_TERMINAL_CODE_PAGE: return sizeof(std::uint32_t);
    case WANI_TERMINAL_SCREEN: return sizeof(wani_terminal_screen);
    default: return 0;
    }
}

inline bool valid_directory_query(std::uint32_t flags, std::uint32_t mask_bytes, std::uint64_t capacity)
{
    if ((flags & WANI_DIRECTORY_PEEK_NEXT) && (flags != WANI_DIRECTORY_PEEK_NEXT || mask_bytes)) return false;
    return capacity >= WANI_DIRECTORY_MIN_BATCH_BYTES && capacity <= WANI_MAX_TRANSFER_BYTES &&
        mask_bytes <= WANI_DIRECTORY_MAX_NAME_BYTES && !(mask_bytes & 1) &&
        !(flags & ~WANI_DIRECTORY_FLAGS);
}

inline bool valid_request(const Request& request, std::uint32_t expected_sequence)
{
    if (request.magic != protocol_magic || request.version != transport_version ||
        request.sequence != expected_sequence || request.reserved != 0) return false;
    switch (request.operation) {
    case Operation::async_read:
    case Operation::async_write:
        return request.length && request.length <= WANI_MAX_TRANSFER_BYTES &&
            request.offset <= static_cast<std::uint64_t>(INT64_MAX) - request.length && (!request.flags ||
                (request.operation == Operation::async_write && request.flags == 1 && !request.offset));
    case Operation::async_collect:
    case Operation::async_cancel:
        return !request.offset && !request.flags && request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::process_fuel:
        return request.handle == 0 && request.flags == 0 && request.length == 0;
    case Operation::registry_service:
        return !request.handle && !request.flags && request.length >= sizeof(wani_registry_request) &&
            request.length <= WANI_MAX_TRANSFER_BYTES && request.offset <= WANI_MAX_TRANSFER_BYTES - sizeof(wani_registry_result);
    case Operation::pipe_service:
        return request.handle == 0 && request.flags == 0 && request.length >= sizeof(wani_pipe_request) &&
            request.length <= WANI_MAX_TRANSFER_BYTES && request.offset <= WANI_MAX_TRANSFER_BYTES - sizeof(wani_pipe_result);
    case Operation::process_spawn:
        return request.handle == 0 && request.flags == 0 &&
            request.length >= sizeof(wani_process_start) && request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::process_terminate:
        return request.offset == 0 && request.length == 0;
    case Operation::process_query:
    case Operation::process_resume:
    case Operation::process_close:
        return request.offset == 0 && request.length == 0 && request.flags == 0;
    case Operation::translation_compile:
        return request.handle == 0 && request.offset == 0 && request.length > 0 && request.length <= 32768 &&
            (request.flags == 32 || request.flags == 64);
    case Operation::translation_read:
        return request.handle == 0 && request.flags == 0 && request.length > 0 && request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::open:
        return request.offset == 0 && valid_open(request.flags, request.length);
    case Operation::file_reopen:
        return request.offset == 0 && request.length == 0 && valid_reopen_mode(request.flags);
    case Operation::file_section:
        return !(request.flags & ~file_section_write) && request.length == 0 && request.offset <= WANI_MAX_MEMORY_BYTES;
    case Operation::file_copy_range:
        return request.offset <= INT64_MAX && request.length == sizeof(FileCopyRange);
    case Operation::path_info:
        return request.offset == 0 && request.length <= WANI_MAX_PATH_BYTES &&
            metadata_size(request.operation, request.flags) != 0;
    case Operation::file_name:
        return request.flags == 0 && request.offset == 0 && request.length <= WANI_MAX_FILE_NAME_BYTES &&
            !(request.length & 1);
    case Operation::directory_query:
        return valid_directory_query(request.flags, request.length, request.offset);
    case Operation::read:
    case Operation::write:
        return request.flags <= WANI_IO_AT_UPDATE &&
            !(request.operation == Operation::read && request.flags == WANI_IO_APPEND) &&
            request.length <= WANI_MAX_TRANSFER_BYTES && request.offset <= INT64_MAX &&
            request.length <= INT64_MAX - request.offset &&
            ((request.flags != WANI_IO_SEQUENTIAL && request.flags != WANI_IO_APPEND) || !request.offset);
    case Operation::close:
    case Operation::io_duplicate:
        return request.flags == 0 && request.offset == 0 && request.length == 0;
    case Operation::file_set_sparse:
        return request.flags <= 1 && request.offset == 0 && request.length == 0;
    case Operation::flush:
        return request.flags <= WANI_FLUSH_DATA_TO_STORAGE && request.offset == 0 && request.length == 0;
    case Operation::resize:
    case Operation::file_allocate:
    case Operation::io_seek:
        return request.flags == 0 && request.offset <= INT64_MAX && request.length == 0;
    case Operation::object_service:
        return !request.handle && !request.flags && !request.offset &&
            request.length >= sizeof(wani_object_request) && request.length <= sizeof(wani_object_request) + WANI_MAX_PATH_BYTES;
    case Operation::file_lock:
        return valid_lock_mode(request.flags) && request.offset <= INT64_MAX &&
            request.length == sizeof(std::uint64_t);
    case Operation::file_zero_range:
        return request.flags == 0 && request.offset <= INT64_MAX && request.length == sizeof(std::uint64_t);
    case Operation::file_allocated_ranges:
        return request.flags <= WANI_MAX_TRANSFER_BYTES && request.offset <= INT64_MAX &&
            request.length == sizeof(std::uint64_t);
    case Operation::io_query:
        return request.offset <= WANI_QUERY_OBJECT && request.length == 0 &&
            metadata_size(request.operation, request.flags, static_cast<std::uint32_t>(request.offset)) != 0;
    case Operation::file_set_basic:
        return request.flags == 0 && request.offset == 0 && request.length == sizeof(wani_file_basic_update);
    case Operation::file_delete_pending:
        return request.flags <= WANI_DELETE_ON_OPEN_RELEASE && request.offset == 0 && request.length == 0;
    case Operation::file_rename:
        return request.flags <= 1 && request.offset == 0 && request.length && request.length <= WANI_MAX_PATH_BYTES;
    case Operation::terminal_write:
        return request.flags && request.offset == 0 &&
            valid_stream_transfer(request.flags, request.length);
    case Operation::terminal_read: {
        const auto unit = stream_read_unit(request.flags);
        return request.flags && request.offset == 0 && request.length <= WANI_MAX_TRANSFER_BYTES &&
            unit && request.length % unit == 0;
    }
    case Operation::random_bytes:
        return request.handle == 0 && request.flags == 0 && request.offset == 0 &&
            request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::machine_query:
        return (request.handle == WANI_SYSINFO_NETWORK_INTERFACES || request.handle == WANI_SYSINFO_SECURITY_HEALTH) &&
            !request.offset && request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::console_title_read:
    case Operation::console_title_set:
        return request.handle == 0 && request.offset == 0 &&
            !(request.flags & ~(WANI_CONSOLE_TITLE_ANSI | 1u)) &&
            (request.operation != Operation::console_title_set || !(request.flags & 1u)) &&
            request.length <= WANI_CONSOLE_TITLE_MAX_BYTES &&
            ((request.flags & WANI_CONSOLE_TITLE_ANSI) || !(request.length & 1));
    case Operation::terminal_query:
        return request.offset == 0 && request.length == 0 && terminal_query_size(request.handle, request.flags) != 0;
    case Operation::terminal_set_attributes:
        return request.offset == 0 && request.length == 0 && request.flags <= UINT16_MAX;
    case Operation::terminal_set_mode:
        return request.offset == 0 && request.length == 0;
    case Operation::clock_zone:
        return request.handle == 0 && request.offset == 0 && request.length == 0 &&
            !(request.flags & ~(WANI_CLOCK_ZONE_DISPLAY | WANI_CLOCK_ZONE_DYNAMIC));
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
    case Operation::text_service:
        return request.handle == 0 && request.flags == 0 && request.length >= sizeof(wani_text_request) &&
            request.length <= WANI_MAX_TRANSFER_BYTES && request.offset <= WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result);
    case Operation::finish:
        return request.flags == 0 && request.offset <= UINT32_MAX && request.length <= 1024;
    }
    return false;
}
}
