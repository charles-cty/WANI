// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstddef>
#include <type_traits>
#include "common/guest_abi.h"

namespace wani {
constexpr std::uint32_t protocol_magic = 0x494e4157;
constexpr std::uint32_t transport_version = 2;
constexpr std::uint32_t max_module_bytes = 16 * 1024 * 1024;
enum class Operation : std::uint32_t {
    open = 1, read, write, close, finish, stream_write, file_info, resize, flush, directory_query, file_identity,
    file_storage, file_set_times, stream_read, stream_kind, file_index, volume_info, path_info, filesystem_info,
    volume_space, file_duplicate, file_set_basic, volume_usage, file_delete_pending, file_rename, volume_device,
    file_name, file_reopen, volume_sectors
};
static_assert(sizeof(wani_file_info) == 56);
static_assert(sizeof(wani_file_identity) == 24 && offsetof(wani_file_identity, file) == 8);
static_assert(sizeof(wani_volume_info) == 528 && offsetof(wani_volume_info, label) == 16);
static_assert(sizeof(wani_filesystem_info) == 524 && offsetof(wani_filesystem_info, name) == 12);
static_assert(sizeof(wani_volume_space) == 24 && offsetof(wani_volume_space, sectors_per_unit) == 16);
static_assert(sizeof(wani_volume_usage) == 96 && offsetof(wani_volume_usage, sectors_per_unit) == 88);
static_assert(sizeof(wani_volume_device) == 8);
static_assert(sizeof(wani_volume_sectors) == 28 && offsetof(wani_volume_sectors, flags) == 16);
static_assert(sizeof(wani_file_storage) == 24 && offsetof(wani_file_storage, compression_format) == 16);
static_assert(sizeof(wani_file_times) == 24 && offsetof(wani_file_times, write) == 16);
static_assert(sizeof(wani_file_basic_update) == 40 && offsetof(wani_file_basic_update, change) == 24 &&
    offsetof(wani_file_basic_update, attributes) == 32);

// Fixed-width, little-endian records. No pointers or native handles cross IPC.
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
    std::uint32_t module_bytes;
    std::uint32_t memory_bytes;
    std::uint64_t gas;
    std::uint32_t argument_count;
    std::uint32_t argument_bytes;
};
inline bool request_has_payload(Operation operation)
{
    return operation == Operation::open || operation == Operation::path_info || operation == Operation::directory_query ||
        operation == Operation::write || operation == Operation::stream_write ||
        operation == Operation::file_set_times || operation == Operation::file_set_basic ||
        operation == Operation::file_rename || operation == Operation::finish;
}
static_assert(sizeof(Request) == 40 && offsetof(Request, offset) == 24);
static_assert(sizeof(Response) == 24 && sizeof(Startup) == 32);
static_assert(std::is_trivially_copyable_v<Request>);

inline bool valid_range(std::uint64_t size, std::uint32_t offset, std::uint32_t length)
{
    return offset <= size && length <= size - offset;
}
inline bool valid_open_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const auto flags = open_mode & WANI_OPEN_FLAGS;
    switch (mode) {
    case WANI_OPEN_READ:
    case WANI_OPEN_METADATA:
        return !(flags & WANI_CREATE_FLAGS) && (!flags || (flags & WANI_OPEN_SHARING));
    case WANI_CREATE_NEW:
    case WANI_CREATE_READ_WRITE:
        return !(flags & WANI_OPEN_SHARE_FLAGS);
    case WANI_OPEN_DIRECTORY:
    case WANI_OPEN_DIRECTORY_METADATA:
    case WANI_CREATE_DIRECTORY:
        return !flags;
    }
    return false;
}
inline bool valid_open(std::uint32_t open_mode, std::uint32_t length)
{
    return length <= WANI_MAX_PATH_BYTES && valid_open_mode(open_mode) &&
        (length || open_mode == WANI_OPEN_DIRECTORY || open_mode == WANI_OPEN_DIRECTORY_METADATA);
}
inline bool valid_reopen_mode(std::uint32_t open_mode)
{
    const auto mode = open_mode & ~WANI_OPEN_SHARE_FLAGS;
    return (mode == WANI_OPEN_READ || mode == WANI_OPEN_METADATA) && valid_open_mode(open_mode);
}
inline bool valid_request(const Request& request, std::uint32_t expected_sequence)
{
    if (request.magic != protocol_magic || request.version != WANI_ABI_VERSION ||
        request.sequence != expected_sequence || request.reserved != 0) return false;
    switch (request.operation) {
    case Operation::open:
        return request.offset == 0 && valid_open(request.flags, request.length);
    case Operation::file_reopen:
        return request.offset == 0 && request.length == 0 && valid_reopen_mode(request.flags);
    case Operation::path_info:
        return request.flags == 0 && request.offset == 0 && request.length <= WANI_MAX_PATH_BYTES;
    case Operation::file_name:
        return request.flags == 0 && request.offset == 0 && request.length <= WANI_MAX_FILE_NAME_BYTES &&
            !(request.length & 1);
    case Operation::directory_query:
        return request.offset <= WANI_MAX_TRANSFER_BYTES && request.length <= 510 &&
            !(request.length & 1) && !(request.flags & ~0xff07u) &&
            ((request.flags & WANI_DIRECTORY_MASK) || !request.length);
    case Operation::read:
    case Operation::write:
        return request.flags == 0 && request.length <= WANI_MAX_TRANSFER_BYTES &&
            request.offset <= INT64_MAX && request.length <= INT64_MAX - request.offset;
    case Operation::close:
    case Operation::file_duplicate:
    case Operation::file_info:
    case Operation::file_identity:
    case Operation::file_index:
    case Operation::volume_info:
    case Operation::filesystem_info:
    case Operation::volume_space:
    case Operation::volume_usage:
    case Operation::volume_device:
    case Operation::volume_sectors:
    case Operation::flush:
        return request.flags == 0 && request.offset == 0 && request.length == 0;
    case Operation::resize:
        return request.flags == 0 && request.offset <= INT64_MAX && request.length == 0;
    case Operation::file_storage:
        return (request.flags == WANI_STORAGE_ALIGNMENT || request.flags == WANI_STORAGE_COMPRESSION) &&
            request.offset == 0 && request.length == 0;
    case Operation::file_set_times:
        return request.flags == 0 && request.offset == 0 && request.length == sizeof(wani_file_times);
    case Operation::file_set_basic:
        return request.flags == 0 && request.offset == 0 && request.length == sizeof(wani_file_basic_update);
    case Operation::file_delete_pending:
        return request.flags <= 1 && request.offset == 0 && request.length == 0;
    case Operation::file_rename:
        return request.flags == 0 && request.offset == 0 && request.length && request.length <= WANI_MAX_PATH_BYTES;
    case Operation::stream_write:
        return request.flags == 0 && request.offset == 0 && request.length <= WANI_MAX_TRANSFER_BYTES &&
            (request.handle == 1 || request.handle == 2);
    case Operation::stream_read:
        return request.handle == 0 && request.flags == 0 && request.offset == 0 &&
            request.length <= WANI_MAX_TRANSFER_BYTES;
    case Operation::stream_kind:
        return request.handle <= 2 && request.flags == 0 && request.offset == 0 && request.length == 0;
    case Operation::finish:
        return request.flags == 0 && request.offset <= UINT32_MAX && request.length <= 1024;
    }
    return false;
}
}
