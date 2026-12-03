// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include "common/protocol.hpp"
#include <stdexcept>

namespace wani {
namespace {
bool writable_output(std::uint32_t mode)
{
    return mode == WANI_CREATE_NEW || mode == WANI_CREATE_READ_WRITE;
}
}

Files::Files(const std::filesystem::path& input, const std::filesystem::path& output,
    std::uint32_t max_handles, std::uint64_t write_budget)
    : input_(host::File::grant(input)), output_(host::File::grant(output)), max_handles_(max_handles),
      write_budget_(write_budget), max_file_bytes_(write_budget)
{
    if (!max_handles) throw std::invalid_argument("Handle limit must be positive");
}

FileResult Files::open(std::uint32_t directory, std::string_view path, std::uint32_t open_mode)
{
    if (!valid_open_mode(open_mode) ||
        (directory != WANI_INPUT_DIRECTORY && directory != WANI_OUTPUT_DIRECTORY))
        return {WANI_STATUS_INVALID_PARAMETER};
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const bool create = writable_output(mode) || mode == WANI_CREATE_DIRECTORY;
    if ((directory == WANI_INPUT_DIRECTORY && create) ||
        (directory == WANI_OUTPUT_DIRECTORY && mode == WANI_OPEN_READ))
        return {WANI_STATUS_ACCESS_DENIED};
    if (files_.size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    host::File file;
    const auto status = (directory == WANI_INPUT_DIRECTORY ? input_ : output_).open(path, open_mode, file);
    if (status) return {status};
    const auto id = next_id_++;
    files_.emplace(id, File{std::make_shared<host::File>(std::move(file)), directory,
        mode == WANI_CREATE_DIRECTORY ? WANI_OPEN_DIRECTORY : mode,
        (open_mode & (WANI_CREATE_DELETE_ACCESS | WANI_CREATE_DELETE_ON_CLOSE)) != 0});
    return {WANI_STATUS_SUCCESS, id};
}

FileResult Files::read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.mode == WANI_OPEN_DIRECTORY) return {0xc00000ba}; // STATUS_FILE_IS_A_DIRECTORY
    if (found->second.mode != WANI_OPEN_READ && found->second.mode != WANI_CREATE_READ_WRITE)
        return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (!length) return {};
    return found->second.object->read(offset, buffer, length);
}

FileResult Files::write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (length > write_budget_ || offset > max_file_bytes_ || length > max_file_bytes_ - offset)
        return {WANI_STATUS_QUOTA_EXCEEDED};
    if (!length) return {};
    const auto result = found->second.object->write(offset, buffer, length);
    write_budget_ -= result.value;
    return result;
}

FileResult Files::close(std::uint32_t id)
{
    return {files_.erase(id) ? WANI_STATUS_SUCCESS : WANI_STATUS_INVALID_HANDLE};
}

FileResult Files::duplicate(std::uint32_t id)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (files_.size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    const auto duplicate = next_id_++;
    files_.emplace(duplicate, found->second);
    return {WANI_STATUS_SUCCESS, duplicate};
}

FileResult Files::reopen(std::uint32_t id, std::uint32_t open_mode)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!valid_reopen_mode(open_mode)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto grant = found->second.grant;
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    if (found->second.mode == WANI_OPEN_DIRECTORY || found->second.mode == WANI_OPEN_DIRECTORY_METADATA ||
        (mode == WANI_OPEN_READ && grant != WANI_INPUT_DIRECTORY)) return {WANI_STATUS_ACCESS_DENIED};
    if (files_.size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};

    host::File file;
    const auto status = found->second.object->reopen(open_mode, file);
    if (status) return {status};
    const auto reopened = next_id_++;
    files_.emplace(reopened, File{std::make_shared<host::File>(std::move(file)), grant, mode, false});
    return {WANI_STATUS_SUCCESS, reopened};
}

FileResult Files::information(std::uint32_t id, wani_file_info& info)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->information(info);
}

FileResult Files::path_information(std::uint32_t directory, std::string_view path, wani_file_info& info)
{
    if (directory != WANI_INPUT_DIRECTORY && directory != WANI_OUTPUT_DIRECTORY)
        return {WANI_STATUS_INVALID_PARAMETER};
    return (directory == WANI_INPUT_DIRECTORY ? input_ : output_).path_information(path, info);
}

FileResult Files::identity(std::uint32_t id, wani_file_identity& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->identity(result);
}

FileResult Files::storage(std::uint32_t id, std::uint32_t kind, wani_file_storage& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->storage(kind, result);
}

FileResult Files::index(std::uint32_t id, std::uint64_t& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->index(result);
}

FileResult Files::volume(std::uint32_t id, wani_volume_info& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->volume(result);
}

FileResult Files::filesystem(std::uint32_t id, wani_filesystem_info& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->filesystem(result);
}

FileResult Files::volume_space(std::uint32_t id, wani_volume_space& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->volume_space(result);
}

FileResult Files::volume_usage(std::uint32_t id, wani_volume_usage& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->volume_usage(result);
}

FileResult Files::volume_device(std::uint32_t id, wani_volume_device& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->volume_device(result);
}

FileResult Files::volume_sectors(std::uint32_t id, wani_volume_sectors& result)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    return found->second.object->volume_sectors(result);
}

FileResult Files::normalized_name(std::uint32_t id, void* buffer, std::uint32_t capacity)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& file = found->second;
    return file.object->normalized_name(file.grant == WANI_INPUT_DIRECTORY ? input_ : output_, buffer, capacity);
}

FileResult Files::resize(std::uint32_t id, std::uint64_t size)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    if (size > INT64_MAX) return {WANI_STATUS_INVALID_PARAMETER};
    if (size > max_file_bytes_) return {WANI_STATUS_QUOTA_EXCEEDED};
    wani_file_info current{};
    const auto queried = information(id, current);
    if (queried.status) return queried;
    const auto growth = size > current.size ? size - current.size : 0;
    if (growth > write_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto result = found->second.object->resize(size);
    if (static_cast<std::int32_t>(result.status) >= 0) write_budget_ -= growth;
    return result;
}

FileResult Files::flush(std::uint32_t id)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.object->flush();
}

FileResult Files::set_delete_pending(std::uint32_t id, bool pending)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.object->set_delete_pending(pending);
}

FileResult Files::rename(std::uint32_t id, std::string_view path)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.object->rename(output_, path);
}

FileResult Files::set_basic(std::uint32_t id, const wani_file_basic_update& update)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    const auto& times = update.times;
    if (times.creation < 0 || times.access < 0 || times.write < 0 || update.change < 0 ||
        update.reserved || (update.attributes & ~WANI_FILE_ATTRIBUTES) ||
        ((update.attributes & WANI_FILE_ATTR_NORMAL) && update.attributes != WANI_FILE_ATTR_NORMAL))
        return {WANI_STATUS_INVALID_PARAMETER};
    if (!times.creation && !times.access && !times.write && !update.change && !update.attributes) return {};
    return found->second.object->set_basic(update);
}

FileResult Files::query_directory(std::uint32_t id, std::uint32_t options,
    const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
    if (found->second.mode != WANI_OPEN_DIRECTORY) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
    const auto kind = options >> 8;
    if (kind != 1 && kind != 2 && kind != 3 && kind != 12 && kind != 37 && kind != 60)
        return {0xc0000003}; // STATUS_INVALID_INFO_CLASS
    if (options & ~0xff07u || mask_bytes > 510 || (mask_bytes & 1) ||
        (!(options & WANI_DIRECTORY_MASK) && mask_bytes) || capacity > WANI_MAX_TRANSFER_BYTES)
        return {WANI_STATUS_INVALID_PARAMETER};
    // Decode unaligned UTF-16 code units without creating a native string.
    const auto bytes = static_cast<const unsigned char*>(mask);
    for (std::uint32_t index = 0; index < mask_bytes; index += 2) {
        const auto character = static_cast<std::uint16_t>(bytes[index] | (bytes[index + 1] << 8));
        if (character < 32 || character == '/' || character == '\\' || character == ':')
            return {WANI_STATUS_INVALID_PARAMETER};
    }
    return found->second.object->query_directory(options, mask, mask_bytes, buffer, capacity);
}
}
