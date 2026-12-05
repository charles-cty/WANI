// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include "common/protocol.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace wani {
namespace {
bool writable_output(std::uint32_t mode)
{
    return mode == WANI_CREATE_NEW || mode == WANI_CREATE_READ_WRITE;
}

template<typename Record>
FileResult query_record(void* buffer, const host::File& file, FileResult (host::File::*query)(Record&) const)
{
    Record record{};
    const auto result = (file.*query)(record);
    if (!result.status) std::memcpy(buffer, &record, sizeof(record));
    return result;
}

FileResult query_file_summary(const host::File& file, bool with_volume, void* buffer)
{
    wani_file_summary summary{};
    auto result = file.index(summary.index);
    if (result.status) return result;
    result = file.information(summary.info);
    if (result.status) return result;
    wani_file_storage storage{};
    result = file.storage(WANI_FILE_ALIGNMENT, storage);
    if (result.status) return result;
    summary.alignment_bytes = storage.alignment_bytes;
    if (with_volume) {
        wani_volume_info volume{};
        if (!file.volume(volume).status) summary.serial = volume.serial;
    }
    std::memcpy(buffer, &summary, sizeof(summary));
    return {};
}

FileResult query_file_storage(const host::File& file, std::uint32_t kind, void* buffer)
{
    wani_file_storage storage{};
    const auto result = file.storage(kind, storage);
    if (!result.status) std::memcpy(buffer, &storage, sizeof(storage));
    return result;
}

FileResult query_volume_attributes(const host::File& file, void* buffer)
{
    wani_volume_attributes attributes{};
    const auto result = file.volume(attributes.volume);
    if (result.status) return result;
    attributes.filesystem_status = file.filesystem(attributes.filesystem).status;
    std::memcpy(buffer, &attributes, sizeof(attributes));
    return {};
}

FileResult query_path(const host::File& directory, std::string_view path, std::uint32_t kind, void* result)
{
    if (!metadata_size(Operation::path_info, kind)) return {WANI_STATUS_INVALID_PARAMETER};
    host::File file;
    const auto status = directory.open_metadata(path, file);
    if (status) return {status};
    switch (kind) {
    case WANI_PATH_BASIC: return query_record(result, file, &host::File::information);
    case WANI_FILE_COMPRESSION: return query_file_storage(file, kind, result);
    case WANI_FILE_STAT: return query_record(result, file, &host::File::stat);
    case WANI_FILE_STAT_LX: return query_record(result, file, &host::File::stat_lx);
    case WANI_FILE_CASE_SENSITIVITY: return query_record(result, file, &host::File::case_sensitivity);
    }
    return {WANI_STATUS_INVALID_PARAMETER};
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
    if (path.size() > WANI_MAX_PATH_BYTES || !valid_open_mode(open_mode)) return {WANI_STATUS_INVALID_PARAMETER};
    auto grant = directory;
    std::size_t path_bytes = path.size();
    std::shared_ptr<const host::File> root;
    if (directory != WANI_INPUT_DIRECTORY && directory != WANI_OUTPUT_DIRECTORY) {
        const auto found = files_.find(directory);
        if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
        const auto& entry = found->second;
        if (entry.mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
        if (entry.mode != WANI_OPEN_DIRECTORY) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
        if (path.empty()) return {WANI_STATUS_INVALID_PARAMETER};
        grant = entry.grant;
        if (entry.path_bytes) path_bytes += entry.path_bytes + 1;
        if (path_bytes > WANI_MAX_PATH_BYTES) return {WANI_STATUS_INVALID_PARAMETER};
        root = std::shared_ptr<const host::File>(entry.opened, &entry.opened->file);
    }
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const bool create = writable_output(mode) || mode == WANI_CREATE_DIRECTORY;
    const bool remove = mode == WANI_OPEN_DELETE_FILE || mode == WANI_OPEN_DELETE_DIRECTORY ||
        mode == WANI_OPEN_DELETE_PATH;
    if (grant == WANI_INPUT_DIRECTORY && (create || remove || (open_mode & WANI_OUTPUT_DISPOSITION_MASK)))
        return {WANI_STATUS_ACCESS_DENIED};
    if (files_.size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    host::File file;
    bool created = false;
    const auto status = root ? host::File::open_at(std::move(root), path, open_mode, file, &created)
                             : (grant == WANI_INPUT_DIRECTORY ? input_ : output_).open(path, open_mode, file, &created);
    if (status) return {status};
    const auto id = next_id_++;
    files_.emplace(id, File{std::make_shared<OpenFile>(OpenFile{std::move(file)}), grant,
        mode == WANI_CREATE_DIRECTORY ? WANI_OPEN_DIRECTORY : mode,
        remove || (open_mode & (WANI_CREATE_DELETE_ACCESS | WANI_CREATE_DELETE_ON_CLOSE)) != 0,
        (open_mode & WANI_CREATE_APPEND_ONLY) != 0, path_bytes});
    return {WANI_STATUS_SUCCESS, id | (created && (open_mode & WANI_OUTPUT_DISPOSITION_MASK) ? WANI_OUTPUT_CREATED : 0)};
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
    return found->second.opened->file.read(offset, buffer, length);
}

FileResult Files::read_only_section(std::uint32_t id, std::uint64_t requested, std::uint32_t available,
    host::Object& section) const
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& entry = found->second;
    if (entry.mode != WANI_OPEN_READ && entry.mode != WANI_CREATE_READ_WRITE) return {WANI_STATUS_ACCESS_DENIED};
    const auto& file = entry.opened->file;
    wani_file_info info{};
    if (const auto queried = file.information(info); queried.status) return queried;
    const auto bytes = requested ? requested : info.size;
    if (!bytes || bytes > info.size) return {WANI_STATUS_INVALID_PARAMETER};
    constexpr auto mask = WANI_VM_PAGE_BYTES - 1;
    if (bytes > (available & ~mask)) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto status = file.read_only_section(bytes, section);
    return {status, status ? 0 : static_cast<std::uint32_t>(bytes)};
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
    const auto& file = found->second.opened->file;
    if (found->second.append_only) {
        // Charge against the actual append offset. The open excludes other writers.
        wani_file_info info{};
        if (const auto queried = file.information(info); queried.status) return queried;
        if (offset != info.size) return {WANI_STATUS_ACCESS_DENIED};
    }
    const auto result = file.write(offset, buffer, length);
    write_budget_ -= result.value;
    return result;
}

FileResult Files::copy_range(std::uint32_t source, std::uint32_t destination, std::uint64_t source_offset,
    const FileCopyRange& range)
{
    if (!valid_file_copy_range(source_offset, range)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto input = files_.find(source);
    const auto output = files_.find(destination);
    if (input == files_.end() || output == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if ((input->second.mode != WANI_OPEN_READ && input->second.mode != WANI_CREATE_READ_WRITE) ||
        !writable_output(output->second.mode) || output->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    if (!range.length) return {};
    if (range.length > write_budget_ || range.destination_offset > max_file_bytes_ ||
        range.length > max_file_bytes_ - range.destination_offset) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto result = input->second.opened->file.copy_range(output->second.opened->file, source_offset,
        range.destination_offset, range.length);
    write_budget_ -= result.value;
    return result;
}

FileResult Files::close(std::uint32_t id)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& opened = found->second.opened;
    if (opened.use_count() == 1) lock_count_ -= opened->locks;
    files_.erase(found);
    return {};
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
    const auto source_mode = found->second.mode;
    const bool source_readable = source_mode == WANI_OPEN_READ || source_mode == WANI_CREATE_READ_WRITE;
    if (source_mode == WANI_OPEN_DIRECTORY || source_mode == WANI_OPEN_DIRECTORY_METADATA ||
        (mode == WANI_OPEN_READ && grant == WANI_OUTPUT_DIRECTORY && !source_readable))
        return {WANI_STATUS_ACCESS_DENIED};
    if (files_.size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};

    host::File file;
    const auto status = found->second.opened->file.reopen(open_mode, file);
    if (status) return {status};
    const auto reopened = next_id_++;
    files_.emplace(reopened, File{std::make_shared<OpenFile>(OpenFile{std::move(file)}), grant, mode, false});
    return {WANI_STATUS_SUCCESS, reopened};
}

FileResult Files::query_file(std::uint32_t id, std::uint32_t kind, void* buffer)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& file = found->second.opened->file;
    switch (kind) {
    case WANI_FILE_BASIC: return query_record(buffer, file, &host::File::information);
    case WANI_FILE_IDENTITY: return query_record(buffer, file, &host::File::identity);
    case WANI_FILE_INDEX: return query_record(buffer, file, &host::File::index);
    case WANI_FILE_REMOTE: return query_record(buffer, file, &host::File::remote);
    case WANI_FILE_LINKS: return query_record(buffer, file, &host::File::links);
    case WANI_FILE_EA_SIZE: return query_record(buffer, file, &host::File::extended_attribute_size);
    case WANI_FILE_REMOTE_PROTOCOL: return query_record(buffer, file, &host::File::remote_protocol);
    case WANI_FILE_STAT: return query_record(buffer, file, &host::File::stat);
    case WANI_FILE_STAT_LX: return query_record(buffer, file, &host::File::stat_lx);
    case WANI_FILE_CASE_SENSITIVITY: return query_record(buffer, file, &host::File::case_sensitivity);
    case WANI_FILE_ALIGNMENT:
    case WANI_FILE_COMPRESSION: return query_file_storage(file, kind, buffer);
    case WANI_FILE_SUMMARY:
    case WANI_FILE_SUMMARY_WITH_VOLUME:
        return query_file_summary(file, kind == WANI_FILE_SUMMARY_WITH_VOLUME, buffer);
    }
    return {WANI_STATUS_INVALID_PARAMETER};
}

FileResult Files::query_volume(std::uint32_t id, std::uint32_t kind, void* buffer)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& file = found->second.opened->file;
    switch (kind) {
    case WANI_VOLUME_INFO: return query_record(buffer, file, &host::File::volume);
    case WANI_VOLUME_FILESYSTEM: return query_record(buffer, file, &host::File::filesystem);
    case WANI_VOLUME_SPACE: return query_record(buffer, file, &host::File::volume_space);
    case WANI_VOLUME_FULL_SPACE: return query_record(buffer, file, &host::File::volume_full_space);
    case WANI_VOLUME_USAGE: return query_record(buffer, file, &host::File::volume_usage);
    case WANI_VOLUME_DEVICE: return query_record(buffer, file, &host::File::volume_device);
    case WANI_VOLUME_SECTORS: return query_record(buffer, file, &host::File::volume_sectors);
    case WANI_VOLUME_ATTRIBUTES: return query_volume_attributes(file, buffer);
    }
    return {WANI_STATUS_INVALID_PARAMETER};
}

FileResult Files::path_information(std::uint32_t directory, std::string_view path, std::uint32_t kind, void* result)
{
    if (directory != WANI_INPUT_DIRECTORY && directory != WANI_OUTPUT_DIRECTORY)
        return {WANI_STATUS_INVALID_PARAMETER};
    return query_path(directory == WANI_INPUT_DIRECTORY ? input_ : output_, path, kind, result);
}

FileResult Files::path_information_at(std::uint32_t directory, std::string_view path, std::uint32_t kind, void* result)
{
    const auto found = files_.find(directory);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
    if (found->second.mode != WANI_OPEN_DIRECTORY) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
    return query_path(found->second.opened->file, path, kind, result);
}

FileResult Files::normalized_name(std::uint32_t id, void* buffer, std::uint32_t capacity)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& file = found->second;
    return file.opened->file.normalized_name(file.grant == WANI_INPUT_DIRECTORY ? input_ : output_, buffer, capacity);
}

FileResult Files::set_size(std::uint32_t id, std::uint64_t size, bool allocation)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    if (size > INT64_MAX) return {WANI_STATUS_INVALID_PARAMETER};
    if (size > max_file_bytes_) return {WANI_STATUS_QUOTA_EXCEEDED};
    wani_file_info current{};
    const auto queried = found->second.opened->file.information(current);
    if (queried.status) return queried;
    const auto previous = allocation ? current.allocation_size : current.size;
    const auto growth = size > previous ? size - previous : 0;
    if (growth > write_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto& file = found->second.opened->file;
    const auto result = allocation ? file.allocate(size) : file.resize(size);
    if (static_cast<std::int32_t>(result.status) >= 0) write_budget_ -= growth;
    return result;
}

FileResult Files::resize(std::uint32_t id, std::uint64_t size)
{
    return set_size(id, size, false);
}

FileResult Files::allocate(std::uint32_t id, std::uint64_t size)
{
    return set_size(id, size, true);
}

FileResult Files::set_sparse(std::uint32_t id, bool enabled)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    const auto& file = found->second.opened->file;
    if (!enabled) {
        wani_file_info current{};
        if (const auto queried = file.information(current); queried.status) return queried;
        if (current.attributes & WANI_FILE_ATTR_SPARSE) {
            if (current.size > write_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
            // Clearing can back any hole in the logical extent, even if the native call fails.
            write_budget_ -= current.size;
        }
    }
    return file.set_sparse(enabled);
}

FileResult Files::zero_range(std::uint32_t id, std::uint64_t begin, std::uint64_t end)
{
    if (!valid_zero_range(begin, end)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    if (begin == end) return {};

    const auto& file = found->second.opened->file;
    wani_file_info info{};
    if (const auto result = file.information(info); result.status) return result;
    end = (std::min)(end, info.size);
    if (begin >= end) return {};
    const auto length = end - begin;
    if (length > write_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};

    // Charge the entire submitted range. A failed I/O can still change the file.
    write_budget_ -= length;
    return file.zero_range(begin, end);
}

FileResult Files::allocated_ranges(std::uint32_t id, std::uint64_t offset, std::uint64_t length,
    void* buffer, std::uint32_t capacity)
{
    if (!valid_allocation_query(offset, length, capacity)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.mode != WANI_OPEN_READ && found->second.mode != WANI_CREATE_READ_WRITE)
        return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.allocated_ranges(offset, length, buffer, capacity);
}

FileResult Files::flush(std::uint32_t id, std::uint32_t mode)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.flush(mode);
}

FileResult Files::lock_range(std::uint32_t id, std::uint64_t offset, std::uint64_t length, std::uint32_t mode)
{
    if (!valid_lock_mode(mode) || !valid_lock_range(offset, length)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& file = found->second;
    if (file.mode != WANI_OPEN_READ && !writable_output(file.mode)) return {WANI_STATUS_ACCESS_DENIED};

    auto& opened = *file.opened;
    if (mode == WANI_UNLOCK) {
        if (!opened.locks) return {0xc000007eu}; // STATUS_RANGE_NOT_LOCKED
    } else if (lock_count_ == max_handles_) {
        return {WANI_STATUS_QUOTA_EXCEEDED};
    }
    const auto result = opened.file.lock_range(offset, length, mode);
    if (!result.status) {
        if (mode == WANI_UNLOCK) {
            --opened.locks;
            --lock_count_;
        } else {
            ++opened.locks;
            ++lock_count_;
        }
    }
    return result;
}

FileResult Files::set_delete_pending(std::uint32_t id, std::uint32_t mode)
{
    if (mode > WANI_DELETE_ON_OPEN_RELEASE) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.set_delete_pending(mode);
}

FileResult Files::rename(std::uint32_t id, std::string_view path, bool replace)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.rename(output_, path, replace);
}

FileResult Files::set_basic(std::uint32_t id, const wani_file_basic_update& update)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!writable_output(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    if (update.creation < 0 || update.access < -1 || update.write < -1 || update.change < 0 ||
        update.reserved || (update.attributes & ~WANI_FILE_ATTRIBUTES) ||
        ((update.attributes & WANI_FILE_ATTR_NORMAL) && update.attributes != WANI_FILE_ATTR_NORMAL))
        return {WANI_STATUS_INVALID_PARAMETER};
    if (!update.creation && !update.access && !update.write && !update.change && !update.attributes) return {};
    return found->second.opened->file.set_basic(update);
}

FileResult Files::query_directory(std::uint32_t id, std::uint32_t options,
    const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
    if (found->second.mode != WANI_OPEN_DIRECTORY) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
    if (!wani_directory_class_supported(options >> 8))
        return {0xc0000003}; // STATUS_INVALID_INFO_CLASS
    if (options & ~(0xff00u | WANI_DIRECTORY_FLAGS) || mask_bytes > 510 || (mask_bytes & 1) ||
        (!(options & WANI_DIRECTORY_MASK) && mask_bytes) || capacity > WANI_MAX_TRANSFER_BYTES)
        return {WANI_STATUS_INVALID_PARAMETER};
    // Decode unaligned UTF-16 code units without creating a native string.
    const auto bytes = static_cast<const unsigned char*>(mask);
    for (std::uint32_t index = 0; index < mask_bytes; index += 2) {
        const auto character = static_cast<std::uint16_t>(bytes[index] | (bytes[index + 1] << 8));
        if (character < 32 || character == '/' || character == '\\' || character == ':')
            return {WANI_STATUS_INVALID_PARAMETER};
    }
    return found->second.opened->file.query_directory(options, mask, mask_bytes, buffer, capacity);
}
}
