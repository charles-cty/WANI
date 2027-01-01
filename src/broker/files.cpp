// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include "common/protocol.hpp"
#include "host/channel.hpp"
#include "host/machine.hpp"
#include <algorithm>
#include <chrono>
#include <functional>
#include <cstring>
#include <stdexcept>

namespace wani {
namespace {
bool writable_file(std::uint32_t mode)
{
    return mode == WANI_CREATE_NEW || mode == WANI_CREATE_READ_WRITE;
}
bool missing_directory(std::uint32_t status)
{
    return status == 0xc0000034 || status == 0xc000003a || status == 0xc0000103;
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
    if (with_volume) file.volume_serial(summary.serial);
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
    const auto result = file.volume_serial(attributes.serial);
    if (result.status) return result;
    attributes.filesystem_status = file.filesystem(attributes.filesystem).status;
    std::memcpy(buffer, &attributes, sizeof(attributes));
    return {};
}

FileResult query_metadata(const host::File& file, std::uint32_t kind, void* buffer)
{
    switch (kind) {
    case WANI_FILE_BASIC: return query_record(buffer, file, &host::File::information);
    case WANI_FILE_IDENTITY: return query_record(buffer, file, &host::File::identity);
    case WANI_FILE_INDEX: return query_record(buffer, file, &host::File::index);
    case WANI_FILE_LINKS: return query_record(buffer, file, &host::File::links);
    case WANI_FILE_STAT: return query_record(buffer, file, &host::File::stat);
    case WANI_FILE_CASE_SENSITIVITY: return query_record(buffer, file, &host::File::case_sensitivity);
    case WANI_FILE_ALIGNMENT:
    case WANI_FILE_COMPRESSION: return query_file_storage(file, kind, buffer);
    case WANI_FILE_SUMMARY:
    case WANI_FILE_SUMMARY_WITH_VOLUME:
        return query_file_summary(file, kind == WANI_FILE_SUMMARY_WITH_VOLUME, buffer);
    }
    return {WANI_STATUS_INVALID_PARAMETER};
}

}

Files::Files(std::vector<Mount> mounts, std::uint32_t max_handles, std::uint64_t write_budget, StandardStreams streams,
    std::shared_ptr<host::Cancellation> cancellation, std::shared_ptr<host::ResourceIdentity> identities)
    : shared_(std::make_shared<SharedState>(max_handles)), cancellation_(std::move(cancellation)), identities_(std::move(identities)), mounts_(std::move(mounts)), max_handles_(max_handles), stream_budget_(write_budget),
      write_budget_(write_budget), max_file_bytes_(write_budget)
{
    if (!max_handles) throw std::invalid_argument("Handle limit must be positive");
    if (host::console_attached()) console_access_ = WANI_CONSOLE_READ | WANI_CONSOLE_WRITE;
    for (auto& mount : mounts_) {
        mount.path = guest_path(mount.path);
        mounted_.push_back({std::make_shared<host::File>(host::File::mount_root(mount.source))});
    }
    for (const auto& mount : mounts_) {
        const auto root = mount.path.substr(0, guest_root_length(mount.path));
        const auto selected = select_mount(mounts_, root);
        if (selected == mounts_.size()) throw std::invalid_argument("A nested mount requires a mounted volume root");
        for (std::size_t end = root.size(); end <= mount.path.size();) {
            const auto path = mount.path.substr(0, end);
            const auto slash_at = path.find_last_of('/');
            if (path.size() > root.size() && host::directory_pattern(path.substr(slash_at + 1)).size() > 255)
                throw std::invalid_argument("Mount path component exceeds its length limit");
            if (namespace_node(path) == namespace_nodes_.size()) namespace_nodes_.push_back(path);
            const auto slash = mount.path.find('/', end == root.size() ? root.size() : end + 1);
            if (end == mount.path.size()) break;
            end = slash == mount.path.npos ? mount.path.size() : slash;
        }
    }
    auto inherit = [&](int stream, bool enabled) {
        if (!enabled) return 0u;
        const auto kind = host::stream_kind(stream);
        if (kind.status) return 0u;
        auto object = std::make_shared<OpenFile>(shared_);
        object->stream = stream;
        if (!stream && kind.value == WANI_STREAM_DISK &&
            host::stdin_file_position(&object->position).status)
            throw std::runtime_error("Cannot read inherited input position");
        const auto id = next_id_++;
        files_.emplace(id, File{std::move(object), 0, stream ? WANI_CREATE_NEW : WANI_OPEN_READ, false});
        ++inherited_count_;
        return id;
    };
    standard_ = {inherit(0, streams.input), inherit(1, streams.output), inherit(2, streams.error)};
}

Files::~Files()
{
    drain();
    while (!files_.empty()) close(files_.begin()->first);
}

std::size_t Files::namespace_node(std::string_view path) const
{
    for (std::size_t index = 0; index < namespace_nodes_.size(); ++index)
        if (host::equal_path(namespace_nodes_[index], path)) return index;
    return namespace_nodes_.size();
}

std::vector<std::string> Files::namespace_children(std::string_view path) const
{
    std::vector<std::string> children;
    for (const auto& node : namespace_nodes_) {
        if (!path_contains(path, node) || host::equal_path(path, node)) continue;
        const auto relative = path_relative(path, node);
        if (relative.find('/') == relative.npos) children.emplace_back(relative);
    }
    return children;
}

FileResult Files::virtual_metadata(std::string_view path, std::uint32_t kind, void* result) const
{
    const auto node = namespace_node(path);
    const auto mount = select_mount(mounts_, path);
    if (node == namespace_nodes_.size() || mount == mounts_.size()) return {0xc0000034};
    wani_file_stat facts{};
    if (const auto queried = mounted_[mount].root->stat(facts); queried.status) return queried;
    facts.info.size = facts.info.allocation_size = 0;
    facts.info.attributes = 0x10;
    facts.info.links = 1;
    facts.index = UINT64_MAX - node;
    std::memcpy(facts.identity.file, &facts.index, sizeof(facts.index));
    const std::uint64_t tag = UINT64_C(0x57414e494e534449);
    std::memcpy(facts.identity.file + sizeof(facts.index), &tag, sizeof(tag));
    if (scoped_identity()) identities_->file(guest_volume_id(path), facts.identity, facts.index);
    switch (kind) {
    case WANI_FILE_BASIC: std::memcpy(result, &facts.info, sizeof(facts.info)); break;
    case WANI_FILE_IDENTITY: std::memcpy(result, &facts.identity, sizeof(facts.identity)); break;
    case WANI_FILE_INDEX: std::memcpy(result, &facts.index, sizeof(facts.index)); break;
    case WANI_FILE_STAT: std::memcpy(result, &facts, sizeof(facts)); break;
    case WANI_FILE_LINKS: {
        const wani_file_links links{1, 1, 0, 1, 0};
        std::memcpy(result, &links, sizeof(links));
        break;
    }
    case WANI_FILE_CASE_SENSITIVITY: {
        const std::uint32_t flags = 0;
        std::memcpy(result, &flags, sizeof(flags));
        break;
    }
    case WANI_FILE_ALIGNMENT:
    case WANI_FILE_COMPRESSION:
        return query_file_storage(*mounted_[mount].root, kind, result);
    case WANI_FILE_SUMMARY:
    case WANI_FILE_SUMMARY_WITH_VOLUME: {
        wani_file_summary summary{};
        summary.info = facts.info;
        summary.index = facts.index;
        wani_file_storage storage{};
        if (const auto queried = mounted_[mount].root->storage(WANI_FILE_ALIGNMENT, storage); queried.status) return queried;
        summary.alignment_bytes = storage.alignment_bytes;
        if (kind == WANI_FILE_SUMMARY_WITH_VOLUME) mounted_[mount].root->volume_serial(summary.serial);
        if (scoped_identity()) summary.serial = static_cast<std::uint32_t>(facts.identity.volume);
        std::memcpy(result, &summary, sizeof(summary));
        break;
    }
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
    return {};
}

std::unique_lock<std::recursive_timed_mutex> Files::lock_open(const std::shared_ptr<OpenFile>& file) const
{
    std::unique_lock<std::recursive_timed_mutex> lock(file->mutex, std::defer_lock);
    for (;;) {
        if (cancellation_ && cancellation_->cancelled()) throw std::runtime_error("File operation cancelled");
        if (lock.try_lock_for(std::chrono::milliseconds(10))) return lock;
    }
}

FileResult Files::inherit_from(const Files& parent, const std::vector<std::uint32_t>& handles)
{
    std::scoped_lock lock(mutex_, parent.mutex_);
    for (const auto id : handles) {
        const auto found = parent.files_.find(id);
        if (found == parent.files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    }
    if (handles.size() > max_handles_) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    const auto first_id = (std::max)(next_id_, parent.next_id_);
    if (first_id > WANI_LOCAL_HANDLE_BASE - 3) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    next_id_ = first_id;
    // Startup streams use fresh IDs before preserved parent IDs are installed.
    for (auto* id : {&standard_.input, &standard_.output, &standard_.error}) {
        if (!*id) continue;
        auto entry = files_.extract(*id);
        *id = next_id_++;
        entry.key() = *id;
        files_.insert(std::move(entry));
    }
    const std::uint32_t sources[] = {parent.standard_.input, parent.standard_.output, parent.standard_.error};
    const std::uint32_t destinations[] = {standard_.input, standard_.output, standard_.error};
    for (unsigned slot = 0; slot < 3; ++slot) {
        const auto source = parent.files_.find(sources[slot]);
        if (destinations[slot] && source != parent.files_.end())
            files_.at(destinations[slot]) = source->second;
    }
    shared_ = parent.shared_;
    identities_ = parent.identities_;
    console_access_ = parent.console_access_;
    for (const auto id : handles) files_.insert_or_assign(id, parent.files_.at(id));
    return {};
}

FileResult Files::io_read(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (mode > WANI_IO_AT_UPDATE || mode == WANI_IO_APPEND || (mode == WANI_IO_SEQUENTIAL && offset))
        return {WANI_STATUS_INVALID_PARAMETER};
    auto& opened = *found->second.opened;
    if (opened.stream >= 0) {
        if (opened.stream != 0) return {WANI_STATUS_ACCESS_DENIED};
        if (const auto kind = host::stream_kind(0); !kind.status && kind.value == WANI_STREAM_DISK) {
            const auto position = mode == WANI_IO_SEQUENTIAL ? opened.position : offset;
            const auto result = host::read_stdin_at(position, buffer, length);
            if (!result.status && result.value && mode != WANI_IO_AT) opened.position = position + result.value;
            return result;
        }
        if (mode != WANI_IO_SEQUENTIAL) return {0xc0000010};
        if (!length) return host::read_stdin(buffer, length, WANI_STREAM_BYTES);
        if (!input_read_) input_read_ = std::make_unique<host::InputRead>(length, WANI_STREAM_BYTES);
        const auto result = input_read_->poll(buffer, length, WANI_STREAM_BYTES);
        if (result.status != 0x103u && result.status != 0x80000011u) input_read_.reset();
        return result;
    }
    const auto position = mode == WANI_IO_SEQUENTIAL ? opened.position : offset;
    const auto result = read(id, position, buffer, length);
    if (mode != WANI_IO_AT && !result.status && result.value)
        opened.position = position + result.value;
    return result;
}

FileResult Files::io_write(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, const void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (mode > WANI_IO_AT_UPDATE || ((mode == WANI_IO_SEQUENTIAL || mode == WANI_IO_APPEND) && offset))
        return {WANI_STATUS_INVALID_PARAMETER};
    auto& opened = *found->second.opened;
    if (opened.stream >= 0) {
        if (!opened.stream) return {WANI_STATUS_ACCESS_DENIED};
        if (mode != WANI_IO_SEQUENTIAL) return {0xc00000bb};
        if (length > stream_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
        const auto result = host::write_stream(opened.stream, buffer, length, WANI_STREAM_BYTES);
        stream_budget_ -= result.value;
        return result;
    }
    if (mode == WANI_IO_APPEND || found->second.append_only) {
        wani_file_info info{};
        if (const auto result = opened.file.information(info); result.status) return result;
        offset = info.size;
    } else if (mode == WANI_IO_SEQUENTIAL) offset = opened.position;
    const auto result = write(id, offset, buffer, length);
    if (!result.status && result.value && mode != WANI_IO_AT) opened.position = offset + result.value;
    return result;
}

FileResult Files::seek(std::uint32_t id, std::uint64_t position)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (position > INT64_MAX) return {WANI_STATUS_INVALID_PARAMETER};
    if (found->second.opened->stream >= 0) {
        const auto kind = host::stream_kind(0);
        if (found->second.opened->stream != 0 || kind.status || kind.value != WANI_STREAM_DISK) return {0xc0000010};
    }
    found->second.opened->position = position;
    return {};
}

FileResult Files::cancel_input()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!input_read_) return {0xc0000225u};
    input_read_.reset();
    return {};
}

FileResult Files::terminal_read(std::uint32_t id, std::uint32_t encoding, void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (!encoding || found->second.opened->stream != 0) return {0xc0000010};
    if (!length) return host::read_stdin(buffer, length, encoding);
    if (!input_read_) input_read_ = std::make_unique<host::InputRead>(length, encoding);
    const auto result = input_read_->poll(buffer, length, encoding);
    if (result.status != 0x103u && result.status != 0x80000011u) input_read_.reset();
    return result;
}
FileResult Files::terminal_write(std::uint32_t id, std::uint32_t encoding, const void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    const auto stream = found->second.opened->stream;
    if (!encoding || stream <= 0) return {0xc0000010};
    if (length > stream_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto result = host::write_stream(stream, buffer, length, encoding);
    stream_budget_ -= result.value;
    return result;
}
FileResult Files::terminal_query(std::uint32_t id, std::uint32_t kind, void* buffer)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto stream = found->second.opened->stream;
    if (stream >= 0 && host::stream_kind(stream).value != WANI_STREAM_CHARACTER)
        return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    return stream < 0 ? FileResult{0xc0000010} : host::query_terminal(stream, kind, buffer);
}
FileResult Files::terminal_set_attributes(std::uint32_t id, std::uint16_t attributes)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    const auto stream = found->second.opened->stream;
    return stream <= 0 ? FileResult{0xc0000010} : host::set_terminal_attributes(stream, attributes);
}
FileResult Files::terminal_set_mode(std::uint32_t id, std::uint32_t mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    const auto stream = found->second.opened->stream;
    if (stream < 0 || host::stream_kind(stream).value != WANI_STREAM_CHARACTER)
        return {WANI_STATUS_INVALID_HANDLE};
    return host::set_terminal_mode(stream, mode);
}
FileResult Files::console_title(std::uint32_t mode, void* buffer, std::uint32_t bytes, std::uint32_t& transferred)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::lock_guard<std::recursive_mutex> console_lock(shared_->mutex);
    transferred = 0;
    const auto access = (mode & ~WANI_CONSOLE_TITLE_ANSI) == WANI_CONSOLE_TITLE_SET ? WANI_CONSOLE_WRITE : WANI_CONSOLE_READ;
    if (!(console_access_ & access)) return {WANI_STATUS_INVALID_HANDLE};
    return host::console_title(mode, buffer, bytes, transferred);
}

FileResult Files::query(std::uint32_t id, std::uint32_t domain, std::uint32_t kind, void* buffer)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto stream = found->second.opened->stream;
    if (domain == WANI_QUERY_OBJECT && kind == WANI_OBJECT_KIND) {
        const auto result = stream < 0 ? FileResult{0, WANI_STREAM_DISK} : host::stream_kind(stream);
        if (!result.status) std::memcpy(buffer, &result.value, sizeof(result.value));
        return {result.status};
    }
    if (stream >= 0) {
        if (stream == 0 && domain == WANI_QUERY_FILE) {
            if (kind == WANI_FILE_STANDARD) return host::stdin_file_standard(buffer);
            if (kind == WANI_FILE_POSITION) {
                auto object_lock = lock_open(found->second.opened);
                const auto type = host::stream_kind(0);
                if (type.status || type.value != WANI_STREAM_DISK) return {0xc0000010};
                std::memcpy(buffer, &found->second.opened->position, sizeof(std::uint64_t));
                return {};
            }
        }
        return {0xc00000bb};
    }
    if (domain == WANI_QUERY_FILE) return query_file(id, kind, buffer);
    if (domain == WANI_QUERY_VOLUME) return query_volume(id, kind, buffer);
    return {WANI_STATUS_INVALID_PARAMETER};
}

FileResult Files::resolve(std::uint32_t directory, std::string_view path, Resolved& result) const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (path.size() > WANI_MAX_PATH_BYTES) return {WANI_STATUS_INVALID_PARAMETER};
    result.trailing_separator = !path.empty() && (path.back() == '/' || path.back() == '\\');
    const File* parent = nullptr;
    std::unique_lock<std::recursive_timed_mutex> parent_lock;
    if (directory) {
        const auto found = files_.find(directory);
        if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
        parent = &found->second;
        parent_lock = lock_open(parent->opened);
        if (parent->mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
        if (parent->mode != WANI_OPEN_DIRECTORY) return {0xc0000103};
        if (!path.empty() && (path.front() == '/' || path.front() == '\\' || path.find(':') != path.npos))
            return {WANI_STATUS_INVALID_PARAMETER};
    }
    try {
        result.path = guest_path(parent ? parent->opened->path + "/" + std::string(path) : std::string(path));
    } catch (const std::invalid_argument&) { return {WANI_STATUS_INVALID_PARAMETER}; }
    if (parent && !path_contains(parent->opened->path, result.path)) return {WANI_STATUS_ACCESS_DENIED};
    if (result.path.size() > WANI_MAX_PATH_BYTES) return {WANI_STATUS_INVALID_PARAMETER};
    result.mount = select_mount(mounts_, result.path);
    if (result.mount == mounts_.size()) return {0xc000003a};
    const auto& mount = mounts_[result.mount];
    if (parent && !parent->opened->virtual_directory && parent->mount == result.mount && path_contains(parent->opened->path, result.path)) {
        result.relative = path_relative(parent->opened->path, result.path);
        result.directory = std::shared_ptr<const host::File>(parent->opened, &parent->opened->file);
    } else {
        result.relative = path_relative(mount.path, result.path);
        result.directory = mounted_[result.mount].root;
    }
    return {};
}

FileResult Files::open(std::uint32_t directory, std::string_view path, std::uint32_t open_mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!valid_open_mode(open_mode)) return {WANI_STATUS_INVALID_PARAMETER};
    Resolved resolved;
    if (const auto status = resolve(directory, path, resolved); status.status) return status;
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    if (resolved.trailing_separator && mode != WANI_OPEN_DIRECTORY && mode != WANI_OPEN_DIRECTORY_METADATA &&
        mode != WANI_CREATE_DIRECTORY && mode != WANI_OPEN_DELETE_DIRECTORY && mode != WANI_OPEN_DELETE_PATH &&
        mode != WANI_OPEN_DIRECTORY_WRITE_METADATA)
        return {0xc0000103};
    const bool create = writable_file(mode) || mode == WANI_CREATE_DIRECTORY ||
        mode == WANI_OPEN_WRITE_METADATA || mode == WANI_OPEN_DIRECTORY_WRITE_METADATA;
    const bool remove = mode == WANI_OPEN_DELETE_FILE || mode == WANI_OPEN_DELETE_DIRECTORY || mode == WANI_OPEN_DELETE_PATH;
    const bool node = namespace_node(resolved.path) != namespace_nodes_.size();
    if (node && mode == WANI_CREATE_DIRECTORY) return {0xc0000035};
    if (node && (remove || (open_mode & (WANI_CREATE_DELETE_ACCESS | WANI_CREATE_DELETE_ON_CLOSE))))
        return {WANI_STATUS_ACCESS_DENIED};
    if (!mounts_[resolved.mount].writable && (create || remove || (open_mode & WANI_DISPOSITION_MASK)))
        return {WANI_STATUS_ACCESS_DENIED};
    if (size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    host::File file;
    bool created = false;
    bool virtual_directory = false;
    if (node && !host::equal_path(resolved.path, mounts_[resolved.mount].path)) {
        host::File existing;
        const auto queried = resolved.directory->open_metadata(resolved.relative, existing);
        if (queried && !missing_directory(queried)) return {queried};
        virtual_directory = missing_directory(queried);
        if (!queried) {
            wani_file_info info{};
            if (const auto status = existing.information(info); status.status) return status;
            virtual_directory = !(info.attributes & 0x10);
        }
    }
    if (virtual_directory && (create || (open_mode & WANI_DISPOSITION_MASK))) return {WANI_STATUS_ACCESS_DENIED};
    if (virtual_directory && mode != WANI_OPEN_DIRECTORY && mode != WANI_OPEN_DIRECTORY_METADATA && mode != WANI_OPEN_METADATA)
        return {0xc00000ba};
    const auto status = virtual_directory ? 0u : host::File::open_at(resolved.directory, resolved.relative, open_mode, file, &created);
    if (status) return {status};
    const auto id = next_id_++;
    auto object = std::make_shared<OpenFile>(shared_, std::move(file), std::move(resolved.path));
    object->virtual_directory = virtual_directory;
    files_.emplace(id, File{std::move(object), resolved.mount,
        mode == WANI_CREATE_DIRECTORY ? WANI_OPEN_DIRECTORY : virtual_directory && mode == WANI_OPEN_METADATA ? WANI_OPEN_DIRECTORY_METADATA : mode,
        remove || (open_mode & (WANI_CREATE_DELETE_ACCESS | WANI_CREATE_DELETE_ON_CLOSE)) != 0,
        (open_mode & WANI_CREATE_APPEND_ONLY) != 0});
    return {WANI_STATUS_SUCCESS, id | (created && (open_mode & WANI_DISPOSITION_MASK) ? WANI_OPEN_CREATED : 0)};
}

FileResult Files::read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.mode == WANI_OPEN_DIRECTORY) return {0xc00000ba}; // STATUS_FILE_IS_A_DIRECTORY
    if (found->second.mode != WANI_OPEN_READ && found->second.mode != WANI_CREATE_READ_WRITE)
        return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (!length) return {};
    return found->second.opened->file.read(offset, buffer, length);
}

FileResult Files::section(std::uint32_t id, std::uint64_t requested, std::uint32_t available,
    bool writable, host::Object& section)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    const auto& entry = found->second;
    if (entry.mode != WANI_OPEN_READ && entry.mode != WANI_CREATE_READ_WRITE) return {WANI_STATUS_ACCESS_DENIED};
    if (writable && (entry.mode != WANI_CREATE_READ_WRITE || entry.append_only ||
        !mounts_[entry.mount].writable)) return {WANI_STATUS_ACCESS_DENIED};
    if (entry.opened->stream >= 0) {
        if (entry.opened->stream != 0 || writable) return {WANI_STATUS_ACCESS_DENIED};
        return host::stdin_read_only_section(requested, available, section);
    }
    const auto& file = entry.opened->file;
    wani_file_info info{};
    if (const auto queried = file.information(info); queried.status) return queried;
    const auto bytes = requested ? requested : info.size;
    if (!bytes || (!writable && bytes > info.size)) return {WANI_STATUS_INVALID_PARAMETER};
    constexpr auto mask = WANI_VM_PAGE_BYTES - 1;
    if (bytes > (available & ~mask)) return {WANI_STATUS_QUOTA_EXCEEDED};
    // Mapped stores bypass broker writes. Charge the complete writable extent
    // once per grant and retain that charge after views and handles close.
    if (writable && (bytes > max_file_bytes_ || bytes > write_budget_)) return {WANI_STATUS_QUOTA_EXCEEDED};
    if (writable && info.links != 1) return {WANI_STATUS_ACCESS_DENIED};
    const auto status = file.section(bytes, writable, section);
    if (!status && writable) write_budget_ -= bytes;
    return {status, status ? 0 : static_cast<std::uint32_t>(bytes)};
}

FileResult Files::write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (!writable_file(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (length > write_budget_ || offset > max_file_bytes_ || length > max_file_bytes_ - offset)
        return {WANI_STATUS_QUOTA_EXCEEDED};
    if (!length) return {};
    const auto& file = found->second.opened->file;
    if (found->second.append_only) {
        // Charge against the observed append offset. The native append-only
        // handle prevents an intervening writer from turning this into an overwrite.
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
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!valid_file_copy_range(source_offset, range)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto input = files_.find(source);
    const auto output = files_.find(destination);
    if (input == files_.end() || output == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& first = input->second.opened;
    const auto& second = output->second.opened;
    const bool input_first = std::less<const OpenFile*>{}(first.get(), second.get());
    auto first_lock = lock_open(input_first ? first : second);
    std::unique_lock<std::recursive_timed_mutex> second_lock;
    if (first != second) second_lock = lock_open(input_first ? second : first);
    if ((input->second.mode != WANI_OPEN_READ && input->second.mode != WANI_CREATE_READ_WRITE) ||
        !writable_file(output->second.mode) || output->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
    if (!range.length) return {};
    if (range.length > write_budget_ || range.destination_offset > max_file_bytes_ ||
        range.length > max_file_bytes_ - range.destination_offset) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto result = input->second.opened->file.copy_range(output->second.opened->file, source_offset,
        range.destination_offset, range.length);
    if (result.value || result.status == WANI_STATUS_END_OF_FILE)
        input->second.opened->position = source_offset + result.value;
    if (result.value) output->second.opened->position = range.destination_offset + result.value;
    write_budget_ -= result.value;
    return result;
}

FileResult Files::close(std::uint32_t id)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (id == standard_.input || id == standard_.output || id == standard_.error) --inherited_count_;
    files_.erase(found);
    return {};
}

FileResult Files::duplicate(std::uint32_t id)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    const auto duplicate = next_id_++;
    files_.emplace(duplicate, found->second);
    return {WANI_STATUS_SUCCESS, duplicate};
}

FileResult Files::reopen(std::uint32_t id, std::uint32_t open_mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!valid_reopen_mode(open_mode)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto mount = found->second.mount;
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const auto source_mode = found->second.mode;
    const bool source_readable = source_mode == WANI_OPEN_READ || source_mode == WANI_CREATE_READ_WRITE;
    if (source_mode == WANI_OPEN_DIRECTORY || source_mode == WANI_OPEN_DIRECTORY_METADATA ||
        (mode == WANI_OPEN_READ && !source_readable))
        return {WANI_STATUS_ACCESS_DENIED};
    if (size() >= max_handles_ || next_id_ >= WANI_LOCAL_HANDLE_BASE) return {WANI_STATUS_TOO_MANY_OPENED_FILES};

    host::File file;
    const auto status = found->second.opened->file.reopen(open_mode, file);
    if (status) return {status};
    const auto reopened = next_id_++;
    files_.emplace(reopened, File{std::make_shared<OpenFile>(shared_, std::move(file), found->second.opened->path), mount, mode, false});
    return {WANI_STATUS_SUCCESS, reopened};
}

FileResult Files::query_file(std::uint32_t id, std::uint32_t kind, void* buffer)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (kind == WANI_FILE_POSITION) {
        std::memcpy(buffer, &found->second.opened->position, sizeof(std::uint64_t));
        return {};
    }
    const auto& file = found->second.opened->file;
    if (found->second.opened->virtual_directory)
        return virtual_metadata(found->second.opened->path, kind, buffer);
    const auto result = query_metadata(file, kind, buffer);
    return result.status ? result : map_metadata(file, found->second.opened->path, kind, buffer);
}

bool Files::scoped_identity() const
{
    return identities_ && identities_->scoped();
}

FileResult Files::map_metadata(const host::File& file, std::string_view path, std::uint32_t kind, void* buffer) const
{
    if (!scoped_identity() || (kind != WANI_FILE_IDENTITY && kind != WANI_FILE_INDEX && kind != WANI_FILE_STAT &&
        kind != WANI_FILE_SUMMARY && kind != WANI_FILE_SUMMARY_WITH_VOLUME)) return {};
    wani_file_identity identity{};
    if (const auto queried = file.identity(identity); queried.status) return queried;
    std::uint64_t index = 0;
    identities_->file(guest_volume_id(path), identity, index);
    if (kind == WANI_FILE_IDENTITY) std::memcpy(buffer, &identity, sizeof(identity));
    else if (kind == WANI_FILE_INDEX) std::memcpy(buffer, &index, sizeof(index));
    else if (kind == WANI_FILE_STAT) {
        auto& stat = *static_cast<wani_file_stat*>(buffer);
        stat.identity = identity;
        stat.index = index;
    } else {
        auto& summary = *static_cast<wani_file_summary*>(buffer);
        summary.index = index;
        if (kind == WANI_FILE_SUMMARY_WITH_VOLUME) summary.serial = static_cast<std::uint32_t>(identity.volume);
    }
    return {};
}

FileResult Files::query_volume(std::uint32_t id, std::uint32_t kind, void* buffer)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    const auto& file = found->second.opened->virtual_directory ? *mounted_[found->second.mount].root : found->second.opened->file;
    switch (kind) {
    case WANI_VOLUME_WRITABLE: {
        const std::uint32_t writable = mounts_[found->second.mount].writable;
        std::memcpy(buffer, &writable, sizeof(writable));
        return {};
    }
    case WANI_VOLUME_SERIAL:
        if (scoped_identity()) {
            const auto serial = static_cast<std::uint32_t>(identities_->volume(guest_volume_id(mounts_[found->second.mount].path)));
            std::memcpy(buffer, &serial, sizeof(serial));
            return {};
        }
        return query_record(buffer, file, &host::File::volume_serial);
    case WANI_VOLUME_FILESYSTEM: return query_record(buffer, file, &host::File::filesystem);
    case WANI_VOLUME_SPACE: return query_record(buffer, file, &host::File::volume_space);
    case WANI_VOLUME_SECTORS: return query_record(buffer, file, &host::File::volume_sectors);
    case WANI_VOLUME_DEVICE: return query_record(buffer, file, &host::File::volume_device);
    case WANI_VOLUME_ATTRIBUTES: {
        const auto result = query_volume_attributes(file, buffer);
        if (!result.status && scoped_identity()) static_cast<wani_volume_attributes*>(buffer)->serial =
            static_cast<std::uint32_t>(identities_->volume(guest_volume_id(mounts_[found->second.mount].path)));
        return result;
    }
    }
    return {WANI_STATUS_INVALID_PARAMETER};
}

FileResult Files::path_information(std::uint32_t directory, std::string_view path, std::uint32_t kind, void* result)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    Resolved resolved;
    if (const auto status = resolve(directory, path, resolved); status.status) return status;
    if (resolved.trailing_separator && !resolved.relative.empty()) resolved.relative += '/';
    const auto queried = path_metadata(*resolved.directory, resolved.relative, resolved.path, kind, result);
    if (namespace_node(resolved.path) != namespace_nodes_.size()) {
        if (missing_directory(queried.status)) return virtual_metadata(resolved.path, kind, result);
        if (!queried.status) {
            wani_file_info info{};
            const auto checked = path_metadata(*resolved.directory, resolved.relative, resolved.path, WANI_FILE_BASIC, &info);
            if (checked.status) return checked;
            if (!(info.attributes & 0x10)) return virtual_metadata(resolved.path, kind, result);
        }
    }
    return queried;
}

FileResult Files::path_metadata(const host::File& directory, std::string_view relative, std::string_view path,
    std::uint32_t kind, void* buffer) const
{
    if (!metadata_size(Operation::path_info, kind)) return {WANI_STATUS_INVALID_PARAMETER};
    host::File file;
    if (const auto status = directory.open_metadata(relative, file)) return {status};
    const auto queried = query_metadata(file, kind, buffer);
    return queried.status ? queried : map_metadata(file, path, kind, buffer);
}

FileResult Files::normalized_name(std::uint32_t id, void* buffer, std::uint32_t capacity)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    const auto& file = found->second;
    if (file.opened->virtual_directory) {
        auto path = file.opened->path.substr(guest_root_length(file.opened->path) - 1);
        std::replace(path.begin(), path.end(), '/', '\\');
        const auto name = host::directory_pattern(path);
        const auto bytes = static_cast<std::uint32_t>(name.size() * 2);
        const auto copied = (std::min)(bytes, capacity);
        if (copied) std::memcpy(buffer, name.data(), copied);
        return {copied == bytes ? 0u : WANI_STATUS_BUFFER_OVERFLOW, bytes};
    }
    return file.opened->file.normalized_name(*mounted_[file.mount].root, mounts_[file.mount].path.substr(guest_root_length(mounts_[file.mount].path) - 1), buffer, capacity);
}

FileResult Files::set_size(std::uint32_t id, std::uint64_t size, bool allocation)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!writable_file(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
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
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return set_size(id, size, false);
}

FileResult Files::allocate(std::uint32_t id, std::uint64_t size)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return set_size(id, size, true);
}

FileResult Files::set_sparse(std::uint32_t id, bool enabled)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!writable_file(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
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
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!valid_zero_range(begin, end)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!writable_file(found->second.mode) || found->second.append_only) return {WANI_STATUS_ACCESS_DENIED};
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
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!valid_allocation_query(offset, length, capacity)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (found->second.mode != WANI_OPEN_READ && found->second.mode != WANI_CREATE_READ_WRITE)
        return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.allocated_ranges(offset, length, buffer, capacity);
}

FileResult Files::flush(std::uint32_t id, std::uint32_t mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!writable_file(found->second.mode)) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.flush(mode);
}

FileResult Files::lock_range(std::uint32_t id, std::uint64_t offset, std::uint64_t length, std::uint32_t mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!valid_lock_mode(mode) || !valid_lock_range(offset, length)) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    const auto& file = found->second;
    if (file.mode != WANI_OPEN_READ && !writable_file(file.mode)) return {WANI_STATUS_ACCESS_DENIED};

    auto& opened = *file.opened;
    std::lock_guard<std::recursive_mutex> quota_lock(shared_->mutex);
    if (mode == WANI_UNLOCK) {
        if (!opened.locks) return {0xc000007eu}; // STATUS_RANGE_NOT_LOCKED
    } else if (shared_->locks == shared_->lock_limit) {
        return {WANI_STATUS_QUOTA_EXCEEDED};
    }
    const auto result = opened.file.lock_range(offset, length, mode);
    if (!result.status) {
        if (mode == WANI_UNLOCK) {
            --opened.locks;
            --shared_->locks;
        } else {
            ++opened.locks;
            ++shared_->locks;
        }
    }
    return result;
}

FileResult Files::set_delete_pending(std::uint32_t id, std::uint32_t mode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (mode > WANI_DELETE_ON_OPEN_RELEASE) return {WANI_STATUS_INVALID_PARAMETER};
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    if (namespace_node(found->second.opened->path) != namespace_nodes_.size()) return {WANI_STATUS_ACCESS_DENIED};
    return found->second.opened->file.set_delete_pending(mode);
}

FileResult Files::rename(std::uint32_t id, std::string_view path, bool replace)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (!found->second.delete_access) return {WANI_STATUS_ACCESS_DENIED};
    if (namespace_node(found->second.opened->path) != namespace_nodes_.size()) return {WANI_STATUS_ACCESS_DENIED};
    Resolved resolved;
    if (const auto status = resolve(0, path, resolved); status.status) return status;
    if (resolved.mount != found->second.mount) return {0xc00000d4}; // STATUS_NOT_SAME_DEVICE
    if (namespace_node(resolved.path) != namespace_nodes_.size()) return {WANI_STATUS_ACCESS_DENIED};
    if (resolved.path == mounts_[resolved.mount].path) return {WANI_STATUS_ACCESS_DENIED};
    const auto result = found->second.opened->file.rename(*mounted_[resolved.mount].root, resolved.relative, replace);
    if (!result.status) {
        found->second.opened->path = resolved.path;
    }
    return result;
}

FileResult Files::set_basic(std::uint32_t id, const wani_file_basic_update& update)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if ((!writable_file(found->second.mode) && found->second.mode != WANI_OPEN_WRITE_METADATA &&
        found->second.mode != WANI_OPEN_DIRECTORY_WRITE_METADATA) || found->second.append_only)
        return {WANI_STATUS_ACCESS_DENIED};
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
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto object_lock = lock_open(found->second.opened);
    if (found->second.opened->stream >= 0) return {0xc0000010};
    if (found->second.mode == WANI_OPEN_DIRECTORY_METADATA) return {WANI_STATUS_ACCESS_DENIED};
    if (found->second.mode != WANI_OPEN_DIRECTORY) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
    if (!valid_directory_query(options, mask_bytes, capacity))
        return {WANI_STATUS_INVALID_PARAMETER};
    // Decode unaligned UTF-16 code units without creating a native string.
    const auto bytes = static_cast<const unsigned char*>(mask);
    for (std::uint32_t index = 0; index < mask_bytes; index += 2) {
        const auto character = static_cast<std::uint16_t>(bytes[index] | (bytes[index + 1] << 8));
        if (character < 32 || character == '/' || character == '\\' || character == ':')
            return {WANI_STATUS_INVALID_PARAMETER};
    }
    return merged_directory(found->second, options, mask, mask_bytes, buffer, capacity);
}

FileResult Files::merged_directory(File& entry, std::uint32_t options, const void* mask,
    std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity)
{
    auto& opened = *entry.opened;
    const auto children = namespace_children(opened.path);
    if (children.empty() && !opened.virtual_directory && !scoped_identity())
        return opened.file.query_directory(options, mask, mask_bytes, buffer, capacity);
    const bool peek = (options & (WANI_DIRECTORY_PEEK | WANI_DIRECTORY_PEEK_NEXT)) != 0;
    auto& search = peek ? opened.peek : opened.search;
    if ((options & WANI_DIRECTORY_PEEK_NEXT) && !search.initialized) return {WANI_STATUS_INVALID_PARAMETER};
    if (!search.initialized || (options & (WANI_DIRECTORY_RESTART | WANI_DIRECTORY_PEEK))) {
        if (mask_bytes || !search.initialized || (options & WANI_DIRECTORY_PEEK)) {
            search.mask.resize(mask_bytes / 2);
            if (mask_bytes) std::memcpy(search.mask.data(), mask, mask_bytes);
        }
        search.next = 0;
        search.native_started = search.returned = search.exhausted = false;
        search.initialized = true;
    }
    const auto join = [&](std::string_view name) {
        return opened.path + (opened.path.back() == '/' ? "" : "/") + std::string(name);
    };
    auto output = static_cast<unsigned char*>(buffer);
    std::uint32_t bytes = 0;
    auto next = search.next;
    for (; next < children.size(); ++next) {
        const auto& name = children[next];
        if (!host::directory_match(search.mask, name)) continue;
        const auto wide = host::directory_pattern(name);
        const auto name_bytes = static_cast<std::uint32_t>(wide.size() * 2);
        const auto size = wani_directory_entry_bytes(name_bytes);
        if (size > capacity - bytes) break;
        wani_file_stat facts{};
        if (const auto queried = path_information(0, join(name), WANI_FILE_STAT, &facts); queried.status) return queried;
        wani_directory_entry record{};
        record.creation_time = facts.info.creation_time;
        record.access_time = facts.info.access_time;
        record.write_time = facts.info.write_time;
        record.change_time = facts.info.change_time;
        record.size = facts.info.size;
        record.allocation_size = facts.info.allocation_size;
        record.index = facts.index;
        std::memcpy(record.id, facts.identity.file, sizeof(record.id));
        record.attributes = facts.info.attributes;
        record.name_bytes = static_cast<std::uint16_t>(name_bytes);
        std::memcpy(output + bytes, &record, sizeof(record));
        std::memcpy(output + bytes + sizeof(record), wide.data(), name_bytes);
        std::memset(output + bytes + sizeof(record) + name_bytes, 0, size - sizeof(record) - name_bytes);
        bytes += size;
    }
    search.next = next;
    if (bytes) { search.returned = true; return {0, bytes}; }
    if (opened.virtual_directory) {
        const auto status = search.returned || search.exhausted ? 0x80000006u : 0xc000000fu;
        search.exhausted = true;
        return {status};
    }
    for (;;) {
        const auto flags = search.native_started ? (peek ? WANI_DIRECTORY_PEEK_NEXT : 0u) :
            (peek ? WANI_DIRECTORY_PEEK : WANI_DIRECTORY_RESTART);
        const auto result = opened.file.query_directory(flags,
            search.native_started ? nullptr : search.mask.data(),
            search.native_started ? 0 : static_cast<std::uint32_t>(search.mask.size() * 2), buffer, capacity);
        search.native_started = true;
        if (result.status) {
            if (result.status == 0xc000000f && search.returned) return {0x80000006u};
            return result;
        }
        bytes = 0;
        for (std::uint32_t offset = 0; offset < result.value;) {
            wani_directory_entry record;
            std::memcpy(&record, output + offset, sizeof(record));
            const auto name = host::directory_name(reinterpret_cast<const std::uint16_t*>(output + offset + sizeof(record)), record.name_bytes / 2);
            const auto size = wani_directory_entry_bytes(record.name_bytes);
            const bool hidden = std::any_of(children.begin(), children.end(), [&](const auto& child) {
                return host::equal_path(child, name);
            });
            if (!hidden) {
                std::memmove(output + bytes, output + offset, size);
                if (scoped_identity()) {
                    wani_file_identity identity{};
                    if (const auto queried = opened.file.identity(identity); queried.status) return queried;
                    std::memcpy(identity.file, record.id, sizeof(identity.file));
                    identities_->file(guest_volume_id(opened.path), identity, record.index);
                    std::memcpy(record.id, identity.file, sizeof(record.id));
                    std::memcpy(output + bytes, &record, sizeof(record));
                }
                bytes += size;
            }
            offset += size;
        }
        if (bytes) { search.returned = true; return {0, bytes}; }
    }
}
}
