// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/files.hpp"
#include "host/async.hpp"
#include "host/channel.hpp"
#include "host/cancellation.hpp"
#include "namespace.hpp"
#include <cstdint>
#include <algorithm>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include "common/guest_abi.h"

namespace wani {
namespace host { class ResourceIdentity; }
struct FileCopyRange;
struct StandardStreams {
    bool input = true;
    bool output = true;
    bool error = true;
};

class Files {
public:
    Files(std::vector<Mount> mounts,
        std::uint32_t max_handles, std::uint64_t write_budget, StandardStreams streams = {},
        std::shared_ptr<host::Cancellation> cancellation = nullptr,
        std::shared_ptr<host::ResourceIdentity> identities = nullptr);
    ~Files();
    FileResult submit(std::uint32_t id, bool writing, bool append, std::uint64_t offset,
        const void* input, std::uint32_t length, const host::Object& event);
    FileResult collect(std::uint32_t ticket, bool cancel, void* output, std::uint32_t capacity, std::uint32_t& bytes);
    void drain();
    FileResult inherit_from(const Files& parent, const std::vector<std::uint32_t>& handles);
    wani_standard_handles standard_handles() const { return standard_; }
    FileResult io_read(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult io_write(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, const void* buffer, std::uint32_t length);
    FileResult seek(std::uint32_t id, std::uint64_t position);
    FileResult cancel_input();
    FileResult terminal_read(std::uint32_t id, std::uint32_t encoding, void* buffer, std::uint32_t length);
    FileResult terminal_write(std::uint32_t id, std::uint32_t encoding, const void* buffer, std::uint32_t length);
    FileResult terminal_query(std::uint32_t id, std::uint32_t kind, void* buffer);
    FileResult terminal_set_attributes(std::uint32_t id, std::uint16_t attributes);
    FileResult terminal_set_mode(std::uint32_t id, std::uint32_t mode);
    std::uint32_t console_access() const { return console_access_; }
    void detach_console() { console_access_ = 0; }
    FileResult console_title(std::uint32_t mode, void* buffer, std::uint32_t bytes, std::uint32_t& transferred);
    FileResult query(std::uint32_t id, std::uint32_t domain, std::uint32_t kind, void* buffer);
    FileResult open(std::uint32_t directory, std::string_view path, std::uint32_t mode);
    FileResult read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult section(std::uint32_t id, std::uint64_t requested, std::uint32_t available,
        bool writable, host::Object& section);
    FileResult write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length);
    FileResult copy_range(std::uint32_t source, std::uint32_t destination, std::uint64_t source_offset,
        const FileCopyRange& range);
    FileResult close(std::uint32_t id);
    FileResult duplicate(std::uint32_t id);
    FileResult reopen(std::uint32_t id, std::uint32_t mode);
    FileResult query_file(std::uint32_t id, std::uint32_t kind, void* buffer);
    FileResult query_volume(std::uint32_t id, std::uint32_t kind, void* buffer);
    FileResult path_information(std::uint32_t directory, std::string_view path, std::uint32_t kind, void* result);
    FileResult normalized_name(std::uint32_t id, void* buffer, std::uint32_t capacity);
    FileResult resize(std::uint32_t id, std::uint64_t size);
    FileResult allocate(std::uint32_t id, std::uint64_t size);
    FileResult set_sparse(std::uint32_t id, bool enabled);
    FileResult zero_range(std::uint32_t id, std::uint64_t begin, std::uint64_t end);
    FileResult allocated_ranges(std::uint32_t id, std::uint64_t offset, std::uint64_t length,
        void* buffer, std::uint32_t capacity);
    FileResult flush(std::uint32_t id, std::uint32_t mode = 0);
    FileResult lock_range(std::uint32_t id, std::uint64_t offset, std::uint64_t length, std::uint32_t mode);
    FileResult set_basic(std::uint32_t id, const wani_file_basic_update& update);
    FileResult set_delete_pending(std::uint32_t id, std::uint32_t mode);
    FileResult rename(std::uint32_t id, std::string_view path, bool replace = false);
    FileResult query_directory(std::uint32_t id, std::uint32_t options,
        const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity);
    std::size_t size() const noexcept { return files_.size() - inherited_count_; }
    void handle_limit(std::uint32_t limit) { max_handles_ = limit; }
    void grant_write_budget(std::uint64_t bytes) {
        stream_budget_ += bytes;
        write_budget_ += bytes;
        max_file_bytes_ = (std::max)(max_file_bytes_, write_budget_);
    }
    bool reserve_write_budget(std::uint64_t bytes) {
        if (bytes > remaining_write_budget()) return false;
        stream_budget_ -= bytes;
        write_budget_ -= bytes;
        return true;
    }
    std::uint64_t remaining_write_budget() const noexcept { return (std::min)(stream_budget_, write_budget_); }
private:
    struct SharedState {
        explicit SharedState(std::uint32_t maximum) : lock_limit(maximum) {}
        std::recursive_mutex mutex;
        std::unique_ptr<host::AsyncPort> port;
        std::uint32_t locks = 0;
        std::uint32_t lock_limit;
    };
    // Session locks protect grants. Open locks protect shared positions and
    // native operations. The family lock protects port creation and range-lock accounting.
    std::shared_ptr<SharedState> shared_;
    std::uint32_t console_access_ = 0;
    mutable std::recursive_mutex mutex_;
    FileResult set_size(std::uint32_t id, std::uint64_t size, bool allocation);
    struct DirectorySearch {
        std::vector<std::uint16_t> mask;
        std::size_t next = 0;
        bool initialized = false, native_started = false, returned = false, exhausted = false;
    };
    struct OpenFile {
        explicit OpenFile(std::shared_ptr<SharedState> owner) : state(std::move(owner)) {}
        OpenFile(std::shared_ptr<SharedState> owner, host::File value, std::string name)
            : state(std::move(owner)), file(std::move(value)), path(std::move(name)) {}
        ~OpenFile()
        {
            file = host::File{};
            std::lock_guard<std::recursive_mutex> lock(state->mutex);
            state->locks -= locks;
        }
        std::recursive_timed_mutex mutex;
        std::shared_ptr<SharedState> state;
        host::File file;
        bool attached = false;
        std::string path;
        std::uint32_t locks = 0;
        int stream = -1;
        bool virtual_directory = false;
        DirectorySearch search, peek;
        std::uint64_t position = 0;
    };
    struct Pending {
        std::shared_ptr<OpenFile> open;
        std::unique_ptr<host::AsyncTransfer> transfer;
        std::uint32_t length;
        bool writing;
    };
    std::unordered_map<std::uint32_t, Pending> pending_;
    std::uint32_t next_ticket_ = 1;
    std::unique_lock<std::recursive_timed_mutex> lock_open(const std::shared_ptr<OpenFile>& file) const;
    std::shared_ptr<host::Cancellation> cancellation_;
    std::shared_ptr<host::ResourceIdentity> identities_;
    bool scoped_identity() const;
    FileResult map_metadata(const host::File& file, std::string_view path, std::uint32_t kind, void* buffer) const;
    FileResult path_metadata(const host::File& directory, std::string_view relative, std::string_view path,
        std::uint32_t kind, void* buffer) const;
    struct File {
        std::shared_ptr<OpenFile> opened;
        std::size_t mount;
        std::uint32_t mode;
        bool delete_access;
        bool append_only = false;
    };
    struct Mounted {
        std::shared_ptr<host::File> root;
    };
    struct Resolved {
        std::size_t mount;
        std::string path;
        std::string relative;
        std::shared_ptr<const host::File> directory;
        bool trailing_separator;
    };
    FileResult resolve(std::uint32_t directory, std::string_view path, Resolved& result) const;
    std::size_t namespace_node(std::string_view path) const;
    std::vector<std::string> namespace_children(std::string_view path) const;
    FileResult virtual_metadata(std::string_view path, std::uint32_t kind, void* result) const;
    FileResult merged_directory(File& entry, std::uint32_t options, const void* mask,
        std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity);
    std::vector<Mount> mounts_;
    std::vector<std::string> namespace_nodes_;
    std::vector<Mounted> mounted_;
    std::unordered_map<std::uint32_t, File> files_;
    std::uint32_t max_handles_;
    std::uint32_t next_id_ = 1;
    wani_standard_handles standard_{};
    std::size_t inherited_count_ = 0;
    std::unique_ptr<host::InputRead> input_read_;
    std::uint64_t stream_budget_;
    std::uint64_t write_budget_;
    std::uint64_t max_file_bytes_;
};
}
