// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/files.hpp"
#include "namespace.hpp"
#include <cstdint>
#include <memory>
#include <string_view>
#include <unordered_map>
#include "common/guest_abi.h"

namespace wani {
struct FileCopyRange;

class Files {
public:
    Files(std::vector<Mount> mounts,
        std::uint32_t max_handles, std::uint64_t write_budget, bool redirected = false, bool console = false);
    wani_standard_handles standard_handles() const { return standard_; }
    FileResult io_read(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult io_write(std::uint32_t id, std::uint32_t mode, std::uint64_t offset, const void* buffer, std::uint32_t length);
    FileResult terminal_read(std::uint32_t id, std::uint32_t encoding, void* buffer, std::uint32_t length);
    FileResult terminal_write(std::uint32_t id, std::uint32_t encoding, const void* buffer, std::uint32_t length);
    FileResult terminal_query(std::uint32_t id, std::uint32_t kind, void* buffer);
    FileResult query(std::uint32_t id, std::uint32_t domain, std::uint32_t kind, void* buffer);
    FileResult open(std::uint32_t directory, std::string_view path, std::uint32_t mode);
    FileResult read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult read_only_section(std::uint32_t id, std::uint64_t requested, std::uint32_t available,
        host::Object& section) const;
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
private:
    FileResult set_size(std::uint32_t id, std::uint64_t size, bool allocation);
    struct OpenFile {
        host::File file;
        std::uint32_t locks = 0;
        int stream = -1;
        std::uint64_t position = 0;
    };
    struct File {
        std::shared_ptr<OpenFile> opened;
        std::size_t mount;
        std::uint32_t mode;
        bool delete_access;
        bool append_only = false;
        std::string path;
    };
    struct Mounted {
        std::shared_ptr<host::File> root;
        std::shared_ptr<host::File> anchor;
    };
    struct Resolved {
        std::size_t mount;
        std::string path;
        std::string relative;
        std::shared_ptr<const host::File> directory;
        bool trailing_separator;
    };
    FileResult resolve(std::uint32_t directory, std::string_view path, Resolved& result) const;
    std::vector<Mount> mounts_;
    std::vector<Mounted> mounted_;
    std::unordered_map<std::uint32_t, File> files_;
    std::uint32_t max_handles_;
    std::uint32_t next_id_ = 1;
    wani_standard_handles standard_{};
    std::size_t inherited_count_ = 0;
    bool redirected_, console_;
    std::uint64_t stream_budget_;
    std::uint32_t lock_count_ = 0;
    std::uint64_t write_budget_;
    std::uint64_t max_file_bytes_;
};
}
