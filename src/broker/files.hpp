// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/files.hpp"
#include <cstdint>
#include <memory>
#include <string_view>
#include <unordered_map>
#include "common/guest_abi.h"

namespace wani {
struct FileCopyRange;

class Files {
public:
    Files(const std::filesystem::path& input, const std::filesystem::path& output,
        std::uint32_t max_handles, std::uint64_t write_budget);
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
    FileResult path_information_at(std::uint32_t directory, std::string_view path, std::uint32_t kind, void* result);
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
    std::size_t size() const noexcept { return files_.size(); }
private:
    FileResult set_size(std::uint32_t id, std::uint64_t size, bool allocation);
    struct OpenFile {
        host::File file;
        std::uint32_t locks = 0;
    };
    struct File {
        std::shared_ptr<OpenFile> opened;
        std::uint32_t grant;
        std::uint32_t mode;
        bool delete_access;
        bool append_only = false;
        std::size_t path_bytes = 0;
    };
    host::File input_;
    host::File output_;
    std::unordered_map<std::uint32_t, File> files_;
    std::uint32_t max_handles_;
    std::uint32_t next_id_ = 3;
    std::uint32_t lock_count_ = 0;
    std::uint64_t write_budget_;
    std::uint64_t max_file_bytes_;
};
}
