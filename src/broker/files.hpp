// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/files.hpp"
#include <cstdint>
#include <memory>
#include <string_view>
#include <unordered_map>
#include "common/guest_abi.h"

namespace wani {

class Files {
public:
    Files(const std::filesystem::path& input, const std::filesystem::path& output,
        std::uint32_t max_handles, std::uint64_t write_budget);
    FileResult open(std::uint32_t directory, std::string_view path, std::uint32_t mode);
    FileResult read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length);
    FileResult close(std::uint32_t id);
    FileResult duplicate(std::uint32_t id);
    FileResult reopen(std::uint32_t id, std::uint32_t mode);
    FileResult information(std::uint32_t id, wani_file_info& info);
    FileResult path_information(std::uint32_t directory, std::string_view path, wani_file_info& info);
    FileResult identity(std::uint32_t id, wani_file_identity& result);
    FileResult index(std::uint32_t id, std::uint64_t& result);
    FileResult volume(std::uint32_t id, wani_volume_info& result);
    FileResult filesystem(std::uint32_t id, wani_filesystem_info& result);
    FileResult volume_space(std::uint32_t id, wani_volume_space& result);
    FileResult volume_usage(std::uint32_t id, wani_volume_usage& result);
    FileResult volume_device(std::uint32_t id, wani_volume_device& result);
    FileResult volume_sectors(std::uint32_t id, wani_volume_sectors& result);
    FileResult normalized_name(std::uint32_t id, void* buffer, std::uint32_t capacity);
    FileResult storage(std::uint32_t id, std::uint32_t kind, wani_file_storage& result);
    FileResult resize(std::uint32_t id, std::uint64_t size);
    FileResult flush(std::uint32_t id);
    FileResult set_basic(std::uint32_t id, const wani_file_basic_update& update);
    FileResult set_delete_pending(std::uint32_t id, bool pending);
    FileResult rename(std::uint32_t id, std::string_view path);
    FileResult query_directory(std::uint32_t id, std::uint32_t options,
        const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity);
    std::size_t size() const noexcept { return files_.size(); }
private:
    struct File {
        std::shared_ptr<host::File> object;
        std::uint32_t grant;
        std::uint32_t mode;
        bool delete_access;
    };
    host::File input_;
    host::File output_;
    std::unordered_map<std::uint32_t, File> files_;
    std::uint32_t max_handles_;
    std::uint32_t next_id_ = 3;
    std::uint64_t write_budget_;
    std::uint64_t max_file_bytes_;
};
}
