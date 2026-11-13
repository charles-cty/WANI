// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "handle.hpp"
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <wani/abi.h>

namespace wani {
struct FileResult {
    std::uint32_t status = WANI_STATUS_SUCCESS;
    std::uint32_t value = 0;
};

class Files {
public:
    Files(const std::wstring& input, const std::wstring& output,
        std::uint32_t max_handles, std::uint64_t write_budget);
    FileResult open(std::uint32_t directory, std::string_view path, std::uint32_t mode);
    FileResult read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length);
    FileResult write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length);
    FileResult close(std::uint32_t id);
    FileResult information(std::uint32_t id, wani_file_info& info);
    FileResult resize(std::uint32_t id, std::uint64_t size);
    FileResult flush(std::uint32_t id);
    FileResult query_directory(std::uint32_t id, std::uint32_t options,
        const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity);
    std::size_t size() const noexcept { return files_.size(); }
private:
    struct File {
        UniqueHandle handle;
        bool writable;
        bool directory;
        std::vector<UniqueHandle> ancestors;
    };
    UniqueHandle input_;
    UniqueHandle output_;
    std::unordered_map<std::uint32_t, File> files_;
    std::uint32_t max_handles_;
    std::uint32_t next_id_ = 3;
    std::uint64_t write_budget_;
    std::uint64_t max_file_bytes_;
};
}
