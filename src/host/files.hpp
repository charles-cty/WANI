// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "object.hpp"
#include "result.hpp"
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace wani::host {
bool equal_path(std::string_view left, std::string_view right);
std::string directory_name(const std::uint16_t* name, std::uint32_t units);
std::vector<std::uint16_t> directory_pattern(std::string_view name);
bool directory_match(const std::vector<std::uint16_t>& pattern, std::string_view name);
// The broker checks rights, limits, offsets, and query arguments before calling
// I/O methods. The backend owns secure opening and native object state.
class File {
public:
    File() = default;
    bool asynchronous() const { return asynchronous_; }
    // Close the native object before releasing the directory anchors.
    ~File() { object_.reset(); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    File(File&&) noexcept = default;
    File& operator=(File&&) noexcept = default;
    static File mount_root(const std::filesystem::path& path);
    // Validation and secure resolution are one operation. Empty directory paths
    // reopen the mount root with an independent cursor. Mode is backend dispatch.
    // Failure leaves result unchanged. Success retains all authority anchors.
    std::uint32_t open(std::string_view path, std::uint32_t mode, File& result, bool* created = nullptr) const;
    static std::uint32_t open_at(std::shared_ptr<const File> directory, std::string_view path,
        std::uint32_t mode, File& result, bool* created = nullptr);
    std::uint32_t reopen(std::uint32_t mode, File& result) const;
    FileResult read(std::uint64_t offset, void* buffer, std::uint32_t length) const;
    FileResult write(std::uint64_t offset, const void* buffer, std::uint32_t length) const;
    FileResult copy_range(const File& destination, std::uint64_t source_offset,
        std::uint64_t destination_offset, std::uint32_t length) const;
    FileResult information(wani_file_info& info) const;
    std::uint32_t section(std::uint64_t bytes, bool writable, Object& result) const;
    std::uint32_t open_metadata(std::string_view path, File& result) const;
    FileResult stat(wani_file_stat& result) const;
    FileResult case_sensitivity(std::uint32_t& result) const;
    FileResult links(wani_file_links& result) const;
    FileResult identity(wani_file_identity& result) const;
    FileResult index(std::uint64_t& result) const;
    FileResult volume_serial(std::uint32_t& result) const;
    FileResult filesystem(wani_filesystem_info& result) const;
    FileResult volume_space(wani_volume_space& result) const;
    FileResult volume_sectors(wani_volume_sectors& result) const;
    FileResult volume_device(wani_volume_device& result) const;
    FileResult normalized_name(const File& grant, std::string_view prefix, void* buffer, std::uint32_t capacity) const;
    FileResult storage(std::uint32_t kind, wani_file_storage& result) const;
    FileResult resize(std::uint64_t size) const;
    FileResult allocate(std::uint64_t size) const;
    FileResult set_sparse(bool enabled) const;
    FileResult zero_range(std::uint64_t begin, std::uint64_t end) const;
    FileResult allocated_ranges(std::uint64_t offset, std::uint64_t length, void* buffer, std::uint32_t capacity) const;
    FileResult flush(std::uint32_t mode) const;
    FileResult lock_range(std::uint64_t offset, std::uint64_t length, std::uint32_t mode) const;
    FileResult set_basic(const wani_file_basic_update& update) const;
    FileResult set_delete_pending(std::uint32_t mode) const;
    FileResult rename(const File& grant, std::string_view path, bool replace = false);
    // Produces complete directory facts for the requested search.
    FileResult query_directory(std::uint32_t options, const void* mask,
        std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity);
private:
    std::uint32_t open_path(std::string_view path, std::uint32_t mode, File& result, bool path_query,
        bool* created = nullptr) const;
    friend class AsyncPort;
    friend class AsyncTransfer;
    bool asynchronous_ = false;
    Object object_;
    std::shared_ptr<const std::vector<Object>> ancestors_;
    std::shared_ptr<const File> root_;
    Object peek_cursor_;
};
}
