// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include <winternl.h>
#include <limits>
#include <stdexcept>

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtReadFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtFlushBuffersFile(HANDLE, PIO_STATUS_BLOCK);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtSetInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

namespace wani {
namespace {
constexpr ULONG open_reparse_point = 0x00200000;
constexpr ULONG synchronous_nonalert = 0x00000020;
constexpr ULONG directory_file = 0x00000001;
constexpr ULONG non_directory_file = 0x00000040;
constexpr ULONG dont_reparse = 0x00001000;

UniqueHandle grant(const std::wstring& path)
{
    UniqueHandle handle(CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!handle) throw std::runtime_error("Cannot open directory grant");
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!GetFileInformationByHandleEx(handle.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
        !(attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        throw std::runtime_error("A grant must name an ordinary directory");
    return handle;
}

bool components(std::string_view path, std::vector<std::wstring>& result)
{
    if (path.empty() || path.size() > WANI_MAX_PATH_BYTES) return false;
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), nullptr, 0);
    if (!count) return false;
    std::wstring wide(count, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), wide.data(), count);
    std::size_t begin = 0;
    for (std::size_t index = 0; index <= wide.size(); ++index) {
        if (index != wide.size() && wide[index] != L'/' && wide[index] != L'\\') {
            const wchar_t character = wide[index];
            if (character < 32 || character == L':' || character == L'*' ||
                character == L'?' || character == L'"' || character == L'<' ||
                character == L'>' || character == L'|') return false;
            continue;
        }
        const auto part = wide.substr(begin, index - begin);
        if (part.empty() || part == L"." || part == L".." || part.size() > 255 ||
            part.back() == L'.' || part.back() == L' ') return false;
        result.push_back(part);
        begin = index + 1;
    }
    return true;
}

NTSTATUS relative_open(HANDLE parent, const std::wstring& name, bool directory,
    bool create, UniqueHandle& result)
{
    UNICODE_STRING string{};
    string.Buffer = const_cast<PWSTR>(name.data());
    string.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    string.MaximumLength = string.Length;
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &string, OBJ_CASE_INSENSITIVE | dont_reparse, parent, nullptr);
    IO_STATUS_BLOCK io{};
    HANDLE opened = nullptr;
    const ACCESS_MASK access = SYNCHRONIZE | FILE_READ_ATTRIBUTES |
        (directory ? FILE_LIST_DIRECTORY | FILE_TRAVERSE : create ? FILE_WRITE_DATA : FILE_READ_DATA);
    const auto status = NtCreateFile(&opened, access, &attributes, &io, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, create ? 2 /* FILE_CREATE */ : 1 /* FILE_OPEN */,
        synchronous_nonalert | open_reparse_point | (directory ? directory_file : non_directory_file),
        nullptr, 0);
    if (status < 0) return status;
    result.reset(opened);
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(opened, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || GetFileType(opened) != FILE_TYPE_DISK) {
        result.reset();
        return static_cast<NTSTATUS>(WANI_STATUS_ACCESS_DENIED);
    }
    return 0;
}
}

Files::Files(const std::wstring& input, const std::wstring& output,
    std::uint32_t max_handles, std::uint64_t write_budget)
    : input_(grant(input)), output_(grant(output)), max_handles_(max_handles),
      write_budget_(write_budget), max_file_bytes_(write_budget)
{
    if (!max_handles) throw std::invalid_argument("Handle limit must be positive");
}

FileResult Files::open(std::uint32_t directory, std::string_view path, std::uint32_t mode)
{
    const bool create = mode == WANI_CREATE_NEW;
    const bool is_directory = mode == WANI_OPEN_DIRECTORY;
    if ((mode != WANI_OPEN_READ && !create && !is_directory) ||
        (directory != WANI_INPUT_DIRECTORY && directory != WANI_OUTPUT_DIRECTORY))
        return {WANI_STATUS_INVALID_PARAMETER};
    if ((directory == WANI_INPUT_DIRECTORY && create) ||
        (directory == WANI_OUTPUT_DIRECTORY && !create && !is_directory)) return {WANI_STATUS_ACCESS_DENIED};
    // Keep the high pseudo-handle range available to guest process services.
    if (files_.size() >= max_handles_ || next_id_ >= 0xfffffff0u) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
    std::vector<std::wstring> parts;
    if (!(is_directory && path.empty()) && !components(path, parts)) return {WANI_STATUS_INVALID_PARAMETER};
    HANDLE parent = directory == WANI_INPUT_DIRECTORY ? input_.get() : output_.get();
    // Keep every ancestor open without delete sharing throughout resolution.
    // A concurrent rename cannot move an intermediate directory outside a grant.
    std::vector<UniqueHandle> ancestors;
    for (std::size_t index = 0; index + 1 < parts.size(); ++index) {
        UniqueHandle child;
        const auto status = relative_open(parent, parts[index], true, false, child);
        if (status < 0) return {static_cast<std::uint32_t>(status)};
        parent = child.get();
        ancestors.push_back(std::move(child));
    }
    UniqueHandle file;
    // An empty relative NT name reopens the directory object with its own cursor.
    const auto status = relative_open(parent, parts.empty() ? L"" : parts.back(), is_directory, create, file);
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    const auto id = next_id_++;
    files_.emplace(id, File{std::move(file), create, is_directory, std::move(ancestors)});
    return {WANI_STATUS_SUCCESS, id};
}

FileResult Files::read(std::uint32_t id, std::uint64_t offset, void* buffer, std::uint32_t length)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (found->second.directory) return {0xc00000ba}; // STATUS_FILE_IS_A_DIRECTORY
    if (found->second.writable) return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (!length) return {};
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    IO_STATUS_BLOCK io{};
    const auto status = NtReadFile(found->second.handle.get(), nullptr, nullptr, nullptr,
        &io, buffer, length, &position, nullptr);
    return {static_cast<std::uint32_t>(status), status >= 0 ? static_cast<std::uint32_t>(io.Information) : 0};
}

FileResult Files::write(std::uint32_t id, std::uint64_t offset, const void* buffer, std::uint32_t length)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.writable) return {WANI_STATUS_ACCESS_DENIED};
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (length > write_budget_ || offset > max_file_bytes_ || length > max_file_bytes_ - offset)
        return {WANI_STATUS_QUOTA_EXCEEDED};
    if (!length) return {};
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    IO_STATUS_BLOCK io{};
    const auto status = NtWriteFile(found->second.handle.get(), nullptr, nullptr, nullptr,
        &io, const_cast<void*>(buffer), length, &position, nullptr);
    const auto transferred = status >= 0 ? static_cast<std::uint32_t>(io.Information) : 0;
    write_budget_ -= transferred;
    return {static_cast<std::uint32_t>(status), transferred};
}

FileResult Files::close(std::uint32_t id)
{
    return {files_.erase(id) ? WANI_STATUS_SUCCESS : WANI_STATUS_INVALID_HANDLE};
}

FileResult Files::information(std::uint32_t id, wani_file_info& info)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    struct Basic { LARGE_INTEGER created, accessed, written, changed; ULONG attributes; } basic{};
    struct Standard { LARGE_INTEGER allocation, size; ULONG links; BOOLEAN deleted, directory; } standard{};
    IO_STATUS_BLOCK io{};
    auto status = NtQueryInformationFile(found->second.handle.get(), &io, &basic, sizeof(basic),
        static_cast<FILE_INFORMATION_CLASS>(4));
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    status = NtQueryInformationFile(found->second.handle.get(), &io, &standard, sizeof(standard),
        static_cast<FILE_INFORMATION_CLASS>(5));
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    info = {static_cast<std::uint64_t>(standard.size.QuadPart), static_cast<std::uint64_t>(standard.allocation.QuadPart),
        basic.created.QuadPart, basic.accessed.QuadPart, basic.written.QuadPart, basic.changed.QuadPart,
        basic.attributes, standard.links};
    return {};
}

FileResult Files::resize(std::uint32_t id, std::uint64_t size)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.writable) return {WANI_STATUS_ACCESS_DENIED};
    if (size > INT64_MAX) return {WANI_STATUS_INVALID_PARAMETER};
    if (size > max_file_bytes_) return {WANI_STATUS_QUOTA_EXCEEDED};
    wani_file_info current{};
    const auto queried = information(id, current);
    if (queried.status) return queried;
    const auto growth = size > current.size ? size - current.size : 0;
    if (growth > write_budget_) return {WANI_STATUS_QUOTA_EXCEEDED};
    LARGE_INTEGER end{};
    end.QuadPart = static_cast<LONGLONG>(size);
    IO_STATUS_BLOCK io{};
    const auto status = NtSetInformationFile(found->second.handle.get(), &io, &end, sizeof(end),
        static_cast<FILE_INFORMATION_CLASS>(20));
    if (status >= 0) write_budget_ -= growth;
    return {static_cast<std::uint32_t>(status)};
}

FileResult Files::flush(std::uint32_t id)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.writable) return {WANI_STATUS_ACCESS_DENIED};
    IO_STATUS_BLOCK io{};
    return {static_cast<std::uint32_t>(NtFlushBuffersFile(found->second.handle.get(), &io))};
}

FileResult Files::query_directory(std::uint32_t id, std::uint32_t options,
    const void* mask, std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity)
{
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    if (!found->second.directory) return {0xc0000103}; // STATUS_NOT_A_DIRECTORY
    const auto kind = options >> 8;
    if (kind != 1 && kind != 2 && kind != 3 && kind != 12) return {0xc0000003};
    if (options & ~0xff07u || mask_bytes > 510 || (mask_bytes & 1) ||
        (!(options & WANI_DIRECTORY_MASK) && mask_bytes) || capacity > WANI_MAX_TRANSFER_BYTES)
        return {WANI_STATUS_INVALID_PARAMETER};
    std::wstring pattern(mask_bytes / 2, L'\0');
    if (mask_bytes) memcpy(pattern.data(), mask, mask_bytes);
    // A mask is a single component. DOS wildcards < > " are valid here.
    for (wchar_t character : pattern)
        if (character < 32 || character == L'/' || character == L'\\' || character == L':')
            return {WANI_STATUS_INVALID_PARAMETER};
    UNICODE_STRING name{};
    name.Buffer = pattern.data();
    name.Length = name.MaximumLength = static_cast<USHORT>(mask_bytes);
    IO_STATUS_BLOCK io{};
    memset(buffer, 0, capacity); // Do not expose host padding in NT records.
    const auto status = static_cast<std::uint32_t>(NtQueryDirectoryFile(found->second.handle.get(),
        nullptr, nullptr, nullptr, &io, buffer, capacity, static_cast<FILE_INFORMATION_CLASS>(kind),
        (options & WANI_DIRECTORY_SINGLE) != 0, options & WANI_DIRECTORY_MASK ? &name : nullptr,
        (options & WANI_DIRECTORY_RESTART) != 0));
    const auto bytes = status == 0 || status == 0x80000005 ? static_cast<std::uint32_t>(io.Information) : 0;
    if (bytes > capacity) throw std::runtime_error("Invalid NT directory result size");
    return {status, bytes};
}
}
