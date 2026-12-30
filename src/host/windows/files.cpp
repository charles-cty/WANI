// SPDX-License-Identifier: Apache-2.0
#include "host/files.hpp"
#include "common/file_modes.h"
#include "handle.hpp"
#include "native.hpp"
#include <winternl.h>
#include <winioctl.h>
#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtReadFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtCopyFileChunk(HANDLE, HANDLE, HANDLE,
    PIO_STATUS_BLOCK, ULONG, PLARGE_INTEGER, PLARGE_INTEGER, PULONG, PULONG, ULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtFlushBuffersFileEx(HANDLE, ULONG, PVOID, ULONG, PIO_STATUS_BLOCK);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtFsControlFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtLockFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
    PIO_STATUS_BLOCK, PLARGE_INTEGER, PLARGE_INTEGER, PULONG, BOOLEAN, BOOLEAN);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtUnlockFile(HANDLE, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryVolumeInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, ULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtSetInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryDirectoryFileEx(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    PLARGE_INTEGER, ULONG, ULONG, HANDLE);
extern "C" __declspec(dllimport) BOOLEAN NTAPI RtlIsNameInExpression(PUNICODE_STRING, PUNICODE_STRING, BOOLEAN, PWCH);
extern "C" __declspec(dllimport) NTSTATUS NTAPI RtlUpcaseUnicodeString(PUNICODE_STRING, const UNICODE_STRING*, BOOLEAN);

namespace wani::host {
namespace {
// Synchronous operations on an overlapped open need their own event. A
// null APC context keeps these stack records off the completion port.
class InlineIo {
public:
    explicit InlineIo(bool asynchronous)
    {
        if (asynchronous) {
            event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!event_) throw std::runtime_error("Cannot create file operation event");
        }
    }
    HANDLE event() const { return event_.get(); }
    NTSTATUS finish(NTSTATUS status, const IO_STATUS_BLOCK& io) const
    {
        if (status != 0x103) return status;
        if (WaitForSingleObject(event(), INFINITE) != WAIT_OBJECT_0)
            throw std::runtime_error("Cannot wait for file operation");
        return io.Status;
    }
private:
    UniqueHandle event_;
};

std::wstring wide_path(std::string_view value)
{
    if (value.empty()) return {};
    const int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (!units) throw std::invalid_argument("Invalid UTF-8 guest path");
    std::wstring result(units, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), units);
    return result;
}
}
bool equal_path(std::string_view left, std::string_view right)
{
    const auto a = wide_path(left), b = wide_path(right);
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
std::string directory_name(const std::uint16_t* name, std::uint32_t units)
{
    const auto wide = reinterpret_cast<const wchar_t*>(name);
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, static_cast<int>(units), nullptr, 0, nullptr, nullptr);
    if (!bytes) throw std::runtime_error("Invalid directory name");
    std::string result(bytes, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, static_cast<int>(units), result.data(), bytes, nullptr, nullptr);
    return result;
}
std::vector<std::uint16_t> directory_pattern(std::string_view name)
{
    const auto wide = wide_path(name);
    return {wide.begin(), wide.end()};
}
bool directory_match(const std::vector<std::uint16_t>& pattern, std::string_view name)
{
    if (pattern.empty()) return true;
    auto wide = wide_path(name);
    UNICODE_STRING expression{}, upper{}, candidate{};
    expression.Buffer = reinterpret_cast<PWCH>(const_cast<std::uint16_t*>(pattern.data()));
    expression.Length = expression.MaximumLength = static_cast<USHORT>(pattern.size() * 2);
    candidate.Buffer = wide.data();
    candidate.Length = candidate.MaximumLength = static_cast<USHORT>(wide.size() * 2);
    if (RtlUpcaseUnicodeString(&upper, &expression, TRUE) < 0)
        throw std::runtime_error("Cannot allocate directory search expression");
    const bool result = RtlIsNameInExpression(&upper, &candidate, TRUE, nullptr) != 0;
    RtlFreeUnicodeString(&upper);
    return result;
}
namespace {
constexpr ULONG open_reparse_point = 0x00200000;
constexpr ULONG synchronous_nonalert = 0x00000020;
constexpr ULONG directory_file = 0x00000001;
constexpr ULONG non_directory_file = 0x00000040;
constexpr ULONG delete_on_close = 0x00001000;
constexpr ULONG dont_reparse = 0x00001000;

UniqueHandle mount_root_handle(const std::filesystem::path& path)
{
    UniqueHandle handle(CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!handle) throw std::runtime_error("Cannot open mount source directory");
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!GetFileInformationByHandleEx(handle.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
        !(attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        throw std::runtime_error("A mount source must name an ordinary directory");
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

NTSTATUS relative_open(HANDLE parent, const std::wstring& name, std::uint32_t mode, ULONG type_options,
    UniqueHandle& result, std::uint32_t open_flags = 0, ACCESS_MASK metadata_access = 0, bool* created = nullptr)
{
    const bool directory = mode == WANI_OPEN_DIRECTORY || mode == WANI_CREATE_DIRECTORY;
    const bool writable = mode == WANI_CREATE_NEW || mode == WANI_CREATE_READ_WRITE;
    const auto disposition = open_flags & WANI_DISPOSITION_MASK;
    const bool remove = mode == WANI_OPEN_DELETE_FILE || mode == WANI_OPEN_DELETE_DIRECTORY ||
        mode == WANI_OPEN_DELETE_PATH;
    ULONG native_disposition = writable || mode == WANI_CREATE_DIRECTORY ? 2 /* FILE_CREATE */ : 1 /* FILE_OPEN */;
    if (disposition == WANI_OPEN_EXISTING || disposition == WANI_TRUNCATE_EXISTING) native_disposition = 1;
    if (disposition == WANI_OPEN_OR_CREATE || disposition == WANI_OVERWRITE_EXISTING)
        native_disposition = 3; // FILE_OPEN_IF. Validate the object before truncating.
    UNICODE_STRING string{};
    string.Buffer = const_cast<PWSTR>(name.data());
    string.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    string.MaximumLength = string.Length;
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &string, OBJ_CASE_INSENSITIVE | dont_reparse, parent, nullptr);
    IO_STATUS_BLOCK io{};
    HANDLE opened = nullptr;
    ACCESS_MASK access = SYNCHRONIZE | FILE_READ_ATTRIBUTES | metadata_access;
    if (directory) access |= FILE_LIST_DIRECTORY | FILE_TRAVERSE;
    if (mode == WANI_OPEN_WRITE_METADATA || mode == WANI_OPEN_DIRECTORY_WRITE_METADATA)
        access |= FILE_WRITE_ATTRIBUTES;
    if (writable) access |= (open_flags & WANI_CREATE_APPEND_ONLY) ? FILE_APPEND_DATA : FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;
    if (mode == WANI_OPEN_READ || mode == WANI_CREATE_READ_WRITE) access |= FILE_READ_DATA;
    ULONG options = open_reparse_point | type_options;
    if (!(open_flags & WANI_OPEN_ASYNC)) options |= synchronous_nonalert;
    if (native_disposition == 2 && (open_flags & WANI_CREATE_DELETE_ON_CLOSE)) options |= delete_on_close;
    if (open_flags & WANI_OPEN_WRITE_THROUGH) options |= FILE_WRITE_THROUGH;
    if (open_flags & WANI_OPEN_SEQUENTIAL) options |= FILE_SEQUENTIAL_ONLY;
    if (open_flags & WANI_OPEN_RANDOM) options |= FILE_RANDOM_ACCESS;
    if (remove || (open_flags & (WANI_CREATE_DELETE_ACCESS | WANI_CREATE_DELETE_ON_CLOSE))) access |= DELETE;
    ULONG file_attributes = (open_flags >> WANI_CREATE_ATTR_SHIFT) & WANI_CREATE_ATTRIBUTES;
    if (open_flags & WANI_CREATE_TEMPORARY) file_attributes |= FILE_ATTRIBUTE_TEMPORARY;
    if (!file_attributes) file_attributes = FILE_ATTRIBUTE_NORMAL;
    ULONG sharing = (open_flags & WANI_CREATE_NO_SHARING) ? 0 : FILE_SHARE_READ;
    if (remove) sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    if (open_flags & WANI_OPEN_SHARING) {
        sharing = 0;
        if (open_flags & WANI_OPEN_SHARE_READ) sharing |= FILE_SHARE_READ;
        if (open_flags & WANI_OPEN_SHARE_WRITE) sharing |= FILE_SHARE_WRITE;
        if (open_flags & WANI_OPEN_SHARE_DELETE) sharing |= FILE_SHARE_DELETE;
    }
    const auto status = NtCreateFile(&opened, access, &attributes, &io, nullptr,
        file_attributes, sharing, native_disposition, options, nullptr, 0);
    if (status < 0) return status;
    UniqueHandle file(opened);
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(opened, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || GetFileType(opened) != FILE_TYPE_DISK) {
        return static_cast<NTSTATUS>(WANI_STATUS_ACCESS_DENIED);
    }
    const bool new_file = io.Information == 2; // FILE_CREATED
    if ((writable || mode == WANI_OPEN_WRITE_METADATA) && !new_file) {
        FILE_STANDARD_INFO standard{};
        if (!GetFileInformationByHandleEx(opened, FileStandardInfo, &standard, sizeof(standard)))
            return static_cast<NTSTATUS>(WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX));
        if (standard.NumberOfLinks != 1) return static_cast<NTSTATUS>(WANI_STATUS_ACCESS_DENIED);
    }
    if ((disposition == WANI_OVERWRITE_EXISTING || disposition == WANI_TRUNCATE_EXISTING) && !new_file) {
        FILE_END_OF_FILE_INFO end{};
        if (!SetFileInformationByHandle(opened, FileEndOfFileInfo, &end, sizeof(end)))
            return static_cast<NTSTATUS>(WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX));
    }
    if (native_disposition != 2 && (open_flags & WANI_CREATE_DELETE_ON_CLOSE)) {
        BOOLEAN remove_on_close = TRUE;
        const auto marked = NtSetInformationFile(opened, &io, &remove_on_close, sizeof(remove_on_close),
            static_cast<FILE_INFORMATION_CLASS>(13)); // FileDispositionInformation
        if (marked < 0) return marked;
    }
    if (created) *created = new_file;
    result = std::move(file);
    return 0;
}

std::uint32_t open_parent(HANDLE& parent, const std::vector<std::wstring>& parts, std::vector<Object>& ancestors)
{
    // Keep each directory in the grant while resolving and using its children.
    // NT opens the destination directory for write access during relative rename.
    constexpr auto sharing = WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE;
    for (std::size_t index = 0; index + 1 < parts.size(); ++index) {
        UniqueHandle child;
        const auto status = static_cast<std::uint32_t>(
            relative_open(parent, parts[index], WANI_OPEN_DIRECTORY, directory_file, child, sharing));
        if (status == 0xc0000034u) return 0xc000003au; // Missing ancestor is a path error.
        if (status) return status;
        parent = child.get();
        ancestors.push_back(NativeAccess::adopt(child.release()));
    }
    return 0;
}

bool same_directory(HANDLE first, HANDLE second)
{
    if (first == second) return true;
    FILE_ID_INFO a{}, b{};
    return GetFileInformationByHandleEx(first, FileIdInfo, &a, sizeof(a)) &&
        GetFileInformationByHandleEx(second, FileIdInfo, &b, sizeof(b)) &&
        a.VolumeSerialNumber == b.VolumeSerialNumber &&
        memcmp(&a.FileId, &b.FileId, sizeof(a.FileId)) == 0;
}
}

File File::mount_root(const std::filesystem::path& path)
{
    File result;
    result.object_ = NativeAccess::adopt(mount_root_handle(path).release());
    return result;
}

std::uint32_t File::open(std::string_view path, std::uint32_t mode, File& result, bool* created) const
{
    return open_path(path, mode, result, false, created);
}

std::uint32_t File::open_at(std::shared_ptr<const File> directory, std::string_view path,
    std::uint32_t mode, File& result, bool* created)
{
    const auto status = directory->open(path, mode, result, created);
    if (!status) result.root_ = std::move(directory);
    return status;
}

std::uint32_t File::open_path(std::string_view path, std::uint32_t open_mode, File& result, bool path_query,
    bool* created) const
{
    const auto mode = open_mode & ~WANI_OPEN_FLAGS;
    const bool trailing_separator = path_query && path.size() > 1 && (path.back() == '/' || path.back() == '\\');
    if (trailing_separator) path.remove_suffix(1);
    const bool directory = mode == WANI_OPEN_DIRECTORY || mode == WANI_CREATE_DIRECTORY ||
        mode == WANI_OPEN_DIRECTORY_METADATA || mode == WANI_OPEN_DIRECTORY_WRITE_METADATA || mode == WANI_OPEN_DELETE_DIRECTORY;
    const bool root = path.empty() && (mode == WANI_OPEN_DIRECTORY || mode == WANI_OPEN_DIRECTORY_METADATA ||
        mode == WANI_OPEN_DIRECTORY_WRITE_METADATA || path_query);
    const ULONG type_options = directory || root || trailing_separator ? directory_file :
        path_query || mode == WANI_OPEN_DELETE_PATH ? 0 : non_directory_file;
    std::vector<std::wstring> parts;
    if (!root && !components(path, parts)) return WANI_STATUS_INVALID_PARAMETER;
    HANDLE parent = NativeAccess::get(object_);
    std::vector<Object> ancestors;
    if (const auto status = open_parent(parent, parts, ancestors)) return status;
    UniqueHandle file;
    const auto status = relative_open(parent, parts.empty() ? L"" : parts.back(), mode, type_options, file,
        open_mode & WANI_OPEN_FLAGS, 0, created);
    if (status < 0) return static_cast<std::uint32_t>(status);
    result.object_ = NativeAccess::adopt(file.release());
    result.asynchronous_ = (open_mode & WANI_OPEN_ASYNC) != 0;
    result.ancestors_ = ancestors.empty() ? nullptr : std::make_shared<const std::vector<Object>>(std::move(ancestors));
    result.root_.reset();
    return WANI_STATUS_SUCCESS;
}

std::uint32_t File::reopen(std::uint32_t open_mode, File& result) const
{
    UniqueHandle file;
    // An empty relative name on a file handle opens the same file object anew.
    const auto status = relative_open(NativeAccess::get(object_), L"", open_mode & ~WANI_OPEN_FLAGS,
        non_directory_file, file, open_mode & WANI_OPEN_FLAGS);
    if (status < 0) return static_cast<std::uint32_t>(status);
    result.object_ = NativeAccess::adopt(file.release());
    result.asynchronous_ = (open_mode & WANI_OPEN_ASYNC) != 0;
    result.ancestors_ = ancestors_;
    result.root_ = root_;
    return WANI_STATUS_SUCCESS;
}

FileResult File::rename(const File& grant, std::string_view path, bool replace)
{
    std::vector<std::wstring> parts;
    if (!components(path, parts)) return {WANI_STATUS_INVALID_PARAMETER};
    HANDLE parent = NativeAccess::get(grant.object_);
    std::vector<Object> ancestors;
    if (const auto status = open_parent(parent, parts, ancestors)) return {status};
    const File& source_root = root_ ? *root_ : grant;
    const HANDLE source_parent = ancestors_ ? NativeAccess::get(ancestors_->back()) : NativeAccess::get(source_root.object_);
    // A null root keeps a sibling rename independent of the parent's write sharing.
    const bool moving = !same_directory(source_parent, parent);
    auto destination = moving && !ancestors.empty() ?
        std::make_shared<const std::vector<Object>>(std::move(ancestors)) : nullptr;

    struct Rename {
        BOOLEAN replace;
        HANDLE root;
        ULONG name_bytes;
        WCHAR name[255];
    } info{};
    static_assert(offsetof(Rename, name) == offsetof(FILE_RENAME_INFO, FileName));
    info.replace = replace;
    info.root = moving ? parent : nullptr;
    info.name_bytes = static_cast<ULONG>(parts.back().size() * sizeof(WCHAR));
    memcpy(info.name, parts.back().data(), info.name_bytes);
    IO_STATUS_BLOCK io{};
    const auto status = NtSetInformationFile(NativeAccess::get(object_), &io, &info,
        (std::max)(static_cast<ULONG>(sizeof(FILE_RENAME_INFO)),
            static_cast<ULONG>(offsetof(Rename, name)) + info.name_bytes),
        static_cast<FILE_INFORMATION_CLASS>(10)); // FileRenameInformation
    if (!status && moving) {
        ancestors_ = std::move(destination);
        root_.reset();
    }
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::read(std::uint64_t offset, void* buffer, std::uint32_t length) const
{
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    IO_STATUS_BLOCK io{};
    InlineIo call(asynchronous_);
    const auto status = call.finish(NtReadFile(NativeAccess::get(object_), call.event(), nullptr, nullptr,
        &io, buffer, length, &position, nullptr), io);
    return {static_cast<std::uint32_t>(status), status >= 0 ? static_cast<std::uint32_t>(io.Information) : 0};
}

FileResult File::write(std::uint64_t offset, const void* buffer, std::uint32_t length) const
{
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    IO_STATUS_BLOCK io{};
    InlineIo call(asynchronous_);
    const auto status = call.finish(NtWriteFile(NativeAccess::get(object_), call.event(), nullptr, nullptr,
        &io, const_cast<void*>(buffer), length, &position, nullptr), io);
    const auto transferred = status >= 0 ? static_cast<std::uint32_t>(io.Information) : 0;
    return {static_cast<std::uint32_t>(status), transferred};
}

FileResult File::copy_range(const File& destination, std::uint64_t source_offset,
    std::uint64_t destination_offset, std::uint32_t length) const
{
    if (asynchronous_ || destination.asynchronous_) return {0xc00000bbu};
    LARGE_INTEGER source_position{}, destination_position{};
    source_position.QuadPart = static_cast<LONGLONG>(source_offset);
    destination_position.QuadPart = static_cast<LONGLONG>(destination_offset);
    IO_STATUS_BLOCK io{};
    const auto status = NtCopyFileChunk(NativeAccess::get(object_), NativeAccess::get(destination.object_),
        nullptr, &io, length, &source_position, &destination_position, nullptr, nullptr, 0);
    if (io.Information > length) throw std::runtime_error("Invalid file copy byte count");
    return {static_cast<std::uint32_t>(status), static_cast<std::uint32_t>(io.Information)};
}

FileResult File::information(wani_file_info& info) const
{
    struct Basic { LARGE_INTEGER created, accessed, written, changed; ULONG attributes; } basic{};
    struct Standard { LARGE_INTEGER allocation, size; ULONG links; BOOLEAN deleted, directory; } standard{};
    IO_STATUS_BLOCK io{};
    auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &basic, sizeof(basic),
        static_cast<FILE_INFORMATION_CLASS>(4));
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    status = NtQueryInformationFile(NativeAccess::get(object_), &io, &standard, sizeof(standard),
        static_cast<FILE_INFORMATION_CLASS>(5));
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    info = {static_cast<std::uint64_t>(standard.size.QuadPart), static_cast<std::uint64_t>(standard.allocation.QuadPart),
        basic.created.QuadPart, basic.accessed.QuadPart, basic.written.QuadPart, basic.changed.QuadPart,
        basic.attributes, standard.links};
    return {};
}

std::uint32_t File::section(std::uint64_t bytes, bool writable, Object& result) const
{
    LARGE_INTEGER size{};
    size.QuadPart = static_cast<LONGLONG>(bytes);
    HANDLE section = nullptr;
    const auto access = SECTION_MAP_READ | (writable ? SECTION_MAP_WRITE : 0);
    const auto status = NtCreateSection(&section, access, nullptr, &size,
        writable ? PAGE_READWRITE : PAGE_READONLY, SEC_COMMIT, NativeAccess::get(object_));
    if (status < 0) return static_cast<std::uint32_t>(status);
    result = NativeAccess::adopt(section);
    return WANI_STATUS_SUCCESS;
}

std::uint32_t read_only_file_section(HANDLE source, std::uint64_t bytes, Object& result)
{
    LARGE_INTEGER size{};
    size.QuadPart = static_cast<LONGLONG>(bytes);
    HANDLE section = nullptr;
    const auto status = NtCreateSection(&section, SECTION_MAP_READ, nullptr, &size, PAGE_READONLY, SEC_COMMIT,
        source);
    if (status < 0) return static_cast<std::uint32_t>(status);
    result = NativeAccess::adopt(section);
    return WANI_STATUS_SUCCESS;
}

FileResult File::links(wani_file_links& result) const
{
    wani_file_links info{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &info, sizeof(info),
        static_cast<FILE_INFORMATION_CLASS>(54)); // FileStandardLinkInformation
    if (!status) {
        info.reserved = 0;
        result = info;
    }
    return {static_cast<std::uint32_t>(status)};
}

std::uint32_t File::open_metadata(std::string_view path, File& result) const
{
    if (path.size() > WANI_MAX_PATH_BYTES) return WANI_STATUS_INVALID_PARAMETER;
    return open_path(path, WANI_OPEN_METADATA, result, true);
}

FileResult File::stat(wani_file_stat& result) const
{
    FILE_STAT_BASIC_INFORMATION info{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &info,
        sizeof(info), static_cast<FILE_INFORMATION_CLASS>(77)); // FileStatBasicInformation
    if (status) return {static_cast<std::uint32_t>(status)};
    result.info = {static_cast<std::uint64_t>(info.EndOfFile.QuadPart),
        static_cast<std::uint64_t>(info.AllocationSize.QuadPart), info.CreationTime.QuadPart,
        info.LastAccessTime.QuadPart, info.LastWriteTime.QuadPart, info.ChangeTime.QuadPart,
        info.FileAttributes, info.NumberOfLinks};
    result.identity.volume = static_cast<std::uint64_t>(info.VolumeSerialNumber.QuadPart);
    memcpy(result.identity.file, info.FileId128.Identifier, sizeof(result.identity.file));
    result.index = static_cast<std::uint64_t>(info.FileId.QuadPart);
    return {};
}

FileResult File::case_sensitivity(std::uint32_t& result) const
{
    ULONG flags{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &flags,
        sizeof(flags), static_cast<FILE_INFORMATION_CLASS>(71)); // FileCaseSensitiveInformation
    if (!status) result = (flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) ? WANI_FILE_CASE_SENSITIVE_DIRECTORY : 0;
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::identity(wani_file_identity& result) const
{
    FILE_ID_INFO info{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &info, sizeof(info),
        static_cast<FILE_INFORMATION_CLASS>(59)); // FileIdInformation
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    result.volume = info.VolumeSerialNumber;
    static_assert(sizeof(result.file) == sizeof(info.FileId.Identifier));
    memcpy(result.file, info.FileId.Identifier, sizeof(result.file));
    return {};
}

FileResult File::storage(std::uint32_t kind, wani_file_storage& result) const
{
    const auto handle = NativeAccess::get(object_);
    IO_STATUS_BLOCK io{};
    if (kind == WANI_FILE_ALIGNMENT) {
        ULONG mask = 0;
        const auto status = NtQueryInformationFile(handle, &io, &mask, sizeof(mask),
            static_cast<FILE_INFORMATION_CLASS>(17)); // FileAlignmentInformation
        if (status == 0) result = {static_cast<std::uint64_t>(mask) + 1, 0, 0, 0, 0, 0, {}};
        return {static_cast<std::uint32_t>(status)};
    }
    FILE_COMPRESSION_INFO info{};
    const auto status = NtQueryInformationFile(handle, &io, &info, sizeof(info),
        static_cast<FILE_INFORMATION_CLASS>(28)); // FileCompressionInformation
    if (status == 0) result = {0, info.CompressedFileSize.QuadPart, info.CompressionFormat,
        info.CompressionUnitShift, info.ChunkShift, info.ClusterShift, {}};
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::index(std::uint64_t& result) const
{
    LARGE_INTEGER index{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(NativeAccess::get(object_), &io, &index, sizeof(index),
        static_cast<FILE_INFORMATION_CLASS>(6)); // FileInternalInformation
    if (!status) result = static_cast<std::uint64_t>(index.QuadPart);
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::volume_serial(std::uint32_t& result) const
{
    struct Volume {
        LARGE_INTEGER creation;
        ULONG serial, label_bytes;
        BOOLEAN supports_objects;
        WCHAR label[256];
    } volume{};
    static_assert(offsetof(Volume, label) == 18);
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryVolumeInformationFile(NativeAccess::get(object_), &io,
        &volume, sizeof(volume), 1 /* FileFsVolumeInformation */);
    if (!status) result = volume.serial;
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::filesystem(wani_filesystem_info& result) const
{
    struct Attributes {
        ULONG flags;
        LONG max_component_units;
        ULONG name_bytes;
        WCHAR name[256];
    } info{};
    static_assert(offsetof(Attributes, name) == 12);
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryVolumeInformationFile(NativeAccess::get(object_), &io,
        &info, sizeof(info), 5 /* FileFsAttributeInformation */);
    if (status) return {static_cast<std::uint32_t>(status)};
    if (info.max_component_units <= 0 || !info.name_bytes || (info.name_bytes & 1) ||
        info.name_bytes > sizeof(info.name) || io.Information < offsetof(Attributes, name) + info.name_bytes)
        return {WANI_STATUS_INVALID_PARAMETER};
    result = {};
    result.max_component_units = static_cast<std::uint32_t>(info.max_component_units);
    result.attributes = info.flags;
    result.name_bytes = info.name_bytes;
    std::memcpy(result.name, info.name, info.name_bytes);
    if (info.flags & FILE_SUPPORTS_SPARSE_FILES) result.features |= WANI_FILESYSTEM_SPARSE;
    if (info.flags & FILE_READ_ONLY_VOLUME) result.features |= WANI_FILESYSTEM_READ_ONLY;
    return {};
}

FileResult File::volume_device(wani_volume_device& result) const
{
    struct { ULONG type, characteristics; } device{};
    IO_STATUS_BLOCK io{};
    const auto handle = NativeAccess::get(object_);
    const auto status = NtQueryVolumeInformationFile(handle, &io,
        &device, sizeof(device), 4);
    if (status) return {static_cast<std::uint32_t>(status)};
    wani_volume_device info{device.type, device.characteristics, DRIVE_UNKNOWN};
    std::wstring path(32768, L'\0');
    const auto length = GetFinalPathNameByHandleW(handle, path.data(), static_cast<DWORD>(path.size()), FILE_NAME_OPENED);
    if (length && length < path.size()) {
        std::wstring root(path.size(), L'\0');
        if (GetVolumePathNameW(path.c_str(), root.data(), static_cast<DWORD>(root.size())))
            info.drive_type = GetDriveTypeW(root.c_str());
    }
    result = info;
    return {};
}

FileResult File::volume_space(wani_volume_space& result) const
{
    DISK_SPACE_INFORMATION capacity{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryVolumeInformationFile(NativeAccess::get(object_), &io,
        &capacity, sizeof(capacity), 14 /* FileFsFullSizeInformationEx */);
    if (!status) result = {
        capacity.ActualTotalAllocationUnits, capacity.ActualAvailableAllocationUnits,
        capacity.CallerTotalAllocationUnits, capacity.CallerAvailableAllocationUnits,
        capacity.SectorsPerAllocationUnit, capacity.BytesPerSector
    };
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::volume_sectors(wani_volume_sectors& result) const
{
    wani_volume_sectors sectors{};
    IO_STATUS_BLOCK io{};
    // The fixed-width record matches FileFsSectorSizeInformation.
    const auto status = NtQueryVolumeInformationFile(NativeAccess::get(object_), &io,
        &sectors, sizeof(sectors), 11 /* FileFsSectorSizeInformation */);
    if (!status) result = sectors;
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::normalized_name(const File& grant, std::string_view prefix, void* buffer, std::uint32_t capacity) const
{
    struct Name { ULONG bytes; WCHAR text[32767]; };
    const auto query_name = [](HANDLE handle, Name& target, std::wstring_view& name) -> std::uint32_t {
        constexpr auto normalized = static_cast<FILE_INFORMATION_CLASS>(48);
        IO_STATUS_BLOCK io{};
        const auto status = NtQueryInformationFile(handle, &io, &target, sizeof(target), normalized);
        if (static_cast<std::uint32_t>(status) == WANI_STATUS_BUFFER_OVERFLOW) return WANI_STATUS_NAME_TOO_LONG;
        if (status) return static_cast<std::uint32_t>(status);
        if (io.Information < offsetof(Name, text) || target.bytes > sizeof(target.text) ||
            target.bytes > io.Information - offsetof(Name, text) || target.bytes % sizeof(WCHAR))
            return WANI_STATUS_INVALID_PARAMETER;
        name = {target.text, target.bytes / sizeof(WCHAR)};
        return !name.empty() && name.front() == L'\\' ? WANI_STATUS_SUCCESS : WANI_STATUS_INVALID_PARAMETER;
    };

    auto root_data = std::make_unique<Name>();
    auto file_data = std::make_unique<Name>();
    std::wstring_view root, name;
    if (const auto status = query_name(NativeAccess::get(grant.object_), *root_data, root)) return {status};
    if (const auto status = query_name(NativeAccess::get(object_), *file_data, name)) return {status};
    if (root.back() == L'\\') root.remove_suffix(1);
    if (name.substr(0, root.size()) != root) return {WANI_STATUS_ACCESS_DENIED};
    name.remove_prefix(root.size());
    if (name.empty()) name = L"\\";
    if (name.front() != L'\\') return {WANI_STATUS_ACCESS_DENIED};

    auto guest = wide_path(prefix);
    for (auto& unit : guest) if (unit == L'/') unit = L'\\';
    if (guest.back() == L'\\') guest.pop_back();
    if (name != L"\\" || guest.empty()) guest.append(name);
    const auto required = static_cast<std::uint32_t>(guest.size() * sizeof(WCHAR));
    const auto copied = (std::min)(capacity, required);
    if (copied) memcpy(buffer, guest.data(), copied);
    return {copied == required ? WANI_STATUS_SUCCESS : WANI_STATUS_BUFFER_OVERFLOW, required};
}

FileResult File::resize(std::uint64_t size) const
{
    LARGE_INTEGER end{};
    end.QuadPart = static_cast<LONGLONG>(size);
    IO_STATUS_BLOCK io{};
    const auto status = NtSetInformationFile(NativeAccess::get(object_), &io, &end, sizeof(end),
        static_cast<FILE_INFORMATION_CLASS>(20));
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::allocate(std::uint64_t size) const
{
    LARGE_INTEGER allocation{};
    allocation.QuadPart = static_cast<LONGLONG>(size);
    IO_STATUS_BLOCK io{};
    const auto status = NtSetInformationFile(NativeAccess::get(object_), &io, &allocation, sizeof(allocation),
        static_cast<FILE_INFORMATION_CLASS>(19)); // FileAllocationInformation
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::set_sparse(bool enabled) const
{
    FILE_SET_SPARSE_BUFFER sparse{static_cast<BOOLEAN>(enabled)};
    IO_STATUS_BLOCK io{};
    InlineIo call(asynchronous_);
    const auto status = call.finish(NtFsControlFile(NativeAccess::get(object_), call.event(), nullptr, nullptr, &io,
        FSCTL_SET_SPARSE, &sparse, sizeof(sparse), nullptr, 0), io);
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::zero_range(std::uint64_t begin, std::uint64_t end) const
{
    FILE_ZERO_DATA_INFORMATION range{};
    range.FileOffset.QuadPart = static_cast<LONGLONG>(begin);
    range.BeyondFinalZero.QuadPart = static_cast<LONGLONG>(end);
    IO_STATUS_BLOCK io{};
    InlineIo call(asynchronous_);
    const auto status = call.finish(NtFsControlFile(NativeAccess::get(object_), call.event(), nullptr, nullptr, &io,
        FSCTL_SET_ZERO_DATA, &range, sizeof(range), nullptr, 0), io);
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::allocated_ranges(std::uint64_t offset, std::uint64_t length, void* buffer, std::uint32_t capacity) const
{
    static_assert(sizeof(FILE_ALLOCATED_RANGE_BUFFER) == sizeof(wani_file_range) &&
        offsetof(FILE_ALLOCATED_RANGE_BUFFER, Length) == offsetof(wani_file_range, length));
    FILE_ALLOCATED_RANGE_BUFFER query{};
    query.FileOffset.QuadPart = static_cast<LONGLONG>(offset);
    query.Length.QuadPart = static_cast<LONGLONG>(length);
    IO_STATUS_BLOCK io{};
    InlineIo call(asynchronous_);
    const auto status = static_cast<std::uint32_t>(call.finish(NtFsControlFile(NativeAccess::get(object_),
        call.event(), nullptr, nullptr, &io, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query), buffer, capacity), io));
    if (status && status != WANI_STATUS_BUFFER_OVERFLOW) return {status};
    if (io.Information > capacity || io.Information % sizeof(wani_file_range) ||
        (status == WANI_STATUS_BUFFER_OVERFLOW && !io.Information))
        throw std::runtime_error("Invalid NT allocation range result size");
    return {status, static_cast<std::uint32_t>(io.Information)};
}

FileResult File::flush(std::uint32_t mode) const
{
    ULONG flags;
    switch (mode) {
    case 0: flags = 0; break;
    case WANI_FLUSH_DATA_IN_MEMORY: flags = FLUSH_FLAGS_FILE_DATA_ONLY; break;
    case WANI_FLUSH_DATA_AND_METADATA_IN_MEMORY: flags = FLUSH_FLAGS_NO_SYNC; break;
    case WANI_FLUSH_DATA_TO_STORAGE: flags = FLUSH_FLAGS_FILE_DATA_SYNC_ONLY; break;
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
    IO_STATUS_BLOCK io{};
    return {static_cast<std::uint32_t>(NtFlushBuffersFileEx(NativeAccess::get(object_), flags, nullptr, 0, &io))};
}

FileResult File::lock_range(std::uint64_t offset, std::uint64_t length, std::uint32_t mode) const
{
    LARGE_INTEGER start{}, count{};
    start.QuadPart = static_cast<LONGLONG>(offset);
    count.QuadPart = static_cast<LONGLONG>(length);
    IO_STATUS_BLOCK io{};
    const auto handle = NativeAccess::get(object_);
    InlineIo call(asynchronous_);
    const auto status = mode == WANI_UNLOCK ? NtUnlockFile(handle, &io, &start, &count, nullptr) :
        call.finish(NtLockFile(handle, call.event(), nullptr, nullptr, &io, &start, &count, nullptr, TRUE,
            mode == WANI_LOCK_EXCLUSIVE), io);
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::set_delete_pending(std::uint32_t mode) const
{
    const auto file = NativeAccess::get(object_);
    IO_STATUS_BLOCK io{};
    if (mode == WANI_DELETE_ON_OPEN_RELEASE) {
        ULONG flags = 3; // FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS
        return {static_cast<std::uint32_t>(NtSetInformationFile(file, &io, &flags, sizeof(flags),
            static_cast<FILE_INFORMATION_CLASS>(64)))}; // FileDispositionInformationEx
    }
    BOOLEAN disposition = mode == WANI_DELETE_WHEN_UNUSED;
    const auto status = NtSetInformationFile(file, &io, &disposition, sizeof(disposition),
        static_cast<FILE_INFORMATION_CLASS>(13)); // FileDispositionInformation
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::set_basic(const wani_file_basic_update& update) const
{
    FILE_BASIC_INFO info{};
    info.CreationTime.QuadPart = update.creation;
    info.LastAccessTime.QuadPart = update.access;
    info.LastWriteTime.QuadPart = update.write;
    info.ChangeTime.QuadPart = update.change;
    info.FileAttributes = update.attributes;
    IO_STATUS_BLOCK io{};
    const auto status = NtSetInformationFile(NativeAccess::get(object_), &io, &info, sizeof(info),
        static_cast<FILE_INFORMATION_CLASS>(4)); // FileBasicInformation
    return {static_cast<std::uint32_t>(status)};
}

FileResult File::query_directory(std::uint32_t options, const void* mask,
    std::uint32_t mask_bytes, void* buffer, std::uint32_t capacity)
{
    struct NativeEntry {
        ULONG next, file_index;
        std::int64_t creation, access, write, change, size, allocation;
        ULONG attributes, name_bytes, ea_bytes, reparse_tag;
        std::uint64_t index;
        std::uint8_t id[16];
        UCHAR short_name_bytes;
        WCHAR short_name[12];
        WCHAR name[1];
    };
    static_assert(offsetof(NativeEntry, name) == 122);
    static_assert(offsetof(NativeEntry, name) >= sizeof(wani_directory_entry));

    std::wstring pattern(mask_bytes / 2, L'\0');
    if (mask_bytes) memcpy(pattern.data(), mask, mask_bytes);
    UNICODE_STRING name{};
    name.Buffer = pattern.data();
    name.Length = name.MaximumLength = static_cast<USHORT>(mask_bytes);
    HANDLE directory = NativeAccess::get(object_);
    if (options & WANI_DIRECTORY_PEEK) {
        // Reopen the same directory so a multi-batch peek can advance independently.
        peek_cursor_.reset();
        UniqueHandle cursor;
        const auto opened = relative_open(directory, L"", WANI_OPEN_DIRECTORY, directory_file, cursor);
        if (opened < 0) return {static_cast<std::uint32_t>(opened)};
        peek_cursor_ = NativeAccess::adopt(cursor.release());
    }
    if (options & (WANI_DIRECTORY_PEEK | WANI_DIRECTORY_PEEK_NEXT)) {
        directory = NativeAccess::get(peek_cursor_);
        if (!directory) return {WANI_STATUS_INVALID_PARAMETER};
    }
    constexpr ULONG restart = 0x01;
    const ULONG flags = (options & WANI_DIRECTORY_RESTART) ? restart : 0;
    IO_STATUS_BLOCK io{};
    constexpr auto all_entry_facts = static_cast<FILE_INFORMATION_CLASS>(81); // FileIdAllExtdBothDirectoryInformation
    const auto status = static_cast<std::uint32_t>(NtQueryDirectoryFileEx(directory,
        nullptr, nullptr, nullptr, &io, buffer, capacity, all_entry_facts, flags,
        mask_bytes ? &name : nullptr));
    if (status) return {status};
    auto output = static_cast<unsigned char*>(buffer);
    std::uint32_t bytes = 0;
    auto left = io.Information;
    if (left > capacity) throw std::runtime_error("Invalid native directory batch size");
    for (const auto* current = output; left;) {
        constexpr auto header = offsetof(NativeEntry, name);
        NativeEntry entry{};
        if (left < header) throw std::runtime_error("Truncated native directory entry");
        memcpy(&entry, current, header);
        if ((entry.name_bytes & 1) || !entry.name_bytes || entry.name_bytes > WANI_DIRECTORY_MAX_NAME_BYTES ||
            (entry.short_name_bytes & 1) || entry.short_name_bytes > sizeof(entry.short_name) ||
            header + entry.name_bytes > left ||
            (entry.next && (entry.next < header + entry.name_bytes || entry.next >= left)))
            throw std::runtime_error("Invalid native directory entry");
        wani_directory_entry facts{};
        facts.creation_time = entry.creation;
        facts.access_time = entry.access;
        facts.write_time = entry.write;
        facts.change_time = entry.change;
        facts.size = static_cast<std::uint64_t>(entry.size);
        facts.allocation_size = static_cast<std::uint64_t>(entry.allocation);
        facts.index = entry.index;
        memcpy(facts.id, entry.id, sizeof(facts.id));
        facts.attributes = entry.attributes;
        facts.reparse_tag = entry.reparse_tag;
        facts.name_bytes = static_cast<std::uint16_t>(entry.name_bytes);
        facts.short_name_bytes = entry.short_name_bytes;
        memcpy(facts.short_name, entry.short_name, facts.short_name_bytes);
        const auto size = wani_directory_entry_bytes(facts.name_bytes);
        if (size > capacity - bytes) throw std::runtime_error("Directory batch exceeds its buffer");
        // Each compacted record ends before the next native record.
        memmove(output + bytes + sizeof(facts), current + header, facts.name_bytes);
        memcpy(output + bytes, &facts, sizeof(facts));
        memset(output + bytes + sizeof(facts) + facts.name_bytes, 0, size - sizeof(facts) - facts.name_bytes);
        bytes += size;
        if (!entry.next) break;
        current += entry.next;
        left -= entry.next;
    }
    return {0, bytes};
}
}
