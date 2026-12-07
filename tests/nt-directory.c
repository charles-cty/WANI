/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "win32-check.h"
#define TEST_LENGTH_MISMATCH ((NTSTATUS)0xc0000004)
#define TEST_BUFFER_OVERFLOW ((NTSTATUS)0x80000005)
#ifdef __wasm__
#define TEST_ABORT() __builtin_trap()
#define QueryDirectory NtQueryDirectoryFile
#define QueryDirectoryEx NtQueryDirectoryFileEx
#define QueryFile NtQueryInformationFile
#define QueryByName NtQueryInformationByName
#define QueryAttributes NtQueryAttributesFile
#define QueryFullAttributes NtQueryFullAttributesFile
#define GetInfoByName GetFileInformationByName
#define QueryVolume NtQueryVolumeInformationFile
#define OpenDirectory NtOpenFile
#define MakePath RtlDosPathNameToNtPathName_U
#define FreePath RtlFreeUnicodeString
#define OpenLink NtOpenSymbolicLinkObject
#define QueryLink NtQuerySymbolicLinkObject
typedef FILE_BASIC_INFORMATION TestBasicInfo;
typedef FILE_NETWORK_OPEN_INFORMATION TestFullInfo;
NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);
#else
#define TEST_ABORT() ExitProcess(250)
#pragma warning(disable:4191)
typedef NTSTATUS (NTAPI *QueryFn)(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG,BOOLEAN,PUNICODE_STRING,BOOLEAN);
typedef NTSTATUS (NTAPI *QueryExFn)(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG,ULONG,PUNICODE_STRING);
typedef NTSTATUS (NTAPI *MetadataFn)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG);
typedef NTSTATUS (NTAPI *MetadataByNameFn)(POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG);
typedef NTSTATUS (NTAPI *AttributesFn)(POBJECT_ATTRIBUTES,PVOID);
typedef FILE_BASIC_INFO TestBasicInfo;
typedef struct TestFullInfo {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG FileAttributes;
} TestFullInfo;
typedef BOOL (WINAPI *GetInfoByNameFn)(LPCWSTR,FILE_INFO_BY_NAME_CLASS,LPVOID,DWORD);
typedef NTSTATUS (NTAPI *OpenFn)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,ULONG,ULONG);
typedef BOOLEAN (NTAPI *PathFn)(PCWSTR,PUNICODE_STRING,PWSTR*,PVOID);
typedef void (NTAPI *FreeFn)(PUNICODE_STRING);
typedef NTSTATUS (NTAPI *OpenLinkFn)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *QueryLinkFn)(HANDLE,PUNICODE_STRING,PULONG);
static QueryFn QueryDirectory;
static QueryExFn QueryDirectoryEx;
static MetadataFn QueryFile, QueryVolume;
static MetadataByNameFn QueryByName;
static AttributesFn QueryAttributes, QueryFullAttributes;
static GetInfoByNameFn GetInfoByName;
static OpenFn OpenDirectory;
static PathFn MakePath;
static FreeFn FreePath;
static OpenLinkFn OpenLink;
static QueryLinkFn QueryLink;
#endif
static unsigned char buffer[65536];
static void emit(const void* bytes, DWORD length)
{
    DWORD count;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, length, &count, NULL) || count != length) TEST_ABORT();
}
static void word(uint32_t value) { emit(&value, sizeof(value)); }

static int check_narrow_file_names(void)
{
    for (unsigned oem = 0; oem < 2; ++oem) {
        if (oem) SetFileApisToOEM();
        else SetFileApisToANSI();
        CHECK(!!AreFileApisANSI() == !oem);
        WIN32_FIND_DATAA data = {0};
        HANDLE search = FindFirstFileA("input/nested/?.txt", &data);
        CHECK(search != INVALID_HANDLE_VALUE);
        DWORD bytes = 0;
        while (bytes < sizeof(data.cFileName) && data.cFileName[bytes]) ++bytes;
        CHECK(bytes >= 5 && bytes < sizeof(data.cFileName));
        CHECK(data.cFileName[bytes - 4] == '.' && data.cFileName[bytes - 1] == 't');
        word(bytes);
        emit(data.cFileName, bytes);
        /* Only an exact, representable name can be used as the next input. */
        if (data.cFileName[0] != '?') {
            char path[sizeof("input/nested/") + sizeof(data.cFileName)] = "input/nested/";
            for (DWORD i = 0; i <= bytes; ++i) path[sizeof("input/nested/") - 1 + i] = data.cFileName[i];
            BY_HANDLE_FILE_INFORMATION metadata;
            HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(file != INVALID_HANDLE_VALUE);
            CHECK(GetFileInformationByHandle(file, &metadata));
            CHECK(metadata.nFileSizeHigh == 0 && metadata.nFileSizeLow == sizeof("encoded name") - 1);
            CHECK(CloseHandle(file));
        }
        CHECK(!FindNextFileA(search, &data) && GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(FindClose(search));
    }
    SetFileApisToANSI();
    return 0;
}

static int check_metadata_buffers(HANDLE file)
{
    IO_STATUS_BLOCK io;
    uint64_t result[67] = {UINT64_MAX};
    CHECK(QueryFile(file, &io, result, 7, 9 /* FileNameInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(QueryFile(file, &io, result, 103, 18 /* FileAllInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(QueryVolume(file, &io, result, 23, 1 /* FileFsVolumeInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(result[0] == UINT64_MAX);
    CHECK(QueryFile(file, &io, result, 9, 9) == TEST_BUFFER_OVERFLOW && io.Information == 8);
    CHECK(QueryFile(file, &io, result, 105, 18) == TEST_BUFFER_OVERFLOW && io.Information == 104);
    CHECK(QueryVolume(file, &io, result, sizeof(result), 1) == 0);
    const ULONG full_size = (ULONG)io.Information;
    CHECK(full_size >= 18 && full_size <= sizeof(result));
    unsigned char volume[sizeof(result)];
    memcpy(volume, result, full_size);
    const NTSTATUS status = QueryVolume(file, &io, result, 25, 1);
    CHECK(status == (full_size > 25 ? TEST_BUFFER_OVERFLOW : 0));
    CHECK(io.Information == (full_size > 25 ? 25 : full_size));
    const unsigned char* truncated = (const unsigned char*)result;
    for (ULONG i = 18; i < io.Information; ++i) CHECK(truncated[i] == volume[i]);
    return 0;
}

static int check_file_stat(HANDLE file)
{
    const WCHAR path[] = L"input/file001.txt";
    FILE_STAT_BASIC_INFORMATION by_handle, by_name;
    IO_STATUS_BLOCK io;
    CHECK(QueryFile(file, &io, &by_handle, sizeof(by_handle), 77 /* FileStatBasicInformation */) == 0);
    CHECK(io.Information == sizeof(by_handle) && by_handle.EndOfFile.QuadPart == 1);
    by_name.FileId.QuadPart = -1;
    CHECK(!GetInfoByName(path, FileStatBasicByNameInfo, &by_name, sizeof(by_name) - 1));
    CHECK(GetLastError() == ERROR_BAD_LENGTH && by_name.FileId.QuadPart == -1);
    CHECK(GetInfoByName(path, FileStatBasicByNameInfo, &by_name, sizeof(by_name)));
    CHECK(by_name.EndOfFile.QuadPart == by_handle.EndOfFile.QuadPart &&
        by_name.AllocationSize.QuadPart == by_handle.AllocationSize.QuadPart &&
        by_name.FileId.QuadPart == by_handle.FileId.QuadPart &&
        by_name.VolumeSerialNumber.QuadPart == by_handle.VolumeSerialNumber.QuadPart);
    for (size_t i = 0; i < sizeof(by_name.FileId128.Identifier); ++i)
        CHECK(by_name.FileId128.Identifier[i] == by_handle.FileId128.Identifier[i]);
#ifdef __wasm__
    CHECK(by_name.DeviceType == 7 /* FILE_DEVICE_DISK */ && by_name.DeviceCharacteristics == 0);
    CHECK(by_handle.DeviceType == by_name.DeviceType && by_handle.DeviceCharacteristics == by_name.DeviceCharacteristics);
#endif
    emit(&by_name.VolumeSerialNumber, sizeof(by_name.VolumeSerialNumber));
    emit(&by_name.FileId128, sizeof(by_name.FileId128));

    FILE_STAT_INFORMATION stat;
    CHECK(GetInfoByName(path, FileStatByNameInfo, &stat, sizeof(stat)));
    CHECK(stat.FileId.QuadPart == by_name.FileId.QuadPart && stat.NumberOfLinks == by_name.NumberOfLinks);
#ifdef __wasm__
    CHECK(stat.EffectiveAccess == (FILE_READ_ATTRIBUTES | SYNCHRONIZE));
#endif
    CHECK(QueryFile(file, &io, &stat, sizeof(stat), 68 /* FileStatInformation */) == 0);
    CHECK(io.Information == sizeof(stat) && stat.FileId.QuadPart == by_name.FileId.QuadPart);
#ifdef __wasm__
    CHECK(stat.EffectiveAccess == FILE_GENERIC_READ);
#endif

#ifdef __wasm__
    FILE_STAT_LX_INFORMATION lx = {.FileId.QuadPart = -1};
    CHECK(QueryFile(file, &io, &lx, sizeof(lx), 70 /* FileStatLxInformation */) == (NTSTATUS)0xc0000003);
    CHECK(io.Information == 0 && lx.FileId.QuadPart == -1);
    CHECK(!GetInfoByName(path, FileStatLxByNameInfo, &lx, sizeof(lx)) &&
        GetLastError() == ERROR_INVALID_PARAMETER && lx.FileId.QuadPart == -1);
#endif

    UNICODE_STRING name;
    CHECK(MakePath(path, &name, NULL, NULL));
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    by_name.FileId.QuadPart = -1;
    CHECK(QueryByName(&attributes, &io, &by_name, sizeof(by_name) - 1, 77) == TEST_LENGTH_MISMATCH);
    CHECK(by_name.FileId.QuadPart == -1);
    CHECK(QueryByName(&attributes, &io, &by_name, sizeof(by_name), 77) == 0);
    FreePath(&name);
    CHECK(io.Information == sizeof(by_name) && by_name.FileId.QuadPart == by_handle.FileId.QuadPart);
    CHECK(!GetInfoByName(L"input/absent.txt", FileStatBasicByNameInfo, &by_name, sizeof(by_name)));
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND && by_name.FileId.QuadPart == by_handle.FileId.QuadPart);

    const HANDLE directory = CreateFileW(L"input", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(directory != INVALID_HANDLE_VALUE);
    FILE_CASE_SENSITIVE_INFO named_case, handle_case;
    named_case.Flags = UINT32_MAX;
    CHECK(!GetInfoByName(L"input", FileCaseSensitiveByNameInfo, &named_case, sizeof(named_case) - 1));
    CHECK(GetLastError() == ERROR_BAD_LENGTH && named_case.Flags == UINT32_MAX);
    CHECK(GetInfoByName(L"input", FileCaseSensitiveByNameInfo, &named_case, sizeof(named_case)));
    CHECK(GetFileInformationByHandleEx(directory, FileCaseSensitiveInfo, &handle_case, sizeof(handle_case)));
    CHECK(named_case.Flags == handle_case.Flags && CloseHandle(directory));
    word(named_case.Flags);
    return 0;
}

static int check_relative_metadata(void)
{
    HANDLE directory = CreateFileW(L"input/nested", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(directory != INVALID_HANDLE_VALUE);
    WCHAR child[] = {L'i', L'n', L's', L'i', L'd', L'e'};
    UNICODE_STRING name = {sizeof(child), sizeof(child), child};
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, directory, NULL);
    TestBasicInfo basic;
    TestFullInfo full;
    CHECK(QueryAttributes(&attributes, &basic) == 0 && !(basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    CHECK(QueryFullAttributes(&attributes, &full) == 0 && full.EndOfFile.QuadPart == sizeof("nested") - 1);
    CHECK(full.FileAttributes == basic.FileAttributes);
    FILE_STAT_BASIC_INFORMATION stat;
    IO_STATUS_BLOCK io;
    CHECK(QueryByName(&attributes, &io, &stat, sizeof(stat), 77 /* FileStatBasicInformation */) == 0);
    CHECK(io.Information == sizeof(stat) && stat.EndOfFile.QuadPart == full.EndOfFile.QuadPart &&
        stat.FileAttributes == basic.FileAttributes);
    HANDLE opened;
    CHECK(OpenDirectory(&opened, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ, 0x60) == 0);
    CHECK(CloseHandle(directory));
    char bytes[sizeof("nested") - 1];
    DWORD count = 0;
    CHECK(ReadFile(opened, bytes, sizeof(bytes), &count, NULL) && count == sizeof(bytes));
    for (DWORD i = 0; i < count; ++i) CHECK(bytes[i] == "nested"[i]);
    WCHAR final[MAX_PATH];
    const WCHAR suffix[] = L"\\nested\\inside";
    const DWORD length = GetFinalPathNameByHandleW(opened, final, ARRAYSIZE(final), FILE_NAME_OPENED | VOLUME_NAME_NONE);
    CHECK(length >= ARRAYSIZE(suffix) - 1 && length < ARRAYSIZE(final));
    const WCHAR* tail = final + length - (ARRAYSIZE(suffix) - 1);
    for (DWORD i = 0; i < ARRAYSIZE(suffix); ++i) CHECK(tail[i] == suffix[i]);
    CHECK(CloseHandle(opened));
    return 0;
}

static int check_stream_metadata(HANDLE file, BOOL directory)
{
    struct StreamRecord {
        DWORD next, name_bytes;
        LARGE_INTEGER size, allocation;
        WCHAR name[16];
    } stream = {0};
    const ULONG header_bytes = offsetof(struct StreamRecord, name);
    const WCHAR name[] = L"::$DATA";
    const ULONG name_bytes = sizeof(name) - sizeof(WCHAR);
    const ULONG record_bytes = header_bytes + name_bytes;
    IO_STATUS_BLOCK io;
    stream.next = 99;
    CHECK(QueryFile(file, &io, &stream, 31, 22 /* FileStreamInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(stream.next == 99);
    if (directory) {
        CHECK(QueryFile(file, &io, &stream, sizeof(stream), 22) == 0);
        CHECK(!io.Information && stream.next == 99);
        return 0;
    }
    io.Information = 0;
    CHECK(QueryFile(file, &io, &stream, record_bytes - 1, 22) == TEST_BUFFER_OVERFLOW);
    CHECK(!io.Information && stream.next == 99);
    CHECK(QueryFile(file, &io, &stream, record_bytes, 22) == 0 && io.Information == record_bytes);
    const LONGLONG allocation = stream.allocation.QuadPart;
    CHECK(GetFileInformationByHandleEx(file, FileStreamInfo, &stream, record_bytes));
    CHECK(!stream.next && stream.name_bytes == name_bytes);
    CHECK(stream.size.QuadPart == 1 && stream.allocation.QuadPart == allocation);
    for (ULONG i = 0; i < name_bytes / sizeof(WCHAR); ++i) CHECK(stream.name[i] == name[i]);
    emit(&allocation, sizeof(allocation));
    return 0;
}

static int check_filesystem(HANDLE handle)
{
    struct { ULONG type, characteristics; } device = {UINT32_MAX, UINT32_MAX};
    IO_STATUS_BLOCK io;
    CHECK(QueryVolume(handle, &io, &device, sizeof(device) - 1, 4 /* FileFsDeviceInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(device.type == UINT32_MAX && device.characteristics == UINT32_MAX);
    CHECK(QueryVolume(handle, &io, &device, sizeof(device), 4) == 0 && io.Information == sizeof(device));
#ifdef __wasm__
    CHECK(device.type == 7 /* FILE_DEVICE_DISK */ && device.characteristics == 0);
#endif

    FILE_STORAGE_INFO sectors = {0}, storage = {0};
    sectors.LogicalBytesPerSector = UINT32_MAX;
    CHECK(QueryVolume(handle, &io, &sectors, sizeof(sectors) - 1, 11 /* FileFsSectorSizeInformation */) ==
        TEST_LENGTH_MISMATCH);
    CHECK(sectors.LogicalBytesPerSector == UINT32_MAX);
    CHECK(QueryVolume(handle, &io, &sectors, sizeof(sectors), 11) == 0 && io.Information == sizeof(sectors));
    CHECK(sectors.LogicalBytesPerSector && sectors.PhysicalBytesPerSectorForAtomicity >= sectors.LogicalBytesPerSector);
    CHECK(GetFileInformationByHandleEx(handle, FileStorageInfo, &storage, sizeof(storage)));
    const unsigned char* direct = (const unsigned char*)&sectors;
    const unsigned char* win32 = (const unsigned char*)&storage;
    for (unsigned i = 0; i < sizeof(sectors); ++i) CHECK(direct[i] == win32[i]);
    emit(&storage, sizeof(storage));

    DWORD serial = 0, max_component = 0, flags = 0;
    WCHAR label[257] = {0}, name[257] = {0};
    CHECK(GetVolumeInformationByHandleW(handle, label, ARRAYSIZE(label), &serial,
        &max_component, &flags, name, ARRAYSIZE(name)));
    CHECK(max_component > 0 && name[0]);
    word(serial);
#ifdef __wasm__
    CHECK(label[0] == 'W' && label[1] == 'A' && label[2] == 'N' && label[3] == 'I' && !label[4]);
    CHECK(name[0] == 'W' && name[1] == 'A' && name[2] == 'N' && name[3] == 'I' && !name[4]);
    const DWORD expected = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
    CHECK((flags & expected) == expected);
    CHECK(!(flags & ~(expected | FILE_SUPPORTS_SPARSE_FILES | FILE_READ_ONLY_VOLUME)));
#endif

    struct {
        ULONG flags, max_component, name_bytes;
        WCHAR name[257];
    } info = {0};
    CHECK(QueryVolume(handle, &io, &info, sizeof(info), 5 /* FileFsAttributeInformation */) == 0);
    CHECK(info.flags == flags && info.max_component == max_component);
    const ULONG name_bytes = info.name_bytes;
    CHECK(name_bytes > 0 && name_bytes < sizeof(info.name) && !(name_bytes & 1));
    CHECK(io.Information == 12 + name_bytes && !name[name_bytes / sizeof(WCHAR)]);
    for (ULONG i = 0; i < name_bytes / sizeof(WCHAR); ++i) CHECK(info.name[i] == name[i]);

    info.name_bytes = UINT32_MAX;
    CHECK(QueryVolume(handle, &io, &info, 15, 5) == TEST_LENGTH_MISMATCH);
    CHECK(info.name_bytes == UINT32_MAX);
    const ULONG copied = name_bytes < 5 ? name_bytes : 5;
    const NTSTATUS status = QueryVolume(handle, &io, &info, 17, 5);
    CHECK(status == (name_bytes > 5 ? TEST_BUFFER_OVERFLOW : 0));
    CHECK(io.Information == 12 + copied && info.name_bytes == copied);
    for (ULONG i = 0; i < copied; ++i)
        CHECK(((const unsigned char*)info.name)[i] == ((const unsigned char*)name)[i]);
    CHECK(!GetVolumeInformationByHandleW(handle, NULL, 0, NULL, NULL, NULL, name, 1));
#ifdef __wasm__
    DWORD partial_serial = serial ^ 1, partial_flags = flags ^ 1;
    WCHAR short_name = L'?';
    CHECK(!GetVolumeInformationByHandleW(handle, NULL, 0, &partial_serial, NULL, &partial_flags, &short_name, 1));
    CHECK(GetLastError() == ERROR_BAD_LENGTH && partial_serial == serial &&
        partial_flags == (flags ^ 1) && short_name == L'?');
    partial_serial = serial ^ 1;
    CHECK(!GetVolumeInformationByHandleW(handle, label, 0, &partial_serial, NULL, &partial_flags, NULL, 0));
    CHECK(GetLastError() == ERROR_BAD_LENGTH && partial_serial == (serial ^ 1) && partial_flags == (flags ^ 1));
#endif
    return 0;
}

static int check_volume_space(HANDLE file, const WCHAR* root, const char* narrow_root)
{
    struct {
        LARGE_INTEGER total, available;
        ULONG sectors_per_unit, bytes_per_sector;
    } space = {0};
    space.total.QuadPart = -1;
    IO_STATUS_BLOCK io;
    CHECK(QueryVolume(file, &io, &space, sizeof(space) - 1, 3 /* FileFsSizeInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(space.total.QuadPart == -1);
    CHECK(QueryVolume(file, &io, &space, sizeof(space), 3) == 0 && io.Information == sizeof(space));
    CHECK(space.total.QuadPart > 0 && space.available.QuadPart >= 0 && space.available.QuadPart <= space.total.QuadPart);
    CHECK(space.sectors_per_unit && space.bytes_per_sector);
    const uint64_t unit_bytes = (uint64_t)space.sectors_per_unit * space.bytes_per_sector;
    const uint64_t total_bytes = (uint64_t)space.total.QuadPart * unit_bytes;
    emit(&space.total.QuadPart, sizeof(space.total.QuadPart));
    word(space.sectors_per_unit);
    word(space.bytes_per_sector);

    struct FullSize {
        LARGE_INTEGER total, caller_available, actual_available;
        ULONG sectors_per_unit, bytes_per_sector;
        uint64_t tail;
    } full = {.total.QuadPart = -1, .tail = UINT64_MAX};
    const ULONG full_bytes = offsetof(struct FullSize, tail);
    CHECK(QueryVolume(file, &io, &full, full_bytes - 1, 7 /* FileFsFullSizeInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(full.total.QuadPart == -1 && full.tail == UINT64_MAX);
    CHECK(QueryVolume(file, &io, &full, sizeof(full), 7) == 0 && io.Information == full_bytes);
    CHECK(full.tail == UINT64_MAX && full.total.QuadPart == space.total.QuadPart &&
        full.sectors_per_unit == space.sectors_per_unit && full.bytes_per_sector == space.bytes_per_sector);
    CHECK(full.caller_available.QuadPart >= 0 && full.caller_available.QuadPart <= full.actual_available.QuadPart);

    ULARGE_INTEGER available, total, free;
    CHECK(GetDiskFreeSpaceExW(root, &available, &total, &free));
    CHECK(total.QuadPart == total_bytes && available.QuadPart <= total_bytes && available.QuadPart <= free.QuadPart);
    CHECK(GetDiskFreeSpaceExA(narrow_root, NULL, &total, NULL) && total.QuadPart == total_bytes);
    DWORD sectors, bytes;
    CHECK(GetDiskFreeSpaceW(root, &sectors, &bytes, NULL, NULL));
    CHECK(sectors == space.sectors_per_unit && bytes == space.bytes_per_sector);
    CHECK(GetDiskFreeSpaceA(narrow_root, &sectors, &bytes, NULL, NULL));
    CHECK(sectors == space.sectors_per_unit && bytes == space.bytes_per_sector);

    DISK_SPACE_INFORMATION usage = {0}, wide = {0}, narrow = {0};
    usage.ActualTotalAllocationUnits = 99;
    CHECK(QueryVolume(file, &io, &usage, sizeof(usage) - 1, 14 /* FileFsFullSizeInformationEx */) ==
        TEST_LENGTH_MISMATCH);
    CHECK(usage.ActualTotalAllocationUnits == 99);
    CHECK(QueryVolume(file, &io, &usage, sizeof(usage), 14) == 0 && io.Information == sizeof(usage));
    CHECK(usage.ActualTotalAllocationUnits >= usage.CallerTotalAllocationUnits);
    CHECK(usage.CallerTotalAllocationUnits > 0);
    CHECK(usage.ActualAvailableAllocationUnits <= usage.ActualTotalAllocationUnits);
    CHECK(usage.CallerAvailableAllocationUnits <= usage.CallerTotalAllocationUnits);
    CHECK(usage.SectorsPerAllocationUnit == sectors && usage.BytesPerSector == bytes);
#ifdef __wasm__
    CHECK(usage.CallerTotalAllocationUnits == (uint64_t)space.total.QuadPart);
    CHECK(usage.UsedAllocationUnits == usage.ActualTotalAllocationUnits - usage.ActualAvailableAllocationUnits);
    CHECK(usage.AvailableCommittedAllocationUnits == usage.ActualAvailableAllocationUnits);
    CHECK(!usage.ActualPoolUnavailableAllocationUnits && !usage.CallerPoolUnavailableAllocationUnits &&
        !usage.TotalReservedAllocationUnits && !usage.VolumeStorageReserveAllocationUnits &&
        !usage.PoolAvailableAllocationUnits);
#endif
    emit(&usage.ActualTotalAllocationUnits, sizeof(usage.ActualTotalAllocationUnits));
    emit(&usage.CallerTotalAllocationUnits, sizeof(usage.CallerTotalAllocationUnits));
    CHECK(GetDiskSpaceInformationW(root, &wide) == S_OK);
    CHECK(GetDiskSpaceInformationA(narrow_root, &narrow) == S_OK);
    CHECK(wide.ActualTotalAllocationUnits == usage.ActualTotalAllocationUnits &&
        narrow.ActualTotalAllocationUnits == usage.ActualTotalAllocationUnits);
    CHECK(wide.SectorsPerAllocationUnit == sectors && narrow.BytesPerSector == bytes);
    return 0;
}

static int check_volume_paths(HANDLE file)
{
    WCHAR root[MAX_PATH], full[MAX_PATH];
    char narrow[MAX_PATH], narrow_full[MAX_PATH];
    const DWORD length = GetFullPathNameW(L"input\\missing\\child", ARRAYSIZE(full), full, NULL);
    CHECK(length && length < ARRAYSIZE(full));
    CHECK(GetVolumePathNameW(full, root, ARRAYSIZE(root)));
    CHECK(WideCharToMultiByte(CP_ACP, 0, full, -1, narrow_full, ARRAYSIZE(narrow_full), NULL, NULL));
    CHECK(WideCharToMultiByte(CP_ACP, 0, root, -1, narrow, ARRAYSIZE(narrow), NULL, NULL));
    WCHAR short_root[] = {L'?', L'?', L'?', L'!'};
    CHECK(!GetVolumePathNameW(full, short_root, 2) && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
    CHECK(GetVolumePathNameW(full, short_root, 3));
    CHECK(short_root[0] == root[0] && short_root[1] == L':' && !short_root[2] && short_root[3] == L'!');
    char narrow_result[] = {'?', '?', '?', '?', '!'};
    CHECK(GetVolumePathNameA(narrow_full, narrow_result, 4));
    CHECK(narrow_result[0] == narrow[0] && narrow_result[1] == ':' && narrow_result[2] == '\\' &&
        !narrow_result[3] && narrow_result[4] == '!');
#ifdef __wasm__
    CHECK(root[0] == L'C' && root[1] == L':' && root[2] == L'\\' && !root[3]);
    WCHAR extended[8];
    const WCHAR expected_qualified[] = L"\\\\?\\o:\\";
    CHECK(GetVolumePathNameW(L"\\\\?\\o:\\missing", extended, ARRAYSIZE(extended)));
    for (unsigned i = 0; i < ARRAYSIZE(expected_qualified); ++i) CHECK(extended[i] == expected_qualified[i]);
    CHECK(!GetVolumePathNameW(L"X:\\Windows", extended, ARRAYSIZE(extended)) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!GetVolumePathNameW(L"\\??\\X:\\Windows", extended, ARRAYSIZE(extended)));
    CHECK(SetCurrentDirectoryW(L"output/"));
    CHECK(GetVolumePathNameW(L"relative\\missing", extended, ARRAYSIZE(extended)) && extended[0] == L'C');
    CHECK(SetCurrentDirectoryW(L"C:\\"));
#endif
    const UINT drive_type = GetDriveTypeW(root);
    CHECK(drive_type >= DRIVE_REMOVABLE && drive_type <= DRIVE_RAMDISK);
    CHECK(GetDriveTypeA(narrow) == drive_type && GetDriveTypeW(NULL) == drive_type);
#ifdef __wasm__
    CHECK(drive_type == DRIVE_FIXED);
    CHECK(GetDriveTypeW(L"I:") == drive_type && GetDriveTypeA("o:\\") == drive_type);
    CHECK(GetDriveTypeW(L"X:\\") == DRIVE_NO_ROOT_DIR);
    CHECK(GetDriveTypeW(L"I:\\missing\\") == DRIVE_NO_ROOT_DIR);
#endif
    DWORD expected, maximum, flags;
    CHECK(GetVolumeInformationByHandleW(file, NULL, 0, &expected, &maximum, &flags, NULL, 0));
    DWORD serial, max_component, attributes;
    CHECK(GetVolumeInformationW(root, NULL, 0, &serial, &max_component, &attributes, NULL, 0));
    CHECK(serial == expected && max_component == maximum && attributes == flags);
    CHECK(GetVolumeInformationW(NULL, NULL, 0, &serial, NULL, NULL, NULL, 0) && serial == expected);
#ifdef __wasm__
    CHECK(GetVolumeInformationA("O:/", NULL, 0, &serial, NULL, NULL, NULL, 0) && serial == expected);
    CHECK(!GetVolumeInformationW(L"I:\\nested\\", NULL, 0, &serial, NULL, NULL, NULL, 0));
    CHECK(!GetVolumeInformationW(L"X:\\", NULL, 0, &serial, NULL, NULL, NULL, 0));
#else
    CHECK(GetVolumeInformationA(narrow, NULL, 0, &serial, NULL, NULL, NULL, 0) && serial == expected);
#endif
    return check_volume_space(file, root, narrow);
}

typedef struct FileIdentity {
    uint64_t volume;
    unsigned char id[16];
} FileIdentity;

static int check_device_name(HANDLE file, WCHAR drive)
{
    const WCHAR alias[] = {drive, L':', 0};
    WCHAR path[MAX_PATH];
    const DWORD count = QueryDosDeviceW(alias, path, ARRAYSIZE(path));
    CHECK(count > 2 && count < ARRAYSIZE(path));
    DWORD units = 0;
    while (units < count && path[units]) ++units;
    CHECK(units && units < count);
    WCHAR exact[MAX_PATH];
    CHECK(QueryDosDeviceW(alias, exact, units + 2) == units + 2 && !exact[units] && !exact[units + 1]);
    CHECK(!QueryDosDeviceW(alias, exact, units + 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    WCHAR link_path[] = {L'\\', L'?', L'?', L'\\', drive, L':', 0};
    UNICODE_STRING name = {sizeof(link_path) - sizeof(WCHAR), sizeof(link_path), link_path};
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE link;
    CHECK(OpenLink(&link, 1, &attributes) == 0);
    UNICODE_STRING target = {17, (USHORT)(units * sizeof(WCHAR)), exact};
    ULONG result = 0;
    exact[0] = L'?';
    CHECK(QueryLink(link, &target, &result) == (NTSTATUS)0xc0000023 &&
        result == (units + 1) * sizeof(WCHAR) && target.Length == 17 && exact[0] == L'?');
    HANDLE copy;
    const HANDLE process = GetCurrentProcess();
    CHECK(DuplicateHandle(process, link, process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS) && CloseHandle(link));
    target.MaximumLength = (USHORT)result;
    CHECK(QueryLink(copy, &target, &result) == 0 && target.Length == units * sizeof(WCHAR));
    for (DWORD i = 0; i <= units; ++i) CHECK(exact[i] == path[i]);
    CHECK(CloseHandle(copy));

    const DWORD required = GetFinalPathNameByHandleW(file, NULL, 0, VOLUME_NAME_NT);
    CHECK(required > units + 1 && required <= ARRAYSIZE(exact));
    CHECK(GetFinalPathNameByHandleW(file, exact, required, VOLUME_NAME_NT) == required - 1);
    for (DWORD i = 0; i < units; ++i) CHECK(exact[i] == path[i]);
    CHECK(exact[units] == L'\\' && !exact[required - 1]);
    char narrow[MAX_PATH];
    const DWORD ansi_units = GetFinalPathNameByHandleA(file, narrow, ARRAYSIZE(narrow), VOLUME_NAME_NT);
    CHECK(ansi_units > units && ansi_units < ARRAYSIZE(narrow) && narrow[units] == '\\' && !narrow[ansi_units]);
    for (DWORD i = 0; i < units; ++i) CHECK((WCHAR)narrow[i] == path[i]);
    name = (UNICODE_STRING){(USHORT)((required - 1) * sizeof(WCHAR)), (USHORT)(required * sizeof(WCHAR)), exact};
    HANDLE reopened;
    IO_STATUS_BLOCK io;
    CHECK(OpenDirectory(&reopened, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ, 0x60) == 0);
    LARGE_INTEGER size;
    CHECK(GetFileSizeEx(reopened, &size) && size.QuadPart == 1 && CloseHandle(reopened));
#ifdef __wasm__
    const WCHAR devices[] = {L'C', L':', 0, L'I', L':', 0, L'O', L':', 0, 0};
    CHECK(QueryDosDeviceW(NULL, exact, ARRAYSIZE(devices)) == ARRAYSIZE(devices));
    for (DWORD i = 0; i < ARRAYSIZE(devices); ++i) CHECK(exact[i] == devices[i]);
    CHECK(!QueryDosDeviceW(L"X:", exact, ARRAYSIZE(exact)) && GetLastError() == ERROR_FILE_NOT_FOUND);
    const WCHAR output[] = L"\\Device\\WaniVolumeO";
    CHECK(QueryDosDeviceW(L"o:", exact, ARRAYSIZE(exact)) == ARRAYSIZE(output) + 1);
    for (DWORD i = 0; i < ARRAYSIZE(output); ++i) CHECK(exact[i] == output[i]);
    name = (UNICODE_STRING){sizeof(output) - sizeof(WCHAR), sizeof(output), exact};
    CHECK(OpenDirectory(&reopened, SYNCHRONIZE, &attributes, &io, 0, 0x21) == 0 && CloseHandle(reopened));
    WCHAR outside[] = L"\\Device\\WaniVolumeIExternal\\file001.txt";
    name = (UNICODE_STRING){sizeof(outside) - sizeof(WCHAR), sizeof(outside), outside};
    CHECK(OpenDirectory(&reopened, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ, 0x60) ==
        (NTSTATUS)0xc000003a);
#endif
    return 0;
}

static int check_final_name(void)
{
    const HANDLE file = CreateFileW(L"input/FILE001.TXT", 0, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    const WCHAR suffix[] = L"\\file001.txt";
    WCHAR path[MAX_PATH];
    const DWORD required = GetFinalPathNameByHandleW(file, NULL, 0, VOLUME_NAME_DOS);
    CHECK(required >= ARRAYSIZE(suffix) + 6 && required <= ARRAYSIZE(path));
    path[0] = L'?';
    CHECK(GetFinalPathNameByHandleW(file, path, required - 1, VOLUME_NAME_DOS) == required && path[0] == L'?');
    CHECK(GetFinalPathNameByHandleW(file, path, required, VOLUME_NAME_DOS) == required - 1);
    CHECK(path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' && path[3] == L'\\');
    for (DWORD i = 0; i < ARRAYSIZE(suffix); ++i) CHECK(path[required - ARRAYSIZE(suffix) + i] == suffix[i]);
    const HANDLE reopened = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(reopened != INVALID_HANDLE_VALUE && CloseHandle(reopened));
    const int device_error = check_device_name(file, path[4]);
    if (device_error) return device_error;

    char narrow[MAX_PATH];
    const DWORD ansi_count = GetFinalPathNameByHandleA(file, NULL, 0, VOLUME_NAME_DOS);
    CHECK(ansi_count && ansi_count < ARRAYSIZE(narrow));
    CHECK(GetFinalPathNameByHandleA(file, narrow, ansi_count + 1, VOLUME_NAME_DOS) == ansi_count && !narrow[ansi_count]);
    const char narrow_suffix[] = "\\file001.txt";
    CHECK(ansi_count >= sizeof(narrow_suffix) - 1);
    for (DWORD i = 0; i < sizeof(narrow_suffix); ++i)
        CHECK(narrow[ansi_count + 1 - sizeof(narrow_suffix) + i] == narrow_suffix[i]);

    struct { ULONG bytes; WCHAR name[MAX_PATH]; } normalized;
    IO_STATUS_BLOCK io;
    CHECK(QueryFile(file, &io, &normalized, sizeof(normalized), 48 /* FileNormalizedNameInformation */) == 0);
    CHECK(normalized.bytes >= sizeof(suffix) - sizeof(WCHAR) && normalized.bytes <= sizeof(normalized.name));
#ifdef __wasm__
    CHECK(required == ARRAYSIZE(suffix) + 12 && path[4] == L'C');
    const WCHAR mounted_suffix[] = L"\\input\\file001.txt";
    CHECK(normalized.bytes == sizeof(mounted_suffix) - sizeof(WCHAR));
    CHECK(GetFileInformationByHandleEx(file, FileNormalizedNameInfo, &normalized, sizeof(normalized)));
    for (DWORD i = 0; i < ARRAYSIZE(mounted_suffix) - 1; ++i) CHECK(normalized.name[i] == mounted_suffix[i]);
    const WCHAR opened[] = L"\\input\\FILE001.TXT";
    CHECK(GetFinalPathNameByHandleW(file, path, ARRAYSIZE(path), FILE_NAME_OPENED | VOLUME_NAME_NONE) == ARRAYSIZE(opened) - 1);
    for (DWORD i = 0; i < ARRAYSIZE(opened); ++i) CHECK(path[i] == opened[i]);
#endif
    CHECK(CloseHandle(file));
    CHECK(!GetFinalPathNameByHandleW(file, path, ARRAYSIZE(path), VOLUME_NAME_DOS) && GetLastError() == ERROR_INVALID_HANDLE);
    return 0;
}
static int check_metadata_opens(void)
{
    const struct {
        const WCHAR* path;
        DWORD access, sharing;
        BOOL directory;
    } cases[] = {
        {L"input", 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, TRUE},
        {L"input/nested/", FILE_READ_ATTRIBUTES, 0, TRUE},
        {L"output", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, TRUE},
        {L"input/file001.txt", FILE_READ_ATTRIBUTES, 0, FALSE}
    };
    for (unsigned index = 0; index < ARRAYSIZE(cases); ++index) {
        HANDLE handle = CreateFileW(cases[index].path, cases[index].access, cases[index].sharing, NULL,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(handle != INVALID_HANDLE_VALUE);
        FILE_STANDARD_INFO info;
        CHECK(GetFileInformationByHandleEx(handle, FileStandardInfo, &info, sizeof(info)) &&
            (info.Directory != FALSE) == cases[index].directory);
        if (cases[index].directory) {
            CHECK(!GetFileInformationByHandleEx(handle, FileIdBothDirectoryRestartInfo, buffer, sizeof(buffer)) &&
                GetLastError() == ERROR_ACCESS_DENIED);
        } else {
            char byte;
            DWORD count;
            CHECK(info.EndOfFile.QuadPart == 1);
            CHECK(!ReadFile(handle, &byte, 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        }
        CHECK(CloseHandle(handle));
    }
    CHECK(CreateFileW(L"input/file001.txt/", 0, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY);
    return 0;
}

static HANDLE directory(void)
{
    UNICODE_STRING name;
    if (!MakePath(L"input/", &name, NULL, NULL)) return INVALID_HANDLE_VALUE;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE handle;
    NTSTATUS status = OpenDirectory(&handle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes,
        &io, 7, 0x4021); /* directory, synchronous, backup intent */
    FreePath(&name);
    return status ? INVALID_HANDLE_VALUE : handle;
}

static int check_directory_ids(const FileIdentity* identity, const BY_HANDLE_FILE_INFORMATION* legacy)
{
    HANDLE handle = directory();
    CHECK(handle != INVALID_HANDLE_VALUE);
    WCHAR name[] = L"file001.txt";
    UNICODE_STRING mask = {sizeof(name) - sizeof(WCHAR), sizeof(name), name};
    IO_STATUS_BLOCK io;
    CHECK(QueryDirectoryEx(handle, NULL, NULL, NULL, &io, buffer, 512,
        81 /* FileIdAllExtdBothDirectoryInformation */, 3, &mask) == 0);
    const uint64_t file_index = ((uint64_t)legacy->nFileIndexHigh << 32) | legacy->nFileIndexLow;
    CHECK(io.Information >= 122 + mask.Length);
    uint64_t directory_index;
    memcpy(&directory_index, buffer + 72, sizeof(directory_index));
    CHECK(directory_index == file_index);
    for (size_t i = 0; i < sizeof(identity->id); ++i) CHECK(buffer[80 + i] == identity->id[i]);
    const unsigned char* name_bytes = (const unsigned char*)name;
    for (size_t i = 0; i < mask.Length; ++i) CHECK(buffer[122 + i] == name_bytes[i]);
    CHECK(CloseHandle(handle));
    return 0;
}

static int check_extended_query(void)
{
    HANDLE handle = directory();
    CHECK(handle != INVALID_HANDLE_VALUE);
    WCHAR pattern[] = L"file00?.txt";
    UNICODE_STRING mask = {sizeof(pattern) - sizeof(WCHAR), sizeof(pattern), pattern};
    DWORD first[32], next[32];
    IO_STATUS_BLOCK io;
    CHECK(QueryDirectoryEx(handle, NULL, NULL, NULL, &io, first, sizeof(first), 12, 3, &mask) == 0);
    CHECK(first[0] == 0 && first[2] == sizeof(pattern) - sizeof(WCHAR));
    const ULONG first_bytes = (ULONG)io.Information;
    CHECK(first_bytes == 12 + first[2]);
    const unsigned char* first_name = (const unsigned char*)(first + 3);
    const unsigned char* next_name = (const unsigned char*)(next + 3);
    emit(first_name, first[2]);
    HANDLE copy;
    const HANDLE process = GetCurrentProcess();
    CHECK(DuplicateHandle(process, handle, process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    WCHAR peek_pattern[] = L"plain";
    UNICODE_STRING peek_mask = {sizeof(peek_pattern) - sizeof(WCHAR), sizeof(peek_pattern), peek_pattern};
    const ULONG single_without_cursor_update = 0x12;
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(QueryDirectoryEx(copy, NULL, NULL, NULL, &io, next, sizeof(next), 12,
            single_without_cursor_update, &peek_mask) == 0);
        CHECK(next[0] == 0 && next[2] == peek_mask.Length && io.Information == 12 + next[2]);
        const unsigned char* expected = (const unsigned char*)peek_pattern;
        for (ULONG j = 0; j < next[2]; ++j) CHECK(next_name[j] == expected[j]);
    }
#ifdef __wasm__
    CHECK(QueryDirectoryEx(handle, NULL, NULL, NULL, &io, next, sizeof(next), 12, 4, NULL) == (NTSTATUS)0xc00000bb);
    CHECK(!io.Information);
#endif
    CHECK(QueryDirectory(copy, NULL, NULL, NULL, &io, next, sizeof(next), 12, TRUE, NULL, FALSE) == 0);
    CHECK(next[0] == 0 && next[2] == first[2] && io.Information == first_bytes);
    CHECK(next_name[12] != first_name[12]); /* file00?.txt differs at UTF-16 code unit 6. */
    emit(next_name, next[2]);
    CHECK(QueryDirectoryEx(handle, NULL, NULL, NULL, &io, next, sizeof(next), 12, 1, NULL) == 0);
    CHECK(next[0] >= first_bytes && next[0] < io.Information && next[2] == first[2]);
    for (ULONG i = 0; i < first[2]; ++i) CHECK(next_name[i] == first_name[i]);
    CHECK(CloseHandle(handle));
    CHECK(CloseHandle(copy));
    return 0;
}

static int check_directory_lookahead(void)
{
    HANDLE handle = directory(), copy;
    HANDLE process = GetCurrentProcess();
    CHECK(handle != INVALID_HANDLE_VALUE);
    CHECK(DuplicateHandle(process, handle, process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    UNICODE_STRING mask;
    WCHAR pattern[] = L"file00?.txt";
    mask.Buffer = pattern;
    mask.Length = mask.MaximumLength = sizeof(pattern) - sizeof(WCHAR);
    IO_STATUS_BLOCK io;
    /* The next complete record would end at byte 74. */
    CHECK(QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, 73, 12, FALSE, &mask, FALSE) == 0);
    CHECK(io.Information == 34);
    for (unsigned i = 0; i < 22; ++i)
        CHECK(buffer[12 + i] == ((const unsigned char*)L"file000.txt")[i]);
    CHECK(QueryDirectory(copy, NULL, NULL, NULL, &io, buffer, 19, 12, TRUE, NULL, FALSE) == TEST_BUFFER_OVERFLOW);
    CHECK(io.Information == 19);
    for (unsigned i = 0; i < 7; ++i)
        CHECK(buffer[12 + i] == ((const unsigned char*)L"file001.txt")[i]);
    CHECK(QueryDirectory(copy, NULL, NULL, NULL, &io, buffer, 512, 60, TRUE, NULL, FALSE) == 0);
    CHECK(io.Information == 110);
    for (unsigned i = 0; i < 22; ++i)
        CHECK(buffer[88 + i] == ((const unsigned char*)L"file001.txt")[i]);
    WCHAR replacement[] = L"plain";
    mask.Buffer = replacement;
    mask.Length = mask.MaximumLength = sizeof(replacement) - sizeof(WCHAR);
    CHECK(QueryDirectory(copy, NULL, NULL, NULL, &io, buffer, 512, 12, TRUE, &mask, TRUE) == 0);
    CHECK(io.Information == 22);
    for (unsigned i = 0; i < 10; ++i)
        CHECK(buffer[12 + i] == ((const unsigned char*)replacement)[i]);
    CHECK(QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, 512, 12, TRUE, NULL, FALSE) ==
        (NTSTATUS)0x80000006);
    CHECK(CloseHandle(copy) && CloseHandle(handle));
    return 0;
}

static int check_large_directory_peek(void)
{
    HANDLE handle = CreateFileW(L"input/nested/peek", FILE_LIST_DIRECTORY, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE copy, process = GetCurrentProcess();
    CHECK(handle != INVALID_HANDLE_VALUE);
    CHECK(DuplicateHandle(process, handle, process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    WCHAR narrow[] = L"p00?", all[] = L"p*";
    UNICODE_STRING ordinary = {sizeof(narrow) - sizeof(WCHAR), sizeof(narrow), narrow};
    UNICODE_STRING peek = {sizeof(all) - sizeof(WCHAR), sizeof(all), all};
    IO_STATUS_BLOCK io;
    CHECK(QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, 32, 12, TRUE, &ordinary, FALSE) == 0);
    CHECK(io.Information == 20);
    emit(buffer + 12, 8);

    /* Each name occupies 20 bytes, with four padding bytes between entries. */
    const ULONG capacities[] = {65536, 24 * 700 - 5, 24 * 700 - 4, 65536};
    const ULONG counts[] = {1000, 699, 700, 1000};
    for (unsigned i = 0; i < ARRAYSIZE(capacities); ++i) {
        CHECK(QueryDirectoryEx(copy, NULL, NULL, NULL, &io, buffer, capacities[i], 12, 0x10, &peek) == 0);
        CHECK(io.Information == 24 * counts[i] - 4);
        for (ULONG n = 0; n < counts[i]; ++n) {
            const unsigned char* entry = buffer + 24 * n;
            ULONG next, name_bytes;
            memcpy(&next, entry, sizeof(next));
            memcpy(&name_bytes, entry + 8, sizeof(name_bytes));
            CHECK(next == (n + 1 == counts[i] ? 0u : 24u) && name_bytes == 8);
            memmove(buffer + 8 * n, entry + 12, 8);
        }
        /* Compare every name with the native run in one stream write. */
        emit(buffer, 8 * counts[i]);
    }
    CHECK(QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, 32, 12, TRUE, NULL, FALSE) == 0);
    CHECK(io.Information == 20);
    emit(buffer + 12, 8);
    CHECK(CloseHandle(copy) && CloseHandle(handle));
    return 0;
}

static NTSTATUS query(HANDLE handle, ULONG kind, ULONG capacity, BOOLEAN single, const WCHAR* pattern, BOOLEAN restart)
{
    UNICODE_STRING mask;
    mask.Buffer = (WCHAR*)pattern;
    mask.Length = 0;
    if (pattern) while (pattern[mask.Length / 2]) mask.Length += 2;
    mask.MaximumLength = mask.Length;
    IO_STATUS_BLOCK io;
    io.Information = 0;
    NTSTATUS status = QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, capacity, kind,
        single, pattern ? &mask : NULL, restart);
    word((uint32_t)status);
    word((uint32_t)io.Information);
    /* The native and guest runs use the same directory entries. */
    if ((status == 0 || (uint32_t)status == 0x80000005) && io.Information) {
        ULONG position = 0;
        ULONG name_offset;
        switch (kind) {
        case 1: name_offset = 64; break;
        case 2: name_offset = 68; break;
        case 3: name_offset = 94; break;
        case 12: name_offset = 12; break;
        case 37: name_offset = 104; break;
        case 38: name_offset = 80; break;
        case 60: name_offset = 88; break;
        case 63: name_offset = 114; break;
        case 78: name_offset = 80; break;
        case 79: name_offset = 106; break;
        case 80: name_offset = 96; break;
        case 81: name_offset = 122; break;
        default: TEST_ABORT();
        }
        ULONG length_offset = kind == 12 ? 8 : 60;
        for (;;) {
            if (position + name_offset > io.Information) break;
            uint32_t next = *(uint32_t*)(buffer + position);
            uint32_t bytes = *(uint32_t*)(buffer + position + length_offset);
            word(bytes);
            if (kind == 37) emit(buffer + position + 96, 8);
            if (kind == 38 || kind == 78 || kind == 79) emit(buffer + position + 72, 8);
            if (kind == 60 || kind == 63) emit(buffer + position + 72, 16);
            if (kind == 80 || kind == 81) emit(buffer + position + 72, 24);
            ULONG available = (ULONG)io.Information - position - name_offset;
            emit(buffer + position + name_offset, bytes < available ? bytes : available);
            if (!next) break;
            if (next > io.Information - position) TEST_ABORT();
            position += next;
        }
    }
    return status;
}
int main(void)
{
#ifndef __wasm__
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    QueryDirectory = (QueryFn)GetProcAddress(module, "NtQueryDirectoryFile");
    QueryDirectoryEx = (QueryExFn)GetProcAddress(module, "NtQueryDirectoryFileEx");
    QueryFile = (MetadataFn)GetProcAddress(module, "NtQueryInformationFile");
    QueryByName = (MetadataByNameFn)GetProcAddress(module, "NtQueryInformationByName");
    QueryAttributes = (AttributesFn)GetProcAddress(module, "NtQueryAttributesFile");
    QueryFullAttributes = (AttributesFn)GetProcAddress(module, "NtQueryFullAttributesFile");
    GetInfoByName = (GetInfoByNameFn)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "GetFileInformationByName");
    QueryVolume = (MetadataFn)GetProcAddress(module, "NtQueryVolumeInformationFile");
    OpenDirectory = (OpenFn)GetProcAddress(module, "NtOpenFile");
    MakePath = (PathFn)GetProcAddress(module, "RtlDosPathNameToNtPathName_U");
    FreePath = (FreeFn)GetProcAddress(module, "RtlFreeUnicodeString");
    OpenLink = (OpenLinkFn)GetProcAddress(module, "NtOpenSymbolicLinkObject");
    QueryLink = (QueryLinkFn)GetProcAddress(module, "NtQuerySymbolicLinkObject");
    CHECK(QueryDirectory && QueryDirectoryEx && QueryFile && QueryByName && QueryAttributes && QueryFullAttributes &&
        GetInfoByName && QueryVolume && OpenDirectory && MakePath && FreePath && OpenLink && QueryLink);
#endif
    const int extended_error = check_extended_query();
    if (extended_error) return extended_error;
    const int lookahead_error = check_directory_lookahead();
    if (lookahead_error) return lookahead_error;
    const int peek_error = check_large_directory_peek();
    if (peek_error) return peek_error;
    const int narrow_error = check_narrow_file_names();
    if (narrow_error) return narrow_error;
    const int final_name_error = check_final_name();
    if (final_name_error) return final_name_error;
    const int metadata_open_error = check_metadata_opens();
    if (metadata_open_error) return metadata_open_error;
    const int relative_metadata_error = check_relative_metadata();
    if (relative_metadata_error) return relative_metadata_error;
    HANDLE file = CreateFileW(L"input/file001.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    const int stat_error = check_file_stat(file);
    if (stat_error) return stat_error;
    const int metadata_error = check_metadata_buffers(file);
    if (metadata_error) return metadata_error;
    int stream_error = check_stream_metadata(file, FALSE);
    if (stream_error) return stream_error;
    int filesystem_error = check_filesystem(file);
    if (filesystem_error) return filesystem_error;
    const int volume_path_error = check_volume_paths(file);
    if (volume_path_error) return volume_path_error;
    FileIdentity identity = {0};
    CHECK(GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity)));
    emit(&identity, sizeof(identity));
    BY_HANDLE_FILE_INFORMATION combined;
    CHECK(GetFileInformationByHandle(file, &combined));
    const int ids_error = check_directory_ids(&identity, &combined);
    if (ids_error) return ids_error;
    word(combined.dwVolumeSerialNumber);
    word(combined.nFileIndexHigh);
    word(combined.nFileIndexLow);
    word(combined.nNumberOfLinks);
    word(combined.dwFileAttributes);
    CHECK(combined.nFileSizeHigh == 0 && combined.nFileSizeLow == 1);
    struct { DWORD length; WCHAR name[512]; } full_name;
    const WCHAR suffix[] = L"\\file001.txt";
    const size_t suffix_units = sizeof(suffix) / sizeof(suffix[0]) - 1;
    CHECK(GetFileInformationByHandleEx(file, FileNameInfo, &full_name, sizeof(full_name)));
    size_t units = full_name.length / sizeof(WCHAR);
    CHECK(units >= suffix_units && units <= sizeof(full_name.name) / sizeof(full_name.name[0]));
    for (size_t i = 0; i < suffix_units; ++i) CHECK(full_name.name[units - suffix_units + i] == suffix[i]);
#ifdef __wasm__
    CHECK(units == suffix_units + 6); /* Ordinary C:\input component. */
#endif
    CHECK(!GetFileInformationByHandleEx(file, FileNameInfo, &full_name, sizeof(DWORD) + sizeof(WCHAR)));
    DWORD alignment = 0;
    FILE_COMPRESSION_INFO compression;
    CHECK(GetFileInformationByHandleEx(file, FileAlignmentInfo, &alignment, sizeof(alignment)));
    CHECK(GetFileInformationByHandleEx(file, FileCompressionInfo, &compression, sizeof(compression)));
    word(alignment);
    emit(&compression.CompressedFileSize, sizeof(compression.CompressedFileSize));
    word(compression.CompressionFormat);
    word(compression.CompressionUnitShift);
    word(compression.ChunkShift);
    word(compression.ClusterShift);
    CHECK(!GetFileInformationByHandleEx(file, FileCompressionInfo, &compression, sizeof(compression) - 1));
    CHECK(!GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity) - 1));
    CHECK(CloseHandle(file));
    CHECK(!GetFileInformationByHandle(file, &combined));
    CHECK(!GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity)));
    file = CreateFileW(L"input/file001.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity)));
    emit(&identity, sizeof(identity));
    CHECK(CloseHandle(file));
    const ULONG classes[] = {1, 2, 3, 12, 37, 38, 60, 63, 78, 79, 80, 81};
    const ULONG capacities[] = {0, 11, 12, 13, 14, 63, 64, 67, 68, 79, 80, 87, 88, 93, 94, 95, 96,
        103, 104, 105, 106, 113, 114, 121, 122, 128};
    for (unsigned c = 0; c < sizeof(classes) / sizeof(classes[0]); ++c) {
        for (unsigned n = 0; n < sizeof(capacities) / sizeof(capacities[0]); ++n) {
            HANDLE handle = directory();
            CHECK(handle != INVALID_HANDLE_VALUE);
            query(handle, classes[c], capacities[n], TRUE, L"file001.txt", TRUE);
            query(handle, classes[c], 512, TRUE, NULL, FALSE);
            query(handle, classes[c], 512, TRUE, L"plain", TRUE); /* replace the mask on restart */
            CHECK(CloseHandle(handle));
        }
        HANDLE handle = directory();
        CHECK(handle != INVALID_HANDLE_VALUE);
        unsigned pages = 0;
        NTSTATUS status = query(handle, classes[c], 512, FALSE, L"*.txt", FALSE);
        while (!status && ++pages < 400) status = query(handle, classes[c], 512, FALSE, NULL, FALSE);
        CHECK((uint32_t)status == 0x80000006 && pages > 1 && pages < 400);
        query(handle, classes[c], 65536, FALSE, NULL, TRUE);
        CHECK(CloseHandle(handle));
    }
    HANDLE handle = CreateFileW(L"input", FILE_LIST_DIRECTORY, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(handle != INVALID_HANDLE_VALUE);
    CHECK(WaitForSingleObject(handle, 0) == WAIT_OBJECT_0);
    stream_error = check_stream_metadata(handle, TRUE);
    if (stream_error) return stream_error;
    filesystem_error = check_filesystem(handle);
    if (filesystem_error) return filesystem_error;
    CHECK(GetFileInformationByHandleEx(handle, FileIdBothDirectoryRestartInfo, buffer, sizeof(buffer)));
    CHECK(GetFileInformationByHandleEx(handle, FileIdExtdDirectoryRestartInfo, buffer, sizeof(buffer)));
    CHECK(CloseHandle(handle));
    handle = directory();
    CHECK(handle != INVALID_HANDLE_VALUE);
    query(handle, 12, 512, FALSE, L"absent*", TRUE);
    query(handle, 12, 512, FALSE, NULL, FALSE);
    CHECK(CloseHandle(handle));
    query(handle, 12, 512, FALSE, NULL, FALSE);
    return 0;
}
