/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)

static int check_dos_devices(void)
{
    const WCHAR expected_wide[] = L"C:\\\0I:\\\0O:\\\0";
    const char expected_ansi[] = "C:\\\0I:\\\0O:\\\0";
    WCHAR wide[ARRAYSIZE(expected_wide)] = {0};
    char ansi[ARRAYSIZE(expected_ansi)] = {0};
    const DWORD expected_mask = (1u << ('C' - 'A')) | (1u << ('I' - 'A')) | (1u << ('O' - 'A'));
    CHECK(GetLogicalDrives() == expected_mask);
    CHECK(GetLogicalDriveStringsW(0, NULL) == ARRAYSIZE(wide));
    CHECK(GetLogicalDriveStringsA(0, NULL) == ARRAYSIZE(ansi));
    wide[0] = L'?';
    ansi[0] = '?';
    CHECK(GetLogicalDriveStringsW(ARRAYSIZE(wide) - 1, wide) == ARRAYSIZE(wide) && wide[0] == L'?');
    CHECK(GetLogicalDriveStringsA(ARRAYSIZE(ansi) - 1, ansi) == ARRAYSIZE(ansi) && ansi[0] == '?');
    CHECK(GetLogicalDriveStringsW(ARRAYSIZE(wide), wide) == ARRAYSIZE(wide) - 1);
    CHECK(GetLogicalDriveStringsA(ARRAYSIZE(ansi), ansi) == ARRAYSIZE(ansi) - 1);
    for (UINT i = 0; i < ARRAYSIZE(wide); ++i) CHECK(wide[i] == expected_wide[i] && ansi[i] == expected_ansi[i]);

    const HANDLE process = GetCurrentProcess();
    DWORD handles, count;
    CHECK(GetProcessHandleCount(process, &handles));
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE directory = NULL;
    CHECK(NtOpenDirectoryObject(&directory, 1, &attributes) == (NTSTATUS)0xc0000034 && !directory);
    RtlInitUnicodeString(&name, L"\\dosdevices");
    CHECK(NtOpenDirectoryObject(&directory, 1, &attributes) == 0 && directory);
    HANDLE duplicate = NULL;
    CHECK(DuplicateHandle(process, directory, process, &duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS));
    CHECK(duplicate != directory && GetProcessHandleCount(process, &count) && count == handles + 2);
    CHECK(GetHandleInformation(duplicate, &count) && count == HANDLE_FLAG_INHERIT);
    CHECK(CloseHandle(directory));
    _Alignas(DIRECTORY_BASIC_INFORMATION) unsigned char storage[256];
    DIRECTORY_BASIC_INFORMATION* entries = (DIRECTORY_BASIC_INFORMATION*)storage;
    ULONG cursor = 5, size;
    CHECK(NtQueryDirectoryObject(directory, entries, sizeof(storage), TRUE, TRUE, &cursor, &size) == (NTSTATUS)0xc0000008);
    CHECK(NtQueryDirectoryObject(duplicate, entries, 0, TRUE, TRUE, &cursor, &size) == (NTSTATUS)0xc0000023);
    CHECK(cursor == 5 && size > 2 * sizeof(*entries) && size < sizeof(storage));
    CHECK(NtQueryDirectoryObject(duplicate, entries, size, FALSE, TRUE, &cursor, &size) == (NTSTATUS)0x00000105);
    CHECK(cursor == 1 && entries[0].ObjectName.Length == 4 && entries[0].ObjectName.Buffer[0] == L'C' &&
        entries[0].ObjectName.Buffer[1] == L':' && !entries[0].ObjectName.Buffer[2] && !entries[1].ObjectName.Buffer);
    CHECK(NtQueryDirectoryObject(duplicate, entries, sizeof(storage), TRUE, FALSE, &cursor, &size) == 0);
    CHECK(cursor == 2 && entries[0].ObjectName.Length == 4 && entries[0].ObjectName.Buffer[0] == L'I');
    CHECK(NtQueryDirectoryObject(duplicate, entries, sizeof(storage), TRUE, FALSE, &cursor, &size) == 0);
    CHECK(cursor == 3 && entries[0].ObjectName.Buffer[0] == L'O');
    CHECK(NtQueryDirectoryObject(duplicate, entries, sizeof(storage), TRUE, FALSE, &cursor, &size) == (NTSTATUS)0x8000001a);
    CHECK(cursor == 3 && !entries[0].ObjectName.Buffer && CloseHandle(duplicate));
    RtlInitUnicodeString(&name, L"\\??");
    HANDLE alias;
    CHECK(NtOpenDirectoryObject(&alias, 1, &attributes) == 0 && alias != duplicate && alias != directory);
    CHECK(NtQueryDirectoryObject(alias, entries, sizeof(storage), FALSE, TRUE, &cursor, &size) == 0);
    CHECK(cursor == 3 && entries[0].ObjectName.Buffer[0] == L'C' &&
        entries[1].ObjectName.Buffer[0] == L'I' && entries[2].ObjectName.Buffer[0] == L'O' && !entries[3].ObjectName.Buffer);
    CHECK(CloseHandle(alias));
    CHECK(GetProcessHandleCount(process, &count) && count == handles);
    return 0;
}

int main(void)
{
    const int drives = check_dos_devices();
    if (drives) return drives;
    WIN32_FIND_DATAW data;
    HANDLE search = FindFirstFileW(L"input/junction", &data);
    CHECK(search != INVALID_HANDLE_VALUE);
    CHECK(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    CHECK(data.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);
    CHECK(FindClose(search));
    CHECK(FindFirstFileW(L"input/junction/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(FindFirstFileW(L"input/../external/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(FindFirstFileW(L"output/junction/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(GetFileAttributesW(L"input/junction") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesW(L"output/junction/secret") == INVALID_FILE_ATTRIBUTES);
    CHECK(CreateFileW(L"input/junction", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL) == INVALID_HANDLE_VALUE);
    FILE_STAT_BASIC_INFORMATION stat;
    stat.FileId.QuadPart = -1;
    CHECK(!GetFileInformationByName(L"output/junction/secret", FileStatBasicByNameInfo, &stat, sizeof(stat)));
    CHECK(stat.FileId.QuadPart == -1);
    HANDLE root = CreateFileW(L"input", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(root != INVALID_HANDLE_VALUE);
    UNICODE_STRING path = RTL_CONSTANT_STRING(L"junction\\secret");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path, OBJ_CASE_INSENSITIVE, root, NULL);
    FILE_BASIC_INFORMATION basic = {.FileAttributes = UINT32_MAX};
    CHECK(NtQueryAttributesFile(&attributes, &basic) == (NTSTATUS)0xc0000022 && basic.FileAttributes == UINT32_MAX);
    CHECK(CloseHandle(root));
    DWORD high = 1;
    CHECK(GetCompressedFileSizeW(L"output/junction/secret", &high) == INVALID_FILE_SIZE && high == 1);
    CHECK(!CreateDirectoryW(L"input/denied", NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!CreateDirectoryW(L"output/junction/denied", NULL));
    CHECK(!CreateDirectoryW(L"output/../external/denied", NULL));
    WCHAR current[4];
    CHECK(GetCurrentDirectoryW(4, current) == 3 && current[0] == L'C' && current[3] == 0);
    CHECK(!SetCurrentDirectoryW(L"output/junction"));
    CHECK(!SetCurrentDirectoryW(L"output/../external"));
    CHECK(!SetCurrentDirectoryW(L"input/plain"));
    CHECK(GetCurrentDirectoryW(4, current) == 3 && current[0] == L'C' && current[3] == 0);
    CHECK(!CreateDirectoryW(L"denied", NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    WCHAR full[MAX_PATH];
    WCHAR* part = full;
    CHECK(GetFullPathNameW(L"output/../../", MAX_PATH, full, &part) == 3);
    CHECK(full[0] == L'C' && full[1] == L':' && full[2] == L'\\' && !full[3] && !part);
    CHECK(GetFullPathNameW(L"X:\\outside", MAX_PATH, full, &part) == 10);
    CHECK(!GetFullPathNameW(L"\\\\host\\share\\outside", MAX_PATH, full, &part));
    /* Invalid heap pointers must report invalid handles without touching memory. */
    CHECK(!FindClose((HANDLE)(ULONG_PTR)0xfffffff0) && GetLastError() == ERROR_INVALID_HANDLE);
    search = FindFirstFileW(L"input/plain", &data);
    CHECK(search != INVALID_HANDLE_VALUE && FindClose(search));
    CHECK(!FindClose(search) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE searches[256];
    unsigned opened = 0;
    for (; opened < 256; ++opened) {
        searches[opened] = FindFirstFileW(L"input/*", &data);
        if (searches[opened] == INVALID_HANDLE_VALUE) break;
    }
    CHECK(opened > 1 && opened < 256 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    for (unsigned index = 0; index < opened; ++index) CHECK(FindClose(searches[index]));
    /* Freed blocks must support repeated searches after memory.grow is denied. */
    for (unsigned iteration = 0; iteration < 150; ++iteration) {
        search = FindFirstFileW(L"input/*", &data);
        CHECK(search != INVALID_HANDLE_VALUE && FindClose(search));
    }
    return 0;
}
