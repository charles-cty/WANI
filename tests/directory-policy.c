/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)
int main(void)
{
    WIN32_FIND_DATAW data;
    HANDLE search = FindFirstFileW(L"input/junction", &data);
    CHECK(search != INVALID_HANDLE_VALUE);
    CHECK(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    CHECK(FindClose(search));
    CHECK(FindFirstFileW(L"input/junction/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(FindFirstFileW(L"input/../external/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(FindFirstFileW(L"output/junction/*", &data) == INVALID_HANDLE_VALUE);
    CHECK(GetFileAttributesW(L"input/junction") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesW(L"output/junction/secret") == INVALID_FILE_ATTRIBUTES);
    CHECK(!CreateDirectoryW(L"input/denied", NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!CreateDirectoryW(L"output/junction/denied", NULL));
    CHECK(!CreateDirectoryW(L"output/../external/denied", NULL));
    WCHAR current[4];
    CHECK(GetCurrentDirectoryW(4, current) == 3 && current[0] == L'I' && current[3] == 0);
    CHECK(!SetCurrentDirectoryW(L"output/junction"));
    CHECK(!SetCurrentDirectoryW(L"output/../external"));
    CHECK(!SetCurrentDirectoryW(L"input/plain"));
    CHECK(GetCurrentDirectoryW(4, current) == 3 && current[0] == L'I' && current[3] == 0);
    CHECK(!CreateDirectoryW(L"denied", NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    WCHAR full[MAX_PATH];
    WCHAR* part = full;
    CHECK(GetFullPathNameW(L"output/../../", MAX_PATH, full, &part) == 3);
    CHECK(full[0] == L'O' && full[1] == L':' && full[2] == L'\\' && !full[3] && !part);
    CHECK(!GetFullPathNameW(L"C:\\outside", MAX_PATH, full, &part));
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
