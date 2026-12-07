/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#define CHECK(condition, code) do { if (!(condition)) return (code); } while (0)
static WCHAR long_path[4097];
static BOOL rejected(const WCHAR* name, DWORD creation, DWORD flags, DWORD error)
{
    HANDLE file = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, creation, flags, NULL);
    if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); return FALSE; }
    return GetLastError() == error;
}
int main(void)
{
    CHECK(rejected(L"input\\input.bin", CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED), 1);
    CHECK(rejected(L"input\\input.bin", OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, ERROR_ACCESS_DENIED), 2);
    CHECK(rejected(L"output\\denied.bin", CREATE_NEW, FILE_FLAG_OVERLAPPED, ERROR_NOT_SUPPORTED), 3);
    CHECK(rejected(L"X:\\denied.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED), 4);
    CHECK(rejected(L"input\\denied.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED), 5);
    CHECK(rejected(L"output\\..\\denied.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED), 6);
    CHECK(rejected(L"output\\bad\xd800.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_INVALID_PARAMETER), 7);
    CHECK(rejected(L"output\\bad\xdc00.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_INVALID_PARAMETER), 8);
    const WCHAR* prefix = L"O:\\";
    for (unsigned i = 0; i < 3; ++i) long_path[i] = prefix[i];
    /* 2048 two-byte UTF-8 characters fit the byte limit, but not a component. */
    for (unsigned i = 3; i < 2051; ++i) long_path[i] = 0x03a9;
    long_path[2051] = 0;
    CHECK(rejected(long_path, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_FILENAME_EXCED_RANGE), 9);
    long_path[2051] = 0x03a9;
    long_path[2052] = 0;
    CHECK(rejected(long_path, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_INVALID_PARAMETER), 10);
    for (unsigned i = 3; i < 4096; ++i) long_path[i] = 'a';
    long_path[4096] = 0;
    CHECK(rejected(long_path, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_PATH_NOT_FOUND), 11);
    HANDLE first = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(first != INVALID_HANDLE_VALUE, 12);
    CHECK(CloseHandle(first), 13);
    HANDLE second = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(second != INVALID_HANDLE_VALUE && second != first, 14);
    DWORD count = 123;
    unsigned char byte;
    CHECK(!ReadFile(first, &byte, 1, &count, NULL) && GetLastError() == ERROR_INVALID_HANDLE, 15);
    OVERLAPPED overlapped = {.Offset = 1, .hEvent = second};
    CHECK(!ReadFile(second, &byte, 1, &count, &overlapped) && GetLastError() == ERROR_NOT_SUPPORTED, 16);
    CHECK(ReadFile(second, &byte, 1, &count, NULL) && count == 1 && byte == 'a', 17);
    CHECK(CloseHandle(second), 18);
    CHECK(WaitForSingleObject(second, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE, 26);
    CHECK(WaitForSingleObject(GetCurrentProcess(), 0) == WAIT_FAILED && GetLastError() == ERROR_NOT_SUPPORTED, 27);
    /* Ten 400-byte components plus separators and a 77-byte leaf plus the C:/input/ prefix = 4096 bytes. */
    unsigned position = 0;
    const WCHAR* input_prefix = L"input\\";
    while (input_prefix[position]) { long_path[position] = input_prefix[position]; ++position; }
    for (unsigned component = 0; component < 10; ++component) {
        for (unsigned i = 0; i < 200; ++i) long_path[position++] = 0x03a9;
        long_path[position++] = '\\';
    }
    for (unsigned i = 0; i < 77; ++i) long_path[position++] = 'a';
    long_path[position] = 0;
    HANDLE boundary = CreateFileW(long_path, GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(boundary != INVALID_HANDLE_VALUE, 19);
    CHECK(ReadFile(boundary, &byte, 1, &count, NULL) && count == 1 && byte == 'X', 20);
    CHECK(GetFinalPathNameByHandleW(boundary, NULL, 0, VOLUME_NAME_DOS) == position + 8, 23);
    CHECK(CloseHandle(boundary), 21);
    long_path[position++] = 'a';
    long_path[position] = 0;
    boundary = CreateFileW(long_path, GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(boundary == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILENAME_EXCED_RANGE, 22);
    CHECK(rejected(L"\\\\?\\O:\\..\\denied.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_INVALID_PARAMETER), 24);
    CHECK(rejected(L"\\\\?\\X:\\denied.bin", CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED), 25);
    return 0;
}
