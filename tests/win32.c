/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>

#define CHECK(condition, code) do { if (!(condition)) return (code); } while (0)
static unsigned char buffer[131077];
int main(void)
{
    HANDLE missing = CreateFileW(L"input\\missing.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(missing == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, 1);
    HANDLE input = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE, 2);
    HANDLE independent = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(independent != INVALID_HANDLE_VALUE, 21);
    DWORD count = 123;
    CHECK(ReadFile(input, buffer, 0, &count, NULL) && count == 0, 3);
    CHECK(ReadFile(input, buffer, 3, &count, NULL) && count == 3, 4);
    CHECK(buffer[0] == 'a' && buffer[1] == 'B' && buffer[2] == 0, 5);
    CHECK(ReadFile(input, buffer, 20, &count, NULL) && count == 2, 6);
    CHECK(buffer[0] == 'z' && buffer[1] == 255, 7);
    CHECK(ReadFile(independent, buffer, 1, &count, NULL) && count == 1 && buffer[0] == 'a', 22);
    CHECK(CloseHandle(independent), 23);
    CHECK(ReadFile(input, buffer, 20, &count, NULL) && count == 0, 8);
    count = 123;
    CHECK(!WriteFile(input, buffer, 1, &count, NULL), 9);
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && count == 0, 10);
    CHECK(CloseHandle(input), 11);
    count = 123;
    CHECK(!ReadFile(input, buffer, 1, &count, NULL), 12);
    CHECK(GetLastError() == ERROR_INVALID_HANDLE && count == 0, 13);
    CHECK(!CloseHandle(input) && GetLastError() == ERROR_INVALID_HANDLE, 14);
    HANDLE output = CreateFileW(L"output\\unicode-\x03a9-\xd83d\xde00.bin", GENERIC_WRITE,
        FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE, 15);
    for (DWORD i = 0; i < sizeof(buffer); ++i) buffer[i] = (unsigned char)(i * 17 + 3);
    CHECK(WriteFile(output, buffer, sizeof(buffer), &count, NULL) && count == sizeof(buffer), 16);
    count = 123;
    CHECK(!ReadFile(output, buffer, 1, &count, NULL), 17);
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && count == 0, 18);
    CHECK(CloseHandle(output), 19);
    output = CreateFileW(L"output\\unicode-\x03a9-\xd83d\xde00.bin", GENERIC_WRITE,
        FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, 20);
    input = CreateFileW(L"input\\large.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE, 24);
    CHECK(ReadFile(input, buffer, sizeof(buffer), &count, NULL) && count == sizeof(buffer), 25);
    for (DWORD i = 0; i < sizeof(buffer); ++i) CHECK(buffer[i] == (unsigned char)(i * 29 + 7), 26);
    CHECK(ReadFile(input, buffer, 1, &count, NULL) && count == 0, 27);
    CHECK(CloseHandle(input), 28);
    return 0;
}
