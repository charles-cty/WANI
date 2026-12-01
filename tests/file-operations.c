/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
int main(void)
{
    HANDLE input = CreateFileW(L"input/large.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE);
    LARGE_INTEGER size, distance, position;
    CHECK(GetFileSizeEx(input, &size) && size.QuadPart == 131077);
    WIN32_FILE_ATTRIBUTE_DATA attributes;
    CHECK(GetFileAttributesExW(L"input/large.bin", GetFileExInfoStandard, &attributes));
    CHECK(attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 131077);
    CHECK(!GetFileAttributesExW(L"input/missing.bin", GetFileExInfoStandard, &attributes));
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GetFileType(input) == FILE_TYPE_DISK);
    FILE_STANDARD_INFO standard;
    FILE_BASIC_INFO basic;
    CHECK(GetFileInformationByHandleEx(input, FileStandardInfo, &standard, sizeof(standard)));
    CHECK(standard.EndOfFile.QuadPart == 131077 && !standard.Directory && standard.NumberOfLinks >= 1);
    CHECK(GetFileInformationByHandleEx(input, FileBasicInfo, &basic, sizeof(basic)));
    CHECK(basic.CreationTime.QuadPart > 0 && !(basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    FILETIME created, accessed, written;
    CHECK(GetFileTime(input, &created, &accessed, &written));
    CHECK(created.dwLowDateTime == basic.CreationTime.LowPart && created.dwHighDateTime == (DWORD)basic.CreationTime.HighPart);
    distance.QuadPart = -3;
    CHECK(SetFilePointerEx(input, distance, &position, FILE_END) && position.QuadPart == 131074);
    unsigned char data[8] = {0};
    DWORD count;
    CHECK(ReadFile(input, data, sizeof(data), &count, NULL) && count == 3);
    for (unsigned i = 0; i < count; ++i) CHECK(data[i] == (unsigned char)((131074 + i) * 29 + 7));
    CHECK(ReadFile(input, data, 1, &count, NULL) && count == 0);
    distance.QuadPart = -131078;
    CHECK(!SetFilePointerEx(input, distance, &position, FILE_CURRENT) && GetLastError() == ERROR_NEGATIVE_SEEK);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(input, distance, &position, FILE_CURRENT) && position.QuadPart == 131077);
    distance.QuadPart = 2;
    CHECK(SetFilePointerEx(input, distance, NULL, FILE_BEGIN));
    CHECK(ReadFile(input, data, 1, &count, NULL) && count == 1 && data[0] == 65);
    CHECK(!SetEndOfFile(input) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!SetFileTime(input, &created, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(input));
    CHECK(!GetFileSizeEx(input, &size) && GetLastError() == ERROR_INVALID_HANDLE);

    HANDLE metadata = CreateFileW(L"input/large.bin", 0, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    CHECK(GetFileSizeEx(metadata, &size) && size.QuadPart == 131077);
    CHECK(!ReadFile(metadata, data, 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(metadata));

    HANDLE output = CreateFileW(L"output/positions.bin", GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(output, "abcdefgh", 8, &count, NULL) && count == 8);
    distance.QuadPart = 2;
    CHECK(SetFilePointerEx(output, distance, NULL, FILE_BEGIN));
    CHECK(WriteFile(output, "XY", 2, &count, NULL) && count == 2);
    CHECK(SetEndOfFile(output));
    CHECK(GetFileSizeEx(output, &size) && size.QuadPart == 4);
    distance.QuadPart = 6;
    CHECK(SetFilePointerEx(output, distance, NULL, FILE_BEGIN));
    CHECK(SetEndOfFile(output));
    CHECK(GetFileSizeEx(output, &size) && size.QuadPart == 6);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 6);
    CHECK(WriteFile(output, "!", 1, &count, NULL) && count == 1);
    CHECK(FlushFileBuffers(output));
    ULARGE_INTEGER write_ticks;
    write_ticks.QuadPart = 132274080000000000ULL; /* 2020-02-29 00:00:00 UTC */
    const FILETIME expected_write = {write_ticks.LowPart, write_ticks.HighPart};
    FILETIME initial_creation, updated_creation, updated_write;
    CHECK(GetFileTime(output, &initial_creation, NULL, NULL));
    CHECK(SetFileTime(output, NULL, NULL, &expected_write));
    CHECK(GetFileTime(output, &updated_creation, NULL, &updated_write));
    CHECK(updated_creation.dwLowDateTime == initial_creation.dwLowDateTime &&
        updated_creation.dwHighDateTime == initial_creation.dwHighDateTime);
    CHECK(updated_write.dwLowDateTime == expected_write.dwLowDateTime &&
        updated_write.dwHighDateTime == expected_write.dwHighDateTime);
    CHECK(CloseHandle(output));
    CHECK(!FlushFileBuffers(output) && GetLastError() == ERROR_INVALID_HANDLE);
    return 0;
}
