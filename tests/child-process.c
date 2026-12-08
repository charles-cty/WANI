/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

int main(int argc, char** argv)
{
    CHECK(argc >= 2);
    if (!strcmp(argv[1], "spin")) { volatile unsigned long value = 0; for (;;) ++value; }
    if (!strcmp(argv[1], "259")) return 259;
    CHECK(argc == 3 && !strcmp(argv[1], "two words") && !strcmp(argv[2], "\xce\xa9\xe4\xb8\xad"));
    WCHAR environment[64], directory[1024];
    CHECK(GetEnvironmentVariableW(L"WANI_CHILD", environment, ARRAYSIZE(environment)) == 6);
    CHECK(!wcscmp(environment, L"value\x03a9"));
    CHECK(GetCurrentDirectoryW(ARRAYSIZE(directory), directory) && !wcscmp(directory, L"C:\\output"));
    HANDLE file = CreateFileW(L"child-result.bin", GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    const unsigned char payload[] = {0x13, 0x80, 0x41, 0, 0xff};
    DWORD count;
    CHECK(WriteFile(file, payload, sizeof(payload), &count, NULL) && count == sizeof(payload) && CloseHandle(file));
    return 37;
}
