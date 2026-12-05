/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>

int main(void)
{
    HANDLE missing = CreateFileW(L"input\\missing.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (missing != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_NOT_FOUND) return 1;

    HANDLE file = CreateFileW(L"input\\payload.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 2;
    char buffer[64];
    DWORD size;
    if (!ReadFile(file, buffer, sizeof(buffer), &size, NULL) || !CloseHandle(file)) return 3;

    file = CreateFileW(L"output\\copy.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 4;
    DWORD written;
    if (!WriteFile(file, buffer, size, &written, NULL) || written != size || !CloseHandle(file)) return 5;
    return 0;
}
