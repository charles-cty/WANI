/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>

/* Relative input and output directories are explicit runtime grants. */
int main(void)
{
    unsigned char buffer[16384];
    HANDLE input = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (input == INVALID_HANDLE_VALUE) return 1;
    HANDLE output = CreateFileW(L"output\\output.bin", GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (output == INVALID_HANDLE_VALUE) {
        CloseHandle(input);
        return 2;
    }
    int result = 0;
    for (;;) {
        DWORD count = 0;
        if (!ReadFile(input, buffer, sizeof(buffer), &count, NULL)) {
            result = 3;
            break;
        }
        if (!count) break;
        for (DWORD index = 0; index < count; ++index) {
            if (buffer[index] >= 'a' && buffer[index] <= 'z') buffer[index] -= 'a' - 'A';
        }
        DWORD offset = 0;
        while (offset < count) {
            DWORD written = 0;
            if (!WriteFile(output, buffer + offset, count - offset, &written, NULL) || !written) {
                result = 4;
                break;
            }
            offset += written;
        }
        if (result) break;
    }
    if (!CloseHandle(output) && !result) result = 5;
    if (!CloseHandle(input) && !result) result = 6;
    return result;
}
