/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
static unsigned char block[65536];
int main(int argc, char** argv)
{
    if (argc != 2) return 20;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
    DWORD count = 0;
    if (argv[1][0] == 'c') {
        if (!CloseHandle(output) || GetStdHandle(STD_OUTPUT_HANDLE) != NULL) return 21;
        if (WriteFile(output, "X", 1, &count, NULL) || GetLastError() != ERROR_INVALID_HANDLE) return 22;
        if (!WriteFile(error, "closed", 6, &count, NULL) || count != 6) return 23;
        return 0;
    }
    if (argv[1][0] == 'q') {
        for (unsigned i = 0; i < 16; ++i) {
            if (!WriteFile(i % 2 ? error : output, block, sizeof(block), &count, NULL) || count != sizeof(block)) return 24;
        }
        if (WriteFile(output, "X", 1, &count, NULL) || count != 0 || GetLastError() != ERROR_NOT_ENOUGH_QUOTA) return 25;
        return 0;
    }
    for (;;) {
        if (!WriteFile(output, block, sizeof(block), &count, NULL))
            return GetLastError() == ERROR_BROKEN_PIPE ? 0 : 26;
        if (!count) return 27;
    }
}
