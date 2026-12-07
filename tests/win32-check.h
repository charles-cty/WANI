/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_TEST_WIN32_CHECK_H
#define WANI_TEST_WIN32_CHECK_H
#include <windows.h>
static int wani_check_failed(unsigned line)
{
    const DWORD error = GetLastError();
    char message[80] = "Check failed at line ";
    unsigned used = 21;
    const unsigned values[] = {line, error};
    for (unsigned field = 0; field < 2; ++field) {
        char digits[10];
        unsigned count = 0, value = values[field];
        do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value);
        while (count) message[used++] = digits[--count];
        if (!field) {
            const char separator[] = ", Windows error ";
            for (unsigned index = 0; index < sizeof(separator) - 1; ++index) message[used++] = separator[index];
        }
    }
    message[used++] = '\n';
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, used, &written, NULL);
    return (int)line;
}
#define CHECK(condition) do { if (!(condition)) return wani_check_failed(__LINE__); } while (0)
#endif
