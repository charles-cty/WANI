/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>

/* Enumerate input files and report name, size, and attributes as binary records.
 * Records are: three little-endian DWORDs, then the UTF-16 name (no terminator).
 * Metadata uses only namespace entries; reparse points are never followed. */
int main(void)
{
    WIN32_FIND_DATAW entry;
    HANDLE search = FindFirstFileW(L"input/*", &entry);
    if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : 1;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    int result = 0;
    do {
        if (entry.cFileName[0] == '.' && (!entry.cFileName[1] ||
            (entry.cFileName[1] == '.' && !entry.cFileName[2]))) continue;
        DWORD length = 0;
        while (entry.cFileName[length]) ++length;
        DWORD record[] = {length * sizeof(WCHAR), entry.nFileSizeLow, entry.dwFileAttributes};
        DWORD count;
        if (entry.nFileSizeHigh || !WriteFile(output, record, sizeof(record), &count, NULL) || count != sizeof(record) ||
            !WriteFile(output, entry.cFileName, length * sizeof(WCHAR), &count, NULL) || count != length * sizeof(WCHAR)) {
            result = 2;
            break;
        }
    } while (FindNextFileW(search, &entry));
    if (!result && GetLastError() != ERROR_NO_MORE_FILES) result = 3;
    if (!FindClose(search)) result = 4;
    return result;
}
