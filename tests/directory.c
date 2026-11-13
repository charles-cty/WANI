/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)
static unsigned count_matches(const WCHAR* mask, unsigned* directories, unsigned* unicode)
{
    WIN32_FIND_DATAW data;
    HANDLE search = FindFirstFileW(mask, &data);
    if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : ~0u;
    unsigned count = 0;
    do {
        if (data.cFileName[0] == '.' && (!data.cFileName[1] || (data.cFileName[1] == '.' && !data.cFileName[2]))) continue;
        ++count;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ++*directories;
        if (data.cFileName[0] == 0x03a9) ++*unicode;
    } while (FindNextFileW(search, &data));
    DWORD error = GetLastError();
    if (!FindClose(search) || error != ERROR_NO_MORE_FILES) return ~0u;
    return count;
}
int main(void)
{
    unsigned directories = 0, unicode = 0;
    CHECK(count_matches(L"input/*", &directories, &unicode) == 305);
    CHECK(directories == 2 && unicode == 1);
    directories = unicode = 0;
    CHECK(count_matches(L"input/*.TXT", &directories, &unicode) == 301);
    CHECK(count_matches(L"input/file00?.txt", &directories, &unicode) == 10);
    CHECK(count_matches(L"input/does-not-exist*", &directories, &unicode) == 0);
    CHECK(count_matches(L"input/empty/*", &directories, &unicode) == 0);
    CHECK(count_matches(L"input/nested/*", &directories, &unicode) == 1);
    CHECK(count_matches(L"input/plain", &directories, &unicode) == 1);
    WIN32_FIND_DATAW first, second;
    HANDLE a = FindFirstFileW(L"input/*.txt", &first);
    HANDLE b = FindFirstFileW(L"input/plain", &second);
    CHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    CHECK(FindClose(b));
    unsigned count = 1;
    while (FindNextFileW(a, &first)) ++count;
    CHECK(count == 301 && GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(a));
    CHECK(!FindClose(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);
    /* Reuse allocations and ensure independent searches keep their own paths. */
    for (unsigned iteration = 0; iteration < 150; ++iteration) {
        directories = unicode = 0;
        CHECK(count_matches(L"input/plain", &directories, &unicode) == 1);
    }
    CHECK(FindFirstFileW(L"input/missing/*", &first) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_PATH_NOT_FOUND);
    HANDLE basic = FindFirstFileExW(L"input/*.txt", FindExInfoBasic, &first,
        FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    CHECK(basic != INVALID_HANDLE_VALUE && first.cAlternateFileName[0] == 0);
    CHECK(FindClose(basic));
    /* Structured random interleaving exercises differently sized heap blocks
     * and live independent search state, including non-FIFO release. */
    HANDLE active[24] = {0};
    unsigned seen[24] = {0}, expected[24] = {0};
    unsigned random = 7321;
    for (unsigned step = 0; step < 500; ++step) {
        random = random * 1664525u + 1013904223u;
        unsigned slot = (random >> 16) % 24;
        if (!active[slot]) {
            expected[slot] = random & 1 ? 301 : 1;
            active[slot] = FindFirstFileW(expected[slot] == 1 ? L"input/plain" : L"input/*.txt", &first);
            CHECK(active[slot] != INVALID_HANDLE_VALUE);
            seen[slot] = 1;
        } else if (random & 2) {
            if (FindNextFileW(active[slot], &first)) {
                CHECK(++seen[slot] <= expected[slot]);
            } else CHECK(GetLastError() == ERROR_NO_MORE_FILES && seen[slot] == expected[slot]);
        } else {
            CHECK(FindClose(active[slot]));
            active[slot] = NULL;
        }
    }
    for (unsigned slot = 0; slot < 24; ++slot) {
        if (!active[slot]) continue;
        while (FindNextFileW(active[slot], &first)) ++seen[slot];
        CHECK(seen[slot] == expected[slot] && GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(FindClose(active[slot]));
    }
    return 0;
}
