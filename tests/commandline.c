/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
static int equal(const char* left, const char* right)
{
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}
int main(int argc, char** argv)
{
    if (argc != 6 || !argv[0][0] || argv[argc] || !equal(argv[1], "") ||
        !equal(argv[2], "two words") || !equal(argv[3], "--option") || !equal(argv[4], "a\"b\\")) return 10;
    argv[2][0] = 'T';
    const WCHAR* line = GetCommandLineW();
    const WCHAR* end = line;
    while (*end) ++end;
    const WCHAR suffix[] = L" \"\" \"two words\" --option \"a\\\"b\\\\\" \x03a9\xd83d\xde00";
    const SIZE_T suffix_length = sizeof(suffix) / sizeof(suffix[0]) - 1;
    if ((SIZE_T)(end - line) <= suffix_length) return 13;
    for (SIZE_T index = 0; index < suffix_length; ++index)
        if ((end - suffix_length)[index] != suffix[index]) return 14;
    if (GetCommandLineW() != line) return 15;
    DWORD count;
    const unsigned char bytes[] = {0, 255, 'O', '\n'};
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, sizeof(bytes), &count, NULL) || count != sizeof(bytes)) return 11;
    if (!WriteFile(GetStdHandle(STD_ERROR_HANDLE), "stderr", 6, &count, NULL) || count != 6) return 12;
    return 37;
}
