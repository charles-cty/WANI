/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
static int equal(const char* left, const char* right)
{
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}

static BOOL block_has(const WCHAR* block, const WCHAR* wanted)
{
    for (const WCHAR* entry = block; *entry;) {
        const WCHAR* left = entry;
        const WCHAR* right = wanted;
        while (*left && *left == *right) { ++left; ++right; }
        if (*left == *right) return TRUE;
        while (*entry) ++entry;
        ++entry;
    }
    return FALSE;
}

static int check_environment(void)
{
#ifdef __wasm__
    WCHAR* initial = GetEnvironmentStringsW();
    if (!initial || initial[0] || !FreeEnvironmentStringsW(initial)) return 49;
#endif
    const WCHAR name[] = L"WANI_TEST_\x00c4";
    const WCHAR lookup[] = L"wani_test_\x00e4";
    WCHAR value[8] = {'X', 'Y'};
    if (GetEnvironmentVariableW(name, value, 8) || GetLastError() != ERROR_ENVVAR_NOT_FOUND) return 50;
    if (!SetEnvironmentVariableW(name, L"value") || GetEnvironmentVariableW(lookup, NULL, 0) != 6) return 51;
    value[0] = 'X';
    if (GetEnvironmentVariableW(lookup, value, 1) != 6 || value[0] || value[1] != 'Y') return 52;
    if (GetEnvironmentVariableW(lookup, value, 8) != 5 || value[0] != 'v' || value[5]) return 53;
    WCHAR* snapshot = GetEnvironmentStringsW();
    if (!snapshot || !block_has(snapshot, L"WANI_TEST_\x00c4=value")) return 54;
    if (!SetEnvironmentVariableW(lookup, L"") || GetEnvironmentVariableW(name, NULL, 0) != 1) return 55;
    if (!block_has(snapshot, L"WANI_TEST_\x00c4=value") || !FreeEnvironmentStringsW(snapshot)) return 56;
    if (!SetEnvironmentVariableW(name, NULL)) return 57;
    if (GetEnvironmentVariableW(lookup, value, 8) || GetLastError() != ERROR_ENVVAR_NOT_FOUND) return 58;

    WCHAR block[] = L"WANI_TEST_FIRST=one\0WANI_TEST_SECOND=two\0";
    if (!SetEnvironmentStringsW(block)) return 59;
    if (GetEnvironmentVariableW(L"wani_test_second", value, 8) != 3 || value[0] != 't' || value[3]) return 60;
    WCHAR invalid[] = L"malformed\0";
    if (SetEnvironmentStringsW(invalid) || GetLastError() != ERROR_INVALID_PARAMETER) return 61;
    if (GetEnvironmentVariableW(L"WANI_TEST_FIRST", value, 8) != 3 || value[0] != 'o') return 62;
    const WCHAR expansion[] = L"pre%%wani_test_second%!";
    const WCHAR expected[] = L"pre%two!";
    WCHAR expanded[9];
    if (ExpandEnvironmentStringsW(expansion, NULL, 0) != 9) return 63;
    if (ExpandEnvironmentStringsW(expansion, expanded, 6) != 9 || expanded[3] != '%' || expanded[4]) return 64;
    if (ExpandEnvironmentStringsW(expansion, expanded, 9) != 9) return 65;
    for (unsigned i = 0; i < 9; ++i)
        if (expanded[i] != expected[i]) return 66;
    const WCHAR unknown[] = L"%WANI_TEST_MISSING%";
    WCHAR untouched[sizeof(unknown) / sizeof(WCHAR)];
    if (ExpandEnvironmentStringsW(unknown, untouched, sizeof(untouched) / sizeof(WCHAR)) !=
        sizeof(unknown) / sizeof(WCHAR)) return 67;
    for (unsigned i = 0; i < sizeof(unknown) / sizeof(WCHAR); ++i)
        if (untouched[i] != unknown[i]) return 68;
    return 0;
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
    const int environment_error = check_environment();
    if (environment_error) return environment_error;
    DWORD count;
    const unsigned char bytes[] = {0, 255, 'O', '\n'};
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, sizeof(bytes), &count, NULL) || count != sizeof(bytes)) return 11;
    if (!WriteFile(GetStdHandle(STD_ERROR_HANDLE), "stderr", 6, &count, NULL) || count != 6) return 12;
    return 37;
}
