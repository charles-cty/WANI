/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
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
    if (GetEnvironmentVariableW(L"WANI_TEST_UNGRANTED", NULL, 0) || GetLastError() != ERROR_ENVVAR_NOT_FOUND)
        return 49;
#endif
    const WCHAR startup[] = L"\x03a9\xd83d\xde00 = value";
    const DWORD startup_units = sizeof(startup) / sizeof(WCHAR);
    WCHAR startup_value[32];
    if (GetEnvironmentVariableW(L"wani_test_startup", startup_value, 32) != startup_units - 1 ||
        GetEnvironmentVariableW(L"WANI_TEST_EMPTY", NULL, 0) != 1) return 40;
    for (DWORD i = 0; i < startup_units; ++i)
        if (startup_value[i] != startup[i]) return 41;
    WCHAR* initial = GetEnvironmentStringsW();
    if (!initial || !block_has(initial, L"WANI_TEST_STARTUP=\x03a9\xd83d\xde00 = value") ||
        !block_has(initial, L"WANI_TEST_EMPTY=") || !FreeEnvironmentStringsW(initial)) return 42;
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

static int check_nt_command_line(const WCHAR* line, SIZE_T units)
{
    typedef NTSTATUS (NTAPI *QueryFn)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
#ifdef __wasm__
    const PROCESSINFOCLASS kind = ProcessCommandLineInformation;
    const QueryFn query = NtQueryInformationProcess;
#else
#pragma warning(suppress:4191)
    const QueryFn query = (QueryFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    if (!query) return 16;
    const PROCESSINFOCLASS kind = (PROCESSINFOCLASS)60;
#endif
    const NTSTATUS length_mismatch = (NTSTATUS)0xc0000004;
    const NTSTATUS access_violation = (NTSTATUS)0xc0000005;
    const HANDLE process = GetCurrentProcess();
    const ULONG bytes = (ULONG)(units * sizeof(WCHAR));
    const ULONG expected = sizeof(UNICODE_STRING) + bytes + sizeof(WCHAR);
    ULONG returned = 0;
    if (query(process, kind, NULL, 0, &returned) != length_mismatch || returned != expected) return 17;
    returned = 0;
    if (query(process, kind, NULL, expected, &returned) != access_violation || returned != expected) return 16;
    const HANDLE heap = GetProcessHeap();
    UNICODE_STRING* output = HeapAlloc(heap, 0, expected + sizeof(WCHAR));
    if (!output) return 18;
    output->Length = 1;
    if (query(process, kind, output, expected - 1, &returned) != length_mismatch ||
        returned != expected || output->Length != 1) return 19;
    if (query(process, kind, output, expected + sizeof(WCHAR), &returned) || returned != expected ||
        output->Length != bytes || output->MaximumLength != bytes + sizeof(WCHAR) ||
        output->Buffer != (WCHAR*)(output + 1)) return 20;
    for (SIZE_T i = 0; i <= units; ++i)
        if (output->Buffer[i] != line[i]) return 21;
    return HeapFree(heap, 0, output) ? 0 : 22;
}

static int check_ansi_command_line(const WCHAR* line)
{
    if (!line) return 23;
    const int bytes = WideCharToMultiByte(CP_ACP, 0, line, -1, NULL, 0, NULL, NULL);
    const HANDLE heap = GetProcessHeap();
    char* expected = bytes > 0 ? HeapAlloc(heap, 0, bytes) : NULL;
    if (!expected) return 24;
    if (WideCharToMultiByte(CP_ACP, 0, line, -1, expected, bytes, NULL, NULL) != bytes) return 25;
    const char* actual = GetCommandLineA();
    if (!actual || !equal(actual, expected) || GetCommandLineA() != actual) return 26;
    return HeapFree(heap, 0, expected) ? 0 : 27;
}

static int check_startup_info(void)
{
    STARTUPINFOW wide = {0};
    STARTUPINFOA narrow = {0};
    GetStartupInfoW(&wide);
    GetStartupInfoA(&narrow);
    if (wide.cb != sizeof(wide) || narrow.cb != sizeof(narrow) ||
        !(wide.dwFlags & STARTF_USESTDHANDLES) || narrow.dwFlags != wide.dwFlags) return 28;
    if (wide.hStdOutput != GetStdHandle(STD_OUTPUT_HANDLE) || wide.hStdError != GetStdHandle(STD_ERROR_HANDLE) ||
        narrow.hStdInput != wide.hStdInput || narrow.hStdOutput != wide.hStdOutput ||
        narrow.hStdError != wide.hStdError) return 29;
#ifdef __wasm__
    if (wide.hStdInput || wide.lpDesktop || wide.lpTitle || narrow.lpDesktop || narrow.lpTitle) return 30;
#endif
    return 0;
}

static int check_standard_handle_replacement(void)
{
    HANDLE file = CreateFileW(L"output/redirect.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (file == INVALID_HANDLE_VALUE) return 90;
    const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    const HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
    const HANDLE process = GetCurrentProcess();
    DWORD before, after;
    if (!GetProcessHandleCount(process, &before)) return 91;
    HANDLE previous = INVALID_HANDLE_VALUE, input;
    if (!SetStdHandleEx(STD_OUTPUT_HANDLE, file, &previous) || previous != output ||
        !SetStdHandleEx(STD_INPUT_HANDLE, file, &input)) return 92;
    if (GetStdHandle(STD_OUTPUT_HANDLE) != file || GetStdHandle(STD_INPUT_HANDLE) != file ||
        GetStdHandle(STD_ERROR_HANDLE) != error || !GetProcessHandleCount(process, &after) ||
        after != before) return 93;
    STARTUPINFOW startup = {0};
    GetStartupInfoW(&startup);
    if (startup.hStdOutput != file || startup.hStdInput != file || startup.hStdError != error) return 94;

    const unsigned char payload[] = {0, 255, 10};
    DWORD count;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), payload, sizeof(payload), &count, NULL) ||
        count != sizeof(payload)) return 95;
    const LARGE_INTEGER zero = {0};
    if (!SetFilePointerEx(file, zero, NULL, FILE_BEGIN)) return 96;
    unsigned char result[sizeof(payload)];
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), result, sizeof(result), &count, NULL) ||
        count != sizeof(result)) return 97;
    for (unsigned index = 0; index < sizeof(result); ++index)
        if (result[index] != payload[index]) return 98;
    if (!CloseHandle(file) || GetStdHandle(STD_OUTPUT_HANDLE) != file ||
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), payload, sizeof(payload), &count, NULL) ||
        GetLastError() != ERROR_INVALID_HANDLE) return 99;

    previous = INVALID_HANDLE_VALUE;
    if (SetStdHandleEx(0, error, &previous) || GetLastError() != ERROR_INVALID_HANDLE || previous) return 100;
    if (!SetStdHandle(STD_ERROR_HANDLE, NULL) || GetStdHandle(STD_ERROR_HANDLE)) return 101;
    const HANDLE invalid = (HANDLE)(ULONG_PTR)0x70000000;
    if (!SetStdHandle(STD_ERROR_HANDLE, invalid) || GetStdHandle(STD_ERROR_HANDLE) != invalid ||
        GetFileType(invalid) != FILE_TYPE_UNKNOWN || GetLastError() != ERROR_INVALID_HANDLE) return 102;
    if (!SetStdHandle(STD_INPUT_HANDLE, input) || !SetStdHandle(STD_OUTPUT_HANDLE, output) ||
        !SetStdHandle(STD_ERROR_HANDLE, error)) return 103;
    return 0;
}

static int check_ansi_environment(void)
{
    const WCHAR key[] = L"WANI_TEST_ANSI";
    const WCHAR wide[] = L"\x4e2d" L"a";
    char expected[16], result[16] = {'X','Y'};
    const int needed = WideCharToMultiByte(CP_ACP, 0, wide, -1, expected, sizeof(expected), NULL, NULL);
    if (needed < 3 || !SetEnvironmentVariableW(key, wide)) return 70;
    if (GetEnvironmentVariableA("wani_test_ansi", NULL, 0) != (DWORD)needed) return 71;
    if (GetEnvironmentVariableA("wani_test_ansi", result, needed - 1) != (DWORD)needed ||
        result[0] != 'X' || result[1] != 'Y') return 72;
    if (GetEnvironmentVariableA("wani_test_ansi", result, needed) != (DWORD)needed - 1 ||
        !equal(result, expected)) return 73;

    if (ExpandEnvironmentStringsA("%WANI_TEST_ANSI%", result, needed - 1) != (DWORD)needed + 1 || result[0])
        return 74;
    if (ExpandEnvironmentStringsA("%WANI_TEST_ANSI%", result, needed) != (DWORD)needed || !equal(result, expected))
        return 75;
    const WCHAR entry[] = L"WANI_TEST_ANSI=\x4e2d" L"a";
    char expected_entry[32];
    if (!WideCharToMultiByte(CP_OEMCP, 0, entry, -1, expected_entry, sizeof(expected_entry), NULL, NULL))
        return 76;
    char* snapshot = GetEnvironmentStringsA();
    if (!snapshot) return 77;
    BOOL found = FALSE;
    for (const char* item = snapshot; *item;) {
        if (equal(item, expected_entry)) found = TRUE;
        while (*item) ++item;
        ++item;
    }
    if (!FreeEnvironmentStringsA(snapshot) || !found) return 78;
    WCHAR value[8];
    if (!SetEnvironmentVariableA("wani_test_ansi", expected) ||
        GetEnvironmentVariableA("wani_test_ansi", result, needed) != (DWORD)needed - 1 ||
        !equal(result, expected)) return 81;
    if (!SetEnvironmentVariableA("wani_test_ansi", "next") ||
        GetEnvironmentVariableW(key, value, 8) != 4 || value[0] != 'n' || value[4]) return 79;
    if (!SetEnvironmentVariableA("wani_test_ansi", NULL) ||
        GetEnvironmentVariableW(key, value, 8) || GetLastError() != ERROR_ENVVAR_NOT_FOUND) return 80;
    return 0;
}

static int check_explicit_exit(const char* action)
{
#ifdef __wasm__
    WCHAR* environment = GetEnvironmentStringsW();
    if (!environment || environment[0] || !FreeEnvironmentStringsW(environment)) return 87;
#endif
    HANDLE file = CreateFileW(L"output/exit.tmp", GENERIC_WRITE, 0, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (file == INVALID_HANDLE_VALUE) return 82;
    if (TerminateProcess(file, 55) || GetLastError() != ERROR_INVALID_HANDLE) return 83;
    DWORD count;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "before", 6, &count, NULL) || count != 6) return 84;
    const DWORD code = 0xf1234567u;
    if (equal(action, "exit")) ExitProcess(code);
    if (equal(action, "terminate-handle")) {
        const HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, GetCurrentProcessId());
        if (!process) return 88;
        return TerminateProcess(process, code) ? 85 : 86;
    }
    return TerminateProcess(GetCurrentProcess(), code) ? 85 : 86;
}

int main(int argc, char** argv)
{
    if (argc == 2 && (equal(argv[1], "exit") || equal(argv[1], "terminate") || equal(argv[1], "terminate-handle")))
        return check_explicit_exit(argv[1]);
    if (argc == 3 && equal(argv[1], "long")) return check_ansi_command_line(GetCommandLineW());
    if (argc != 6 || !argv[0][0] || argv[argc] || !equal(argv[1], "") ||
        !equal(argv[2], "two words") || !equal(argv[3], "--option") || !equal(argv[4], "a\"b\\")) return 10;
    argv[2][0] = 'T';
    const WCHAR* line = GetCommandLineW();
    if (!line) return 23;
    const WCHAR* end = line;
    while (*end) ++end;
    const WCHAR suffix[] = L" \"\" \"two words\" --option \"a\\\"b\\\\\" \x03a9\xd83d\xde00";
    const SIZE_T suffix_length = sizeof(suffix) / sizeof(suffix[0]) - 1;
    if ((SIZE_T)(end - line) <= suffix_length) return 13;
    for (SIZE_T index = 0; index < suffix_length; ++index)
        if ((end - suffix_length)[index] != suffix[index]) return 14;
    if (GetCommandLineW() != line) return 15;
    const int command_line_error = check_nt_command_line(line, end - line);
    if (command_line_error) return command_line_error;
    const int ansi_command_line_error = check_ansi_command_line(line);
    if (ansi_command_line_error) return ansi_command_line_error;
    const int startup_error = check_startup_info();
    if (startup_error) return startup_error;
    const int stream_error = check_standard_handle_replacement();
    if (stream_error) return stream_error;
    const int environment_error = check_environment();
    if (environment_error) return environment_error;
    const int ansi_error = check_ansi_environment();
    if (ansi_error) return ansi_error;
    DWORD count;
    const unsigned char bytes[] = {0, 255, 'O', '\n'};
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, sizeof(bytes), &count, NULL) || count != sizeof(bytes)) return 11;
    if (!WriteFile(GetStdHandle(STD_ERROR_HANDLE), "stderr", 6, &count, NULL) || count != 6) return 12;
    return 37;
}
