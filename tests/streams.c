/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <consoleapi.h>
static unsigned char block[65536];
int main(int argc, char** argv)
{
    if (argc != 2) return 20;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
    DWORD count = 0;
    if (argv[1][0] == 't') {
        DWORD mode;
        if (!GetConsoleMode(output, &mode)) return 60 + GetLastError();
        if (!GetConsoleMode(error, &mode)) return 80 + GetLastError();
        const UINT code_page = GetConsoleOutputCP();
        if (!code_page) return 49;
        const WCHAR wide[] = L"WANI-W-\x03a9-\x4e2d\r\n";
        if (!WriteConsoleW(output, wide, ARRAYSIZE(wide) - 1, &count, NULL) || count != ARRAYSIZE(wide) - 1) return 50;
        const char narrow[] = "WANI-A\r\n";
        if (!WriteConsoleA(error, narrow, sizeof(narrow) - 1, &count, NULL) || count != sizeof(narrow) - 1) return 51;
        if (!CloseHandle(output) || GetConsoleOutputCP() != code_page) return 56;
        return 0;
    }
    if (argv[1][0] == 'r') {
        DWORD mode = 99;
        if (GetConsoleMode(output, &mode) || GetLastError() != ERROR_INVALID_HANDLE || mode != 99) return 52;
        if (GetConsoleOutputCP() || GetLastError() != ERROR_INVALID_HANDLE) return 53;
        count = 99;
        if (WriteConsoleW(output, L"X", 1, &count, NULL) || GetLastError() != ERROR_INVALID_FUNCTION || count != 99) return 54;
        if (WriteConsoleA(error, "X", 1, &count, NULL) || GetLastError() != ERROR_INVALID_FUNCTION || count != 99) return 55;
        return 0;
    }
    if (argv[1][0] == 'u') {
        if (GetStdHandle(STD_INPUT_HANDLE) != NULL) return 28;
        STARTUPINFOW startup;
        GetStartupInfoW(&startup);
        if (!(startup.dwFlags & STARTF_USESTDHANDLES) || startup.hStdInput) return 44;
        if (GetFileType((HANDLE)(ULONG_PTR)STD_INPUT_HANDLE) != FILE_TYPE_UNKNOWN ||
            GetLastError() != ERROR_INVALID_HANDLE) return 37;
        return 0;
    }
    if (argv[1][0] == 'i' || argv[1][0] == 'w' || argv[1][0] == 'd') {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        if (!input || input == INVALID_HANDLE_VALUE) return 29;
        STARTUPINFOW startup;
        GetStartupInfoW(&startup);
        if (!(startup.dwFlags & STARTF_USESTDHANDLES) || startup.hStdInput != input) return 45;
        DWORD expected = argv[1][0] == 'd' ? FILE_TYPE_DISK : FILE_TYPE_PIPE;
        if (GetFileType(input) != expected ||
            GetFileType((HANDLE)(ULONG_PTR)STD_INPUT_HANDLE) != expected) return 38;
        HANDLE previous;
        if (!SetStdHandleEx(STD_INPUT_HANDLE, NULL, &previous) || previous != input ||
            GetStdHandle(STD_INPUT_HANDLE) || GetFileType(input) != expected) return 47;
        if (!ReadFile(input, block, 0, &count, NULL) || count) return 30;
        if (!SetStdHandle(STD_INPUT_HANDLE, input)) return 48;
        if (WriteFile(input, "X", 1, &count, NULL) || GetLastError() != ERROR_ACCESS_DENIED) return 31;
        if (argv[1][0] == 'w' && (!WriteFile(output, "ready", 5, &count, NULL) || count != 5)) return 36;
        do {
            if (!ReadFile(input, block, sizeof(block), &count, NULL)) return 32;
            if (count) {
                DWORD written = 0;
                if (!WriteFile(output, block, count, &written, NULL) || written != count) return 33;
            }
        } while (count);
        if (!CloseHandle(input) || GetStdHandle(STD_INPUT_HANDLE) != NULL) return 34;
        if (ReadFile(input, block, 1, &count, NULL) || count || GetLastError() != ERROR_INVALID_HANDLE) return 35;
        return 0;
    }
    if (argv[1][0] == 'c') {
        if (GetFileType(output) != FILE_TYPE_PIPE || GetFileType(error) != FILE_TYPE_PIPE) return 39;
        DWORD flags = 0;
        if (!SetHandleInformation(output, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE) ||
            !GetHandleInformation(output, &flags) || flags != HANDLE_FLAG_PROTECT_FROM_CLOSE) return 41;
        if (CloseHandle(output) || GetLastError() != ERROR_INVALID_HANDLE) return 42;
        if (!SetHandleInformation(output, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0)) return 43;
        if (!CloseHandle(output) || GetStdHandle(STD_OUTPUT_HANDLE) != NULL) return 21;
        STARTUPINFOW startup;
        GetStartupInfoW(&startup);
        if (startup.hStdOutput != output || startup.hStdError != error) return 46;
        if (GetFileType(output) != FILE_TYPE_UNKNOWN || GetLastError() != ERROR_INVALID_HANDLE) return 40;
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
