/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <consoleapi.h>
#include <wincon.h>
#include <winternl.h>
#include <conio.h>
#include <string.h>
static unsigned char block[65536];

static int check_disk_input(HANDLE input)
{
    HANDLE duplicate;
    if (!DuplicateHandle(GetCurrentProcess(), input, GetCurrentProcess(), &duplicate, 0, FALSE,
        DUPLICATE_SAME_ACCESS) || duplicate == input || !CloseHandle(input)) return 141;
    input = duplicate;
    LARGE_INTEGER size = {0};
    DWORD high = 99;
    if (GetFileType(input) != FILE_TYPE_DISK || GetFileSize(input, &high) != 5 || high ||
        !GetFileSizeEx(input, &size) || size.QuadPart != 5) return 131;
    FILE_STANDARD_INFO info;
    if (!GetFileInformationByHandleEx(input, FileStandardInfo, &info, sizeof(info)) ||
        info.EndOfFile.QuadPart != 5 || info.AllocationSize.QuadPart < 5 || !info.NumberOfLinks ||
        info.DeletePending || info.Directory) return 132;
#ifdef __wasm__
    IO_STATUS_BLOCK io;
    info.EndOfFile.QuadPart = 99;
    if (NtQueryInformationFile(input, &io, &info, sizeof(info) - 1, FileStandardInformation) !=
        (NTSTATUS)0xc0000004 || info.EndOfFile.QuadPart != 99) return 133;
#endif
    DWORD count;
    if (!ReadFile(input, block, sizeof(block), &count, NULL) || count != 5 || block[0] != 0 || block[4] != 255 ||
        !GetFileSizeEx(input, &size) || size.QuadPart != 5) return 134;
    const LARGE_INTEGER back = {.QuadPart = -2};
    LARGE_INTEGER position;
    if (!SetFilePointerEx(input, back, &position, FILE_CURRENT) || position.QuadPart != 3 ||
        !ReadFile(input, block, 1, &count, NULL) || count != 1 || block[0] != 3) return 136;
    HANDLE section = CreateFileMappingW(input, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    if (!section) return 137;
    volatile BYTE* view = MapViewOfFile(section, FILE_MAP_COPY, 0, 0, 0);
    if (!view || !CloseHandle(section) || view[4] != 255) return 138;
    view[4] = 10;
    if (!ReadFile(input, block, 1, &count, NULL) || count != 1 || block[0] != 255 ||
        !UnmapViewOfFile((void*)view)) return 139;
    if (!CloseHandle(input) || GetFileSizeEx(input, &size) || GetLastError() != ERROR_INVALID_HANDLE) return 135;
    return 0;
}

static int check_screen(HANDLE output)
{
    CONSOLE_SCREEN_BUFFER_INFO screen;
    if (!GetConsoleScreenBufferInfo(output, &screen) || screen.dwSize.X != 80 || screen.dwSize.Y != 25 ||
        screen.dwCursorPosition.X != 11 || screen.dwCursorPosition.Y != 4 ||
        screen.wAttributes != (FOREGROUND_GREEN | BACKGROUND_BLUE) ||
        screen.srWindow.Right - screen.srWindow.Left + 1 != 80 ||
        screen.srWindow.Bottom - screen.srWindow.Top + 1 != 25) return 124;
    return 0;
}

int main(int argc, char** argv)
{
    if (argc != 2) return 20;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
    DWORD count = 0;
    if (!strcmp(argv[1], "null-input")) {
        const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        if (!input || GetFileType(input) != FILE_TYPE_CHAR) return 174;
        if (!ReadFile(input, block, sizeof(block), &count, NULL) || count) return 175;
        return 0;
    }
    if (!strncmp(argv[1], "standard-", 9)) {
        const unsigned disabled = (unsigned)(argv[1][9] - '0');
        if (disabled > 7 || argv[1][10]) return 166;
        const HANDLE handles[] = {GetStdHandle(STD_INPUT_HANDLE), output, error};
        STARTUPINFOW startup;
        GetStartupInfoW(&startup);
        if (!(startup.dwFlags & STARTF_USESTDHANDLES) || startup.hStdInput != handles[0] ||
            startup.hStdOutput != output || startup.hStdError != error) return 167;
        for (unsigned slot = 0; slot < 3; ++slot) {
            if (disabled & (1u << slot)) {
                if (handles[slot] != NULL || GetFileType(handles[slot]) != FILE_TYPE_UNKNOWN ||
                    GetLastError() != ERROR_INVALID_HANDLE) return 168;
                const BOOL success = slot ? WriteFile(handles[slot], "X", 1, &count, NULL) :
                    ReadFile(handles[slot], block, 1, &count, NULL);
                if (success || GetLastError() != ERROR_INVALID_HANDLE) return 169;
            } else {
                if (!handles[slot] || GetFileType(handles[slot]) != FILE_TYPE_PIPE) return 170;
                if (!slot) {
                    if (!ReadFile(handles[slot], block, sizeof(block), &count, NULL) || count != 2 ||
                        memcmp(block, "in", 2)) return 171;
                    if (!ReadFile(handles[slot], block, sizeof(block), &count, NULL) || count) return 172;
                } else {
                    const char* text = slot == 1 ? "out" : "err";
                    if (!WriteFile(handles[slot], text, 3, &count, NULL) || count != 3) return 173;
                }
            }
        }
        return 0;
    }
    if (argv[1][0] == 'f') return check_disk_input(GetStdHandle(STD_INPUT_HANDLE));
    if (argv[1][0] == 't') {
        if (GetStdHandle(STD_INPUT_HANDLE) || GetConsoleCP() || GetLastError() != ERROR_INVALID_HANDLE) return 57;
        DWORD mode;
        if (!GetConsoleMode(output, &mode)) return 60 + GetLastError();
        const DWORD changed = mode ^ ENABLE_WRAP_AT_EOL_OUTPUT;
        DWORD observed;
        if (!SetConsoleMode(output, changed) || !GetConsoleMode(output, &observed) || observed != changed ||
            !SetConsoleMode(output, mode)) return 150;
        if (!GetConsoleMode(error, &mode)) return 80 + GetLastError();
        const UINT code_page = GetConsoleOutputCP();
        if (!code_page) return 49;
        const int screen_error = check_screen(output);
        if (screen_error) return screen_error;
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
        if (SetConsoleMode(output, 0) || GetLastError() != ERROR_INVALID_HANDLE) return 151;
        if (GetConsoleOutputCP() || GetLastError() != ERROR_INVALID_HANDLE) return 53;
        count = 99;
        if (WriteConsoleW(output, L"X", 1, &count, NULL) || GetLastError() != ERROR_INVALID_FUNCTION || count != 99) return 54;
        if (WriteConsoleA(error, "X", 1, &count, NULL) || GetLastError() != ERROR_INVALID_FUNCTION || count != 99) return 55;
        CONSOLE_SCREEN_BUFFER_INFO screen = {0};
        screen.dwSize.X = 91;
        if (GetConsoleScreenBufferInfo(output, &screen) || GetLastError() != ERROR_INVALID_HANDLE ||
            screen.dwSize.X != 91) return 129;
        return 0;
    }
    if (argv[1][0] == 'k') {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode, observed;
        if (!GetConsoleMode(input, &mode)) return 152;
        const DWORD raw = mode & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
        if (!SetConsoleMode(input, raw) || !GetConsoleMode(input, &observed) || observed != raw) return 153;
        if (argv[1][4] == 't') {
            const char marker[] = "WANI-RECORD-TIMEOUT-READY\r\n";
            INPUT_RECORD event;
            if (!WriteConsoleA(output, marker, sizeof(marker) - 1, &count, NULL)) return 163;
            ReadConsoleInputW(input, &event, 1, &count);
            return 164;
        }
        count = 99;
        SetLastError(0x418013ff);
        if (!ReadConsoleInputA(input, NULL, 0, &count) || count || GetLastError() != 0x418013ff) return 154;
        if (!ReadConsoleInputW(input, NULL, 0, &count) || count || GetLastError() != 0x418013ff) return 155;
        struct { DWORD before; INPUT_RECORD value; DWORD after; } first;
        first.before = 0x418013ff;
        first.after = 0xff138041;
        if (!ReadConsoleInputA(input, &first.value, 1, &count) || count != 1 ||
            first.before != 0x418013ff || first.after != 0xff138041 || first.value.EventType != KEY_EVENT)
            return 156;
        const KEY_EVENT_RECORD* key = &first.value.Event.KeyEvent;
        if (!key->bKeyDown || key->wRepeatCount != 3 || key->wVirtualKeyCode != 'A' ||
            key->wVirtualScanCode != 0x1e || key->uChar.AsciiChar != 'A' ||
            key->dwControlKeyState != (LEFT_CTRL_PRESSED | SHIFT_PRESSED)) return 157;
        struct { DWORD before; INPUT_RECORD values[2]; DWORD after; } rest;
        rest.before = 0x418013ff;
        rest.after = 0xff138041;
        if (!ReadConsoleInputW(input, rest.values, 2, &count) || count != 2 ||
            rest.before != 0x418013ff || rest.after != 0xff138041) return 158;
        if (rest.values[0].EventType != WINDOW_BUFFER_SIZE_EVENT ||
            rest.values[0].Event.WindowBufferSizeEvent.dwSize.X != 37 ||
            rest.values[0].Event.WindowBufferSizeEvent.dwSize.Y != 19 || rest.values[1].EventType != KEY_EVENT)
            return 159;
        key = &rest.values[1].Event.KeyEvent;
        if (key->bKeyDown || key->wRepeatCount != 2 || key->wVirtualKeyCode != 'Z' ||
            key->wVirtualScanCode != 0x2c || key->uChar.UnicodeChar != 0x03a9 || key->dwControlKeyState)
            return 160;
        if (!SetConsoleMode(input, mode)) return 161;
        return 0;
    }
    if (argv[1][0] == 'g') {
        DWORD before, after;
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        if (!GetConsoleMode(input, &before) || _getch() != 'K' || _getwch() != 0x03a9 ||
            !GetConsoleMode(input, &after) || before != after) return 162;
        return 0;
    }
    if (argv[1][0] == 'c' && argv[1][1] == 'o') {
        const BOOL timeout = argv[1][8] == 't';
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode;
        if (!input || GetFileType(input) != FILE_TYPE_CHAR || !GetConsoleMode(input, &mode) || !GetConsoleCP())
            return 105;
        WCHAR wide[16];
        if (timeout) {
            const char marker[] = "WANI-TIMEOUT-READY\r\n";
            if (!WriteConsoleA(output, marker, sizeof(marker) - 1, &count, NULL)) return 106;
            ReadConsoleW(input, wide, ARRAYSIZE(wide), &count, NULL);
            return 107;
        }
        if (!ReadConsoleW(input, wide, 0, &count, NULL) || count) return 108;
        const char marker[] = "WANI-INPUT-READY\r\n";
        if (!WriteConsoleA(output, marker, sizeof(marker) - 1, &count, NULL)) return 109;
        if (!ReadConsoleW(input, wide, ARRAYSIZE(wide), &count, NULL) || count != 4 ||
            wide[0] != 0x03a9 || wide[1] != 0x4e2d || wide[2] != '\r' || wide[3] != '\n') return 110;
        if (!ReadConsoleA(input, block, 16, &count, NULL) || count != 6 ||
            block[0] != 'a' || block[1] != 'n' || block[2] != 's' || block[3] != 'i' ||
            block[4] != '\r' || block[5] != '\n') return 111;
        if (!ReadFile(input, block, 16, &count, NULL) || count != 6 ||
            block[0] != 'b' || block[1] != 'y' || block[2] != 't' || block[3] != 'e' ||
            block[4] != '\r' || block[5] != '\n') return 112;
        if (!CloseHandle(input) || GetConsoleCP() || GetLastError() != ERROR_INVALID_HANDLE) return 113;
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
#ifdef __wasm__
        LARGE_INTEGER position = {0};
        if (expected == FILE_TYPE_PIPE &&
            (SetFilePointerEx(input, position, NULL, FILE_BEGIN) || GetLastError() != ERROR_NOT_SUPPORTED))
            return 140;
#endif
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
