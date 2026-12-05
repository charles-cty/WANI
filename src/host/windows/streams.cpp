// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include "native.hpp"
#include <windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstring>

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);

namespace wani::host {
static HANDLE standard_handle(std::uint32_t stream)
{
    constexpr DWORD standard_handles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    return GetStdHandle(standard_handles[stream]);
}

static std::uint32_t terminal_error()
{
    return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
}

template <typename Info>
static wani_terminal_screen screen_record(const Info& info)
{
    return {{info.dwSize.X, info.dwSize.Y}, {info.dwCursorPosition.X, info.dwCursorPosition.Y},
        {info.dwMaximumWindowSize.X, info.dwMaximumWindowSize.Y}, info.srWindow.Left, info.srWindow.Top,
        info.srWindow.Right, info.srWindow.Bottom, info.wAttributes, 0};
}

FileResult query_terminal(std::uint32_t stream, std::uint32_t kind, void* buffer)
{
    const HANDLE handle = standard_handle(stream);
    switch (kind) {
    case WANI_TERMINAL_MODE: {
        DWORD mode;
        if (!GetConsoleMode(handle, &mode)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, mode};
    }
    case WANI_TERMINAL_CODE_PAGE: {
        DWORD mode;
        if (!GetConsoleMode(handle, &mode)) return {terminal_error()};
        const UINT code_page = stream == 0 ? GetConsoleCP() : GetConsoleOutputCP();
        return code_page ? FileResult{WANI_STATUS_SUCCESS, code_page} : FileResult{terminal_error()};
    }
    case WANI_TERMINAL_EVENT_COUNT: {
        DWORD count;
        if (!GetNumberOfConsoleInputEvents(handle, &count)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, count};
    }
    case WANI_TERMINAL_SCREEN: {
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (!GetConsoleScreenBufferInfo(handle, &info)) return {terminal_error()};
        const auto screen = screen_record(info);
        std::memcpy(buffer, &screen, sizeof(screen));
        return {};
    }
    case WANI_TERMINAL_SCREEN_EX: {
        CONSOLE_SCREEN_BUFFER_INFOEX info{};
        info.cbSize = sizeof(info);
        if (!GetConsoleScreenBufferInfoEx(handle, &info)) return {terminal_error()};
        wani_terminal_screen_ex screen{};
        screen.screen = screen_record(info);
        screen.popup_attributes = info.wPopupAttributes;
        screen.fullscreen = info.bFullscreenSupported != 0;
        std::memcpy(screen.colors, info.ColorTable, sizeof(screen.colors));
        std::memcpy(buffer, &screen, sizeof(screen));
        return {};
    }
    case WANI_TERMINAL_CURSOR: {
        CONSOLE_CURSOR_INFO info;
        if (!GetConsoleCursorInfo(handle, &info)) return {terminal_error()};
        const wani_terminal_cursor cursor{info.dwSize, info.bVisible != 0};
        std::memcpy(buffer, &cursor, sizeof(cursor));
        return {};
    }
    case WANI_TERMINAL_LARGEST_WINDOW: {
        const COORD size = GetLargestConsoleWindowSize(handle);
        if (!size.X && !size.Y) return {terminal_error()};
        const wani_terminal_extent extent{size.X, size.Y};
        std::uint32_t word;
        static_assert(sizeof(extent) == sizeof(word));
        std::memcpy(&word, &extent, sizeof(word));
        return {WANI_STATUS_SUCCESS, word};
    }
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
}

FileResult stream_kind(std::uint32_t stream)
{
    switch (GetFileType(standard_handle(stream))) {
    case FILE_TYPE_DISK: return {WANI_STATUS_SUCCESS, WANI_STREAM_DISK};
    case FILE_TYPE_CHAR: return {WANI_STATUS_SUCCESS, WANI_STREAM_CHARACTER};
    case FILE_TYPE_PIPE: return {WANI_STATUS_SUCCESS, WANI_STREAM_PIPE};
    default: return {WANI_STATUS_INVALID_HANDLE};
    }
}

FileResult stdin_kind(bool redirected, bool console)
{
    if (redirected || console) {
        const auto kind = stream_kind(0);
        if (redirected && (kind.value == WANI_STREAM_DISK || kind.value == WANI_STREAM_PIPE)) return kind;
        if (console && kind.value == WANI_STREAM_CHARACTER && !query_terminal(0, WANI_TERMINAL_MODE, nullptr).status)
            return kind;
    }
    return {WANI_STATUS_INVALID_HANDLE};
}

FileResult stdin_file_standard(bool redirected, void* buffer)
{
    const auto kind = stdin_kind(redirected, false);
    if (kind.status || kind.value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};

    struct Standard { LARGE_INTEGER allocation, size; ULONG links; BOOLEAN deleted, directory; } native{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(standard_handle(0), &io, &native, sizeof(native),
        static_cast<FILE_INFORMATION_CLASS>(5)); // FileStandardInformation
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    const wani_file_standard result{static_cast<std::uint64_t>(native.allocation.QuadPart),
        static_cast<std::uint64_t>(native.size.QuadPart), native.links, native.deleted, native.directory, {}};
    std::memcpy(buffer, &result, sizeof(result));
    return {};
}

FileResult stdin_file_position(bool redirected, void* buffer)
{
    if (stdin_kind(redirected, false).value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};
    LARGE_INTEGER zero{}, position{};
    if (!SetFilePointerEx(standard_handle(0), zero, &position, FILE_CURRENT)) return {terminal_error()};
    std::memcpy(buffer, &position.QuadPart, sizeof(position.QuadPart));
    return {};
}

FileResult read_stdin_at(bool redirected, std::uint64_t offset, void* buffer, std::uint32_t length)
{
    if (stdin_kind(redirected, false).value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};
    if (!length) return {};
    const HANDLE input = standard_handle(0);
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(input, position, nullptr, FILE_BEGIN)) return {terminal_error()};
    DWORD count;
    if (!ReadFile(input, buffer, length, &count, nullptr)) {
        if (GetLastError() == ERROR_HANDLE_EOF) return {WANI_STATUS_END_OF_FILE};
        return {terminal_error()};
    }
    return count ? FileResult{WANI_STATUS_SUCCESS, count} : FileResult{WANI_STATUS_END_OF_FILE};
}

FileResult stdin_read_only_section(bool redirected, std::uint64_t requested, std::uint32_t available, Object& section)
{
    wani_file_standard info{};
    if (const auto queried = stdin_file_standard(redirected, &info); queried.status) return queried;
    const auto bytes = requested ? requested : info.size;
    if (!bytes || bytes > info.size) return {WANI_STATUS_INVALID_PARAMETER};
    constexpr auto mask = WANI_VM_PAGE_BYTES - 1;
    if (bytes > (available & ~mask)) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto status = read_only_file_section(standard_handle(0), bytes, section);
    return {status, status ? 0 : static_cast<std::uint32_t>(bytes)};
}

static FileResult read_terminal_events(HANDLE handle, void* buffer, std::uint32_t capacity, std::uint32_t mode)
{
    static_assert(sizeof(INPUT_RECORD) == sizeof(wani_terminal_event) &&
        offsetof(INPUT_RECORD, Event) == offsetof(wani_terminal_event, payload));
    static_assert(sizeof(KEY_EVENT_RECORD) == 16 && sizeof(MOUSE_EVENT_RECORD) == 16);
    const bool wide = (mode & WANI_TERMINAL_UTF16) != 0;
    const auto read = mode & WANI_TERMINAL_PEEK
        ? (wide ? PeekConsoleInputW : PeekConsoleInputA)
        : (wide ? ReadConsoleInputW : ReadConsoleInputA);
    const DWORD slots = capacity / static_cast<DWORD>(sizeof(INPUT_RECORD));
    DWORD count = 0;
    if (!read(handle, static_cast<INPUT_RECORD*>(buffer), slots, &count)) return {terminal_error()};
    auto* bytes = static_cast<unsigned char*>(buffer);
    for (DWORD index = 0; index < count; ++index, bytes += sizeof(INPUT_RECORD)) {
        INPUT_RECORD native;
        std::memcpy(&native, bytes, sizeof(native));
        wani_terminal_event event{};
        event.type = native.EventType;
        std::size_t used = 0;
        switch (native.EventType) {
        case KEY_EVENT: used = sizeof(native.Event.KeyEvent); break;
        case MOUSE_EVENT: used = sizeof(native.Event.MouseEvent); break;
        case WINDOW_BUFFER_SIZE_EVENT: used = sizeof(native.Event.WindowBufferSizeEvent); break;
        case MENU_EVENT: used = sizeof(native.Event.MenuEvent); break;
        case FOCUS_EVENT: used = sizeof(native.Event.FocusEvent); break;
        }
        std::memcpy(event.payload, &native.Event, used);
        if (!wide && native.EventType == KEY_EVENT)
            reinterpret_cast<unsigned char*>(event.payload)[offsetof(KEY_EVENT_RECORD, uChar) + 1] = 0;
        std::memcpy(bytes, &event, sizeof(event));
    }
    return {WANI_STATUS_SUCCESS, count * static_cast<std::uint32_t>(sizeof(wani_terminal_event))};
}

FileResult read_stdin(void* buffer, std::uint32_t capacity, std::uint32_t mode, bool redirected, bool console)
{
    const auto kind = stdin_kind(redirected, console);
    if (kind.status) return kind;
    if (mode && kind.value != WANI_STREAM_CHARACTER) return {WANI_STATUS_WIN32 | ERROR_INVALID_FUNCTION};
    if (!capacity) return {};

    const HANDLE handle = standard_handle(0);
    if (mode & WANI_TERMINAL_EVENT) return read_terminal_events(handle, buffer, capacity, mode);
    DWORD count = 0;
    if (mode == WANI_TERMINAL_UTF16) {
        if (!ReadConsoleW(handle, buffer, capacity / sizeof(wchar_t), &count, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, count * static_cast<DWORD>(sizeof(wchar_t))};
    }
    if (mode == WANI_TERMINAL_ANSI) {
        if (!ReadConsoleA(handle, buffer, capacity, &count, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, count};
    }
    if (ReadFile(handle, buffer, capacity, &count, nullptr))
        return count ? FileResult{WANI_STATUS_SUCCESS, count} : FileResult{WANI_STATUS_END_OF_FILE};

    switch (GetLastError()) {
    case ERROR_MORE_DATA: return {WANI_STATUS_SUCCESS, count};
    case ERROR_HANDLE_EOF:
    case ERROR_BROKEN_PIPE: return {WANI_STATUS_END_OF_FILE};
    case ERROR_ACCESS_DENIED: return {WANI_STATUS_ACCESS_DENIED};
    case ERROR_INVALID_HANDLE: return {WANI_STATUS_INVALID_HANDLE};
    default: return {0xc0000001}; // STATUS_UNSUCCESSFUL
    }
}

FileResult write_stream(std::uint32_t stream, const void* buffer, std::uint32_t length, std::uint32_t encoding)
{
    const HANDLE handle = standard_handle(stream);
    DWORD written = 0;
    if (encoding == WANI_TERMINAL_UTF16) {
        if (!WriteConsoleW(handle, buffer, length / sizeof(wchar_t), &written, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, written * static_cast<DWORD>(sizeof(wchar_t))};
    }
    if (encoding == WANI_TERMINAL_ANSI) {
        if (!WriteConsoleA(handle, buffer, length, &written, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, written};
    }
    if (!WriteFile(handle, buffer, length, &written, nullptr)) {
        const DWORD error = GetLastError();
        return {error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ? 0xc000014b :
            error == ERROR_INVALID_HANDLE ? WANI_STATUS_INVALID_HANDLE : 0xc0000001};
    }
    return {WANI_STATUS_SUCCESS, written};
}
}
