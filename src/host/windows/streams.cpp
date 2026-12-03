// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include <windows.h>

namespace wani::host {
static HANDLE output_handle(std::uint32_t stream)
{
    return GetStdHandle(stream == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
}

static std::uint32_t terminal_error()
{
    return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
}

FileResult query_terminal(std::uint32_t stream, std::uint32_t kind)
{
    DWORD mode;
    if (!GetConsoleMode(output_handle(stream), &mode)) return {terminal_error()};
    if (kind == WANI_TERMINAL_MODE) return {WANI_STATUS_SUCCESS, mode};
    const UINT code_page = GetConsoleOutputCP();
    return code_page ? FileResult{WANI_STATUS_SUCCESS, code_page} : FileResult{terminal_error()};
}

FileResult stream_kind(std::uint32_t stream)
{
    constexpr DWORD standard_handles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    switch (GetFileType(GetStdHandle(standard_handles[stream]))) {
    case FILE_TYPE_DISK: return {WANI_STATUS_SUCCESS, WANI_STREAM_DISK};
    case FILE_TYPE_CHAR: return {WANI_STATUS_SUCCESS, WANI_STREAM_CHARACTER};
    case FILE_TYPE_PIPE: return {WANI_STATUS_SUCCESS, WANI_STREAM_PIPE};
    default: return {WANI_STATUS_INVALID_HANDLE};
    }
}

FileResult read_stdin(void* buffer, std::uint32_t capacity)
{
    const HANDLE handle = GetStdHandle(STD_INPUT_HANDLE);
    const DWORD kind = GetFileType(handle);
    if (kind != FILE_TYPE_DISK && kind != FILE_TYPE_PIPE) return {WANI_STATUS_INVALID_HANDLE};
    if (!capacity) return {};

    DWORD count = 0;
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
    const HANDLE handle = output_handle(stream);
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
