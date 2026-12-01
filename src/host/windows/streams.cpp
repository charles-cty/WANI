// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include <windows.h>

namespace wani::host {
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

FileResult write_stream(std::uint32_t stream, const void* buffer, std::uint32_t length)
{
    const HANDLE handle = GetStdHandle(stream == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    DWORD written = 0;
    if (!WriteFile(handle, buffer, length, &written, nullptr)) {
        const DWORD error = GetLastError();
        return {error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ? 0xc000014b :
            error == ERROR_INVALID_HANDLE ? WANI_STATUS_INVALID_HANDLE : 0xc0000001};
    }
    return {WANI_STATUS_SUCCESS, written};
}
}
