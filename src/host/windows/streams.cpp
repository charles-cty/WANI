// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include <windows.h>

namespace wani::host {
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
