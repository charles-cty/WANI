// SPDX-License-Identifier: Apache-2.0
#include "common/file_modes.h"
#include "broker/files.hpp"
#include <iostream>

namespace { wani::Files* files; }
extern "C" uint32_t wani_main(void);
extern "C" uint32_t wani_open(uint32_t directory, const char* path, uint32_t length,
    const wani_open_options* options, uint32_t* handle)
{
    const auto result = files->open(directory, std::string_view(path, length), wani_mode_from_options(options));
    if (!result.status) *handle = result.value;
    return result.status;
}
extern "C" uint32_t wani_io_read(uint32_t handle, uint32_t mode, uint64_t offset, void* buffer,
    uint32_t length, uint32_t* transferred)
{
    const auto result = files->io_read(handle, mode, offset, buffer, length);
    if (!result.status || result.status == WANI_STATUS_END_OF_FILE) *transferred = result.value;
    return result.status;
}
extern "C" uint32_t wani_io_write(uint32_t handle, uint32_t mode, uint64_t offset, const void* buffer,
    uint32_t length, uint32_t* transferred)
{
    const auto result = files->io_write(handle, mode, offset, buffer, length);
    if (!result.status) *transferred = result.value;
    return result.status;
}
extern "C" uint32_t wani_close(uint32_t handle) { return files->close(handle).status; }

int wmain(int argc, wchar_t** argv)
{
    if (argc != 3) return 2;
    try {
        wani::Files authority({{"I:/", argv[1], false}, {"O:/", argv[2], true}}, 64, 64 * 1024 * 1024);
        files = &authority;
        return wani_main() ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
