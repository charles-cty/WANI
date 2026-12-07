/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"
#include "common/file_modes.h"

static unsigned char buffer[16384];

uint32_t wani_main(void)
{
    uint32_t input = 0, output = 0;
    uint32_t status = wani_open_mode(0, "I:/input.bin", 12, WANI_OPEN_READ, &input);
    if (status) return status;
    status = wani_open_mode(0, "O:/output.bin", 13, WANI_CREATE_NEW, &output);
    if (status) { wani_close(input); return status; }
    uint64_t offset = 0;
    for (;;) {
        uint32_t count = 0;
        status = wani_io_read(input, WANI_IO_AT, offset, buffer, sizeof(buffer), &count);
        if (status == WANI_STATUS_END_OF_FILE) { status = 0; break; }
        if (status || !count) break;
        for (uint32_t index = 0; index < count; ++index)
            if (buffer[index] >= 'a' && buffer[index] <= 'z') buffer[index] -= 'a' - 'A';
        uint32_t written = 0;
        while (written < count) {
            uint32_t part = 0;
            status = wani_io_write(output, WANI_IO_AT, offset + written, buffer + written, count - written, &part);
            if (status || !part) { if (!status) status = WANI_STATUS_INVALID_PARAMETER; break; }
            written += part;
        }
        if (status) break;
        offset += count;
    }
    const uint32_t close_output = wani_close(output);
    const uint32_t close_input = wani_close(input);
    return status ? status : close_output ? close_output : close_input;
}
