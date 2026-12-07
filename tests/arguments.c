/* SPDX-License-Identifier: Apache-2.0 */
#include "common/guest_abi.h"
static char data[WANI_MAX_ARGUMENT_BYTES];
static int equal(const char* actual, const char* expected)
{
    while (*actual && *actual == *expected) { ++actual; ++expected; }
    return *actual == *expected;
}
uint32_t wani_main(void)
{
    wani_startup_block info;
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, 0, 0, &info) ||
        info.count != 6 || !info.bytes || info.bytes > sizeof(data)) return 1;
    const uint32_t bytes = info.bytes;
    data[0] = 'X';
    info = (wani_startup_block){91, 73};
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, data, bytes - 1, &info) != WANI_STATUS_BUFFER_TOO_SMALL ||
        data[0] != 'X' || info.count != 91 || info.bytes != 73) return 2;
    if (wani_startup_read(WANI_STARTUP_ARGUMENTS, data, bytes, &info) || info.count != 6 || info.bytes != bytes)
        return 3;
    const char* expected[] = {"", "two words", "a\"b\\", "\xce\xa9\xf0\x9f\x98\x80", "--gas"};
    uint32_t offset = 0;
    while (offset < bytes && data[offset]) ++offset;
    if (!offset || offset == bytes) return 4;
    ++offset;
    for (unsigned index = 0; index < 5; ++index) {
        if (offset >= bytes || !equal(data + offset, expected[index])) return 5;
        while (offset < bytes && data[offset]) ++offset;
        ++offset;
    }
    if (offset != bytes) return 6;
    const char environment[] = "WANI_FIRST=\xce\xa9\xf0\x9f\x98\x80\0WANI_EMPTY=\0";
    if (wani_startup_read(WANI_STARTUP_ENVIRONMENT, 0, 0, &info) ||
        info.count || info.bytes != sizeof(environment)) return 10;
    data[0] = 'X';
    info = (wani_startup_block){37, 71};
    if (wani_startup_read(WANI_STARTUP_ENVIRONMENT, data, sizeof(environment) - 1, &info) !=
        WANI_STATUS_BUFFER_TOO_SMALL || data[0] != 'X' || info.count != 37 || info.bytes != 71) return 11;
    if (wani_startup_read(WANI_STARTUP_ENVIRONMENT, data, sizeof(environment), &info) ||
        info.count || info.bytes != sizeof(environment)) return 12;
    for (uint32_t i = 0; i < info.bytes; ++i)
        if (data[i] != environment[i]) return 13;
    uint32_t transferred = 123;
    if (wani_io_write(wani_inherited_handle(0), WANI_IO_SEQUENTIAL, 0, "bad", 3, &transferred) != WANI_STATUS_INVALID_HANDLE || transferred != 123) return 7;
    const unsigned char output[] = {0, 255, 'O', '\n'};
    if (wani_io_write(wani_inherited_handle(1), WANI_IO_SEQUENTIAL, 0, output, sizeof(output), &transferred) || transferred != sizeof(output)) return 8;
    if (wani_io_write(wani_inherited_handle(2), WANI_IO_SEQUENTIAL, 0, "stderr", 6, &transferred) || transferred != 6) return 9;
    return 0;
}
