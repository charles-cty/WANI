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
    uint32_t count = 0, bytes = 0;
    if (wani_arguments_size(&count, &bytes) || count != 6 || !bytes || bytes > sizeof(data)) return 1;
    data[0] = 'X';
    if (wani_arguments_get(data, bytes - 1) != WANI_STATUS_INVALID_PARAMETER || data[0] != 'X') return 2;
    if (wani_arguments_get(data, bytes)) return 3;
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
    if (wani_environment_get(0, 0, &bytes) || bytes != sizeof(environment)) return 10;
    data[0] = 'X';
    if (wani_environment_get(data, bytes - 1, &count) != WANI_STATUS_BUFFER_TOO_SMALL ||
        data[0] != 'X' || count != 6) return 11;
    if (wani_environment_get(data, bytes, &count) || count != bytes) return 12;
    for (uint32_t i = 0; i < bytes; ++i)
        if (data[i] != environment[i]) return 13;
    uint32_t transferred = 123;
    if (wani_stream_write(0, "bad", 3, &transferred) != WANI_STATUS_INVALID_PARAMETER || transferred != 123) return 7;
    const unsigned char output[] = {0, 255, 'O', '\n'};
    if (wani_stream_write(1, output, sizeof(output), &transferred) || transferred != sizeof(output)) return 8;
    if (wani_stream_write(2, "stderr", 6, &transferred) || transferred != 6) return 9;
    return 0;
}
