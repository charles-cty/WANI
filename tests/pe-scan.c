/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-pe.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "win32-check.h"

static unsigned char guest[4096];
static const uint64_t base = 0x81400000;
static unsigned invalid_calls, reads, writes;
static uint32_t read_guest(void* context, uint64_t address, void* bytes, uint32_t count)
{
    (void)context;
    ++reads;
    if (address < base || address - base > sizeof(guest) || count > sizeof(guest) - (address - base)) return 7;
    memcpy(bytes, guest + (size_t)(address - base), count);
    return 0;
}
static uint32_t write_guest(void* context, uint64_t address, const void* bytes, uint32_t count)
{
    (void)context;
    ++writes;
    if (address < base || address - base > sizeof(guest) || count > sizeof(guest) - (address - base)) return 7;
    memcpy(guest + (size_t)(address - base), bytes, count);
    return 0;
}
static uint32_t invalid_guest(void* context, const uint64_t* arguments)
{
    (void)context;
    (void)arguments;
    ++invalid_calls;
    return 0;
}
static void pointer(unsigned bits, unsigned* cursor, uint64_t address)
{
    memcpy(guest + *cursor, &address, bits / 8);
    *cursor += bits / 8;
}
static uint32_t invoke(wani_pe_context* context, const char* name, const uint64_t* arguments, uint64_t* result)
{
    const uint32_t id = wani_pe_find_export("ucrtbase.dll", name, context->address_bits);
    if (id == UINT32_MAX) return 1;
    wani_pe_context* previous = wani_pe_select_context(context);
    const uint32_t status = wani_pe_invoke(context, id, arguments, 6, result);
    wani_pe_select_context(previous);
    return status;
}
static int check_width(unsigned bits)
{
    wani_pe_context context = {.address_bits = bits, .read_memory = read_guest,
        .write_memory = write_guest, .invalid_parameter = invalid_guest};
    const uint64_t maximum = bits == 32 ? UINT32_MAX : UINT64_MAX;
    uint64_t arguments[] = {0, base + 256, maximum, base + 512, 0, base + 1024};
    uint64_t result;
    unsigned cursor = 1024;
    memset(guest, 0x53, sizeof(guest));
    strcpy((char*)guest + 256, "-7 4294967297 1.25 2.5");
    strcpy((char*)guest + 512, "%ld %Iu %f %Lf");
    for (unsigned index = 0; index < 4; ++index) pointer(bits, &cursor, base + 2048 + index * 8);
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && result == 4);
    int integer;
    float single;
    double real;
    uint64_t native = 0;
    memcpy(&integer, guest + 2048, 4);
    memcpy(&native, guest + 2056, bits / 8);
    memcpy(&single, guest + 2064, 4);
    memcpy(&real, guest + 2072, 8);
    CHECK(integer == -7 && native == (bits == 32 ? 1 : 0x100000001ULL) && single == 1.25 && real == 2.5);
    CHECK(guest[2052] == 0x53 && guest[2068] == 0x53);

    for (unsigned mode = 0; mode < 4; ++mode) {
        const WCHAR input[] = L"ab cd", format[] = L"%s";
        memcpy(guest + 256, input, sizeof(input));
        memcpy(guest + 512, format, sizeof(format));
        memset(guest + 2048, 0x53, 32);
        cursor = 1024;
        pointer(bits, &cursor, base + 2048);
        const uint32_t capacity = 32;
        memcpy(guest + cursor, &capacity, 4);
        arguments[0] = mode;
        CHECK(!invoke(&context, "_o___stdio_common_vswscanf", arguments, &result) && result == 1);
        const unsigned char narrow[] = {'a','b',0,0x53,0x53,0x53};
        const unsigned char wide[] = {'a',0,'b',0,0,0};
        CHECK(!memcmp(guest + 2048, mode & 2 ? wide : narrow, 6));
    }
    strcpy((char*)guest + 256, "abcd");
    strcpy((char*)guest + 512, "%s");
    memset(guest + 2048, 0x53, 32);
    cursor = 1024;
    pointer(bits, &cursor, base + 2048);
    const uint32_t short_capacity = 3;
    memcpy(guest + cursor, &short_capacity, 4);
    arguments[0] = 1;
    invalid_calls = 0;
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && !result && !invalid_calls);
    CHECK(guest[2048] == 0 && guest[2049] == 'b' && guest[2050] == 0x53);
    for (unsigned kind = 0; kind < 3; ++kind) {
        for (unsigned mode = 0; mode < 4; ++mode) {
            for (unsigned capacity = 1; capacity <= 5; ++capacity) {
                const unsigned unit = kind == 1 && (mode & 2) ? 2 : 1;
                memset(guest + 2048, 0x53, 32);
                if (kind == 1) {
                    const WCHAR input[] = L"abcd", format[] = L"%[a-z]";
                    memcpy(guest + 256, input, sizeof(input));
                    memcpy(guest + 512, format, sizeof(format));
                } else {
                    strcpy((char*)guest + 256, "abcd");
                    strcpy((char*)guest + 512, kind == 2 ? "%4c" : "%[a-z]");
                }
                cursor = 1024;
                pointer(bits, &cursor, base + 2048);
                memcpy(guest + cursor, &capacity, 4);
                arguments[0] = mode;
                const unsigned required = kind == 2 ? 4 : 5;
                const int truncated = (mode & 1) && capacity < required;
                const uint32_t expected_result = !truncated ? 1 : capacity == required - 1 ? UINT32_MAX : 0;
                CHECK(!invoke(&context, kind == 1 ? "__stdio_common_vswscanf" : "__stdio_common_vsscanf", arguments, &result));
                CHECK((uint32_t)result == expected_result);
                const unsigned copied = truncated ? capacity - (kind != 2) : 4;
                for (unsigned position = 0; position < 12; ++position) {
                    unsigned char expected = 0x53;
                    if (position < copied * unit)
                        expected = position % unit ? 0 : "abcd"[position / unit];
                    if (truncated && position < unit)
                        expected = 0;
                    if (!truncated && kind != 2 && position >= 4 * unit && position < 5 * unit)
                        expected = 0;
                    CHECK(guest[2048 + position] == expected);
                }
            }
        }
    }
    strcpy((char*)guest + 256, "abcd");
    strcpy((char*)guest + 512, "%s");
    arguments[0] = 1;
    cursor = 1024;
    pointer(bits, &cursor, 0);
    invalid_calls = 0;
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && !result && invalid_calls == 1);
    arguments[5] = base + sizeof(guest) - 1;
    invalid_calls = 0;
    CHECK(invoke(&context, "__stdio_common_vsscanf", arguments, &result) == 7 && !invalid_calls);
    arguments[5] = base + 1024;

    arguments[0] = 0;
    strcpy((char*)guest + 256, "12");
    strcpy((char*)guest + 512, "%hhn%hn%I64n%d");
    memset(guest + 2048, 0x53, 32);
    cursor = 1024;
    for (unsigned index = 0; index < 4; ++index) pointer(bits, &cursor, base + 2048 + index * 8);
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && result == 1);
    CHECK(guest[2048] == 0 && guest[2049] == 0x53 && guest[2056] == 0 && guest[2057] == 0 && guest[2058] == 0x53);
    uint64_t count;
    memcpy(&count, guest + 2064, 8);
    CHECK(!count);
    memcpy(&integer, guest + 2072, 4);
    CHECK(integer == 12);

    strcpy((char*)guest + 256, "xyabc,17");
    strcpy((char*)guest + 512, "%*2c%3[a-z],%d");
    cursor = 1024;
    pointer(bits, &cursor, base + 2048);
    pointer(bits, &cursor, base + 2056);
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && result == 2);
    memcpy(&integer, guest + 2056, 4);
    CHECK(!strcmp((char*)guest + 2048, "abc") && integer == 17);
    arguments[2] = 2;
    memcpy(guest + sizeof(guest) - 2, "12", 2);
    arguments[1] = base + sizeof(guest) - 2;
    strcpy((char*)guest + 512, "%d");
    cursor = 1024;
    pointer(bits, &cursor, base + 2048);
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && result == 1);
    arguments[2] = 3;
    CHECK(invoke(&context, "__stdio_common_vsscanf", arguments, &result) == 7);
    arguments[1] = 0;
    reads = invalid_calls = 0;
    CHECK(!invoke(&context, "__stdio_common_vsscanf", arguments, &result) && (uint32_t)result == UINT32_MAX && invalid_calls == 1 && !reads);
    arguments[1] = base + 256;
    arguments[2] = maximum;
    arguments[4] = 1;
    CHECK(invoke(&context, "__stdio_common_vsscanf", arguments, &result) == 2);
    arguments[4] = 0;
    strcpy((char*)guest + 256, "123");
    strcpy((char*)guest + 512, "%d");
    cursor = 1024;
    pointer(bits, &cursor, base + sizeof(guest) - 3);
    CHECK(invoke(&context, "__stdio_common_vsscanf", arguments, &result) == 7);
    const WCHAR same_encoding_input[] = L"\u03a9\u03a9", same_encoding_format[] = L"%[\u03a9]";
    memcpy(guest + 256, same_encoding_input, sizeof(same_encoding_input));
    memcpy(guest + 512, same_encoding_format, sizeof(same_encoding_format));
    cursor = 1024;
    pointer(bits, &cursor, base + 2048);
    arguments[0] = 2;
    CHECK(!invoke(&context, "__stdio_common_vswscanf", arguments, &result) && result == 1);
    CHECK(!memcmp(guest + 2048, same_encoding_input, sizeof(same_encoding_input)));
    arguments[0] = 0;
    CHECK(invoke(&context, "__stdio_common_vswscanf", arguments, &result) == 2);
    const WCHAR non_ascii_input[] = L"\u03a9";
    const WCHAR narrow_format[] = L"%hs";
    memcpy(guest + 256, non_ascii_input, sizeof(non_ascii_input));
    memcpy(guest + 512, narrow_format, sizeof(narrow_format));
    cursor = 1024;
    pointer(bits, &cursor, base + 2048);
    CHECK(invoke(&context, "__stdio_common_vswscanf", arguments, &result) == 2);
    arguments[0] = 4;
    CHECK(invoke(&context, "__stdio_common_vswscanf", arguments, &result) == 2);
    return 0;
}
int main(void)
{
    CHECK(!check_width(32));
#ifdef _WIN64
    CHECK(!check_width(64));
#endif
    return 0;
}
