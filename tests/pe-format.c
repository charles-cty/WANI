/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-pe.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <float.h>
#include "win32-check.h"

static unsigned char guest[4096];
static const uint64_t guest_base = 0x81400000;
static unsigned reads, writes, invalid_calls;

static uint32_t read_guest(void* context, uint64_t address, void* bytes, uint32_t count)
{
    (void)context;
    ++reads;
    if (address < guest_base || address - guest_base > sizeof(guest) ||
        count > sizeof(guest) - (address - guest_base)) return 7;
    memcpy(bytes, guest + (size_t)(address - guest_base), count);
    return 0;
}
static uint32_t write_guest(void* context, uint64_t address, const void* bytes, uint32_t count)
{
    (void)context;
    ++writes;
    if (address < guest_base || address - guest_base > sizeof(guest) ||
        count > sizeof(guest) - (address - guest_base)) return 7;
    memcpy(guest + (size_t)(address - guest_base), bytes, count);
    return 0;
}
static uint32_t invalid_guest(void* context, const uint64_t* arguments)
{
    (void)context;
    ++invalid_calls;
    for (unsigned index = 0; index < 5; ++index) if (arguments[index]) return 1;
    return 0;
}
static void slot(unsigned bits, unsigned* cursor, uint64_t value, unsigned bytes)
{
    memcpy(guest + *cursor, &value, bytes);
    *cursor += bits == 64 ? 8 : bytes;
}
static uint32_t invoke(wani_pe_context* context, const char* name, const uint64_t* arguments,
    unsigned count, uint64_t* result)
{
    const uint32_t id = wani_pe_find_export("ucrtbase.dll", name, context->address_bits);
    if (id == UINT32_MAX) return 1;
    wani_pe_context* previous = wani_pe_select_context(context);
    const uint32_t status = wani_pe_invoke(context, id, arguments, count, result);
    wani_pe_select_context(previous);
    return status;
}
static int check_width(unsigned bits)
{
    CHECK(wani_pe_find_export("ucrtbase.dll", "__stdio_common_vfscanf", bits) == UINT32_MAX);
    wani_pe_context context = {.address_bits = bits, .read_memory = read_guest,
        .write_memory = write_guest, .invalid_parameter = invalid_guest};
    FILE* file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    CHECK((uintptr_t)file <= UINT32_MAX && (uintptr_t)__acrt_iob_func(1) <= UINT32_MAX);
    uint64_t result;
    uint64_t arguments[] = {0, (uintptr_t)file, guest_base + 256, 0, guest_base + 1024};
    unsigned cursor = 1024;
    memset(guest, 0, sizeof(guest));
    strcpy((char*)guest + 256, "%ld|%Iu|%I64d|%u|%.2f|%s|%ls|%.2Lf|%d|%p");
    strcpy((char*)guest + 512, "abc");
    const WCHAR wide[] = L"wide";
    memcpy(guest + 600, wide, sizeof(wide));
    uint64_t floating;
    const double value = 1.25;
    memcpy(&floating, &value, 8);
    slot(bits, &cursor, (uint32_t)-7, 4);
    slot(bits, &cursor, bits == 32 ? 0x80000001 : 0x100000001ULL, bits / 8);
    slot(bits, &cursor, (uint64_t)-4294967297LL, 8);
    slot(bits, &cursor, 4000000001u, 4);
    slot(bits, &cursor, floating, 8);
    slot(bits, &cursor, guest_base + 512, bits / 8);
    slot(bits, &cursor, guest_base + 600, bits / 8);
    slot(bits, &cursor, floating, 8);
    slot(bits, &cursor, 19, 4);
    slot(bits, &cursor, 0x81401234, bits / 8);
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result));
    const char* expected = bits == 32 ? "-7|2147483649|-4294967297|4000000001|1.25|abc|wide|1.25|19|81401234" :
        "-7|4294967297|-4294967297|4000000001|1.25|abc|wide|1.25|19|0000000081401234";
    CHECK(result == strlen(expected) && !fflush(file) && !fseek(file, 0, SEEK_SET));
    char output[128] = {0};
    CHECK(fread(output, 1, sizeof(output) - 1, file) == strlen(expected) && !strcmp(output, expected));
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    const WCHAR wide_format[] = L"%ls:%d:%.2f";
    memcpy(guest + 256, wide_format, sizeof(wide_format));
    cursor = 1024;
    slot(bits, &cursor, guest_base + 600, bits / 8);
    slot(bits, &cursor, (uint32_t)-7, 4);
    slot(bits, &cursor, floating, 8);
    CHECK(!invoke(&context, "__stdio_common_vfwprintf", arguments, 5, &result) && result == 12);
    CHECK(!fflush(file) && !fseek(file, 0, SEEK_SET));
    WCHAR wide_output[32] = {0};
    CHECK(fread(wide_output, 2, 31, file) == 12 && !memcmp(wide_output, L"wide:-7:1.25", 24));
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "%2$*1$d:%3$.2f:%4$s");
    cursor = 1024;
    slot(bits, &cursor, 4, 4);
    slot(bits, &cursor, (uint32_t)-7, 4);
    slot(bits, &cursor, floating, 8);
    slot(bits, &cursor, guest_base + 512, bits / 8);
    CHECK(!invoke(&context, "__stdio_common_vfprintf_p", arguments, 5, &result) && result == 13);
    CHECK(!fflush(file) && !fseek(file, 0, SEEK_SET));
    memset(output, 0, sizeof(output));
    CHECK(fread(output, 1, sizeof(output) - 1, file) == 13 && !strcmp(output, "  -7:1.25:abc"));
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "%.3s:%.0s");
    memcpy(guest + sizeof(guest) - 3, "xyz", 3);
    cursor = 1024;
    slot(bits, &cursor, guest_base + sizeof(guest) - 3, bits / 8);
    slot(bits, &cursor, 1, bits / 8);
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 4);
    strcpy((char*)guest + 256, "%lZ");
    memset(guest + 700, 0, 16);
    cursor = 1024;
    slot(bits, &cursor, guest_base + 700, bits / 8);
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && !result);
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "n:%n");
    cursor = 1024;
    slot(bits, &cursor, guest_base + 2048, bits / 8);
    const uint64_t disabled[] = {0};
    CHECK(!invoke(&context, "_set_printf_count_output", disabled, 1, &result));
    invalid_calls = writes = 0;
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) &&
        (uint32_t)result == UINT32_MAX && invalid_calls == 1 && !writes);
    const uint64_t enabled[] = {1};
    CHECK(!invoke(&context, "_set_printf_count_output", enabled, 1, &result));
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 2 && writes == 1);
    int written;
    memcpy(&written, guest + 2048, 4);
    CHECK(written == 2);
    CHECK(!invoke(&context, "__stdio_common_vfprintf_s", arguments, 5, &result) &&
        (uint32_t)result == UINT32_MAX && invalid_calls == 2 && writes == 1);
    CHECK(!invoke(&context, "__stdio_common_vfprintf_p", arguments, 5, &result) &&
        (uint32_t)result == UINT32_MAX && invalid_calls == 3 && writes == 1);
    CHECK(!invoke(&context, "_o___stdio_common_vfprintf", arguments, 5, &result) && result == 2 && writes == 2);
    CHECK(!invoke(&context, "_set_printf_count_output", disabled, 1, &result));
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "%hhd|%hhu|%hd|%hu");
    cursor = 1024;
    slot(bits, &cursor, 0x180, 4);
    slot(bits, &cursor, 0x180, 4);
    slot(bits, &cursor, 0x18001, 4);
    slot(bits, &cursor, 0x18001, 4);
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 21);
    CHECK(!fflush(file) && !fseek(file, 0, SEEK_SET));
    memset(output, 0, sizeof(output));
    CHECK(fread(output, 1, sizeof(output) - 1, file) == 21 && !strcmp(output, "-128|128|-32767|32769"));
    CHECK(!fclose(file));

    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "xx%hhn%hn%I64n");
    const uint64_t sentinel = 0xabcdef12418013ffULL;
    for (unsigned index = 0; index < 3; ++index) memcpy(guest + 2048 + index * 8, &sentinel, 8);
    cursor = 1024;
    for (unsigned index = 0; index < 3; ++index) slot(bits, &cursor, guest_base + 2048 + index * 8, bits / 8);
    CHECK(!invoke(&context, "_set_printf_count_output", enabled, 1, &result));
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 2);
    uint64_t counts[3];
    memcpy(counts, guest + 2048, sizeof(counts));
    CHECK(counts[0] == 0xabcdef1241801302ULL && counts[1] == 0xabcdef1241800002ULL && counts[2] == 2);
    CHECK(!invoke(&context, "_set_printf_count_output", disabled, 1, &result));
    CHECK(!fclose(file));

    arguments[1] = 0;
    arguments[2] = 1;
    reads = invalid_calls = 0;
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) &&
        (uint32_t)result == UINT32_MAX && invalid_calls == 1 && !reads);
    arguments[1] = (uintptr_t)__acrt_iob_func(1);
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 7);
    arguments[2] = guest_base + 256;
    arguments[3] = 1;
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 2);
    arguments[3] = 0;
    file = fopen("output\\pe-format.txt", "w+b");
    CHECK(file);
    arguments[1] = (uintptr_t)file;
    strcpy((char*)guest + 256, "%.1f");
    cursor = 1024;
    slot(bits, &cursor, floating, 8);
    arguments[0] = 0x20;
    _controlfp(_RC_DOWN, _MCW_RC);
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 2);
    _fpreset();
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 3);
    arguments[0] = 0;
    strcpy((char*)guest + 256, "%.1048576s");
    cursor = 1024;
    slot(bits, &cursor, guest_base + 512, bits / 8);
    CHECK(!invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) && result == 3);
    strcpy((char*)guest + 256, "%.1048577s");
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 3);
    strcpy((char*)guest + 256, "%*d");
    cursor = 1024;
    slot(bits, &cursor, 0x80000000, 4);
    slot(bits, &cursor, 7, 4);
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 3);
    strcpy((char*)guest + 256, "%9999999999999999999999999999999999d");
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 3);
    CHECK(!fclose(file));
    arguments[1] = 1;
    strcpy((char*)guest + 256, "foreign");
    CHECK(invoke(&context, "__stdio_common_vfprintf", arguments, 5, &result) == 2);
    const uint64_t open_arguments[] = {(uintptr_t)"output\\pe-format-api.txt", (uintptr_t)"w+b"};
    uint64_t streams[40];
    for (unsigned index = 0; index < 40; ++index) {
        CHECK(!invoke(&context, "fopen", open_arguments, 2, &result) && result && result <= UINT32_MAX);
        streams[index] = result;
        for (unsigned other = 0; other < index; ++other) CHECK(streams[index] != streams[other]);
    }
    for (unsigned index = 0; index < 40; ++index)
        CHECK(!invoke(&context, "fclose", &streams[index], 1, &result) && !result);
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
