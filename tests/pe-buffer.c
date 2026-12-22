/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-pe.h>
#include <stdint.h>
#include <string.h>
#include "win32-check.h"
static unsigned char guest[4096];
static const uint64_t base = 0x81400000;
static unsigned invalid_calls;
static uint32_t read_guest(void* context, uint64_t address, void* bytes, uint32_t count)
{
    (void)context;
    if (address < base || address - base > sizeof(guest) || count > sizeof(guest) - (address - base)) return 7;
    memcpy(bytes, guest + (size_t)(address - base), count);
    return 0;
}
static uint32_t write_guest(void* context, uint64_t address, const void* bytes, uint32_t count)
{
    (void)context;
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
static int secure = 1;
static uint32_t invoke(wani_pe_context* context, int wide, const uint64_t* arguments, uint64_t* result)
{
    const uint32_t id = wani_pe_find_export("ucrtbase.dll", secure ? (wide ? "_o___stdio_common_vswprintf_s" : "__stdio_common_vsprintf_s") : (wide ? "_o___stdio_common_vswprintf" : "__stdio_common_vsprintf"), context->address_bits);
    if (id == UINT32_MAX) return 1;
    wani_pe_context* previous = wani_pe_select_context(context);
    const uint32_t status = wani_pe_invoke(context, id, arguments, 6, result);
    wani_pe_select_context(previous);
    return status;
}
static int check_width(unsigned bits)
{
    secure = 1;
    wani_pe_context context = {.address_bits = bits, .read_memory = read_guest,
        .write_memory = write_guest, .invalid_parameter = invalid_guest};
    uint64_t result;
    for (unsigned unit = 1; unit <= 2; ++unit) {
        const uint32_t id = wani_pe_find_export("kernel32.dll", unit == 1 ? "IsBadStringPtrA" : "IsBadStringPtrW", bits);
        CHECK(id != UINT32_MAX);
        uint64_t probe[] = {base + sizeof(guest) - unit, 2};
        memset(guest + sizeof(guest) - unit, 0, unit);
        CHECK(!wani_pe_invoke(&context, id, probe, 2, &result) && !result);
        guest[sizeof(guest) - 1] = 1;
        CHECK(!wani_pe_invoke(&context, id, probe, 2, &result) && result);
        probe[1] = 1;
        CHECK(!wani_pe_invoke(&context, id, probe, 2, &result) && !result);
        probe[0] = 0;
        CHECK(!wani_pe_invoke(&context, id, probe, 2, &result) && result);
    }
    const uint32_t legacy = wani_pe_find_export("ntdll.dll", "_vsnprintf", bits);
    CHECK(legacy != UINT32_MAX);
    strcpy((char*)guest + 256, "%s");
    strcpy((char*)guest + 512, "abc");
    const uint64_t string = base + 512;
    memcpy(guest + 1024, &string, bits / 8);
    for (unsigned capacity = 2; capacity <= 4; ++capacity) {
        const uint64_t args[] = {base + 2048, capacity, base + 256, base + 1024};
        memset(guest + 2048, 0x53, 5);
        CHECK(!wani_pe_invoke(&context, legacy, args, 4, &result));
        CHECK(result == (capacity < 3 ? UINT32_MAX : 3));
        CHECK(!memcmp(guest + 2048, "abc", capacity) && guest[2048 + capacity] == 0x53);
    }
    uint64_t arguments[] = {0, base + 2048, 0, base + 256, 0, base + 1024};
    for (unsigned wide = 0; wide < 2; ++wide) {
        const unsigned unit = wide ? 2 : 1;
        for (unsigned capacity = 0; capacity < 6; ++capacity) {
            memset(guest, 0x53, sizeof(guest));
            if (wide) {
                const WCHAR format[] = L"%ls", text[] = L"abc";
                memcpy(guest + 256, format, sizeof(format));
                memcpy(guest + 512, text, sizeof(text));
            } else {
                strcpy((char*)guest + 256, "%s");
                strcpy((char*)guest + 512, "abc");
            }
            const uint64_t text = base + 512;
            memcpy(guest + 1024, &text, bits / 8);
            arguments[2] = capacity;
            invalid_calls = 0;
            CHECK(!invoke(&context, wide, arguments, &result));
            CHECK((uint32_t)result == (capacity <= 3 ? UINT32_MAX : 3) && invalid_calls == (capacity <= 3));
            for (unsigned position = 0; position < 12; ++position) {
                unsigned char expected = 0x53;
                if (capacity >= 4 && position < 4 * unit)
                    expected = position % unit ? 0 : position / unit < 3 ? "abc"[position / unit] : 0;
                else if (capacity && capacity <= 3 && position < capacity * unit)
                    expected = position >= unit && position < (capacity - 1) * unit ?
                        position % unit ? 0 : 'b' : 0;
                CHECK(guest[2048 + position] == expected);
            }
        }
        arguments[1] = 0;
        arguments[2] = 0;
        invalid_calls = 0;
        CHECK(!invoke(&context, wide, arguments, &result) && (uint32_t)result == UINT32_MAX && invalid_calls == 1);
        arguments[1] = base + 2048;
    }
    secure = 0;
    for (unsigned option = 0; option < 3; ++option) {
        for (unsigned wide = 0; wide < 2; ++wide) {
            const unsigned unit = wide ? 2 : 1;
            for (unsigned capacity = 0; capacity < 6; ++capacity) {
                memset(guest + 2048, 0x53, 32);
                if (wide) { const WCHAR text[] = L"abc"; memcpy(guest + 256, text, sizeof(text)); }
                else strcpy((char*)guest + 256, "abc");
                arguments[0] = option;
                arguments[2] = capacity;
                invalid_calls = 0;
                CHECK(!invoke(&context, wide, arguments, &result) && !invalid_calls);
                const uint32_t expected = option == 2 ? 3 : option == 1 ? (capacity < 3 ? UINT32_MAX : 3) :
                    capacity == 0 ? UINT32_MAX : capacity <= 3 ? UINT32_MAX - 1 : 3;
                CHECK((uint32_t)result == expected);
                const unsigned limit = option == 1 ? capacity : capacity ? capacity - 1 : 0;
                const unsigned copied = limit < 3 ? limit : 3;
                for (unsigned position = 0; position < 12; ++position) {
                    unsigned char expected_byte = 0x53;
                    if (position < copied * unit) expected_byte = position % unit ? 0 : "abc"[position / unit];
                    else if (copied < capacity && position < (copied + 1) * unit) expected_byte = 0;
                    CHECK(guest[2048 + position] == expected_byte);
                }
            }
            arguments[1] = 0;
            arguments[2] = 0;
            CHECK(!invoke(&context, wide, arguments, &result) && result == 3);
            arguments[1] = base + 2048;
        }
    }
    secure = 1;
    arguments[0] = 0;
    strcpy((char*)guest + 256, "abc");
    arguments[2] = 4;
    arguments[1] = base + sizeof(guest) - 2;
    CHECK(invoke(&context, 0, arguments, &result) == 7);
    arguments[1] = base + 2048;
    arguments[4] = 1;
    CHECK(invoke(&context, 0, arguments, &result) == 2);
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
