// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
#include <stddef.h>

#ifdef WANI_TEST_AOT_LINEAR
static volatile uint32_t initial_data = UINT32_C(0xc6ad1234);
static volatile size_t transfer_bytes = 337;
#endif

int wani_main(void)
{
#ifdef WANI_TEST_AOT_FUEL
    for (;;) __asm__ volatile ("" ::: "memory");
#elif defined(WANI_TEST_AOT_LINEAR)
    volatile unsigned char stack[6];
    stack[5] = 17;
    if ((uintptr_t)&stack[0] < 65536 || stack[5] != 17 || initial_data != UINT32_C(0xc6ad1234)) return 1;
    const size_t original = __builtin_wasm_memory_size(0);
    if (original < 2 || __builtin_wasm_memory_grow(0, 1) != original ||
        __builtin_wasm_memory_size(0) != original + 1) return 2;
    unsigned char* added = (unsigned char*)(uintptr_t)(original * 65536);
    if (*(volatile unsigned char*)added) return 3;
    const size_t length = transfer_bytes;
    __builtin_memset(added, 0x53, length);
    added[length - 1] = 0x2c;
    __builtin_memmove(added + 1, added, length);
    if (added[length] != 0x2c || added[length - 1] != 0x53 || added[length + 1] != 0) return 4;
    if (__builtin_wasm_memory_grow(0, 66 - original - 1) != (size_t)-1 ||
        __builtin_wasm_memory_size(0) != original + 1) return 5;
    if (__builtin_wasm_memory_grow(0, 65 - original - 1) != (size_t)-1 ||
        __builtin_wasm_memory_size(0) != original + 1 || added[length] != 0x2c) return 6;
    return 37;
#elif defined(WANI_TEST_AOT_BULK_FAULT)
    const uintptr_t address = sizeof(uintptr_t) == 4 ? (uintptr_t)UINT32_C(0x40000000) : (uintptr_t)UINT64_C(0x300000000);
    static volatile size_t length = 2;
    __builtin_memset((void*)(address + 4095), 0xaa, length);
    return 1;
#elif defined(WANI_TEST_AOT_SECTION)
    const uintptr_t address = sizeof(uintptr_t) == 4 ? (uintptr_t)UINT32_C(0x40000000) : (uintptr_t)UINT64_C(0x300000000);
    volatile unsigned char* first = (volatile unsigned char*)address;
    volatile unsigned char* second = (volatile unsigned char*)(address + 65536);
    if (first[0] != 37 || second[0] != 37) return 1;
    first[1] = 11;
    second[2] = 19;
    if (second[1] != 11 || first[2] != 19) return 2;
    // Virtual ranges are disjoint, but the destination starts inside the source section bytes.
    __builtin_memmove((void*)(second + 1), (const void*)first, 3);
    if (first[0] != 37 || first[1] != 37 || first[2] != 11 || first[3] != 19) return 3;
    return 37;
#else
    const uintptr_t address = sizeof(uintptr_t) == 4 ? (uintptr_t)UINT32_C(0x40000000) : (uintptr_t)UINT64_C(0x300000000);
    return *(volatile const unsigned char*)address;
#endif
}
