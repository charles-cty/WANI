/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>

static volatile uint32_t memory[4];

uint32_t run_tests(void)
{
    memory[0] = 0x12345678;
    memory[3] = 0xfedcba98;
    return (memory[0] ^ memory[3]) == 0xece8ece0 ? 0 : 1;
}

uint32_t read_byte(uint32_t offset)
{
    return *(volatile unsigned char*)(uintptr_t)offset;
}

uint32_t grow_memory(void)
{
    return __builtin_wasm_memory_grow(0, 1);
}

void spin(void)
{
    for (;;) ++memory[1];
}

