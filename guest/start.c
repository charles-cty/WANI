/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include "common/guest_abi.h"
/* Clang's wasm C entry symbols distinguish the two standard main forms. */
extern int __main_argc_argv(int, char**) __attribute__((weak));
extern int __main_void(void) __attribute__((weak));
static char argument_bytes[WANI_MAX_ARGUMENT_BYTES];
static char* argument_values[WANI_MAX_ARGUMENTS + 1];
uint32_t wani_main(void)
{
    uint32_t count = 0, size = 0;
    if (wani_arguments_size(&count, &size) || count > WANI_MAX_ARGUMENTS || size > sizeof(argument_bytes))
        __builtin_trap();
    if (wani_arguments_get(argument_bytes, size)) __builtin_trap();
    uint32_t offset = 0;
    for (uint32_t index = 0; index < count; ++index) {
        if (offset >= size) __builtin_trap();
        argument_values[index] = argument_bytes + offset;
        while (offset < size && argument_bytes[offset]) ++offset;
        ++offset;
    }
    if (offset != size) __builtin_trap();
    argument_values[count] = 0;
    if (__main_argc_argv) return (uint32_t)__main_argc_argv((int)count, argument_values);
    if (__main_void) return (uint32_t)__main_void();
    __builtin_trap();
}
