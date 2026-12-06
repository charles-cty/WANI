/* SPDX-License-Identifier: Apache-2.0 */
#include "wani-sdk.h"

/* Clang's wasm C entry symbols distinguish the two standard main forms. */
extern int __main_argc_argv(int, char**) __attribute__((weak));
extern int __main_void(void) __attribute__((weak));

uint32_t wani_main(void)
{
    const uint32_t count = wani_initialize_guest();
    if (__main_argc_argv) return (uint32_t)__main_argc_argv((int)count, wani_guest_arguments());
    if (__main_void) return (uint32_t)__main_void();
    __builtin_trap();
}
