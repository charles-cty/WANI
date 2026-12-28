/* SPDX-License-Identifier: Apache-2.0 */
#include "execution.h"

/* WASI-targeted Clang uses separate symbols for the two standard main forms. */
extern int __main_argc_argv(int, char**) __attribute__((weak));
extern int __main_void(void) __attribute__((weak));

uint32_t wani_main(void)
{
    const uint32_t count = wani_initialize_guest();
    uint32_t result;
    if (__main_argc_argv) result = (uint32_t)__main_argc_argv((int)count, wani_guest_arguments());
    else if (__main_void) result = (uint32_t)__main_void();
    else __builtin_trap();
    wani_finish_guest();
    wani_process_exit(result);
}
