/* SPDX-License-Identifier: Apache-2.0 */
#include "wani-sdk.h"
#include "common/guest_abi.h"
extern void wani_crt_finish(void);
extern void wani_console_shutdown(void);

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
    wani_console_shutdown();
    wani_crt_finish();
    wani_process_exit(result);
}
