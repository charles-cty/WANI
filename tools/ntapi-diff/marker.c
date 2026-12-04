/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>

#ifdef __wasm__
#include "common/guest_abi.h"

void wani_diff_emit(uint32_t event, uint32_t status)
{
    static const char hex[] = "0123456789abcdef";
    char line[] = "\036WANI-NT 00000000 00000000 00000000!\n";
    const uint32_t fields[] = {wani_thread_id(), event, status};
    for (unsigned field = 0; field < 3; ++field) {
        for (unsigned digit = 0; digit < 8; ++digit)
            line[9 + field * 9 + digit] = hex[(fields[field] >> (28 - 4 * digit)) & 15u];
    }
    uint32_t written = 0;
    if (wani_stream_write(2, line, sizeof(line) - 1, &written) || written != sizeof(line) - 1)
        __builtin_trap();
}

/* Wine can implement an NT entry point using another NT entry point. Keep
 * the outer call, which corresponds to what the native syscall sees. */
static _Thread_local unsigned nt_depth;

void wani_diff_enter(void)
{
    ++nt_depth;
}

void wani_diff_leave(uint32_t event, uint32_t status)
{
    if (--nt_depth == 0) wani_diff_emit(event, status);
}

#else
#include <windows.h>
#include <winternl.h>


/* Invalid handle values identify the native DTrace scope. */
void wani_diff_begin(void) { NtClose((HANDLE)(LONG_PTR)-10157); }
void wani_diff_end(void) { NtClose((HANDLE)(LONG_PTR)-10158); }
#endif
