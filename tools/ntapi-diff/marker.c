/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>

#ifdef __wasm__
#include "common/guest_abi.h"

static void emit_record(uint32_t event, uint32_t status, char kind)
{
    static const char hex[] = "0123456789abcdef";
    char line[] = "\036WANI-NT 00000000 00000000 00000000!M\n";
    uint32_t thread;
    if (wani_thread_id(&thread)) __builtin_trap();
    const uint32_t fields[] = {thread, event, status};
    for (unsigned field = 0; field < 3; ++field) {
        for (unsigned digit = 0; digit < 8; ++digit)
            line[9 + field * 9 + digit] = hex[(fields[field] >> (28 - 4 * digit)) & 15u];
    }
    line[sizeof(line) - 3] = kind;
    uint32_t written = 0;
    if (wani_io_write(wani_inherited_handle(2), WANI_IO_SEQUENTIAL, 0, line, sizeof(line) - 1, &written) || written != sizeof(line) - 1)
        __builtin_trap();
}

void wani_diff_emit(uint32_t event, uint32_t status)
{
    emit_record(event, status, 'M');
}

void wani_diff_enter(uint32_t event)
{
    emit_record(event, 0, 'E');
}

void wani_diff_leave(uint32_t event, uint32_t status)
{
    emit_record(event, status, 'R');
}

#else
#include <windows.h>
#include <winternl.h>


/* Invalid handle values identify the native DTrace scope. */
void wani_diff_begin(void) { NtClose((HANDLE)(LONG_PTR)-10157); }
void wani_diff_end(void) { NtClose((HANDLE)(LONG_PTR)-10158); }
#endif
