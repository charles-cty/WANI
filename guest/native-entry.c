/* SPDX-License-Identifier: Apache-2.0 */
#include "execution.h"

extern void* wani_native_tls_base(void);

/* The native Win32 SDK uses the loader for TLS and has no guest CRT. */
void wani_runtime_stack(TEB* teb, void** modules)
{
    wani_stack_bounds stack;
    wani_thread_stack_bounds(&stack);
    teb->Tib.StackBase = (void*)(uintptr_t)stack.top;
    teb->Tib.StackLimit = (void*)(uintptr_t)stack.limit;
    teb->DeallocationStack = (void*)(uintptr_t)stack.reservation;
    modules[0] = wani_native_tls_base();
}

void wani_runtime_init(void) {}
void wani_runtime_ready(void) {}
void wani_runtime_detach(void) {}

uint32_t wani_native_main(int (*application)(int, char**))
{
    const int count = (int)wani_initialize_guest();
    const uint32_t result = application(count, wani_guest_arguments());
    wani_console_shutdown();
    return result;
}
