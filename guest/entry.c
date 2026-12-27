/* SPDX-License-Identifier: Apache-2.0 */
#include "execution.h"
#include "wani-sdk.h"
#include "common/guest_abi.h"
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

void wani_runtime_stack(TEB* teb, void** modules)
{
    extern char __stack_low[], __stack_high[];
    wani_stack_bounds stack;
    wani_thread_stack_bounds(&stack);
    teb->Tib.StackBase = stack.top ? (void*)(uintptr_t)stack.top : __stack_high;
    teb->Tib.StackLimit = stack.limit ? (void*)(uintptr_t)stack.limit : __stack_low;
    teb->DeallocationStack = stack.reservation ? (void*)(uintptr_t)stack.reservation : __stack_low;
    modules[0] = __builtin_thread_pointer();
}

extern void __wasm_call_ctors(void);
void wani_runtime_init(void) { wani_crt_initialize(); }
void wani_runtime_ready(void) { __wasm_call_ctors(); }
void wani_runtime_detach(void) { wani_crt_thread_detach(); }
