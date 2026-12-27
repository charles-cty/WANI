/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

static _Thread_local TEB thread_environment;
static _Thread_local ACTIVATION_CONTEXT_STACK activation_stack;
static _Thread_local void* tls_modules[1];
extern char __stack_low[], __stack_high[];
static WCHAR empty_environment[2];
RTL_USER_PROCESS_PARAMETERS process_parameters = {
    .hStdOutput = WANI_STDOUT_HANDLE, .hStdError = WANI_STDERR_HANDLE,
    .dwFlags = STARTF_USESTDHANDLES, .Environment = empty_environment
};
PEB process_environment = {
    .ProcessHeap = (HANDLE)(uintptr_t)1, .ProcessParameters = &process_parameters, .NumberOfProcessors = 1
};
TEB* WINAPI NtCurrentTeb(void)
{
    if (!thread_environment.ClientId.UniqueProcess) {
        uint32_t id;
        if (wani_process_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueProcess = (HANDLE)(uintptr_t)id;
        if (wani_thread_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueThread = (HANDLE)(uintptr_t)id;
        thread_environment.Peb = &process_environment;
        thread_environment.Tib.Self = &thread_environment.Tib;
        wani_stack_bounds stack;
        wani_thread_stack_bounds(&stack);
        thread_environment.Tib.StackBase = stack.top ? (void*)(uintptr_t)stack.top : __stack_high;
        thread_environment.Tib.StackLimit = stack.limit ? (void*)(uintptr_t)stack.limit : __stack_low;
        thread_environment.DeallocationStack = stack.reservation ? (void*)(uintptr_t)stack.reservation : __stack_low;
        tls_modules[0] = __builtin_thread_pointer();
        thread_environment.ThreadLocalStoragePointer = tls_modules;
        thread_environment.ActivationContextStackPointer = &activation_stack;
        thread_environment.StaticUnicodeString.Buffer = thread_environment.StaticUnicodeBuffer;
        thread_environment.StaticUnicodeString.MaximumLength = sizeof(thread_environment.StaticUnicodeBuffer);
    }
    return &thread_environment;
}
_Static_assert(sizeof(WCHAR) == 2 && sizeof(LONG) == 4 && sizeof(SIZE_T) == sizeof(void*), "Guest Windows data model");
_Static_assert(offsetof(TEB, ClientId) == 8 * sizeof(void*), "WINE process identifier layout");
_Static_assert(offsetof(TEB, LastErrorValue) == 13 * sizeof(void*), "WINE last-error layout");

PEB* WINAPI RtlGetCurrentPeb(void)
{
    return NtCurrentTeb()->Peb;
}
