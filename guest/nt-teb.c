/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "execution.h"

static _Thread_local TEB thread_environment;
static _Thread_local ACTIVATION_CONTEXT_STACK activation_stack;
static _Thread_local void* tls_modules[1];

static WCHAR empty_environment[2];
RTL_USER_PROCESS_PARAMETERS wani_nt_process_parameters = {
    .hStdOutput = WANI_STDOUT_HANDLE, .hStdError = WANI_STDERR_HANDLE,
    .dwFlags = STARTF_USESTDHANDLES, .Environment = empty_environment
};
PEB wani_nt_process_environment = {
    .ProcessHeap = (HANDLE)(uintptr_t)1, .ProcessParameters = &wani_nt_process_parameters, .NumberOfProcessors = 1
};
TEB* WINAPI NtCurrentTeb(void)
{
#ifdef WANI_NATIVE_PE
    extern void* wani_native_current_teb(void);
    TEB* native = wani_native_current_teb();
    if (native) return native;
#endif
    if (!thread_environment.ClientId.UniqueProcess) {
        uint32_t id;
        if (wani_process_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueProcess = (HANDLE)(uintptr_t)id;
        if (wani_thread_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueThread = (HANDLE)(uintptr_t)id;
        thread_environment.Peb = &wani_nt_process_environment;
        thread_environment.Tib.Self = &thread_environment.Tib;
        wani_runtime_stack(&thread_environment, tls_modules);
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

#ifdef WANI_NATIVE_PE
ULONG WINAPI RtlGetLastWin32Error(void) { return NtCurrentTeb()->LastErrorValue; }
void WINAPI RtlSetLastWin32Error(ULONG error) { NtCurrentTeb()->LastErrorValue = error; }
#endif
