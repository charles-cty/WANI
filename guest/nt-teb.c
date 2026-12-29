/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "nls-profile.h"
#include "version.h"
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
    .ProcessHeap = (HANDLE)(uintptr_t)1, .ProcessParameters = &wani_nt_process_parameters,
    .NumberOfProcessors = 1, .OSMajorVersion = wani_guest_major_version,
    .OSMinorVersion = wani_guest_minor_version, .OSBuildNumber = wani_guest_build_number,
    .OSPlatformId = VER_PLATFORM_WIN32_NT
};

static void sync_peb_from_machine(void)
{
    static unsigned synced;
    if (__atomic_load_n(&synced, __ATOMIC_ACQUIRE)) return;
    const wani_machine* machine = wani_machine_profile();
    wani_nt_process_environment.NumberOfProcessors = machine->processors ? machine->processors : 1;
    wani_nt_process_environment.OSMajorVersion = machine->os_major ? machine->os_major : wani_guest_major_version;
    wani_nt_process_environment.OSMinorVersion = machine->os_minor;
    wani_nt_process_environment.OSBuildNumber = (USHORT)(machine->os_build ? machine->os_build : wani_guest_build_number);
    wani_nt_process_environment.OSPlatformId = VER_PLATFORM_WIN32_NT;
    __atomic_store_n(&synced, 1, __ATOMIC_RELEASE);
}

TEB* WINAPI NtCurrentTeb(void)
{
    TEB* teb = &thread_environment;
#ifdef WANI_NATIVE_PE
    extern void* wani_native_current_teb(void);
    extern void* wani_native_thread_environment(uint32_t);
    TEB* native = wani_native_current_teb();
    if (native) return native;
    native = wani_native_thread_environment(0);
    if (native) teb = native;
#endif
    if (!teb->Tib.Self) {
        uint32_t id;
        if (wani_process_id(&id)) __builtin_trap();
        teb->ClientId.UniqueProcess = (HANDLE)(uintptr_t)id;
        if (wani_thread_id(&id)) __builtin_trap();
        teb->ClientId.UniqueThread = (HANDLE)(uintptr_t)id;
        teb->Peb = &wani_nt_process_environment;
        teb->Tib.Self = &teb->Tib;
        wani_runtime_stack(teb, tls_modules);
        teb->ThreadLocalStoragePointer = tls_modules;
        if (!teb->ActivationContextStackPointer) teb->ActivationContextStackPointer = &activation_stack;
        teb->StaticUnicodeString.Buffer = teb->StaticUnicodeBuffer;
        teb->StaticUnicodeString.MaximumLength = sizeof(teb->StaticUnicodeBuffer);
        sync_peb_from_machine();
    }
    return teb;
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
