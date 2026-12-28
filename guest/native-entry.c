/* SPDX-License-Identifier: Apache-2.0 */
#include "execution.h"

extern void* wani_native_tls_base(void);

_Static_assert(offsetof(TEB, ClientId) == 0x40 && offsetof(TEB, ThreadLocalStoragePointer) == 0x58 &&
    offsetof(TEB, Peb) == 0x60 && offsetof(TEB, LastErrorValue) == 0x68 &&
    offsetof(TEB, ActivationContextStackPointer) == 0x2c8 && offsetof(TEB, TlsSlots) == 0x1480 &&
    offsetof(TEB, TlsExpansionSlots) == 0x1780, "Native PE TEB view offsets");

void* wani_native_guest_teb(void) { return NtCurrentTeb(); }
BOOL wani_native_image_base(void* base, const WCHAR* image)
{
    PEB* peb = NtCurrentTeb()->Peb;
    RTL_USER_PROCESS_PARAMETERS* parameters = peb->ProcessParameters;
    peb->ImageBaseAddress = base;
    parameters->AllocationSize = parameters->Size = sizeof(*parameters);
    parameters->Flags |= PROCESS_PARAMS_FLAG_NORMALIZED;
    if (!RtlCreateUnicodeString(&parameters->ImagePathName, image) ||
        !RtlCreateUnicodeString(&parameters->CommandLine, GetCommandLineW())) return FALSE;
    WCHAR directory[4096];
    const DWORD length = GetCurrentDirectoryW(ARRAYSIZE(directory), directory);
    return length && length < ARRAYSIZE(directory) &&
        RtlCreateUnicodeString(&parameters->CurrentDirectory.DosPath, directory);
}

ULONG wani_native_register_module(void* base, ULONG size, const WCHAR* path)
{
    static PEB_LDR_DATA loader;
    if (!loader.Initialized) {
        loader.Length = sizeof(loader);
        loader.Initialized = TRUE;
        InitializeListHead(&loader.InLoadOrderModuleList);
        InitializeListHead(&loader.InMemoryOrderModuleList);
        InitializeListHead(&loader.InInitializationOrderModuleList);
        NtCurrentTeb()->Peb->LdrData = &loader;
    }
    LDR_DATA_TABLE_ENTRY* entry = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*entry));
    if (!entry) return ERROR_NOT_ENOUGH_MEMORY;
    if (!RtlCreateUnicodeString(&entry->FullDllName, path)) {
        RtlFreeHeap(GetProcessHeap(), 0, entry);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    WCHAR* name = entry->FullDllName.Buffer;
    for (WCHAR* p = name; *p; ++p) if (*p == '/' || *p == '\\') name = p + 1;
    RtlInitUnicodeString(&entry->BaseDllName, name);
    entry->DllBase = base;
    entry->SizeOfImage = size;
    entry->LoadCount = 0xffff;
    InsertTailList(&loader.InLoadOrderModuleList, &entry->InLoadOrderLinks);
    InsertTailList(&loader.InMemoryOrderModuleList, &entry->InMemoryOrderLinks);
    InsertTailList(&loader.InInitializationOrderModuleList, &entry->InInitializationOrderLinks);
    return 0;
}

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
