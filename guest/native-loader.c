/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

static NTSTATUS WINAPI unix_call_unavailable(UINT64 handle, unsigned operation, void* arguments)
{
    (void)handle; (void)operation; (void)arguments;
    return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS (WINAPI *__wine_unix_call_dispatcher)(UINT64, unsigned, void*) = unix_call_unavailable;

NTSTATUS WINAPI RtlFlsAlloc(PFLS_CALLBACK_FUNCTION callback, ULONG* index)
{
    if (!index) return STATUS_ACCESS_VIOLATION;
    *index = FlsAlloc(callback);
    return *index == FLS_OUT_OF_INDEXES ? STATUS_NO_MEMORY : STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlFlsFree(ULONG index)
{
    return FlsFree(index) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
NTSTATUS WINAPI RtlFlsGetValue(ULONG index, void** value)
{
    if (!value) return STATUS_ACCESS_VIOLATION;
    SetLastError(ERROR_SUCCESS);
    *value = FlsGetValue(index);
    return GetLastError() ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlFlsSetValue(ULONG index, void* value)
{
    return FlsSetValue(index, value) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS WINAPI LdrLoadDll(LPCWSTR path, DWORD* flags, const UNICODE_STRING* name, HMODULE* image)
{
    extern NTSTATUS wani_native_ldr_load(LPCWSTR, DWORD*, const UNICODE_STRING*, HMODULE*);
    return wani_native_ldr_load(path, flags, name, image);
}
NTSTATUS WINAPI LdrGetDllHandle(LPCWSTR path, ULONG flags, const UNICODE_STRING* name, HMODULE* image)
{
    extern NTSTATUS wani_native_ldr_get(LPCWSTR, ULONG, const UNICODE_STRING*, HMODULE*);
    return wani_native_ldr_get(path, flags, name, image);
}
NTSTATUS WINAPI LdrGetProcedureAddress(HMODULE image, const ANSI_STRING* name, ULONG ordinal, void** address)
{
    extern NTSTATUS wani_native_ldr_proc(HMODULE, const ANSI_STRING*, ULONG, void**);
    return wani_native_ldr_proc(image, name, ordinal, address);
}
NTSTATUS WINAPI LdrUnloadDll(HMODULE image)
{
    extern NTSTATUS wani_native_ldr_unload(HMODULE);
    return wani_native_ldr_unload(image);
}
NTSTATUS WINAPI LdrDisableThreadCalloutsForDll(HMODULE image)
{
    extern NTSTATUS wani_native_ldr_disable(HMODULE);
    return wani_native_ldr_disable(image);
}
NTSTATUS WINAPI LdrGetDllHandleEx(ULONG flags, LPCWSTR path, ULONG* characteristics,
    const UNICODE_STRING* name, HMODULE* image)
{
    (void)characteristics;
    if (flags & ~3u) return STATUS_INVALID_PARAMETER;
    return LdrGetDllHandle(path, 0, name, image);
}
NTSTATUS WINAPI LdrAddRefDll(ULONG flags, HMODULE image)
{
    if (flags & ~1u) return STATUS_INVALID_PARAMETER;
    LDR_DATA_TABLE_ENTRY* entry;
    return LdrFindEntryForAddress(image, &entry);
}
NTSTATUS WINAPI LdrGetDllFullName(HMODULE image, UNICODE_STRING* name)
{
    LDR_DATA_TABLE_ENTRY* entry;
    if (!image) image = NtCurrentTeb()->Peb->ImageBaseAddress;
    NTSTATUS status = LdrFindEntryForAddress(image, &entry);
    if (status) return status;
    RtlCopyUnicodeString(name, &entry->FullDllName);
    return name->MaximumLength < entry->FullDllName.Length + sizeof(WCHAR) ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
}
NTSTATUS WINAPI LdrGetDllPath(PCWSTR module, ULONG flags, PWSTR* path, PWSTR* unknown)
{
    (void)module;
    (void)flags;
    *path = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WCHAR));
    *unknown = NULL;
    return *path ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}
void WINAPI RtlExitUserThread(ULONG status) { ExitThread(status); }
NTSTATUS WINAPI NtContinue(CONTEXT* context, BOOLEAN alertable)
{
    extern NTSTATUS wani_native_continue(CONTEXT*, BOOLEAN);
    return wani_native_continue(context, alertable);
}
uintptr_t wani_sdk_address(const char* library, const char* name)
{
    extern int wani_native_pe_enabled(void);
    if (!wani_native_pe_enabled()) return 0;
    const HMODULE module = GetModuleHandleA(library);
    return module ? (uintptr_t)GetProcAddress(module, name) : 0;
}
