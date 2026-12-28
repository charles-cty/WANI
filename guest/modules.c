/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include "consoleapi.h"
#include "wincon.h"
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>

#ifdef WANI_NATIVE_PE
extern int wani_native_pe_enabled(void);
extern uint32_t wani_native_module(unsigned, uintptr_t, const void*, uintptr_t*);
static uintptr_t native_module(unsigned operation, uintptr_t module, const void* name)
{
    uintptr_t result = 0;
    const DWORD error = wani_native_module(operation, module, name, &result);
    if (error) SetLastError(error);
    return result;
}
#endif

NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE, HANDLE, PIO_APC_ROUTINE, void*, IO_STATUS_BLOCK*,
    void*, ULONG, FILE_INFORMATION_CLASS, ULONG, UNICODE_STRING*);

typedef struct GuestModule {
    const WCHAR* name;
    const char* library;
    ULONG references;
    enum { application_module, win32_module, nt_module, crt_module, random_module, utility_module } kind;
} GuestModule;

static GuestModule modules[] = {
    {L"", NULL, 1, application_module},
#define WANI_MODULE(name, kind) {L##name, name, 1, kind},
#include "modules.inc"
#undef WANI_MODULE
};

static GuestModule* module_record(HMODULE module)
{
    for (unsigned i = 0; i < ARRAYSIZE(modules); ++i)
        if (module == (HMODULE)&modules[i]) return &modules[i];
    return NULL;
}

HMODULE WINAPI GetModuleHandleW(const WCHAR* name)
{
#ifdef WANI_NATIVE_PE
    if (wani_native_pe_enabled()) return (HMODULE)native_module(0, 0, name);
#endif
    if (!name) return (HMODULE)&modules[0];
    for (unsigned i = 1; i < ARRAYSIZE(modules); ++i) {
        const WCHAR* expected = modules[i].name;
        const SIZE_T units = wcslen(expected), length = wcslen(name);
        if (!wcsicmp(name, expected) || (length + 4 == units && !wcsnicmp(name, expected, length)))
            return (HMODULE)&modules[i];
    }
    const WCHAR* application = wani_process_image_name();
    if (application) {
        const WCHAR* base = application;
        for (const WCHAR* p = application; *p; ++p) if (*p == '\\' || *p == '/') base = p + 1;
        if (!wcsicmp(name, application) || !wcsicmp(name, base)) return (HMODULE)&modules[0];
    }
    SetLastError(ERROR_MOD_NOT_FOUND);
    return NULL;
}

HMODULE WINAPI GetModuleHandleA(const char* name)
{
    WCHAR* wide = name ? file_name_AtoW(name, TRUE) : NULL;
    if (name && !wide) return NULL;
    HMODULE module = GetModuleHandleW(wide);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return module;
}

HMODULE WINAPI LoadLibraryW(const WCHAR* name)
{
#ifdef WANI_NATIVE_PE
    if (wani_native_pe_enabled()) return (HMODULE)native_module(1, 0, name);
#endif
    if (!name || !*name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    const HMODULE module = GetModuleHandleW(name);
    if (!module) return NULL;
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    GuestModule* record = module_record(module);
    if (record->references == UINT32_MAX) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    ++record->references;
    return module;
}

HMODULE WINAPI LoadLibraryA(const char* name)
{
    if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    WCHAR* wide = file_name_AtoW(name, TRUE);
    if (!wide) return NULL;
    HMODULE module = LoadLibraryW(wide);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return module;
}

BOOL WINAPI FreeLibrary(HMODULE module)
{
#ifdef WANI_NATIVE_PE
    if (wani_native_pe_enabled()) return native_module(3, (uintptr_t)module, NULL) != 0;
#endif
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    GuestModule* record = module_record(module);
    if (!record) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    /* SDK modules have a permanent static reference. */
    if (record->references > 1) --record->references;
    return TRUE;
}

extern uintptr_t wani_sdk_address(const char* library, const char* name);

FARPROC WINAPI GetProcAddress(HMODULE module, const char* name)
{
#ifdef WANI_NATIVE_PE
    if (wani_native_pe_enabled()) return (FARPROC)native_module(2, (uintptr_t)module, name);
#endif
    const GuestModule* record = module_record(module);
    if (!record) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if ((uintptr_t)name <= UINT16_MAX) { SetLastError(ERROR_PROC_NOT_FOUND); return NULL; }
    const char* library = record->library;
    if (library) {
        const uintptr_t address = wani_sdk_address(library, name);
        if (address) return (FARPROC)address;
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return NULL;
}

DWORD wani_message_module(HMODULE module)
{
    const GuestModule* record = module_record(module);
    if (!record) return UINT32_MAX;
    if (record->kind == nt_module) return 1;
    if (record->kind == win32_module) return 2;
    return UINT32_MAX;
}

HMODULE WINAPI LoadLibraryExW(const WCHAR* name, HANDLE file, DWORD flags)
{
    if (file || (flags & ~LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    if (flags & LOAD_LIBRARY_SEARCH_SYSTEM32) {
        if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
        const WCHAR* base = name;
        for (const WCHAR* p = name; *p; ++p) if (*p == '\\' || *p == '/') base = p + 1;
        BOOL builtin = FALSE;
        for (unsigned i = 1; i < ARRAYSIZE(modules); ++i)
            if (!wcsicmp(base, modules[i].name)) { builtin = TRUE; break; }
        if (!builtin) { SetLastError(ERROR_MOD_NOT_FOUND); return NULL; }
    }
    return LoadLibraryW(name);
}

HMODULE WINAPI LoadLibraryExA(const char* name, HANDLE file, DWORD flags)
{
    if (!name) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    WCHAR* wide = file_name_AtoW(name, TRUE);
    if (!wide) return NULL;
    HMODULE module = LoadLibraryExW(wide, file, flags);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return module;
}

BOOL WINAPI GetModuleHandleExW(DWORD flags, const WCHAR* name, HMODULE* result)
{
    if (!result || (flags & ~(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT |
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)) ||
        ((flags & GET_MODULE_HANDLE_EX_FLAG_PIN) && (flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *result = NULL;
    HMODULE module;
    if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        LDR_DATA_TABLE_ENTRY* entry;
        if (!name || LdrFindEntryForAddress(name, &entry)) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
        module = entry->DllBase;
    } else module = GetModuleHandleW(name);
    if (!module) return FALSE;
#ifdef WANI_NATIVE_PE
    if (wani_native_pe_enabled()) { *result = module; return TRUE; }
#endif
    if (!(flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
        RtlAcquirePebLock();
        GuestModule* record = module_record(module);
        if (!record || record->references == UINT32_MAX) {
            RtlReleasePebLock(); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        ++record->references;
        RtlReleasePebLock();
    }
    *result = module;
    return TRUE;
}

BOOL WINAPI GetModuleHandleExA(DWORD flags, const char* name, HMODULE* result)
{
    if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) return GetModuleHandleExW(flags, (const WCHAR*)name, result);
    WCHAR* wide = name ? file_name_AtoW(name, TRUE) : NULL;
    if (name && !wide) return FALSE;
    const BOOL success = GetModuleHandleExW(flags, wide, result);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return success;
}
