/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include "consoleapi.h"
#include "wincon.h"
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>

NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE, HANDLE, PIO_APC_ROUTINE, void*, IO_STATUS_BLOCK*,
    void*, ULONG, FILE_INFORMATION_CLASS, ULONG, UNICODE_STRING*);

typedef struct GuestModule {
    const WCHAR* name;
    ULONG references;
    enum { application_module, win32_module, nt_module, crt_module, random_module } kind;
} GuestModule;

static GuestModule modules[] = {
    {L"", 1, application_module}, {L"kernel32.dll", 1, win32_module},
    {L"kernelbase.dll", 1, win32_module}, {L"ntdll.dll", 1, nt_module},
    {L"ucrtbase.dll", 1, crt_module}, {L"msvcrt.dll", 1, crt_module},
    {L"bcryptprimitives.dll", 1, random_module}
};

static GuestModule* module_record(HMODULE module)
{
    for (unsigned i = 0; i < ARRAYSIZE(modules); ++i)
        if (module == (HMODULE)&modules[i]) return &modules[i];
    return NULL;
}

HMODULE WINAPI GetModuleHandleW(const WCHAR* name)
{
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
    const GuestModule* record = module_record(module);
    if (!record) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if ((uintptr_t)name <= UINT16_MAX) { SetLastError(ERROR_PROC_NOT_FOUND); return NULL; }
    const char* library = record->kind == win32_module ? (record == &modules[2] ? "kernelbase.dll" : "kernel32.dll") :
        record->kind == nt_module ? "ntdll.dll" : record->kind == crt_module ? (record == &modules[5] ? "msvcrt.dll" : "ucrtbase.dll") :
        record->kind == random_module ? "bcryptprimitives.dll" : NULL;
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
