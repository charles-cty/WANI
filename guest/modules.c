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

typedef struct ModuleExport { const char* name; FARPROC function; } ModuleExport;
#define EXPORT(name) {#name, (FARPROC)name}
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) EXPORT(name),
static const ModuleExport win32_exports[] = {
#include "../sdk/pe/exports.inc"
    EXPORT(GetModuleFileNameA), EXPORT(GetModuleFileNameW), EXPORT(CreateFileMappingA),
    EXPORT(CreateFileMappingW), EXPORT(FormatMessageA), EXPORT(FormatMessageW),
    EXPORT(OutputDebugStringA), EXPORT(OutputDebugStringW), EXPORT(DebugBreak),
    EXPORT(SetConsoleCtrlHandler), EXPORT(SetConsoleTextAttribute), EXPORT(LocalFree),
    EXPORT(GetConsoleMode), EXPORT(CreateThread), EXPORT(WaitForSingleObject),
};
#undef WANI_PE_EXPORT
static const ModuleExport nt_exports[] = {
    EXPORT(RtlDetermineDosPathNameType_U), EXPORT(RtlDoesFileExists_U), EXPORT(RtlDosSearchPath_U),
    EXPORT(RtlGetExePath), EXPORT(RtlGetSearchPath), EXPORT(RtlReleasePath), EXPORT(RtlIsNameLegalDOS8Dot3),
    EXPORT(RtlTimeToSecondsSince1970), EXPORT(RtlAllocateHeap), EXPORT(RtlFreeHeap),
    EXPORT(RtlLockHeap), EXPORT(RtlUnlockHeap), EXPORT(RtlCompactHeap),
    EXPORT(NtCreateMutant), EXPORT(NtReleaseMutant), EXPORT(NtOpenMutant), EXPORT(NtQueryMutant), EXPORT(NtResumeThread),
    EXPORT(NtCreateNamedPipeFile),
    EXPORT(NtCreateUserProcess),
    EXPORT(RtlFindActivationContextSectionString), EXPORT(RtlQueryInformationActivationContext),
    EXPORT(RtlReleaseActivationContext), EXPORT(DbgUiConnectToDbg), EXPORT(DbgUiGetThreadDebugObject),
    EXPORT(RtlCreateActivationContext), EXPORT(RtlAddRefActivationContext),
    EXPORT(RtlActivateActivationContext), EXPORT(RtlDeactivateActivationContext), EXPORT(RtlGetActiveActivationContext),
    EXPORT(NtCreateDebugObject), EXPORT(NtDebugActiveProcess), EXPORT(NtDebugContinue),
    EXPORT(NtWaitForDebugEvent), EXPORT(NtRemoveProcessDebug), EXPORT(NtSetInformationDebugObject),
    EXPORT(DbgUiSetThreadDebugObject), EXPORT(DbgUiWaitStateChange), EXPORT(DbgUiContinue),
    EXPORT(RtlCreateProcessParametersEx), EXPORT(RtlDestroyProcessParameters), EXPORT(RtlNormalizeProcessParams),
    EXPORT(NtQueryDirectoryFile), EXPORT(NtQueryDirectoryFileEx), EXPORT(NtQueryInformationFile),
    EXPORT(NtQueryAttributesFile), EXPORT(NtQueryFullAttributesFile), EXPORT(NtQueryInformationProcess),
    EXPORT(NtQueryInformationThread), EXPORT(NtQuerySystemTime), EXPORT(NtQueryPerformanceCounter),
    EXPORT(NtOpenFile), EXPORT(NtReadFile), EXPORT(NtWriteFile), EXPORT(NtClose),
};
static const ModuleExport crt_exports[] = {
    EXPORT(malloc), EXPORT(calloc), EXPORT(realloc), EXPORT(free), EXPORT(memcpy), EXPORT(memmove),
    EXPORT(memset), EXPORT(memcmp), EXPORT(strlen), EXPORT(strcmp), EXPORT(printf), EXPORT(signal), EXPORT(raise),
};
extern BOOL WINAPI ProcessPrng(unsigned char*, SIZE_T);
static const ModuleExport random_exports[] = {EXPORT(ProcessPrng)};
#undef EXPORT

FARPROC WINAPI GetProcAddress(HMODULE module, const char* name)
{
    const GuestModule* record = module_record(module);
    if (!record) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    if ((uintptr_t)name <= UINT16_MAX) { SetLastError(ERROR_PROC_NOT_FOUND); return NULL; }
    const ModuleExport* exports = NULL;
    SIZE_T count = 0;
    switch (record->kind) {
    case win32_module: exports = win32_exports; count = ARRAYSIZE(win32_exports); break;
    case nt_module: exports = nt_exports; count = ARRAYSIZE(nt_exports); break;
    case crt_module: exports = crt_exports; count = ARRAYSIZE(crt_exports); break;
    case random_module: exports = random_exports; count = ARRAYSIZE(random_exports); break;
    case application_module: break;
    }
    for (SIZE_T i = 0; i < count; ++i) if (!strcmp(name, exports[i].name)) return exports[i].function;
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
