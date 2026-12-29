/* SPDX-License-Identifier: Apache-2.0 */
#define _NO_CRT_STDIO_INLINE
#include "wine-host.h"
#include "nls-profile.h"
#include "crt-hooks.h"
#include <stdlib.h>
#include <process.h>
#include <stdio.h>
#include <wchar.h>
#include "consoleapi.h"
#include "winnls.h"

extern BOOL WINAPI wani_crt_dll_main(HINSTANCE, DWORD, void*);
extern int CDECL MSVCRT_atexit(void (CDECL*)(void));

int CDECL atexit(void (CDECL* callback)(void)) { return MSVCRT_atexit(callback); }

HANDLE wani_crt_console_handle(DWORD kind)
{
    const HANDLE source = GetStdHandle(kind);
    DWORD mode;
    if (!source || !GetConsoleMode(source, &mode)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE handle;
    if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &handle, 0, FALSE,
        DUPLICATE_SAME_ACCESS)) return INVALID_HANDLE_VALUE;
    return handle;
}

void wani_crt_exit(int code)
{
    _cexit();
    _flushall();
    ExitProcess(code);
    __builtin_unreachable();
}

void wani_crt_report_error(const WCHAR* lead, const WCHAR* message)
{
    fwprintf(stderr, L"%ls: %ls\n", lead, message);
}

void WINAPI RaiseException(DWORD code, DWORD flags, DWORD count, const ULONG_PTR* arguments)
{
#ifdef WANI_NATIVE_PE
    extern void wani_native_raise_exception(DWORD, DWORD, DWORD, const ULONG_PTR*);
    wani_native_raise_exception(code, flags, count, arguments);
#else
    if (count > EXCEPTION_MAXIMUM_PARAMETERS || (count && !arguments)) __builtin_trap();
    if (wani_debug_exception(code, flags, count, arguments) && !(flags & EXCEPTION_NONCONTINUABLE)) return;
    /* Native SEH frames cannot unwind a Wasm stack. Terminate with an engine trap. */
    __builtin_trap();
#endif
}

int CDECL swprintf(WCHAR* output, size_t capacity, const WCHAR* format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    const int result = __stdio_common_vswprintf(0, output, capacity, format, NULL, arguments);
    va_end(arguments);
    return result;
}

void WINAPI RtlRaiseStatus(NTSTATUS status)
{
#ifdef WANI_NATIVE_PE
    extern DECLSPEC_NORETURN void wani_native_raise_status(NTSTATUS);
    wani_native_raise_status(status);
#else
    (void)status;
    __builtin_trap();
#endif
}

BOOLEAN WINAPI RtlIsProcessorFeaturePresent(UINT feature)
{
    if (feature >= 64) return FALSE;
    const wani_machine* machine = wani_machine_profile();
    const uint32_t word = feature < 32 ? machine->processor_features_low : machine->processor_features_high;
    return (word >> (feature & 31u)) & 1u;
}

BOOL WINAPI VerifyConsoleIoHandle(HANDLE handle)
{
    DWORD mode;
    return GetConsoleMode(handle, &mode);
}

DWORD WINAPI GetModuleFileNameW(HMODULE module, WCHAR* output, DWORD capacity)
{
#ifdef WANI_NATIVE_PE
    extern int wani_native_pe_enabled(void);
    extern uint32_t wani_native_module(unsigned, uintptr_t, const void*, uintptr_t*);
    if (wani_native_pe_enabled()) {
        struct { WCHAR* output; DWORD capacity; } request = {output, capacity};
        uintptr_t result = 0;
        const DWORD error = wani_native_module(4, (uintptr_t)module, &request, &result);
        if (error) SetLastError(error);
        return (DWORD)result;
    }
#endif
    if (module && module != GetModuleHandleW(NULL)) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    if (!capacity || !output) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    const char* name = wani_guest_arguments()[0];
    const int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, NULL, 0);
    WCHAR* wide = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)units * 2);
    if (!wide) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, wide, units)) {
        RtlFreeHeap(GetProcessHeap(), 0, wide); return 0;
    }
    for (int i = 0; i < units; ++i) if (wide[i] == '/') wide[i] = '\\';
    const DWORD copied = min((DWORD)units, capacity);
    memcpy(output, wide, copied * 2);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    if ((DWORD)units > capacity) {
        output[capacity - 1] = 0;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return capacity;
    }
    return units - 1;
}

DWORD WINAPI GetModuleFileNameA(HMODULE module, char* output, DWORD capacity)
{
#ifdef WANI_NATIVE_PE
    extern int wani_native_pe_enabled(void);
    const BOOL native_pe = wani_native_pe_enabled();
#else
    const BOOL native_pe = FALSE;
#endif
    if (module && !native_pe) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    if (!capacity || !output) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    const DWORD wide_capacity = native_pe ? 32768 : strlen(wani_guest_arguments()[0]) + 1;
    WCHAR* wide = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)wide_capacity * 2);
    if (!wide) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    const DWORD units = GetModuleFileNameW(module, wide, wide_capacity);
    if (!units) { RtlFreeHeap(GetProcessHeap(), 0, wide); return 0; }
    const int bytes = WideCharToMultiByte(CP_ACP, 0, wide, units + 1, NULL, 0, NULL, NULL);
    if (!bytes) { RtlFreeHeap(GetProcessHeap(), 0, wide); return 0; }
    char* encoded = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
    if (!encoded) {
        RtlFreeHeap(GetProcessHeap(), 0, wide);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    DWORD result = 0;
    if (WideCharToMultiByte(CP_ACP, 0, wide, units + 1, encoded, bytes, NULL, NULL)) {
        memcpy(output, encoded, min((DWORD)bytes, capacity));
        if ((DWORD)bytes > capacity) {
            output[capacity - 1] = 0;
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            result = capacity;
        } else result = bytes - 1;
    }
    RtlFreeHeap(GetProcessHeap(), 0, encoded);
    RtlFreeHeap(GetProcessHeap(), 0, wide);
    return result;
}

void wani_crt_initialize(void)
{
    if (!wani_crt_dll_main(NULL, DLL_PROCESS_ATTACH, NULL)) __builtin_trap();
}

void wani_crt_thread_detach(void)
{
    wani_crt_dll_main(NULL, DLL_THREAD_DETACH, NULL);
}

void wani_crt_finish(void)
{
    _cexit();
    wani_crt_dll_main(NULL, DLL_PROCESS_DETACH, (void*)1);
}
