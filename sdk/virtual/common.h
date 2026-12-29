/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_VIRTUAL_DLL_COMMON_H
#define WANI_VIRTUAL_DLL_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include "common/machine.h"
#include "common/native_bridge.h"

#define WINAPI __stdcall
#define CDECL __cdecl
#define DLL_EXPORT __declspec(dllexport)

typedef int BOOL;
typedef uint8_t BYTE, UCHAR;
typedef uint16_t WORD, USHORT, WCHAR;
typedef uint32_t DWORD, ULONG, UINT, HRESULT, NTSTATUS;
typedef int32_t LONG;
typedef uint64_t ULONG64, ULONGLONG;
typedef uintptr_t ULONG_PTR;
typedef void* HANDLE;
typedef void* HMODULE;
typedef void* PVOID;
typedef const WCHAR* LPCWSTR;
typedef WCHAR* LPWSTR;

#define TRUE 1
#define FALSE 0
#define S_OK ((HRESULT)0)
#define E_INVALIDARG ((HRESULT)0x80070057u)
#define ERROR_SUCCESS 0u
#define ERROR_INVALID_PARAMETER 87u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_BUFFER_OVERFLOW 111u
#define ERROR_NOT_SUPPORTED 50u
#define HEAP_ZERO_MEMORY 0x00000008u

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) void* WINAPI GetProcAddress(HMODULE module, const char* name);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) void* WINAPI HeapAlloc(HANDLE heap, DWORD flags, size_t bytes);
__declspec(dllimport) BOOL WINAPI HeapFree(HANDLE heap, DWORD flags, void* mem);
__declspec(dllimport) void WINAPI SetLastError(DWORD error);

static inline void* vdll_bridge(uint32_t id)
{
    void* (CDECL *fn)(uint32_t) = (void*)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), (const char*)(uintptr_t)WANI_NATIVE_BRIDGE_ORDINAL);
    return fn ? fn(id) : NULL;
}

static inline const wani_machine* vdll_machine(void)
{
    const wani_machine* (*fn)(void) = (void*)vdll_bridge(WANI_BRIDGE_MACHINE_PROFILE);
    return fn ? fn() : NULL;
}

static inline uint32_t vdll_system_info(uint32_t kind, uint32_t query, void* buffer, uint32_t capacity, uint32_t* required)
{
    uint32_t (CDECL *fn)(uint32_t, uint32_t, void*, uint32_t, uint32_t*) = (void*)vdll_bridge(WANI_BRIDGE_SYSTEM_INFO);
    return fn ? fn(kind, query, buffer, capacity, required) : 0xc0000002u;
}

static inline void vdll_zero(void* dst, size_t n)
{
    unsigned char* p = (unsigned char*)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

static inline void vdll_copy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static inline size_t vdll_wcslen(const WCHAR* s)
{
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static inline void vdll_wide_to_ascii(const uint16_t* src, char* dst, size_t cap)
{
    if (!cap) return;
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) {
        dst[i] = src[i] < 128 ? (char)src[i] : '_';
        ++i;
    }
    dst[i] = 0;
}

BOOL WINAPI DllMain(HMODULE module, DWORD reason, void* reserved)
{
    (void)module; (void)reason; (void)reserved;
    return TRUE;
}

#endif
