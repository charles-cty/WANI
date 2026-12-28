/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>

static int check_data(HMODULE crt)
{
    int* mode = (int*)GetProcAddress(crt, "_fmode");
    int* commit = (int*)GetProcAddress(crt, "_commode");
    int (__cdecl* get_mode)(int*) = (void*)GetProcAddress(crt, "_get_fmode");
    if (!mode || !commit || !get_mode) return 1;
    int value;
    if (get_mode(&value) || value != *mode) return 2;
    const int previous = *mode;
    *mode = 0x8000;
    if (get_mode(&value) || value != 0x8000) return 3;
    *mode = previous;
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(mode, &info, sizeof(info)) || !(info.Protect & PAGE_READWRITE)) return 4;
    return 0;
}

int pe_start(void)
{
    HMODULE crt = LoadLibraryW(L"msvcrt.dll");
    HMODULE runtime = LoadLibraryW(L"vcruntime140.dll");
    HMODULE base = GetModuleHandleW(L"kernelbase.dll");
    if (!crt || !runtime || !base) return 10;
    int result = check_data(crt);
    if (result) return 10 + result;
    if (!GetProcAddress(runtime, "__intrinsic_setjmp") || !GetProcAddress(runtime, "__std_terminate")) return 20;
    void (WINAPI* restore)(DWORD) = (void*)GetProcAddress(base, "RestoreLastError");
    void* (WINAPI* encode)(void*) = (void*)GetProcAddress(base, "EncodeSystemPointer");
    void* (WINAPI* decode)(void*) = (void*)GetProcAddress(base, "DecodeSystemPointer");
    if (!restore || !encode || !decode) return 21;
    restore(0x1234);
    if (GetLastError() != 0x1234 || decode(encode(&result)) != &result) return 22;
    LONG (WINAPI* unavailable)(void*) = (void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtLoadDriver");
    if (!unavailable || unavailable(NULL) != (LONG)0xc0000002) return 23;
    return 0;
}
