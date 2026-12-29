/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);

DLL_EXPORT DWORD WINAPI NetGetJoinInformation(LPCWSTR server, LPWSTR* name_buffer, DWORD* buffer_type)
{
    HMODULE wkscli = LoadLibraryW(L"wkscli.dll");
    if (!wkscli) return ERROR_NOT_SUPPORTED;
    DWORD (WINAPI *fn)(LPCWSTR, LPWSTR*, DWORD*) = (void*)GetProcAddress(wkscli, "NetGetJoinInformation");
    return fn ? fn(server, name_buffer, buffer_type) : ERROR_NOT_SUPPORTED;
}

DLL_EXPORT DWORD WINAPI NetApiBufferFree(void* buffer)
{
    HMODULE netutils = LoadLibraryW(L"netutils.dll");
    if (!netutils) return ERROR_SUCCESS;
    DWORD (WINAPI *fn)(void*) = (void*)GetProcAddress(netutils, "NetApiBufferFree");
    return fn ? fn(buffer) : ERROR_SUCCESS;
}

DLL_EXPORT HRESULT WINAPI NetGetAadJoinInformation(LPCWSTR tenant, void** join_info)
{
    (void)tenant;
    if (!join_info) return E_INVALIDARG;
    *join_info = NULL;
    return S_OK;
}

DLL_EXPORT void WINAPI NetFreeAadJoinInformation(void* join_info)
{
    (void)join_info;
}
