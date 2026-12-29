/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT DWORD WINAPI CM_Get_Device_Interface_List_SizeW(ULONG* length, const void* guid, LPCWSTR dev_id, ULONG flags)
{
    (void)guid; (void)dev_id; (void)flags;
    if (!length) return 3u; /* CR_INVALID_POINTER */
    *length = 1; /* double-NUL empty list (single NUL WCHAR) */
    return 0u; /* CR_SUCCESS */
}

DLL_EXPORT DWORD WINAPI CM_Get_Device_Interface_ListW(const void* guid, LPCWSTR dev_id, WCHAR* buffer, ULONG length, ULONG flags)
{
    (void)guid; (void)dev_id; (void)flags;
    if (!buffer) return 3u; /* CR_INVALID_POINTER */
    if (!length) return 26u; /* CR_BUFFER_SMALL */
    buffer[0] = 0;
    return 0u; /* CR_SUCCESS */
}
