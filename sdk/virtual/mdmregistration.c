/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT HRESULT WINAPI IsDeviceRegisteredWithManagement(BOOL* registered, DWORD count, LPWSTR upn)
{
    (void)count;
    if (!registered) return E_INVALIDARG;
    *registered = FALSE;
    if (upn && count) upn[0] = 0;
    return S_OK;
}
