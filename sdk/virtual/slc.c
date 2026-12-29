/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

static int wcs_eq(const WCHAR* a, const WCHAR* b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        ++a; ++b;
    }
    return *a == *b;
}

DLL_EXPORT HRESULT WINAPI SLGetWindowsInformationDWORD(LPCWSTR name, DWORD* value)
{
    if (!name || !value) return E_INVALIDARG;
    if (wcs_eq(name, L"Security-SPP-ActivationResetCount")) *value = 3;
    else *value = 1;
    return S_OK;
}
