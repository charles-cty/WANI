/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT HRESULT WINAPI WscGetSecurityProviderHealth(DWORD providers, DWORD* health)
{
    (void)providers;
    if (!health) return E_INVALIDARG;
    *health = 0; /* WSC_SECURITY_PROVIDER_HEALTH_GOOD */
    return S_OK;
}
