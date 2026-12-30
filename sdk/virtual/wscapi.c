/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT HRESULT WINAPI WscGetSecurityProviderHealth(DWORD providers, DWORD* health)
{
    if (!health) return E_INVALIDARG;
    uint32_t required = 0;
    return vdll_system_info(WANI_SYSINFO_SECURITY_HEALTH, providers, health, sizeof(*health), &required);
}
