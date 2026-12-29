/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT HRESULT WINAPI SLIsGenuineLocal(const void* app_id, DWORD* state, void* options)
{
    (void)app_id; (void)options;
    if (!state) return E_INVALIDARG;
    *state = 0; /* SL_GEN_STATE_IS_GENUINE */
    return S_OK;
}
