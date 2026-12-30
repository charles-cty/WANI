/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

__declspec(dllimport) NTSTATUS WINAPI NtPowerInformation(ULONG level, PVOID input, ULONG input_len, PVOID output, ULONG output_len);

DLL_EXPORT BOOL WINAPI GetPwrCapabilities(void* cap)
{
    if (!cap) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* SYSTEM_POWER_CAPABILITIES is 76 bytes on Windows x64. */
    const NTSTATUS status = NtPowerInformation(4, NULL, 0, cap, 76);
    if (status) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return TRUE;
}

DLL_EXPORT ULONG WINAPI PowerDeterminePlatformRoleEx(ULONG version)
{
    (void)version;
    const wani_machine* machine = vdll_machine();
    if (version != 1 && version != 2) return 0;
    return machine ? machine->platform_role : 0;
}

DLL_EXPORT ULONG WINAPI PowerDeterminePlatformRole(void)
{
    return PowerDeterminePlatformRoleEx(1);
}
