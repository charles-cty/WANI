/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "version.h"

DWORD WINAPI GetVersion(void)
{
    return wani_guest_version;
}

NTSTATUS WINAPI RtlGetVersion(RTL_OSVERSIONINFOEXW* info)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(OSVERSIONINFOW) &&
        info->dwOSVersionInfoSize != sizeof(*info))) return STATUS_INVALID_PARAMETER;
    const OSVERSIONINFOEXW version = {
        .dwOSVersionInfoSize = info->dwOSVersionInfoSize,
        .dwMajorVersion = wani_guest_major_version,
        .dwMinorVersion = wani_guest_minor_version,
        .dwBuildNumber = wani_guest_build_number,
        .dwPlatformId = VER_PLATFORM_WIN32_NT,
        .wProductType = VER_NT_WORKSTATION
    };
    memcpy(info, &version, version.dwOSVersionInfoSize);
    return STATUS_SUCCESS;
}

BOOL WINAPI GetVersionExW(OSVERSIONINFOW* info)
{
    if (RtlGetVersion((RTL_OSVERSIONINFOEXW*)info)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI GetVersionExA(OSVERSIONINFOA* info)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(*info) &&
        info->dwOSVersionInfoSize != sizeof(OSVERSIONINFOEXA))) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    const DWORD size = info->dwOSVersionInfoSize;
    const OSVERSIONINFOEXA version = {
        .dwOSVersionInfoSize = size,
        .dwMajorVersion = wani_guest_major_version,
        .dwMinorVersion = wani_guest_minor_version,
        .dwBuildNumber = wani_guest_build_number,
        .dwPlatformId = VER_PLATFORM_WIN32_NT,
        .wProductType = VER_NT_WORKSTATION
    };
    memcpy(info, &version, size);
    return TRUE;
}
