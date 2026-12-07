/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "version.h"

DWORD WINAPI GetVersion(void)
{
    return wani_guest_version;
}

BOOL WINAPI GetVersionExW(OSVERSIONINFOW* info)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(*info) &&
        info->dwOSVersionInfoSize != sizeof(OSVERSIONINFOEXW))) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    const DWORD size = info->dwOSVersionInfoSize;
    const OSVERSIONINFOEXW version = {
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
