/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "version.h"
#include "nls-profile.h"

static uint32_t guest_os_major(void)
{
    const uint32_t value = wani_machine_profile()->os_major;
    return value ? value : wani_guest_major_version;
}

static uint32_t guest_os_minor(void)
{
    return wani_machine_profile()->os_minor;
}

static uint32_t guest_os_build(void)
{
    const uint32_t value = wani_machine_profile()->os_build;
    return value ? value : wani_guest_build_number;
}

DWORD WINAPI GetVersion(void)
{
    return guest_os_major() | (guest_os_minor() << 8) | (guest_os_build() << 16);
}

NTSTATUS WINAPI RtlGetVersion(RTL_OSVERSIONINFOEXW* info)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(OSVERSIONINFOW) &&
        info->dwOSVersionInfoSize != sizeof(*info))) return STATUS_INVALID_PARAMETER;
    const OSVERSIONINFOEXW version = {
        .dwOSVersionInfoSize = info->dwOSVersionInfoSize,
        .dwMajorVersion = guest_os_major(),
        .dwMinorVersion = guest_os_minor(),
        .dwBuildNumber = guest_os_build(),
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
        .dwMajorVersion = guest_os_major(),
        .dwMinorVersion = guest_os_minor(),
        .dwBuildNumber = guest_os_build(),
        .dwPlatformId = VER_PLATFORM_WIN32_NT,
        .wProductType = VER_NT_WORKSTATION
    };
    memcpy(info, &version, size);
    return TRUE;
}
