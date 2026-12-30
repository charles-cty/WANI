/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include "nls-profile.h"

_Static_assert(sizeof(wani_os_version) == sizeof(OSVERSIONINFOEXW), "OS version snapshot layout");

BOOLEAN WINAPI RtlGetProductInfo(DWORD major, DWORD minor, DWORD service_pack_major, DWORD service_pack_minor, DWORD* product)
{
    (void)minor;
    (void)service_pack_major;
    (void)service_pack_minor;
    if (!product) return FALSE;
    if (major < 6) {
        *product = PRODUCT_UNDEFINED;
        return FALSE;
    }
    *product = wani_machine_profile()->os_product;
    return TRUE;
}

BOOL WINAPI GetProductInfo(DWORD major, DWORD minor, DWORD service_pack_major, DWORD service_pack_minor, DWORD* product)
{
    return RtlGetProductInfo(major, minor, service_pack_major, service_pack_minor, product);
}

DWORD WINAPI GetVersion(void)
{
    const wani_os_version* version = &wani_machine_profile()->os;
    return version->major | (version->minor << 8) | (version->build << 16);
}

NTSTATUS WINAPI RtlGetVersion(RTL_OSVERSIONINFOEXW* info)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(OSVERSIONINFOW) &&
        info->dwOSVersionInfoSize != sizeof(*info))) return STATUS_INVALID_PARAMETER;
    OSVERSIONINFOEXW version;
    memcpy(&version, &wani_machine_profile()->os, sizeof(version));
    version.dwOSVersionInfoSize = info->dwOSVersionInfoSize;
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
    const wani_os_version* snapshot = &wani_machine_profile()->os;
    OSVERSIONINFOEXA version = {
        .dwOSVersionInfoSize = size,
        .dwMajorVersion = snapshot->major,
        .dwMinorVersion = snapshot->minor,
        .dwBuildNumber = snapshot->build,
        .dwPlatformId = snapshot->platform,
        .wServicePackMajor = snapshot->service_pack_major,
        .wServicePackMinor = snapshot->service_pack_minor,
        .wSuiteMask = snapshot->suite_mask,
        .wProductType = snapshot->product_type
    };
    if (!WideCharToMultiByte(CP_ACP, 0, (const WCHAR*)snapshot->service_pack, -1,
        version.szCSDVersion, sizeof(version.szCSDVersion), NULL, NULL)) return FALSE;
    memcpy(info, &version, size);
    return TRUE;
}
