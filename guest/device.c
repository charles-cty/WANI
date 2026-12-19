/* SPDX-License-Identifier: Apache-2.0 */
#include "device.h"
#include "winioctl.h"

static BOOL equal(const UNICODE_STRING* name, const WCHAR* text)
{
    const size_t n = wcslen(text);
    return name->Length == n * 2 && !wcsnicmp(name->Buffer, text, n);
}

ULONG wani_device_name(const UNICODE_STRING* name)
{
    if (!name || !name->Buffer || (name->Length & 1)) return 0;
    if (equal(name, L"\\Device\\Null")) return DevNull;
    if (equal(name, L"\\Device\\NamedPipe") || equal(name, L"\\Device\\NamedPipe\\")) return DevPipe;
    if (equal(name, L"\\Device\\MountPointManager")) return DevMount;
    if (equal(name, L"\\Device\\KsecDD")) return DevKsec;
    if (equal(name, L"\\Device\\ConDrv") || equal(name, L"\\Device\\ConDrv\\Connect")) return DevConsole;
    if (equal(name, L"\\Device\\ConDrv\\Input")) return DevInput;
    if (equal(name, L"\\Device\\ConDrv\\Output")) return DevOutput;
    if (name->Length < 8 || wcsnicmp(name->Buffer, L"\\??\\", 4)) return 0;
    UNICODE_STRING tail = {name->Length - 8, name->Length - 8, name->Buffer + 4};
    if (equal(&tail, L"NUL")) return DevNull;
    if (equal(&tail, L"CONIN$")) return DevInput;
    if (equal(&tail, L"CONOUT$")) return DevOutput;
    if (equal(&tail, L"ConDrv")) return DevConsole;
    if (equal(&tail, L"KsecDD")) return DevKsec;
    if (equal(&tail, L"MountPointManager")) return DevMount;
    if (equal(&tail, L"pipe") || equal(&tail, L"pipe\\")) return DevPipe;
    return 0;
}
