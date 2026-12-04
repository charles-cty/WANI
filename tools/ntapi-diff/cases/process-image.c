/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>

int main(void)
{
    ULONG required = 0;
    NTSTATUS status = NtQueryInformationProcess(GetCurrentProcess(), ProcessImageFileName,
        NULL, 0, &required);
    /* The actual file name and buffer size depend on the launcher. */
    if ((ULONG)status != 0xc0000004u) return 10;
    if (required <= sizeof(UNICODE_STRING)) return 11;
    return 0;
}
