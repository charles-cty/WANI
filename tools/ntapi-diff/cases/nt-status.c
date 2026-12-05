/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>


int main(void)
{
    if ((ULONG)NtClose((HANDLE)(LONG_PTR)-12345) != 0xc0000008u) return 1;
    PROCESS_BASIC_INFORMATION basic;
    ULONG used = 0;
    if (NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation, &basic,
                                 sizeof(basic), &used) != 0) return 2;
    if (used != sizeof(basic) || basic.UniqueProcessId != GetCurrentProcessId()) return 3;
    return 0;
}
