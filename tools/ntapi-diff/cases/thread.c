/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>

static DWORD WINAPI run_thread(void* argument)
{
    return (ULONG)NtClose((HANDLE)argument);
}

int main(void)
{
    HANDLE thread = CreateThread(NULL, 0, run_thread, (HANDLE)(LONG_PTR)-12345, 0, NULL);
    if (!thread) return 1;
    if (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0) return 2;
    DWORD code = 0;
    if (!GetExitCodeThread(thread, &code) || code != 0xc0000008u) return 3;
    return CloseHandle(thread) ? 0 : 4;
}
