/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <intrin.h>
static LONG filter(EXCEPTION_POINTERS* exception)
{
    if ((DWORD)__readgsqword(0x48) != GetCurrentThreadId()) ExitProcess(81);
    SetLastError(17);
    return exception->ExceptionRecord->ExceptionCode == 0xe0420042 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
int pe_start(void)
{
    volatile LONG handled = 0;
    __try {
        __try { RaiseException(0xe0420042, 0, 0, NULL); }
        __finally { ++handled; }
    } __except(filter(GetExceptionInformation())) {
        ++handled;
        if ((DWORD)__readgsqword(0x48) != GetCurrentThreadId()) return 82;
    }
    __try { *(volatile LONG*)0 = 1; }
    __except(GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        ++handled;
        if ((DWORD)__readgsqword(0x48) != GetCurrentThreadId()) return 84;
    }
    return handled == 3 ? 0 : 83;
}
