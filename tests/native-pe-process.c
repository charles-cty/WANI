/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
int pe_start(void)
{
    const WCHAR* command = GetCommandLineW();
    for (const WCHAR* p = command; *p; ++p)
        if (p[0] == ' ' && p[1] == 'c' && p[2] == 'h') return 7;
    STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    WCHAR arguments[] = L"C:\\native-pe-process.exe child";
    if (!CreateProcessW(L"C:\\native-pe-process.exe", arguments, NULL, NULL, FALSE,
        CREATE_SUSPENDED, NULL, L"C:\\", &startup, &child)) return 1000 + GetLastError();
    DWORD code;
    if (!GetExitCodeProcess(child.hProcess, &code) || code != STILL_ACTIVE ||
        WaitForSingleObject(child.hProcess, 0) != WAIT_TIMEOUT) return 2;
    if (ResumeThread(child.hThread) != 1 || WaitForSingleObject(child.hProcess, 5000)) return 3;
    if (!GetExitCodeProcess(child.hProcess, &code) || code != 7) return 4;
    return CloseHandle(child.hThread) && CloseHandle(child.hProcess) ? 0 : 5;
}
