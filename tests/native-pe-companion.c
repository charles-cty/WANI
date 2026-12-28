/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
static int attached;
static int* volatile state = &attached;
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, void* reserved)
{
    (void)instance; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) attached = 67;
    return TRUE;
}
__declspec(dllexport) int companion(void) { return *state; }
