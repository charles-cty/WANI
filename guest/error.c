/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
DWORD WINAPI GetLastError(void) { return NtCurrentTeb()->LastErrorValue; }
void WINAPI SetLastError(DWORD error) { NtCurrentTeb()->LastErrorValue = error; }
