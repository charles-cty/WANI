/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include "win32-check.h"

static volatile LONG resumed;
static HANDLE debug_object;
static DWORD WINAPI target(void* parameter)
{
    (void)parameter;
    DebugBreak();
    InterlockedIncrement(&resumed);
    const ULONG_PTR information[] = {0x1234, 0x89abcdef};
    RaiseException(0xe0432101, 0, 2, information);
    InterlockedIncrement(&resumed);
    return 37;
}
static DWORD WINAPI pending_wait(void* parameter)
{
    (void)parameter;
    DBGUI_WAIT_STATE_CHANGE state;
    const NTSTATUS status = NtWaitForDebugEvent(debug_object, FALSE, NULL, &state);
    return status != (NTSTATUS)0xc0000354 && status != (NTSTATUS)0xc0000008;
}

int main(void)
{
    CHECK(!IsDebuggerPresent());
    CHECK(!DbgUiConnectToDbg());
    debug_object = DbgUiGetThreadDebugObject();
    CHECK(debug_object && !DbgUiConnectToDbg() && DbgUiGetThreadDebugObject() == debug_object);
    ULONG kill = 0;
    CHECK(!NtSetInformationDebugObject(debug_object, DebugObjectKillProcessOnExitInformation, &kill, sizeof(kill), NULL));
    CHECK(!NtDebugActiveProcess(GetCurrentProcess(), debug_object));
    CHECK(IsDebuggerPresent());
    LARGE_INTEGER poll = {.QuadPart = 0};
    DBGUI_WAIT_STATE_CHANGE state;
    CHECK(NtWaitForDebugEvent(debug_object, FALSE, &poll, &state) == 0x102);
    DWORD id, code;
    HANDLE thread = CreateThread(NULL, 0, target, NULL, 0, &id);
    CHECK(thread);
    LARGE_INTEGER timeout = {.QuadPart = -30000000};
    CHECK(!DbgUiWaitStateChange(&state, &timeout));
    CHECK(state.NewState == DbgBreakpointStateChange &&
        state.StateInfo.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT &&
        state.StateInfo.Exception.FirstChance == 1 &&
        state.AppClientId.UniqueThread == (HANDLE)(uintptr_t)id &&
        state.AppClientId.UniqueProcess == (HANDLE)(uintptr_t)GetCurrentProcessId());
    CHECK(!resumed && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT);
    CLIENT_ID wrong = state.AppClientId;
    wrong.UniqueThread = (HANDLE)(uintptr_t)0x7fffffff;
    CHECK(NtDebugContinue(debug_object, &wrong, DBG_CONTINUE) == (NTSTATUS)0xc000000d);
    CHECK(!DbgUiContinue(&state.AppClientId, DBG_CONTINUE));
    CHECK(!DbgUiWaitStateChange(&state, &timeout));
    CHECK(resumed == 1 && state.NewState == DbgExceptionStateChange &&
        state.StateInfo.Exception.ExceptionRecord.ExceptionCode == 0xe0432101 &&
        state.StateInfo.Exception.ExceptionRecord.NumberParameters == 2 &&
        state.StateInfo.Exception.ExceptionRecord.ExceptionInformation[0] == 0x1234 &&
        state.StateInfo.Exception.ExceptionRecord.ExceptionInformation[1] == 0x89abcdef);
    CHECK(!DbgUiContinue(&state.AppClientId, DBG_CONTINUE));
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && resumed == 2);
    CHECK(GetExitCodeThread(thread, &code) && code == 37 && CloseHandle(thread));
    CHECK(!NtRemoveProcessDebug(GetCurrentProcess(), debug_object));
    CHECK(!IsDebuggerPresent());
    CHECK(!NtDebugActiveProcess(GetCurrentProcess(), debug_object) && IsDebuggerPresent());
    thread = CreateThread(NULL, 0, pending_wait, NULL, 0, NULL);
    CHECK(thread && CloseHandle(debug_object));
    CHECK(!IsDebuggerPresent());
    DbgUiSetThreadDebugObject(NULL);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    return 0;
}
