/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>

static DWORD slot;
#ifdef WANI_TEST_NATIVE
static HANDLE close_gate;
static volatile LONG close_completed;
static DWORD WINAPI closed_thread(void* argument)
{
    if (argument != &close_completed || WaitForSingleObject(close_gate, 5000)) ExitProcess(91);
    InterlockedIncrement(&close_completed);
    return 0;
}
static int closed_thread_checks(void)
{
    close_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!close_gate) return 20;
    for (unsigned i = 0; i < 32; ++i) {
        HANDLE thread = CreateThread(NULL, 0, closed_thread, (void*)&close_completed, 0, NULL);
        if (!thread || !CloseHandle(thread)) return 21;
    }
    HANDLE extra = CreateThread(NULL, 0, closed_thread, (void*)&close_completed, 0, NULL);
    if (extra) return 22;
    if (!SetEvent(close_gate)) return 23;
    while (close_completed != 32) SwitchToThread();
    HANDLE reused = NULL;
    for (unsigned i = 0; i < 5000 && !reused; ++i) {
        reused = CreateThread(NULL, 0, closed_thread, (void*)&close_completed, 0, NULL);
        if (!reused) Sleep(1);
    }
    if (!reused || WaitForSingleObject(reused, 5000) || !CloseHandle(reused) || !CloseHandle(close_gate)) return 24;
    return 0;
}
#endif
static HANDLE ready, primary;
static ULONG_PTR delivered;

static void CALLBACK deliver(ULONG_PTR value) { delivered = value; }

static DWORD WINAPI child(void* context)
{
    DWORD code;
    HANDLE targets[] = {primary, ready};
    if (WaitForMultipleObjects(2, targets, FALSE, 0) != WAIT_TIMEOUT ||
        !GetExitCodeThread(primary, &code) || code != STILL_ACTIVE) return 5;
    if (TlsGetValue(slot) || !TlsSetValue(slot, context)) return 1;
    SetLastError(42);
    if (GetLastError() != 42 || SignalObjectAndWait(ready, primary, 5000, TRUE) != WAIT_IO_COMPLETION) return 2;
    if (delivered != (ULONG_PTR)context || SleepEx(0, TRUE)) return 3;
    return TlsGetValue(slot) == context ? 37 : 4;
}

int main(int argc, char** argv)
{
    if (argc != 2 || argv[1][0] != 'x' || argv[1][1] || argv[2]) return 1;
#ifdef WANI_TEST_NATIVE
    const int lifetime = closed_thread_checks();
    if (lifetime) return lifetime;
#endif
    FILETIME time;
    GetSystemTimeAsFileTime(&time);
    if (!time.dwHighDateTime || !GetCurrentProcessId() || !GetCurrentThreadId()) return 2;
    slot = TlsAlloc();
    ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (slot == TLS_OUT_OF_INDEXES || !ready || !TlsSetValue(slot, &slot)) return 3;
    DWORD id, code;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
        &primary, 0, FALSE, DUPLICATE_SAME_ACCESS)) return 10;
    HANDLE thread = CreateThread(NULL, 0, child, &ready, CREATE_SUSPENDED, &id);
    if (!thread || id == GetCurrentThreadId() || ResumeThread(thread) != 1) return 4;
    if (WaitForSingleObject(ready, 5000) || !QueueUserAPC(deliver, thread, (ULONG_PTR)&ready)) return 5;
    if (WaitForSingleObject(thread, 5000) || !GetExitCodeThread(thread, &code) || code != 37) return 6;
    if (!CloseHandle(primary)) return 11;
    if (TlsGetValue(slot) != &slot || !TlsFree(slot) || !CloseHandle(thread) || !CloseHandle(ready)) return 7;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    OVERLAPPED item = {0}, *received;
    DWORD bytes;
    ULONG_PTR key;
    if (!port || !PostQueuedCompletionStatus(port, 9, (ULONG_PTR)&slot, &item)) return 8;
    if (!GetQueuedCompletionStatus(port, &bytes, &key, &received, 5000) ||
        bytes != 9 || key != (ULONG_PTR)&slot || received != &item || !CloseHandle(port)) return 9;
    return 0;
}
