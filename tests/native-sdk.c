/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>

static DWORD slot;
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
