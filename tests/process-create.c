/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

static BOOL expect_rejected;
static volatile LONG trap_thread_ready;

static DWORD WINAPI heap_trap_thread(void* context)
{
    (void)context;
    if (!HeapLock(GetProcessHeap())) return 1;
    InterlockedExchange(&trap_thread_ready, 1);
    __builtin_trap();
}

static DWORD WINAPI heap_wait_thread(void* context)
{
    (void)context;
    InterlockedExchange(&trap_thread_ready, 1);
    while (trap_thread_ready == 1) SwitchToThread();
    HeapAlloc(GetProcessHeap(), 0, 128);
    return 0;
}

static int spawn(const WCHAR* image, const WCHAR* command, ULONG flags, HANDLE* process, HANDLE* thread)
{
    UNICODE_STRING name, arguments, directory;
    RtlInitUnicodeString(&name, image);
    RtlInitUnicodeString(&arguments, command);
    RtlInitUnicodeString(&directory, L"C:\\output");
    WCHAR environment[] = L"WANI_CHILD=value\x03a9\0";
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, &directory, &arguments,
        environment, NULL, NULL, NULL, NULL, flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED ? PROCESS_PARAMS_FLAG_NORMALIZED : 0));
    PS_CREATE_INFO creation = {0};
    creation.Size = sizeof(creation);
    CLIENT_ID identity;
    PS_ATTRIBUTE_LIST attributes = {.TotalLength = sizeof(attributes), .Attributes = {
        {.Attribute = PS_ATTRIBUTE_CLIENT_ID, .Size = sizeof(identity), .ValuePtr = &identity}}};
    const NTSTATUS status = NtCreateUserProcess(process, thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, 0, flags, parameters, &creation, &attributes);
    RtlDestroyProcessParameters(parameters);
    if (expect_rejected) {
        CHECK(status == (NTSTATUS)0xc000007bu && creation.State == PsCreateInitialState);
        return 0;
    }
    CHECK(!status && creation.State == PsCreateSuccess && *process && *thread);
    CHECK(identity.UniqueProcess == (HANDLE)(uintptr_t)GetProcessId(*process));
    CHECK(identity.UniqueThread == (HANDLE)(uintptr_t)GetThreadId(*thread));
    CHECK(identity.UniqueProcess != (HANDLE)(uintptr_t)GetCurrentProcessId());
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && (!strcmp(argv[1], "trap-heap") || !strcmp(argv[1], "thread-trap-heap"))) {
        const BOOL worker_traps = !strcmp(argv[1], "thread-trap-heap");
        CHECK(CreateThread(NULL, 0, worker_traps ? heap_trap_thread : heap_wait_thread, NULL, 0, NULL));
        while (!trap_thread_ready) SwitchToThread();
        if (worker_traps) {
            HeapAlloc(GetProcessHeap(), 0, 128);
            for (;;) SwitchToThread();
        }
        CHECK(HeapLock(GetProcessHeap()));
        InterlockedExchange(&trap_thread_ready, 2);
        __builtin_trap();
    }
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "reject")));
    expect_rejected = argc == 3;
    WCHAR image[512], command[1024];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, image, ARRAYSIZE(image)));
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" \"two words\" \x03a9\x4e2d", image) > 0);
    HANDLE process, thread;
    CHECK(!spawn(image, command, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, &process, &thread));
    if (expect_rejected) return 0;
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code) && code == STILL_ACTIVE);
    CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT);
    CHECK(GetFileAttributesW(L"C:\\output\\child-result.bin") == INVALID_FILE_ATTRIBUTES);
    CHECK(ResumeThread(thread) == 1 && ResumeThread(thread) == 0);
    CHECK(WaitForSingleObject(process, 15000) == WAIT_OBJECT_0 && WaitForSingleObject(thread, 0) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(process, &code) && code == 37 && GetExitCodeThread(thread, &code) && code == 37);
    CHECK(GetFileAttributesW(L"C:\\output\\child-result.bin") != INVALID_FILE_ATTRIBUTES);
    CHECK(CloseHandle(process) && CloseHandle(thread));
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" 259", image) > 0);
    for (unsigned iteration = 0; iteration < 9; ++iteration) {
        CHECK(!spawn(image, command, 0, &process, &thread));
        CHECK(WaitForSingleObject(process, 15000) == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code) && code == 259);
        CHECK(CloseHandle(thread) && CloseHandle(process));
    }
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" spin", image) > 0);
    CHECK(!spawn(image, command, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, &process, &thread));
    CHECK(TerminateProcess(process, 73) && WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(process, &code) && code == 73 && CloseHandle(process) && CloseHandle(thread));
    return 0;
}
