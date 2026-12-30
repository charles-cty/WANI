/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <stdlib.h>
#include "win32-check.h"

static BOOL expect_rejected;
static volatile LONG trap_thread_ready;
static volatile LONG fuel_threads_ready;
static volatile LONG fuel_start_exit;
static DWORD WINAPI heap_wait_thread(void* context);

enum FuelMode {
    FUEL_RETURN,
    FUEL_EXIT_THREAD,
    FUEL_WAIT_TWICE,
    FUEL_WAIT_AND_CLOSE,
    FUEL_BLOCKED,
    FUEL_COMPUTING,
    FUEL_CHILD_EXIT,
    FUEL_CONCURRENT_EXIT,
    FUEL_SUSPENDED,
    FUEL_MANY_EXITS
};

static DWORD WINAPI fuel_thread(void* context)
{
    const unsigned mode = (unsigned)(uintptr_t)context;
    InterlockedIncrement(&fuel_threads_ready);
    if (mode == 0) return 41;
    if (mode == 1) ExitThread(43);
    if (mode == 2) { Sleep(INFINITE); return 45; }
    if (mode == 3) { volatile unsigned value = 0; for (;;) ++value; }
    while (!fuel_start_exit) SwitchToThread();
    ExitProcess(7);
}

static int fuel_child(unsigned mode)
{
    if (mode == FUEL_SUSPENDED) {
        CHECK(CreateThread(NULL, 0, fuel_thread, (void*)(uintptr_t)3, CREATE_SUSPENDED, NULL));
        return 7;
    }
    if (mode == FUEL_MANY_EXITS) {
        for (unsigned i = 0; i < 4; ++i) CHECK(CreateThread(NULL, 0, fuel_thread, (void*)(uintptr_t)4, 0, NULL));
        while (fuel_threads_ready != 4) SwitchToThread();
        InterlockedExchange(&fuel_start_exit, 1);
        ExitProcess(7);
    }
    const unsigned behavior = mode <= FUEL_WAIT_AND_CLOSE ? mode % 2 :
        mode == FUEL_BLOCKED ? 2 : mode == FUEL_COMPUTING ? 3 : 4;
    HANDLE thread = CreateThread(NULL, 0, fuel_thread, (void*)(uintptr_t)behavior, 0, NULL);
    CHECK(thread);
    while (!fuel_threads_ready) SwitchToThread();
    if (mode <= FUEL_WAIT_AND_CLOSE) {
        DWORD code = STILL_ACTIVE;
        while (code == STILL_ACTIVE) { CHECK(GetExitCodeThread(thread, &code)); SwitchToThread(); }
        CHECK(code == (behavior ? 43 : 41));
        if (mode >= FUEL_WAIT_TWICE) {
            CHECK(WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0);
            CHECK(WaitForSingleObject(thread, 0) == WAIT_OBJECT_0);
        }
        if (mode == FUEL_WAIT_AND_CLOSE) CHECK(CloseHandle(thread));
    }
    if (mode == FUEL_CHILD_EXIT || mode == FUEL_CONCURRENT_EXIT) {
        InterlockedExchange(&fuel_start_exit, 1);
        if (mode == FUEL_CHILD_EXIT) Sleep(INFINITE);
    }
    if (mode == FUEL_EXIT_THREAD || mode == FUEL_COMPUTING || mode == FUEL_CONCURRENT_EXIT) ExitProcess(7);
    return 7;
}

static int fuel_repeat(const WCHAR* image)
{
    static const unsigned modes[] = {
        FUEL_RETURN, FUEL_EXIT_THREAD, FUEL_WAIT_TWICE, FUEL_WAIT_AND_CLOSE, FUEL_SUSPENDED
    };
    for (unsigned iteration = 0; iteration < 2 * ARRAYSIZE(modes); ++iteration) {
        WCHAR command[1024];
        CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" fuel-child %u", image, modes[iteration % ARRAYSIZE(modes)]) > 0);
        STARTUPINFOW startup = {.cb = sizeof(startup)};
        PROCESS_INFORMATION child;
        CHECK(CreateProcessW(image, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
        DWORD code;
        CHECK(WaitForSingleObject(child.hProcess, 15000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(child.hProcess, &code) && code == 7);
        CHECK(CloseHandle(child.hProcess) && CloseHandle(child.hThread));
    }
    return 0;
}

static int event_checks(void)
{
    HANDLE manual = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE automatic = CreateEventW(NULL, FALSE, TRUE, NULL);
    CHECK(manual && automatic);
    HANDLE both[] = {manual, automatic};
    CHECK(WaitForMultipleObjects(2, both, TRUE, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(automatic, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(automatic, 0) == WAIT_TIMEOUT);
    CHECK(SetEvent(manual) && SetEvent(automatic));
    CHECK(WaitForMultipleObjects(2, both, TRUE, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(manual, 0) == WAIT_OBJECT_0 && WaitForSingleObject(automatic, 0) == WAIT_TIMEOUT);
    CHECK(ResetEvent(manual) && WaitForSingleObject(manual, 3) == WAIT_TIMEOUT);
    HANDLE reduced;
    CHECK(DuplicateHandle(GetCurrentProcess(), manual, GetCurrentProcess(), &reduced, SYNCHRONIZE, FALSE, 0));
    CHECK(!SetEvent(reduced) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(reduced) && CloseHandle(manual) && CloseHandle(automatic));
    HANDLE named = CreateEventW(NULL, TRUE, FALSE, L"wani-event-check");
    CHECK(named && GetLastError() != ERROR_ALREADY_EXISTS);
    HANDLE existing = CreateEventW(NULL, FALSE, TRUE, L"wani-event-check");
    CHECK(existing && GetLastError() == ERROR_ALREADY_EXISTS && CompareObjectHandles(named, existing));
    HANDLE opened = OpenEventW(SYNCHRONIZE, FALSE, L"wani-event-check");
    CHECK(opened && CompareObjectHandles(named, opened) && WaitForSingleObject(opened, 0) == WAIT_TIMEOUT);
    CHECK(SetEvent(named) && WaitForSingleObject(existing, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(opened, 0) == WAIT_OBJECT_0);
    CHECK(CloseHandle(named) && CloseHandle(existing) && CloseHandle(opened));
    return 0;
}

static const WCHAR port_name[] = L"\\RPC Control\\WaniFamily";

static int port_client(void)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, port_name);
    SECURITY_QUALITY_OF_SERVICE qos = {.Length = sizeof(qos)};
    HANDLE client;
    BYTE data[3] = {1, 2, 3};
    ULONG size = sizeof(data);
    CHECK(!NtConnectPort(&client, &name, &qos, NULL, NULL, NULL, data, &size));
    CHECK(size == 3 && !memcmp(data, "ack", 3));
    struct { ALPC_PORT_MESSAGE header; BYTE data[3]; } packet = {
        .header = {.TotalLength = sizeof(ALPC_PORT_MESSAGE) + 3, .DataLength = 3}, .data = {'a', 'b', 'c'}};
    CHECK(!NtAlpcSendWaitReceivePort(client, 0, &packet.header, NULL, NULL, NULL, NULL, NULL));
    CHECK(CloseHandle(client));
    return 0;
}

static int port_host(HANDLE listener, DWORD child_id)
{
    struct { ALPC_PORT_MESSAGE header; BYTE data[3]; } packet;
    SIZE_T size = sizeof(packet);
    LARGE_INTEGER limit = {.QuadPart = -150000000};
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, NULL, NULL, &packet.header, &size, NULL, &limit));
    CHECK(packet.header.Type == ALPC_MESSAGE_TYPE_CONNECTION_REQUEST && packet.header.DataLength == 3 &&
        packet.header.ClientId.UniqueProcess == ULongToHandle(child_id) && !memcmp(packet.data, "\1\2\3", 3));
    memcpy(packet.data, "ack", 3);
    HANDLE peer;
    CHECK(!NtAlpcAcceptConnectPort(&peer, listener, 0, NULL, NULL, NULL, &packet.header, NULL, TRUE));
    size = sizeof(packet);
    CHECK(!NtAlpcSendWaitReceivePort(peer, 0, NULL, NULL, &packet.header, &size, NULL, &limit));
    CHECK(packet.header.Type == ALPC_MESSAGE_TYPE_DATAGRAM && packet.header.DataLength == 3 &&
        !memcmp(packet.data, "abc", 3));
    CHECK(CloseHandle(peer) && CloseHandle(listener));
    return 0;
}

static int pipe_child(int argc, char** argv)
{
    CHECK(argc == 5);
    CHECK(!port_client());
    HANDLE input = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 10);
    HANDLE output = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 10);
    HANDLE event = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 10);
    CHECK(SetEvent(event));
    unsigned char data[17003];
    DWORD count, used = 0;
    while (used < sizeof(data)) {
        CHECK(ReadFile(input, data + used, sizeof(data) - used, &count, NULL) && count);
        used += count;
    }
    for (unsigned i = 0; i < sizeof(data); ++i) CHECK(data[i] == (unsigned char)(i * 37 + 0x59));
    CHECK(WriteFile(output, "reply", 5, &count, NULL) && count == 5);
    CHECK(CreateThread(NULL, 0, heap_wait_thread, NULL, 0, NULL));
    while (!trap_thread_ready) SwitchToThread();
    CHECK(CloseHandle(input) && CloseHandle(output) && CloseHandle(event));
    return 0;
}

static int pipe_family(const WCHAR* image)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, port_name);
    OBJECT_ATTRIBUTES attr;
    InitializeObjectAttributes(&attr, &name, 0, NULL, NULL);
    HANDLE listener;
    CHECK(!NtAlpcCreatePort(&listener, &attr, NULL));
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, TRUE};
    HANDLE input, input_writer, output_reader, output;
    CHECK(CreatePipe(&input, &input_writer, &security, 97));
    CHECK(CreatePipe(&output_reader, &output, &security, 53));
    CHECK(SetHandleInformation(input_writer, HANDLE_FLAG_INHERIT, 0));
    CHECK(SetHandleInformation(output_reader, HANDLE_FLAG_INHERIT, 0));
    HANDLE event = CreateEventW(&security, TRUE, FALSE, NULL);
    CHECK(event);
    WCHAR command[1024];
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" pipe-child %llu %llu %llu", image,
        (unsigned long long)(uintptr_t)input, (unsigned long long)(uintptr_t)output,
        (unsigned long long)(uintptr_t)event) > 0);
    STARTUPINFOW startup = {.cb = sizeof(startup)};
    PROCESS_INFORMATION child;
    CHECK(CreateProcessW(image, command, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &child));
    HANDLE process = child.hProcess, thread = child.hThread;
    CHECK(!port_host(listener, child.dwProcessId));
    CHECK(CloseHandle(input) && CloseHandle(output));
    CHECK(WaitForSingleObject(event, 15000) == WAIT_OBJECT_0);
    unsigned char data[17003];
    for (unsigned i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i * 37 + 0x59);
    DWORD count;
    CHECK(WriteFile(input_writer, data, sizeof(data), &count, NULL) && count == sizeof(data));
    CHECK(ReadFile(output_reader, data, sizeof(data), &count, NULL) && count == 5 && !memcmp(data, "reply", 5));
    HANDLE finished[] = {event, process};
    CHECK(WaitForMultipleObjects(2, finished, TRUE, 15000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(process, &count) && !count);
    CHECK(CloseHandle(event) && CloseHandle(input_writer) && CloseHandle(output_reader));
    CHECK(CloseHandle(process) && CloseHandle(thread));
    return 0;
}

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
    if (argc == 3 && !strcmp(argv[1], "fuel-child")) return fuel_child((unsigned)strtoul(argv[2], NULL, 10));
    if (argc == 3 && !strcmp(argv[1], "fuel-repeat")) {
        WCHAR image[512];
        CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, image, ARRAYSIZE(image)));
        return fuel_repeat(image);
    }
    if (argc == 2 && !strcmp(argv[1], "return-seven")) return 7;
    if (argc == 2 && !strcmp(argv[1], "repeat")) {
        WCHAR image[512], command[600];
        CHECK(GetModuleFileNameW(NULL, image, ARRAYSIZE(image)) && image[1] == ':');
        for (unsigned iteration = 0; iteration < 96; ++iteration) {
            CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" return-seven", image) > 0);
            STARTUPINFOW startup = {.cb = sizeof(startup)};
            PROCESS_INFORMATION child;
            CHECK(CreateProcessW(NULL, command, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &child));
            CHECK(ResumeThread(child.hThread) == 1);
            DWORD code;
            CHECK(WaitForSingleObject(child.hProcess, 15000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(child.hProcess, &code) && code == 7);
            CHECK(CloseHandle(child.hProcess) && CloseHandle(child.hThread));
        }
        return 0;
    }
    CHECK(!event_checks());
    if (argc > 1 && !strcmp(argv[1], "pipe-child")) return pipe_child(argc, argv);
    if (argc == 3 && !strcmp(argv[1], "pipe-family")) {
        WCHAR image[512];
        CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, image, ARRAYSIZE(image)));
        return pipe_family(image);
    }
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
