/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

typedef BOOLEAN (WINAPI* TimeSeconds)(const LARGE_INTEGER*, ULONG*);
typedef ULONG (WINAPI* PathType)(const WCHAR*);
typedef BOOLEAN (WINAPI* LegalName)(const UNICODE_STRING*, STRING*, BOOLEAN*);
typedef BOOLEAN (WINAPI* HeapAction)(HANDLE);

static DWORD message_a(char* output, DWORD capacity, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    const DWORD length = FormatMessageA(FORMAT_MESSAGE_FROM_STRING, format, 0, 0, output, capacity, &args);
    va_end(args);
    return length;
}

static DWORD message_w(WCHAR* output, DWORD capacity, const WCHAR* format, ...)
{
    va_list args;
    va_start(args, format);
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_STRING, format, 0, 0, output, capacity, &args);
    va_end(args);
    return length;
}

static volatile LONG started, allocated;
static DWORD WINAPI allocate_other_thread(void* heap)
{
    InterlockedExchange(&started, 1);
    void* block = HeapAlloc(heap, 0, 37);
    if (!block) return 1;
    InterlockedExchange(&allocated, 1);
    return !HeapFree(heap, 0, block);
}

static HANDLE shared_mutex;
static DWORD WINAPI abandon_mutex(void* context)
{
    (void)context;
    return WaitForSingleObject(shared_mutex, 1000) != WAIT_OBJECT_0;
}

static DWORD WINAPI pipe_client(void* context)
{
    const WCHAR* name = context;
    HANDLE client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (client == INVALID_HANDLE_VALUE) return 1;
    DWORD count;
    if (!WriteFile(client, "abcde", 5, &count, NULL) || count != 5) return 2;
    char bytes[3];
    if (!ReadFile(client, bytes, sizeof(bytes), &count, NULL) || count != 3 || memcmp(bytes, "XYZ", 3)) return 3;
    return !CloseHandle(client);
}

enum { pipe_payload_bytes = 13091 };
static unsigned char pipe_payload_byte(DWORD offset)
{
    return (unsigned char)(offset * 37 + offset / 251);
}

static DWORD WINAPI pipe_large_client(void* context)
{
    HANDLE client = CreateFileW(context, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (client == INVALID_HANDLE_VALUE) return 1;
    unsigned char bytes[pipe_payload_bytes];
    for (DWORD i = 0; i < sizeof(bytes); ++i) bytes[i] = pipe_payload_byte(i);
    DWORD count;
    if (!WriteFile(client, bytes, sizeof(bytes), &count, NULL) || count != sizeof(bytes)) return 2;
    if (!ReadFile(client, bytes, 1, &count, NULL) || count != 1 || bytes[0] != 0x5a) return 3;
    return !CloseHandle(client);
}

static int pipe_buffer_checks(const WCHAR* name)
{
    HANDLE server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 37, 37, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    HANDLE thread = CreateThread(NULL, 0, pipe_large_client, (void*)name, 0, NULL);
    CHECK(thread && (ConnectNamedPipe(server, NULL) || GetLastError() == ERROR_PIPE_CONNECTED));
    unsigned char bytes[211];
    DWORD count, received = 0, code;
    while (received < pipe_payload_bytes) {
        CHECK(ReadFile(server, bytes, sizeof(bytes), &count, NULL) && count && count <= sizeof(bytes));
        CHECK(count <= pipe_payload_bytes - received);
        for (DWORD i = 0; i < count; ++i) CHECK(bytes[i] == pipe_payload_byte(received + i));
        received += count;
    }
    bytes[0] = 0x5a;
    CHECK(WriteFile(server, bytes, 1, &count, NULL) && count == 1);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    CHECK(DisconnectNamedPipe(server));
    HANDLE client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    CHECK(SetNamedPipeHandleState(server, &mode, NULL, NULL));
    CHECK(!ConnectNamedPipe(server, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    CHECK(!ConnectNamedPipe(server, NULL) && GetLastError() == ERROR_PIPE_CONNECTED);
    CHECK(SetNamedPipeHandleState(client, &mode, NULL, NULL));
    unsigned char payload[pipe_payload_bytes];
    for (DWORD i = 0; i < sizeof(payload); ++i) payload[i] = pipe_payload_byte(i);
    CHECK(WriteFile(client, payload, sizeof(payload), &count, NULL) && !count);
    DWORD capacity;
    CHECK(GetNamedPipeInfo(server, NULL, NULL, &capacity, NULL) && capacity && capacity < sizeof(payload));
    CHECK(WriteFile(client, payload, capacity, &count, NULL) && count == capacity);
    const DWORD queued = count;
    CHECK(WriteFile(client, payload, 1, &count, NULL) && !count);
    received = 0;
    while (received < queued) {
        CHECK(ReadFile(server, bytes, sizeof(bytes), &count, NULL) && count && count <= sizeof(bytes));
        CHECK(count <= queued - received);
        for (DWORD i = 0; i < count; ++i) CHECK(bytes[i] == pipe_payload_byte(received + i));
        received += count;
    }
    CHECK(!ReadFile(server, bytes, sizeof(bytes), &count, NULL) && GetLastError() == ERROR_NO_DATA);
    CHECK(CloseHandle(client) && DisconnectNamedPipe(server) && CloseHandle(server));
    return 0;
}

#ifdef __wasm__
static volatile LONG pipe_read_started;
static HANDLE cancel_pipe;
static DWORD WINAPI cancelled_pipe_read(void* context)
{
    (void)context;
    char byte;
    DWORD count;
    InterlockedExchange(&pipe_read_started, 1);
    if (ReadFile(cancel_pipe, &byte, 1, &count, NULL)) return 1;
    const DWORD error = GetLastError();
    return error != ERROR_OPERATION_ABORTED && error != ERROR_INVALID_HANDLE;
}
#endif

int main(void)
{
    const uintptr_t pointer_values[] = {0, 1, UINT32_MAX, (uintptr_t)UINT64_C(0x1234567887654321), UINTPTR_MAX};
    for (unsigned i = 0; i < ARRAYSIZE(pointer_values); ++i) {
        void* value = (void*)pointer_values[i];
        void* encoded = EncodePointer(value);
        CHECK(DecodePointer(encoded) == value && (value || encoded));
    }
    SLIST_HEADER list;
    memset(&list, 0xa5, sizeof(list));
    InitializeSListHead(&list);
    CHECK(!list.Alignment);
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(kernel && nt && GetModuleHandleW(NULL));
    CHECK(LoadLibraryA("kernel32.dll") == kernel && FreeLibrary(kernel));
    CHECK(!GetProcAddress(kernel, "WaniMissingProcedure") && GetLastError() == ERROR_PROC_NOT_FOUND);
    CHECK(!GetModuleHandleW(L"wani-missing.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(GetProcAddress(kernel, "GetCurrentThreadId") != NULL);
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable:4191)
#endif
    TimeSeconds seconds = (TimeSeconds)GetProcAddress(nt, "RtlTimeToSecondsSince1970");
    PathType path_type = (PathType)GetProcAddress(nt, "RtlDetermineDosPathNameType_U");
    LegalName legal = (LegalName)GetProcAddress(nt, "RtlIsNameLegalDOS8Dot3");
    HeapAction lock = (HeapAction)GetProcAddress(nt, "RtlLockHeap");
    HeapAction unlock = (HeapAction)GetProcAddress(nt, "RtlUnlockHeap");
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    CHECK(seconds && path_type && legal && lock && unlock);
#ifdef __wasm__
    const char* rtl_exports[] = {"DbgUiConnectToDbg", "DbgUiGetThreadDebugObject", "NtCreateMutant",
        "NtCreateNamedPipeFile", "NtCreateUserProcess", "NtResumeThread", "RtlCompactHeap",
        "RtlCreateProcessParametersEx", "RtlDestroyProcessParameters", "RtlDetermineDosPathNameType_U",
        "RtlDoesFileExists_U", "RtlDosSearchPath_U", "RtlFindActivationContextSectionString", "RtlGetExePath",
        "RtlGetSearchPath", "RtlIsNameLegalDOS8Dot3", "RtlLockHeap", "RtlNormalizeProcessParams",
        "RtlQueryInformationActivationContext", "RtlReleaseActivationContext", "RtlReleasePath",
        "RtlTimeToSecondsSince1970", "RtlUnlockHeap"};
    for (unsigned i = 0; i < sizeof(rtl_exports) / sizeof(rtl_exports[0]); ++i)
        CHECK(GetProcAddress(nt, rtl_exports[i]));
    ACTIVATION_CONTEXT_BASIC_INFORMATION activation;
    SIZE_T required;
    CHECK(!RtlQueryInformationActivationContext(0, NULL, NULL, ActivationContextBasicInformation,
        &activation, sizeof(activation), &required) && !activation.hActCtx && !activation.dwFlags && required == sizeof(activation));
    CHECK(!DbgUiGetThreadDebugObject() && !DbgUiConnectToDbg() && DbgUiGetThreadDebugObject());
    HANDLE debug_object = DbgUiGetThreadDebugObject();
    DbgUiSetThreadDebugObject(NULL);
    CHECK(!NtClose(debug_object));
#endif
    const int64_t epoch = INT64_C(116444736000000000);
    const int64_t times[] = {epoch - 1, epoch, epoch + 9999999, epoch + 10000000,
        epoch + (int64_t)UINT32_MAX * 10000000 + 9999999,
        epoch + ((int64_t)UINT32_MAX + 1) * 10000000};
    const BOOL valid[] = {FALSE, TRUE, TRUE, TRUE, TRUE, FALSE};
    const ULONG expected[] = {0, 0, 0, 1, UINT32_MAX, 0};
    for (unsigned i = 0; i < sizeof(times) / sizeof(times[0]); ++i) {
        LARGE_INTEGER time;
        time.QuadPart = times[i];
        ULONG result = 0x76543210;
        CHECK(!!seconds(&time, &result) == valid[i]);
        CHECK(result == (valid[i] ? expected[i] : 0x76543210));
    }
    const WCHAR* paths[] = {L"", L"relative", L"C:relative", L"C:\\absolute", L"\\rooted", L"\\\\server\\share", L"\\\\?\\C:\\file", L"\\\\."};
    const ULONG types[] = {5, 5, 3, 2, 4, 1, 6, 7};
    for (unsigned i = 0; i < sizeof(types) / sizeof(types[0]); ++i) CHECK(path_type(paths[i]) == types[i]);
    WCHAR name[] = L"a b.txt";
    UNICODE_STRING unicode = {14, 16, name};
    char oem_bytes[12];
    STRING oem = {0, sizeof(oem_bytes), oem_bytes};
    BOOLEAN spaces = FALSE;
    CHECK(legal(&unicode, &oem, &spaces) && spaces && oem.Length == 7 && !memcmp(oem.Buffer, "A B.TXT", 7));
    unicode.Buffer = L"123456789.txt"; unicode.Length = 26; unicode.MaximumLength = 28;
    CHECK(!legal(&unicode, NULL, NULL));
    HANDLE heap = HeapCreate(0, 0, 0);
    HANDLE thread;
    DWORD code;
    CHECK(heap && lock(heap) && lock(heap));
    thread = CreateThread(NULL, 0, allocate_other_thread, GetProcessHeap(), 0, NULL);
    CHECK(thread && WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    started = allocated = 0;
    void* block = HeapAlloc(heap, 0, 73);
    CHECK(block && HeapFree(heap, 0, block));
    thread = CreateThread(NULL, 0, allocate_other_thread, heap, 0, NULL);
    CHECK(thread);
    while (!InterlockedCompareExchange(&started, 0, 0)) SwitchToThread();
    CHECK(!InterlockedCompareExchange(&allocated, 0, 0));
    CHECK(unlock(heap) && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT);
    CHECK(unlock(heap) && WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && allocated && CloseHandle(thread));
    CHECK(HeapDestroy(heap));
    started = allocated = 0;
    thread = CreateThread(NULL, 0, allocate_other_thread, GetProcessHeap(), CREATE_SUSPENDED, NULL);
    CHECK(thread && !started && WaitForSingleObject(thread, 0) == WAIT_TIMEOUT);
    CHECK(ResumeThread(thread) == 1);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && started && allocated);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    shared_mutex = CreateMutexW(NULL, FALSE, L"wani-api-mutex");
    CHECK(shared_mutex);
    HANDLE same_mutex = CreateMutexW(NULL, TRUE, L"wani-api-mutex");
    CHECK(same_mutex && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(WaitForSingleObject(shared_mutex, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(same_mutex, 0) == WAIT_OBJECT_0);
    CHECK(ReleaseMutex(same_mutex) && ReleaseMutex(shared_mutex));
    thread = CreateThread(NULL, 0, abandon_mutex, NULL, 0, NULL);
    CHECK(thread && WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    CHECK(WaitForSingleObject(same_mutex, 1000) == WAIT_ABANDONED_0);
    CHECK(ReleaseMutex(same_mutex));
    CHECK(!ReleaseMutex(same_mutex) && GetLastError() == ERROR_NOT_OWNER);
    CHECK(CloseHandle(shared_mutex) && CloseHandle(same_mutex));
    const WCHAR* pipe_name = L"\\\\.\\pipe\\wani-api-byte-pipe";
    HANDLE server = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE && GetFileType(server) == FILE_TYPE_PIPE);
    thread = CreateThread(NULL, 0, pipe_client, (void*)pipe_name, 0, NULL);
    CHECK(thread);
    CHECK(ConnectNamedPipe(server, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    char received_bytes[8];
    DWORD count;
    CHECK(ReadFile(server, received_bytes, 3, &count, NULL) && count == 3 && !memcmp(received_bytes, "abc", 3));
    DWORD available, copied;
    CHECK(PeekNamedPipe(server, received_bytes, sizeof(received_bytes), &copied, &available, NULL));
    CHECK(copied == 2 && available == 2 && !memcmp(received_bytes, "de", 2));
    CHECK(ReadFile(server, received_bytes, 8, &count, NULL) && count == 2 && !memcmp(received_bytes, "de", 2));
    CHECK(WriteFile(server, "XYZ", 3, &count, NULL) && count == 3);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    CHECK(!ReadFile(server, received_bytes, 8, &count, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(DisconnectNamedPipe(server) && CloseHandle(server));
    CHECK(!pipe_buffer_checks(pipe_name));
#ifdef __wasm__
    server = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    cancel_pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cancel_pipe != INVALID_HANDLE_VALUE);
    CHECK(!ConnectNamedPipe(server, NULL) && GetLastError() == ERROR_PIPE_CONNECTED);
    thread = CreateThread(NULL, 0, cancelled_pipe_read, NULL, 0, NULL);
    CHECK(thread);
    while (!InterlockedCompareExchange(&pipe_read_started, 0, 0)) SwitchToThread();
    CHECK(CloseHandle(cancel_pipe) && WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
    CHECK(DisconnectNamedPipe(server) && CloseHandle(server));
#endif
    char output[256];
    WCHAR wide[256];
    CHECK(message_a(output, sizeof(output), "%2!u!:%1:%3!I64x!", "abc", 37u, UINT64_C(0x123456789abcdef0)) == 23);
    CHECK(!strcmp(output, "37:abc:123456789abcdef0"));
    CHECK(message_w(wide, 256, L"%1!u!:%2:%3!I64x!", 37u, L"abc", UINT64_C(0x123456789abcdef0)) == 23);
    CHECK(!wcscmp(wide, L"37:abc:123456789abcdef0"));
    const ULONG_PTR args[] = {(ULONG_PTR)"array", 91};
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
        "%1:%2!04u!", 0, 0, output, sizeof(output), (va_list*)args) == 10 && !strcmp(output, "array:0091"));
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
        L"%1%nend%0hidden", 0, 0, wide, 256, NULL) == 7 && !wcscmp(wide, L"%1\r\nend"));
    char* dynamic = NULL;
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER,
        "allocated", 0, 0, (char*)&dynamic, 0, NULL) == 9 && dynamic && !strcmp(dynamic, "allocated"));
    CHECK(!LocalFree(dynamic));
    memset(output, 0x55, sizeof(output));
    CHECK(!FormatMessageA(FORMAT_MESSAGE_FROM_STRING, "abcd", 0, 0, output, 4, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_STRING, "abcd", 0, 0, output, 5, NULL) == 4 && !strcmp(output, "abcd"));
    WCHAR* large_message = HeapAlloc(GetProcessHeap(), 0, 65536);
    CHECK(large_message && FormatMessageW(FORMAT_MESSAGE_FROM_STRING,
        L"large capacity", 0, 0, large_message, 32768, NULL) == 14 && !wcscmp(large_message, L"large capacity"));
    CHECK(HeapFree(GetProcessHeap(), 0, large_message));
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, ERROR_FILE_NOT_FOUND, 0, wide, 256, NULL) > 0);
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
        nt, 0xc0000008u, 0, wide, 256, NULL) > 0);
    SetLastError(0x12345678);
    OutputDebugStringA("WANI diagnostic A");
    CHECK(GetLastError() == 0x12345678);
    OutputDebugStringW(L"WANI diagnostic W");
    CHECK(GetLastError() == 0x12345678);
#ifdef __wasm__
    RTL_USER_PROCESS_PARAMETERS* parameters;
    UNICODE_STRING image = {12, 14, L"C:\\app"};
    CHECK(!RtlCreateProcessParametersEx(&parameters, &image, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0));
    CHECK(!(parameters->Flags & PROCESS_PARAMS_FLAG_NORMALIZED));
    CHECK(RtlNormalizeProcessParams(parameters) == parameters &&
        !wcscmp(parameters->ImagePathName.Buffer, L"C:\\app") &&
        !wcscmp(parameters->CommandLine.Buffer, L"C:\\app"));
    CHECK(RtlNormalizeProcessParams(parameters) == parameters);
    RtlDestroyProcessParameters(parameters);
    const ULONG cwd_bytes = RtlGetCurrentDirectory_U(sizeof(wide), wide);
    CHECK(cwd_bytes && !RtlCreateProcessParametersEx(&parameters, &image, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    CHECK(parameters->CurrentDirectory.DosPath.Length == cwd_bytes &&
        !wcscmp(parameters->CurrentDirectory.DosPath.Buffer, wide));
    PS_CREATE_INFO creation = {0};
    creation.Size = sizeof(creation);
    HANDLE child_process = (HANDLE)(uintptr_t)0x1234, child_thread = (HANDLE)(uintptr_t)0x5678;
    CHECK(NtCreateUserProcess(&child_process, &child_thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, 0, 0, parameters, &creation, NULL) == (NTSTATUS)0xc0000034);
    CHECK(child_process == (HANDLE)(uintptr_t)0x1234 && child_thread == (HANDLE)(uintptr_t)0x5678);
    RtlDestroyProcessParameters(parameters);
#endif
    return 0;
}
