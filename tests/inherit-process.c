/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "win32-check.h"
#ifdef __wasm__
#include <winternl.h>
#endif

static int position(HANDLE file, LONGLONG expected)
{
    LARGE_INTEGER zero = {{0}}, result;
    CHECK(SetFilePointerEx(file, zero, &result, FILE_CURRENT) && result.QuadPart == expected);
    return 0;
}

static unsigned char pattern(unsigned index) { return (unsigned char)(index * 37 + 0x13); }

static int excluded(HANDLE handle, HANDLE reference)
{
#ifdef __wasm__
    (void)reference;
    DWORD flags;
    CHECK(!GetHandleInformation(handle, &flags) && GetLastError() == ERROR_INVALID_HANDLE);
#else
    /* Native startup can reuse a noninherited numeric handle. Compare object
       identity so that an unrelated startup object cannot fail this check. */
    CHECK(!CompareObjectHandles(handle, reference));
#endif
    return 0;
}

static int child(int argc, char** argv)
{
    CHECK(argc == 11);
    HANDLE file = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 10);
    HANDLE duplicate = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 10);
    HANDLE hidden = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 10);
    HANDLE decoy = (HANDLE)(uintptr_t)strtoull(argv[5], NULL, 10);
    HANDLE log = (HANDLE)(uintptr_t)strtoull(argv[6], NULL, 10);
    const BOOL listed = !strcmp(argv[7], "list");
    HANDLE directory = (HANDLE)(uintptr_t)strtoull(argv[8], NULL, 10);
    HANDLE sink = (HANDLE)(uintptr_t)strtoull(argv[9], NULL, 10);
    DWORD flags, count;
    if (listed) CHECK(!excluded(sink, file));
    else {
        CHECK(GetFileType(sink) == FILE_TYPE_CHAR);
        CHECK(WriteFile(sink, "null", 4, &count, NULL) && count == 4 && CloseHandle(sink));
    }
    CHECK(GetHandleInformation(file, &flags) && (flags & HANDLE_FLAG_INHERIT));
    CHECK(GetHandleInformation(duplicate, &flags) && (flags & HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(!CloseHandle(duplicate) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SetHandleInformation(duplicate, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    FILE_STANDARD_INFO facts;
    CHECK(GetFileInformationByHandleEx(directory, FileStandardInfo, &facts, sizeof(facts)) && facts.Directory);
#ifdef __wasm__
    UNICODE_STRING relative;
    RtlInitUnicodeString(&relative, L"child-log.bin");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &relative, OBJ_CASE_INSENSITIVE, directory, NULL);
    IO_STATUS_BLOCK io;
    HANDLE relative_file;
    CHECK(!NtOpenFile(&relative_file, FILE_GENERIC_READ, &attributes, &io,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE));
    CHECK(CloseHandle(relative_file));
#endif
    CHECK(CloseHandle(directory));
    CHECK(!excluded(hidden, file));
    if (listed) CHECK(!excluded(decoy, file));
    else CHECK(GetHandleInformation(decoy, &flags) && (flags & HANDLE_FLAG_INHERIT) && CloseHandle(decoy));
    CHECK(!position(file, 3) && !position(duplicate, 3));
    unsigned char bytes[2];
    CHECK(ReadFile(duplicate, bytes, 2, &count, NULL) && count == 2 && bytes[0] == pattern(3) && bytes[1] == pattern(4));
    CHECK(!position(file, 5));
    OVERLAPPED at = {.Offset = 9};
    CHECK(ReadFile(file, bytes, 2, &count, &at) && count == 2 && bytes[0] == pattern(9) && bytes[1] == pattern(10));
    CHECK(!position(duplicate, 11));
    bytes[0] = 0xa7;
    CHECK(WriteFile(file, bytes, 1, &count, NULL) && count == 1 && !position(duplicate, 12));
    HANDLE reopened = ReOpenFile(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(reopened != INVALID_HANDLE_VALUE && !position(reopened, 0));
    CHECK(ReadFile(reopened, bytes, 1, &count, NULL) && count == 1 && bytes[0] == pattern(0));
    CHECK(CloseHandle(reopened) && !position(file, 12));
    CHECK(GetStdHandle(STD_OUTPUT_HANDLE) == log);
    if (!strcmp(argv[10], "stdin")) {
        CHECK(ReadFile(GetStdHandle(STD_INPUT_HANDLE), bytes, 2, &count, NULL) && count == 2 &&
            bytes[0] == pattern(3) && bytes[1] == pattern(4));
    }
    CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "child", 5, &count, NULL) && count == 5);
    CHECK(CloseHandle(file));
    bytes[0] = 0x81;
    CHECK(WriteFile(duplicate, bytes, 1, &count, NULL) && count == 1);
    CHECK(CloseHandle(duplicate) && CloseHandle(log));
    return 37;
}

static int start(const WCHAR* image, WCHAR* command, BOOL listed, BOOL input, HANDLE* inherited, HANDLE log,
    HANDLE* process, HANDLE* thread)
{
#ifdef __wasm__
    UNICODE_STRING name, arguments;
    RtlInitUnicodeString(&name, image);
    RtlInitUnicodeString(&arguments, command);
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, NULL, &arguments,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    parameters->dwFlags |= STARTF_USESTDHANDLES;
    parameters->hStdOutput = log;
    parameters->hStdError = GetStdHandle(STD_ERROR_HANDLE);
    parameters->hStdInput = input ? GetStdHandle(STD_INPUT_HANDLE) : NULL;
    PS_ATTRIBUTE_LIST attributes = {.TotalLength = sizeof(attributes), .Attributes = {{
        .Attribute = PS_ATTRIBUTE_HANDLE_LIST, .Size = (input ? 6 : 5) * sizeof(HANDLE), .ValuePtr = inherited}}};
    PS_CREATE_INFO creation = {.Size = sizeof(creation)};
    if (listed) {
        HANDLE repeated[] = {inherited[0], inherited[0], inherited[2], inherited[3], inherited[4], inherited[5]};
        attributes.Attributes[0].ValuePtr = repeated;
        HANDLE untouched_process = (HANDLE)(uintptr_t)0x1380, untouched_thread = (HANDLE)(uintptr_t)0x8130;
        CHECK(NtCreateUserProcess(&untouched_process, &untouched_thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
            NULL, NULL, PROCESS_CREATE_FLAGS_INHERIT_HANDLES, THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
            parameters, &creation, &attributes) == (NTSTATUS)0xc000000du);
        CHECK(untouched_process == (HANDLE)(uintptr_t)0x1380 && untouched_thread == (HANDLE)(uintptr_t)0x8130);
        attributes.Attributes[0].ValuePtr = inherited;
        CHECK(SetHandleInformation(inherited[0], HANDLE_FLAG_INHERIT, 0));
        CHECK(NtCreateUserProcess(&untouched_process, &untouched_thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
            NULL, NULL, PROCESS_CREATE_FLAGS_INHERIT_HANDLES, THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
            parameters, &creation, &attributes) == (NTSTATUS)0xc000000du);
        CHECK(SetHandleInformation(inherited[0], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT));
    }
    const NTSTATUS status = NtCreateUserProcess(process, thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, PROCESS_CREATE_FLAGS_INHERIT_HANDLES, THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
        parameters, &creation, listed ? &attributes : NULL);
    RtlDestroyProcessParameters(parameters);
    CHECK(!status && creation.State == PsCreateSuccess);
#else
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &bytes);
    void* storage = malloc(bytes);
    CHECK(storage);
    LPPROC_THREAD_ATTRIBUTE_LIST attributes = storage;
    CHECK(InitializeProcThreadAttributeList(attributes, 1, 0, &bytes));
    CHECK(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited, (input ? 6 : 5) * sizeof(HANDLE), NULL, NULL));
    STARTUPINFOEXW startup = {0};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdOutput = log;
    startup.StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    startup.StartupInfo.hStdInput = input ? GetStdHandle(STD_INPUT_HANDLE) : NULL;
    startup.lpAttributeList = listed ? attributes : NULL;
    PROCESS_INFORMATION created;
    CHECK(CreateProcessW(image, command, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
        NULL, NULL, &startup.StartupInfo, &created));
    *process = created.hProcess;
    *thread = created.hThread;
    DeleteProcThreadAttributeList(attributes);
    free(storage);
#endif
    return 0;
}

int main(int argc, char** argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child")) return child(argc, argv);
    CHECK(argc == 3 || argc == 4);
    const BOOL input = argc == 4 && !strcmp(argv[3], "stdin");
    const BOOL listed = !strcmp(argv[2], "list");
    SECURITY_ATTRIBUTES inheritable = {sizeof(inheritable), NULL, TRUE};
    HANDLE file = CreateFileW(L"output\\inherited.bin", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ, &inheritable, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    HANDLE duplicate, hidden, decoy;
    CHECK(DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &hidden, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &decoy, 0, TRUE, DUPLICATE_SAME_ACCESS));
    CHECK(SetHandleInformation(duplicate, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
    HANDLE log = CreateFileW(L"output\\child-log.bin", GENERIC_WRITE, FILE_SHARE_READ,
        &inheritable, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(log != INVALID_HANDLE_VALUE);
    HANDLE directory = CreateFileW(L"output", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &inheritable, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(directory != INVALID_HANDLE_VALUE);
    unsigned char bytes[32];
    for (unsigned i = 0; i < sizeof(bytes); ++i) bytes[i] = pattern(i);
    DWORD count;
    if (input) {
        CHECK(ReadFile(GetStdHandle(STD_INPUT_HANDLE), bytes, 3, &count, NULL) && count == 3 &&
            bytes[0] == pattern(0) && bytes[1] == pattern(1) && bytes[2] == pattern(2));
        CHECK(SetHandleInformation(GetStdHandle(STD_INPUT_HANDLE), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT));
        for (unsigned i = 0; i < sizeof(bytes); ++i) bytes[i] = pattern(i);
    }
    CHECK(WriteFile(file, bytes, sizeof(bytes), &count, NULL) && count == sizeof(bytes));
    LARGE_INTEGER offset = {.QuadPart = 3};
    CHECK(SetFilePointerEx(file, offset, NULL, FILE_BEGIN));
    CHECK(SetHandleInformation(GetStdHandle(STD_ERROR_HANDLE), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT));
    HANDLE sink = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable,
        OPEN_EXISTING, 0, NULL);
    CHECK(sink != INVALID_HANDLE_VALUE);
    WCHAR image[512], command[1024];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, image, ARRAYSIZE(image)));
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" --child %llu %llu %llu %llu %llu %ls %llu %llu %ls",
        image, (unsigned long long)(uintptr_t)file, (unsigned long long)(uintptr_t)duplicate,
        (unsigned long long)(uintptr_t)hidden, (unsigned long long)(uintptr_t)decoy,
        (unsigned long long)(uintptr_t)log, listed ? L"list" : L"all", (unsigned long long)(uintptr_t)directory,
        (unsigned long long)(uintptr_t)sink, input ? L"stdin" : L"none") > 0);
    HANDLE process, thread, inherited[] = {file, duplicate, log, directory, GetStdHandle(STD_ERROR_HANDLE), GetStdHandle(STD_INPUT_HANDLE)};
    CHECK(!start(image, command, listed, input, inherited, log, &process, &thread));
    CHECK(CloseHandle(file) && CloseHandle(log) && CloseHandle(directory) && CloseHandle(sink));
    CHECK(ResumeThread(thread) == 1 && WaitForSingleObject(process, 15000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code));
    if (code != 37) { fprintf(stderr, "Inherited child exit code: %lu\n", code); return 1; }
    CHECK(CloseHandle(thread) && CloseHandle(process));
    if (input) {
        CHECK(ReadFile(GetStdHandle(STD_INPUT_HANDLE), bytes, 1, &count, NULL) && count == 1 && bytes[0] == pattern(5));
    }
    CHECK(!position(duplicate, 13));
    offset.QuadPart = 0;
    CHECK(SetFilePointerEx(hidden, offset, NULL, FILE_BEGIN));
    CHECK(ReadFile(duplicate, bytes, sizeof(bytes), &count, NULL) && count == sizeof(bytes));
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        CHECK(bytes[i] == (i == 11 ? 0xa7 : i == 12 ? 0x81 : pattern(i)));
    CHECK(SetHandleInformation(duplicate, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    CHECK(CloseHandle(duplicate) && CloseHandle(hidden) && CloseHandle(decoy));
    return 0;
}
