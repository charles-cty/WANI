/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "win32-check.h"

static const WCHAR mutex_name[] = L"wani-family-mutant";

static int marker(void)
{
    HANDLE file = CreateFileW(L"C:\\output\\mutant-ready", GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    return 0;
}

static int child(const char* mode, const char* inherited)
{
    HANDLE mutex = !strcmp(mode, "inherited") ? (HANDLE)(uintptr_t)strtoull(inherited, NULL, 10) :
        OpenMutexW(SYNCHRONIZE | MUTANT_QUERY_STATE, FALSE, mutex_name);
    CHECK(mutex);
    if (!strcmp(mode, "blocked") || !strcmp(mode, "inherited")) {
        CHECK(WaitForSingleObject(mutex, 0) == WAIT_TIMEOUT);
        CHECK(!ReleaseMutex(mutex) && GetLastError() == ERROR_NOT_OWNER);
        CHECK(!marker());
        CHECK(WaitForSingleObject(mutex, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(mutex, 0) == WAIT_OBJECT_0);
        MUTANT_BASIC_INFORMATION information;
        CHECK(!NtQueryMutant(mutex, MutantBasicInformation, &information, sizeof(information), NULL));
        CHECK(information.CurrentCount == -1 && information.OwnedByCaller && !information.AbandonedState);
        CHECK(ReleaseMutex(mutex) && ReleaseMutex(mutex));
        CHECK(CloseHandle(mutex));
        return 37;
    }
    CHECK(WaitForSingleObject(mutex, 0) == WAIT_OBJECT_0);
    CHECK(!marker());
    if (!strcmp(mode, "terminate")) for (;;) Sleep(10);
    CHECK(!strcmp(mode, "abandon"));
    CHECK(CloseHandle(mutex));
    return 38;
}

static int spawn(const WCHAR* image, const WCHAR* mode, HANDLE inherited, HANDLE* process, HANDLE* thread)
{
    WCHAR command[1024];
    CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" --child %ls %llu", image, mode,
        (unsigned long long)(uintptr_t)inherited) > 0);
    UNICODE_STRING name, arguments;
    RtlInitUnicodeString(&name, image);
    RtlInitUnicodeString(&arguments, command);
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, NULL, &arguments,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    PS_CREATE_INFO creation = {.Size = sizeof(creation)};
    const NTSTATUS status = NtCreateUserProcess(process, thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, inherited ? PROCESS_CREATE_FLAGS_INHERIT_HANDLES : 0, 0, parameters, &creation, NULL);
    RtlDestroyProcessParameters(parameters);
    CHECK(!status);
    return 0;
}

static int wait_ready(void)
{
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (GetFileAttributesW(L"C:\\output\\mutant-ready") == INVALID_FILE_ATTRIBUTES) {
        CHECK(GetTickCount64() < deadline);
        Sleep(1);
    }
    /* The directory entry can become visible before the writer closes it. */
    while (!DeleteFileW(L"C:\\output\\mutant-ready")) {
        CHECK(GetLastError() == ERROR_SHARING_VIOLATION && GetTickCount64() < deadline);
        Sleep(1);
    }
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 4 && !strcmp(argv[1], "--child")) return child(argv[2], argv[3]);
    CHECK(argc == 2);
    WCHAR image[512];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, image, ARRAYSIZE(image)));
    HANDLE mutex = CreateMutexW(NULL, TRUE, mutex_name);
    CHECK(mutex && GetLastError() != ERROR_ALREADY_EXISTS);
    HANDLE same = CreateMutexW(NULL, TRUE, mutex_name);
    CHECK(same && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(CompareObjectHandles(mutex, same) && CloseHandle(same));
    UNICODE_STRING upper;
    RtlInitUnicodeString(&upper, L"WANI-FAMILY-MUTANT");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &upper, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(!NtOpenMutant(&same, MUTANT_ALL_ACCESS, &attributes));
    CHECK(CompareObjectHandles(mutex, same) && CloseHandle(same));
    HANDLE process, thread;
    CHECK(!spawn(image, L"blocked", NULL, &process, &thread) && !wait_ready());
    CHECK(ReleaseMutex(mutex));
    DWORD code;
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code) && code == 37);
    CHECK(CloseHandle(thread) && CloseHandle(process));
    CHECK(!spawn(image, L"abandon", NULL, &process, &thread) && !wait_ready());
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code) && code == 38);
    CHECK(WaitForSingleObject(mutex, 0) == WAIT_ABANDONED_0 && ReleaseMutex(mutex));
    CHECK(CloseHandle(thread) && CloseHandle(process));
    CHECK(!spawn(image, L"terminate", NULL, &process, &thread) && !wait_ready());
    CHECK(WaitForSingleObject(mutex, 0) == WAIT_TIMEOUT);
    CHECK(TerminateProcess(process, 73) && WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(mutex, 0) == WAIT_ABANDONED_0 && ReleaseMutex(mutex));
    CHECK(CloseHandle(thread) && CloseHandle(process) && CloseHandle(mutex));
    CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, mutex_name) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SECURITY_ATTRIBUTES attributes_inherit = {sizeof(attributes_inherit), NULL, TRUE};
    mutex = CreateMutexW(&attributes_inherit, TRUE, NULL);
    CHECK(mutex);
    CHECK(!spawn(image, L"inherited", mutex, &process, &thread) && !wait_ready());
    CHECK(ReleaseMutex(mutex) && CloseHandle(mutex));
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code) && code == 37);
    CHECK(CloseHandle(thread) && CloseHandle(process));
    return 0;
}
