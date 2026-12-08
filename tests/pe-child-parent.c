/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <wchar.h>
#include <string.h>
#include <stdint.h>
#include "win32-check.h"

int main(int argc, char** argv)
{
    CHECK(argc == 2 || argc == 3);
    WCHAR image[512];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, image, ARRAYSIZE(image)));
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, image);
    RTL_USER_PROCESS_PARAMETERS* parameters;
    CHECK(!RtlCreateProcessParametersEx(&parameters, &name, NULL, NULL, &name,
        NULL, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED));
    HANDLE log = INVALID_HANDLE_VALUE;
    if (argc == 2) {
        SECURITY_ATTRIBUTES inheritable = {sizeof(inheritable), NULL, TRUE};
        log = CreateFileW(L"C:\\output\\pe-child-log.bin", GENERIC_WRITE, FILE_SHARE_READ,
            &inheritable, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(log != INVALID_HANDLE_VALUE);
        parameters->dwFlags |= STARTF_USESTDHANDLES;
        parameters->hStdOutput = log;
    }
    HANDLE process = (HANDLE)(uintptr_t)0x1380, thread = (HANDLE)(uintptr_t)0x8130;
    PS_CREATE_INFO creation = {.Size = sizeof(creation)};
    const NTSTATUS status = NtCreateUserProcess(&process, &thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        NULL, NULL, argc == 2 ? PROCESS_CREATE_FLAGS_INHERIT_HANDLES : 0,
        THREAD_CREATE_FLAGS_CREATE_SUSPENDED, parameters, &creation, NULL);
    RtlDestroyProcessParameters(parameters);
    if (argc == 3) {
        CHECK(!strcmp(argv[2], "unsupported") || !strcmp(argv[2], "invalid"));
        const NTSTATUS expected = !strcmp(argv[2], "unsupported") ? (NTSTATUS)0xc00000bbu : (NTSTATUS)0xc000007bu;
        CHECK(status == expected && process == (HANDLE)(uintptr_t)0x1380 && thread == (HANDLE)(uintptr_t)0x8130);
        CHECK(creation.State == PsCreateInitialState);
        return 0;
    }
    CHECK(!status);
    CHECK(CloseHandle(log));
    CHECK(creation.State == PsCreateSuccess && GetProcessId(process) != GetCurrentProcessId());
    CHECK(GetFileAttributesW(L"C:\\output\\pe-child.bin") == INVALID_FILE_ATTRIBUTES);
    CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT && ResumeThread(thread) == 1);
    CHECK(WaitForSingleObject(process, 30000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code) && code == 37);
    CHECK(GetFileAttributesW(L"C:\\output\\pe-child.bin") != INVALID_FILE_ATTRIBUTES);
    CHECK(CloseHandle(thread) && CloseHandle(process));
    return 0;
}
