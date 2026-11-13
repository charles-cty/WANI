// SPDX-License-Identifier: Apache-2.0
#include <windows.h>
#include <winternl.h>
#include <cstdio>

struct ClientId { HANDLE process; HANDLE thread; };
struct ImageInformation {
    void* transfer_address;
    ULONG zero_bits;
    SIZE_T maximum_stack_size;
    SIZE_T committed_stack_size;
    ULONG subsystem_type;
    ULONG subsystem_version;
    ULONG operating_system_version;
    USHORT image_characteristics;
    USHORT dll_characteristics;
    USHORT machine;
    BOOLEAN contains_code;
    UCHAR flags;
    ULONG loader_flags;
    ULONG file_size;
    ULONG checksum;
};
static_assert(sizeof(ImageInformation) == 64);
struct ProcessInformation {
    ULONG length;
    HANDLE process;
    HANDLE thread;
    ClientId client_id;
    ImageInformation image_information;
};
static_assert(sizeof(ProcessInformation) == 104);

extern "C" {
__declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR*, void*);
__declspec(dllimport) NTSTATUS NTAPI RtlCreateProcessParametersEx(
    PRTL_USER_PROCESS_PARAMETERS*, PUNICODE_STRING, PUNICODE_STRING,
    PUNICODE_STRING, PUNICODE_STRING, void*, PUNICODE_STRING,
    PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
__declspec(dllimport) void NTAPI RtlDestroyProcessParameters(PRTL_USER_PROCESS_PARAMETERS);
__declspec(dllimport) NTSTATUS NTAPI RtlCreateUserProcess(
    PUNICODE_STRING, ULONG, PRTL_USER_PROCESS_PARAMETERS, void*, void*,
    HANDLE, BOOLEAN, HANDLE, HANDLE, ProcessInformation*);
__declspec(dllimport) NTSTATUS NTAPI NtResumeThread(HANDLE, PULONG);
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) return 2;
    UNICODE_STRING path{};
    if (!RtlDosPathNameToNtPathName_U(argv[1], &path, nullptr, nullptr)) return 3;
    PRTL_USER_PROCESS_PARAMETERS parameters = nullptr;
    NTSTATUS status = RtlCreateProcessParametersEx(&parameters, &path, nullptr,
        nullptr, &path, nullptr, nullptr, nullptr, nullptr, nullptr, 1);
    ProcessInformation information{};
    information.length = sizeof(information);
    if (status >= 0) {
        status = RtlCreateUserProcess(&path, 0, parameters, nullptr, nullptr,
            nullptr, FALSE, nullptr, nullptr, &information);
        RtlDestroyProcessParameters(parameters);
    }
    RtlFreeUnicodeString(&path);
    if (status < 0) {
        std::printf("Native process creation failed: 0x%08lx\n", status);
        return 4;
    }
    status = NtResumeThread(information.thread, nullptr);
    CloseHandle(information.thread);
    if (status < 0 || WaitForSingleObject(information.process, 10000) != WAIT_OBJECT_0) {
        TerminateProcess(information.process, 91);
        WaitForSingleObject(information.process, INFINITE);
        CloseHandle(information.process);
        return 5;
    }
    DWORD exit_code = 0;
    const bool queried = GetExitCodeProcess(information.process, &exit_code);
    CloseHandle(information.process);
    std::printf("NT worker exit: %lu\n", exit_code);
    return queried && exit_code == 0 ? 0 : 6;
}
