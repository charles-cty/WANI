// SPDX-License-Identifier: Apache-2.0
#include <windows.h>
#include <winternl.h>

namespace {
struct ProbeRequest {
    DWORD broker_pid;
    wchar_t private_file[1024];
    wchar_t appcontainer_file[1024];
    wchar_t lpac_file[1024];
};
struct ProbeResult {
    NTSTATUS private_file, appcontainer_file, lpac_file, broker_process, reverse_pipe_write;
};
}

#ifdef WANI_SANDBOX_WORKER
#include "host/worker.hpp"
#include "host/windows/native.hpp"
#include "host/windows/nt_io.hpp"

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtOpenProcess(PHANDLE, ACCESS_MASK,
    POBJECT_ATTRIBUTES, CLIENT_ID*);
extern "C" __declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR*, void*);

namespace {
NTSTATUS open_file(const wchar_t* path)
{
    UNICODE_STRING name{};
    if (!RtlDosPathNameToNtPathName_U(path, &name, nullptr, nullptr)) return 0xc000003bu;
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE file = nullptr;
    IO_STATUS_BLOCK io{};
    const auto status = NtOpenFile(&file, FILE_READ_DATA | SYNCHRONIZE, &attributes, &io,
        FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (status >= 0) NtClose(file);
    RtlFreeUnicodeString(&name);
    return status;
}

NTSTATUS open_broker(DWORD pid)
{
    HANDLE process = nullptr;
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    CLIENT_ID target{ULongToHandle(pid), nullptr};
    const auto status = NtOpenProcess(&process, PROCESS_VM_WRITE | PROCESS_DUP_HANDLE, &attributes, &target);
    if (status >= 0) NtClose(process);
    return status;
}
}

extern "C" WANI_NOINLINE void worker_main()
{
    wani::host::Channel channel;
    ProbeRequest request{};
    if (!wani::host::initialize_worker(channel) || !channel.receive(&request, sizeof(request)))
        wani::host::exit_worker(1);
    IO_STATUS_BLOCK io{};
    char byte = 0;
    const auto reverse_write = NtWriteFile(wani::host::NativeAccess::input(channel),
        nullptr, nullptr, nullptr, &io, &byte, sizeof(byte), nullptr, nullptr);
    const ProbeResult result{open_file(request.private_file), open_file(request.appcontainer_file),
        open_file(request.lpac_file), open_broker(request.broker_pid), reverse_write};
    const bool sent = channel.send(&result, sizeof(result));
    wani::host::destroy_worker();
    wani::host::exit_worker(sent ? 0 : 2);
}
#else
#include "host/process.hpp"
#include "host/windows/handle.hpp"
#include <sddl.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
namespace fs = std::filesystem;

void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void make_file(const fs::path& path, const wchar_t* sddl)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr) != 0,
        "Cannot build test file ACL");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const auto raw = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(descriptor);
    check(raw != INVALID_HANDLE_VALUE, "Cannot create test file");
    wani::UniqueHandle file(raw);
}

void expect(NTSTATUS actual, NTSTATUS expected, const char* operation)
{
    if (actual == expected) return;
    std::cerr << operation << ": status 0x" << std::hex << static_cast<ULONG>(actual) << '\n';
    throw std::runtime_error("Unexpected worker sandbox access");
}
}

int main()
{
    fs::path root;
    try {
        std::uint64_t suffix = 0;
        check(!wani::host::random_bytes(&suffix, sizeof(suffix)), "Cannot create test directory name");
        auto path = fs::temp_directory_path() / (L"wani-sandbox-test-" + std::to_wstring(suffix));
        check(fs::create_directory(path), "Cannot create test directory");
        root = std::move(path);

        const auto private_file = root / L"private";
        const auto appcontainer_file = root / L"all-packages";
        const auto lpac_file = root / L"restricted-packages";
        make_file(private_file, L"D:P(A;;FA;;;OW)");
        make_file(appcontainer_file, L"D:P(A;;FA;;;OW)(A;;FR;;;AC)");
        make_file(lpac_file, L"D:P(A;;FA;;;OW)(A;;FR;;;S-1-15-2-2)");
        ProbeRequest request{};
        request.broker_pid = GetCurrentProcessId();
        check(!wcscpy_s(request.private_file, private_file.c_str()) &&
            !wcscpy_s(request.appcontainer_file, appcontainer_file.c_str()) &&
            !wcscpy_s(request.lpac_file, lpac_file.c_str()), "Test path is too long");

        wani::host::Worker worker(5000);
        ProbeResult result{};
        check(worker.send(&request, sizeof(request)) && worker.receive(&result, sizeof(result)) && worker.wait() == 0,
            "Native worker probe failed");

        constexpr auto denied = static_cast<NTSTATUS>(0xc0000022);
        expect(result.private_file, denied, "Open private file");
        expect(result.appcontainer_file, denied, "Open file for all application packages");
        expect(result.lpac_file, 0, "Open file for all restricted application packages");
        expect(result.broker_process, denied, "Open broker process");
        expect(result.reverse_pipe_write, denied, "Write to read-only IPC handle");
        fs::remove_all(root);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::error_code ignored;
        if (!root.empty()) fs::remove_all(root, ignored);
        return 1;
    }
}
#endif
