// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include "native_process.hpp"
#include "common/protocol.hpp"
#include "common/nt_io.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <vector>
#include <atomic>
#include <bcrypt.h>

extern "C" {
__declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR*, void*);
__declspec(dllimport) NTSTATUS NTAPI RtlCreateProcessParametersEx(PRTL_USER_PROCESS_PARAMETERS*,
    PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, void*, PUNICODE_STRING,
    PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
__declspec(dllimport) void NTAPI RtlDestroyProcessParameters(PRTL_USER_PROCESS_PARAMETERS);
__declspec(dllimport) NTSTATUS NTAPI NtResumeThread(HANDLE, PULONG);
}

namespace {
using wani::UniqueHandle;
struct Limits {
    std::uint32_t memory_bytes = 16 * 1024 * 1024;
    std::uint32_t handles = 64;
    std::uint32_t timeout_ms = 30000;
    std::uint64_t gas = 10000000000;
    std::uint64_t write_bytes = 64 * 1024 * 1024;
};
std::uint64_t positive_integer(std::wstring_view text, std::uint64_t maximum)
{
    if (text.empty()) throw std::invalid_argument("Missing numeric option value");
    std::uint64_t value = 0;
    for (wchar_t character : text) {
        if (character < L'0' || character > L'9') throw std::invalid_argument("Options require positive decimal integers");
        const auto digit = static_cast<unsigned>(character - L'0');
        if (value > (maximum - digit) / 10) throw std::invalid_argument("Option value exceeds its limit");
        value = value * 10 + digit;
    }
    if (!value || value > maximum) throw std::invalid_argument("Option value is outside its range");
    return value;
}
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
struct Child {
    UniqueHandle process, thread;
    Child(UniqueHandle process_handle, UniqueHandle thread_handle)
        : process(std::move(process_handle)), thread(std::move(thread_handle)) {}
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child()
    {
        if (process && WaitForSingleObject(process.get(), 0) != WAIT_OBJECT_0) {
            TerminateProcess(process.get(), 15);
            WaitForSingleObject(process.get(), INFINITE);
        }
    }
};
Child launch(const std::wstring& executable, HANDLE input, HANDLE output, HANDLE job)
{
    UNICODE_STRING image{};
    check(RtlDosPathNameToNtPathName_U(executable.c_str(), &image, nullptr, nullptr) != 0,
        "Cannot convert worker path");
    // Reserve fixed-width handle fields. Only these two handles are duplicated
    // into the suspended child; no ambient inheritable handles are propagated.
    const std::wstring command = L"00000000000000000000 00000000000000000000 00000000000000000000";
    UNICODE_STRING arguments{};
    arguments.Buffer = const_cast<wchar_t*>(command.data());
    arguments.Length = static_cast<USHORT>(command.size() * sizeof(wchar_t));
    arguments.MaximumLength = arguments.Length;
    PRTL_USER_PROCESS_PARAMETERS parameters = nullptr;
    auto status = RtlCreateProcessParametersEx(&parameters, &image, nullptr, nullptr, &arguments,
        nullptr, nullptr, nullptr, nullptr, nullptr, 1);
    wani::CreateInfo information{};
    information.size = sizeof(information);
    wani::ProcessAttributes process_attributes{};
    process_attributes.size = sizeof(process_attributes);
    process_attributes.attributes[0] = {0x20005 /* image name */, image.Length, image.Buffer, nullptr};
    process_attributes.attributes[1] = {0x20013 /* job list */, sizeof(job), &job, nullptr};
    HANDLE process_handle = nullptr, thread_handle = nullptr;
    if (status >= 0) {
        status = NtCreateUserProcess(&process_handle, &thread_handle, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
            nullptr, nullptr, 0 /* no inheritance */, 1 /* suspended */, parameters, &information, &process_attributes);
        RtlDestroyProcessParameters(parameters);
    }
    RtlFreeUnicodeString(&image);
    // Native creation returns image handles even on some failure paths.
    if (information.state == 6) {
        UniqueHandle file(information.success.file), section(information.success.section);
    } else if (information.state == 2 || information.state == 5) {
        UniqueHandle failed_image(information.failure_handle);
    }
    Child child{UniqueHandle(process_handle), UniqueHandle(thread_handle)};
    check(status >= 0, "Cannot create native worker");
    HANDLE remote_input = nullptr, remote_output = nullptr;
    check(DuplicateHandle(GetCurrentProcess(), input, child.process.get(), &remote_input, 0, FALSE, DUPLICATE_SAME_ACCESS) != 0,
        "Cannot transfer worker input handle");
    check(DuplicateHandle(GetCurrentProcess(), output, child.process.get(), &remote_output, 0, FALSE, DUPLICATE_SAME_ACCESS) != 0,
        "Cannot transfer worker output handle");
    PROCESS_BASIC_INFORMATION basic{};
    check(NtQueryInformationProcess(child.process.get(), ProcessBasicInformation, &basic, sizeof(basic), nullptr) >= 0,
        "Cannot query native worker startup");
    PEB peb{};
    RTL_USER_PROCESS_PARAMETERS remote_parameters{};
    SIZE_T transferred = 0;
    check(ReadProcessMemory(child.process.get(), basic.PebBaseAddress, &peb, sizeof(peb), &transferred) != 0 &&
        transferred == sizeof(peb), "Cannot read native worker environment");
    check(ReadProcessMemory(child.process.get(), peb.ProcessParameters, &remote_parameters, sizeof(remote_parameters), &transferred) != 0 &&
        transferred == sizeof(remote_parameters), "Cannot read native worker parameters");
    auto padded = [](HANDLE handle) {
        auto value = std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
        return std::wstring(20 - value.size(), L'0') + value;
    };
    std::uint64_t cookie = 0;
    do {
        check(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&cookie), sizeof(cookie),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "Cannot generate worker security cookie");
        cookie &= UINT64_C(0x0000ffffffffffff);
    } while (!cookie);
    const auto handles = padded(remote_input) + L" " + padded(remote_output) + L" " +
        padded(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(cookie)));
    const auto bytes = handles.size() * sizeof(wchar_t);
    check(remote_parameters.CommandLine.Length == bytes, "Unexpected worker command buffer");
    check(WriteProcessMemory(child.process.get(), remote_parameters.CommandLine.Buffer, handles.data(), bytes, &transferred) != 0 &&
        transferred == bytes, "Cannot initialize worker channel");
    return Child{UniqueHandle(child.process.release()), UniqueHandle(child.thread.release())};
}

class Deadline {
public:
    Deadline(HANDLE job, DWORD milliseconds) : stop_(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        check(static_cast<bool>(stop_), "Cannot create deadline event");
        HANDLE thread = nullptr;
        check(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
            &thread, THREAD_TERMINATE, FALSE, 0) != 0, "Cannot acquire broker thread handle");
        thread_.reset(thread);
        watcher_ = std::thread([this, job, milliseconds] {
            if (WaitForSingleObject(stop_.get(), milliseconds) == WAIT_TIMEOUT) {
                expired_.store(true);
                TerminateJobObject(job, 15);
                // Cancellation must cover a request that starts just after a
                // previous cancellation. Keep cancelling until the owner stops.
                do { CancelSynchronousIo(thread_.get()); }
                while (WaitForSingleObject(stop_.get(), 10) == WAIT_TIMEOUT);
            }
        });
    }
    ~Deadline()
    {
        SetEvent(stop_.get());
        watcher_.join();
    }
    bool expired() const noexcept { return expired_.load(); }
private:
    std::atomic<bool> expired_{false};
    UniqueHandle stop_, thread_;
    std::thread watcher_;
};

struct Arguments {
    std::vector<char> bytes;
    std::uint32_t count = 0;
    void append(const wchar_t* value)
    {
        check(count < WANI_MAX_ARGUMENTS, "Too many guest arguments");
        const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, nullptr, 0, nullptr, nullptr);
        check(size > 0, "Guest argument contains invalid UTF-16");
        check(static_cast<std::size_t>(size) <= WANI_MAX_ARGUMENT_BYTES - bytes.size(), "Guest arguments exceed byte limit");
        const auto offset = bytes.size();
        bytes.resize(offset + size);
        check(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, bytes.data() + offset, size, nullptr, nullptr) == size,
            "Cannot encode guest argument");
        ++count;
    }
};

int run(const std::filesystem::path& module, const std::wstring& input, const std::wstring& output,
    const Limits& config, const Arguments& arguments)
{
    std::ifstream file(module, std::ios::binary | std::ios::ate);
    check(static_cast<bool>(file), "Cannot open WASM module");
    const auto length = file.tellg();
    check(length > 0 && length <= wani::max_module_bytes, "Module size is outside the supported range");
    std::vector<unsigned char> bytes(static_cast<std::size_t>(length));
    file.seekg(0);
    check(static_cast<bool>(file.read(reinterpret_cast<char*>(bytes.data()), length)), "Cannot read WASM module");
    wani::Files files(input, output, config.handles, config.write_bytes);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    HANDLE first = nullptr, second = nullptr;
    check(CreatePipe(&first, &second, &attributes, 65536) != 0, "Cannot create request pipe");
    UniqueHandle request_read(first), request_write(second);
    check(SetHandleInformation(request_read.get(), HANDLE_FLAG_INHERIT, 0) != 0, "Cannot protect broker pipe");
    check(CreatePipe(&first, &second, &attributes, 65536) != 0, "Cannot create response pipe");
    UniqueHandle response_read(first), response_write(second);
    check(SetHandleInformation(response_write.get(), HANDLE_FLAG_INHERIT, 0) != 0, "Cannot protect broker pipe");
    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    check(static_cast<bool>(job), "Cannot create worker job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = 512 * 1024 * 1024;
    check(SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != 0,
        "Cannot configure worker limits");
    wchar_t executable[32768];
    const auto path_size = GetModuleFileNameW(nullptr, executable, 32768);
    check(path_size != 0 && path_size < 32768, "Cannot locate worker executable");
    auto child = launch((std::filesystem::path(executable).parent_path() / L"wani-worker.exe").wstring(),
        response_read.get(), request_write.get(), job.get());
    request_write.reset();
    response_read.reset();
    Deadline deadline(job.get(), config.timeout_ms);
    check(NtResumeThread(child.thread.get(), nullptr) >= 0, "Cannot resume native worker");
    child.thread.reset();
    wani::Startup startup{wani::protocol_magic, wani::transport_version,
        static_cast<std::uint32_t>(bytes.size()), config.memory_bytes, config.gas,
        arguments.count, static_cast<std::uint32_t>(arguments.bytes.size())};
    check(wani::send(response_write.get(), &startup, sizeof(startup)) &&
        wani::send(response_write.get(), bytes.data(), startup.module_bytes) &&
        wani::send(response_write.get(), arguments.bytes.data(), startup.argument_bytes), "Worker disconnected during startup");
    std::vector<unsigned char> payload(WANI_MAX_TRANSFER_BYTES);
    std::uint32_t sequence = 0;
    std::uint64_t stream_budget = config.write_bytes;
    for (;;) {
        wani::Request request{};
        const bool received = wani::receive(request_read.get(), &request, sizeof(request));
        check(!deadline.expired(), "Session deadline exceeded");
        check(received, "Worker disconnected before completion");
        check(sequence != UINT32_MAX && wani::valid_request(request, ++sequence), "Invalid worker request");
        if (request.operation == wani::Operation::open || request.operation == wani::Operation::directory_query || request.operation == wani::Operation::write ||
            request.operation == wani::Operation::stream_write ||
            request.operation == wani::Operation::finish)
            check(wani::receive(request_read.get(), payload.data(), request.length), "Worker disconnected during request");
        wani::FileResult result{};
        switch (request.operation) {
        case wani::Operation::open:
            result = files.open(request.handle,
                std::string_view(reinterpret_cast<char*>(payload.data()), request.length), request.flags);
            break;
        case wani::Operation::read:
            result = files.read(request.handle, request.offset, payload.data(), request.length);
            break;
        case wani::Operation::write:
            result = files.write(request.handle, request.offset, payload.data(), request.length);
            break;
        case wani::Operation::close: result = files.close(request.handle); break;
        case wani::Operation::directory_query: {
            // The output shares the transport buffer, so retain the mask first.
            const std::vector<unsigned char> mask(payload.begin(), payload.begin() + request.length);
            result = files.query_directory(request.handle, request.flags, mask.data(), request.length,
                payload.data(), static_cast<std::uint32_t>(request.offset));
            break;
        }
        case wani::Operation::file_info: {
            wani_file_info info{};
            result = files.information(request.handle, info);
            if (!result.status) memcpy(payload.data(), &info, sizeof(info));
            break;
        }
        case wani::Operation::resize: result = files.resize(request.handle, request.offset); break;
        case wani::Operation::flush: result = files.flush(request.handle); break;
        case wani::Operation::stream_write: {
            if (request.length > stream_budget) { result.status = WANI_STATUS_QUOTA_EXCEEDED; break; }
            const HANDLE stream = GetStdHandle(request.handle == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
            DWORD written = 0;
            if (!WriteFile(stream, payload.data(), request.length, &written, nullptr)) {
                const DWORD error = GetLastError();
                result.status = error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ? 0xc000014b :
                    error == ERROR_INVALID_HANDLE ? WANI_STATUS_INVALID_HANDLE : 0xc0000001;
            } else {
                result.value = written;
                stream_budget -= written;
            }
            break;
        }
        case wani::Operation::finish: break;
        }
        const auto payload_size = request.operation == wani::Operation::read ||
            request.operation == wani::Operation::directory_query ? result.value :
            request.operation == wani::Operation::file_info && !result.status ? static_cast<std::uint32_t>(sizeof(wani_file_info)) : 0;
        check(!deadline.expired(), "Session deadline exceeded");
        wani::Response response{wani::protocol_magic, WANI_ABI_VERSION, sequence, result.status, result.value, payload_size};
        check(wani::send(response_write.get(), &response, sizeof(response)) &&
            wani::send(response_write.get(), payload.data(), payload_size), "Worker disconnected during response");
        if (request.operation == wani::Operation::finish) {
            check(WaitForSingleObject(child.process.get(), 5000) == WAIT_OBJECT_0, "Worker did not exit");
            DWORD exit_code = 0;
            check(GetExitCodeProcess(child.process.get(), &exit_code) != 0 && exit_code == request.handle,
                "Worker completion status mismatch");
            if (exit_code) {
                std::cerr << "wani: worker failed (code " << exit_code << ")";
                if (request.length) std::cerr << ": " << std::string_view(reinterpret_cast<char*>(payload.data()), request.length);
                std::cerr << '\n';
            }
            return exit_code ? 1 : static_cast<int>(static_cast<std::uint32_t>(request.offset));
        }
    }
}
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wstring_view(argv[1]) == L"--version") {
        std::cout << "WANI 0.3.0 (ABI 1)\n";
        return 0;
    }
    if (argc < 5 || std::wstring_view(argv[1]) != L"run") {
        std::cerr << "Usage: wani run <module.wasm> <input-directory> <output-directory> [options] [-- arguments...]\n"
            "Options: --gas N --memory-mib N --handles N --write-mib N --timeout-ms N\n";
        return 2;
    }
    try {
        Limits limits;
        Arguments arguments;
        arguments.append(argv[2]);
        for (int index = 5; index < argc; index += 2) {
            if (std::wstring_view(argv[index]) == L"--") {
                for (++index; index < argc; ++index) arguments.append(argv[index]);
                break;
            }
            check(index + 1 < argc, "Missing option value");
            const std::wstring_view name = argv[index];
            const std::wstring_view value = argv[index + 1];
            if (name == L"--gas") limits.gas = positive_integer(value, INT64_MAX);
            else if (name == L"--memory-mib") limits.memory_bytes = static_cast<std::uint32_t>(positive_integer(value, 256)) * 1024 * 1024;
            else if (name == L"--handles") limits.handles = static_cast<std::uint32_t>(positive_integer(value, 4096));
            else if (name == L"--write-mib") limits.write_bytes = positive_integer(value, 4096) * 1024 * 1024;
            else if (name == L"--timeout-ms") limits.timeout_ms = static_cast<std::uint32_t>(positive_integer(value, 3600000));
            else throw std::invalid_argument("Unknown option");
        }
        return run(argv[2], argv[3], argv[4], limits, arguments);
    }
    catch (const std::exception& error) {
        std::cerr << "wani: " << error.what() << '\n';
        return 1;
    }
}
