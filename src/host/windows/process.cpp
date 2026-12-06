// SPDX-License-Identifier: Apache-2.0
#include "host/process.hpp"
#include "common/protocol.hpp"
#include "handle.hpp"
#include "native_process.hpp"
#include "native.hpp"
#include "nt_io.hpp"
#include <algorithm>
#include <filesystem>
#include <string>
#include <stdexcept>
#include <thread>
#include <atomic>
#include <optional>
#include <cstring>
#include <iterator>
#include <bcrypt.h>
#include <userenv.h>

extern "C" {
__declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR*, void*);
__declspec(dllimport) NTSTATUS NTAPI RtlCreateProcessParametersEx(PRTL_USER_PROCESS_PARAMETERS*,
    PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, void*, PUNICODE_STRING,
    PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, ULONG);
__declspec(dllimport) void NTAPI RtlDestroyProcessParameters(PRTL_USER_PROCESS_PARAMETERS);
__declspec(dllimport) NTSTATUS NTAPI NtResumeThread(HANDLE, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtCreateLowBoxToken(PHANDLE, HANDLE, ACCESS_MASK,
    POBJECT_ATTRIBUTES, PSID, ULONG, PSID_AND_ATTRIBUTES, ULONG, PHANDLE);
__declspec(dllimport) NTSTATUS NTAPI NtQuerySecurityAttributesToken(HANDLE, PCUNICODE_STRING,
    ULONG, void*, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI RtlMultiByteToUnicodeN(PWSTR, ULONG, PULONG, PCCH, ULONG);
__declspec(dllimport) NTSTATUS NTAPI RtlMultiByteToUnicodeSize(PULONG, PCCH, ULONG);
__declspec(dllimport) NTSTATUS NTAPI RtlOemToUnicodeN(PWSTR, ULONG, PULONG, PCCH, ULONG);
__declspec(dllimport) ULONG NTAPI RtlxOemStringToUnicodeSize(const STRING*);
__declspec(dllimport) NTSTATUS NTAPI RtlUnicodeToMultiByteN(PCHAR, ULONG, PULONG, PCWCH, ULONG);
__declspec(dllimport) NTSTATUS NTAPI RtlUnicodeToOemN(PCHAR, ULONG, PULONG, PCWCH, ULONG);
__declspec(dllimport) ULONG NTAPI RtlxUnicodeStringToOemSize(const UNICODE_STRING*);
}

namespace {
using wani::UniqueHandle;
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
struct Child {
    UniqueHandle process, thread;
    Child(UniqueHandle process_handle, UniqueHandle thread_handle)
        : process(std::move(process_handle)), thread(std::move(thread_handle)) {}
    Child(Child&&) noexcept = default;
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

using PackageSid = std::unique_ptr<void, decltype(&FreeSid)>;

PackageSid new_package_sid()
{
    unsigned char random[16];
    check(!wani::host::random_bytes(random, sizeof(random)), "Cannot generate worker package name");
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = L"WANI.";
    for (const auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    PSID sid = nullptr;
    check(SUCCEEDED(DeriveAppContainerSidFromAppContainerName(name.c_str(), &sid)),
        "Cannot derive worker package SID");
    return PackageSid(sid, &FreeSid);
}

UniqueHandle lowbox_token(PSID sid)
{
    HANDLE raw = nullptr;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw) != 0,
        "Cannot open broker token");
    UniqueHandle source(raw);
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    const auto status = NtCreateLowBoxToken(&raw, source.get(), TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_DUPLICATE,
        &attributes, sid, 0, nullptr, 0, nullptr);
    check(status >= 0, "Cannot create worker AppContainer token");
    return UniqueHandle(raw);
}

void verify_lpac_token(HANDLE process, PSID sid)
{
    HANDLE raw = nullptr;
    check(OpenProcessToken(process, TOKEN_QUERY, &raw) != 0, "Cannot open sandboxed process token");
    UniqueHandle token(raw);
    // The token carries the opt-out as a UINT64 security attribute.
    struct SecurityAttribute {
        UNICODE_STRING name;
        USHORT type, reserved;
        ULONG flags, count;
        const ULONG64* values;
    };
    struct SecurityAttributes {
        USHORT version, reserved;
        ULONG count;
        const SecurityAttribute* entries;
    };
    UNICODE_STRING name{};
    RtlInitUnicodeString(&name, L"WIN://NOALLAPPPKG");
    alignas(SecurityAttributes) unsigned char claims[256];
    ULONG required = 0;
    const auto status = NtQuerySecurityAttributesToken(token.get(), &name, 1, claims, sizeof(claims), &required);
    const auto attribute = reinterpret_cast<const SecurityAttributes*>(claims);
    check(status >= 0 && attribute->version == 1 && attribute->count == 1 &&
        attribute->entries->type == 2 /* TOKEN_SECURITY_ATTRIBUTE_TYPE_UINT64 */ &&
        attribute->entries->count == 1 && attribute->entries->values[0] == 1, "Sandbox token requires LPAC");
    DWORD bytes = 0;
    alignas(TOKEN_APPCONTAINER_INFORMATION) unsigned char identity[
        sizeof(TOKEN_APPCONTAINER_INFORMATION) + SECURITY_MAX_SID_SIZE];
    check(GetTokenInformation(token.get(), TokenAppContainerSid, identity, sizeof(identity), &bytes) != 0 &&
        EqualSid(reinterpret_cast<const TOKEN_APPCONTAINER_INFORMATION*>(identity)->TokenAppContainer, sid),
        "Unexpected AppContainer identity");
    TOKEN_GROUPS capabilities{};
    check(GetTokenInformation(token.get(), TokenCapabilities, &capabilities, sizeof(capabilities), &bytes) != 0 &&
        !capabilities.GroupCount, "Unexpected AppContainer capabilities");
    alignas(TOKEN_MANDATORY_LABEL) unsigned char integrity[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    check(GetTokenInformation(token.get(), TokenIntegrityLevel, integrity, sizeof(integrity), &bytes) != 0,
        "Cannot query AppContainer integrity level");
    const auto label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(integrity)->Label.Sid;
    check(*GetSidSubAuthority(label, *GetSidSubAuthorityCount(label) - 1) <= SECURITY_MANDATORY_LOW_RID,
        "Unexpected AppContainer integrity level");
}

class LaunchAttributes {
public:
    explicit LaunchAttributes(DWORD count)
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, count, 0, &size);
        check(size != 0, "Cannot size process attributes");
        storage_ = std::make_unique<unsigned char[]>(size);
        check(InitializeProcThreadAttributeList(get(), count, 0, &size) != 0, "Cannot initialize process attributes");
    }
    ~LaunchAttributes() { DeleteProcThreadAttributeList(get()); }
    LPPROC_THREAD_ATTRIBUTE_LIST get() const { return reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.get()); }
    void set(DWORD_PTR attribute, void* value, std::size_t size)
    {
        check(UpdateProcThreadAttribute(get(), 0, attribute, value, size, nullptr, nullptr) != 0,
            "Cannot set process attribute");
    }
private:
    std::unique_ptr<unsigned char[]> storage_;
};

Child launch(const std::wstring& executable, HANDLE input, HANDLE output, HANDLE job, bool standard)
{
    const auto package = new_package_sid();
    wchar_t system_directory[MAX_PATH];
    const auto system_path_size = GetSystemDirectoryW(system_directory, MAX_PATH);
    check(system_path_size && system_path_size < MAX_PATH, "Cannot locate system directory");
    UNICODE_STRING directory{};
    RtlInitUnicodeString(&directory, system_directory);
    wchar_t environment[2]{};
    // Reserve fixed-width handle fields. Only these two handles are duplicated
    // into the suspended child; no ambient inheritable handles are propagated.
    std::wstring command = L"00000000000000000000 00000000000000000000 00000000000000000000";
    auto create = [&]() -> Child {
        if (standard) {
            const auto token = lowbox_token(package.get());
            DWORD policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
            LaunchAttributes attributes(2);
            attributes.set(PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &policy, sizeof(policy));
            attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof(job));
            STARTUPINFOEXW startup{};
            startup.StartupInfo.cb = sizeof(startup);
            startup.lpAttributeList = attributes.get();
            PROCESS_INFORMATION process{};
            if (!CreateProcessAsUserW(token.get(), executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                environment, system_directory, &startup.StartupInfo, &process))
                throw std::runtime_error("Cannot create standard worker (Windows error " +
                    std::to_string(GetLastError()) + ")");
            return Child{UniqueHandle(process.hProcess), UniqueHandle(process.hThread)};
        }
        const auto token = lowbox_token(package.get());
        UNICODE_STRING image{};
        check(RtlDosPathNameToNtPathName_U(executable.c_str(), &image, nullptr, nullptr) != 0,
            "Cannot convert worker path");
        UNICODE_STRING arguments{};
        arguments.Buffer = const_cast<wchar_t*>(command.data());
        arguments.Length = static_cast<USHORT>(command.size() * sizeof(wchar_t));
        arguments.MaximumLength = arguments.Length;
        PRTL_USER_PROCESS_PARAMETERS parameters = nullptr;
        auto status = RtlCreateProcessParametersEx(&parameters, &image, nullptr, &directory, &arguments,
            environment, nullptr, nullptr, nullptr, nullptr, 1);
        wani::CreateInfo information{};
        information.size = sizeof(information);
        wani::ProcessAttributes process_attributes{};
        process_attributes.size = sizeof(process_attributes);
        process_attributes.attributes[0] = {0x20005 /* image name */, image.Length, image.Buffer, nullptr};
        process_attributes.attributes[1] = {0x20013 /* job list */, sizeof(job), &job, nullptr};
        process_attributes.attributes[2] = {0x60002 /* token */, sizeof(HANDLE), token.get(), nullptr};
        ULONG package_policy = 1; // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
        process_attributes.attributes[3] = {0x20015 /* all application packages policy */,
            sizeof(package_policy), &package_policy, nullptr};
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
        return child;
    };
    auto child = create();
    verify_lpac_token(child.process.get(), package.get());
    HANDLE remote_input = nullptr, remote_output = nullptr;
    check(DuplicateHandle(GetCurrentProcess(), input, child.process.get(), &remote_input, FILE_READ_DATA | SYNCHRONIZE, FALSE, 0) != 0,
        "Cannot transfer worker input handle");
    check(DuplicateHandle(GetCurrentProcess(), output, child.process.get(), &remote_output, FILE_WRITE_DATA | SYNCHRONIZE, FALSE, 0) != 0,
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
        check(!wani::host::random_bytes(&cookie, sizeof(cookie)), "Cannot generate worker security cookie");
        cookie &= UINT64_C(0x0000ffffffffffff);
    } while (!cookie);
    const auto handles = padded(remote_input) + L" " + padded(remote_output) + L" " +
        padded(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(cookie)));
    const auto bytes = handles.size() * sizeof(wchar_t);
    check(remote_parameters.CommandLine.Length == bytes, "Unexpected worker command buffer");
    check(WriteProcessMemory(child.process.get(), remote_parameters.CommandLine.Buffer, handles.data(), bytes, &transferred) != 0 &&
        transferred == bytes, "Cannot initialize worker channel");
    return child;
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

std::filesystem::path sibling(const wchar_t* name)
{
    wchar_t executable[32768];
    const auto size = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
    check(size && size < std::size(executable), "Cannot locate WANI executable");
    return std::filesystem::path(executable).parent_path() / name;
}

UniqueHandle limited_job(SIZE_T memory_bytes, DWORD process_limit = 1)
{
    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    check(static_cast<bool>(job), "Cannot create process job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = process_limit;
    limits.ProcessMemoryLimit = memory_bytes;
    limits.JobMemoryLimit = memory_bytes;
    check(SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != 0,
        "Cannot configure process job limits");
    return job;
}

struct Pipe {
    UniqueHandle read, write;
    explicit Pipe(bool child_reads)
    {
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
        HANDLE input, output;
        check(CreatePipe(&input, &output, &attributes, 65536) != 0, "Cannot create compiler pipe");
        read.reset(input);
        write.reset(output);
        check(SetHandleInformation(child_reads ? output : input, HANDLE_FLAG_INHERIT, 0) != 0,
            "Cannot protect the broker end of the compiler pipe");
    }
};

}

namespace wani::host {
CompiledGuest compile_aot(const std::vector<unsigned char>& module, std::uint32_t timeout_ms, bool code_module)
{
    check(!module.empty() && module.size() <= max_module_bytes, "Module size is outside the supported range");
    const auto compiler = sibling(L"wani-aot.exe");
    const auto directory = compiler.parent_path();
    Pipe input(true), output(false);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    UniqueHandle diagnostics(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &attributes,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    check(static_cast<bool>(diagnostics), "Cannot open compiler diagnostics sink");

    auto job = limited_job(1024 * 1024 * 1024);

    HANDLE inherited[]{input.read.get(), output.write.get(), diagnostics.get()};
    HANDLE job_handle = job.get();
    LaunchAttributes launch_attributes(2);
    launch_attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited));
    launch_attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_handle, sizeof(job_handle));
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    startup.StartupInfo.hStdError = inherited[2];
    startup.lpAttributeList = launch_attributes.get();
    PROCESS_INFORMATION process{};
    wchar_t environment[2]{};
    std::wstring command = L"\"" + compiler.wstring() + L"\"" + (code_module ? L" --code-module" : L"");
    if (!CreateProcessW(compiler.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, environment,
        directory.c_str(), &startup.StartupInfo, &process))
        throw std::runtime_error("Cannot start the AOT compiler (Windows error " + std::to_string(GetLastError()) + ")");
    Child child{UniqueHandle(process.hProcess), UniqueHandle(process.hThread)};
    child.thread.reset();
    input.read.reset();
    output.write.reset();
    diagnostics.reset();
    Deadline deadline(job.get(), timeout_ms);

    const bool sent = wani::send(input.write.get(), module.data(), static_cast<std::uint32_t>(module.size()));
    input.write.reset();
    CompiledGuest guest{};
    const bool has_width = sent && wani::receive(output.read.get(), &guest.address_bits, sizeof(guest.address_bits));
    unsigned char chunk[65536];
    while (has_width) {
        DWORD bytes = 0;
        if (!ReadFile(output.read.get(), chunk, sizeof(chunk), &bytes, nullptr)) {
            check(!deadline.expired(), "AOT compilation deadline exceeded");
            check(GetLastError() == ERROR_BROKEN_PIPE, "Cannot read the AOT compiler output");
            break;
        }
        if (!bytes) break;
        check(bytes <= max_artifact_bytes - guest.artifact.size(), "AOT artifact exceeds the size limit");
        guest.artifact.insert(guest.artifact.end(), chunk, chunk + bytes);
    }
    check(!deadline.expired(), "AOT compilation deadline exceeded");
    check(WaitForSingleObject(child.process.get(), INFINITE) == WAIT_OBJECT_0, "Cannot wait for the AOT compiler");
    check(!deadline.expired(), "AOT compilation deadline exceeded");
    DWORD code = 1;
    check(GetExitCodeProcess(child.process.get(), &code) && !code && has_width && !guest.artifact.empty(),
        "AOT compilation failed");
    check(guest.address_bits == 32 || guest.address_bits == 64, "Invalid AOT address width");
    return guest;
}

struct TranslationCompiler::State {
    Pipe input{true}, output{false};
    UniqueHandle job;
    std::optional<Child> child;
    State(const std::filesystem::path& compiler, const std::filesystem::path& model,
        const std::filesystem::path& cache, std::uint32_t address_bits)
    {
        auto quote = [](const std::wstring& input) {
            std::wstring result = L"\"";
            std::size_t slashes = 0;
            for (const auto character : input) {
                if (character == L'\\') { ++slashes; continue; }
                result.append(character == L'\"' ? slashes * 2 + 1 : slashes, L'\\');
                result += character;
                slashes = 0;
            }
            result.append(slashes * 2, L'\\');
            result += L'\"';
            return result;
        };
        auto command = quote(compiler.wstring()) + L" serve-binary " + quote(model.wstring()) + L" " +
            quote(cache.wstring()) + (address_bits == 64 ? L" wani-native64" : L" standard32");
        HANDLE error_handle = nullptr;
        check(DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_ERROR_HANDLE), GetCurrentProcess(),
            &error_handle, 0, TRUE, DUPLICATE_SAME_ACCESS) != 0, "Cannot inherit translator diagnostics");
        UniqueHandle diagnostics(error_handle);
        job = limited_job(4ull * 1024 * 1024 * 1024, 16);
        HANDLE inherited[]{input.read.get(), output.write.get(), diagnostics.get()};
        HANDLE job_handle = job.get();
        LaunchAttributes launch_attributes(2);
        launch_attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited));
        launch_attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_handle, sizeof(job_handle));
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0];
        startup.StartupInfo.hStdOutput = inherited[1];
        startup.StartupInfo.hStdError = inherited[2];
        startup.lpAttributeList = launch_attributes.get();
        PROCESS_INFORMATION process{};
        const auto directory = compiler.parent_path();
        check(CreateProcessW(compiler.c_str(), command.data(), nullptr, nullptr, TRUE,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, directory.c_str(), &startup.StartupInfo, &process) != 0,
            "Cannot start the host translator");
        child.emplace(UniqueHandle(process.hProcess), UniqueHandle(process.hThread));
        child->thread.reset();
        input.read.reset();
        output.write.reset();
    }
};

TranslationCompiler::TranslationCompiler(const std::filesystem::path& compiler, const std::filesystem::path& model,
    const std::filesystem::path& cache, std::uint32_t address_bits)
    : state_(std::make_unique<State>(compiler, model, cache, address_bits)) {}
TranslationCompiler::~TranslationCompiler() = default;

std::vector<unsigned char> TranslationCompiler::compile(const unsigned char* request,
    std::uint32_t request_bytes, std::uint32_t timeout_ms)
{
    check(request_bytes > 0 && request_bytes <= 32768, "Invalid translation request length");
    Deadline deadline(state_->job.get(), timeout_ms);
    check(wani::send(state_->input.write.get(), &request_bytes, sizeof(request_bytes)) &&
        wani::send(state_->input.write.get(), request, request_bytes), "Cannot send the translation request");
    std::uint32_t bytes = 0;
    check(wani::receive(state_->output.read.get(), &bytes, sizeof(bytes)), "Cannot read the translation response");
    check(bytes > 0 && bytes <= max_module_bytes, "Translated module exceeds the input limit");
    std::vector<unsigned char> module(bytes);
    check(wani::receive(state_->output.read.get(), module.data(), bytes), "Cannot read translated code");
    check(!deadline.expired(), "Host translation deadline exceeded");
    return module;
}

std::uint32_t random_bytes(void* buffer, std::uint32_t length)
{
    if (!length) return WANI_STATUS_SUCCESS;
    return static_cast<std::uint32_t>(BCryptGenRandom(nullptr, static_cast<PUCHAR>(buffer), length,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

std::uint32_t convert_code_page(std::uint32_t encoding, const void* source, std::uint32_t source_bytes,
    void* destination, std::uint32_t capacity, std::uint32_t& result_bytes)
{
    const auto narrow = static_cast<const char*>(source);
    const auto wide = static_cast<const wchar_t*>(source);
    const auto bytes = static_cast<USHORT>(source_bytes);
    ULONG count = 0;
    NTSTATUS status = 0;
    switch (encoding) {
    case WANI_ANSI_TO_UTF16:
        status = capacity ? RtlMultiByteToUnicodeN(static_cast<PWSTR>(destination), capacity, &count, narrow, bytes) :
            RtlMultiByteToUnicodeSize(&count, narrow, bytes);
        break;
    case WANI_OEM_TO_UTF16:
        if (capacity) {
            status = RtlOemToUnicodeN(static_cast<PWSTR>(destination), capacity, &count, narrow, bytes);
        } else {
            const STRING text{bytes, bytes, const_cast<char*>(narrow)};
            count = RtlxOemStringToUnicodeSize(&text) - sizeof(wchar_t);
        }
        break;
    case WANI_UTF16_TO_ANSI:
        status = capacity ? RtlUnicodeToMultiByteN(static_cast<PCHAR>(destination), capacity, &count, wide, bytes) :
            RtlUnicodeToMultiByteSize(&count, const_cast<wchar_t*>(wide), bytes);
        break;
    case WANI_UTF16_TO_OEM:
        if (capacity) {
            status = RtlUnicodeToOemN(static_cast<PCHAR>(destination), capacity, &count, wide, bytes);
        } else {
            const UNICODE_STRING text{bytes, bytes, const_cast<wchar_t*>(wide)};
            count = RtlxUnicodeStringToOemSize(&text) - 1;
        }
        break;
    default:
        return WANI_STATUS_INVALID_PARAMETER;
    }
    // OEM conversion can return a warning with a valid converted prefix.
    if (capacity && static_cast<std::uint32_t>(status) == WANI_STATUS_BUFFER_OVERFLOW) status = 0;
    if (!status && capacity && count > capacity) return 0xc0000023u; // STATUS_BUFFER_TOO_SMALL
    if (!status) result_bytes = count;
    return static_cast<std::uint32_t>(status);
}

struct Worker::State {
    UniqueHandle request_read, response_write, job;
    std::optional<Child> child;
    // Destroy cancellation before the child and its job, including on errors.
    std::optional<Deadline> deadline;
    explicit State(std::uint32_t timeout_ms, std::uint32_t address_bits)
    {
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
        HANDLE first = nullptr, second = nullptr;
        check(CreatePipe(&first, &second, &attributes, 65536) != 0, "Cannot create request pipe");
        request_read.reset(first);
        UniqueHandle request_write(second);
        check(SetHandleInformation(request_read.get(), HANDLE_FLAG_INHERIT, 0) != 0, "Cannot protect broker pipe");
        check(CreatePipe(&first, &second, &attributes, 65536) != 0, "Cannot create response pipe");
        UniqueHandle response_read(first);
        response_write.reset(second);
        check(SetHandleInformation(response_write.get(), HANDLE_FLAG_INHERIT, 0) != 0, "Cannot protect broker pipe");
        job = limited_job(512 * 1024 * 1024);
        child.emplace(launch(sibling(address_bits == 32 ? L"wani-worker32.exe" : L"wani-worker.exe").wstring(),
            response_read.get(), request_write.get(), job.get(), address_bits == 32));
        request_write.reset();
        response_read.reset();
        deadline.emplace(job.get(), timeout_ms);
        check(NtResumeThread(child->thread.get(), nullptr) >= 0, "Cannot resume native worker");
        child->thread.reset();
    }
};

Worker::Worker(std::uint32_t timeout_ms, std::uint32_t address_bits) : state_(std::make_unique<State>(timeout_ms, address_bits)) {}
Worker::~Worker() = default;
bool Worker::receive(void* buffer, std::uint32_t length) const
{
    return wani::receive(state_->request_read.get(), buffer, length);
}
bool Worker::send(const void* buffer, std::uint32_t length) const
{
    return wani::send(state_->response_write.get(), buffer, length);
}
std::uint32_t Worker::grant_read_only_section(const Object& section, std::uint64_t& worker_handle) const
{
    HANDLE handle = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), NativeAccess::get(section), state_->child->process.get(),
        &handle, SECTION_MAP_READ, FALSE, 0))
        return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
    worker_handle = reinterpret_cast<std::uintptr_t>(handle);
    return WANI_STATUS_SUCCESS;
}
bool Worker::expired() const noexcept { return state_->deadline->expired(); }
std::uint32_t Worker::wait() const
{
    const auto process = state_->child->process.get();
    check(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0, "Worker did not exit");
    DWORD status = 0;
    check(GetExitCodeProcess(process, &status) != 0, "Cannot read worker completion status");
    return status;
}

namespace {
std::uint32_t win32_status(DWORD error)
{
    return error ? WANI_STATUS_WIN32 | (error & UINT16_MAX) : WANI_STATUS_SUCCESS;
}

std::uint32_t last_error_status()
{
    const auto status = win32_status(GetLastError());
    return status ? status : 0xc0000001u; // STATUS_UNSUCCESSFUL
}

bool unpack_dynamic_zone(const wani_time_zone& zone, DYNAMIC_TIME_ZONE_INFORMATION& info)
{
    const auto end = std::end(zone.key_name);
    const auto terminator = std::find(std::begin(zone.key_name), end, 0);
    if (terminator == end ||
        std::any_of(std::begin(zone.key_name), terminator, [](std::uint16_t ch) { return ch == '\\' || ch == '/'; }))
        return false;
    std::memcpy(&info, &zone, offsetof(wani_time_zone, reserved));
    return true;
}

void clear_zone_name_tails(wani_time_zone& zone)
{
    // The native display APIs may write only through each name's terminator.
    const auto clear_tail = [](auto& name) {
        const auto end = std::end(name);
        std::fill(std::find(std::begin(name), end, 0), end, std::uint16_t{0});
    };
    clear_tail(zone.standard_name);
    clear_tail(zone.daylight_name);
    clear_tail(zone.key_name);
}
}

std::uint32_t display_time_zone(bool dynamic, wani_time_zone& result)
{
    static_assert(sizeof(TIME_ZONE_INFORMATION) == offsetof(wani_time_zone, key_name));
    static_assert(sizeof(DYNAMIC_TIME_ZONE_INFORMATION) == offsetof(wani_time_zone, active_rule) &&
        offsetof(DYNAMIC_TIME_ZONE_INFORMATION, DynamicDaylightTimeDisabled) ==
            offsetof(wani_time_zone, dynamic_daylight_disabled));
    if (dynamic) {
        DYNAMIC_TIME_ZONE_INFORMATION info{};
        result.active_rule = GetDynamicTimeZoneInformation(&info);
        std::memcpy(&result, &info, offsetof(wani_time_zone, reserved));
    } else {
        TIME_ZONE_INFORMATION info{};
        result.active_rule = GetTimeZoneInformation(&info);
        std::memcpy(&result, &info, sizeof(info));
    }
    clear_zone_name_tails(result);
    return result.active_rule == TIME_ZONE_ID_INVALID ? 0xc0000001u /* STATUS_UNSUCCESSFUL */ : WANI_STATUS_SUCCESS;
}

std::uint32_t lookup_time_zone(std::uint32_t kind, std::uint32_t index_or_year, const wani_time_zone& zone, void* result)
{
    DYNAMIC_TIME_ZONE_INFORMATION info{};
    if (kind == WANI_ZONE_ENUMERATE) {
        const DWORD error = EnumDynamicTimeZoneInformation(index_or_year, &info);
        if (error) return win32_status(error);
        wani_time_zone entry{};
        std::memcpy(&entry, &info, offsetof(wani_time_zone, reserved));
        clear_zone_name_tails(entry);
        std::memcpy(result, &entry, sizeof(entry));
        return WANI_STATUS_SUCCESS;
    }

    const bool current = kind == WANI_ZONE_CURRENT_YEAR_RULES;
    if (!current && !unpack_dynamic_zone(zone, info)) return WANI_STATUS_INVALID_PARAMETER;
    if (kind == WANI_ZONE_EFFECTIVE_YEARS) {
        DWORD first, last;
        const DWORD error = GetDynamicTimeZoneInformationEffectiveYears(&info, &first, &last);
        if (error) return win32_status(error);
        const wani_zone_years years{first, last};
        std::memcpy(result, &years, sizeof(years));
        return WANI_STATUS_SUCCESS;
    }

    TIME_ZONE_INFORMATION rules{};
    SetLastError(ERROR_SUCCESS);
    if (!GetTimeZoneInformationForYear(static_cast<USHORT>(index_or_year), current ? nullptr : &info, &rules))
        return last_error_status();
    wani_time_zone entry{};
    std::memcpy(&entry, &rules, sizeof(rules));
    clear_zone_name_tails(entry);
    std::memcpy(result, &entry, sizeof(rules));
    return WANI_STATUS_SUCCESS;
}

std::uint32_t convert_calendar(std::uint32_t mode, const wani_calendar_time& input,
    const wani_time_zone& zone, wani_calendar_time& result)
{
    static_assert(sizeof(SYSTEMTIME) == sizeof(input) && offsetof(SYSTEMTIME, wDay) == offsetof(wani_calendar_time, day));
    SYSTEMTIME source, converted{};
    std::memcpy(&source, &input, sizeof(source));
    const bool explicit_zone = (mode & WANI_CALENDAR_EXPLICIT_ZONE) != 0;
    const bool to_utc = (mode & WANI_CALENDAR_TO_UTC) != 0;
    BOOL success;
    SetLastError(ERROR_SUCCESS);
    if (mode & WANI_CALENDAR_DYNAMIC) {
        DYNAMIC_TIME_ZONE_INFORMATION info{};
        if (explicit_zone && !unpack_dynamic_zone(zone, info)) return WANI_STATUS_INVALID_PARAMETER;
        success = to_utc ? TzSpecificLocalTimeToSystemTimeEx(explicit_zone ? &info : nullptr, &source, &converted)
                         : SystemTimeToTzSpecificLocalTimeEx(explicit_zone ? &info : nullptr, &source, &converted);
    } else {
        TIME_ZONE_INFORMATION info{};
        if (explicit_zone) std::memcpy(&info, &zone, sizeof(info));
        success = to_utc ? TzSpecificLocalTimeToSystemTime(explicit_zone ? &info : nullptr, &source, &converted)
                         : SystemTimeToTzSpecificLocalTime(explicit_zone ? &info : nullptr, &source, &converted);
    }
    if (!success) return last_error_status();
    std::memcpy(&result, &converted, sizeof(result));
    return WANI_STATUS_SUCCESS;
}
}
