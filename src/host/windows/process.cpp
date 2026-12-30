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
#include <shellapi.h>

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

Child launch(const std::wstring& executable, HANDLE input, HANDLE output, HANDLE job, bool standard, HANDLE family_job)
{
    HANDLE jobs[]{family_job, job};
    auto* job_list = family_job ? jobs : &job;
    const auto job_bytes = family_job ? sizeof(jobs) : sizeof(job);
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
            attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, job_list, job_bytes);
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
        process_attributes.attributes[1] = {0x20013 /* job list */, job_bytes, job_list, nullptr};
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
    Deadline(HANDLE job, DWORD milliseconds, std::shared_ptr<wani::host::Cancellation> cancellation = nullptr,
        bool interrupt_io = true) : stop_(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        check(static_cast<bool>(stop_), "Cannot create deadline event");
        HANDLE thread = nullptr;
        check(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
            &thread, THREAD_TERMINATE, FALSE, 0) != 0, "Cannot acquire broker thread handle");
        thread_.reset(thread);
        watcher_ = std::thread([this, job, milliseconds, cancellation = std::move(cancellation), interrupt_io] {
            const auto deadline = GetTickCount64() + milliseconds;
            for (;;) {
                if (WaitForSingleObject(stop_.get(), 10) != WAIT_TIMEOUT) return;
                const bool cancelled = cancellation && cancellation->cancelled();
                const bool expired = GetTickCount64() >= deadline;
                if (!cancelled && !expired) continue;
                expired_.store(expired);
                if (expired && cancellation) cancellation->cancel(15);
                TerminateJobObject(job, cancelled ? cancellation->code() : 15);
                // Cancellation must cover a request that starts just after a
                // previous cancellation. Keep cancelling until the owner stops.
                do { if (interrupt_io) CancelSynchronousIo(thread_.get()); }
                while (WaitForSingleObject(stop_.get(), 10) == WAIT_TIMEOUT);
                return;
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

struct ConsoleTarget {
    HANDLE events[2];
    ConsoleTarget* next = nullptr;
};
SRWLOCK console_targets_lock = SRWLOCK_INIT;
ConsoleTarget* console_targets = nullptr;

BOOL WINAPI forward_console_event(DWORD event)
{
    return wani::host::ConsoleEvents::broadcast(event);
}

}
namespace wani::host {
struct ConsoleEvents::State {
    State()
    {
        first_.reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        second_.reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        check(first_ && second_, "Cannot create console event channel");
        target_.events[0] = first_.get();
        target_.events[1] = second_.get();
        AcquireSRWLockExclusive(&console_targets_lock);
        const bool registered = console_targets || SetConsoleCtrlHandler(forward_console_event, TRUE);
        if (registered) { target_.next = console_targets; console_targets = &target_; }
        ReleaseSRWLockExclusive(&console_targets_lock);
        check(registered, "Cannot register console event source");
    }
    ~State()
    {
        AcquireSRWLockExclusive(&console_targets_lock);
        auto** link = &console_targets;
        while (*link != &target_) link = &(*link)->next;
        *link = target_.next;
        if (!console_targets) SetConsoleCtrlHandler(forward_console_event, FALSE);
        ReleaseSRWLockExclusive(&console_targets_lock);
    }
    void transfer(HANDLE process, std::uint64_t (&events)[2]) const
    {
        for (unsigned i = 0; i < 2; ++i) {
            HANDLE remote = nullptr;
            check(DuplicateHandle(GetCurrentProcess(), target_.events[i], process, &remote,
                SYNCHRONIZE, FALSE, 0) != 0, "Cannot transfer console event channel");
            events[i] = reinterpret_cast<std::uintptr_t>(remote);
        }
    }
    UniqueHandle first_, second_;
    ConsoleTarget target_{};
};

ConsoleEvents::ConsoleEvents() : state_(std::make_unique<State>()) {}
ConsoleEvents::~ConsoleEvents() = default;
void ConsoleEvents::transfer(void* process, std::uint64_t (&events)[2]) const { state_->transfer(process, events); }
bool ConsoleEvents::broadcast(std::uint32_t event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return false;
    AcquireSRWLockShared(&console_targets_lock);
    const bool handled = console_targets != nullptr;
    for (auto* target = console_targets; target; target = target->next)
        SetEvent(target->events[event == CTRL_BREAK_EVENT]);
    ReleaseSRWLockShared(&console_targets_lock);
    return handled;
}
}
namespace {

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
struct ProcessGroup::State {
    UniqueHandle job;
    State(std::uint64_t bytes, std::uint32_t processes) : job(limited_job(static_cast<SIZE_T>(bytes), processes)) {}
};
ProcessGroup::ProcessGroup(std::uint64_t bytes, std::uint32_t processes)
    : state_(std::make_unique<State>(bytes, processes)) {}
ProcessGroup::~ProcessGroup() = default;
void* ProcessGroup::native_handle() const { return state_->job.get(); }
ProcessGroupStats ProcessGroup::statistics() const
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    check(QueryInformationJobObject(state_->job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) &&
        QueryInformationJobObject(state_->job.get(), JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), nullptr),
        "Cannot query process-family job accounting");
    return {limits.JobMemoryLimit, limits.PeakJobMemoryUsed, accounting.TotalProcesses, accounting.ActiveProcesses};
}

CompiledGuest compile_aot(const std::vector<unsigned char>& module, std::uint32_t timeout_ms, bool code_module,
    std::shared_ptr<Cancellation> cancellation, std::shared_ptr<ProcessGroup> group)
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
    HANDLE jobs[]{group ? group->native_handle() : nullptr, job_handle};
    LaunchAttributes launch_attributes(2);
    launch_attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited));
    launch_attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, group ? jobs : &job_handle, group ? sizeof(jobs) : sizeof(job_handle));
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
    Deadline deadline(job.get(), timeout_ms, std::move(cancellation));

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
    guest.creates_processes = (guest.address_bits & 0x100) != 0;
    guest.address_bits &= ~0x100u;
    check(guest.address_bits == 32 || guest.address_bits == 64, "Invalid AOT address width");
    return guest;
}

struct TranslationCompiler::State {
    Pipe input{true}, output{false}, diagnostics{false};
    UniqueHandle job;
    std::optional<Child> child;
    std::string errors;
    std::thread error_reader;
    std::shared_ptr<Cancellation> cancellation;
    ~State()
    {
        if (job) TerminateJobObject(job.get(), 15);
        child.reset();
        if (error_reader.joinable()) error_reader.join();
    }
    State(const std::filesystem::path& compiler, const std::filesystem::path& model,
        const std::filesystem::path& cache, std::uint32_t address_bits, std::shared_ptr<Cancellation> cancel,
        const std::shared_ptr<ProcessGroup>& group)
        : cancellation(std::move(cancel))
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
        job = limited_job(4ull * 1024 * 1024 * 1024, 16);
        HANDLE inherited[]{input.read.get(), output.write.get(), diagnostics.write.get()};
        HANDLE job_handle = job.get();
        HANDLE jobs[]{group ? group->native_handle() : nullptr, job_handle};
        LaunchAttributes launch_attributes(2);
        launch_attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited));
        launch_attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, group ? jobs : &job_handle, group ? sizeof(jobs) : sizeof(job_handle));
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
        diagnostics.write.reset();
        error_reader = std::thread([this] {
            char buffer[4096];
            DWORD bytes;
            while (ReadFile(diagnostics.read.get(), buffer, sizeof(buffer), &bytes, nullptr) && bytes)
                errors.append(buffer, (std::min)(static_cast<std::size_t>(bytes), 32768 - errors.size()));
        });
    }
};

TranslationCompiler::TranslationCompiler(const std::filesystem::path& compiler, const std::filesystem::path& model,
    const std::filesystem::path& cache, std::uint32_t address_bits, std::shared_ptr<Cancellation> cancellation,
    std::shared_ptr<ProcessGroup> group)
    : state_(std::make_unique<State>(compiler, model, cache, address_bits, std::move(cancellation), group)) {}
TranslationCompiler::~TranslationCompiler() = default;

std::vector<unsigned char> TranslationCompiler::compile(const unsigned char* request,
    std::uint32_t request_bytes, std::uint32_t timeout_ms)
{
    check(request_bytes > 0 && request_bytes <= 32768, "Invalid translation request length");
    Deadline deadline(state_->job.get(), timeout_ms, state_->cancellation);
    check(wani::send(state_->input.write.get(), &request_bytes, sizeof(request_bytes)) &&
        wani::send(state_->input.write.get(), request, request_bytes), "Cannot send the translation request");
    auto module = response();
    check(!deadline.expired(), "Host translation deadline exceeded");
    return module;
}

std::vector<unsigned char> TranslationCompiler::compile_image(const std::vector<unsigned char>& image,
    std::string_view name, std::uint32_t timeout_ms)
{
    check(!image.empty() && image.size() <= max_module_bytes - 1028 && !name.empty() && name.size() <= 1024,
        "Invalid child image request size");
    Deadline deadline(state_->job.get(), timeout_ms, state_->cancellation);
    const auto length = 0x80000000u | static_cast<std::uint32_t>(4 + name.size() + image.size());
    const auto name_bytes = static_cast<std::uint32_t>(name.size());
    check(wani::send(state_->input.write.get(), &length, sizeof(length)) &&
        wani::send(state_->input.write.get(), &name_bytes, sizeof(name_bytes)) &&
        wani::send(state_->input.write.get(), name.data(), name_bytes) &&
        wani::send(state_->input.write.get(), image.data(), static_cast<std::uint32_t>(image.size())),
        "Cannot send the child image request");
    auto module = response();
    check(!deadline.expired(), "Child image compilation deadline exceeded");
    return module;
}

std::vector<unsigned char> TranslationCompiler::response()
{
    std::uint32_t bytes = 0;
    if (!wani::receive(state_->output.read.get(), &bytes, sizeof(bytes))) {
        if (state_->error_reader.joinable()) state_->error_reader.join();
        DWORD code = 0;
        GetExitCodeProcess(state_->child->process.get(), &code);
        throw std::runtime_error("Cannot read the translation response (compiler exit " + std::to_string(code) + "): " + state_->errors);
    }
    if (bytes & 0x80000000u) {
        bytes &= 0x7fffffffu;
        check(bytes > 0 && bytes <= 32768, "Invalid translation error length");
        std::string message(bytes, '\0');
        check(wani::receive(state_->output.read.get(), message.data(), bytes), "Cannot read the translation error");
        throw std::runtime_error("Host translation failed: " + message);
    }
    check(bytes > 0 && bytes <= max_module_bytes, "Translated module exceeds the input limit");
    std::vector<unsigned char> module(bytes);
    check(wani::receive(state_->output.read.get(), module.data(), bytes), "Cannot read translated code");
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
    ConsoleEvents console;
    Object completion;
    std::uint64_t console_handles[2]{};
    std::shared_ptr<Cancellation> cancellation;
    ULONGLONG deadline_at;
    explicit State(std::uint32_t timeout_ms, std::uint32_t address_bits, std::shared_ptr<Cancellation> cancel,
        const std::shared_ptr<ProcessGroup>& group, const std::filesystem::path& native_image)
        : cancellation(std::move(cancel)), deadline_at(GetTickCount64() + timeout_ms)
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
        const auto image = native_image.empty() ?
            sibling(address_bits == 32 ? L"wani-worker32.exe" : L"wani-worker.exe") :
            native_image == L"wani-worker-pe.exe" ? sibling(L"wani-worker-pe.exe") : native_image;
        child.emplace(launch(image.wstring(), response_read.get(), request_write.get(), job.get(),
            address_bits == 32 || !native_image.empty(), group ? group->native_handle() : nullptr));
        console.transfer(child->process.get(), console_handles);
        request_write.reset();
        response_read.reset();
        deadline.emplace(job.get(), timeout_ms, cancellation, false);
        check(NtResumeThread(child->thread.get(), nullptr) >= 0, "Cannot resume native worker");
        child->thread.reset();
    }
};

Worker::Worker(std::uint32_t timeout_ms, std::uint32_t address_bits, std::shared_ptr<Cancellation> cancellation,
    std::shared_ptr<ProcessGroup> group, const std::filesystem::path& native_image)
    : state_(std::make_unique<State>(timeout_ms, address_bits, std::move(cancellation), group, native_image)) {}
Worker::~Worker() = default;
void Worker::bind_service_thread()
{
    state_->deadline.reset();
    const auto now = GetTickCount64();
    const auto remaining = state_->deadline_at > now ? state_->deadline_at - now : 1;
    state_->deadline.emplace(state_->job.get(), static_cast<DWORD>(remaining), state_->cancellation);
}
std::uint32_t Worker::process_id() const { return GetProcessId(state_->child->process.get()); }
void Worker::terminate(std::uint32_t code) const { TerminateJobObject(state_->job.get(), code); }
bool Worker::receive(void* buffer, std::uint32_t length) const
{
    return wani::receive(state_->request_read.get(), buffer, length);
}
bool Worker::send(const void* buffer, std::uint32_t length) const
{
    return wani::send(state_->response_write.get(), buffer, length);
}
const Object& Worker::async_event(std::uint64_t& handle) const
{
    HANDLE event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    check(event != nullptr, "Cannot create the asynchronous I/O event");
    state_->completion = NativeAccess::adopt(event);
    HANDLE remote = nullptr;
    check(DuplicateHandle(GetCurrentProcess(), event, state_->child->process.get(), &remote,
        SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, 0) != 0, "Cannot grant the asynchronous I/O event");
    handle = reinterpret_cast<std::uint64_t>(remote);
    return state_->completion;
}

void Worker::console_events(std::uint64_t (&events)[2]) const
{
    std::copy(std::begin(state_->console_handles), std::end(state_->console_handles), events);
}
std::uint32_t Worker::grant_wait(const Object& object, std::uint32_t kind, std::uint64_t& worker_handle) const
{
    DWORD access = SYNCHRONIZE;
    switch (kind) {
    case 0: break; // Child completion is wait-only.
    case WANI_MUTANT_CREATE: access |= 1 /* MUTANT_QUERY_STATE */; break;
    case WANI_TIMER_CREATE: access |= TIMER_MODIFY_STATE | TIMER_QUERY_STATE; break;
    case WANI_EVENT_CREATE: access |= EVENT_MODIFY_STATE | 1; break;
    case WANI_SEMAPHORE_CREATE: access |= SEMAPHORE_MODIFY_STATE | 1; break;
    default: return WANI_STATUS_INVALID_PARAMETER;
    }
    HANDLE handle = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), NativeAccess::get(object), state_->child->process.get(),
        &handle, access, FALSE, 0)) return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
    worker_handle = reinterpret_cast<std::uintptr_t>(handle);
    return 0;
}

std::uint32_t Worker::grant_section(const Object& section, bool writable, std::uint64_t& worker_handle) const
{
    HANDLE handle = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), NativeAccess::get(section), state_->child->process.get(),
        &handle, SECTION_MAP_READ | (writable ? SECTION_MAP_WRITE : 0), FALSE, 0))
        return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
    worker_handle = reinterpret_cast<std::uintptr_t>(handle);
    return WANI_STATUS_SUCCESS;
}
void Worker::grant_trace(const std::filesystem::path& path, std::uint64_t& worker_handle) const
{
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(file != INVALID_HANDLE_VALUE, "Cannot create the NTAPI trace output file");
    HANDLE remote = nullptr;
    const BOOL duplicated = DuplicateHandle(GetCurrentProcess(), file, state_->child->process.get(),
        &remote, FILE_APPEND_DATA | SYNCHRONIZE, FALSE, 0);
    CloseHandle(file);
    check(duplicated != 0, "Cannot grant the NTAPI trace output handle");
    worker_handle = reinterpret_cast<std::uint64_t>(remote);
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

namespace wani::host {
std::string utf8(std::u16string_view value)
{
    if (value.empty()) return {};
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, reinterpret_cast<const wchar_t*>(value.data()),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!bytes) throw std::invalid_argument("Invalid child UTF-16 text");
    std::string result(bytes, 0);
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, reinterpret_cast<const wchar_t*>(value.data()), static_cast<int>(value.size()),
        result.data(), bytes, nullptr, nullptr)) throw std::invalid_argument("Invalid child UTF-16 text");
    return result;
}

bool split_command_line(const std::u16string& command, std::vector<char>& arguments, std::uint32_t& count)
{
    int length = 0;
    auto values = CommandLineToArgvW(reinterpret_cast<const wchar_t*>(command.c_str()), &length);
    if (!values) return false;
    std::unique_ptr<wchar_t*, decltype(&LocalFree)> storage(values, LocalFree);
    for (int i = 0; i < length; ++i) {
        const auto value = utf8(reinterpret_cast<const char16_t*>(values[i]));
        arguments.insert(arguments.end(), value.begin(), value.end());
        arguments.push_back(0);
    }
    count = static_cast<std::uint32_t>(length);
    return true;
}
}
