// SPDX-License-Identifier: Apache-2.0
#include "host/process.hpp"
#include "handle.hpp"
#include "native_process.hpp"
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
        check(!wani::host::random_bytes(&cookie, sizeof(cookie)), "Cannot generate worker security cookie");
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

}

namespace wani::host {
std::uint32_t random_bytes(void* buffer, std::uint32_t length)
{
    if (!length) return WANI_STATUS_SUCCESS;
    return static_cast<std::uint32_t>(BCryptGenRandom(nullptr, static_cast<PUCHAR>(buffer), length,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

struct Worker::State {
    UniqueHandle request_read, response_write, job;
    std::optional<Child> child;
    // Destroy cancellation before the child and its job, including on errors.
    std::optional<Deadline> deadline;
    explicit State(std::uint32_t timeout_ms)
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
        job.reset(CreateJobObjectW(nullptr, nullptr));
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
        child.emplace(launch((std::filesystem::path(executable).parent_path() / L"wani-worker.exe").wstring(),
            response_read.get(), request_write.get(), job.get()));
        request_write.reset();
        response_read.reset();
        deadline.emplace(job.get(), timeout_ms);
        check(NtResumeThread(child->thread.get(), nullptr) >= 0, "Cannot resume native worker");
        child->thread.reset();
    }
};

Worker::Worker(std::uint32_t timeout_ms) : state_(std::make_unique<State>(timeout_ms)) {}
Worker::~Worker() = default;
bool Worker::receive(void* buffer, std::uint32_t length) const
{
    return wani::receive(state_->request_read.get(), buffer, length);
}
bool Worker::send(const void* buffer, std::uint32_t length) const
{
    return wani::send(state_->response_write.get(), buffer, length);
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
