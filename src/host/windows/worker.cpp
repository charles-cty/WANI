// SPDX-License-Identifier: Apache-2.0
#include "host/worker.hpp"
#include "host/smbios.hpp"
#include "host/processor_info.hpp"
#include "native.hpp"
#include <winternl.h>
#include <intrin.h>
#include <cstring>
#include <stdlib.h>

static_assert(sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION) == 32);
static_assert(sizeof(GROUP_AFFINITY) == 16 && sizeof(PROCESSOR_GROUP_INFO) == 48);
static_assert(offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor.GroupMask) == 32);
static_assert(offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache.GroupMask) == 40);
static_assert(offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group.GroupInfo) == 32);

extern "C" IMAGE_DOS_HEADER __ImageBase;
extern "C" __declspec(dllimport) LONG NTAPI RtlCompareUnicodeStrings(PCWCH, SIZE_T, PCWCH, SIZE_T, BOOLEAN);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryPerformanceCounter(PLARGE_INTEGER, PLARGE_INTEGER);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQuerySystemInformationEx(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PVOID, ULONG, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtPowerInformation(ULONG, PVOID, ULONG, PVOID, ULONG);
#include "common/native_bridge.h"
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtDelayExecution(BOOLEAN, const LARGE_INTEGER*);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtYieldExecution();
extern "C" __declspec(dllimport) LONGLONG NTAPI RtlGetSystemTimePrecise();
extern "C" __declspec(dllimport) ULONGLONG NTAPI RtlGetInterruptTimePrecise(PULONGLONG);
extern "C" __declspec(dllimport) BOOLEAN NTAPI RtlQueryUnbiasedInterruptTime(PULONGLONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI RtlSystemTimeToLocalTime(const LARGE_INTEGER*, PLARGE_INTEGER);
extern "C" __declspec(dllimport) NTSTATUS NTAPI RtlUTF8ToUnicodeN(PWSTR, ULONG, PULONG, PCCH, ULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI RtlUnicodeToUTF8N(PCHAR, ULONG, PULONG, PCWCH, ULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtSetEvent(HANDLE, PLONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtWaitForMultipleObjects(ULONG, HANDLE*, ULONG, BOOLEAN, const LARGE_INTEGER*);
bool initialize_heap();
void destroy_heap();

namespace {
HANDLE console_events[3]{};
bool native_modules_only(PEB* peb)
{
    unsigned images = 0, libraries = 0;
    const auto head = &peb->Ldr->InMemoryOrderModuleList;
    for (auto entry = head->Flink; entry != head; entry = entry->Flink) {
        const auto module = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (module->DllBase == &__ImageBase) { ++images; continue; }
        const auto& name = module->FullDllName;
        const auto length = name.Length / sizeof(wchar_t);
        if (length < 9) return false;
        for (unsigned index = 0; index < 9; ++index) {
            wchar_t character = name.Buffer[length - 9 + index];
            if (character >= L'A' && character <= L'Z') character += L'a' - L'A';
            if (character != L"ntdll.dll"[index]) return false;
        }
        ++libraries;
    }
    return images == 1 && libraries == 1;
}

bool parse_handles(const UNICODE_STRING& command, wani::host::Channel& channel)
{
    const auto count = command.Length / sizeof(wchar_t);
    unsigned index = 0;
    std::uintptr_t handles[2]{};
    for (unsigned endpoint = 0; endpoint < 2; ++endpoint) {
        std::uintptr_t value = 0;
        const auto begin = index;
        while (index < count && command.Buffer[index] >= L'0' && command.Buffer[index] <= L'9') {
            const auto digit = static_cast<unsigned>(command.Buffer[index++] - L'0');
            if (value > (UINTPTR_MAX - digit) / 10) return false;
            value = value * 10 + digit;
        }
        if (begin == index || !value) return false;
        handles[endpoint] = value;
        if (endpoint == 0) {
            if (index >= count || command.Buffer[index++] != L' ') return false;
        }
    }
    // The bootstrap has already validated the final 20-digit security cookie.
    if (index != 41 || count != 62 || command.Buffer[index] != L' ') return false;
    wani::host::NativeAccess::bind(channel, reinterpret_cast<HANDLE>(handles[0]),
        reinterpret_cast<HANDLE>(handles[1]));
    return true;
}

}

namespace wani::host {
std::uint32_t initialize_console_events(const std::uint64_t (&events)[2])
{
    if (!events[0] || !events[1]) return WANI_STATUS_INVALID_HANDLE;
    HANDLE stop = nullptr;
    const auto status = NtCreateEvent(&stop, SYNCHRONIZE | EVENT_MODIFY_STATE, nullptr, 0, FALSE);
    if (status < 0) return static_cast<std::uint32_t>(status);
    console_events[0] = stop;
    console_events[1] = reinterpret_cast<HANDLE>(events[0]);
    console_events[2] = reinterpret_cast<HANDLE>(events[1]);
    return 0;
}
std::uint32_t async_notify(std::uint64_t value, std::uint32_t action)
{
    HANDLE event = reinterpret_cast<HANDLE>(value);
    if (!event || action > WANI_ASYNC_WAIT_PIPE) return WANI_STATUS_INVALID_PARAMETER;
    if (action == WANI_ASYNC_WAKE) return static_cast<std::uint32_t>(NtSetEvent(event, nullptr));
    LARGE_INTEGER timeout{};
    timeout.QuadPart = -10000;
    return static_cast<std::uint32_t>(NtWaitForMultipleObjects(1, &event, 1, FALSE,
        action == WANI_ASYNC_WAIT_PIPE ? &timeout : nullptr));
}

std::uint32_t wait_console_event(std::uint32_t& event)
{
    if (!console_events[0]) return 0xc00000bbu;
    const auto status = NtWaitForMultipleObjects(3, console_events, 1, FALSE, nullptr);
    if (!status) return 0xc0000120u;
    if (status == 1 || status == 2) { event = status - 1; return 0; }
    return static_cast<std::uint32_t>(status);
}
std::uint32_t stop_console_events()
{
    return console_events[0] ? static_cast<std::uint32_t>(NtSetEvent(console_events[0], nullptr)) : 0;
}
bool initialize_worker(Channel& channel)
{
    const auto peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#ifndef WANI_STANDARD_RUNTIME
    if (!native_modules_only(peb)) return false;
#endif
    return parse_handles(peb->ProcessParameters->CommandLine, channel) && initialize_heap();
}
bool worker_modules_valid()
{
#ifdef WANI_STANDARD_RUNTIME
    // The standard worker permits the dependencies of upstream Wasmtime.
    return true;
#else
    return native_modules_only(reinterpret_cast<PEB*>(__readgsqword(0x60)));
#endif
}

std::uint32_t current_process_id(std::uint32_t& id)
{
    PROCESS_BASIC_INFORMATION info{};
    const auto status = NtQueryInformationProcess(reinterpret_cast<HANDLE>(-1), ProcessBasicInformation,
        &info, sizeof(info), nullptr);
    if (!status) id = static_cast<std::uint32_t>(info.UniqueProcessId);
    return static_cast<std::uint32_t>(status);
}

std::uint32_t current_process_times(wani_process_times& times)
{
    constexpr auto process_times = static_cast<PROCESSINFOCLASS>(4);
    struct Times { LARGE_INTEGER creation, exit, kernel, user; } info{};
    static_assert(sizeof(info) == 32);
    const auto status = NtQueryInformationProcess(reinterpret_cast<HANDLE>(-1), process_times,
        &info, sizeof(info), nullptr);
    if (!status) times = {info.creation.QuadPart, info.kernel.QuadPart, info.user.QuadPart};
    return static_cast<std::uint32_t>(status);
}

std::uint32_t current_process_cycles(wani_process_cycles& cycles)
{
    constexpr auto process_cycle_time = static_cast<PROCESSINFOCLASS>(38);
    struct CycleTime { ULONGLONG accumulated_cycles, current_cycle_count; } info{};
    static_assert(sizeof(info) == 16);
    const auto status = NtQueryInformationProcess(reinterpret_cast<HANDLE>(-1), process_cycle_time,
        &info, sizeof(info), nullptr);
    if (!status) cycles = {info.accumulated_cycles, info.current_cycle_count};
    return static_cast<std::uint32_t>(status);
}

std::uint32_t yield_thread()
{
    return static_cast<std::uint32_t>(NtYieldExecution());
}

std::uint32_t read_clock(std::uint32_t clock, wani_clock_reading& result)
{
    LARGE_INTEGER ticks{}, rate{};
    NTSTATUS status = 0;
    switch (clock) {
    case WANI_CLOCK_REALTIME:
        status = NtQuerySystemTime(&ticks);
        rate.QuadPart = 10000000;
        break;
    case WANI_CLOCK_REALTIME_PRECISE:
        ticks.QuadPart = RtlGetSystemTimePrecise();
        rate.QuadPart = 10000000;
        break;
    case WANI_CLOCK_MONOTONIC:
        status = NtQueryPerformanceCounter(&ticks, &rate);
        break;
    case WANI_CLOCK_UPTIME: {
        ULONGLONG counter;
        ticks.QuadPart = static_cast<LONGLONG>(RtlGetInterruptTimePrecise(&counter));
        rate.QuadPart = 10000000;
        break;
    }
    case WANI_CLOCK_ACTIVE_UPTIME: {
        ULONGLONG active;
        if (!RtlQueryUnbiasedInterruptTime(&active)) return WANI_STATUS_INVALID_PARAMETER;
        ticks.QuadPart = static_cast<LONGLONG>(active);
        rate.QuadPart = 10000000;
        break;
    }
    case WANI_CLOCK_ACTIVE_UPTIME_PRECISE: {
        // The x64 user shared page exposes KUSER_SHARED_DATA::InterruptTimeBias at offset 0x3b0.
        const auto* sleep_bias = reinterpret_cast<const volatile ULONGLONG*>(0x7ffe03b0);
        ULONGLONG bias, uptime, counter;
        do {
            bias = *sleep_bias;
            uptime = RtlGetInterruptTimePrecise(&counter);
        } while (bias != *sleep_bias);
        ticks.QuadPart = static_cast<LONGLONG>(uptime - bias);
        rate.QuadPart = 10000000;
        break;
    }
    default:
        return WANI_STATUS_INVALID_PARAMETER;
    }
    if (status == 0) result = {ticks.QuadPart, rate.QuadPart};
    return static_cast<std::uint32_t>(status);
}

std::uint32_t query_system_info(std::uint32_t kind, std::uint32_t query, void* buffer,
    std::uint32_t capacity, std::uint32_t& required, const std::uint8_t* firmware_seed)
{
    ULONG length = 0;
    NTSTATUS status = static_cast<NTSTATUS>(0xc0000003u);
    const auto info_class = static_cast<SYSTEM_INFORMATION_CLASS>(kind);
    switch (kind) {
    case 1:
    case 8:
    case 3:   /* SystemTimeOfDayInformation */
    case 35:  /* SystemKernelDebuggerInformation */
    case 55:  /* SystemNumaProcessorMap */
    case 73:  /* SystemLogicalProcessorInformation */
    case 90:  /* SystemBootEnvironmentInformation */
    case 103: /* SystemCodeIntegrityInformation */
    case 145: /* SystemSecureBootInformation */
    case 165:
    case 196:
    case 201:
        status = NtQuerySystemInformation(info_class, buffer, capacity, &length);
        break;
    case WANI_SYSINFO_LOGICAL_PROCESSOR32:
    case WANI_SYSINFO_NUMA_PROCESSOR_MAP32:
    case WANI_SYSINFO_LOGICAL_PROCESSOR_EX32: {
        const ULONG native_kind = kind == WANI_SYSINFO_LOGICAL_PROCESSOR32 ? 73u :
            kind == WANI_SYSINFO_NUMA_PROCESSOR_MAP32 ? 55u : 107u;
        const auto native_class = static_cast<SYSTEM_INFORMATION_CLASS>(native_kind);
        const auto read = [&](void* output, ULONG bytes, ULONG& needed) {
            if (native_kind != 107) return NtQuerySystemInformation(native_class, output, bytes, &needed);
            auto relationship = static_cast<LOGICAL_PROCESSOR_RELATIONSHIP>(query);
            return NtQuerySystemInformationEx(native_class, &relationship, sizeof(relationship), output, bytes, &needed);
        };
        ULONG highest = 0;
        status = read(native_kind == 55 ? &highest : nullptr, native_kind == 55 ? sizeof(highest) : 0, length);
        if (native_kind == 55) {
            if (status < 0) break;
            if (highest > (WANI_MAX_TRANSFER_BYTES - 8) / 16 - 1) return WANI_STATUS_INVALID_PARAMETER;
            length = 8 + (highest + 1) * 16;
        } else if (status != static_cast<NTSTATUS>(0xc0000004u)) break;
        const auto bytes = length;
        auto* native = static_cast<unsigned char*>(calloc(bytes ? bytes : 1, 1));
        if (!native) return 0xc0000017u;
        status = read(native, bytes, length);
        if (status >= 0) status = length <= bytes
            ? static_cast<NTSTATUS>(processor_info32(native_kind, native, length, buffer, capacity, required))
            : static_cast<NTSTATUS>(WANI_STATUS_INVALID_PARAMETER);
        free(native);
        return static_cast<std::uint32_t>(status);
    }
    case 83: {
        USHORT group = static_cast<USHORT>(query);
        status = NtQuerySystemInformationEx(info_class, &group, sizeof(group), buffer, capacity, &length);
        break;
    }
    case 76: /* SystemFirmwareTableInformation */ {
        if (!buffer || capacity < 16) return 0xc000000du;
        std::uint32_t provider = 0, action = 0;
        std::memcpy(&provider, buffer, 4);
        std::memcpy(&action, static_cast<unsigned char*>(buffer) + 4, 4);
        status = NtQuerySystemInformation(info_class, buffer, capacity, &length);
        if (status == 0 && provider == 0x52534d42u && action == 1u && length > 16 && length <= capacity)
            sanitize_smbios(static_cast<unsigned char*>(buffer) + 16, length - 16, firmware_seed);
        break;
    }
    case 107: /* SystemLogicalProcessorInformationEx */ {
        LOGICAL_PROCESSOR_RELATIONSHIP relationship = static_cast<LOGICAL_PROCESSOR_RELATIONSHIP>(query);
        status = NtQuerySystemInformationEx(info_class, &relationship, sizeof(relationship), buffer, capacity, &length);
        break;
    }
    case 175: /* SystemCpuSetInformation */ {
        HANDLE process = nullptr;
        status = NtQuerySystemInformationEx(info_class, &process, sizeof(process), buffer, capacity, &length);
        break;
    }
    case WANI_SYSINFO_POWER_CAPABILITIES:
        status = NtPowerInformation(4, nullptr, 0, buffer, capacity);
        length = status == 0 ? capacity : 0;
        break;
    case WANI_SYSINFO_BATTERY_STATE:
        status = NtPowerInformation(5, nullptr, 0, buffer, capacity);
        length = status == 0 ? capacity : 0;
        break;
    default:
        return 0xc0000003u; /* STATUS_INVALID_INFO_CLASS */
    }
    required = length;
    return static_cast<std::uint32_t>(status);
}

std::uint32_t wait_clock(std::uint32_t mode, std::uint64_t ticks)
{
    if (ticks > INT64_MAX || (mode != WANI_CLOCK_WAIT_RELATIVE && mode != WANI_CLOCK_WAIT_UNTIL_UTC))
        return WANI_STATUS_INVALID_PARAMETER;
    LARGE_INTEGER timeout{};
    timeout.QuadPart = static_cast<LONGLONG>(ticks);
    if (mode == WANI_CLOCK_WAIT_RELATIVE) timeout.QuadPart = -timeout.QuadPart;
    return static_cast<std::uint32_t>(NtDelayExecution(FALSE, &timeout));
}

std::uint32_t read_clock_adjustment(std::uint32_t precision, wani_clock_adjustment& result)
{
    constexpr auto time_adjustment = static_cast<SYSTEM_INFORMATION_CLASS>(28);
    if (precision == WANI_CLOCK_ADJUSTMENT_STANDARD) {
        struct Adjustment { ULONG adjustment, interval; BOOLEAN disabled; } info{};
        static_assert(sizeof(info) == 12);
        const auto status = NtQuerySystemInformation(time_adjustment, &info, sizeof(info), nullptr);
        if (!status) result = {info.adjustment, info.interval, info.disabled != 0, 0};
        return static_cast<std::uint32_t>(status);
    }
    if (precision == WANI_CLOCK_ADJUSTMENT_PRECISE) {
        struct Adjustment { ULONGLONG adjustment, interval; BOOLEAN disabled; } info{};
        static_assert(sizeof(info) == 24);
        const auto status = NtQuerySystemInformation(time_adjustment, &info, sizeof(info), nullptr);
        if (!status) result = {info.adjustment, info.interval, info.disabled != 0, 0};
        return static_cast<std::uint32_t>(status);
    }
    return WANI_STATUS_INVALID_PARAMETER;
}

std::uint32_t read_system_time_zone(bool dynamic, wani_time_zone& result)
{
    constexpr auto current_zone = static_cast<SYSTEM_INFORMATION_CLASS>(44);
    constexpr auto dynamic_zone = static_cast<SYSTEM_INFORMATION_CLASS>(102);
    const ULONG bytes = dynamic ? offsetof(wani_time_zone, active_rule) : offsetof(wani_time_zone, key_name);
    const auto status = NtQuerySystemInformation(dynamic ? dynamic_zone : current_zone, &result, bytes, nullptr);
    memset(result.reserved, 0, sizeof(result.reserved));
    return static_cast<std::uint32_t>(status);
}

std::uint32_t convert_clock(std::uint32_t direction, std::int64_t ticks, std::int64_t& result)
{
    LARGE_INTEGER source{}, converted{};
    source.QuadPart = ticks;
    NTSTATUS status;
    switch (direction) {
    case WANI_TIME_UTC_TO_LOCAL:
        status = RtlSystemTimeToLocalTime(&source, &converted);
        break;
    case WANI_TIME_LOCAL_TO_UTC:
        status = RtlLocalTimeToSystemTime(&source, &converted);
        break;
    default:
        return WANI_STATUS_INVALID_PARAMETER;
    }
    if (!status) result = converted.QuadPart;
    return static_cast<std::uint32_t>(status);
}

std::uint32_t convert_utf8(std::uint32_t direction, const void* source, std::uint32_t source_bytes,
    void* destination, std::uint32_t capacity, std::uint32_t& result_bytes)
{
    const auto narrow = static_cast<const char*>(source);
    const auto wide = static_cast<const wchar_t*>(source);
    const auto bytes = static_cast<USHORT>(source_bytes);
    ULONG count = 0;
    const auto encoding = direction & ~WANI_TEXT_STRICT;
    if (encoding != WANI_UTF8_TO_UTF16 && encoding != WANI_UTF16_TO_UTF8)
        return WANI_STATUS_INVALID_PARAMETER;
    void* output = capacity ? destination : nullptr;
    auto status = encoding == WANI_UTF8_TO_UTF16
        ? RtlUTF8ToUnicodeN(static_cast<PWSTR>(output), capacity, &count, narrow, bytes)
        : RtlUnicodeToUTF8N(static_cast<PCHAR>(output), capacity, &count, wide, bytes);
    if (status == 0x00000107) { // STATUS_SOME_NOT_MAPPED
        if (direction & WANI_TEXT_STRICT) return WANI_STATUS_NO_UNICODE_TRANSLATION;
        status = 0;
    }
    if (!status) result_bytes = count;
    return static_cast<std::uint32_t>(status);
}

std::int32_t compare_text(bool ignore_case, const void* left, std::uint32_t left_units,
    const void* right, std::uint32_t right_units)
{
    const LONG order = RtlCompareUnicodeStrings(static_cast<PCWCH>(left), left_units,
        static_cast<PCWCH>(right), right_units, ignore_case);
    return (order > 0) - (order < 0);
}

void destroy_worker() { destroy_heap(); }
[[noreturn]] void exit_worker(std::uint32_t status)
{
    NtTerminateProcess(reinterpret_cast<HANDLE>(-1), static_cast<NTSTATUS>(status));
    __fastfail(7);
}
}
