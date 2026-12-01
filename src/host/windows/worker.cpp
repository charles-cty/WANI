// SPDX-License-Identifier: Apache-2.0
#include "host/worker.hpp"
#include "native.hpp"
#include <winternl.h>
#include <intrin.h>

extern "C" IMAGE_DOS_HEADER __ImageBase;
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryPerformanceCounter(PLARGE_INTEGER, PLARGE_INTEGER);
extern "C" __declspec(dllimport) LONGLONG NTAPI RtlGetSystemTimePrecise();
extern "C" __declspec(dllimport) NTSTATUS NTAPI RtlSystemTimeToLocalTime(const LARGE_INTEGER*, PLARGE_INTEGER);
bool initialize_heap();
void destroy_heap();

namespace {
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
bool initialize_worker(Channel& channel)
{
    const auto peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    return native_modules_only(peb) && parse_handles(peb->ProcessParameters->CommandLine, channel) && initialize_heap();
}
bool worker_modules_valid()
{
    return native_modules_only(reinterpret_cast<PEB*>(__readgsqword(0x60)));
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
    default:
        return WANI_STATUS_INVALID_PARAMETER;
    }
    if (status == 0) result = {ticks.QuadPart, rate.QuadPart};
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
void destroy_worker() { destroy_heap(); }
[[noreturn]] void exit_worker(std::uint32_t status)
{
    NtTerminateProcess(reinterpret_cast<HANDLE>(-1), static_cast<NTSTATUS>(status));
    __fastfail(7);
}
}
