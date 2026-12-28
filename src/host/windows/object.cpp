// SPDX-License-Identifier: Apache-2.0
#include "native.hpp"
#include <winternl.h>

#include "common/guest_abi.h"
#include <stdexcept>

extern "C" {
__declspec(dllimport) NTSTATUS NTAPI NtCreateWaitCompletionPacket(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
__declspec(dllimport) NTSTATUS NTAPI NtAssociateWaitCompletionPacket(HANDLE, HANDLE, HANDLE, PVOID, PVOID,
    NTSTATUS, ULONG_PTR, PBOOLEAN);
__declspec(dllimport) NTSTATUS NTAPI NtCancelWaitCompletionPacket(HANDLE, BOOLEAN);
__declspec(dllimport) NTSTATUS NTAPI NtRemoveIoCompletion(HANDLE, PULONG_PTR, PULONG_PTR, PIO_STATUS_BLOCK, PLARGE_INTEGER);
__declspec(dllimport) NTSTATUS NTAPI NtQueryMutant(HANDLE, ULONG, PVOID, ULONG, PULONG);
}

namespace wani::host {
bool equal_names(std::u16string_view left, std::u16string_view right, bool ignore_case)
{
    return CompareStringOrdinal(reinterpret_cast<const wchar_t*>(left.data()), static_cast<int>(left.size()),
        reinterpret_cast<const wchar_t*>(right.data()), static_cast<int>(right.size()), ignore_case) == CSTR_EQUAL;
}

std::uint64_t monotonic_ticks() { return GetTickCount64() * 10000; }

std::uint64_t utc_ticks()
{
    FILETIME time;
    GetSystemTimePreciseAsFileTime(&time);
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}

std::uint32_t create_shared_section(std::uint32_t bytes, bool writable, Object& section)
{
    const auto handle = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, writable ? PAGE_READWRITE : PAGE_READONLY,
        0, bytes, nullptr);
    if (!handle) return 0xc0000017u;
    section = NativeAccess::adopt(handle);
    return 0;
}

Object::~Object() { reset(); }
Object::Object(Object&& other) noexcept : value_(std::exchange(other.value_, 0)) {}
Object& Object::operator=(Object&& other) noexcept
{
    if (this != &other) {
        reset();
        value_ = std::exchange(other.value_, 0);
    }
    return *this;
}
void Object::reset() noexcept
{
    if (value_) NtClose(reinterpret_cast<HANDLE>(std::exchange(value_, 0)));
}

std::uint32_t create_wait_object(std::uint32_t kind, std::uint32_t flags, std::uint32_t initial,
    std::uint32_t maximum, Object& result)
{
    HANDLE handle = nullptr;
    switch (kind) {
    case WANI_EVENT_CREATE: handle = CreateEventW(nullptr, flags & 8, flags & 4, nullptr); break;
    case WANI_SEMAPHORE_CREATE: handle = CreateSemaphoreW(nullptr, initial, maximum, nullptr); break;
    case WANI_MUTANT_CREATE: handle = CreateMutexW(nullptr, FALSE, nullptr); break;
    case WANI_TIMER_CREATE: handle = CreateWaitableTimerW(nullptr, flags != 0, nullptr); break;
    case WANI_PORT_CREATE: handle = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, MAXLONG); break;
    case WANI_PACKET_CREATE: {
        const auto status = NtCreateWaitCompletionPacket(&handle, STANDARD_RIGHTS_REQUIRED | 1, nullptr);
        if (status < 0) return status;
        break;
    }
    default: return WANI_STATUS_INVALID_PARAMETER;
    }
    if (!handle) return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
    result = NativeAccess::adopt(handle);
    return 0;
}

std::uint32_t mutant_owner(const Object& object)
{
    // MutantOwnerInformation is a CLIENT_ID. The owner can change without
    // a broker call, so sample the kernel only for collection and accounting.
    struct { HANDLE process, thread; } owner{};
    if (NtQueryMutant(NativeAccess::get(object), 1, &owner, sizeof(owner), nullptr))
        throw std::runtime_error("Cannot query mutant owner");
    return static_cast<std::uint32_t>(reinterpret_cast<ULONG_PTR>(owner.process));
}

void signal_event(const Object& object)
{
    if (!SetEvent(NativeAccess::get(object))) throw std::runtime_error("Cannot publish child completion");
}

std::uint32_t associate_packet(const Object& packet, const Object& port, const Object& target,
    std::uint32_t id, std::uint32_t& immediate)
{
    BOOLEAN signaled = FALSE;
    const auto status = NtAssociateWaitCompletionPacket(NativeAccess::get(packet), NativeAccess::get(port),
        NativeAccess::get(target), reinterpret_cast<void*>(static_cast<ULONG_PTR>(id)), nullptr, 0, 0, &signaled);
    immediate = signaled;
    return status;
}

std::uint32_t cancel_packet(const Object& packet, bool remove)
{
    return NtCancelWaitCompletionPacket(NativeAccess::get(packet), remove);
}

std::uint32_t take_packet(const Object& port)
{
    ULONG_PTR key = 0, context = 0;
    IO_STATUS_BLOCK io{};
    LARGE_INTEGER poll{};
    const auto status = NtRemoveIoCompletion(NativeAccess::get(port), &key, &context, &io, &poll);
    if (status == 0x102) return 0;
    if (status) throw std::runtime_error("Cannot collect wait packet");
    return static_cast<std::uint32_t>(key);
}
}
