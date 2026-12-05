// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include "memory_access.hpp"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <cstring>
#include <intrin.h>

namespace wani::host {
namespace {
bool contains(const void* base, std::size_t bytes, ULONG_PTR address)
{
    const auto start = reinterpret_cast<std::uintptr_t>(base);
    return address >= start && address - start < bytes;
}

int guest_fault(EXCEPTION_POINTERS* exception, const void* source,
    void* destination, std::size_t bytes)
{
    const auto& record = *exception->ExceptionRecord;
    if ((record.ExceptionCode != STATUS_ACCESS_VIOLATION &&
         record.ExceptionCode != STATUS_GUARD_PAGE_VIOLATION &&
         record.ExceptionCode != STATUS_IN_PAGE_ERROR) || record.NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    const auto operation = record.ExceptionInformation[0];
    const auto address = record.ExceptionInformation[1];
    const bool guest_read = operation == 0 && source && contains(source, bytes, address);
    const bool guest_write = operation == 1 && destination && contains(destination, bytes, address);
    return guest_read || guest_write ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
}

// Keep SEH inside these leaf wrappers. They have no local buffers or C++
// owners, and are compiled without /GS and LTCG. The protected callers retain
// stack cookies; no exception unwinds through their frames or through Rust.
__declspec(noinline) NTSTATUS read_guest_bytes(void* output, const void* guest, std::size_t bytes)
{
    __try {
        memcpy(output, guest, bytes);
        return STATUS_SUCCESS;
    } __except (guest_fault(GetExceptionInformation(), guest, nullptr, bytes)) {
        return STATUS_ACCESS_VIOLATION;
    }
}

__declspec(noinline) NTSTATUS write_guest_bytes(void* guest, const void* input, std::size_t bytes)
{
    __try {
        memcpy(guest, input, bytes);
        return STATUS_SUCCESS;
    } __except (guest_fault(GetExceptionInformation(), nullptr, guest, bytes)) {
        return STATUS_ACCESS_VIOLATION;
    }
}

__declspec(noinline) NTSTATUS copy_guest_bytes(void* destination, const void* source, std::size_t bytes)
{
    __try {
        memmove(destination, source, bytes);
        return STATUS_SUCCESS;
    } __except (guest_fault(GetExceptionInformation(), source, destination, bytes)) {
        return STATUS_ACCESS_VIOLATION;
    }
}

__declspec(noinline) NTSTATUS fill_guest_bytes(void* guest, unsigned char value, std::size_t bytes)
{
    __try {
        memset(guest, value, bytes);
        return STATUS_SUCCESS;
    } __except (guest_fault(GetExceptionInformation(), nullptr, guest, bytes)) {
        return STATUS_ACCESS_VIOLATION;
    }
}

__declspec(noinline) NTSTATUS compare_guest_word(std::uintptr_t guest, std::uint64_t expected,
    std::uint32_t bytes, bool& matches)
{
    __try {
        switch (bytes) {
        case 1: matches = ReadAcquire8(reinterpret_cast<const volatile CHAR*>(guest)) == static_cast<CHAR>(expected); break;
        case 2: matches = ReadAcquire16(reinterpret_cast<const volatile SHORT*>(guest)) == static_cast<SHORT>(expected); break;
        case 4: matches = ReadAcquire(reinterpret_cast<const volatile LONG*>(guest)) == static_cast<LONG>(expected); break;
        case 8: matches = ReadAcquire64(reinterpret_cast<const volatile LONG64*>(guest)) == static_cast<LONG64>(expected); break;
        default: __fastfail(7);
        }
        return STATUS_SUCCESS;
    } __except (guest_fault(GetExceptionInformation(), reinterpret_cast<const void*>(guest), nullptr, bytes)) {
        return STATUS_ACCESS_VIOLATION;
    }
}
}
