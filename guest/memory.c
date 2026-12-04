/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/guest_abi.h"
#include "memoryapi.h"

_Static_assert(sizeof(wani_vm_range) == 16 && sizeof(wani_vm_region) == 56 &&
    offsetof(wani_vm_region, allocation_protect) == 40, "VM import record layout");

NTSTATUS WINAPI RtlWaitOnAddress(const void* address, const void* compare, SIZE_T bytes, const LARGE_INTEGER* timeout)
{
    if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8) return STATUS_INVALID_PARAMETER;
    const NTSTATUS readable = (NTSTATUS)wani_vm_readable(compare, bytes);
    if (readable) return readable;
    uint64_t expected = 0;
    memcpy(&expected, compare, bytes);

    int64_t timeout_ns = -1;
    if (timeout) {
        const int64_t ticks = timeout->QuadPart;
        uint64_t remaining;
        if (ticks > 0) {
            wani_clock_reading now;
            const NTSTATUS status = (NTSTATUS)wani_clock_read(WANI_CLOCK_REALTIME, &now);
            if (status) return status;
            remaining = ticks > now.ticks ? (uint64_t)ticks - (uint64_t)now.ticks : 0;
        } else {
            remaining = 0 - (uint64_t)ticks;
        }
        timeout_ns = remaining > INT64_MAX / 100 ? INT64_MAX : remaining * 100;
    }

    uint32_t outcome;
    const NTSTATUS status = (NTSTATUS)wani_address_wait(address, expected, (uint32_t)bytes, timeout_ns, &outcome);
    if (status) return status;
    return outcome == WANI_WAIT_TIMED_OUT ? STATUS_TIMEOUT : STATUS_SUCCESS;
}

void WINAPI RtlWakeAddressSingle(const void* address)
{
    uint32_t woken;
    wani_address_wake(address, 1, &woken);
}

void WINAPI RtlWakeAddressAll(const void* address)
{
    uint32_t woken;
    wani_address_wake(address, UINT32_MAX, &woken);
}

void WINAPI WakeByAddressSingle(void* address)
{
    RtlWakeAddressSingle(address);
}

void WINAPI WakeByAddressAll(void* address)
{
    RtlWakeAddressAll(address);
}

DWORD wani_discard_virtual_memory(void* base, SIZE_T size)
{
    const wani_vm_range range = {(uintptr_t)base, size};
    return RtlNtStatusToDosError((NTSTATUS)wani_vm_reset(&range, TRUE));
}

NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE process, void** base, ULONG_PTR zero_bits,
    SIZE_T* size, ULONG type, ULONG protect)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size || !*size) return STATUS_INVALID_PARAMETER;
    if (zero_bits) return STATUS_NOT_SUPPORTED;
    wani_vm_range range = {(uintptr_t)*base, *size};
    if (type == MEM_RESET) {
        if (protect != PAGE_READWRITE && protect != PAGE_NOACCESS) return STATUS_INVALID_PAGE_PROTECTION;
        return (NTSTATUS)wani_vm_reset(&range, FALSE);
    }
    const NTSTATUS status = (NTSTATUS)wani_vm_allocate(&range, type, protect);
    if (!status) {
        *base = (void*)(uintptr_t)range.address;
        *size = (SIZE_T)range.bytes;
    }
    return status;
}

NTSTATUS WINAPI NtAllocateVirtualMemoryEx(HANDLE process, void** base, SIZE_T* size, ULONG type,
    ULONG protect, MEM_EXTENDED_PARAMETER* parameters, ULONG count)
{
    if (parameters || count) return STATUS_NOT_SUPPORTED;
    return NtAllocateVirtualMemory(process, base, 0, size, type, protect);
}

NTSTATUS WINAPI NtProtectVirtualMemory(HANDLE process, void** base, SIZE_T* size,
    ULONG protect, ULONG* previous)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size || !previous) return STATUS_INVALID_PARAMETER;
    wani_vm_range range = {(uintptr_t)*base, *size};
    uint32_t old_protect;
    const NTSTATUS status = (NTSTATUS)wani_vm_protect(&range, protect, &old_protect);
    if (!status) {
        *base = (void*)(uintptr_t)range.address;
        *size = (SIZE_T)range.bytes;
        *previous = old_protect;
    }
    return status;
}

NTSTATUS WINAPI NtSetInformationVirtualMemory(HANDLE process, VIRTUAL_MEMORY_INFORMATION_CLASS kind,
    ULONG_PTR count, MEMORY_RANGE_ENTRY* ranges, void* data, ULONG data_length)
{
    if (kind != VmPrefetchInformation) return STATUS_INVALID_PARAMETER_2;
    if (!data) return STATUS_INVALID_PARAMETER_5;
    if (data_length != sizeof(ULONG)) return STATUS_INVALID_PARAMETER_6;
    if (!count) return STATUS_INVALID_PARAMETER_3;
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (count > SIZE_MAX / sizeof(*ranges) || wani_vm_readable(ranges, count * sizeof(*ranges)) ||
        wani_vm_readable(data, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
    ULONG flags;
    memcpy(&flags, data, sizeof(flags));
    if (flags > 1) return STATUS_INVALID_PARAMETER_5;
    for (ULONG_PTR index = 0; index < count; ++index) {
        MEMORY_RANGE_ENTRY range;
        memcpy(&range, (const unsigned char*)ranges + index * sizeof(range), sizeof(range));
        if (!range.NumberOfBytes || range.NumberOfBytes - 1 > UINTPTR_MAX - (uintptr_t)range.VirtualAddress)
            return STATUS_INVALID_PARAMETER_4;
    }
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtFreeVirtualMemory(HANDLE process, void** base, SIZE_T* size, ULONG type)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size) return STATUS_INVALID_PARAMETER;
    wani_vm_range range = {(uintptr_t)*base, *size};
    const NTSTATUS status = (NTSTATUS)wani_vm_free(&range, type);
    if (!status) {
        *base = (void*)(uintptr_t)range.address;
        *size = (SIZE_T)range.bytes;
    }
    return status;
}

_Static_assert(offsetof(WIN32_MEMORY_REGION_INFORMATION, CommitSize) + sizeof(SIZE_T) ==
    offsetof(MEMORY_REGION_INFORMATION, PartitionId),
    "Win32 memory region record is a prefix of the NT record");

static NTSTATUS query_memory_region(const void* address, void* buffer, SIZE_T length, SIZE_T* returned)
{
    const SIZE_T prefix = offsetof(MEMORY_REGION_INFORMATION, CommitSize);
    if (length < prefix) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_vm_region region;
    const NTSTATUS status = (NTSTATUS)wani_vm_query((uintptr_t)address, &region);
    if (status || region.state == MEM_FREE) return STATUS_INVALID_ADDRESS;
    const MEMORY_REGION_INFORMATION info = {
        .AllocationBase = (void*)(uintptr_t)region.allocation_base,
        .AllocationProtect = region.allocation_protect,
        .RegionSize = (SIZE_T)region.allocation_bytes,
        .CommitSize = (SIZE_T)region.committed_bytes
    };
    SIZE_T written = min(length, sizeof(info));
    written -= (written - prefix) % sizeof(SIZE_T);
    memcpy(buffer, &info, written);
    if (returned) *returned = written;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryVirtualMemory(HANDLE process, const void* address, MEMORY_INFORMATION_CLASS kind,
    void* buffer, SIZE_T length, SIZE_T* returned)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (access) return access;
    if (kind == MemoryRegionInformation) return query_memory_region(address, buffer, length, returned);
    if (kind != MemoryBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (length < sizeof(MEMORY_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_vm_region region;
    const NTSTATUS status = (NTSTATUS)wani_vm_query((uintptr_t)address, &region);
    if (status) return status;
    const MEMORY_BASIC_INFORMATION info = {
        .BaseAddress = (void*)(uintptr_t)region.base,
        .AllocationBase = (void*)(uintptr_t)region.allocation_base,
        .AllocationProtect = region.allocation_protect,
        .RegionSize = (SIZE_T)region.bytes,
        .State = region.state,
        .Protect = region.protect,
        .Type = region.type
    };
    memcpy(buffer, &info, sizeof(info));
    if (returned) *returned = sizeof(info);
    return STATUS_SUCCESS;
}

/* WINE exposes the process heap and forwards the other exports to NTDLL. */
HANDLE WINAPI GetProcessHeap(void)
{
    return NtCurrentTeb()->Peb->ProcessHeap;
}

void* WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T size)
{
    return RtlAllocateHeap(heap, flags, size);
}

void* WINAPI HeapReAlloc(HANDLE heap, DWORD flags, void* pointer, SIZE_T size)
{
    return RtlReAllocateHeap(heap, flags, pointer, size);
}

BOOL WINAPI HeapFree(HANDLE heap, DWORD flags, void* pointer)
{
    return RtlFreeHeap(heap, flags, pointer);
}

SIZE_T WINAPI HeapSize(HANDLE heap, DWORD flags, const void* pointer)
{
    return RtlSizeHeap(heap, flags, pointer);
}

DWORD WINAPI GetProcessHeaps(DWORD capacity, HANDLE* heaps)
{
    return RtlGetProcessHeaps(capacity, heaps);
}

void* memcpy(void* destination, const void* source, size_t length)
{
    unsigned char* out = destination;
    const unsigned char* in = source;
    for (size_t index = 0; index < length; ++index) out[index] = in[index];
    return destination;
}
void* memmove(void* destination, const void* source, size_t length)
{
    unsigned char* out = destination;
    const unsigned char* in = source;
    if ((ULONG_PTR)out <= (ULONG_PTR)in) {
        for (size_t i = 0; i < length; ++i) out[i] = in[i];
    } else {
        while (length) {
            --length;
            out[length] = in[length];
        }
    }
    return destination;
}
void* memset(void* destination, int value, size_t length)
{
    unsigned char* out = destination;
    for (size_t index = 0; index < length; ++index) out[index] = (unsigned char)value;
    return destination;
}
