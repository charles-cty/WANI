/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/guest_abi.h"
#include "memoryapi.h"

/* The engine backs all linear-memory pages. These records describe the
 * reservation and commit state exposed by the guest virtual memory API. */
#define VM_PAGE_FREE UINT16_MAX
typedef struct VirtualPage {
    uint16_t owner;
    uint8_t allocation_protect;
    BOOLEAN committed;
} VirtualPage;
/* An allocation tags each page with its base page + 1. Zero is unmanaged. */
static VirtualPage page_table[WANI_MAX_MEMORY_BYTES / WANI_PAGE_BYTES];
_Static_assert(ARRAYSIZE(page_table) < VM_PAGE_FREE, "Virtual allocation tag range");

static SIZE_T region_end(SIZE_T page, uint16_t owner)
{
    while (page < ARRAYSIZE(page_table) && page_table[page].owner == owner) ++page;
    return page;
}

static SIZE_T free_run(SIZE_T backed, SIZE_T count)
{
    for (SIZE_T page = 0; page < backed;) {
        if (page_table[page].owner != VM_PAGE_FREE) {
            ++page;
            continue;
        }
        const SIZE_T end = region_end(page, VM_PAGE_FREE);
        if (end - page >= count || end == backed) return page;
        page = end;
    }
    return backed;
}

static SIZE_T page_count(SIZE_T address, SIZE_T size)
{
    const uint64_t bytes = (uint64_t)(address % WANI_PAGE_BYTES) + size;
    return (SIZE_T)((bytes + WANI_PAGE_BYTES - 1) / WANI_PAGE_BYTES);
}

static NTSTATUS reserve_pages(SIZE_T first, SIZE_T count, ULONG protect, BOOL committed)
{
    const SIZE_T backed = __builtin_wasm_memory_size(0);
    const SIZE_T end = first + count;
    const SIZE_T reused_end = min(backed, end);
    for (SIZE_T page = first; page < reused_end; ++page)
        if (page_table[page].owner != VM_PAGE_FREE) return STATUS_CONFLICTING_ADDRESSES;
    if (end > backed && __builtin_wasm_memory_grow(0, end - backed) == (SIZE_T)-1)
        return STATUS_NO_MEMORY;

    for (SIZE_T page = backed; page < first; ++page) page_table[page].owner = VM_PAGE_FREE;
    if (committed && first < reused_end)
        memset((void*)(uintptr_t)(first * WANI_PAGE_BYTES), 0, (reused_end - first) * WANI_PAGE_BYTES);
    const VirtualPage entry = {(uint16_t)(first + 1), (uint8_t)protect, committed};
    for (SIZE_T page = first; page < end; ++page) page_table[page] = entry;
    return STATUS_SUCCESS;
}

static NTSTATUS commit_pages(SIZE_T first, SIZE_T count)
{
    const uint16_t owner = page_table[first].owner;
    const SIZE_T end = first + count;
    if (!owner || owner == VM_PAGE_FREE || end > region_end(first, owner)) return STATUS_CONFLICTING_ADDRESSES;
    for (SIZE_T page = first; page < end; ++page) {
        if (page_table[page].committed) continue;
        memset((void*)(uintptr_t)(page * WANI_PAGE_BYTES), 0, WANI_PAGE_BYTES);
        page_table[page].committed = TRUE;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS reset_pages(void* base, SIZE_T size, BOOL require_committed)
{
    const uintptr_t address = (uintptr_t)base;
    if (!size) return STATUS_INVALID_PARAMETER;
    if (address % WANI_PAGE_BYTES || size % WANI_PAGE_BYTES) return STATUS_CONFLICTING_ADDRESSES;
    const SIZE_T first = address / WANI_PAGE_BYTES, count = size / WANI_PAGE_BYTES;
    if (first >= ARRAYSIZE(page_table) || count > ARRAYSIZE(page_table) - first)
        return STATUS_CONFLICTING_ADDRESSES;
    const uint16_t owner = page_table[first].owner;
    if (!owner || owner == VM_PAGE_FREE || first + count > region_end(first, owner))
        return STATUS_CONFLICTING_ADDRESSES;
    if (require_committed)
        for (SIZE_T page = first; page < first + count; ++page)
            if (!page_table[page].committed) return STATUS_INVALID_PARAMETER;
    memset(base, 0, size);
    return STATUS_SUCCESS;
}

DWORD wani_discard_virtual_memory(void* base, SIZE_T size)
{
    return reset_pages(base, size, TRUE) ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
}

NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE process, void** base, ULONG_PTR zero_bits,
    SIZE_T* size, ULONG type, ULONG protect)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size || !*size) return STATUS_INVALID_PARAMETER;
    if (zero_bits) return STATUS_NOT_SUPPORTED;
    if (type == MEM_RESET) {
        if (protect != PAGE_READWRITE && protect != PAGE_NOACCESS) return STATUS_INVALID_PAGE_PROTECTION;
        return reset_pages(*base, *size, FALSE);
    }
    if (type != MEM_RESERVE && type != MEM_COMMIT && type != (MEM_RESERVE | MEM_COMMIT))
        return STATUS_NOT_SUPPORTED;
    if (protect != PAGE_READWRITE && !(type == MEM_RESERVE && protect == PAGE_NOACCESS))
        return STATUS_INVALID_PAGE_PROTECTION;

    const SIZE_T address = (uintptr_t)*base;
    const SIZE_T first = address / WANI_PAGE_BYTES;
    const SIZE_T pages = page_count(address, *size);
    if (first >= ARRAYSIZE(page_table) || pages > ARRAYSIZE(page_table) - first)
        return address ? STATUS_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;

    const SIZE_T page = address ? first : free_run(__builtin_wasm_memory_size(0), pages);
    if (pages > ARRAYSIZE(page_table) - page) return STATUS_NO_MEMORY;
    const NTSTATUS status = address && type == MEM_COMMIT
        ? commit_pages(page, pages) : reserve_pages(page, pages, protect, (type & MEM_COMMIT) != 0);
    if (status) return status;
    *base = (void*)(uintptr_t)(page * WANI_PAGE_BYTES);
    *size = pages * WANI_PAGE_BYTES;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtAllocateVirtualMemoryEx(HANDLE process, void** base, SIZE_T* size, ULONG type,
    ULONG protect, MEM_EXTENDED_PARAMETER* parameters, ULONG count)
{
    if (parameters || count) return STATUS_NOT_SUPPORTED;
    return NtAllocateVirtualMemory(process, base, 0, size, type, protect);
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
    const uint64_t backed = (uint64_t)__builtin_wasm_memory_size(0) * WANI_PAGE_BYTES;
    const uintptr_t start = (uintptr_t)ranges, flags_at = (uintptr_t)data;
    if (!ranges || start + (uint64_t)count * sizeof(*ranges) > backed || flags_at + (uint64_t)sizeof(ULONG) > backed)
        return STATUS_ACCESS_VIOLATION;
    ULONG flags;
    memcpy(&flags, data, sizeof(flags));
    if (flags > 1) return STATUS_INVALID_PARAMETER_5;
    for (ULONG_PTR index = 0; index < count; ++index) {
        MEMORY_RANGE_ENTRY range;
        memcpy(&range, (const unsigned char*)ranges + index * sizeof(range), sizeof(range));
        if (!range.NumberOfBytes || (uintptr_t)range.VirtualAddress + (uint64_t)range.NumberOfBytes > UINT64_C(0x100000000))
            return STATUS_INVALID_PARAMETER_4;
    }
    // Linear memory already has backing. A prefetch hint does not change page state.
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtFreeVirtualMemory(HANDLE process, void** base, SIZE_T* size, ULONG type)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size || !*base) return STATUS_INVALID_PARAMETER;
    if (type != MEM_RELEASE && type != MEM_DECOMMIT) return STATUS_NOT_SUPPORTED;
    if (type == MEM_RELEASE && *size) return STATUS_INVALID_PARAMETER;

    const SIZE_T address = (uintptr_t)*base;
    const SIZE_T page = address / WANI_PAGE_BYTES;
    const uint16_t owner = page < ARRAYSIZE(page_table) ? page_table[page].owner : 0;
    if (!owner || owner == VM_PAGE_FREE) return STATUS_MEMORY_NOT_ALLOCATED;
    if ((!*size && owner != page + 1) || (type == MEM_RELEASE && address % WANI_PAGE_BYTES))
        return STATUS_FREE_VM_NOT_AT_BASE;
    const SIZE_T remaining = region_end(page, owner) - page;
    const SIZE_T pages = *size ? page_count(address, *size) : remaining;
    if (pages > remaining) return STATUS_UNABLE_TO_FREE_VM;
    for (SIZE_T i = page; i < page + pages; ++i) {
        if (type == MEM_RELEASE) page_table[i] = (VirtualPage){.owner = VM_PAGE_FREE};
        else page_table[i].committed = FALSE;
    }
    *base = (void*)(uintptr_t)(page * WANI_PAGE_BYTES);
    *size = pages * WANI_PAGE_BYTES;
    return STATUS_SUCCESS;
}

_Static_assert(offsetof(WIN32_MEMORY_REGION_INFORMATION, CommitSize) + sizeof(SIZE_T) ==
    offsetof(MEMORY_REGION_INFORMATION, PartitionId),
    "Win32 memory region record is a prefix of the NT record");

static NTSTATUS query_memory_region(const void* address, void* buffer, SIZE_T length, SIZE_T* returned)
{
    const SIZE_T prefix = offsetof(MEMORY_REGION_INFORMATION, CommitSize);
    if (length < prefix) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    const SIZE_T page = (uintptr_t)address / WANI_PAGE_BYTES;
    const uint16_t owner = page < ARRAYSIZE(page_table) ? page_table[page].owner : 0;
    if (!owner || owner == VM_PAGE_FREE) return STATUS_INVALID_ADDRESS;

    const SIZE_T first = owner - 1;
    const SIZE_T end = region_end(first, owner);
    SIZE_T committed = 0;
    for (SIZE_T index = first; index < end; ++index) committed += page_table[index].committed != 0;
    const MEMORY_REGION_INFORMATION info = {
        .AllocationBase = (void*)(uintptr_t)(first * WANI_PAGE_BYTES),
        .AllocationProtect = page_table[first].allocation_protect,
        .RegionSize = (end - first) * WANI_PAGE_BYTES,
        .CommitSize = committed * WANI_PAGE_BYTES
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
    const SIZE_T page = (uintptr_t)address / WANI_PAGE_BYTES;
    const uint16_t owner = page < ARRAYSIZE(page_table) ? page_table[page].owner : 0;
    if (!owner) return STATUS_MEMORY_NOT_ALLOCATED;
    const VirtualPage first = page_table[page];
    MEMORY_BASIC_INFORMATION info = {0};
    if (owner == VM_PAGE_FREE) {
        info.State = MEM_FREE;
        info.Protect = PAGE_NOACCESS;
    } else {
        info.AllocationBase = (void*)(uintptr_t)((owner - 1) * WANI_PAGE_BYTES);
        info.State = first.committed ? MEM_COMMIT : MEM_RESERVE;
        info.AllocationProtect = first.allocation_protect;
        info.Protect = first.committed ? PAGE_READWRITE : 0;
        info.Type = MEM_PRIVATE;
    }
    SIZE_T end = page + 1;
    while (end < ARRAYSIZE(page_table) && page_table[end].owner == owner &&
        page_table[end].committed == first.committed) ++end;
    info.BaseAddress = (void*)(uintptr_t)(page * WANI_PAGE_BYTES);
    info.RegionSize = (end - page) * WANI_PAGE_BYTES;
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
