/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/guest_abi.h"

/* Track pages issued by the virtual memory API. Other linear memory belongs
 * to the module or heap. An allocation tags each page with its base page + 1. */
#define VM_PAGE_FREE UINT16_MAX
static uint16_t page_owner[WANI_MAX_MEMORY_BYTES / WANI_PAGE_BYTES];
_Static_assert(ARRAYSIZE(page_owner) < VM_PAGE_FREE, "Virtual allocation tag range");

static SIZE_T region_end(SIZE_T page, uint16_t owner)
{
    while (page < ARRAYSIZE(page_owner) && page_owner[page] == owner) ++page;
    return page;
}

static SIZE_T free_run(SIZE_T backed, SIZE_T count)
{
    for (SIZE_T page = 0; page < backed;) {
        if (page_owner[page] != VM_PAGE_FREE) {
            ++page;
            continue;
        }
        const SIZE_T end = region_end(page, VM_PAGE_FREE);
        if (end - page >= count || end == backed) return page;
        page = end;
    }
    return backed;
}

NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE process, void** base, ULONG_PTR zero_bits,
    SIZE_T* size, ULONG type, ULONG protect)
{
    if (process != NtCurrentProcess()) return STATUS_INVALID_HANDLE;
    if (!base || !size || !*size) return STATUS_INVALID_PARAMETER;
    if (zero_bits || (type != MEM_COMMIT && type != (MEM_RESERVE | MEM_COMMIT))) return STATUS_NOT_SUPPORTED;
    if (protect != PAGE_READWRITE) return STATUS_INVALID_PAGE_PROTECTION;

    const SIZE_T address = (uintptr_t)*base;
    const SIZE_T first = address / WANI_PAGE_BYTES;
    const SIZE_T offset = address % WANI_PAGE_BYTES;
    const uint64_t bytes = (uint64_t)offset + *size;
    const SIZE_T pages = (SIZE_T)((bytes + WANI_PAGE_BYTES - 1) / WANI_PAGE_BYTES);
    if (first >= ARRAYSIZE(page_owner) || pages > ARRAYSIZE(page_owner) - first)
        return address ? STATUS_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;

    SIZE_T page = first;
    if (address) {
        const uint16_t owner = page_owner[page];
        if (type != MEM_COMMIT || !owner || owner == VM_PAGE_FREE || pages > region_end(page, owner) - page)
            return STATUS_CONFLICTING_ADDRESSES;
    } else {
        const SIZE_T backed = __builtin_wasm_memory_size(0);
        page = free_run(backed, pages);
        const SIZE_T end = page + pages;
        if (end > ARRAYSIZE(page_owner) ||
            (end > backed && __builtin_wasm_memory_grow(0, end - backed) == (SIZE_T)-1))
            return STATUS_NO_MEMORY;
        if (page < backed) {
            const SIZE_T reused = min(backed, end) - page;
            memset((void*)(uintptr_t)(page * WANI_PAGE_BYTES), 0, reused * WANI_PAGE_BYTES);
        }
        for (SIZE_T i = page; i < end; ++i) page_owner[i] = (uint16_t)(page + 1);
    }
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

NTSTATUS WINAPI NtFreeVirtualMemory(HANDLE process, void** base, SIZE_T* size, ULONG type)
{
    if (process != NtCurrentProcess()) return STATUS_INVALID_HANDLE;
    if (!base || !size || !*base) return STATUS_INVALID_PARAMETER;
    if (type != MEM_RELEASE) return STATUS_NOT_SUPPORTED;
    if (*size) return STATUS_INVALID_PARAMETER;

    const SIZE_T address = (uintptr_t)*base;
    const SIZE_T page = address / WANI_PAGE_BYTES;
    const uint16_t owner = page < ARRAYSIZE(page_owner) ? page_owner[page] : 0;
    if (!owner || owner == VM_PAGE_FREE) return STATUS_MEMORY_NOT_ALLOCATED;
    if (owner != page + 1 || address % WANI_PAGE_BYTES) return STATUS_FREE_VM_NOT_AT_BASE;
    const SIZE_T end = region_end(page, owner);
    for (SIZE_T i = page; i < end; ++i) page_owner[i] = VM_PAGE_FREE;
    *size = (end - page) * WANI_PAGE_BYTES;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryVirtualMemory(HANDLE process, const void* address, MEMORY_INFORMATION_CLASS kind,
    void* buffer, SIZE_T length, SIZE_T* returned)
{
    if (process != NtCurrentProcess()) return STATUS_INVALID_HANDLE;
    if (kind != MemoryBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (length < sizeof(MEMORY_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    const SIZE_T page = (uintptr_t)address / WANI_PAGE_BYTES;
    const uint16_t owner = page < ARRAYSIZE(page_owner) ? page_owner[page] : 0;
    if (!owner) return STATUS_MEMORY_NOT_ALLOCATED;
    MEMORY_BASIC_INFORMATION info = {0};
    if (owner == VM_PAGE_FREE) {
        info.State = MEM_FREE;
        info.Protect = PAGE_NOACCESS;
    } else {
        info.AllocationBase = (void*)(uintptr_t)((owner - 1) * WANI_PAGE_BYTES);
        info.State = MEM_COMMIT;
        info.AllocationProtect = info.Protect = PAGE_READWRITE;
        info.Type = MEM_PRIVATE;
    }
    info.BaseAddress = (void*)(uintptr_t)(page * WANI_PAGE_BYTES);
    info.RegionSize = (region_end(page, owner) - page) * WANI_PAGE_BYTES;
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
