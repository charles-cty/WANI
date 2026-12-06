/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/guest_abi.h"
#include "memoryapi.h"

_Static_assert(sizeof(wani_vm_range) == 16 && sizeof(wani_vm_region) == 56 &&
    offsetof(wani_vm_region, allocation_protect) == 40, "VM import record layout");

static NTSTATUS copy_process_memory(HANDLE process, ACCESS_MASK access, void* destination,
    const void* source, SIZE_T size, SIZE_T* transferred)
{
    NTSTATUS status = wani_check_process_access(process, access);
    uint64_t copied = 0;
    if (!status) status = (NTSTATUS)wani_vm_transfer(destination, source, size, &copied);
    if (transferred) *transferred = (SIZE_T)copied;
    return status;
}

NTSTATUS WINAPI NtReadVirtualMemory(HANDLE process, const void* address, void* buffer, SIZE_T size, SIZE_T* transferred)
{
    return copy_process_memory(process, PROCESS_VM_READ, buffer, address, size, transferred);
}

NTSTATUS WINAPI NtWriteVirtualMemory(HANDLE process, void* address, const void* buffer, SIZE_T size, SIZE_T* transferred)
{
    return copy_process_memory(process, PROCESS_VM_WRITE, address, buffer, size, transferred);
}

NTSTATUS WINAPI NtFlushInstructionCache(HANDLE process, const void* address, SIZE_T size)
{
    /* Guest mappings contain data. The AOT image is separate from guest memory. */
    (void)address;
    (void)size;
    return wani_check_process_access(process, 0);
}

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

typedef struct SectionCreate {
    uint64_t bytes;
    ULONG protection;
    ACCESS_MASK access;
    uint32_t file;
} SectionCreate;

static NTSTATUS create_section_object(const void* context, uint32_t* id)
{
    const SectionCreate* options = context;
    return (NTSTATUS)wani_section_create(options->bytes, options->protection, options->access, options->file, id);
}

NTSTATUS WINAPI NtCreateSection(HANDLE* section, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    const LARGE_INTEGER* size, ULONG protect, ULONG type, HANDLE file)
{
    if (!section) return STATUS_INVALID_PARAMETER;
    *section = NULL;
    if ((size && size->QuadPart < 0) || (!file && (!size || !size->QuadPart))) return STATUS_INVALID_PARAMETER;
    if (type != SEC_COMMIT) return STATUS_NOT_SUPPORTED;
    if (attributes && (attributes->Length != sizeof(*attributes) || attributes->ObjectName ||
        attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~OBJ_OPENIF))) return STATUS_NOT_SUPPORTED;

    uint32_t file_id = 0;
    if (file) {
        const NTSTATUS status = wani_section_file_id(file, &file_id);
        if (status) return status;
    }
    if (sizeof(void*) == 4) return STATUS_NOT_SUPPORTED;
    const SectionCreate options = {size ? (uint64_t)size->QuadPart : 0, protect, access, file_id};
    return wani_create_object(WANI_OBJECT_SECTION, 0, access, 0, create_section_object, &options, NULL, section);
}

NTSTATUS WINAPI NtCreateSectionEx(HANDLE* section, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    const LARGE_INTEGER* size, ULONG protect, ULONG type, HANDLE file, MEM_EXTENDED_PARAMETER* parameters, ULONG count)
{
    if (parameters || count) return STATUS_NOT_SUPPORTED;
    return NtCreateSection(section, access, attributes, size, protect, type, file);
}

NTSTATUS WINAPI NtQuerySection(HANDLE section, SECTION_INFORMATION_CLASS kind, void* buffer,
    SIZE_T length, SIZE_T* returned)
{
    SIZE_T required;
    switch (kind) {
    case SectionBasicInformation: required = sizeof(SECTION_BASIC_INFORMATION); break;
    case SectionImageInformation: required = sizeof(SECTION_IMAGE_INFORMATION); break;
    default: return STATUS_INVALID_INFO_CLASS;
    }
    if (length < required) return STATUS_INFO_LENGTH_MISMATCH;
    uint32_t id;
    const NTSTATUS rights = wani_object_id(section, WANI_OBJECT_SECTION, SECTION_QUERY, &id);
    if (rights) return rights;

    wani_section_info info;
    const NTSTATUS status = (NTSTATUS)wani_section_query(id, &info);
    if (status) return status;
    if (kind == SectionImageInformation) return STATUS_SECTION_NOT_IMAGE;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    SECTION_BASIC_INFORMATION basic;
    memset(&basic, 0, sizeof(basic));
    basic.Attributes = info.file_backed ? SEC_FILE : SEC_COMMIT;
    basic.Size.QuadPart = info.bytes;
    memcpy(buffer, &basic, sizeof(basic));
    if (returned) *returned = required;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtMapViewOfSectionEx(HANDLE section, HANDLE process, void** base, const LARGE_INTEGER* offset,
    SIZE_T* size, ULONG flags, ULONG protect, MEM_EXTENDED_PARAMETER* parameters, ULONG count)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!base || !size || (offset && offset->QuadPart < 0)) return STATUS_INVALID_PARAMETER;
    if (flags || parameters || count) return STATUS_NOT_SUPPORTED;
    uint32_t id;
    const ACCESS_MASK required = protect == PAGE_READWRITE ? SECTION_MAP_WRITE : SECTION_MAP_READ;
    const NTSTATUS rights = wani_object_id(section, WANI_OBJECT_SECTION, required, &id);
    if (rights) return rights;
    wani_vm_range range = {(uintptr_t)*base, *size};
    const NTSTATUS status = (NTSTATUS)wani_section_map(id, &range, offset ? offset->QuadPart : 0, protect);
    if (!status) {
        *base = (void*)(uintptr_t)range.address;
        *size = (SIZE_T)range.bytes;
    }
    return status;
}

NTSTATUS WINAPI NtMapViewOfSection(HANDLE section, HANDLE process, void** base, ULONG_PTR zero_bits,
    SIZE_T commit, const LARGE_INTEGER* offset, SIZE_T* size, SECTION_INHERIT inherit, ULONG flags, ULONG protect)
{
    if (zero_bits || commit || (inherit != ViewShare && inherit != ViewUnmap)) return STATUS_NOT_SUPPORTED;
    return NtMapViewOfSectionEx(section, process, base, offset, size, flags, protect, NULL, 0);
}

NTSTATUS WINAPI NtUnmapViewOfSectionEx(HANDLE process, void* address, ULONG flags)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (flags) return STATUS_NOT_SUPPORTED;
    return (NTSTATUS)wani_section_unmap((uintptr_t)address);
}

NTSTATUS WINAPI NtUnmapViewOfSection(HANDLE process, void* address)
{
    return NtUnmapViewOfSectionEx(process, address, 0);
}

NTSTATUS WINAPI NtFlushVirtualMemory(HANDLE process, const void** address, SIZE_T* size, IO_STATUS_BLOCK* io)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!address || !size) return STATUS_ACCESS_VIOLATION;
    const uintptr_t original = (uintptr_t)*address;
    if (*size > UINTPTR_MAX - original) return STATUS_INVALID_PARAMETER;
    const NTSTATUS status = (NTSTATUS)wani_view_flush(*address, *size);
    *address = (const void*)(original & ~(uintptr_t)(WANI_VM_PAGE_BYTES - 1));
    if (io) *io = (IO_STATUS_BLOCK){.Status = status};
    return status;
}

DWORD WINAPI DiscardVirtualMemory(void* base, SIZE_T size)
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

static NTSTATUS pin_virtual_memory(HANDLE process, void** base, SIZE_T* size, ULONG flags, BOOL lock)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_VM_OPERATION);
    if (access) return access;
    if (!flags || (flags & ~3u)) return STATUS_INVALID_PARAMETER;
    if (flags & 2u) return STATUS_PRIVILEGE_NOT_HELD;
    if (!base || !size) return STATUS_ACCESS_VIOLATION;
    wani_vm_range range = {(uintptr_t)*base, *size};
    const NTSTATUS status = (NTSTATUS)wani_vm_pin(&range, lock);
    if (status >= 0) {
        *base = (void*)(uintptr_t)range.address;
        *size = (SIZE_T)range.bytes;
    }
    return status;
}

NTSTATUS WINAPI NtLockVirtualMemory(HANDLE process, void** base, SIZE_T* size, ULONG flags)
{
    return pin_virtual_memory(process, base, size, flags, TRUE);
}

NTSTATUS WINAPI NtUnlockVirtualMemory(HANDLE process, void** base, SIZE_T* size, ULONG flags)
{
    return pin_virtual_memory(process, base, size, flags, FALSE);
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
        .Private = region.type == MEM_PRIVATE,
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

BOOL WINAPI QueryVirtualMemoryInformation(HANDLE process, const void* address,
    WIN32_MEMORY_INFORMATION_CLASS kind, void* buffer, SIZE_T length, SIZE_T* returned)
{
    if (kind != MemoryRegionInfo) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (length < sizeof(WIN32_MEMORY_REGION_INFORMATION)) return set_ntstatus(STATUS_INFO_LENGTH_MISMATCH);
    return set_ntstatus(NtQueryVirtualMemory(process, address, MemoryRegionInformation, buffer, length, returned));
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
