/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/guest_abi.h"
#include "memoryapi.h"
#include "winnls.h"

HANDLE WINAPI CreateFileMappingA(HANDLE file, SECURITY_ATTRIBUTES* attributes, DWORD protect,
    DWORD high, DWORD low, const char* name)
{
    if (!name) return CreateFileMappingW(file, attributes, protect, high, low, NULL);
    WCHAR wide[MAX_PATH];
    if (!MultiByteToWideChar(CP_ACP, 0, name, -1, wide, ARRAYSIZE(wide))) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return NULL;
    }
    return CreateFileMappingW(file, attributes, protect, high, low, wide);
}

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
    __attribute__((cleanup(wani_completion_resume))) BOOL paused = timeout_ns && wani_completion_pause();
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

typedef struct ViewName {
    struct ViewName* next;
    wani_vm_range range;
    WCHAR path[];
} ViewName;
static ViewName* view_names; /* Protected by the guest handle lock. */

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
    if (attributes && attributes->ObjectName) {
        if (file || (protect != PAGE_READONLY && protect != PAGE_READWRITE)) return STATUS_NOT_SUPPORTED;
        if (size->QuadPart > WANI_MAX_MEMORY_BYTES) return STATUS_QUOTA_EXCEEDED;
        return wani_open_named_section(section, access, attributes, size->QuadPart, protect == PAGE_READWRITE, TRUE);
    }
    if (attributes && (attributes->Length != sizeof(*attributes) || attributes->ObjectName ||
        attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~OBJ_OPENIF))) return STATUS_NOT_SUPPORTED;

    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    uint32_t file_id = 0;
    if (file) {
        const NTSTATUS status = wani_section_file_id(file, &file_id);
        if (status) return status;
    }
    const SectionCreate options = {size ? (uint64_t)size->QuadPart : 0, protect, access, file_id};
    NTSTATUS status = wani_create_object(WANI_OBJECT_SECTION, 0, access, 0, create_section_object, &options, NULL, section);
    if (!status && file && (status = wani_section_remember_path(*section, file))) {
        NtClose(*section);
        *section = NULL;
    }
    return status;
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    const ACCESS_MASK required = protect == PAGE_READWRITE ? SECTION_MAP_WRITE : SECTION_MAP_READ;
    const NTSTATUS rights = wani_object_id(section, WANI_OBJECT_SECTION, required, &id);
    if (rights) return rights;
    wani_vm_range range = {(uintptr_t)*base, *size};
    const WCHAR* path = wani_section_path(section);
    ViewName* view = NULL;
    if (path) {
        const SIZE_T bytes = 2 * (wcslen(path) + 1);
        view = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*view) + bytes);
        if (!view) return STATUS_NO_MEMORY;
        memcpy(view->path, path, bytes);
    }
    /* The SDK can have wider addresses than the caller of MapViewOfFile. */
    const ULONG placement = wani_pe_address_bits == 32 ? WANI_VM_ADDRESS32 : 0;
    const NTSTATUS status = (NTSTATUS)wani_section_map(id, &range, offset ? offset->QuadPart : 0, protect | placement);
    if (view) {
        if (status) RtlFreeHeap(GetProcessHeap(), 0, view);
        else {
            view->range = range;
            view->next = view_names;
            view_names = view;
        }
    }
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    NTSTATUS status = wani_section_unmap((uintptr_t)address);
    if (!status) for (ViewName** link = &view_names; *link; link = &(*link)->next) {
        ViewName* view = *link;
        if ((uintptr_t)address - view->range.address >= view->range.bytes) continue;
        *link = view->next;
        RtlFreeHeap(GetProcessHeap(), 0, view);
        break;
    }
    return status;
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

static void classify_image_region(const void* address, wani_vm_region* region)
{
    MEMORY_IMAGE_INFORMATION image = {0};
    if (!wani_image_snapshot(address, &image, NULL)) {
        region->type = MEM_IMAGE;
        region->allocation_base = (uintptr_t)image.ImageBase;
        region->allocation_bytes = image.SizeOfImage;
    }
}

static NTSTATUS query_memory_region(const void* address, void* buffer, SIZE_T length, SIZE_T* returned)
{
    const SIZE_T prefix = offsetof(MEMORY_REGION_INFORMATION, CommitSize);
    if (length < prefix) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_vm_region region;
    const NTSTATUS status = (NTSTATUS)wani_vm_query((uintptr_t)address, &region);
    if (status || region.state == MEM_FREE) return STATUS_INVALID_ADDRESS;
    classify_image_region(address, &region);
    const MEMORY_REGION_INFORMATION info = {
        .AllocationBase = (void*)(uintptr_t)region.allocation_base,
        .AllocationProtect = region.allocation_protect,
        .Private = region.type == MEM_PRIVATE,
        .MappedImage = region.type == MEM_IMAGE,
        .RegionSize = (SIZE_T)region.allocation_bytes,
        .CommitSize = (SIZE_T)region.committed_bytes
    };
    SIZE_T written = min(length, sizeof(info));
    written -= (written - prefix) % sizeof(SIZE_T);
    memcpy(buffer, &info, written);
    if (returned) *returned = written;
    return STATUS_SUCCESS;
}

static NTSTATUS query_native_region(HANDLE process, const void* address, MEMORY_INFORMATION_CLASS kind,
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
    classify_image_region(address, &region);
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

static NTSTATUS mapped_name(const void* address, UNICODE_STRING* path)
{
    MEMORY_IMAGE_INFORMATION image = {0};
    NTSTATUS status = wani_image_snapshot(address, &image, path);
    if (status != STATUS_NOT_FOUND) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    for (ViewName* v = view_names; v; v = v->next) {
        if ((uintptr_t)address - v->range.address < v->range.bytes)
            return RtlCreateUnicodeString(path, v->path) ? STATUS_SUCCESS : STATUS_NO_MEMORY;
    }
    return STATUS_INVALID_ADDRESS;
}

static void store_size(void* dest, unsigned width, uint64_t value)
{
    if (dest) memcpy(dest, &value, width);
}

NTSTATUS wani_query_memory(HANDLE process, const void* address, MEMORY_INFORMATION_CLASS kind,
    void* buffer, SIZE_T length, void* returned, unsigned width)
{
    NTSTATUS status = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (status) return status;
    if (kind == MemoryBasicInformation || kind == MemoryRegionInformation) {
        if (width == sizeof(SIZE_T)) return query_native_region(process, address, kind, buffer, length, returned);
        wani_vm_region region;
        status = wani_vm_query((uintptr_t)address, &region);
        if (status) return status;
        classify_image_region(address, &region);
        const BOOL basic = kind == MemoryBasicInformation;
        const SIZE_T prefix = basic ? (width == 4 ? 28 : 48) : 2 * width + 8;
        if (length < prefix) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return STATUS_ACCESS_VIOLATION;
        if (!basic && region.state == MEM_FREE) return STATUS_INVALID_ADDRESS;
        uint64_t record[6] = {0};
        BYTE* data = (BYTE*)record;
        SIZE_T bytes = prefix;
        if (basic) {
            store_size(data, width, region.base);
            store_size(data + width, width, region.allocation_base);
            memcpy(data + 2 * width, &region.allocation_protect, 4);
            store_size(data + 3 * width, width, region.bytes);
            const ULONG tail[] = {region.state, region.protect, region.type};
            memcpy(data + 4 * width, tail, sizeof(tail));
        } else {
            store_size(data, width, region.allocation_base);
            const ULONG attributes[] = {region.allocation_protect,
                region.type == MEM_IMAGE ? 4 : region.type == MEM_PRIVATE};
            memcpy(data + width, attributes, sizeof(attributes));
            store_size(data + width + 8, width, region.allocation_bytes);
            store_size(data + prefix, width, region.committed_bytes);
            bytes += min(3, (length - prefix) / width) * width;
        }
        memcpy(buffer, record, bytes);
        store_size(returned, width, bytes);
        return STATUS_SUCCESS;
    }
    if (kind == MemoryWorkingSetExInformation) {
        const SIZE_T stride = width * 2;
        if (length < stride || length % stride) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return STATUS_ACCESS_VIOLATION;
        for (SIZE_T offset = 0; offset < length; offset += stride) {
            BYTE* item = (BYTE*)buffer + offset;
            uint64_t p = 0, flags = 0;
            memcpy(&p, item, width);
            wani_vm_region region;
            if (p <= UINTPTR_MAX && !wani_vm_query((uintptr_t)p, &region) && region.state == MEM_COMMIT &&
                !(region.protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                flags = 1 | ((region.protect & 0x7ffu) << 4);
                if (region.type == MEM_MAPPED) flags |= 0x8002;
            }
            store_size(item + width, width, flags);
        }
        store_size(returned, width, length);
        return STATUS_SUCCESS;
    }
    if (kind != MemoryMappedFilenameInformation && kind != MemoryImageInformation &&
        kind != MemoryImageExtensionInformation) return STATUS_INVALID_INFO_CLASS;
    if ((uintptr_t)address == UINTPTR_MAX) return STATUS_INVALID_PARAMETER;
    if (kind == MemoryMappedFilenameInformation) {
        UNICODE_STRING name = {0};
        status = mapped_name(address, &name);
        if (status) return status;
        const SIZE_T header = 2 * width, bytes = header + name.Length + 2;
        store_size(returned, width, bytes);
        if (length < header) status = STATUS_INFO_LENGTH_MISMATCH;
        else if (length < bytes) status = STATUS_BUFFER_OVERFLOW;
        else if (!buffer) status = STATUS_ACCESS_VIOLATION;
        else {
            memset(buffer, 0, header);
            const USHORT fields[] = {name.Length, name.Length + 2};
            memcpy(buffer, fields, sizeof(fields));
            BYTE* text = (BYTE*)buffer + header;
            store_size((BYTE*)buffer + width, width, (uintptr_t)text);
            memcpy(text, name.Buffer, name.Length + 2);
        }
        RtlFreeUnicodeString(&name);
        return status;
    }
    const BOOL extension = kind == MemoryImageExtensionInformation;
    const ULONG bytes = extension ? 8 + 2 * width : 3 * width;
    if (length < bytes) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    if (extension) {
        uint64_t selector;
        memcpy(&selector, buffer, 8);
        if (!address || selector) return STATUS_INVALID_PARAMETER;
    }
    MEMORY_IMAGE_INFORMATION info = {0};
    status = wani_image_snapshot(address, &info, NULL);
    if (status == STATUS_NOT_FOUND) {
        wani_vm_region region;
        if (!address || wani_vm_query((uintptr_t)address, &region) || region.state == MEM_FREE)
            return extension ? STATUS_MEMORY_NOT_ALLOCATED : STATUS_INVALID_ADDRESS;
        if (extension) return STATUS_INVALID_ADDRESS;
    } else if (status) return status;
    /* Translated images have no native extension mapping or signing level. */
    memset(buffer, 0, bytes);
    if (!extension) {
        store_size(buffer, width, (uintptr_t)info.ImageBase);
        store_size((BYTE*)buffer + width, width, info.SizeOfImage);
    }
    store_size(returned, width, bytes);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryVirtualMemory(HANDLE process, const void* address, MEMORY_INFORMATION_CLASS kind,
    void* buffer, SIZE_T length, SIZE_T* returned)
{
    return wani_query_memory(process, address, kind, buffer, length, returned, sizeof(SIZE_T));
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
