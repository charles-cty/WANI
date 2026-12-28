/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

static RTL_CRITICAL_SECTION directory_lock = {.LockCount = -1};
static const WCHAR nt_dos_prefix[] = { '\\', '?', '?', '\\' };
static const UNICODE_STRING dos_devices = RTL_CONSTANT_STRING(L"\\DosDevices");
static const UNICODE_STRING dos_alias = RTL_CONSTANT_STRING(L"\\??");
static struct {
    WCHAR name[3];
    UNICODE_STRING device;
} guest_drives[26];
static WCHAR drive_devices[26][32];
static unsigned guest_drive_count;
static WCHAR current_directory[DOS_PATH_CAPACITY];
static size_t current_directory_length;

static void initialize_namespace(void)
{
    static BOOL initialized;
    RtlEnterCriticalSection(&directory_lock);
    if (!initialized) {
        wani_startup_block block;
        if (wani_startup_read(WANI_STARTUP_NAMESPACE, NULL, 0, &block) || !block.bytes ||
            block.bytes > WANI_MAX_TRANSFER_BYTES) __builtin_trap();
        char* data = RtlAllocateHeap(GetProcessHeap(), 0, block.bytes);
        if (!data || wani_startup_read(WANI_STARTUP_NAMESPACE, data, block.bytes, &block) ||
            data[block.bytes - 1]) __builtin_trap();
        uint32_t offset = 0;
        while (offset < block.bytes) {
            uint32_t size = 0;
            while (offset + size < block.bytes && data[offset + size]) ++size;
            if (!offset) {
                uint32_t bytes;
                if (wani_text_convert(WANI_UTF8_TO_UTF16, data, size, current_directory,
                    sizeof(current_directory) - sizeof(WCHAR), &bytes)) __builtin_trap();
                current_directory_length = bytes / sizeof(WCHAR);
                current_directory[current_directory_length] = 0;
                for (size_t i = 0; i < current_directory_length; ++i)
                    if (current_directory[i] == '/') current_directory[i] = '\\';
            } else {
                const WCHAR letter = (WCHAR)data[offset];
                unsigned index = 0;
                while (index < guest_drive_count && guest_drives[index].name[0] != letter) ++index;
                if (index == guest_drive_count) {
                    if (index == 26) __builtin_trap();
                    guest_drives[index].name[0] = letter;
                    guest_drives[index].name[1] = ':';
                    static const WCHAR prefix[] = L"\\Device\\WaniVolume";
                    memcpy(drive_devices[index], prefix, sizeof(prefix));
                    drive_devices[index][ARRAYSIZE(prefix) - 1] = letter;
                    drive_devices[index][ARRAYSIZE(prefix)] = 0;
                    guest_drives[index].device = (UNICODE_STRING){sizeof(prefix), sizeof(prefix) + sizeof(WCHAR), drive_devices[index]};
                    ++guest_drive_count;
                }
            }
            offset += size + 1;
        }
        RtlFreeHeap(GetProcessHeap(), 0, data);
        NtCurrentTeb()->Peb->ProcessParameters->CurrentDirectory.DosPath = (UNICODE_STRING){
            current_directory_length * sizeof(WCHAR), sizeof(current_directory), current_directory};
        initialized = TRUE;
    }
    RtlLeaveCriticalSection(&directory_lock);
}

static RTL_CRITICAL_SECTION* lock_directory(void)
{
    RtlEnterCriticalSection(&directory_lock);
    return &directory_lock;
}

BOOL wani_nt_path_separator(WCHAR value)
{
    return value == '/' || value == '\\';
}

static unsigned find_drive(WCHAR letter)
{
    initialize_namespace();
    if (letter >= 'a' && letter <= 'z') letter -= 'a' - 'A';
    for (unsigned index = 0; index < guest_drive_count; ++index)
        if (letter == guest_drives[index].name[0]) return index;
    return guest_drive_count;
}

ULONG wani_drive_mask(void)
{
    initialize_namespace();
    ULONG mask = 0;
    for (unsigned i = 0; i < guest_drive_count; ++i) mask |= 1u << (guest_drives[i].name[0] - 'A');
    return mask;
}

BOOL wani_nt_drive_exists(WCHAR letter)
{
    const unsigned drive = find_drive(letter);
    return drive < guest_drive_count;
}

static size_t resolve_dos_path(const WCHAR* source, size_t length, WCHAR* path)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    if (!length || length >= DOS_PATH_CAPACITY) return 0;
    for (size_t index = 0; index < length; ++index)
        if (!source[index]) return 0;

    size_t consumed = 0, written = 0;
    if (!written && length >= 2 && source[1] == ':') {
        if (length < 3 || !wani_nt_path_separator(source[2])) return 0;
    } else if (!written && wani_nt_path_separator(source[0])) {
        if (length >= 2 && wani_nt_path_separator(source[1])) return 0;
        path[0] = current_directory[0];
        path[1] = ':';
        written = 2;
    } else if (!written) {
        if (source[0] == '.' && (length == 1 || wani_nt_path_separator(source[1])))
            consumed = length == 1 ? 1 : 2;
        written = current_directory_length;
        memcpy(path, current_directory, written * sizeof(WCHAR));
        if (consumed < length && path[written - 1] != '\\') path[written++] = '\\';
    }
    if (written + length - consumed >= DOS_PATH_CAPACITY) return 0;
    while (consumed < length) {
        WCHAR character = source[consumed++];
        path[written++] = wani_nt_path_separator(character) ? '\\' : character;
    }
    path[written] = 0;
    return written;
}

ULONG WINAPI RtlGetFullPathName_U(const WCHAR* source, ULONG capacity, WCHAR* buffer, WCHAR** part)
{
    if (!source || !*source) return 0;
    if (part) *part = NULL;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR path[DOS_PATH_CAPACITY];
    const size_t length = resolve_dos_path(source, source_length, path);
    if (!length || !wani_nt_drive_exists(path[0])) return 0;

    /* Normalize the displayed DOS path without performing any filesystem operation. */
    size_t write = 3;
    for (size_t read = 3; read < length;) {
        if (path[read] == '\\') {
            ++read;
            continue;
        }
        const size_t start = read;
        while (read < length && path[read] != '\\') ++read;
        const size_t count = read - start;
        if (count == 1 && path[start] == '.') continue;
        if (count == 2 && path[start] == '.' && path[start + 1] == '.') {
            while (write > 3 && path[write - 1] != '\\') --write;
            if (write > 3) --write;
            continue;
        }
        if (write > 3) path[write++] = '\\';
        for (size_t index = 0; index < count; ++index) path[write++] = path[start + index];
    }
    if (write > 3 && wani_nt_path_separator(source[source_length - 1])) {
        if (write == DOS_PATH_CAPACITY - 1) return 0;
        path[write++] = '\\';
    }
    path[write] = 0;

    const ULONG bytes = write * sizeof(WCHAR);
    const ULONG required = bytes + sizeof(WCHAR);
    if (capacity < required) return required;
    memcpy(buffer, path, required);
    if (part && path[write - 1] != '\\') {
        while (path[write - 1] != '\\') --write;
        *part = buffer + write;
    }
    return bytes;
}

NTSTATUS WINAPI RtlDosPathNameToNtPathName_U_WithStatus(const WCHAR* source, UNICODE_STRING* result,
    WCHAR** part, CURDIR* relative)
{
    (void)relative;
    if (!source || !result) return STATUS_OBJECT_NAME_INVALID;
    const WCHAR* alias = source;
    if (!wcsnicmp(source, L"\\\\.\\", 4) || !wcsnicmp(source, L"\\\\?\\", 4)) alias += 4;
    WCHAR translated[DOS_PATH_CAPACITY];
    if (alias != source && !wcsnicmp(alias, L"Volume{", 7)) {
        SIZE_T units = wcslen(source);
        WCHAR letter = wani_volume_letter(source, units);
        if (!letter || (units > 48 && !wani_nt_path_separator(source[48]))) return STATUS_OBJECT_PATH_NOT_FOUND;
        if (units >= DOS_PATH_CAPACITY) return STATUS_NAME_TOO_LONG;
        translated[0] = letter;
        translated[1] = ':';
        memcpy(translated + 2, source + 48, (units - 47) * 2);
        if (units == 48) alias = translated;
        else alias = source = translated;
    }
    if (!wcsicmp(alias, L"NUL") || !wcsicmp(alias, L"CONIN$") || !wcsicmp(alias, L"CONOUT$") ||
        (alias != source && (!wcsicmp(alias, L"MountPointManager") || !wcsicmp(alias, L"KsecDD") ||
         !wcsicmp(alias, L"ConDrv") || (alias[0] && alias[1] == ':' && !alias[2])))) {
        WCHAR path[40] = L"\\??\\";
        wcscpy(path + 4, alias);
        if (part) *part = NULL;
        return RtlCreateUnicodeString(result, path) ? STATUS_SUCCESS : STATUS_NO_MEMORY;
    }
    if (!wcsnicmp(source, L"\\\\.\\pipe\\", 9) || !wcsnicmp(source, L"\\\\?\\pipe\\", 9)) {
        const SIZE_T units = wcslen(source);
        if (units >= DOS_PATH_CAPACITY || units * sizeof(WCHAR) > UINT16_MAX - sizeof(WCHAR))
            return STATUS_NAME_TOO_LONG;
        WCHAR* name = RtlAllocateHeap(GetProcessHeap(), 0, (units + 1) * sizeof(WCHAR));
        if (!name) return STATUS_NO_MEMORY;
        memcpy(name, source, (units + 1) * sizeof(WCHAR));
        memcpy(name, nt_dos_prefix, sizeof(nt_dos_prefix));
        *result = (UNICODE_STRING){units * sizeof(WCHAR), (units + 1) * sizeof(WCHAR), name};
        if (part) *part = name + 9;
        return STATUS_SUCCESS;
    }
    /* Accept the extended DOS spelling returned by GetFinalPathNameByHandle. */
    if (source[0] == '\\' && source[1] == '\\' && source[2] == '?' && source[3] == '\\' &&
        source[4] && source[5] == ':' && source[6] == '\\') source += 4;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR path_storage[DOS_PATH_CAPACITY];
    size_t length = resolve_dos_path(source, source_length, path_storage);
    if (!length) return STATUS_OBJECT_NAME_INVALID;
    const size_t prefix_units = sizeof(nt_dos_prefix) / sizeof(WCHAR);
    const size_t total = prefix_units + length;
    result->Buffer = RtlAllocateHeap(GetProcessHeap(), 0, (total + 1) * sizeof(WCHAR));
    if (!result->Buffer) return STATUS_NO_MEMORY;
    memcpy(result->Buffer, nt_dos_prefix, sizeof(nt_dos_prefix));
    memcpy(result->Buffer + prefix_units, path_storage, (length + 1) * sizeof(WCHAR));
    result->Length = (USHORT)(total * sizeof(WCHAR));
    result->MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
    if (part) {
        *part = NULL;
        if (path_storage[length - 1] != '\\') {
            while (path_storage[length - 1] != '\\') --length;
            *part = result->Buffer + prefix_units + length;
        }
    }
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI RtlDosPathNameToNtPathName_U(const WCHAR* source, UNICODE_STRING* result,
    WCHAR** part, CURDIR* relative)
{
    return RtlDosPathNameToNtPathName_U_WithStatus(source, result, part, relative) == STATUS_SUCCESS;
}

ULONG WINAPI RtlGetCurrentDirectory_U(ULONG capacity, WCHAR* buffer)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    const ULONG required = (current_directory_length + 1) * sizeof(WCHAR);
    if (capacity < required) return required;
    memcpy(buffer, current_directory, required);
    return required - sizeof(WCHAR);
}

NTSTATUS WINAPI RtlSetCurrentDirectory_U(const UNICODE_STRING* directory)
{
    WCHAR path[DOS_PATH_CAPACITY];
    if (directory->Length & 1) return STATUS_OBJECT_PATH_NOT_FOUND;
    size_t length = resolve_dos_path(directory->Buffer, directory->Length / sizeof(WCHAR), path);
    if (!length) return STATUS_OBJECT_PATH_NOT_FOUND;
    if (length > 3 && path[length - 1] == '\\') path[--length] = 0;

    const USHORT bytes = length * sizeof(WCHAR);
    UNICODE_STRING name = {bytes, bytes + sizeof(WCHAR), path};
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE handle;
    IO_STATUS_BLOCK io;
    NTSTATUS status = NtOpenFile(&handle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes, &io,
        FILE_SHARE_READ, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (status) return status;
    status = NtClose(handle);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    memcpy(current_directory, path, (length + 1) * sizeof(WCHAR));
    current_directory_length = length;
    NtCurrentTeb()->Peb->ProcessParameters->CurrentDirectory.DosPath.Length = length * sizeof(WCHAR);
    return STATUS_SUCCESS;
}
void WINAPI RtlFreeUnicodeString(UNICODE_STRING* string)
{
    RtlFreeHeap(GetProcessHeap(), 0, string->Buffer);
    string->Buffer = NULL;
    string->Length = string->MaximumLength = 0;
}

NTSTATUS wani_nt_utf8_path(const UNICODE_STRING* source, char* output, uint32_t* size)
{
    if (source->Length % sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
    uint32_t used = 0;
    for (unsigned index = 0; index < source->Length / sizeof(WCHAR); ++index) {
        uint32_t point = source->Buffer[index];
        if (point >= 0xd800 && point <= 0xdbff) {
            if (++index >= source->Length / 2) return STATUS_INVALID_PARAMETER;
            uint32_t low = source->Buffer[index];
            if (low < 0xdc00 || low > 0xdfff) return STATUS_INVALID_PARAMETER;
            point = 0x10000 + ((point - 0xd800) << 10) + low - 0xdc00;
        } else if (point >= 0xdc00 && point <= 0xdfff) return STATUS_INVALID_PARAMETER;
        unsigned count = point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
        if (used + count > WANI_MAX_PATH_BYTES) return STATUS_INVALID_PARAMETER;
        if (count == 1) output[used++] = (char)point;
        else {
            output[used++] = (char)((count == 2 ? 0xc0 : count == 3 ? 0xe0 : 0xf0) | (point >> (6 * (count - 1))));
            for (unsigned remaining = count - 1; remaining; --remaining)
                output[used++] = (char)(0x80 | ((point >> (6 * (remaining - 1))) & 0x3f));
        }
    }
    *size = used;
    return STATUS_SUCCESS;
}

UNICODE_STRING wani_nt_skip_name(const UNICODE_STRING* name, USHORT bytes)
{
    const USHORT remaining = name->Length - bytes;
    return (UNICODE_STRING){remaining, remaining, name->Buffer + bytes / sizeof(WCHAR)};
}

static BOOL name_starts_with(const UNICODE_STRING* name, const UNICODE_STRING* prefix, BOOLEAN insensitive)
{
    if (name->Length < prefix->Length) return FALSE;
    const UNICODE_STRING head = {prefix->Length, prefix->Length, name->Buffer};
    return !RtlCompareUnicodeString(&head, prefix, insensitive);
}

NTSTATUS wani_nt_split_guest_path(UNICODE_STRING name, GuestPath* path)
{
    initialize_namespace();
    if (name.Length & 1) return STATUS_OBJECT_PATH_NOT_FOUND;
    if (name.Length >= sizeof(nt_dos_prefix) && name.Buffer[0] == '\\' &&
        name.Buffer[1] == '?' && name.Buffer[2] == '?' && name.Buffer[3] == '\\')
        name = wani_nt_skip_name(&name, sizeof(nt_dos_prefix));
    if (name.Length >= 3 * sizeof(WCHAR) && name.Buffer[1] == ':' && wani_nt_path_separator(name.Buffer[2])) {
        const BOOL available = wani_nt_drive_exists(name.Buffer[0]);
        if (!available) return STATUS_ACCESS_DENIED;
        *path = (GuestPath){name.Buffer[0], wani_nt_skip_name(&name, 2 * sizeof(WCHAR))};
        return STATUS_SUCCESS;
    }
    if (name.Length && name.Buffer[0] == '\\') {
        for (unsigned i = 0; i < guest_drive_count; ++i) {
            const UNICODE_STRING* device = &guest_drives[i].device;
            if (!name_starts_with(&name, device, TRUE)) continue;
            UNICODE_STRING remainder = wani_nt_skip_name(&name, device->Length);
            if (!remainder.Length) {
                static WCHAR root[] = L"\\";
                remainder = (UNICODE_STRING)RTL_CONSTANT_STRING(root);
            }
            if (!wani_nt_path_separator(remainder.Buffer[0])) continue;
            *path = (GuestPath){guest_drives[i].name[0], remainder};
            return STATUS_SUCCESS;
        }
    }
    return STATUS_OBJECT_PATH_NOT_FOUND;
}

/* The guest PEB uses session zero. Both aliases refer to the family namespace. */
static const UNICODE_STRING named_directory = RTL_CONSTANT_STRING(L"\\BaseNamedObjects");
static const UNICODE_STRING session_directory = RTL_CONSTANT_STRING(L"\\Sessions\\0\\BaseNamedObjects");
enum { directory_query = 1, directory_traverse = 2, directory_create_object = 4 };

const void* wani_nt_namespace_object(USHORT kind)
{
    if (kind == local_named_directory) return &named_directory;
    if (kind == local_dos_directory) return &dos_devices;
    return &guest_drives[kind - 1];
}

NTSTATUS wani_named_root(const OBJECT_ATTRIBUTES* attr, BOOL create)
{
    if (!attr->RootDirectory) return STATUS_SUCCESS;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(attr->RootDirectory);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    if (wani_nt_handles[slot].local_kind != local_named_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    const ACCESS_MASK required = directory_traverse | (create ? directory_create_object : 0);
    if ((wani_nt_handles[slot].access & required) != required) return STATUS_ACCESS_DENIED;
    const UNICODE_STRING* name = attr->ObjectName;
    if (!name || !name->Length || !name->Buffer || name->Buffer[0] == '\\')
        return STATUS_OBJECT_NAME_INVALID;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtOpenDirectoryObject(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!result || !attributes || !attributes->ObjectName) return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT))) return STATUS_NOT_SUPPORTED;

    const UNICODE_STRING* name = attributes->ObjectName;
    if (!name->Buffer) return STATUS_ACCESS_VIOLATION;
    const BOOLEAN insensitive = (attributes->Attributes & OBJ_CASE_INSENSITIVE) != 0;
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    if (RtlEqualUnicodeString(name, &named_directory, insensitive) ||
        RtlEqualUnicodeString(name, &session_directory, insensitive)) {
        if (access & ~(STANDARD_RIGHTS_REQUIRED | 0xfu)) return STATUS_ACCESS_DENIED;
        return wani_nt_open_local_handle(wani_nt_free_handle_slot(), local_named_directory, flags, access, result);
    }
    if (access != directory_query) return STATUS_NOT_SUPPORTED;
    if (!(name->Length == dos_devices.Length && !RtlCompareUnicodeString(name, &dos_devices, insensitive)) &&
        !(name->Length == dos_alias.Length && !RtlCompareUnicodeString(name, &dos_alias, insensitive)))
        return STATUS_OBJECT_NAME_NOT_FOUND;

    return wani_nt_open_local_handle(wani_nt_free_handle_slot(), local_dos_directory, flags, 0, result);
}

NTSTATUS WINAPI BaseGetNamedObjectDirectory(HANDLE* directory)
{
    *directory = NULL;
    /* Relative synchronization names belong to this process family. */
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtOpenSymbolicLinkObject(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!result || !attributes || !attributes->ObjectName || !attributes->ObjectName->Buffer)
        return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT))) return STATUS_NOT_SUPPORTED;
    if (access != 1 /* SYMBOLIC_LINK_QUERY */) return STATUS_NOT_SUPPORTED;

    const BOOLEAN insensitive = (attributes->Attributes & OBJ_CASE_INSENSITIVE) != 0;
    UNICODE_STRING name = *attributes->ObjectName;
    if (name.Length & 1) return STATUS_OBJECT_NAME_INVALID;
    if (attributes->RootDirectory) {
        const unsigned root = wani_nt_find_handle(attributes->RootDirectory);
        if (root == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
        if (wani_nt_handles[root].file || wani_nt_handles[root].local_kind != local_dos_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    } else {
        const UNICODE_STRING* directory = &dos_alias;
        if (!name_starts_with(&name, directory, insensitive)) {
            directory = &dos_devices;
            if (!name_starts_with(&name, directory, insensitive)) return STATUS_OBJECT_PATH_NOT_FOUND;
        }
        if (name.Length <= directory->Length || name.Buffer[directory->Length / sizeof(WCHAR)] != '\\')
            return STATUS_OBJECT_PATH_NOT_FOUND;
        name = wani_nt_skip_name(&name, directory->Length + sizeof(WCHAR));
    }
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    for (unsigned i = 0; i < guest_drive_count; ++i) {
        const UNICODE_STRING link = RTL_CONSTANT_STRING(guest_drives[i].name);
        if (name.Length == link.Length && name_starts_with(&name, &link, insensitive))
            return wani_nt_open_local_handle(wani_nt_free_handle_slot(), (USHORT)(i + 1), flags, 0, result);
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS WINAPI NtQuerySymbolicLinkObject(HANDLE handle, UNICODE_STRING* target, ULONG* returned)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) {
        if (wani_nt_find_stream(handle) || handle == NtCurrentProcess()) return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    const USHORT kind = wani_nt_handles[slot].local_kind;
    if (!kind || kind > guest_drive_count) return STATUS_OBJECT_TYPE_MISMATCH;
    if (!target) return STATUS_ACCESS_VIOLATION;
    const UNICODE_STRING* device = &guest_drives[kind - 1].device;
    if (returned) *returned = device->MaximumLength;
    if (target->MaximumLength < device->MaximumLength) return STATUS_BUFFER_TOO_SMALL;
    if (!target->Buffer) return STATUS_ACCESS_VIOLATION;
    memcpy(target->Buffer, device->Buffer, device->MaximumLength);
    target->Length = device->Length;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryDirectoryObject(HANDLE handle, DIRECTORY_BASIC_INFORMATION* buffer, ULONG length,
    BOOLEAN single, BOOLEAN restart, ULONG* context, ULONG* returned)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) {
        if (wani_nt_find_stream(handle) || handle == NtCurrentProcess()) return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    if (wani_nt_handles[slot].file || wani_nt_handles[slot].local_kind != local_dos_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    if (!context || (!buffer && length)) return STATUS_ACCESS_VIOLATION;

    static const WCHAR type[] = L"SymbolicLink";
    const ULONG record_bytes = sizeof(*buffer) + sizeof(guest_drives[0].name) + sizeof(type);
    const ULONG start = restart ? 0 : *context;
    const ULONG available = start < guest_drive_count ? guest_drive_count - start : 0;
    ULONG count = length >= sizeof(*buffer) ? (length - sizeof(*buffer)) / record_bytes : 0;
    if (count > available) count = available;
    if (single && count > 1) count = 1;

    if (single && available && !count) {
        if (returned) *returned = sizeof(*buffer) + record_bytes;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (length >= sizeof(*buffer)) {
        unsigned char* strings = (unsigned char*)buffer + (count + 1) * sizeof(*buffer);
        for (ULONG index = 0; index < count; ++index) {
            const WCHAR* name = guest_drives[start + index].name;
            const USHORT name_bytes = sizeof(guest_drives[0].name);
            const USHORT type_bytes = sizeof(type);
            const DIRECTORY_BASIC_INFORMATION entry = {
                {name_bytes - sizeof(WCHAR), name_bytes, (WCHAR*)strings},
                {type_bytes - sizeof(WCHAR), type_bytes, (WCHAR*)(strings + name_bytes)}
            };
            memcpy((unsigned char*)buffer + index * sizeof(*buffer), &entry, sizeof(entry));
            memcpy(strings, name, name_bytes);
            memcpy(strings + name_bytes, type, type_bytes);
            strings += name_bytes + type_bytes;
        }
        memset((unsigned char*)buffer + count * sizeof(*buffer), 0, sizeof(*buffer));
    }
    if (returned) *returned = sizeof(*buffer) + count * record_bytes;
    if (!available) return STATUS_NO_MORE_ENTRIES;
    *context = start + count;
    return single || count == available ? STATUS_SUCCESS : STATUS_MORE_ENTRIES;
}

UINT WINAPI GetLogicalDriveStringsA(UINT capacity, char* buffer)
{
    WCHAR drives[26 * 4 + 1];
    const UINT length = GetLogicalDriveStringsW(ARRAYSIZE(drives), drives);
    if (length >= capacity) return length + 1;
    for (UINT index = 0; index <= length; ++index) buffer[index] = (char)drives[index];
    return length;
}

NTSTATUS wani_nt_query_file_object_name(unsigned slot, void* result, ULONG length, ULONG* required, BOOL normalized)
{
    if (!result && length) return STATUS_ACCESS_VIOLATION;

    const GuestOpenFile* file = wani_nt_handles[slot].file;
    const ULONG prefix_bytes = sizeof(nt_dos_prefix) + 2 * sizeof(WCHAR);
    const ULONG fixed_bytes = sizeof(OBJECT_NAME_INFORMATION) + prefix_bytes + sizeof(WCHAR);
    unsigned char* output = result;
    WCHAR* name = length >= fixed_bytes ? (WCHAR*)(output + sizeof(OBJECT_NAME_INFORMATION)) : NULL;
    uint32_t path_bytes = file->name_bytes;
    if (normalized) {
        void* path = name ? (unsigned char*)name + prefix_bytes : NULL;
        const ULONG capacity = name ? (length - fixed_bytes) & ~1u : 0;
        const NTSTATUS status = (NTSTATUS)wani_get_file_name(wani_nt_handles[slot].id, path,
            min(capacity, WANI_MAX_FILE_NAME_BYTES), &path_bytes);
        if (status && status != STATUS_BUFFER_OVERFLOW) return status;
    }
    const ULONG size = fixed_bytes + path_bytes;
    if (path_bytes + prefix_bytes + sizeof(WCHAR) > UINT16_MAX) return STATUS_NAME_TOO_LONG;
    if (required) *required = size;
    if (length < sizeof(OBJECT_NAME_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (length < size) return STATUS_BUFFER_OVERFLOW;

    memcpy(name, nt_dos_prefix, sizeof(nt_dos_prefix));
    name[ARRAYSIZE(nt_dos_prefix)] = file->drive;
    name[ARRAYSIZE(nt_dos_prefix) + 1] = ':';
    if (!normalized) memcpy((unsigned char*)name + prefix_bytes, file->name, path_bytes);
    const USHORT bytes = prefix_bytes + path_bytes;
    name[bytes / sizeof(WCHAR)] = 0;
    const OBJECT_NAME_INFORMATION info = {{bytes, bytes + sizeof(WCHAR), name}};
    memcpy(result, &info, sizeof(info));
    return STATUS_SUCCESS;
}

DWORD WINAPI GetFinalPathNameByHandleW(HANDLE handle, WCHAR* output, DWORD capacity, DWORD flags)
{
    if (flags & ~(FILE_NAME_OPENED | VOLUME_NAME_GUID | VOLUME_NAME_NONE | VOLUME_NAME_NT)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if ((flags & VOLUME_NAME_GUID) && (flags & (VOLUME_NAME_NT | VOLUME_NAME_NONE))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const BOOL normalized = !(flags & FILE_NAME_OPENED);
    flags &= ~FILE_NAME_OPENED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    struct {
        OBJECT_NAME_INFORMATION info;
        WCHAR name[MAX_PATH];
    } local;
    OBJECT_NAME_INFORMATION* info = &local.info;
    ULONG bytes;
    NTSTATUS status = wani_nt_query_file_object_name(slot, &local, sizeof(local), &bytes, normalized);
    if (status == STATUS_BUFFER_OVERFLOW) {
        info = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
        if (!info) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        status = wani_nt_query_file_object_name(slot, info, bytes, NULL, normalized);
    }

    DWORD result = 0;
    if (set_ntstatus(status)) {
        if (flags == (VOLUME_NAME_NONE | VOLUME_NAME_NT)) {
            SetLastError(ERROR_INVALID_PARAMETER);
            goto done;
        }
        const WCHAR* name = info->Name.Buffer + ARRAYSIZE(nt_dos_prefix);
        DWORD units = info->Name.Length / sizeof(WCHAR) - ARRAYSIZE(nt_dos_prefix);
        const WCHAR* prefix = L"\\\\?\\";
        WCHAR guid[49];
        DWORD prefix_units = 4;
        if (flags != VOLUME_NAME_DOS) {
            const unsigned drive = find_drive(name[0]);
            if (drive == guest_drive_count) __builtin_trap();
            name += 2;
            units -= 2;
            prefix = guest_drives[drive].device.Buffer;
            prefix_units = flags == VOLUME_NAME_NT ? guest_drives[drive].device.Length / sizeof(WCHAR) : 0;
            if (flags == VOLUME_NAME_GUID) {
                wani_volume_link(guest_drives[drive].name[0], guid);
                guid[1] = '\\';
                prefix = guid;
                prefix_units = 48;
            }
        }
        result = prefix_units + units;
        if (result < capacity) {
            memcpy(output, prefix, prefix_units * sizeof(WCHAR));
            memcpy(output + prefix_units, name, (units + 1) * sizeof(WCHAR));
        } else {
            if (flags != VOLUME_NAME_NONE) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            ++result;
        }
    }
done:
    if (info != &local.info) RtlFreeHeap(GetProcessHeap(), 0, info);
    return result;
}

BOOL WINAPI GetVolumePathNameW(const WCHAR* source, WCHAR* result, DWORD capacity)
{
    if (!source || !*source || !result || !capacity) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (source[0] == '\\' && source[1] == '?' && source[2] == '?' && source[3] == '\\')
        return set_ntstatus(STATUS_OBJECT_NAME_INVALID);

    WCHAR qualifier = 0;
    if (source[0] == '\\' && source[1] == '\\' && (source[2] == '?' || source[2] == '.') && source[3] == '\\') {
        qualifier = source[2];
        source += 4;
        if (!source[0] || source[1] != ':' || !wani_nt_path_separator(source[2]))
            return set_ntstatus(STATUS_OBJECT_NAME_INVALID);
    }

    const WCHAR bare_root[] = {source[0], ':', '\\', 0};
    if (source[1] == ':' && !source[2]) source = bare_root;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR resolved[DOS_PATH_CAPACITY];
    if (!resolve_dos_path(source, source_length, resolved)) return set_ntstatus(STATUS_OBJECT_NAME_INVALID);
    const WCHAR drive = resolved[0];
    if (!wani_nt_drive_exists(drive)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    const DWORD prefix_units = qualifier ? 4 : 0;
    if (capacity < prefix_units + 3) {
        result[0] = 0;
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }

    if (qualifier) {
        const WCHAR prefix[] = {'\\', '\\', qualifier, '\\'};
        memcpy(result, prefix, sizeof(prefix));
    }
    result[prefix_units] = drive;
    result[prefix_units + 1] = ':';
    if (capacity == prefix_units + 3) result[prefix_units + 2] = 0;
    else {
        result[prefix_units + 2] = '\\';
        result[prefix_units + 3] = 0;
    }
    return TRUE;
}

UINT WINAPI GetDriveTypeW(const WCHAR* root)
{
    if (!root) root = L"\\";
    const WCHAR drive_root[] = {root[0], ':', '\\', 0};
    if (root[0] && root[1] == ':' && !root[2]) root = drive_root;
    UNICODE_STRING path;
    if (!RtlDosPathNameToNtPathName_U(root, &path, NULL, NULL)) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return DRIVE_NO_ROOT_DIR;
    }
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE handle;
    const NTSTATUS opened = NtOpenFile(&handle, SYNCHRONIZE, &attributes, &io, 0,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    RtlFreeUnicodeString(&path);
    if (!set_ntstatus(opened)) return DRIVE_NO_ROOT_DIR;
    FILE_FS_DEVICE_INFORMATION device;
    const NTSTATUS queried = NtQueryVolumeInformationFile(handle, &io, &device, sizeof(device), FileFsDeviceInformation);
    NtClose(handle);
    if (!set_ntstatus(queried)) return DRIVE_UNKNOWN;
    switch (device.DeviceType) {
    case FILE_DEVICE_CD_ROM:
    case FILE_DEVICE_CD_ROM_FILE_SYSTEM: return DRIVE_CDROM;
    case FILE_DEVICE_VIRTUAL_DISK: return DRIVE_RAMDISK;
    case FILE_DEVICE_NETWORK_FILE_SYSTEM: return DRIVE_REMOTE;
    case FILE_DEVICE_DISK:
    case FILE_DEVICE_DISK_FILE_SYSTEM:
        if (device.Characteristics & FILE_REMOTE_DEVICE) return DRIVE_REMOTE;
        return device.Characteristics & FILE_REMOVABLE_MEDIA ? DRIVE_REMOVABLE : DRIVE_FIXED;
    default: return DRIVE_UNKNOWN;
    }
}

BOOL WINAPI GetVolumePathNameA(const char* source, char* result, DWORD capacity)
{
    if (!source || !*source || !result || !capacity) return set_ntstatus(STATUS_INVALID_PARAMETER);
    const WCHAR* wide_path = file_name_AtoW(source, FALSE);
    WCHAR root[8] = {0};
    if (!wide_path) return FALSE;
    if (!GetVolumePathNameW(wide_path, root, min(capacity, ARRAYSIZE(root)))) {
        if (GetLastError() == ERROR_FILENAME_EXCED_RANGE) result[0] = 0;
        return FALSE;
    }
    for (DWORD index = 0; index < ARRAYSIZE(root); ++index) {
        result[index] = (char)root[index];
        if (!root[index]) break;
    }
    return TRUE;
}

/* Section names are immutable snapshots. The caller holds the handle lock. */
NTSTATUS wani_section_remember_path(HANDLE section, HANDLE file)
{
    const unsigned source = wani_nt_find_file_handle(file), slot = wani_nt_find_handle(section);
    if (source == ARRAYSIZE(wani_nt_handles)) return STATUS_SUCCESS;
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    GuestOpenFile* opened = wani_nt_handles[source].file;
    const unsigned drive = find_drive(opened->drive);
    if (drive == guest_drive_count) return STATUS_INVALID_HANDLE;
    const UNICODE_STRING* prefix = &guest_drives[drive].device;
    ULONG bytes = prefix->Length + opened->name_bytes;
    if (bytes > UINT16_MAX - 2) return STATUS_NAME_TOO_LONG;
    WCHAR* path = RtlAllocateHeap(GetProcessHeap(), 0, bytes + 2);
    if (!path) return STATUS_NO_MEMORY;
    memcpy(path, prefix->Buffer, prefix->Length);
    memcpy(path + prefix->Length / 2, opened->name, opened->name_bytes);
    path[bytes / 2] = 0;
    wani_nt_handles[slot].object->state = path;
    return STATUS_SUCCESS;
}

const WCHAR* wani_section_path(HANDLE section)
{
    const unsigned slot = wani_nt_find_handle(section);
    if (slot == ARRAYSIZE(wani_nt_handles) || !wani_nt_handles[slot].object ||
        wani_nt_handles[slot].object->type != WANI_OBJECT_SECTION) return NULL;
    return wani_nt_handles[slot].object->state;
}
