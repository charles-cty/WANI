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
static WCHAR drive_devices[26][49];
static unsigned guest_drive_count;
typedef struct NtVolume {
    UNICODE_STRING name;
    WCHAR storage[33];
} NtVolume;
static NtVolume* nt_volumes;
static unsigned nt_volume_count;
enum { nt_volume_base = WANI_DEVICE_VOLUME_BASE };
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
        nt_volumes = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY,
            (block.bytes / 22 + 1) * sizeof(*nt_volumes));
        if (!nt_volumes) __builtin_trap();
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
            } else if (data[offset] == '/') {
                unsigned units = 0;
                while (units < size && (units == 0 || data[offset + units] != '/')) ++units;
                /* The canonical root has two components: Device and HarddiskVolumeN. */
                while (units < size && data[offset + units] == '/') ++units;
                while (units < size && data[offset + units] != '/') ++units;
                /* Compare the full name so volume 3 and volume 13 remain distinct. */
                unsigned index;
                for (index = 0; index < nt_volume_count; ++index) {
                    if (nt_volumes[index].name.Length != units * 2) continue;
                    unsigned i = 0;
                    while (i < units && nt_volumes[index].storage[i] ==
                        (data[offset + i] == '/' ? '\\' : data[offset + i])) ++i;
                    if (i == units) break;
                }
                if (index == nt_volume_count) {
                    NtVolume* volume = &nt_volumes[nt_volume_count++];
                    if (units >= ARRAYSIZE(volume->storage)) __builtin_trap();
                    for (unsigned i = 0; i < units; ++i)
                        volume->storage[i] = data[offset + i] == '/' ? '\\' : data[offset + i];
                    volume->name = (UNICODE_STRING){units * 2, (units + 1) * 2, volume->storage};
                }
            } else {
                const WCHAR letter = (WCHAR)data[offset];
                unsigned index = 0;
                while (index < guest_drive_count && guest_drives[index].name[0] != letter) ++index;
                if (index == guest_drive_count) {
                    if (index == 26) __builtin_trap();
                    guest_drives[index].name[0] = letter;
                    guest_drives[index].name[1] = ':';
                    /* A DOS-only mount has a GUID alias, without an implicit NT device. */
                    wani_volume_link(letter, drive_devices[index]);
                    guest_drives[index].device = (UNICODE_STRING){96, 98, drive_devices[index]};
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
    initialize_namespace();
    if (letter >= nt_volume_base) return (unsigned)(letter - nt_volume_base) < nt_volume_count;
    const unsigned drive = find_drive(letter);
    return drive < guest_drive_count;
}

const UNICODE_STRING* wani_nt_root_name(WCHAR root)
{
    initialize_namespace();
    if (root >= nt_volume_base && wani_nt_drive_exists(root)) return &nt_volumes[root - nt_volume_base].name;
    return NULL;
}

const UNICODE_STRING* wani_nt_volume_name(WCHAR root)
{
    const UNICODE_STRING* name = wani_nt_root_name(root);
    if (name) return name;
    const unsigned drive = find_drive(root);
    return drive < guest_drive_count ? &guest_drives[drive].device : NULL;
}

WCHAR wani_nt_device_volume(const UNICODE_STRING* name)
{
    initialize_namespace();
    for (unsigned i = 0; i < nt_volume_count; ++i)
        if (RtlEqualUnicodeString(name, &nt_volumes[i].name, TRUE)) return nt_volume_base + i;
    return 0;
}

NTSTATUS wani_nt_absolute_path(WCHAR root, char* path, uint32_t* length)
{
    const UNICODE_STRING* name = wani_nt_root_name(root);
    const uint32_t prefix = name ? name->Length / 2 + 1 : 3;
    if (*length + prefix > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    memmove(path + prefix, path, *length);
    if (name) {
        for (unsigned i = 0; i < name->Length / 2; ++i)
            path[i] = name->Buffer[i] == '\\' ? '/' : (char)name->Buffer[i];
        path[prefix - 1] = '/';
    } else {
        path[0] = (char)root; path[1] = ':'; path[2] = '/';
    }
    *length += prefix;
    return STATUS_SUCCESS;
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

static ULONG copy_dos_path(const WCHAR* path, size_t units, ULONG capacity, WCHAR* buffer, WCHAR** part)
{
    if (part) *part = NULL;
    const ULONG bytes = units * sizeof(WCHAR);
    if (capacity < bytes + sizeof(WCHAR)) return bytes + sizeof(WCHAR);
    memcpy(buffer, path, bytes);
    buffer[units] = 0;
    if (part) {
        size_t i = units;
        while (i && path[i - 1] != '\\') --i;
        if (i < units) *part = buffer + i;
    }
    return bytes;
}

ULONG WINAPI RtlGetFullPathName_U(const WCHAR* source, ULONG capacity, WCHAR* buffer, WCHAR** part)
{
    if (!source || !*source) return 0;
    if (part) *part = NULL;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    if (source_length >= DOS_PATH_CAPACITY) return 0;
    const ULONG device = RtlIsDosDeviceName_U(source);
    if (device) {
        WCHAR path[12] = L"\\\\.\\";
        const size_t units = (device & 0xffff) / 2;
        memcpy(path + 4, source + (device >> 16) / 2, units * 2);
        const ULONG result = copy_dos_path(path, units + 4, capacity, buffer, NULL);
        return result;
    }
    const BOOL local = source_length >= 4 && wani_nt_path_separator(source[0]) &&
        wani_nt_path_separator(source[1]) && (source[2] == '.' || source[2] == '?') && wani_nt_path_separator(source[3]);
    WCHAR path[DOS_PATH_CAPACITY];
    size_t length;
    if (local) {
        memcpy(path, source, 8);
        path[0] = path[1] = path[3] = '\\';
        memcpy(path + 4, source + 4, (source_length - 3) * 2);
        for (size_t i = 4; i < source_length; ++i) if (path[i] == '/') path[i] = '\\';
        length = source_length;
    } else length = resolve_dos_path(source, source_length, path);
    if (!length) return 0;
    const size_t mark = local ? (length >= 7 && path[5] == ':' && path[6] == '\\' ? 7 : 4) : 3;
    size_t write = mark;
    for (size_t read = mark; read < length;) {
        if (path[read] == '\\') { ++read; continue; }
        const size_t start = read;
        while (read < length && path[read] != '\\') ++read;
        size_t count = read - start;
        if (count == 1 && path[start] == '.') continue;
        if (count == 2 && path[start] == '.' && path[start + 1] == '.') {
            while (write > mark && path[write - 1] != '\\') --write;
            if (write > mark) --write;
            continue;
        }
        /* DOS removes one dot before a separator, and the final dot/space suffix. */
        if (read < length && count && path[start + count - 1] == '.' &&
            (count == 1 || path[start + count - 2] != '.')) --count;
        if (read == length)
            while (count && (path[start + count - 1] == '.' || path[start + count - 1] == ' ')) --count;
        if (!count) continue;
        if (write > mark) path[write++] = '\\';
        memmove(path + write, path + start, count * 2);
        write += count;
    }
    if (write > mark && wani_nt_path_separator(source[source_length - 1])) path[write++] = '\\';
    return copy_dos_path(path, write, capacity, buffer, part);
}

NTSTATUS WINAPI RtlDosPathNameToNtPathName_U_WithStatus(const WCHAR* source, UNICODE_STRING* result,
    WCHAR** part, CURDIR* relative)
{
    if (relative) memset(relative, 0, sizeof(*relative));
    if (part) *part = NULL;
    if (!source || !*source || !result) return STATUS_OBJECT_NAME_INVALID;
    size_t units = 0;
    while (units < DOS_PATH_CAPACITY && source[units]) ++units;
    if (units >= DOS_PATH_CAPACITY) return STATUS_NAME_TOO_LONG;
    WCHAR path[DOS_PATH_CAPACITY];
    const BOOL literal = units >= 4 && (!memcmp(source, L"\\\\?\\", 8) || !memcmp(source, L"\\??\\", 8));
    const ULONG device = literal ? 0 : RtlIsDosDeviceName_U(source);
    if (device) {
        const ULONG offset = (device >> 16) / 2;
        if (offset) {
            /* A device in a DOS directory still requires that directory to exist. */
            memcpy(path, source, offset * 2);
            path[offset] = 0;
            UNICODE_STRING parent;
            NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(path, &parent, NULL, NULL);
            if (status) return status;
            OBJECT_ATTRIBUTES attributes;
            InitializeObjectAttributes(&attributes, &parent, OBJ_CASE_INSENSITIVE, NULL, NULL);
            FILE_BASIC_INFORMATION info;
            status = NtQueryAttributesFile(&attributes, &info);
            RtlFreeUnicodeString(&parent);
            if (status || !(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return STATUS_OBJECT_NAME_INVALID;
        }
        memcpy(path, L"\\??\\", 8);
        units = (device & 0xffff) / 2;
        memcpy(path + 4, source + offset, units * 2);
        units += 4;
    } else if (literal) {
        memcpy(path, source, units * 2);
        memcpy(path, nt_dos_prefix, sizeof(nt_dos_prefix));
    } else {
        const ULONG bytes = RtlGetFullPathName_U(source, sizeof(path) - 8, path + 4, NULL);
        if (!bytes || bytes >= sizeof(path) - 8) return STATUS_OBJECT_NAME_INVALID;
        units = bytes / 2;
        if (units >= 4 && !memcmp(path + 4, L"\\\\.\\", 8)) {
            memmove(path, path + 4, units * 2);
        } else {
            units += 4;
        }
        memcpy(path, nt_dos_prefix, sizeof(nt_dos_prefix));
    }
    path[units] = 0;
    if (!RtlCreateUnicodeString(result, path)) return STATUS_NO_MEMORY;
    if (part && !device) {
        size_t i = units;
        while (i && path[i - 1] != '\\') --i;
        if (i < units) *part = result->Buffer + i;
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
    WCHAR path[DOS_PATH_CAPACITY], source[DOS_PATH_CAPACITY];
    if ((directory->Length & 1) || directory->Length >= sizeof(source)) return STATUS_OBJECT_PATH_NOT_FOUND;
    memcpy(source, directory->Buffer, directory->Length);
    source[directory->Length / 2] = 0;
    const ULONG required = RtlGetFullPathName_U(source, sizeof(path), path, NULL);
    if (!required || required >= sizeof(path)) return STATUS_OBJECT_PATH_NOT_FOUND;
    size_t length = required / 2;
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
    if (!source->Buffer && source->Length) return STATUS_ACCESS_VIOLATION;
    /* NT names bypass DOS normalization. Dot names and '/' cannot traverse here. */
    const unsigned units = source->Length / sizeof(WCHAR);
    for (unsigned start = 0, end = 0; end <= units; ++end) {
        if (end < units && source->Buffer[end] == '/') return STATUS_OBJECT_NAME_INVALID;
        if (end < units && source->Buffer[end] != '\\') continue;
        const unsigned count = end - start;
        if ((count == 1 && source->Buffer[start] == '.') ||
            (count == 2 && source->Buffer[start] == '.' && source->Buffer[start + 1] == '.'))
            return STATUS_OBJECT_NAME_INVALID;
        start = end + 1;
    }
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
    if (!name.Buffer) return STATUS_ACCESS_VIOLATION;
    const UNICODE_STRING original = name;
    const USHORT prefix = wani_nt_dos_prefix_bytes(&name);
    if (prefix) name = wani_nt_skip_name(&name, prefix);
    if (name.Buffer != original.Buffer && name.Length >= 22 && !wcsnicmp(name.Buffer, L"GLOBALROOT\\", 11))
        name = wani_nt_skip_name(&name, 20);
    if (name.Buffer != original.Buffer && name.Length >= 44 * sizeof(WCHAR) &&
        !wcsnicmp(name.Buffer, L"Volume{", 7)) {
        const WCHAR letter = wani_volume_letter(original.Buffer, original.Length / 2);
        if (!letter || (name.Length > 88 && name.Buffer[44] != '\\')) return STATUS_OBJECT_PATH_NOT_FOUND;
        UNICODE_STRING remainder = wani_nt_skip_name(&name, 88);
        if (!remainder.Length) {
            static WCHAR root[] = L"\\";
            remainder = (UNICODE_STRING)RTL_CONSTANT_STRING(root);
        }
        *path = (GuestPath){letter, remainder};
        return STATUS_SUCCESS;
    }
    if (name.Length >= 3 * sizeof(WCHAR) && name.Buffer[1] == ':' && name.Buffer[2] == '\\') {
        const WCHAR letter = wani_drive_letter(name.Buffer[0]);
        if (!letter) return STATUS_OBJECT_NAME_INVALID;
        const BOOL available = wani_nt_drive_exists(letter);
        if (!available) return STATUS_ACCESS_DENIED;
        *path = (GuestPath){letter, wani_nt_skip_name(&name, 2 * sizeof(WCHAR))};
        return STATUS_SUCCESS;
    }
    if (name.Length && name.Buffer[0] == '\\') {
        for (unsigned i = 0; i < nt_volume_count; ++i) {
            const UNICODE_STRING* device = &nt_volumes[i].name;
            if (!name_starts_with(&name, device, TRUE)) continue;
            UNICODE_STRING remainder = wani_nt_skip_name(&name, device->Length);
            if (!remainder.Length) {
                static WCHAR root[] = L"\\";
                remainder = (UNICODE_STRING)RTL_CONSTANT_STRING(root);
            }
            if (remainder.Buffer[0] != '\\') continue;
            *path = (GuestPath){nt_volume_base + i, remainder};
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
    const UNICODE_STRING* root = wani_nt_root_name(file->drive);
    const ULONG prefix_bytes = root ? root->Length : sizeof(nt_dos_prefix) + 2 * sizeof(WCHAR);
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

    if (root) memcpy(name, root->Buffer, root->Length);
    else {
        memcpy(name, nt_dos_prefix, sizeof(nt_dos_prefix));
        name[ARRAYSIZE(nt_dos_prefix)] = file->drive;
        name[ARRAYSIZE(nt_dos_prefix) + 1] = ':';
    }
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
        const WCHAR root_id = wani_nt_handles[slot].file->drive;
        const UNICODE_STRING* root = wani_nt_root_name(root_id);
        const WCHAR* name = info->Name.Buffer + (root ? root->Length / 2 : 4);
        DWORD units = info->Name.Length / 2 - (root ? root->Length / 2 : 4);
        const WCHAR* prefix = L"\\\\?\\";
        WCHAR guid[49];
        DWORD prefix_units = 4;
        if (root) {
            if (flags != VOLUME_NAME_NT && flags != VOLUME_NAME_NONE) {
                SetLastError(ERROR_PATH_NOT_FOUND);
                goto done;
            }
            prefix = root->Buffer;
            prefix_units = flags == VOLUME_NAME_NT ? root->Length / 2 : 0;
        } else if (flags != VOLUME_NAME_DOS) {
            name += 2; units -= 2;
            const UNICODE_STRING* volume = wani_nt_volume_name(root_id);
            prefix = volume->Buffer;
            prefix_units = flags == VOLUME_NAME_NT ? volume->Length / 2 : 0;
            if (flags == VOLUME_NAME_GUID) {
                wani_volume_link(root_id, guid);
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
    wani_volume_device device;
    const NTSTATUS queried = wani_query_volume_device(handle, &device);
    NtClose(handle);
    if (!set_ntstatus(queried)) return DRIVE_UNKNOWN;
    return device.drive_type;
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
    const UNICODE_STRING* prefix = wani_nt_volume_name(opened->drive);
    if (!prefix) return STATUS_INVALID_HANDLE;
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
