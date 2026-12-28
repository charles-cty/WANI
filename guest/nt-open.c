/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

static uint32_t read_sharing(ULONG sharing)
{
    uint32_t flags = WANI_OPEN_SHARING;
    if (sharing & FILE_SHARE_READ) flags |= WANI_OPEN_SHARE_READ;
    if (sharing & FILE_SHARE_WRITE) flags |= WANI_OPEN_SHARE_WRITE;
    if (sharing & FILE_SHARE_DELETE) flags |= WANI_OPEN_SHARE_DELETE;
    return flags;
}

NTSTATUS wani_section_file_id(HANDLE file, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (wani_nt_stream_slot(file) == 0) {
        if (!wani_nt_find_stream(file)) return STATUS_INVALID_HANDLE;
        if (wani_nt_standard_input_kind != WANI_STREAM_DISK) return STATUS_NOT_SUPPORTED;
        *id = wani_nt_stream_id(file);
        return STATUS_SUCCESS;
    }
    const unsigned slot = wani_nt_find_file_handle(file);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    *id = wani_nt_handles[slot].id;
    return STATUS_SUCCESS;
}

static uint32_t open_io_flags(ULONG options)
{
    uint32_t flags = 0;
    if (options & FILE_WRITE_THROUGH) flags |= WANI_OPEN_WRITE_THROUGH;
    if (options & FILE_SEQUENTIAL_ONLY) flags |= WANI_OPEN_SEQUENTIAL;
    if (options & FILE_RANDOM_ACCESS) flags |= WANI_OPEN_RANDOM;
    return flags;
}

static NTSTATUS reopen_file(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes, ULONG sharing,
    ULONG file_mode, uint32_t io_flags)
{
    const unsigned source = wani_nt_find_file_handle(attributes->RootDirectory);
    if (source == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    const GuestOpenFile* existing = wani_nt_handles[source].file;
    if (existing->directory) return STATUS_FILE_IS_A_DIRECTORY;

    const ACCESS_MASK metadata = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    const BOOL read = access == (GENERIC_READ | metadata) || access == FILE_GENERIC_READ;
    if (!read && access != metadata) return STATUS_NOT_SUPPORTED;
    const unsigned slot = wani_nt_free_handle_slot();
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_TOO_MANY_OPENED_FILES;
    GuestOpenFile* opened = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*opened) + existing->name_bytes);
    if (!opened) return STATUS_NO_MEMORY;

    uint32_t id;
    const uint32_t mode = (read ? WANI_OPEN_READ : WANI_OPEN_METADATA) | read_sharing(sharing) | io_flags |
        (read && !(file_mode & FILE_SYNCHRONOUS_IO_NONALERT) ? WANI_OPEN_ASYNC : 0);
    const NTSTATUS status = (NTSTATUS)wani_reopen_mode(wani_nt_handles[source].id, mode, &id);
    if (status) {
        RtlFreeHeap(GetProcessHeap(), 0, opened);
        return status;
    }
    *opened = (GuestOpenFile){.identity = id, .access = read ? FILE_GENERIC_READ : metadata, .mode = file_mode, .drive = existing->drive,
        .name_bytes = existing->name_bytes, .references = 1, .name = opened->initial_name,
        .io_priority = IoPriorityHintNormal};
    memcpy(opened->name, existing->name, existing->name_bytes);
    wani_nt_handles[slot] = (GuestHandle){id, opened, {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE}};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

static NTSTATUS device_identity(const void* unused, uint32_t* id)
{
    (void)unused;
    *id = wani_nt_next_local_handle;
    return STATUS_SUCCESS;
}

static NTSTATUS open_device(ULONG device, HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr,
    ULONG disposition, ULONG options)
{
    if (attr->Length != sizeof(*attr) || attr->SecurityDescriptor || attr->SecurityQualityOfService ||
        attr->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT) ||
        options & ~(FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT))
        return STATUS_NOT_SUPPORTED;
    if (disposition != FILE_OPEN && disposition != FILE_OPEN_IF &&
        !(device == DevNull && disposition == FILE_OVERWRITE_IF)) return STATUS_INVALID_PARAMETER;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | FILE_GENERIC_READ;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | FILE_GENERIC_WRITE;
    if (device == DevConsole) {
        const ULONG granted = wani_console_access();
        if (!granted) return STATUS_INVALID_HANDLE;
        if (((access & FILE_READ_DATA) && !(granted & WANI_CONSOLE_READ)) ||
            ((access & FILE_WRITE_DATA) && !(granted & WANI_CONSOLE_WRITE))) return STATUS_ACCESS_DENIED;
    }
    if (device >= 'A' && (device > 'Z' || !wani_nt_drive_exists(device))) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (device == DevInput || device == DevOutput) {
        HANDLE stream = device == DevInput ? WANI_STDIN_HANDLE : WANI_STDOUT_HANDLE;
        DWORD mode;
        if (!GetConsoleMode(stream, &mode)) return STATUS_INVALID_HANDLE;
        if (access & (device == DevInput ? FILE_WRITE_DATA : FILE_READ_DATA)) return STATUS_ACCESS_DENIED;
        return NtDuplicateObject(NtCurrentProcess(), stream, NtCurrentProcess(), result, 0,
            attr->Attributes & OBJ_INHERIT, DUPLICATE_SAME_ACCESS);
    }
    if (!(options & FILE_SYNCHRONOUS_IO_NONALERT)) device |= DevAsync;
    return wani_create_object(WANI_OBJECT_DEVICE, device, access, attr->Attributes, device_identity, NULL, NULL, result);
}

NTSTATUS WINAPI NtCreateFile(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, LARGE_INTEGER* allocation, ULONG flags, ULONG sharing, ULONG disposition,
    ULONG options, void* ea, ULONG ea_length)
{
    if (!result || !attributes || !io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    const ULONG device = attributes->RootDirectory ? 0 : wani_device_name(attributes->ObjectName);
    /* The NT volume name also identifies the root for directory opens. */
    if (device && !(device >= 'A' && (options & FILE_DIRECTORY_FILE))) {
        if (allocation || ea || ea_length) return io->Status = STATUS_NOT_SUPPORTED;
        io->Status = open_device(device, result, access, attributes, disposition, options);
        if (!io->Status) io->Information = FILE_OPENED;
        return io->Status;
    }
    if (wani_pipe_name(attributes->ObjectName)) {
        if (allocation || ea || ea_length) return io->Status = STATUS_NOT_SUPPORTED;
        return wani_pipe_open(result, access, attributes, io, sharing, disposition, options);
    }
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    (void)ea;
    io->Information = 0;
    const ULONG allowed_options = FILE_NON_DIRECTORY_FILE | (options & FILE_SYNCHRONOUS_IO_NONALERT);
    const uint32_t io_flags = open_io_flags(options);
    const ULONG file_mode = options & (FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY);
    options &= ~(FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY | FILE_RANDOM_ACCESS | FILE_OPEN_REPARSE_POINT);
    if (attributes->RootDirectory && (options & ~FILE_OPEN_FOR_BACKUP_INTENT) == allowed_options)
        options = allowed_options;
    const BOOL delete_on_close = (options & FILE_DELETE_ON_CLOSE) != 0;
    options &= ~FILE_DELETE_ON_CLOSE;
    const BOOL backup_open = options == (FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT);
    BOOL directory = backup_open || (options & FILE_DIRECTORY_FILE) != 0;
    const ULONG directory_options = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
    const BOOL create_directory = directory && disposition == FILE_CREATE;
    const BOOL create_file = !directory &&
        (disposition == FILE_CREATE || disposition == FILE_OPEN_IF || disposition == FILE_OVERWRITE_IF);
    const BOOL overwrite = disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF;
    const BOOL open_file = !directory && disposition == FILE_OPEN;
    const ULONG all_sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const ULONG allowed_attributes = create_file || overwrite || open_file ? WANI_FILE_ATTRIBUTES : FILE_ATTRIBUTE_NORMAL;
    const ACCESS_MASK base = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    const BOOL delete_open = disposition == FILE_OPEN && access == (DELETE | SYNCHRONIZE);
    const BOOL metadata_write = disposition == FILE_OPEN &&
        (access == (FILE_WRITE_ATTRIBUTES | SYNCHRONIZE) || access == (FILE_WRITE_ATTRIBUTES | base));
    const BOOL directory_metadata = directory && disposition == FILE_OPEN &&
        (access == SYNCHRONIZE || access == base || metadata_write);
    const BOOL supported_options = (delete_open && (options == FILE_SYNCHRONOUS_IO_NONALERT ||
        (delete_on_close && options == FILE_NON_DIRECTORY_FILE))) || backup_open || (create_directory ?
        options == directory_options :
        (directory ? (options & ~FILE_OPEN_FOR_BACKUP_INTENT) == directory_options : options == allowed_options));
    const BOOL supported_sharing = open_file || directory_metadata || create_file || overwrite || delete_open ?
        !(sharing & ~all_sharing) :
        sharing == FILE_SHARE_READ || (directory && sharing == all_sharing);
    if (ea_length || (allocation && allocation->QuadPart) ||
        (flags & ~allowed_attributes) || (delete_on_close && !create_file && !open_file) ||
        !supported_sharing || !supported_options || (directory && io_flags) ||
        attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~OBJ_INHERIT) != OBJ_CASE_INSENSITIVE)
        return io->Status = STATUS_NOT_SUPPORTED;
    if (delete_on_close && !(access & DELETE)) return io->Status = STATUS_INVALID_PARAMETER;
    if (!attributes->ObjectName) return io->Status = STATUS_ACCESS_VIOLATION;
    uint32_t root_id;
    WCHAR drive;
    UNICODE_STRING relative;
    const GuestOpenFile* root = NULL;
    if (attributes->RootDirectory) {
        if (!attributes->ObjectName->Length) {
            if (!open_file || options != allowed_options) return io->Status = STATUS_NOT_SUPPORTED;
            const NTSTATUS status = reopen_file(result, access, attributes, sharing, file_mode, io_flags);
            if (!status) io->Information = FILE_OPENED;
            return io->Status = status;
        }
        const unsigned source = wani_nt_find_file_handle(attributes->RootDirectory);
        if (source == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
        root = wani_nt_handles[source].file;
        if (!root->directory) return io->Status = STATUS_NOT_A_DIRECTORY;
        root_id = wani_nt_handles[source].id;
        drive = root->drive;
        relative = *attributes->ObjectName;
        if (!relative.Buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    } else {
        GuestPath resolved;
        const NTSTATUS status = wani_nt_split_guest_path(*attributes->ObjectName, &resolved);
        if (status) return io->Status = status;
        root_id = WANI_NAMESPACE_ROOT;
        drive = resolved.drive;
        relative = wani_nt_skip_name(&resolved.relative, sizeof(WCHAR));
    }
    const unsigned slot = wani_nt_free_handle_slot();
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_TOO_MANY_OPENED_FILES;
    uint32_t mode;
    const ACCESS_MASK data_access = access & ~DELETE;
    const ACCESS_MASK append = FILE_APPEND_DATA | SYNCHRONIZE;
    const BOOL append_file = data_access == append || data_access == (append | FILE_READ_ATTRIBUTES);
    const BOOL read_append_file = data_access == (GENERIC_READ | FILE_APPEND_DATA | base) ||
        data_access == (FILE_GENERIC_READ | FILE_APPEND_DATA);
    const BOOL write_file = data_access == (GENERIC_WRITE | base) || data_access == FILE_GENERIC_WRITE;
    const BOOL read_write_file = data_access == (GENERIC_READ | GENERIC_WRITE | base) ||
        data_access == (FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    const BOOL read_file = access == (GENERIC_READ | base) || access == FILE_GENERIC_READ;
    if (delete_open) {
        mode = directory ? WANI_OPEN_DELETE_DIRECTORY :
            options & FILE_NON_DIRECTORY_FILE ? WANI_OPEN_DELETE_FILE : WANI_OPEN_DELETE_PATH;
        if (delete_on_close) mode |= WANI_CREATE_DELETE_ON_CLOSE;
    } else if (metadata_write)
        mode = (directory ? WANI_OPEN_DIRECTORY_WRITE_METADATA : WANI_OPEN_WRITE_METADATA) | read_sharing(sharing);
    else if (directory_metadata)
        mode = WANI_OPEN_DIRECTORY_METADATA | read_sharing(sharing);
    else if (create_directory && !backup_open && sharing == FILE_SHARE_READ &&
        (access == (GENERIC_READ | SYNCHRONIZE) || read_file))
        mode = WANI_CREATE_DIRECTORY;
    else if (directory && disposition == FILE_OPEN &&
        (access == (FILE_LIST_DIRECTORY | SYNCHRONIZE) || access == FILE_GENERIC_READ ||
         (backup_open && (read_file || access == (FILE_LIST_DIRECTORY | base)))))
        mode = WANI_OPEN_DIRECTORY;
    else if (open_file && read_file)
        mode = WANI_OPEN_READ | read_sharing(sharing);
    else if (!directory && disposition == FILE_OPEN_IF && read_file && !(flags & ~FILE_ATTRIBUTE_NORMAL))
        mode = WANI_OPEN_READ | read_sharing(sharing) | WANI_OPEN_OR_CREATE;
    else if (open_file && access == base)
        mode = WANI_OPEN_METADATA | read_sharing(sharing);
    else if (create_file || (!directory && (open_file || overwrite) &&
        (write_file || read_write_file || append_file || read_append_file))) {
        if (append_file)
            mode = WANI_CREATE_NEW | WANI_CREATE_APPEND_ONLY;
        else if (read_append_file)
            mode = WANI_CREATE_READ_WRITE | WANI_CREATE_APPEND_ONLY;
        else if (write_file)
            mode = WANI_CREATE_NEW;
        else if (read_write_file)
            mode = WANI_CREATE_READ_WRITE;
        else return io->Status = STATUS_NOT_SUPPORTED;
        if (overwrite && (mode & WANI_CREATE_APPEND_ONLY)) return io->Status = STATUS_ACCESS_DENIED;
        if (disposition == FILE_OVERWRITE) mode |= WANI_TRUNCATE_EXISTING;
        if (disposition == FILE_OPEN) mode |= WANI_OPEN_EXISTING;
        if (disposition == FILE_OPEN_IF) mode |= WANI_OPEN_OR_CREATE;
        if (disposition == FILE_OVERWRITE_IF) mode |= WANI_OVERWRITE_EXISTING;
        if (delete_on_close) mode |= WANI_CREATE_DELETE_ON_CLOSE;
        if (access & DELETE) mode |= WANI_CREATE_DELETE_ACCESS;
        mode |= read_sharing(sharing);
        if (disposition != FILE_OPEN) {
            if (flags & FILE_ATTRIBUTE_TEMPORARY) mode |= WANI_CREATE_TEMPORARY;
            mode |= (flags & WANI_CREATE_ATTRIBUTES) << WANI_CREATE_ATTR_SHIFT;
        }
    } else return io->Status = STATUS_NOT_SUPPORTED;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t length = 0, id = 0;
    NTSTATUS status = wani_nt_utf8_path(&relative, path, &length);
    if (status) return io->Status = status;
    if (!root) {
        if (length + 3 > sizeof(path)) return io->Status = STATUS_NAME_TOO_LONG;
        memmove(path + 3, path, length);
        path[0] = (char)drive; path[1] = ':'; path[2] = '/';
        length += 3;
    }
    if (root && (path[0] == '/' || path[0] == '\\')) return io->Status = STATUS_OBJECT_NAME_INVALID;
    const BOOL trailing_separator = length > (root ? 0u : 3u) &&
        (path[length - 1] == '/' || path[length - 1] == '\\');
    if (directory && trailing_separator) --length;
    const ULONG prefix_bytes = root ? root->name_bytes : 0;
    const ULONG separator_bytes = prefix_bytes == sizeof(WCHAR) ? 0 : sizeof(WCHAR);
    const ULONG name_bytes = prefix_bytes + separator_bytes + relative.Length -
        (directory && trailing_separator ? sizeof(WCHAR) : 0);
    GuestOpenFile* opened = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*opened) + name_bytes);
    if (!opened) return io->Status = STATUS_NO_MEMORY;
    opened->name = opened->initial_name;
    ULONG index = prefix_bytes / sizeof(WCHAR);
    if (root) memcpy(opened->name, root->name, prefix_bytes);
    if (separator_bytes) opened->name[index++] = '\\';
    for (ULONG unit_index = 0; index < name_bytes / sizeof(WCHAR); ++index, ++unit_index) {
        const WCHAR unit = relative.Buffer[unit_index];
        opened->name[index] = wani_nt_path_separator(unit) ? '\\' : unit;
    }

    if (!(file_mode & FILE_SYNCHRONOUS_IO_NONALERT) && (read_file || write_file || read_write_file ||
        append_file || read_append_file) && !directory && !delete_open) mode |= WANI_OPEN_ASYNC;
    status = (NTSTATUS)wani_open_mode(root_id, path, length, mode | io_flags, &id);
    if (status == STATUS_NOT_A_DIRECTORY && backup_open && !trailing_separator && (read_file || directory_metadata)) {
        const uint32_t fallback = metadata_write ? WANI_OPEN_WRITE_METADATA :
            directory_metadata ? WANI_OPEN_METADATA : WANI_OPEN_READ;
        status = (NTSTATUS)wani_open_mode(root_id, path, length, fallback | read_sharing(sharing), &id);
        directory = FALSE;
    }
    if (!status) {
        const BOOL created = (id & WANI_OPEN_CREATED) != 0;
        id &= ~WANI_OPEN_CREATED;
        wani_nt_handles[slot] = (GuestHandle){id, opened, {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE}};
        opened->identity = id;
        opened->io_priority = IoPriorityHintNormal;
        opened->directory = directory;
        opened->listing = (DirectoryBatch){0};
        opened->delete_pending = FALSE;
        opened->drive = drive;
        opened->mode = file_mode;
        opened->async = (WaniAsync){0};
        opened->access = access & ~(GENERIC_READ | GENERIC_WRITE);
        if (access & GENERIC_READ) opened->access |= FILE_GENERIC_READ;
        if (access & GENERIC_WRITE) opened->access |= FILE_GENERIC_WRITE;
        opened->name_bytes = name_bytes;
        opened->references = 1;
        *result = (HANDLE)(uintptr_t)id;
        io->Information = created || disposition == FILE_CREATE ? FILE_CREATED :
            overwrite ? FILE_OVERWRITTEN : FILE_OPENED;
    } else RtlFreeHeap(GetProcessHeap(), 0, opened);
    return io->Status = status;
}
NTSTATUS WINAPI NtOpenFile(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG options)
{
    return NtCreateFile(result, access, attributes, io, NULL, FILE_ATTRIBUTE_NORMAL,
        sharing, FILE_OPEN, options, NULL, 0);
}
