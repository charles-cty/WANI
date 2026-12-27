/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

static NTSTATUS query_path_metadata(const OBJECT_ATTRIBUTES* attributes, uint32_t kind, void* info)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!attributes || !attributes->ObjectName || !attributes->ObjectName->Buffer) return STATUS_ACCESS_VIOLATION;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        attributes->Attributes != OBJ_CASE_INSENSITIVE) return STATUS_NOT_SUPPORTED;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t length;
    if (attributes->RootDirectory) {
        const unsigned slot = wani_nt_find_file_handle(attributes->RootDirectory);
        if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
        NTSTATUS status = wani_nt_utf8_path(attributes->ObjectName, path, &length);
        if (status) return status;
        return (NTSTATUS)wani_get_path_info(wani_nt_handles[slot].id, kind, path, length, info);
    }
    GuestPath resolved;
    NTSTATUS status = wani_nt_split_guest_path(*attributes->ObjectName, &resolved);
    if (status) return status;
    const UNICODE_STRING relative = wani_nt_skip_name(&resolved.relative, sizeof(WCHAR));
    status = wani_nt_utf8_path(&relative, path, &length);
    if (status) return status;
    if (length + 3 > sizeof(path)) return STATUS_NAME_TOO_LONG;
    memmove(path + 3, path, length);
    path[0] = (char)resolved.drive; path[1] = ':'; path[2] = '/';
    return (NTSTATUS)wani_get_path_info(WANI_NAMESPACE_ROOT, kind, path, length + 3, info);
}

DWORD WINAPI GetCompressedFileSizeW(const WCHAR* path, DWORD* high)
{
    UNICODE_STRING name;
    NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(path, &name, NULL, NULL);
    if (!set_ntstatus(status)) return INVALID_FILE_SIZE;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    wani_file_storage storage;
    status = query_path_metadata(&attributes, WANI_FILE_COMPRESSION, &storage);
    RtlFreeUnicodeString(&name);
    if (!set_ntstatus(status)) return INVALID_FILE_SIZE;
    if (high) *high = (DWORD)((uint64_t)storage.stored_size >> 32);
    const DWORD low = (DWORD)storage.stored_size;
    if (low == INVALID_FILE_SIZE) SetLastError(ERROR_SUCCESS);
    return low;
}

static FILE_BASIC_INFORMATION basic_information(const wani_file_info* info)
{
    FILE_BASIC_INFORMATION basic = {0};
    basic.CreationTime.QuadPart = info->creation_time;
    basic.LastAccessTime.QuadPart = info->access_time;
    basic.LastWriteTime.QuadPart = info->write_time;
    basic.ChangeTime.QuadPart = info->change_time;
    basic.FileAttributes = info->attributes;
    return basic;
}

NTSTATUS WINAPI NtQueryAttributesFile(const OBJECT_ATTRIBUTES* attributes, FILE_BASIC_INFORMATION* basic)
{
    wani_file_info info;
    NTSTATUS status = query_path_metadata(attributes, WANI_FILE_BASIC, &info);
    if (status) return status;
    *basic = basic_information(&info);
    return STATUS_SUCCESS;
}

static FILE_NETWORK_OPEN_INFORMATION network_open_information(const wani_file_info* info)
{
    FILE_NETWORK_OPEN_INFORMATION full = {0};
    full.CreationTime.QuadPart = info->creation_time;
    full.LastAccessTime.QuadPart = info->access_time;
    full.LastWriteTime.QuadPart = info->write_time;
    full.ChangeTime.QuadPart = info->change_time;
    full.AllocationSize.QuadPart = info->allocation_size;
    full.EndOfFile.QuadPart = info->size;
    full.FileAttributes = info->attributes;
    return full;
}

NTSTATUS WINAPI NtQueryFullAttributesFile(const OBJECT_ATTRIBUTES* attributes, FILE_NETWORK_OPEN_INFORMATION* full)
{
    wani_file_info info;
    const NTSTATUS status = query_path_metadata(attributes, WANI_FILE_BASIC, &info);
    if (!status) {
        const FILE_NETWORK_OPEN_INFORMATION result = network_open_information(&info);
        memcpy(full, &result, sizeof(result));
    }
    return status;
}

typedef union ExtendedFileInformation {
    wani_file_stat stat;
    ULONG case_flags;
} ExtendedFileInformation;

static ULONG extended_file_information(FILE_INFORMATION_CLASS kind, uint32_t* query)
{
    switch (kind) {
    case FileStatInformation:
        *query = WANI_FILE_STAT;
        return sizeof(FILE_STAT_INFORMATION);
    case FileStatBasicInformation:
        *query = WANI_FILE_STAT;
        return sizeof(FILE_STAT_BASIC_INFORMATION);
    case FileCaseSensitiveInformation:
        *query = WANI_FILE_CASE_SENSITIVITY;
        return sizeof(ULONG);
    default: return 0;
    }
}

static void copy_extended_file_information(FILE_INFORMATION_CLASS kind, void* result,
    const ExtendedFileInformation* metadata, ULONG access)
{
    if (kind == FileCaseSensitiveInformation) {
        const ULONG flags = (metadata->case_flags & WANI_FILE_CASE_SENSITIVE_DIRECTORY) ? FILE_CS_FLAG_CASE_SENSITIVE_DIR : 0;
        memcpy(result, &flags, sizeof(flags));
        return;
    }
    const wani_file_stat* stat = &metadata->stat;
    const wani_file_info* file = &stat->info;
    FILE_STAT_BASIC_INFORMATION basic = {
        .FileId.QuadPart = (LONGLONG)stat->index,
        .CreationTime.QuadPart = file->creation_time,
        .LastAccessTime.QuadPart = file->access_time,
        .LastWriteTime.QuadPart = file->write_time,
        .ChangeTime.QuadPart = file->change_time,
        .AllocationSize.QuadPart = (LONGLONG)file->allocation_size,
        .EndOfFile.QuadPart = (LONGLONG)file->size,
        .FileAttributes = file->attributes,
        .NumberOfLinks = file->links,
        .DeviceType = wani_nt_guest_disk_type,
        .VolumeSerialNumber.QuadPart = (LONGLONG)stat->identity.volume
    };
    memcpy(basic.FileId128.Identifier, stat->identity.file, sizeof(stat->identity.file));
    if (kind == FileStatBasicInformation) memcpy(result, &basic, sizeof(basic));
    else {
        _Static_assert(offsetof(FILE_STAT_INFORMATION, EffectiveAccess) ==
            offsetof(FILE_STAT_BASIC_INFORMATION, DeviceType), "Common file stat fields");
        FILE_STAT_INFORMATION info;
        memcpy(&info, &basic, offsetof(FILE_STAT_INFORMATION, EffectiveAccess));
        info.EffectiveAccess = access;
        memcpy(result, &info, sizeof(info));
    }
}

NTSTATUS WINAPI NtQueryInformationByName(OBJECT_ATTRIBUTES* attributes, IO_STATUS_BLOCK* io, void* result,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    uint32_t query;
    const ULONG size = extended_file_information(kind, &query);
    if (!size) return io->Status = STATUS_INVALID_INFO_CLASS;
    if (length < size) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (!result) return io->Status = STATUS_ACCESS_VIOLATION;
    ExtendedFileInformation metadata;
    const NTSTATUS status = query_path_metadata(attributes, query, &metadata);
    if (!status) {
        copy_extended_file_information(kind, result, &metadata, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        io->Information = size;
    }
    return io->Status = status;
}

BOOL WINAPI GetFileInformationByName(const WCHAR* path, FILE_INFO_BY_NAME_CLASS kind, void* result, DWORD length)
{
    FILE_INFORMATION_CLASS information;
    switch (kind) {
    case FileStatByNameInfo: information = FileStatInformation; break;
    case FileStatBasicByNameInfo: information = FileStatBasicInformation; break;
    case FileCaseSensitiveByNameInfo: information = FileCaseSensitiveInformation; break;
    default: return set_ntstatus(STATUS_INVALID_PARAMETER);
    }
    UNICODE_STRING name;
    NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(path, &name, NULL, NULL);
    if (status) return set_ntstatus(status);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    status = NtQueryInformationByName(&attributes, &io, result, length, information);
    RtlFreeUnicodeString(&name);
    return set_ntstatus(status);
}

static FILE_STANDARD_INFORMATION standard_information(const wani_file_info* info, const GuestOpenFile* file)
{
    FILE_STANDARD_INFORMATION standard = {0};
    standard.AllocationSize.QuadPart = info->allocation_size;
    standard.EndOfFile.QuadPart = info->size;
    standard.NumberOfLinks = info->links;
    standard.DeletePending = file->delete_pending;
    standard.Directory = file->directory;
    return standard;
}

static NTSTATUS append_file_name(unsigned slot, IO_STATUS_BLOCK* io, unsigned char* output,
    ULONG remaining, ULONG header_bytes)
{
    const ULONG size = wani_nt_handles[slot].file->name_bytes;
    const ULONG copied = size < remaining ? size : remaining & ~1u;
    memcpy(output, wani_nt_handles[slot].file->name, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == size ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS query_file_stream(unsigned slot, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    static const WCHAR name[] = L"::$DATA";
    const ULONG header_bytes = offsetof(FILE_STREAM_INFORMATION, StreamName);
    const ULONG name_bytes = sizeof(name) - sizeof(WCHAR);
    if (wani_nt_handles[slot].file->directory) return io->Status = STATUS_SUCCESS;
    if (length < header_bytes + name_bytes) return io->Status = STATUS_BUFFER_OVERFLOW;
    wani_file_info info;
    const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
    if (status) return io->Status = status;
    FILE_STREAM_INFORMATION stream = {0};
    stream.StreamNameLength = name_bytes;
    stream.StreamSize.QuadPart = info.size;
    stream.StreamAllocationSize.QuadPart = info.allocation_size;
    memcpy(buffer, &stream, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, name, name_bytes);
    io->Information = header_bytes + name_bytes;
    return io->Status = STATUS_SUCCESS;
}

static NTSTATUS query_file_all(unsigned slot, IO_STATUS_BLOCK* io, void* buffer, ULONG length, ULONG* serial)
{
    const GuestOpenFile* file = wani_nt_handles[slot].file;
    wani_file_summary summary;
    const uint32_t query = serial ? WANI_FILE_SUMMARY_WITH_VOLUME : WANI_FILE_SUMMARY;
    const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, query, &summary);
    if (status) return io->Status = status;
    FILE_ALL_INFORMATION all = {0};
    all.BasicInformation = basic_information(&summary.info);
    all.StandardInformation = standard_information(&summary.info, file);
    memcpy(&all.InternalInformation.IndexNumber.QuadPart, &summary.index, sizeof(summary.index));
    all.AccessInformation.AccessFlags = file->access;
    NTSTATUS position_status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_POSITION,
        &all.PositionInformation.CurrentByteOffset.QuadPart);
    if (position_status) return io->Status = position_status;
    all.ModeInformation.Mode = file->mode;
    all.AlignmentInformation.AlignmentRequirement = (ULONG)(summary.alignment_bytes - 1);
    all.NameInformation.FileNameLength = file->name_bytes;
    if (serial) *serial = summary.serial;
    const ULONG header_bytes = offsetof(FILE_ALL_INFORMATION, NameInformation.FileName);
    memcpy(buffer, &all, header_bytes);
    return append_file_name(slot, io, (unsigned char*)buffer + header_bytes,
        length - header_bytes, header_bytes);
}

NTSTATUS wani_query_file_all(HANDLE handle, IO_STATUS_BLOCK* io, FILE_ALL_INFORMATION* buffer, ULONG* serial)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    const unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    return query_file_all(slot, io, buffer, sizeof(*buffer), serial);
}

static NTSTATUS query_stdin_information(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer, ULONG length, FILE_INFORMATION_CLASS kind)
{
    if (wani_nt_standard_input_kind != WANI_STREAM_DISK) return STATUS_NOT_SUPPORTED;
    if (kind == FilePositionInformation) {
        if (length < sizeof(FILE_POSITION_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return STATUS_ACCESS_VIOLATION;
        FILE_POSITION_INFORMATION position;
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_stream_id(handle), WANI_QUERY_FILE, WANI_FILE_POSITION,
            &position.CurrentByteOffset.QuadPart);
        if (status) return status;
        memcpy(buffer, &position, sizeof(position));
        io->Information = sizeof(position);
        return STATUS_SUCCESS;
    }
    if (kind != FileStandardInformation) return STATUS_NOT_SUPPORTED;
    if (length < sizeof(FILE_STANDARD_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_file_standard info;
    const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_stream_id(handle), WANI_QUERY_FILE, WANI_FILE_STANDARD, &info);
    if (status) return status;
    FILE_STANDARD_INFORMATION standard = {0};
    standard.AllocationSize.QuadPart = info.allocation_size;
    standard.EndOfFile.QuadPart = info.size;
    standard.NumberOfLinks = info.links;
    standard.DeletePending = info.delete_pending;
    standard.Directory = info.directory;
    memcpy(buffer, &standard, sizeof(standard));
    io->Information = sizeof(standard);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    const unsigned pipe_slot = wani_nt_find_handle(handle);
    if (pipe_slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[pipe_slot].object && wani_nt_handles[pipe_slot].object->type == WANI_OBJECT_PIPE)
        return io->Status = wani_pipe_query(wani_nt_handles[pipe_slot].object->id, kind, buffer, length, &io->Information);
    if (wani_nt_stream_slot(handle) == 0)
        return io->Status = query_stdin_information(handle, io, buffer, length, kind);
    unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    uint32_t query;
    const ULONG extended = extended_file_information(kind, &query);
    if (extended) {
        if (length < extended) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        ExtendedFileInformation metadata;
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, query, &metadata);
        if (!status) {
            copy_extended_file_information(kind, buffer, &metadata, wani_nt_handles[slot].file->access);
            io->Information = extended;
        }
        return io->Status = status;
    }
    ULONG required;
    switch (kind) {
    case FilePositionInformation: required = sizeof(FILE_POSITION_INFORMATION); break;
    case FileAccessInformation: required = sizeof(FILE_ACCESS_INFORMATION); break;
    case FileModeInformation: required = sizeof(FILE_MODE_INFORMATION); break;
    case FileNetworkOpenInformation: required = sizeof(FILE_NETWORK_OPEN_INFORMATION); break;
    case FileBasicInformation: required = sizeof(FILE_BASIC_INFORMATION); break;
    case FileStandardInformation: required = sizeof(FILE_STANDARD_INFORMATION); break;
    case FileAttributeTagInformation: required = sizeof(FILE_ATTRIBUTE_TAG_INFORMATION); break;
    case FileIdInformation: required = sizeof(FILE_ID_INFORMATION); break;
    case FileInternalInformation: required = sizeof(FILE_INTERNAL_INFORMATION); break;
    case FileNameInformation:
    case FileNormalizedNameInformation: required = sizeof(FILE_NAME_INFORMATION); break;
    case FileAllInformation: required = sizeof(FILE_ALL_INFORMATION); break;
    case FileAlignmentInformation: required = sizeof(FILE_ALIGNMENT_INFORMATION); break;
    case FileCompressionInformation: required = sizeof(FILE_COMPRESSION_INFO); break;
    case FileIoPriorityHintInformation: required = sizeof(FILE_IO_PRIORITY_HINT_INFO); break;
    case FileIsRemoteDeviceInformation: required = sizeof(BOOLEAN); break;
    case FileStandardLinkInformation: required = sizeof(wani_file_links); break;
    case FileEaInformation: required = sizeof(FILE_EA_INFORMATION); break;
    case FileRemoteProtocolInformation: required = sizeof(FILE_REMOTE_PROTOCOL_INFO); break;
    case FileStreamInformation: required = sizeof(FILE_STREAM_INFORMATION); break;
    default: return io->Status = STATUS_INVALID_INFO_CLASS;
    }
    if (length < required) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (kind == FileStreamInformation) return query_file_stream(slot, io, buffer, length);
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    if (kind == FileRemoteProtocolInformation) return io->Status = STATUS_INVALID_PARAMETER;
    if (kind == FileIoPriorityHintInformation) {
        const GuestOpenFile* file = wani_nt_handles[slot].file;
        if (!(file->access & FILE_READ_DATA)) return io->Status = STATUS_ACCESS_DENIED;
        const FILE_IO_PRIORITY_HINT_INFO hint = {file->io_priority};
        memcpy(buffer, &hint, sizeof(hint));
        io->Information = sizeof(hint);
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileIsRemoteDeviceInformation) {
        const BOOLEAN remote = FALSE;
        memcpy(buffer, &remote, sizeof(remote));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileEaInformation) {
        const FILE_EA_INFORMATION ea = {0};
        memcpy(buffer, &ea, sizeof(ea));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileStandardLinkInformation) {
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_LINKS, buffer);
        if (!status) io->Information = required;
        return io->Status = status;
    }
    if (kind == FileAccessInformation || kind == FileModeInformation) {
        const ULONG value = kind == FileAccessInformation ? wani_nt_handles[slot].file->access : wani_nt_handles[slot].file->mode;
        memcpy(buffer, &value, required);
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileNameInformation) {
        const ULONG header_bytes = offsetof(FILE_NAME_INFORMATION, FileName);
        memcpy(buffer, &wani_nt_handles[slot].file->name_bytes, header_bytes);
        return append_file_name(slot, io, (unsigned char*)buffer + header_bytes,
            length - header_bytes, header_bytes);
    }
    if (kind == FileNormalizedNameInformation) {
        const ULONG header_bytes = offsetof(FILE_NAME_INFORMATION, FileName);
        const ULONG capacity = min((length - header_bytes) & ~1u, WANI_MAX_FILE_NAME_BYTES);
        uint32_t name_bytes;
        const NTSTATUS status = (NTSTATUS)wani_get_file_name(wani_nt_handles[slot].id,
            (unsigned char*)buffer + header_bytes, capacity, &name_bytes);
        if (status && status != STATUS_BUFFER_OVERFLOW) return io->Status = status;
        memcpy(buffer, &name_bytes, sizeof(name_bytes));
        io->Information = header_bytes + min(capacity, name_bytes);
        return io->Status = status;
    }
    if (kind == FileAllInformation) return query_file_all(slot, io, buffer, length, NULL);
    if (kind == FileInternalInformation) {
        uint64_t index;
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_INDEX, &index);
        if (status) return io->Status = status;
        FILE_INTERNAL_INFORMATION internal;
        memcpy(&internal.IndexNumber.QuadPart, &index, sizeof(index));
        memcpy(buffer, &internal, sizeof(internal));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileAlignmentInformation || kind == FileCompressionInformation) {
        wani_file_storage storage;
        const uint32_t query = kind == FileAlignmentInformation ? WANI_FILE_ALIGNMENT : WANI_FILE_COMPRESSION;
        NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, query, &storage);
        if (status) return io->Status = status;
        if (kind == FileAlignmentInformation) {
            FILE_ALIGNMENT_INFORMATION output = {(ULONG)(storage.alignment_bytes - 1)};
            memcpy(buffer, &output, sizeof(output));
        } else {
            FILE_COMPRESSION_INFO output = {0};
            output.CompressedFileSize.QuadPart = storage.stored_size;
            output.CompressionFormat = storage.compression_format;
            output.CompressionUnitShift = storage.unit_shift;
            output.ChunkShift = storage.chunk_shift;
            output.ClusterShift = storage.cluster_shift;
            memcpy(buffer, &output, sizeof(output));
        }
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileIdInformation) {
        wani_file_identity identity;
        NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_IDENTITY, &identity);
        if (status) return io->Status = status;
        FILE_ID_INFORMATION* output = buffer;
        output->VolumeSerialNumber = identity.volume;
        memcpy(output->FileId.Identifier, identity.file, sizeof(identity.file));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FilePositionInformation) {
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_POSITION, buffer);
        if (!status) io->Information = required;
        return io->Status = status;
    }
    wani_file_info info;
    {
        NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[slot].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
        if (status) return io->Status = status;
    }
    memset(buffer, 0, required);
    switch (kind) {
    case FileBasicInformation: {
        const FILE_BASIC_INFORMATION basic = basic_information(&info);
        memcpy(buffer, &basic, sizeof(basic));
        break;
    }
    case FileStandardInformation: {
        const FILE_STANDARD_INFORMATION standard = standard_information(&info, wani_nt_handles[slot].file);
        memcpy(buffer, &standard, sizeof(standard));
        break;
    }
    case FileNetworkOpenInformation: {
        const FILE_NETWORK_OPEN_INFORMATION output = network_open_information(&info);
        memcpy(buffer, &output, sizeof(output));
        break;
    }
    case FileAttributeTagInformation:
        ((FILE_ATTRIBUTE_TAG_INFORMATION*)buffer)->FileAttributes = info.attributes;
        break;
    default: __builtin_trap();
    }
    io->Information = required;
    return io->Status = STATUS_SUCCESS;
}

static NTSTATUS rename_file(GuestHandle* handle, const void* buffer, ULONG length, BOOL extended)
{
    const ULONG header_bytes = offsetof(FILE_RENAME_INFORMATION, FileName);
    FILE_RENAME_INFORMATION rename = {0};
    if (length < header_bytes) return STATUS_INFO_LENGTH_MISMATCH;
    memcpy(&rename, buffer, header_bytes);
    if (rename.RootDirectory || (extended && (rename.Flags & ~FILE_RENAME_REPLACE_IF_EXISTS)))
        return STATUS_NOT_SUPPORTED;
    const BOOL replace = extended ? (rename.Flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0 : rename.ReplaceIfExists;
    if (!(handle->file->access & DELETE)) return STATUS_ACCESS_DENIED;
    if (!rename.FileNameLength || (rename.FileNameLength & 1) || rename.FileNameLength > UINT16_MAX ||
        rename.FileNameLength > length - header_bytes) return STATUS_INVALID_PARAMETER;
    const USHORT bytes = (USHORT)rename.FileNameLength;
    const UNICODE_STRING target = {bytes, bytes, (WCHAR*)((const unsigned char*)buffer + header_bytes)};
    GuestPath resolved;
    NTSTATUS status = wani_nt_split_guest_path(target, &resolved);
    if (status) return status;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t size;
    const UNICODE_STRING relative = wani_nt_skip_name(&resolved.relative, sizeof(WCHAR));
    status = wani_nt_utf8_path(&relative, path, &size);
    if (status) return status;
    const ULONG name_bytes = resolved.relative.Length;
    WCHAR* name = RtlAllocateHeap(GetProcessHeap(), 0, name_bytes);
    if (!name) return STATUS_NO_MEMORY;
    for (ULONG i = 0; i < name_bytes / sizeof(WCHAR); ++i) {
        const WCHAR unit = resolved.relative.Buffer[i];
        name[i] = wani_nt_path_separator(unit) ? '\\' : unit;
    }
    if (size + 3 > sizeof(path)) { RtlFreeHeap(GetProcessHeap(), 0, name); return STATUS_NAME_TOO_LONG; }
    memmove(path + 3, path, size);
    path[0] = (char)resolved.drive; path[1] = ':'; path[2] = '/';
    size += 3;
    status = (NTSTATUS)wani_rename_file(handle->id, path, size | (replace ? WANI_RENAME_REPLACE : 0));
    if (status) {
        RtlFreeHeap(GetProcessHeap(), 0, name);
        return status;
    }
    GuestOpenFile* file = handle->file;
    if (file->name != file->initial_name) RtlFreeHeap(GetProcessHeap(), 0, file->name);
    file->name = name;
    file->drive = resolved.drive;
    file->name_bytes = name_bytes;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    const unsigned pipe_slot = wani_nt_find_handle(handle);
    if (kind == FileCompletionInformation) {
        if (pipe_slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
        if (length < sizeof(FILE_COMPLETION_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        WaniAsync* state = wani_nt_async_state(&wani_nt_handles[pipe_slot]);
        if (!state || state->port.object || state->pending) return io->Status = STATUS_INVALID_PARAMETER;
        FILE_COMPLETION_INFORMATION info;
        memcpy(&info, buffer, sizeof(info));
        NTSTATUS status = wani_reference(info.CompletionPort, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &state->port);
        if (!status) state->key = info.CompletionKey;
        return io->Status = status;
    }
    if (pipe_slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[pipe_slot].object && wani_nt_handles[pipe_slot].object->type == WANI_OBJECT_PIPE)
        return io->Status = wani_pipe_set(wani_nt_handles[pipe_slot].object->id, kind, buffer, length);
    if (wani_nt_stream_slot(handle) == 0) {
        if (kind != FilePositionInformation || wani_nt_standard_input_kind != WANI_STREAM_DISK)
            return io->Status = STATUS_NOT_SUPPORTED;
        if (length < sizeof(FILE_POSITION_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        FILE_POSITION_INFORMATION position;
        memcpy(&position, buffer, sizeof(position));
        if (position.CurrentByteOffset.QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
        return io->Status = (NTSTATUS)wani_io_seek(wani_nt_stream_id(handle), position.CurrentByteOffset.QuadPart);
    }
    unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    if (kind == FileIoPriorityHintInformation) {
        FILE_IO_PRIORITY_HINT_INFO hint;
        if (length < sizeof(hint)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        memcpy(&hint, buffer, sizeof(hint));
        if ((ULONG)hint.PriorityHint >= MaximumIoPriorityHintType) return io->Status = STATUS_INVALID_PARAMETER;
        wani_nt_handles[slot].file->io_priority = hint.PriorityHint;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileRenameInformation || kind == FileRenameInformationEx)
        return io->Status = rename_file(&wani_nt_handles[slot], buffer, length, kind == FileRenameInformationEx);
    if (kind == FileDispositionInformation || kind == FileDispositionInformationEx) {
        const ULONG size = kind == FileDispositionInformationEx ?
            sizeof(FILE_DISPOSITION_INFORMATION_EX) : sizeof(FILE_DISPOSITION_INFORMATION);
        if (length < size) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!(wani_nt_handles[slot].file->access & DELETE)) return io->Status = STATUS_ACCESS_DENIED;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        uint32_t mode;
        if (kind == FileDispositionInformationEx) {
            FILE_DISPOSITION_INFORMATION_EX disposition;
            memcpy(&disposition, buffer, sizeof(disposition));
            switch (disposition.Flags) {
            case 0: mode = WANI_DELETE_CLEAR; break;
            case FILE_DISPOSITION_DELETE: mode = WANI_DELETE_WHEN_UNUSED; break;
            case FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS:
                mode = WANI_DELETE_ON_OPEN_RELEASE;
                break;
            default: return io->Status = STATUS_NOT_SUPPORTED;
            }
        } else {
            FILE_DISPOSITION_INFORMATION disposition;
            memcpy(&disposition, buffer, sizeof(disposition));
            mode = disposition.DoDeleteFile ? WANI_DELETE_WHEN_UNUSED : WANI_DELETE_CLEAR;
        }
        const NTSTATUS status = (NTSTATUS)wani_set_file_delete_pending(wani_nt_handles[slot].id, mode);
        if (!status) wani_nt_handles[slot].file->delete_pending = mode != WANI_DELETE_CLEAR;
        return io->Status = status;
    }
    if (kind == FileBasicInformation) {
        FILE_BASIC_INFORMATION basic;
        if (length < sizeof(basic)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        memcpy(&basic, buffer, sizeof(basic));
        if (basic.FileAttributes & ~WANI_FILE_ATTRIBUTES)
            return io->Status = STATUS_NOT_SUPPORTED;
        const wani_file_basic_update update = {
            basic.CreationTime.QuadPart, basic.LastAccessTime.QuadPart, basic.LastWriteTime.QuadPart,
            basic.ChangeTime.QuadPart, basic.FileAttributes, 0};
        return io->Status = (NTSTATUS)wani_set_file_basic(wani_nt_handles[slot].id, &update);
    }
    if (wani_nt_handles[slot].file->directory) return io->Status = STATUS_FILE_IS_A_DIRECTORY;
    if (kind != FilePositionInformation && kind != FileEndOfFileInformation && kind != FileAllocationInformation)
        return io->Status = STATUS_NOT_SUPPORTED;
    if (length < sizeof(LARGE_INTEGER)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    LARGE_INTEGER value;
    memcpy(&value, buffer, sizeof(value));
    if (value.QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
    if (kind == FileEndOfFileInformation)
        return io->Status = (NTSTATUS)wani_resize(wani_nt_handles[slot].id, value.QuadPart);
    if (kind == FileAllocationInformation)
        return io->Status = (NTSTATUS)wani_file_allocate(wani_nt_handles[slot].id, value.QuadPart);
    return io->Status = (NTSTATUS)wani_io_seek(wani_nt_handles[slot].id, value.QuadPart);
}
