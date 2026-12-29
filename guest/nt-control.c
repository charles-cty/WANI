/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "nls-profile.h"

const ULONG wani_nt_guest_disk_type = FILE_DEVICE_DISK;
static NTSTATUS cancel_file_io(HANDLE handle, IO_STATUS_BLOCK* result, IO_STATUS_BLOCK* request, BOOL current)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!result) return STATUS_ACCESS_VIOLATION;
    const unsigned slot = wani_nt_find_handle(handle);
    WaniAsync* state = slot < ARRAYSIZE(wani_nt_handles) ? wani_nt_async_state(&wani_nt_handles[slot]) : NULL;
    if (!state && wani_nt_find_file_handle(handle) == ARRAYSIZE(wani_nt_handles) && !wani_nt_find_stream(handle)) {
        if (handle == NtCurrentProcess() || wani_nt_find_handle(handle) < ARRAYSIZE(wani_nt_handles))
            return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    BOOL matched = state && wani_cancel(state, request, current ? GetCurrentThreadId() : 0);
    result->Information = 0;
    return result->Status = current || matched ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS WINAPI NtCancelIoFile(HANDLE handle, IO_STATUS_BLOCK* result)
{
    return cancel_file_io(handle, result, NULL, TRUE);
}

NTSTATUS WINAPI NtCancelIoFileEx(HANDLE handle, IO_STATUS_BLOCK* request, IO_STATUS_BLOCK* result)
{
    return cancel_file_io(handle, result, request, FALSE);
}

NTSTATUS WINAPI NtFlushBuffersFile(HANDLE handle, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    return io->Status = (NTSTATUS)wani_file_flush(wani_nt_handles[slot].id, WANI_FLUSH_FULL);
}

NTSTATUS WINAPI NtFlushBuffersFileEx(HANDLE handle, ULONG flags, void* parameters,
    ULONG parameter_length, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    if (parameters || parameter_length) return io->Status = STATUS_NOT_SUPPORTED;
    uint32_t mode;
    switch (flags) {
    case 0: return NtFlushBuffersFile(handle, io);
    case 1: mode = WANI_FLUSH_DATA_IN_MEMORY; break; /* FLUSH_FLAGS_FILE_DATA_ONLY */
    case 2: mode = WANI_FLUSH_DATA_AND_METADATA_IN_MEMORY; break; /* FLUSH_FLAGS_NO_SYNC */
    case 4: mode = WANI_FLUSH_DATA_TO_STORAGE; break; /* FLUSH_FLAGS_FILE_DATA_SYNC_ONLY */
    default: return io->Status = STATUS_NOT_SUPPORTED;
    }
    const unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    return io->Status = (NTSTATUS)wani_file_flush(wani_nt_handles[slot].id, mode);
}

NTSTATUS WINAPI NtFsControlFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, ULONG code, void* input, ULONG input_length, void* output, ULONG output_length)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    const unsigned pipe_slot = wani_nt_find_handle(handle);
    GuestObject* target = pipe_slot < ARRAYSIZE(wani_nt_handles) ? wani_nt_handles[pipe_slot].object : NULL;
    if (target && target->type == WANI_OBJECT_DEVICE && (target->subtype & ~DevAsync) == DevPipe &&
        code == FSCTL_PIPE_WAIT) {
        if (event || apc || context) return io->Status = STATUS_NOT_SUPPORTED;
        RtlLeaveCriticalSection(lock);
        lock = NULL;
        SyncIo wait;
        wani_nt_begin_io(&wait, io);
        NTSTATUS status = wani_pipe_wait_name(input, input_length);
        wani_nt_end_io(&wait);
        return io->Status = status;
    }
    if (code == FSCTL_PIPE_LISTEN && target && target->type == WANI_OBJECT_PIPE &&
        wani_nt_async_state(&wani_nt_handles[pipe_slot]) && !input_length) {
        GuestObject* pipe = wani_nt_handles[pipe_slot].object;
        return wani_submit(&pipe->async, pipe->id, TRUE, AsyncListen, event, apc, context, io, NULL, 0, 0, FALSE, NULL);
    }
    if ((event || apc) && (code != FSCTL_PIPE_TRANSCEIVE || !target || target->type != WANI_OBJECT_PIPE ||
        !wani_nt_async_state(&wani_nt_handles[pipe_slot]))) return io->Status = STATUS_NOT_SUPPORTED;
    if (pipe_slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[pipe_slot].object && wani_nt_handles[pipe_slot].object->type == WANI_OBJECT_PIPE) {
        GuestObject* object = wani_nt_handles[pipe_slot].object;
        if (code == FSCTL_PIPE_TRANSCEIVE) {
            if ((wani_nt_handles[pipe_slot].access & 3) != 3) return io->Status = STATUS_ACCESS_DENIED;
            if (!input_length || !output_length) return io->Status = STATUS_INVALID_PARAMETER;
            if (!input || !output) return io->Status = STATUS_ACCESS_VIOLATION;
            FILE_PIPE_INFORMATION mode;
            NTSTATUS status = wani_pipe_query(object->id, FilePipeInformation, &mode, sizeof(mode), &io->Information);
            io->Information = 0;
            if (status || !mode.ReadMode || mode.CompletionMode)
                return io->Status = status ? status : STATUS_INVALID_PIPE_STATE;
            if (wani_nt_async_state(&wani_nt_handles[pipe_slot])) {
                const DeviceControl request = {DevPipe, code, input, input_length};
                return wani_submit(&object->async, object->id, TRUE, AsyncTransact, event, apc, context,
                    io, output, output_length, 0, FALSE, &request);
            }
            ++object->references;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            SyncIo operation;
            wani_nt_begin_io(&operation, io);
            ULONG_PTR sent;
            status = wani_pipe_transfer(object->id, TRUE, input, input_length, &sent);
            if (!status) status = wani_pipe_transfer(object->id, FALSE, output, output_length, &io->Information);
            wani_nt_end_io(&operation);
            lock = wani_nt_lock_handles();
            wani_nt_release_object(object);
            return io->Status = status;
        }
        if (input_length) return io->Status = wani_pipe_attribute(object->id, code, input,
            input_length, output, output_length, &io->Information);
        if (code == FSCTL_PIPE_DISCONNECT && object->async.pending) wani_cancel(&object->async, NULL, 0);
        ++object->references;
        RtlLeaveCriticalSection(lock);
        lock = NULL;
        SyncIo item;
        wani_nt_begin_io(&item, io);
        const NTSTATUS status = wani_pipe_control(object->id, code, output, output_length, &io->Information);
        wani_nt_end_io(&item);
        RtlEnterCriticalSection(&wani_nt_handles_lock);
        wani_nt_release_object(object);
        RtlLeaveCriticalSection(&wani_nt_handles_lock);
        return io->Status = status;
    }
    if (code == FSCTL_IS_VOLUME_MOUNTED && target && target->type == WANI_OBJECT_DEVICE) {
        const ULONG drive = target->subtype & ~DevAsync;
        if (drive < 'A' || drive > 'Z') return io->Status = STATUS_INVALID_DEVICE_REQUEST;
        return io->Status = wani_nt_drive_exists(drive) ? STATUS_SUCCESS : STATUS_VOLUME_DISMOUNTED;
    }
    if (code != FSCTL_SET_SPARSE && code != FSCTL_SET_ZERO_DATA && code != FSCTL_GET_COMPRESSION &&
        code != FSCTL_GET_OBJECT_ID && code != FSCTL_GET_REPARSE_POINT && code != FSCTL_QUERY_ALLOCATED_RANGES)
        return io->Status = STATUS_INVALID_DEVICE_REQUEST;
    const unsigned slot = wani_nt_find_file_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    const uint32_t id = wani_nt_handles[slot].id;
    if (code == FSCTL_GET_REPARSE_POINT) {
        /* The broker rejects reparse points when it opens a mounted path. */
        return io->Status = output_length ? STATUS_NOT_A_REPARSE_POINT : STATUS_INVALID_USER_BUFFER;
    }
    if (code == FSCTL_GET_OBJECT_ID) {
        if (input_length) return io->Status = STATUS_INVALID_PARAMETER;
        if (output_length < sizeof(FILE_OBJECTID_BUFFER)) return io->Status = STATUS_BUFFER_TOO_SMALL;
        if (!output) return io->Status = STATUS_ACCESS_VIOLATION;
        wani_file_identity identity;
        const NTSTATUS status = (NTSTATUS)wani_io_query(id, WANI_QUERY_FILE, WANI_FILE_IDENTITY, &identity);
        if (status) return io->Status = status;
        /* Wine compares ObjectId across volumes. Fold the volume into the high half. */
        FILE_OBJECTID_BUFFER result = {0};
        memcpy(result.ObjectId, identity.file, sizeof(result.ObjectId));
        for (unsigned i = 0; i < sizeof(identity.volume); ++i)
            result.ObjectId[8 + i] ^= (BYTE)(identity.volume >> (8 * i));
        memcpy(output, &result, sizeof(result));
        io->Information = sizeof(result);
        return io->Status = STATUS_SUCCESS;
    }
    if (code == FSCTL_GET_COMPRESSION) {
        if (input_length) return io->Status = STATUS_INVALID_PARAMETER;
        if (output_length < sizeof(USHORT)) return io->Status = STATUS_BUFFER_TOO_SMALL;
        if (!output) return io->Status = STATUS_ACCESS_VIOLATION;
        wani_file_storage storage;
        const NTSTATUS status = (NTSTATUS)wani_io_query(id, WANI_QUERY_FILE, WANI_FILE_COMPRESSION, &storage);
        if (!status) {
            memcpy(output, &storage.compression_format, sizeof(USHORT));
            io->Information = sizeof(USHORT);
        }
        return io->Status = status;
    }
    if (code == FSCTL_QUERY_ALLOCATED_RANGES) {
        _Static_assert(sizeof(FILE_ALLOCATED_RANGE_BUFFER) == sizeof(wani_file_range) &&
            offsetof(FILE_ALLOCATED_RANGE_BUFFER, Length) == offsetof(wani_file_range, length),
            "Allocation range record layout");
        FILE_ALLOCATED_RANGE_BUFFER query;
        if (!input || input_length < sizeof(query)) return io->Status = STATUS_INVALID_PARAMETER;
        if (!output && output_length) return io->Status = STATUS_ACCESS_VIOLATION;
        memcpy(&query, input, sizeof(query));
        if (query.FileOffset.QuadPart < 0 || query.Length.QuadPart < 0 ||
            query.Length.QuadPart > INT64_MAX - query.FileOffset.QuadPart)
            return io->Status = STATUS_INVALID_PARAMETER;
        uint32_t bytes;
        const uint32_t capacity = min(output_length, WANI_MAX_TRANSFER_BYTES);
        const NTSTATUS status = (NTSTATUS)wani_file_allocated_ranges(id, query.FileOffset.QuadPart,
            query.Length.QuadPart, output, capacity, &bytes);
        if (!status || status == STATUS_BUFFER_OVERFLOW) io->Information = bytes;
        return io->Status = status;
    }
    if (output_length) return io->Status = STATUS_INVALID_PARAMETER;
    if (code == FSCTL_SET_SPARSE) {
        if (input_length) {
            if (!input || input_length != sizeof(FILE_SET_SPARSE_BUFFER))
                return io->Status = STATUS_INVALID_PARAMETER;
            if (!((const FILE_SET_SPARSE_BUFFER*)input)->SetSparse)
                return io->Status = (NTSTATUS)wani_file_set_sparse(id, FALSE);
        }
        return io->Status = (NTSTATUS)wani_file_set_sparse(id, TRUE);
    }

    FILE_ZERO_DATA_INFORMATION range;
    if (!input || input_length != sizeof(range)) return io->Status = STATUS_INVALID_PARAMETER;
    memcpy(&range, input, sizeof(range));
    if (range.FileOffset.QuadPart < 0 || range.BeyondFinalZero.QuadPart < range.FileOffset.QuadPart)
        return io->Status = STATUS_INVALID_PARAMETER;
    return io->Status = (NTSTATUS)wani_file_zero_range(id, range.FileOffset.QuadPart, range.BeyondFinalZero.QuadPart);
}

NTSTATUS WINAPI NtDeviceIoControlFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, ULONG code, void* input, ULONG input_length, void* output, ULONG output_length)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if ((code >> 16) == FILE_DEVICE_CONSOLE && wani_nt_find_stream(handle)) {
        extern NTSTATUS wani_nt_console_ioctl(HANDLE, ULONG, const void*, ULONG, void*, ULONG, ULONG_PTR*);
        if (event || apc || context) return io->Status = STATUS_NOT_SUPPORTED;
        RtlLeaveCriticalSection(lock);
        lock = NULL;
        return io->Status = wani_nt_console_ioctl(handle, code, input, input_length, output, output_length, &io->Information);
    }
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles))
        return io->Status = wani_nt_find_stream(handle) ? STATUS_INVALID_DEVICE_REQUEST : STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (!entry->file && (!entry->object || entry->object->type != WANI_OBJECT_DEVICE))
        return io->Status = STATUS_INVALID_DEVICE_REQUEST;
    const ULONG access = entry->file ? entry->file->access : entry->access;
    const ULONG required = (code >> 14) & 3;
    if ((required & access) != required) return io->Status = STATUS_ACCESS_DENIED;
    const DeviceControl request = {entry->file ? wani_drive_letter(entry->file->drive) :
        entry->object->subtype & ~DevAsync, code, input, input_length, access};
    WaniAsync* state = wani_nt_async_state(entry);
    if (input_length && !input) return io->Status = STATUS_ACCESS_VIOLATION;
    if (state) return wani_submit(state, entry->file ? entry->id : 0, FALSE, AsyncControl,
        event, apc, context, io, output, output_length, 0, FALSE, &request);
    if (event || apc) return io->Status = STATUS_NOT_SUPPORTED;
    return io->Status = wani_device_control(&request, entry->file ? entry->id : 0,
        output, output_length, &io->Information);
}

static NTSTATUS format_volume_info(uint32_t serial, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    const WCHAR* label = (const WCHAR*)wani_machine_profile()->volume_label;
    if (!label[0]) label = L"Windows";
    const ULONG label_bytes = (ULONG)(wcslen(label) * sizeof(WCHAR));
    const ULONG header_bytes = offsetof(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    const FILE_FS_VOLUME_INFORMATION header = {
        .VolumeSerialNumber = serial, .VolumeLabelLength = label_bytes
    };
    const ULONG copied = min(length - header_bytes, header.VolumeLabelLength);
    memcpy(buffer, &header, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, label, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == header.VolumeLabelLength ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS format_filesystem_info(const wani_filesystem_info* info, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    const ULONG header_bytes = offsetof(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    const ULONG name_bytes = sizeof(volume_name) - sizeof(WCHAR);
    const ULONG copied = min(length - header_bytes, name_bytes);
    ULONG flags = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
    if (info->features & WANI_FILESYSTEM_SPARSE) flags |= FILE_SUPPORTS_SPARSE_FILES;
    if (info->features & WANI_FILESYSTEM_READ_ONLY) flags |= FILE_READ_ONLY_VOLUME;
    const FILE_FS_ATTRIBUTE_INFORMATION header = {flags, (LONG)info->max_component_units, copied, {0}};
    memcpy(buffer, &header, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, volume_name, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == name_bytes ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static ULONG volume_drive(const GuestObject* object)
{
    if (!object || object->type != WANI_OBJECT_DEVICE) return 0;
    const ULONG drive = object->subtype & ~DevAsync;
    return drive >= 'A' && drive <= 'Z' ? drive : 0;
}

/* The handle lock keeps the selected file or local volume alive. */
static NTSTATUS query_volume_record(HANDLE handle, ULONG kind, void* data)
{
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (entry->file) return (NTSTATUS)wani_io_query(entry->id, WANI_QUERY_VOLUME, kind, data);
    uint32_t root;
    NTSTATUS status = wani_open_drive_root(volume_drive(entry->object), &root);
    if (status) return status;
    status = (NTSTATUS)wani_io_query(root, WANI_QUERY_VOLUME, kind, data);
    wani_close(root);
    return status;
}

NTSTATUS wani_query_volume_device(HANDLE handle, wani_volume_device* result)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    return query_volume_record(handle, WANI_VOLUME_DEVICE, result);
}

static NTSTATUS query_volume_capacity(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FS_INFORMATION_CLASS kind)
{
    union {
        FILE_FS_SIZE_INFORMATION size;
        FILE_FS_FULL_SIZE_INFORMATION full;
        FILE_FS_FULL_SIZE_INFORMATION_EX extended;
    } result;
    const ULONG required = kind == FileFsSizeInformation ? sizeof(result.size) :
        kind == FileFsFullSizeInformation ? sizeof(result.full) : sizeof(result.extended);
    if (length < required) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;

    wani_volume_space space;
    const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SPACE, &space);
    if (status) return io->Status = status;
    switch (kind) {
    case FileFsSizeInformation:
        result.size = (FILE_FS_SIZE_INFORMATION){
            .TotalAllocationUnits.QuadPart = (LONGLONG)space.caller_total_units,
            .AvailableAllocationUnits.QuadPart = (LONGLONG)space.caller_available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    case FileFsFullSizeInformation:
        result.full = (FILE_FS_FULL_SIZE_INFORMATION){
            .TotalAllocationUnits.QuadPart = (LONGLONG)space.caller_total_units,
            .CallerAvailableAllocationUnits.QuadPart = (LONGLONG)space.caller_available_units,
            .ActualAvailableAllocationUnits.QuadPart = (LONGLONG)space.available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    default:
        result.extended = (FILE_FS_FULL_SIZE_INFORMATION_EX){
            .ActualTotalAllocationUnits = space.total_units,
            .ActualAvailableAllocationUnits = space.available_units,
            .CallerTotalAllocationUnits = space.caller_total_units,
            .CallerAvailableAllocationUnits = space.caller_available_units,
            .UsedAllocationUnits = space.total_units - space.available_units,
            .AvailableCommittedAllocationUnits = space.available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    }
    memcpy(buffer, &result, required);
    io->Information = required;
    return io->Status = STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryVolumeInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FS_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    io->Information = 0;
    const unsigned slot = wani_nt_find_handle(handle);
    const GuestObject* object = slot < ARRAYSIZE(wani_nt_handles) ? wani_nt_handles[slot].object : NULL;
    const ULONG drive = volume_drive(object);
    if (object && !drive && (object->type == WANI_OBJECT_PIPE || object->type == WANI_OBJECT_DEVICE)) {
        if (kind != FileFsDeviceInformation) return io->Status = STATUS_INVALID_INFO_CLASS;
        if (length < sizeof(FILE_FS_DEVICE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        const ULONG type = object->type == WANI_OBJECT_PIPE ? DevPipe : object->subtype & ~DevAsync;
        const FILE_FS_DEVICE_INFORMATION device = {type == DevPipe ? FILE_DEVICE_NAMED_PIPE :
            type == DevNull ? FILE_DEVICE_NULL : type == DevConsole ? FILE_DEVICE_CONSOLE : FILE_DEVICE_UNKNOWN, 0};
        memcpy(buffer, &device, sizeof(device));
        io->Information = sizeof(device);
        return io->Status = STATUS_SUCCESS;
    }
    int stream = wani_nt_stream_slot(handle);
    if (stream < 0 && !drive && wani_nt_find_file_handle(handle) == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    if (length && !buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    if (kind == FileFsSectorSizeInformation && stream < 0) {
        wani_volume_sectors sectors;
        _Static_assert(sizeof(sectors) == sizeof(FILE_STORAGE_INFO) &&
            offsetof(wani_volume_sectors, partition_offset) == offsetof(FILE_STORAGE_INFO, ByteOffsetForPartitionAlignment),
            "NT sector size layout");
        if (length < sizeof(sectors)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SECTORS, &sectors);
        if (status) return io->Status = status;
        memcpy(buffer, &sectors, sizeof(sectors));
        io->Information = sizeof(sectors);
        return io->Status = STATUS_SUCCESS;
    }
    if (stream < 0 && (kind == FileFsSizeInformation || kind == FileFsFullSizeInformation ||
        kind == FileFsFullSizeInformationEx))
        return query_volume_capacity(handle, io, buffer, length, kind);
    if (kind == FileFsVolumeInformation && stream < 0) {
        if (length < sizeof(FILE_FS_VOLUME_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        uint32_t serial;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SERIAL, &serial);
        if (status) return io->Status = status;
        return format_volume_info(serial, io, buffer, length);
    }
    if (kind == FileFsAttributeInformation && stream < 0) {
        if (length < sizeof(FILE_FS_ATTRIBUTE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        wani_filesystem_info info;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_FILESYSTEM, &info);
        if (status) return io->Status = status;
        return format_filesystem_info(&info, io, buffer, length);
    }
    if (kind != FileFsDeviceInformation) return io->Status = STATUS_INVALID_INFO_CLASS;
    if (length < sizeof(FILE_FS_DEVICE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    FILE_FS_DEVICE_INFORMATION device = {wani_nt_guest_disk_type, 0};
    if (stream < 0) {
        wani_volume_device host;
        const NTSTATUS status = wani_query_volume_device(handle, &host);
        if (status) return io->Status = status;
        device.DeviceType = host.type;
        device.Characteristics = host.characteristics;
    } else {
        uint32_t stream_kind;
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_stream_id(handle), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &stream_kind);
        if (status) return io->Status = status;
        if (stream_kind == WANI_STREAM_CHARACTER) device.DeviceType = FILE_DEVICE_UNKNOWN;
        if (stream_kind == WANI_STREAM_PIPE) device.DeviceType = FILE_DEVICE_NAMED_PIPE;
    }
    memcpy(buffer, &device, sizeof(device));
    io->Information = sizeof(device);
    return io->Status = STATUS_SUCCESS;
}

NTSTATUS wani_query_volume_attributes(HANDLE handle, void* volume, ULONG volume_length,
    void* filesystem, ULONG filesystem_length, NTSTATUS* filesystem_status)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    IO_STATUS_BLOCK io;
    if (volume_length < sizeof(FILE_FS_VOLUME_INFORMATION) ||
        filesystem_length < sizeof(FILE_FS_ATTRIBUTE_INFORMATION))
        return STATUS_INFO_LENGTH_MISMATCH;
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles) || (!wani_nt_handles[slot].file && !volume_drive(wani_nt_handles[slot].object)))
        return NtQueryVolumeInformationFile(handle, &io, volume, volume_length, FileFsVolumeInformation);

    wani_volume_attributes attributes;
    NTSTATUS status = query_volume_record(handle, WANI_VOLUME_ATTRIBUTES, &attributes);
    if (status) return status;
    status = format_volume_info(attributes.serial, &io, volume, volume_length);
    if (status) return status;
    *filesystem_status = (NTSTATUS)attributes.filesystem_status;
    if (!*filesystem_status)
        *filesystem_status = format_filesystem_info(&attributes.filesystem, &io, filesystem, filesystem_length);
    return STATUS_SUCCESS;
}
