/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

WaniMutex wani_nt_standard_read_lock;
static WaniMutex sync_io_lock;
static SyncIo* pending_io;
static _Thread_local SyncIo* active_io;

void wani_nt_begin_io(SyncIo* item, IO_STATUS_BLOCK* io)
{
    const DWORD id = GetCurrentThreadId();
    wani_mutex_lock(&sync_io_lock);
    *item = (SyncIo){pending_io, io, id, FALSE};
    pending_io = active_io = item;
    wani_mutex_unlock(&sync_io_lock);
}

void wani_nt_end_io(SyncIo* item)
{
    wani_mutex_lock(&sync_io_lock);
    SyncIo** link = &pending_io;
    while (*link != item) link = &(*link)->next;
    *link = item->next;
    active_io = NULL;
    wani_mutex_unlock(&sync_io_lock);
}

BOOL wani_io_cancelled(void)
{
    return active_io && __atomic_load_n(&active_io->cancelled, __ATOMIC_ACQUIRE);
}

NTSTATUS WINAPI NtCancelSynchronousIoFile(HANDLE thread, IO_STATUS_BLOCK* target, IO_STATUS_BLOCK* result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    if (thread == NtCurrentThread()) id = GetCurrentThreadId();
    else {
        NTSTATUS status = wani_object_id(thread, WANI_OBJECT_THREAD, THREAD_TERMINATE, &id);
        if (status) return status;
    }
    NTSTATUS status = STATUS_NOT_FOUND;
    wani_mutex_lock(&sync_io_lock);
    for (SyncIo* item = pending_io; item; item = item->next) {
        if (item->thread == id && (!target || item->io == target)) {
            __atomic_store_n(&item->cancelled, TRUE, __ATOMIC_RELEASE);
            status = STATUS_SUCCESS;
        }
    }
    wani_mutex_unlock(&sync_io_lock);
    result->Information = 0;
    return result->Status = status;
}

NTSTATUS wani_nt_read_input(uint32_t id, uint32_t encoding, void* buffer, uint32_t capacity,
    uint32_t* count, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(wani_nt_end_io))) SyncIo item;
    wani_nt_begin_io(&item, io);
    for (;;) {
        NTSTATUS status = encoding ?
            (NTSTATUS)wani_terminal_read(id, encoding | WANI_READ_POLL, buffer, capacity, count) :
            (NTSTATUS)wani_io_read(id, WANI_IO_SEQUENTIAL | WANI_READ_POLL, 0, buffer, capacity, count);
        if (status != STATUS_PENDING) return status;
        const LARGE_INTEGER delay = {.QuadPart = -100000};
        status = NtDelayExecution(FALSE, &delay);
        if (status || wani_io_cancelled()) {
            const wani_object_request cancel = {WANI_CANCEL_INPUT, 0, item.thread, 0, 0};
            wani_object_state ignored;
            NTSTATUS cancelled = (NTSTATUS)wani_object_service(&cancel, sizeof(cancel), &ignored);
            return cancelled ? cancelled : status ? status : STATUS_CANCELLED;
        }
    }
}
static NTSTATUS transfer(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key, BOOL writing)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    GuestObject* pipe = NULL;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        const unsigned slot = wani_nt_find_handle(handle);
        WaniAsync* state = slot < ARRAYSIZE(wani_nt_handles) ? wani_nt_async_state(&wani_nt_handles[slot]) : NULL;
        if (slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].object && wani_nt_handles[slot].object->type == WANI_OBJECT_DEVICE) {
            const GuestHandle* entry = &wani_nt_handles[slot];
            if ((entry->object->subtype & ~DevAsync) != DevNull) return io->Status = STATUS_INVALID_DEVICE_REQUEST;
            if (!(entry->access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return io->Status = STATUS_ACCESS_DENIED;
            if (state && !key) return wani_submit(state, 0, FALSE, writing ? AsyncNullWrite : AsyncNullRead,
                event, apc, context, io, buffer, length, 0, FALSE, NULL);
            if (key || event || apc) return io->Status = STATUS_NOT_SUPPORTED;
            io->Information = writing ? length : 0;
            return io->Status = writing || !length ? STATUS_SUCCESS : STATUS_END_OF_FILE;
        }
        if (state) {
            const GuestHandle* entry = &wani_nt_handles[slot];
            const ACCESS_MASK access = entry->file ? entry->file->access : entry->access;
            if (!(access & (writing ? FILE_WRITE_DATA | FILE_APPEND_DATA : FILE_READ_DATA))) return STATUS_ACCESS_DENIED;
            if (key) return STATUS_NOT_SUPPORTED;
            const BOOL append = entry->file && writing && (!(access & FILE_WRITE_DATA) ||
                (offset && offset->QuadPart == -1));
            uint64_t at = 0;
            if (entry->file && !append) {
                if (!offset || offset->QuadPart < 0 || offset->QuadPart > INT64_MAX - length)
                    return STATUS_INVALID_PARAMETER;
                at = offset->QuadPart;
            }
            return wani_submit(state, entry->file ? entry->id : entry->object->id, !entry->file,
                writing ? AsyncWrite : AsyncRead, event, apc, context, io, buffer, length, at, append, NULL);
        }
        if (slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].object && wani_nt_handles[slot].object->type == WANI_OBJECT_PIPE) {
            if (event || apc || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
            if (!(wani_nt_handles[slot].access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return io->Status = STATUS_ACCESS_DENIED;
            pipe = wani_nt_handles[slot].object;
            ++pipe->references;
        }
    }
    if (pipe) {
        SyncIo item;
        wani_nt_begin_io(&item, io);
        const NTSTATUS status = wani_pipe_transfer(pipe->id, writing, buffer, length, &io->Information);
        wani_nt_end_io(&item);
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        wani_nt_release_object(pipe);
        return io->Status = status;
    }
    if (wani_nt_stream_slot(handle) == 0) {
        if (!wani_nt_find_stream(handle)) return io->Status = STATUS_INVALID_HANDLE;
        if (writing) return io->Status = STATUS_ACCESS_DENIED;
        if (wani_nt_standard_input_kind != WANI_STREAM_DISK) {
            if (event || apc || context || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
            wani_mutex_lock(&wani_nt_standard_read_lock);
            __attribute__((cleanup(wani_mutex_release))) WaniMutex* input_lock = &wani_nt_standard_read_lock;
            uint32_t count = 0;
            const uint32_t capacity = min(length, WANI_MAX_TRANSFER_BYTES);
            const NTSTATUS status = wani_nt_read_input(wani_nt_stream_id(handle), 0, buffer, capacity, &count, io);
            io->Information = count;
            return io->Status = status;
        }
    }
    if (wani_nt_stream_slot(handle) > 0) {
        if (!wani_nt_find_stream(handle))
            return io->Status = STATUS_INVALID_HANDLE;
        if (!writing) return io->Status = STATUS_ACCESS_DENIED;
        if (event || apc || context || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
        NTSTATUS status;
        do {
            uint32_t chunk = length - io->Information, count = 0;
            if (chunk > WANI_MAX_TRANSFER_BYTES) chunk = WANI_MAX_TRANSFER_BYTES;
            status = (NTSTATUS)wani_io_write(wani_nt_stream_id(handle), WANI_IO_SEQUENTIAL, 0, (const unsigned char*)buffer + io->Information, chunk, &count);
            if (status) break;
            io->Information += count;
            if (count < chunk || !chunk) break;
        } while (io->Information < length);
        return io->Status = status;
    }
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const BOOL disk_input = wani_nt_stream_slot(handle) == 0;
    const unsigned slot = wani_nt_find_file_handle(handle);
    if (disk_input ? !wani_nt_find_stream(handle) : slot == ARRAYSIZE(wani_nt_handles)) return io->Status = STATUS_INVALID_HANDLE;
    /* Wine passes an OVERLAPPED context even for synchronous files without an event. */
    if (event || apc || key) return io->Status = STATUS_NOT_SUPPORTED;
    const uint32_t id = disk_input ? wani_nt_stream_id(handle) : wani_nt_handles[slot].id;
    GuestOpenFile* file = disk_input ? NULL : wani_nt_handles[slot].file;
    const ACCESS_MASK write_rights = writing ? file->access & (FILE_APPEND_DATA | FILE_WRITE_DATA) : 0;
    uint64_t position = 0;
    uint32_t mode = WANI_IO_SEQUENTIAL;
    if (writing && (write_rights == FILE_APPEND_DATA || (offset && offset->QuadPart == -1))) {
        mode = WANI_IO_APPEND;
    } else if (offset && offset->QuadPart != -2) {
        if (offset->QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
        position = offset->QuadPart;
        mode = WANI_IO_AT_UPDATE;
    }
    if (position > INT64_MAX || length > INT64_MAX - position)
        return io->Status = STATUS_INVALID_PARAMETER;
    NTSTATUS status = 0;
    do {
        uint32_t count = 0;
        uint32_t chunk = length - io->Information;
        if (chunk > WANI_MAX_TRANSFER_BYTES) chunk = WANI_MAX_TRANSFER_BYTES;
        void* current = (unsigned char*)buffer + io->Information;
        const uint64_t at = mode == WANI_IO_SEQUENTIAL || mode == WANI_IO_APPEND ? 0 : position;
        status = writing ? (NTSTATUS)wani_io_write(id, mode, at, current, chunk, &count)
                         : (NTSTATUS)wani_io_read(id, mode, at, current, chunk, &count);
        if (status) {
            if (status == STATUS_END_OF_FILE && io->Information) status = 0;
            break;
        }
        position += count;
        io->Information += count;
        if (count < chunk || !chunk) break;
    } while (io->Information < length);
    return io->Status = status;
}
NTSTATUS WINAPI NtReadFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key)
{
    const NTSTATUS status = transfer(handle, event, apc, context, io, buffer, length, offset, key, FALSE);
    if (length && status != STATUS_PENDING && (!status || status == STATUS_END_OF_FILE || (io && io->Information))) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        wani_count_io(FALSE, io->Information);
    }
    return status;
}
NTSTATUS WINAPI NtWriteFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, const void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key)
{
    const NTSTATUS status = transfer(handle, event, apc, context, io, (void*)buffer, length, offset, key, TRUE);
    if (length && status != STATUS_PENDING && (!status || (io && io->Information))) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        wani_count_io(TRUE, io->Information);
    }
    return status;
}

NTSTATUS WINAPI NtCopyFileChunk(HANDLE source, HANDLE destination, HANDLE event, IO_STATUS_BLOCK* io,
    ULONG length, LARGE_INTEGER* source_offset, LARGE_INTEGER* destination_offset,
    ULONG* source_key, ULONG* destination_key, ULONG flags)
{
    if (!io || !source_offset || !destination_offset) return STATUS_ACCESS_VIOLATION;
    if (event || source_key || destination_key || flags) return STATUS_NOT_SUPPORTED;
    const LONGLONG from = source_offset->QuadPart;
    const LONGLONG requested = destination_offset->QuadPart;
    if (from < 0 || from > INT64_MAX - (LONGLONG)length || requested < -1 ||
        requested > INT64_MAX - (LONGLONG)length) return STATUS_INVALID_PARAMETER;

    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned input = wani_nt_find_file_handle(source), output = wani_nt_find_file_handle(destination);
    if (input == ARRAYSIZE(wani_nt_handles) || output == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    GuestOpenFile* source_file = wani_nt_handles[input].file;
    GuestOpenFile* destination_file = wani_nt_handles[output].file;
    if (source_file->directory || destination_file->directory) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(source_file->access & FILE_READ_DATA) || !(destination_file->access & FILE_WRITE_DATA))
        return STATUS_ACCESS_DENIED;

    uint64_t to = requested == -1 ? 0 : (uint64_t)requested;
    if (requested == -1 && length) {
        wani_file_info info;
        const NTSTATUS status = (NTSTATUS)wani_io_query(wani_nt_handles[output].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
        if (status) return status;
        to = info.size;
    }
    uint32_t transferred = 0;
    const NTSTATUS status = (NTSTATUS)wani_file_copy_range(wani_nt_handles[input].id, wani_nt_handles[output].id,
        (uint64_t)from, to, length, &transferred);
    if (transferred) {
        ++wani_nt_process_io.WriteOperationCount;
        wani_nt_process_io.WriteTransferCount += transferred;
    }
    if (length && (!status || status == STATUS_END_OF_FILE)) {
        ++wani_nt_process_io.ReadOperationCount;
        wani_nt_process_io.ReadTransferCount += transferred;
    }
    io->Information = transferred;
    return io->Status = status;
}

static NTSTATUS file_lock(HANDLE handle, IO_STATUS_BLOCK* io, const LARGE_INTEGER* offset,
    const LARGE_INTEGER* length, const ULONG* key, uint32_t mode)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (mode && !key) {
        const unsigned slot = wani_nt_find_file_handle(handle);
        if (slot == ARRAYSIZE(wani_nt_handles)) status = STATUS_INVALID_HANDLE;
        else if (!offset || !length) status = STATUS_INVALID_PARAMETER;
        else status = (NTSTATUS)wani_file_lock(wani_nt_handles[slot].id, offset->QuadPart, length->QuadPart, mode);
    }
    if (io) {
        io->Information = 0;
        io->Status = status;
    }
    return status;
}

NTSTATUS WINAPI NtLockFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, LARGE_INTEGER* offset, LARGE_INTEGER* length, ULONG* key,
    BOOLEAN immediately, BOOLEAN exclusive)
{
    /* Wine passes OVERLAPPED as context even without an event or completion port. */
    (void)context;
    const uint32_t mode = immediately && !event && !apc ? (exclusive ? WANI_LOCK_EXCLUSIVE : WANI_LOCK_SHARED) : 0;
    return file_lock(handle, io, offset, length, key, mode);
}

NTSTATUS WINAPI NtUnlockFile(HANDLE handle, IO_STATUS_BLOCK* io, LARGE_INTEGER* offset, LARGE_INTEGER* length, ULONG* key)
{
    return file_lock(handle, io, offset, length, key, WANI_UNLOCK);
}
