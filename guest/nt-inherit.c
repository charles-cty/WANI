/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

RTL_CRITICAL_SECTION* wani_inheritance_lock(void) { return wani_nt_lock_handles(); }

static NTSTATUS pack_handle(const GuestHandle* handle, BOOL standard, unsigned char* output, ULONG* bytes)
{
    if (handle->object && (handle->object->type == WANI_OBJECT_DEVICE || handle->object->type == WANI_OBJECT_MUTANT ||
        handle->object->type == WANI_OBJECT_SEMAPHORE || handle->object->type == WANI_OBJECT_EVENT ||
        handle->object->type == WANI_OBJECT_PIPE)) {
        if (*bytes > WANI_MAX_TRANSFER_BYTES - sizeof(wani_inherited_record)) return STATUS_NAME_TOO_LONG;
        if (output) {
            const wani_inherited_record record = {.id = handle->id, .object = handle->object->id,
                .mode = handle->object->type == WANI_OBJECT_PIPE || handle->object->type == WANI_OBJECT_DEVICE ? handle->object->subtype : 0,
                .access = handle->access, .flags = OBJ_INHERIT | (handle->flags.ProtectFromClose ? OBJ_PROTECT_CLOSE : 0),
                .type = handle->object->type == WANI_OBJECT_DEVICE ? WANI_INHERITED_DEVICE :
                    handle->object->type == WANI_OBJECT_SEMAPHORE ? WANI_INHERITED_SEMAPHORE :
                    handle->object->type == WANI_OBJECT_EVENT ? WANI_INHERITED_EVENT :
                    handle->object->type == WANI_OBJECT_PIPE ? WANI_INHERITED_PIPE : WANI_INHERITED_MUTANT};
            memcpy(output + *bytes, &record, sizeof(record));
        }
        *bytes += sizeof(wani_inherited_record);
        return STATUS_SUCCESS;
    }
    if (!handle->file && !handle->stream) return STATUS_NOT_SUPPORTED;
    const GuestOpenFile* file = handle->file;
    const ULONG name_bytes = file ? file->name_bytes : 0;
    const ULONG record_bytes = sizeof(wani_inherited_record) + ((name_bytes + 3) & ~3u);
    if (record_bytes > WANI_MAX_TRANSFER_BYTES || *bytes > WANI_MAX_TRANSFER_BYTES - record_bytes)
        return STATUS_NAME_TOO_LONG;
    if (output) {
        const wani_inherited_record record = {
            .id = handle->id, .object = file ? file->identity : handle->id,
            .access = file ? file->access : handle->access, .mode = file ? file->mode : 0,
            .flags = (handle->flags.Inherit ? OBJ_INHERIT : 0) | (handle->flags.ProtectFromClose ? OBJ_PROTECT_CLOSE : 0) |
                (standard ? WANI_INHERITED_STANDARD : 0),
            .type = file ? (file->directory ? WANI_INHERITED_DIRECTORY : WANI_INHERITED_FILE) :
                WANI_INHERITED_STREAM + handle->stream->slot,
            .name_bytes = name_bytes, .drive = file ? file->drive : 0, .priority = file ? file->io_priority : 0};
        memcpy(output + *bytes, &record, sizeof(record));
        if (name_bytes) memcpy(output + *bytes + sizeof(record), file->name, name_bytes);
    }
    *bytes += record_bytes;
    return STATUS_SUCCESS;
}

NTSTATUS wani_inheritance_pack(BOOL all, const HANDLE* selected, SIZE_T count,
    const RTL_USER_PROCESS_PARAMETERS* parameters, unsigned char** data, ULONG* bytes)
{
    GuestHandle standards[3] = {0};
    const HANDLE names[] = {WANI_STDIN_HANDLE, WANI_STDOUT_HANDLE, WANI_STDERR_HANDLE};
    for (unsigned i = 0; i < ARRAYSIZE(standards); ++i) {
        GuestStream* stream = wani_nt_find_stream(names[i]);
        if (stream) standards[i] = (GuestHandle){.id = wani_nt_stream_id(names[i]), .flags = stream->flags,
            .access = i ? FILE_GENERIC_WRITE : FILE_GENERIC_READ, .stream = stream};
    }
    const GuestHandle* entries[4096];
    SIZE_T used = 0;
    if (all) {
        for (unsigned i = 0; i < ARRAYSIZE(standards); ++i)
            if (standards[i].id && standards[i].flags.Inherit) entries[used++] = &standards[i];
        for (unsigned i = 0; i < ARRAYSIZE(wani_nt_handles); ++i) {
            if (!wani_nt_handles[i].id || !wani_nt_handles[i].flags.Inherit) continue;
            if (used == ARRAYSIZE(entries)) return STATUS_TOO_MANY_OPENED_FILES;
            entries[used++] = &wani_nt_handles[i];
        }
    } else for (SIZE_T i = 0; i < count; ++i) {
        const GuestHandle* entry = NULL;
        for (unsigned j = 0; j < ARRAYSIZE(names); ++j) if (selected[i] == names[j]) entry = &standards[j];
        if (!entry) {
            const unsigned slot = wani_nt_find_handle(selected[i]);
            if (slot < ARRAYSIZE(wani_nt_handles)) entry = &wani_nt_handles[slot];
        }
        if (!entry || !entry->id) return STATUS_INVALID_HANDLE;
        if (!entry->flags.Inherit) return STATUS_INVALID_PARAMETER;
        for (SIZE_T j = 0; j < used; ++j) if (entries[j]->id == entry->id) return STATUS_INVALID_PARAMETER;
        if (used == ARRAYSIZE(entries)) return STATUS_TOO_MANY_OPENED_FILES;
        entries[used++] = entry;
    }
    ULONG length = sizeof(wani_inherited_handles);
    for (SIZE_T i = 0; i < used; ++i) {
        const NTSTATUS status = pack_handle(entries[i], FALSE, NULL, &length);
        if (status) return status;
    }
    if ((uintptr_t)parameters->hStdInput > UINT32_MAX || (uintptr_t)parameters->hStdOutput > UINT32_MAX ||
        (uintptr_t)parameters->hStdError > UINT32_MAX) return STATUS_INVALID_HANDLE;
    unsigned char* output = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, length);
    if (!output) return STATUS_NO_MEMORY;
    const wani_inherited_handles header = {length,
        parameters->dwFlags & STARTF_USESTDHANDLES ? WANI_INHERITED_STANDARD_HANDLES : 0,
        HandleToULong(parameters->hStdInput), HandleToULong(parameters->hStdOutput), HandleToULong(parameters->hStdError), used};
    memcpy(output, &header, sizeof(header));
    ULONG cursor = sizeof(header);
    for (SIZE_T i = 0; i < used; ++i) {
        BOOL standard = FALSE;
        for (unsigned j = 0; j < ARRAYSIZE(standards); ++j) if (entries[i] == &standards[j]) standard = TRUE;
        if (pack_handle(entries[i], standard, output, &cursor)) __builtin_trap();
    }
    *data = output;
    *bytes = length;
    return STATUS_SUCCESS;
}

void wani_nt_initialize_inherited_handles(void)
{
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_HANDLES, NULL, 0, &block)) __builtin_trap();
    if (!block.bytes) return;
    if (block.bytes < sizeof(wani_inherited_handles) || block.bytes > WANI_MAX_TRANSFER_BYTES) __builtin_trap();
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, block.bytes);
    if (!data || wani_startup_read(WANI_STARTUP_HANDLES, (char*)data, block.bytes, &block)) __builtin_trap();
    wani_inherited_handles header;
    memcpy(&header, data, sizeof(header));
    if (header.size != block.bytes || header.count > ARRAYSIZE(wani_nt_handles)) __builtin_trap();
    ULONG cursor = sizeof(header);
    for (unsigned i = 0; i < header.count; ++i) {
        if (block.bytes - cursor < sizeof(wani_inherited_record)) __builtin_trap();
        wani_inherited_record record;
        memcpy(&record, data + cursor, sizeof(record));
        cursor += sizeof(record);
        const ULONG name_bytes = (record.name_bytes + 3) & ~3u;
        if (name_bytes > block.bytes - cursor) __builtin_trap();
        GuestHandle* handle = &wani_nt_handles[i];
        *handle = (GuestHandle){.id = record.id, .flags = {
            !!(record.flags & OBJ_INHERIT), !!(record.flags & OBJ_PROTECT_CLOSE)}};
        if (record.type == WANI_INHERITED_DEVICE || record.type == WANI_INHERITED_SEMAPHORE || record.type == WANI_INHERITED_MUTANT || record.type == WANI_INHERITED_EVENT || record.type == WANI_INHERITED_PIPE) {
            const WaniObjectType type = record.type == WANI_INHERITED_DEVICE ? WANI_OBJECT_DEVICE :
                record.type == WANI_INHERITED_SEMAPHORE ? WANI_OBJECT_SEMAPHORE :
                record.type == WANI_INHERITED_EVENT ? WANI_OBJECT_EVENT :
                record.type == WANI_INHERITED_PIPE ? WANI_OBJECT_PIPE : WANI_OBJECT_MUTANT;
            GuestObject* object = NULL;
            for (unsigned j = 0; j < i; ++j)
                if (wani_nt_handles[j].object && wani_nt_handles[j].object->type == type &&
                    wani_nt_handles[j].object->id == record.object) object = wani_nt_handles[j].object;
            if (!object) {
                object = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
                if (!object) __builtin_trap();
                object->id = record.object;
                if (type == WANI_OBJECT_EVENT || type == WANI_OBJECT_SEMAPHORE || type == WANI_OBJECT_MUTANT) {
                    const wani_object_request request = {WANI_OBJECT_IMPORT, record.object, GetCurrentThreadId(), 0, 0};
                    wani_object_state state;
                    if (wani_object_service(&request, sizeof(request), &state)) __builtin_trap();
                }
                if (type == WANI_OBJECT_PIPE || type == WANI_OBJECT_DEVICE) object->subtype = record.mode;
                object->type = type;
            }
            ++object->references;
            ++object->handle_count;
            handle->object = object;
            handle->access = record.access;
            handle->local_kind = local_object;
            if (wani_nt_next_local_handle <= record.id) wani_nt_next_local_handle = (record.id | 3u) + 1;
        } else if (record.type >= WANI_INHERITED_STREAM) {
            GuestStream* stream = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*stream));
            if (!stream) __builtin_trap();
            *stream = (GuestStream){.flags = handle->flags, .slot = record.type - WANI_INHERITED_STREAM};
            handle->access = record.access;
            handle->stream = stream;
            if (record.flags & WANI_INHERITED_STANDARD) {
                GuestStream* standard = wani_nt_standard_by_slot(stream->slot);
                standard->flags = handle->flags;
            }
        } else {
            GuestOpenFile* file = NULL;
            for (unsigned j = 0; j < i; ++j)
                if (wani_nt_handles[j].file && wani_nt_handles[j].file->identity == record.object) file = wani_nt_handles[j].file;
            if (file) ++file->references;
            else {
                file = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*file) + record.name_bytes);
                if (!file) __builtin_trap();
                *file = (GuestOpenFile){.identity = record.object, .access = record.access, .mode = record.mode,
                    .directory = record.type == WANI_INHERITED_DIRECTORY, .drive = record.drive,
                    .io_priority = record.priority, .references = 1, .name_bytes = record.name_bytes,
                    .name = file->initial_name};
                memcpy(file->name, data + cursor, record.name_bytes);
            }
            handle->file = file;
        }
        cursor += name_bytes;
    }
    if (cursor != block.bytes) __builtin_trap();
    if (header.flags & WANI_INHERITED_STANDARD_HANDLES) {
        wani_nt_process_parameters.hStdInput = ULongToHandle(header.input);
        wani_nt_process_parameters.hStdOutput = ULongToHandle(header.output);
        wani_nt_process_parameters.hStdError = ULongToHandle(header.error);
    }
    RtlFreeHeap(GetProcessHeap(), 0, data);
}
