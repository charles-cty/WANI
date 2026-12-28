/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

static NTSTATUS mutant_name(const OBJECT_ATTRIBUTES* attributes, UNICODE_STRING* name)
{
    *name = (UNICODE_STRING){0};
    if (!attributes) return STATUS_SUCCESS;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT | OBJ_OPENIF))) return STATUS_NOT_SUPPORTED;
    if (!attributes->ObjectName) return STATUS_SUCCESS;
    *name = *attributes->ObjectName;
    if ((name->Length & 1) || (name->Length && !name->Buffer)) return STATUS_INVALID_PARAMETER;
    if (name->Length > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    return STATUS_SUCCESS;
}

static NTSTATUS open_mutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    BOOLEAN initial_owner, BOOL create)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING name;
    NTSTATUS status = mutant_name(attributes, &name);
    if (!status && attributes) status = wani_named_root(attributes, create);
    if (status) return status;
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | MUTANT_ALL_ACCESS;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | STANDARD_RIGHTS_READ | MUTANT_QUERY_STATE;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | STANDARD_RIGHTS_WRITE;
    if (access & GENERIC_EXECUTE) access = (access & ~GENERIC_EXECUTE) | STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
    if (access & ~MUTANT_ALL_ACCESS) return STATUS_ACCESS_DENIED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_free_handle_slot();
    if (slot == ARRAYSIZE(wani_nt_handles) || wani_nt_next_local_handle == WANI_SECTION_HANDLE_BASE) return STATUS_TOO_MANY_OPENED_FILES;
    GuestObject* object = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(wani_object_request) + name.Length);
    if (!object || !data) {
        RtlFreeHeap(GetProcessHeap(), 0, object);
        RtlFreeHeap(GetProcessHeap(), 0, data);
        return STATUS_NO_MEMORY;
    }
    const ULONG flags = attributes ? attributes->Attributes : 0;
    const wani_object_request request = {create ? WANI_MUTANT_CREATE : WANI_MUTANT_OPEN, 0, GetCurrentThreadId(),
        !!(flags & OBJ_CASE_INSENSITIVE) | (create && (flags & OBJ_OPENIF) ? 2u : 0u) |
        (create && initial_owner ? 4u : 0u), name.Length};
    memcpy(data, &request, sizeof(request));
    if (name.Length) memcpy(data + sizeof(request), name.Buffer, name.Length);
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(data, sizeof(request) + name.Length, &state);
    RtlFreeHeap(GetProcessHeap(), 0, data);
    if (status) { RtlFreeHeap(GetProcessHeap(), 0, object); return status; }
    for (unsigned i = 0; i < ARRAYSIZE(wani_nt_handles); ++i) {
        if (wani_nt_handles[i].object && wani_nt_handles[i].object->type == WANI_OBJECT_MUTANT && wani_nt_handles[i].object->id == state.object) {
            const wani_object_request close = {WANI_OBJECT_CLOSE, state.object, GetCurrentThreadId(), 0, 0};
            wani_object_state ignored;
            if (wani_object_service(&close, sizeof(close), &ignored)) __builtin_trap();
            RtlFreeHeap(GetProcessHeap(), 0, object);
            object = wani_nt_handles[i].object;
            break;
        }
    }
    object->id = state.object;
    object->type = WANI_OBJECT_MUTANT;
    const OBJECT_HANDLE_FLAG_INFORMATION handle_flags = {!!(flags & OBJ_INHERIT), FALSE};
    if (wani_nt_open_local_handle(slot, local_object, handle_flags, access, result)) __builtin_trap();
    wani_nt_handles[slot].object = object;
    ++object->references;
    ++object->handle_count;
    return state.flags && create ? STATUS_OBJECT_NAME_EXISTS : STATUS_SUCCESS;
}

NTSTATUS WINAPI NtCreateMutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes, BOOLEAN owner)
{
    return open_mutant(result, access, attributes, owner, TRUE);
}
NTSTATUS WINAPI NtOpenMutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    return open_mutant(result, access, attributes, FALSE, FALSE);
}

NTSTATUS WINAPI NtReleaseMutant(HANDLE handle, LONG* previous)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_MUTANT, 0, &id);
    if (status) return status;
    const wani_object_request request = {WANI_MUTANT_RELEASE, id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status && previous) *previous = (LONG)state.count;
    return status;
}

NTSTATUS WINAPI NtQueryMutant(HANDLE handle, MUTANT_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG* required)
{
    if (kind != MutantBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (required) *required = sizeof(MUTANT_BASIC_INFORMATION);
    if (bytes < sizeof(MUTANT_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_MUTANT, MUTANT_QUERY_STATE, &id);
    if (status) return status;
    const wani_object_request request = {WANI_MUTANT_QUERY, id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) {
        const MUTANT_BASIC_INFORMATION info = {(LONG)state.count, state.flags != 0, state.abandoned != 0};
        memcpy(output, &info, sizeof(info));
    }
    return status;
}

/* Resolve all guest handles under the handle lock. Only typed IDs cross the
 * boundary. Shared file descriptions publish readiness on pending-count edges. */
static NTSTATUS resolve_wait(HANDLE handle, wani_wait_target* target, GuestObject** object)
{
    static uint32_t next_io = 1;
    unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) {
        if (handle == NtCurrentProcess() || handle == NtCurrentThread() || wani_nt_find_stream(handle))
            return STATUS_NOT_SUPPORTED;
        return STATUS_INVALID_HANDLE;
    }
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (!((entry->file ? entry->file->access : entry->access) & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
    WaniAsync* io = wani_nt_async_state(entry);
    if (io) {
        if (!io->wait_id) {
            if (!next_io) return STATUS_QUOTA_EXCEEDED;
            NTSTATUS status = (NTSTATUS)wani_wait_io(next_io, io->pending ? WANI_IO_BUSY : WANI_IO_READY);
            if (status) return status;
            io->wait_id = next_io++;
        }
        *target = (wani_wait_target){WANI_TARGET_IO, io->wait_id};
        return STATUS_SUCCESS;
    }
    if (entry->file || (entry->object && entry->object->type == WANI_OBJECT_DEVICE)) {
        *target = (wani_wait_target){WANI_TARGET_READY, entry->id};
        return STATUS_SUCCESS;
    }
    if (!entry->object) return STATUS_OBJECT_TYPE_MISMATCH;
    *object = entry->object;
    target->id = entry->object->id;
    switch (entry->object->type) {
    case WANI_OBJECT_EVENT: case WANI_OBJECT_MUTANT: case WANI_OBJECT_TIMER: case WANI_OBJECT_SEMAPHORE:
        target->type = WANI_TARGET_OBJECT;
        break;
    case WANI_OBJECT_THREAD: target->type = WANI_TARGET_THREAD; break;
    case WANI_OBJECT_CHILD_PROCESS: case WANI_OBJECT_CHILD_THREAD: target->type = WANI_TARGET_CHILD; break;
    default: return STATUS_OBJECT_TYPE_MISMATCH;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS wait_objects(const wani_wait_target* signal, ULONG count, const HANDLE* handles,
    WAIT_TYPE type, BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    if (!count || count > WANI_WAIT_MAX || (type != WaitAll && type != WaitAny)) return STATUS_INVALID_PARAMETER;
    if (!handles) return STATUS_ACCESS_VIOLATION;
    wani_wait_target targets[WANI_WAIT_MAX];
    GuestObject* retained[WANI_WAIT_MAX];
    unsigned references = 0;
    const LONGLONG ticks = timeout ? timeout->QuadPart : 0;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        for (unsigned i = 0; i < count; ++i) {
            GuestObject* object = NULL;
            NTSTATUS status = resolve_wait(handles[i], &targets[i], &object);
            if (status) return status;
            if (object && (!timeout || ticks)) retained[references++] = object;
        }
        /* Preserve named grants through an outstanding wait, even when the
         * application closes its last handle on another thread. */
        for (unsigned i = 0; i < references; ++i) ++retained[i]->references;
    }
    const ULONG flags = (type == WaitAll ? WANI_WAIT_ALL : 0) | (alertable ? WANI_WAIT_ALERTABLE : 0) |
        (timeout ? 0 : WANI_WAIT_INFINITE);
    NTSTATUS status;
    {
        __attribute__((cleanup(wani_completion_resume))) BOOL paused = (!timeout || ticks) && wani_completion_pause();
        if (signal) status = (NTSTATUS)wani_objects_signal_wait(signal, targets, flags, ticks, GetCurrentThreadId());
        else if (count == 1 && !alertable && targets[0].type == WANI_TARGET_THREAD)
            /* This service also reclaims the thread's unused execution budget. */
            status = (NTSTATUS)wani_thread_wait(targets[0].id, timeout != NULL, ticks);
        else if (count == 1 && !alertable && targets[0].type == WANI_TARGET_READY) return STATUS_SUCCESS;
        else status = (NTSTATUS)wani_objects_wait(targets, count, flags, ticks, GetCurrentThreadId());
    }
    if (references) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        while (references) wani_nt_release_object(retained[--references]);
    }
    if (status == STATUS_USER_APC) wani_dispatch_apcs();
    return status;
}

NTSTATUS WINAPI NtWaitForMultipleObjects(ULONG count, const HANDLE* handles, WAIT_TYPE type,
    BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    return wait_objects(NULL, count, handles, type, alertable, timeout);
}

NTSTATUS WINAPI NtWaitForSingleObject(HANDLE handle, BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    /* Wine can pass the completion suppression bit to the wait. */
    if ((uintptr_t)handle >= WANI_LOCAL_HANDLE_BASE && (uintptr_t)handle < WANI_SECTION_HANDLE_BASE)
        handle = (HANDLE)((uintptr_t)handle & ~(uintptr_t)1);
    return wait_objects(NULL, 1, &handle, WaitAny, alertable, timeout);
}

NTSTATUS WINAPI NtSignalAndWaitForSingleObject(HANDLE signal, HANDLE wait, BOOLEAN alertable,
    const LARGE_INTEGER* timeout)
{
    wani_wait_target source = {WANI_TARGET_OBJECT, 0};
    NTSTATUS status = wani_object_id(signal, WANI_OBJECT_EVENT, EVENT_MODIFY_STATE, &source.id);
    if (status == STATUS_OBJECT_TYPE_MISMATCH)
        status = wani_object_id(signal, WANI_OBJECT_SEMAPHORE, SEMAPHORE_MODIFY_STATE, &source.id);
    if (status == STATUS_OBJECT_TYPE_MISMATCH)
        status = wani_object_id(signal, WANI_OBJECT_MUTANT, 0, &source.id);
    if (status) return status;
    return wait_objects(&source, 1, &wait, WaitAny, alertable, timeout);
}
