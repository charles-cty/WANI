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
            const wani_object_request close = {WANI_MUTANT_CLOSE, state.object, GetCurrentThreadId(), 0, 0};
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
    if (!status) wani_notify_waiters();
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

void wani_abandon_thread_objects(uint32_t thread)
{
    const wani_object_request request = {WANI_MUTANT_ABANDON, 0, thread, 0, 0};
    wani_object_state state;
    if (wani_object_service(&request, sizeof(request), &state)) __builtin_trap();
}

static NTSTATUS wait_mutant(HANDLE handle, const LARGE_INTEGER* timeout)
{
    LARGE_INTEGER deadline;
    if (timeout && timeout->QuadPart < 0) {
        NtQuerySystemTime(&deadline);
        deadline.QuadPart = timeout->QuadPart == INT64_MIN || deadline.QuadPart > INT64_MAX + timeout->QuadPart ?
            INT64_MAX : deadline.QuadPart - timeout->QuadPart;
    } else if (timeout) deadline = *timeout;
    RtlEnterCriticalSection(&wani_nt_handles_lock);
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) { RtlLeaveCriticalSection(&wani_nt_handles_lock); return STATUS_INVALID_HANDLE; }
    GuestObject* object = wani_nt_handles[slot].object;
    if (!object || object->type != WANI_OBJECT_MUTANT || !(wani_nt_handles[slot].access & SYNCHRONIZE)) {
        RtlLeaveCriticalSection(&wani_nt_handles_lock);
        return STATUS_ACCESS_DENIED;
    }
    ++object->references;
    RtlLeaveCriticalSection(&wani_nt_handles_lock);
    NTSTATUS status;
    const wani_object_request request = {WANI_MUTANT_ACQUIRE, object->id, GetCurrentThreadId(), 0, 0};
    for (;;) {
        wani_object_state state;
        status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
        if (!status) { status = state.flags ? STATUS_ABANDONED : STATUS_SUCCESS; break; }
        if (status != STATUS_TIMEOUT) break;
        LARGE_INTEGER delay = {.QuadPart = -10000};
        if (timeout) {
            LARGE_INTEGER now;
            NtQuerySystemTime(&now);
            if (now.QuadPart >= deadline.QuadPart) break;
            if (deadline.QuadPart - now.QuadPart < -delay.QuadPart) delay.QuadPart = now.QuadPart - deadline.QuadPart;
        }
        status = NtDelayExecution(FALSE, &delay);
        if (status) break;
    }
    RtlEnterCriticalSection(&wani_nt_handles_lock);
    wani_nt_release_object(object);
    RtlLeaveCriticalSection(&wani_nt_handles_lock);
    return status;
}

NTSTATUS wani_wait_target(HANDLE handle, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (!((entry->file ? entry->file->access : entry->access) & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
    *id = 0;
    if (entry->file || wani_nt_async_state(entry) || (entry->object && entry->object->type == WANI_OBJECT_DEVICE)) return STATUS_SUCCESS;
    if (!entry->object) return STATUS_OBJECT_TYPE_MISMATCH;
    switch (entry->object->type) {
    case WANI_OBJECT_EVENT: case WANI_OBJECT_MUTANT: case WANI_OBJECT_TIMER: case WANI_OBJECT_SEMAPHORE:
        *id = entry->object->id;
        return STATUS_SUCCESS;
    case WANI_OBJECT_THREAD: case WANI_OBJECT_CHILD_THREAD: case WANI_OBJECT_CHILD_PROCESS:
        return STATUS_SUCCESS;
    default: return STATUS_OBJECT_TYPE_MISMATCH;
    }
}

NTSTATUS WINAPI NtWaitForSingleObject(HANDLE handle, BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    /* Wine can pass the completion suppression bit to the wait. */
    if ((uintptr_t)handle >= WANI_LOCAL_HANDLE_BASE && (uintptr_t)handle < WANI_SECTION_HANDLE_BASE)
        handle = (HANDLE)((uintptr_t)handle & ~(uintptr_t)1);
    if (alertable) return NtWaitForMultipleObjects(1, &handle, WaitAny, TRUE, timeout);
    if (wani_is_child(handle, FALSE) || wani_is_child(handle, TRUE)) {
        return wani_child_wait(handle, wani_is_child(handle, TRUE), timeout);
    }
    uint32_t thread;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        const unsigned slot = wani_nt_find_handle(handle);
        if (slot == ARRAYSIZE(wani_nt_handles)) {
            if (handle == NtCurrentProcess() || handle == NtCurrentThread() || wani_nt_find_stream(handle))
                return STATUS_NOT_SUPPORTED;
            return STATUS_INVALID_HANDLE;
        }
        const GuestHandle* entry = &wani_nt_handles[slot];
        if (entry->object && entry->object->type == WANI_OBJECT_THREAD) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            thread = entry->object->id;
        } else if (entry->object && entry->object->type == WANI_OBJECT_MUTANT) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            return wait_mutant(handle, timeout);
        } else if (entry->object && (entry->object->type == WANI_OBJECT_EVENT ||
                   entry->object->type == WANI_OBJECT_SEMAPHORE || entry->object->type == WANI_OBJECT_TIMER)) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            return wani_event_wait_handle(handle, timeout);
        } else {
            const GuestOpenFile* file = entry->file;
            WaniAsync* state = wani_nt_async_state(entry);
            if (!file && !state && !(entry->object && entry->object->type == WANI_OBJECT_DEVICE)) return STATUS_NOT_SUPPORTED;
            if (!((file ? file->access : entry->access) & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            if (state && state->pending) {
                LARGE_INTEGER deadline = wani_deadline(timeout);
                do {
                    LONG epoch = wani_wait_epoch();
                    RtlLeaveCriticalSection(lock);
                    lock = NULL;
                    LARGE_INTEGER now;
                    NtQuerySystemTime(&now);
                    if (now.QuadPart >= deadline.QuadPart) return STATUS_TIMEOUT;
                    NTSTATUS status = wani_wait_change(epoch, timeout ? &deadline : NULL);
                    if (status) return status;
                    lock = wani_nt_lock_handles();
                    if (slot != wani_nt_find_handle(handle)) return STATUS_INVALID_HANDLE;
                } while (state->pending);
            }
            return STATUS_SUCCESS;
        }
    }
    __attribute__((cleanup(wani_completion_resume))) BOOL paused =
        (!timeout || timeout->QuadPart) && wani_completion_pause();
    return (NTSTATUS)wani_thread_wait(thread, timeout != NULL, timeout ? timeout->QuadPart : 0);
}
