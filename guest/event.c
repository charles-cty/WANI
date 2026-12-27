/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

typedef struct SyncCreate {
    const OBJECT_ATTRIBUTES* attributes;
    ULONG operation, flags;
    BOOL existed;
    wani_semaphore_counts counts;
} SyncCreate;

static NTSTATUS create_sync(const void* context, uint32_t* id)
{
    SyncCreate* event = (SyncCreate*)context;
    const UNICODE_STRING* name = event->attributes ? event->attributes->ObjectName : NULL;
    const ULONG prefix = event->operation == WANI_SEMAPHORE_CREATE ? sizeof(event->counts) : 0;
    const ULONG bytes = prefix + (name ? name->Length : 0);
    if (bytes > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(wani_object_request) + bytes);
    if (!data) return STATUS_NO_MEMORY;
    const wani_object_request request = {event->operation, 0, GetCurrentThreadId(), event->flags, bytes};
    memcpy(data, &request, sizeof(request));
    if (prefix) memcpy(data + sizeof(request), &event->counts, prefix);
    if (bytes > prefix) memcpy(data + sizeof(request) + prefix, name->Buffer, bytes - prefix);
    wani_object_state state;
    const NTSTATUS status = (NTSTATUS)wani_object_service(data, sizeof(request) + bytes, &state);
    RtlFreeHeap(GetProcessHeap(), 0, data);
    if (!status) { *id = state.object; event->existed = state.flags != 0; }
    return status;
}

static NTSTATUS open_sync(BOOL semaphore, LONG count, LONG maximum, HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    EVENT_TYPE type, BOOLEAN initial, BOOL create)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (type != NotificationEvent && type != SynchronizationEvent) return STATUS_INVALID_PARAMETER;
    if (attributes) {
        if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
        NTSTATUS status = wani_named_root(attributes, create);
        if (status) return status;
        if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
            (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT | OBJ_OPENIF))) return STATUS_NOT_SUPPORTED;
        const UNICODE_STRING* name = attributes->ObjectName;
        if (name && ((name->Length & 1) || (name->Length && !name->Buffer))) return STATUS_INVALID_PARAMETER;
        if (name && name->Length > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    }
    if (semaphore && create && (count < 0 || maximum <= 0 || count > maximum)) return STATUS_INVALID_PARAMETER;
    /* Both types use bit 0 for query and bit 1 for modification. */
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | EVENT_ALL_ACCESS;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | STANDARD_RIGHTS_READ | EVENT_QUERY_STATE;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | STANDARD_RIGHTS_WRITE | EVENT_MODIFY_STATE;
    if (access & GENERIC_EXECUTE) access = (access & ~GENERIC_EXECUTE) | STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
    if (access & ~EVENT_ALL_ACCESS) return STATUS_ACCESS_DENIED;
    const ULONG flags = attributes ? attributes->Attributes : 0;
    SyncCreate event = {attributes, create ? WANI_EVENT_CREATE : WANI_EVENT_OPEN,
        !!(flags & OBJ_CASE_INSENSITIVE) | (create && (flags & OBJ_OPENIF) ? 2u : 0u) |
        (create && initial ? 4u : 0u) | (create && type == NotificationEvent ? 8u : 0u)};
    if (semaphore) {
        event.operation = create ? WANI_SEMAPHORE_CREATE : WANI_SEMAPHORE_OPEN;
        event.counts = (wani_semaphore_counts){count, maximum};
        event.flags &= 3;
    }
    const NTSTATUS status = wani_create_object(semaphore ? WANI_OBJECT_SEMAPHORE : WANI_OBJECT_EVENT, type, access, flags, create_sync, &event, NULL, result);
    return !status && create && event.existed ? STATUS_OBJECT_NAME_EXISTS : status;
}

NTSTATUS WINAPI NtCreateEvent(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    EVENT_TYPE type, BOOLEAN initial)
{
    return open_sync(FALSE, 0, 0, result, access, attributes, type, initial, TRUE);
}

NTSTATUS WINAPI NtOpenEvent(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    return open_sync(FALSE, 0, 0, result, access, attributes, NotificationEvent, FALSE, FALSE);
}

static NTSTATUS event_operation(HANDLE handle, ULONG operation, ACCESS_MASK access, wani_object_state* state)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_EVENT, access, &id);
    if (status) return status;
    const wani_object_request request = {operation, id, GetCurrentThreadId(), 0, 0};
    return (NTSTATUS)wani_object_service(&request, sizeof(request), state);
}

NTSTATUS WINAPI NtSetEvent(HANDLE handle, LONG* previous)
{
    wani_object_state state;
    const NTSTATUS status = event_operation(handle, WANI_EVENT_SET, EVENT_MODIFY_STATE, &state);
    if (!status) wani_notify_waiters();
    if (!status && previous) *previous = state.count;
    return status;
}

NTSTATUS WINAPI NtResetEvent(HANDLE handle, LONG* previous)
{
    wani_object_state state;
    const NTSTATUS status = event_operation(handle, WANI_EVENT_RESET, EVENT_MODIFY_STATE, &state);
    if (!status && previous) *previous = state.count;
    return status;
}

NTSTATUS WINAPI NtClearEvent(HANDLE handle) { return NtResetEvent(handle, NULL); }

NTSTATUS WINAPI NtQueryEvent(HANDLE handle, EVENT_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG* required)
{
    if (kind != EventBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (required) *required = sizeof(EVENT_BASIC_INFORMATION);
    if (bytes < sizeof(EVENT_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    wani_object_state state;
    const NTSTATUS status = event_operation(handle, WANI_EVENT_QUERY, EVENT_QUERY_STATE, &state);
    if (!status) {
        const EVENT_BASIC_INFORMATION info = {state.flags ? NotificationEvent : SynchronizationEvent, state.count};
        memcpy(output, &info, sizeof(info));
    }
    return status;
}

NTSTATUS WINAPI NtWaitForMultipleObjects(ULONG count, const HANDLE* handles, WAIT_TYPE type,
    BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    if (!count || count > MAXIMUM_WAIT_OBJECTS || (type != WaitAll && type != WaitAny)) return STATUS_INVALID_PARAMETER;
    if (!handles) return STATUS_ACCESS_VIOLATION;
    struct { wani_object_request header; uint32_t ids[MAXIMUM_WAIT_OBJECTS]; } request = {
        .header = {WANI_OBJECT_WAIT, 0, GetCurrentThreadId(), type == WaitAll, 0}};
    ULONG indices[MAXIMUM_WAIT_OBJECTS], local[MAXIMUM_WAIT_OBJECTS], shared = 0, others = 0;
    for (unsigned i = 0; i < count; ++i) {
        for (unsigned j = 0; j < i; ++j) if (handles[i] == handles[j]) return STATUS_INVALID_PARAMETER;
        NTSTATUS status = wani_wait_target(handles[i], &request.ids[shared]);
        if (status) return status;
        if (request.ids[shared]) indices[shared++] = i;
        else local[others++] = i;
    }
    const LARGE_INTEGER deadline = wani_deadline(timeout), poll = {0};
    for (;;) {
        LONG epoch = wani_wait_epoch();
        if (alertable && wani_dispatch_apcs()) return STATUS_USER_APC;
        /* Poll non-consuming targets first. For WaitAny, only an earlier
         * broker object can take precedence over a ready local target. */
        ULONG selected = count, limit = shared;
        NTSTATUS status = STATUS_SUCCESS;
        {
            /* Keep local file readiness stable through the broker acquisition. */
            __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock =
                others ? wani_inheritance_lock() : NULL;
            for (ULONG i = 0; i < others; ++i) {
                status = NtWaitForSingleObject(handles[local[i]], FALSE, &poll);
                if (status && status != STATUS_TIMEOUT) return status;
                if (type == WaitAll && status) break;
                if (type == WaitAny && !status) {
                    selected = local[i];
                    while (limit && indices[limit - 1] > selected) --limit;
                    break;
                }
            }
            if (type == WaitAny || !status) {
                if (limit) {
                    wani_object_state state;
                    request.header.name_bytes = limit * sizeof(uint32_t);
                    status = (NTSTATUS)wani_object_service(&request, sizeof(request.header) + request.header.name_bytes, &state);
                    if (!status) return state.flags ? STATUS_ABANDONED_WAIT_0 + indices[state.count] :
                        type == WaitAll ? STATUS_SUCCESS : STATUS_WAIT_0 + indices[state.count];
                    if (status != STATUS_TIMEOUT) return status;
                } else if (type == WaitAll) return STATUS_SUCCESS;
                if (selected < count) return STATUS_WAIT_0 + selected;
            }
        }
        LARGE_INTEGER now, interval;
        NtQuerySystemTime(&now);
        if (now.QuadPart >= deadline.QuadPart) return STATUS_TIMEOUT;
        interval.QuadPart = -min(deadline.QuadPart - now.QuadPart, 10000);
        status = wani_wait_change(epoch, &interval);
        if (status) return status;
    }
}

NTSTATUS wani_event_wait_handle(HANDLE handle, const LARGE_INTEGER* timeout)
{
    return NtWaitForMultipleObjects(1, &handle, WaitAny, FALSE, timeout);
}

NTSTATUS WINAPI NtCreateSemaphore(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    LONG initial, LONG maximum)
{
    return open_sync(TRUE, initial, maximum, result, access, attributes, NotificationEvent, FALSE, TRUE);
}

NTSTATUS WINAPI NtOpenSemaphore(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    return open_sync(TRUE, 0, 0, result, access, attributes, NotificationEvent, FALSE, FALSE);
}

NTSTATUS WINAPI NtReleaseSemaphore(HANDLE handle, LONG count, ULONG* previous)
{
    if (count <= 0) return STATUS_INVALID_PARAMETER;
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_SEMAPHORE, SEMAPHORE_MODIFY_STATE, &id);
    if (status) return status;
    const wani_object_request request = {WANI_SEMAPHORE_RELEASE, id, GetCurrentThreadId(), count, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) wani_notify_waiters();
    if (!status && previous) *previous = state.count;
    return status;
}

NTSTATUS WINAPI NtQuerySemaphore(HANDLE handle, SEMAPHORE_INFORMATION_CLASS kind, void* output,
    ULONG bytes, ULONG* returned)
{
    if (kind != SemaphoreBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (returned) *returned = sizeof(SEMAPHORE_BASIC_INFORMATION);
    if (bytes != sizeof(SEMAPHORE_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_SEMAPHORE, SEMAPHORE_QUERY_STATE, &id);
    if (status) return status;
    const wani_object_request request = {WANI_SEMAPHORE_QUERY, id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) {
        SEMAPHORE_BASIC_INFORMATION info = {state.count, state.flags};
        memcpy(output, &info, sizeof(info));
    }
    return status;
}

HANDLE WINAPI CreateSemaphoreA(SECURITY_ATTRIBUTES* attributes, LONG initial, LONG maximum, const char* name)
{
    UNICODE_STRING wide = {0};
    if (name && !RtlCreateUnicodeStringFromAsciiz(&wide, name)) {
        SetLastError(ERROR_NO_UNICODE_TRANSLATION);
        return NULL;
    }
    HANDLE handle = CreateSemaphoreW(attributes, initial, maximum, wide.Buffer);
    RtlFreeUnicodeString(&wide);
    return handle;
}

NTSTATUS WINAPI NtAllocateLocallyUniqueId(LUID* luid)
{
    if (!luid) return STATUS_ACCESS_VIOLATION;
    const wani_object_request request = {WANI_ALLOCATE_LUID, 0, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    NTSTATUS status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) *luid = (LUID){state.object, (LONG)state.flags};
    return status;
}

BOOL WINAPI AllocateLocallyUniqueId(LUID* luid)
{
    return set_ntstatus(NtAllocateLocallyUniqueId(luid));
}

NTSTATUS WINAPI NtSignalAndWaitForSingleObject(HANDLE signal, HANDLE wait, BOOLEAN alertable,
    const LARGE_INTEGER* timeout)
{
    struct { wani_object_request header; uint32_t target; } call = {
        .header = {WANI_SIGNAL_WAIT, 0, GetCurrentThreadId(), 0, sizeof(uint32_t)}};
    NTSTATUS status = wani_wait_target(wait, &call.target);
    if (status) return status;
    status = wani_object_id(signal, WANI_OBJECT_EVENT, EVENT_MODIFY_STATE, &call.header.object);
    if (status == STATUS_OBJECT_TYPE_MISMATCH)
        status = wani_object_id(signal, WANI_OBJECT_SEMAPHORE, SEMAPHORE_MODIFY_STATE, &call.header.object);
    if (status == STATUS_OBJECT_TYPE_MISMATCH)
        status = wani_object_id(signal, WANI_OBJECT_MUTANT, 0, &call.header.object);
    if (status) return status;
    LARGE_INTEGER deadline = wani_deadline(timeout);
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&call, sizeof(call), &state);
    if (!status || status == STATUS_TIMEOUT) wani_notify_waiters();
    if (status == STATUS_TIMEOUT) return NtWaitForSingleObject(wait, alertable, timeout ? &deadline : NULL);
    return !status && state.flags ? STATUS_ABANDONED_WAIT_0 : status;
}
