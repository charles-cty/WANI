/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"

static NTSTATUS call_object(ULONG op, ULONG id, ULONG flags, const void* payload, ULONG size, void* output)
{
    struct { wani_object_request header; BYTE data[sizeof(wani_completion)]; } request = {
        .header = {op, id, GetCurrentThreadId(), flags, size}};
    if (size > sizeof(request.data)) return STATUS_INVALID_PARAMETER;
    if (size) memcpy(request.data, payload, size);
    return (NTSTATUS)wani_object_service(&request, sizeof(request.header) + size, output);
}

NTSTATUS wani_io_post(uint32_t id, ULONG action, const wani_completion* item)
{
    wani_object_state state;
    return call_object(WANI_PORT_POST, id, action, item, item ? sizeof(*item) : 0, &state);
}

static NTSTATUS allocate(const void* data, uint32_t* id)
{
    const ULONG* args = data;
    wani_object_state state;
    NTSTATUS status = call_object(args[0], 0, args[1], NULL, 0, &state);
    if (!status) *id = state.object;
    return status;
}

static NTSTATUS create(HANDLE* result, WaniObjectType type, ULONG operation, ULONG flags, ULONG subtype,
    ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (attr && (attr->Length != sizeof(*attr) || attr->ObjectName || attr->RootDirectory ||
        attr->Attributes & ~OBJ_OPENIF || attr->SecurityDescriptor || attr->SecurityQualityOfService))
        return STATUS_NOT_SUPPORTED;
    const ULONG args[] = {operation, flags};
    return wani_create_object(type, subtype, access, 0, allocate, args, NULL, result);
}

NTSTATUS WINAPI NtCreateIoCompletion(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attr, ULONG threads)
{
    if (!threads) threads = max(1u, NtCurrentTeb()->Peb->NumberOfProcessors);
    return create(result, WANI_OBJECT_PORT, WANI_PORT_CREATE, 0, threads, access, attr);
}

NTSTATUS WINAPI NtSetIoCompletion(HANDLE handle, ULONG_PTR key, ULONG_PTR context, NTSTATUS status, SIZE_T info)
{
    uint32_t port;
    NTSTATUS error = wani_object_id(handle, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &port);
    if (error) return error;
    const wani_completion item = {key, context, info, status, 0};
    wani_object_state state;
    error = call_object(WANI_PORT_POST, port, 0, &item, sizeof(item), &state);
    if (!error) wani_notify_waiters();
    return error;
}

NTSTATUS WINAPI NtQueryIoCompletion(HANDLE handle, IO_COMPLETION_INFORMATION_CLASS kind,
    void* data, ULONG size, ULONG* returned)
{
    if (kind != IoCompletionBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (returned) *returned = sizeof(ULONG);
    if (size != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!data) return STATUS_ACCESS_VIOLATION;
    uint32_t port;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_PORT, IO_COMPLETION_QUERY_STATE, &port);
    wani_object_state state;
    if (!status) status = call_object(WANI_PORT_QUERY, port, 0, NULL, 0, &state);
    if (!status) memcpy(data, &state.count, sizeof(state.count));
    return status;
}

/* Ports are process-local. A thread can consume from only one port at a time.
 * Monotonic broker IDs keep a closed port distinct from a later port. */
typedef struct Consumer {
    struct Consumer* next;
    uint32_t port;
    BOOL blocked;
} Consumer;

static WaniMutex consumer_lock;
static Consumer* consumers;
static _Thread_local Consumer consumer;

void wani_completion_detach(void)
{
    if (!consumer.port) return;
    wani_mutex_lock(&consumer_lock);
    Consumer** link = &consumers;
    while (*link != &consumer) link = &(*link)->next;
    *link = consumer.next;
    consumer.port = 0;
    wani_mutex_unlock(&consumer_lock);
}

/* Address waits also implement internal locks. Do not take a lock here. */
BOOL wani_completion_pause(void)
{
    return consumer.port && !__atomic_exchange_n(&consumer.blocked, TRUE, __ATOMIC_ACQ_REL);
}

void wani_completion_resume(BOOL* paused)
{
    if (*paused) __atomic_store_n(&consumer.blocked, FALSE, __ATOMIC_RELEASE);
}

static BOOL enter_port(uint32_t port, ULONG limit)
{
    if (consumer.port == port) return TRUE;
    wani_completion_detach();
    wani_mutex_lock(&consumer_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* guard = &consumer_lock;
    for (Consumer* item = consumers; item; item = item->next) {
        if (item->port != port || __atomic_load_n(&item->blocked, __ATOMIC_ACQUIRE)) continue;
        if (!--limit) return FALSE;
    }
    consumer.port = port;
    consumer.next = consumers;
    consumers = &consumer;
    return TRUE;
}

NTSTATUS WINAPI NtRemoveIoCompletionEx(HANDLE handle, FILE_IO_COMPLETION_INFORMATION* entries,
    ULONG capacity, ULONG* returned, LARGE_INTEGER* timeout, BOOLEAN alertable)
{
    if (!capacity) return STATUS_INVALID_PARAMETER;
    if (!entries || !returned) return STATUS_ACCESS_VIOLATION;
    uint32_t port, limit;
    NTSTATUS status = wani_object_info(handle, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &port, NULL, &limit);
    if (status) return status;
    const uint64_t started = GetTickCount64() * 10000;
    ULONG count = 0;
    *returned = 0;
    while (count < capacity) {
        LONG epoch = wani_wait_epoch();
        if (!count && alertable && wani_dispatch_apcs()) return STATUS_USER_APC;
        wani_completion item;
        const BOOL associated = consumer.port == port;
        status = enter_port(port, limit) ? call_object(WANI_PORT_REMOVE, port, 0, NULL, 0, &item) : STATUS_TIMEOUT;
        if (!status) {
            entries[count++] = (FILE_IO_COMPLETION_INFORMATION){.CompletionKey = item.key,
                .CompletionValue = item.context, .IoStatusBlock = {.Status = item.status, .Information = item.information}};
            continue;
        }
        if (!associated) wani_completion_detach();
        if (count || status != STATUS_TIMEOUT) break;
        LARGE_INTEGER delay = {.QuadPart = -10000};
        if (timeout) {
            LARGE_INTEGER now;
            NtQuerySystemTime(&now);
            uint64_t remaining;
            if (timeout->QuadPart >= 0) {
                if (now.QuadPart >= timeout->QuadPart) break;
                remaining = timeout->QuadPart - now.QuadPart;
            } else {
                const uint64_t elapsed = GetTickCount64() * 10000 - started;
                const uint64_t ticks = 0 - (uint64_t)timeout->QuadPart;
                if (elapsed >= ticks) break;
                remaining = ticks - elapsed;
            }
            if (remaining < 10000) delay.QuadPart = -(LONGLONG)remaining;
        }
        wani_completion_detach();
        if ((status = wani_wait_change(epoch, &delay))) break;
    }
    *returned = count;
    return count ? STATUS_SUCCESS : status;
}

NTSTATUS WINAPI NtRemoveIoCompletion(HANDLE handle, ULONG_PTR* key, ULONG_PTR* context,
    IO_STATUS_BLOCK* io, LARGE_INTEGER* timeout)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    FILE_IO_COMPLETION_INFORMATION item;
    ULONG count;
    NTSTATUS status = NtRemoveIoCompletionEx(handle, &item, 1, &count, timeout, FALSE);
    if (!status) {
        if (key) *key = item.CompletionKey;
        if (context) *context = item.CompletionValue;
        *io = item.IoStatusBlock;
    }
    return status;
}

NTSTATUS WINAPI NtCreateWaitCompletionPacket(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attr)
{
    return create(result, WANI_OBJECT_PACKET, WANI_PACKET_CREATE, 0, 0, access, attr);
}

NTSTATUS WINAPI NtAssociateWaitCompletionPacket(HANDLE packet, HANDLE completion, HANDLE target,
    void* key, void* context, NTSTATUS status, ULONG_PTR info, BOOLEAN* signaled)
{
    uint32_t id, port, object;
    NTSTATUS error = wani_object_id(packet, WANI_OBJECT_PACKET, 1, &id);
    if (!error) error = wani_object_id(completion, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &port);
    if (error) return error;
    error = wani_object_id(target, WANI_OBJECT_EVENT, SYNCHRONIZE, &object);
    if (error == STATUS_OBJECT_TYPE_MISMATCH) error = wani_object_id(target, WANI_OBJECT_TIMER, SYNCHRONIZE, &object);
    if (error == STATUS_OBJECT_TYPE_MISMATCH) error = wani_object_id(target, WANI_OBJECT_SEMAPHORE, SYNCHRONIZE, &object);
    if (error) return error;
    const wani_completion item = {(uintptr_t)key, (uintptr_t)context, info, status, object};
    wani_object_state state;
    error = call_object(WANI_PACKET_ASSOCIATE, id, port, &item, sizeof(item), &state);
    if (!error && signaled) *signaled = state.flags;
    return error;
}

NTSTATUS WINAPI NtCancelWaitCompletionPacket(HANDLE packet, BOOLEAN remove)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(packet, WANI_OBJECT_PACKET, 1, &id);
    wani_object_state state;
    return status ? status : call_object(WANI_PACKET_CANCEL, id, !!remove, NULL, 0, &state);
}

NTSTATUS WINAPI NtCreateTimer2(HANDLE* result, void* reserved1, void* reserved2, ULONG flags, ACCESS_MASK access)
{
    if (reserved1 || reserved2 || (flags & ~9u)) return STATUS_NOT_SUPPORTED;
    return create(result, WANI_OBJECT_TIMER, WANI_TIMER_CREATE, !(flags & 1), 0, access, NULL);
}

NTSTATUS WINAPI NtCreateTimer(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr, TIMER_TYPE type)
{
    if (type != NotificationTimer && type != SynchronizationTimer) return STATUS_INVALID_PARAMETER;
    return create(result, WANI_OBJECT_TIMER, WANI_TIMER_CREATE, type == NotificationTimer, 0, access, attr);
}

NTSTATUS WINAPI NtSetTimer2(HANDLE timer, const LARGE_INTEGER* due, const LARGE_INTEGER* period, const void* parameters)
{
    if (!due) return STATUS_ACCESS_VIOLATION;
    if (parameters && *(const ULONG*)parameters) return STATUS_NOT_SUPPORTED;
    uint32_t id;
    NTSTATUS status = wani_object_id(timer, WANI_OBJECT_TIMER, TIMER_MODIFY_STATE, &id);
    if (status) return status;
    const wani_timer_setting setting = {due->QuadPart, period ? period->QuadPart : 0};
    wani_object_state state;
    return call_object(WANI_TIMER_SET, id, 0, &setting, sizeof(setting), &state);
}

NTSTATUS WINAPI NtCancelTimer(HANDLE timer, BOOLEAN* previous)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(timer, WANI_OBJECT_TIMER, TIMER_MODIFY_STATE, &id);
    wani_object_state state;
    if (!status) status = call_object(WANI_TIMER_CANCEL, id, 0, NULL, 0, &state);
    if (!status && previous) *previous = state.flags;
    return status;
}

NTSTATUS WINAPI NtCancelTimer2(HANDLE timer, const void* parameters)
{
    return parameters ? STATUS_NOT_SUPPORTED : NtCancelTimer(timer, NULL);
}

NTSTATUS WINAPI NtSetTimer(HANDLE timer, const LARGE_INTEGER* due, PTIMER_APC_ROUTINE callback,
    void* context, BOOLEAN resume, ULONG milliseconds, BOOLEAN* previous)
{
    if (!due) return STATUS_ACCESS_VIOLATION;
    if (callback || context || resume) return STATUS_NOT_SUPPORTED;
    if (milliseconds > INT32_MAX) return STATUS_INVALID_PARAMETER;
    uint32_t id;
    NTSTATUS status = wani_object_id(timer, WANI_OBJECT_TIMER, TIMER_MODIFY_STATE, &id);
    if (status) return status;
    const wani_timer_setting setting = {due->QuadPart, (LONGLONG)milliseconds * 10000};
    wani_object_state state;
    status = call_object(WANI_TIMER_SET, id, 0, &setting, sizeof(setting), &state);
    if (!status && previous) *previous = state.flags;
    return status;
}
