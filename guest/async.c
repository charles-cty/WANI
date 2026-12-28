/* SPDX-License-Identifier: Apache-2.0 */
#include "async.h"
#include "pe.h"

typedef struct Request {
    struct Request* next;
    WaniAsync* owner;
    WaniReference event;
    WaniOperation operation;
    DeviceControl control;
    ULONG_PTR sent;
    BOOL pipe, append, post, started;
    uint32_t id, ticket;
    DWORD issuer;
    IO_STATUS_BLOCK* io;
    void* context;
    void* buffer;
    ULONG length;
    ULONG_PTR done;
    uint64_t offset;
    struct WaniApc* apc;
} Request;

static Request* requests;
static DWORD worker;
static BOOL stopping;

static NTSTATUS signal_event(WaniReference event, ULONG operation)
{
    if (!event.object) return STATUS_SUCCESS;
    const wani_object_request request = {operation, event.id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    return (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
}

/* The broker owns a chunk until collection. A cancellation can lose
 * the race with the final native completion. */
static NTSTATUS collect(Request* item, BOOL cancel)
{
    const BOOL writing = item->operation == AsyncWrite;
    const ULONG chunk = min(item->length - item->done, WANI_MAX_TRANSFER_BYTES);
    uint32_t bytes = 0;
    NTSTATUS status = (NTSTATUS)wani_async_io(cancel ? WANI_ASYNC_CANCEL : WANI_ASYNC_COLLECT,
        item->ticket, 0, writing ? NULL : (BYTE*)item->buffer + item->done, writing ? 0 : chunk, &bytes);
    if (status == STATUS_PENDING) return status;
    item->ticket = 0;
    if (status == STATUS_END_OF_FILE && item->done) return STATUS_SUCCESS;
    item->done += bytes;
    if (!status && bytes == chunk && item->done < item->length)
        return cancel ? STATUS_CANCELLED : STATUS_PENDING;
    return status;
}

static void finish(Request** link, NTSTATUS status)
{
    Request* item = *link;
    if (item->ticket) status = collect(item, TRUE);
    *link = item->next;
    WaniAsync* owner = item->owner;
    --owner->pending;
    if (item->pipe && item->started && status && (item->operation == AsyncWrite ||
        (item->operation == AsyncTransact && item->sent < item->control.input_bytes)))
        wani_pipe_abort(item->id, worker);
    if (item->operation != AsyncControl && item->length && (!status || item->done || status == STATUS_END_OF_FILE))
        wani_count_io(item->operation == AsyncWrite || item->operation == AsyncNullWrite, item->done);
    item->io->Information = item->done;
    __atomic_store_n(&item->io->Status, status, __ATOMIC_RELEASE);
    if (signal_event(item->event, WANI_EVENT_SET)) __builtin_trap();
    if (item->post) {
        const wani_completion packet = {owner->key, (uintptr_t)item->context, item->done, status, 0};
        if (wani_io_post(owner->port.id, WANI_POST_COMMIT, &packet)) __builtin_trap();
    }
    if (item->apc) wani_apc_ready(item->apc);
    if (!owner->pending && owner->wait_id && wani_wait_io(owner->wait_id, WANI_IO_READY)) __builtin_trap();
    wani_notify_waiters();
    wani_dereference(item->event);
    RtlFreeHeap(GetProcessHeap(), 0, item);
}

static NTSTATUS step(Request* item)
{
    if (item->operation == AsyncControl)
        return wani_device_control(&item->control, item->id, item->buffer, item->length, &item->done);
    if (item->operation == AsyncNullRead) return item->length ? STATUS_END_OF_FILE : STATUS_SUCCESS;
    if (item->operation == AsyncNullWrite) {
        item->done = item->length;
        return STATUS_SUCCESS;
    }
    if (item->operation == AsyncTransact) {
        if (item->sent < item->control.input_bytes) {
            item->started = TRUE;
            NTSTATUS status = wani_pipe_step(item->id, TRUE, item->control.input, item->control.input_bytes,
                &item->sent, worker);
            if (status) return status;
            if (item->sent != item->control.input_bytes) return STATUS_PIPE_BUSY;
        }
        return wani_pipe_step(item->id, FALSE, item->buffer, item->length, &item->done, worker);
    }
    if (item->operation == AsyncListen) {
        NTSTATUS status = wani_pipe_listen(item->id);
        return status == STATUS_PIPE_CONNECTED ? STATUS_SUCCESS : status;
    }
    const BOOL writing = item->operation == AsyncWrite;
    if (item->pipe) {
        item->started = TRUE;
        return wani_pipe_step(item->id, writing, item->buffer, item->length, &item->done, worker);
    }
    if (item->ticket) return collect(item, FALSE);
    if (!item->length) return STATUS_SUCCESS;
    const ULONG chunk = min(item->length - item->done, WANI_MAX_TRANSFER_BYTES);
    const uint32_t op = !writing ? WANI_ASYNC_READ : item->append ? WANI_ASYNC_APPEND : WANI_ASYNC_WRITE;
    NTSTATUS status = (NTSTATUS)wani_async_io(op, item->id, item->append ? 0 : item->offset + item->done,
        writing ? (BYTE*)item->buffer + item->done : NULL, chunk, &item->ticket);
    if (status == STATUS_END_OF_FILE && item->done) return STATUS_SUCCESS;
    return status ? status : STATUS_PENDING;
}

static DWORD WINAPI dispatch(void* unused)
{
    (void)unused;
    for (;;) {
        RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
        if (stopping) {
            worker = 0;
            RtlLeaveCriticalSection(lock);
            return 0;
        }
        BOOL progress = FALSE, pipes = FALSE;
        for (Request** link = &requests; *link;) {
            Request* item = *link;
            /* Preserve message boundaries and FIFO order on each pipe direction. */
            if (item->pipe || item->append) {
                pipes |= item->pipe;
                Request* prior = requests;
                while (prior != item && (prior->owner != item->owner ||
                    (prior->operation != item->operation && item->operation != AsyncTransact &&
                     prior->operation != AsyncTransact)))
                    prior = prior->next;
                if (prior != item) { link = &item->next; continue; }
            }
            const ULONG_PTR before = item->done, sent = item->sent;
            const NTSTATUS status = step(item);
            if (status == STATUS_PENDING) {
                progress |= item->done != before || item->sent != sent;
                link = &item->next;
            } else {
                finish(link, status);
                progress = TRUE;
            }
        }
        RtlLeaveCriticalSection(lock);
        if (!progress) wani_async_notify(pipes ? WANI_ASYNC_WAIT_PIPE : WANI_ASYNC_WAIT);
        else SwitchToThread();
    }
}

static void wake_worker(void)
{
    wani_async_notify(WANI_ASYNC_WAKE);
}

NTSTATUS wani_submit(WaniAsync* owner, uint32_t id, BOOL pipe, WaniOperation operation, HANDLE event,
    PIO_APC_ROUTINE callback, void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    uint64_t offset, BOOL append, const DeviceControl* control)
{
    if (wani_pe_address_bits && wani_pe_address_bits != sizeof(void*) * 8) return STATUS_NOT_SUPPORTED;
    if (stopping) return STATUS_CANCELLED;
    if (length && !buffer) return STATUS_ACCESS_VIOLATION;
    if (owner->port.object && callback) return STATUS_INVALID_PARAMETER;
    Request** tail = &requests;
    unsigned count = 0;
    while (*tail) {
        if ((*tail)->io == io) return STATUS_INVALID_PARAMETER;
        ++count;
        tail = &(*tail)->next;
    }
    if (count >= WANI_ASYNC_LIMIT) return STATUS_QUOTA_EXCEEDED;
    if (!worker) {
        HANDLE thread = CreateThread(NULL, 0, dispatch, NULL, 0, &worker);
        if (!thread) return STATUS_INSUFFICIENT_RESOURCES;
        NtClose(thread);
    }
    Request* item = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*item));
    if (!item) return STATUS_NO_MEMORY;
    item->owner = owner;
    if (control) item->control = *control;
    item->id = id;
    item->issuer = GetCurrentThreadId();
    item->pipe = pipe;
    item->operation = operation;
    item->context = context;
    item->io = io;
    item->buffer = buffer;
    item->length = length;
    item->offset = offset;
    item->append = append;
    item->post = owner->port.object && context && !((uintptr_t)event & 1);
    NTSTATUS status = STATUS_SUCCESS;
    event = (HANDLE)((uintptr_t)event & ~(uintptr_t)1);
    if (event && wani_pe_address_bits == 32) event = (HANDLE)(uintptr_t)wani_pe_decode_handle(32, (uintptr_t)event);
    if (event) status = wani_reference(event, WANI_OBJECT_EVENT, EVENT_MODIFY_STATE, &item->event);
    if (!status && callback) {
        item->apc = wani_io_apc(callback, context, io);
        if (!item->apc) status = STATUS_QUOTA_EXCEEDED;
    }
    if (!status && item->post) status = wani_io_post(owner->port.id, WANI_POST_RESERVE, NULL);
    if (!status) {
        if (operation == AsyncListen) {
            status = wani_pipe_listen(id);
            if (status == STATUS_PENDING) status = STATUS_SUCCESS;
        }
        if (!status) status = signal_event(item->event, WANI_EVENT_RESET);
        if (status && item->post) wani_io_post(owner->port.id, WANI_POST_RELEASE, NULL);
    }
    if (status) {
        if (item->apc) wani_apc_discard(item->apc);
        wani_dereference(item->event);
        RtlFreeHeap(GetProcessHeap(), 0, item);
        return status;
    }
    io->Information = 0;
    io->Status = STATUS_PENDING;
    if (!owner->pending && owner->wait_id && wani_wait_io(owner->wait_id, WANI_IO_BUSY)) __builtin_trap();
    ++owner->pending;
    *tail = item;
    wake_worker();
    return STATUS_PENDING;
}

BOOL wani_cancel(WaniAsync* owner, IO_STATUS_BLOCK* io, DWORD issuer)
{
    BOOL found = FALSE;
    for (Request** link = &requests; *link;) {
        Request* item = *link;
        if (item->owner == owner && (!io || item->io == io) && (!issuer || item->issuer == issuer)) {
            finish(link, STATUS_CANCELLED);
            found = TRUE;
        } else link = &item->next;
    }
    return found;
}

void wani_redirect(WaniAsync* owner, uint32_t from, uint32_t to)
{
    for (Request* item = requests; item; item = item->next)
        if (item->owner == owner && item->id == from) item->id = to;
}

void wani_async_close(WaniAsync* owner)
{
    if (owner->pending) wani_cancel(owner, NULL, 0);
    if (owner->wait_id && wani_wait_io(owner->wait_id, WANI_IO_DESTROY)) __builtin_trap();
    wani_dereference(owner->port);
}

void wani_async_shutdown(void)
{
    RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    stopping = TRUE;
    while (requests) finish(&requests, STATUS_CANCELLED);
    if (worker) wake_worker();
    RtlLeaveCriticalSection(lock);
}
