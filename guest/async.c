/* SPDX-License-Identifier: Apache-2.0 */
#include "async.h"
#include "pe.h"

typedef struct Request {
    struct Request* next;
    WaniAsync* owner;
    WaniReference event;
    WaniOperation operation;
    BOOL pipe, append, post, started;
    uint32_t id;
    DWORD issuer;
    IO_STATUS_BLOCK* io;
    void* context;
    void* buffer;
    ULONG length;
    ULONG_PTR done;
    uint64_t offset;
    struct WaniApc* apc;
} Request;

_Thread_local BOOL wani_pe32_io;
static Request* requests;
static DWORD worker;
static LONG sequence;
static BOOL stopping;

static NTSTATUS signal_event(WaniReference event, ULONG operation)
{
    if (!event.object) return STATUS_SUCCESS;
    const wani_object_request request = {operation, event.id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    return (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
}

static void finish(Request** link, NTSTATUS status)
{
    Request* item = *link;
    *link = item->next;
    WaniAsync* owner = item->owner;
    --owner->pending;
    if (item->pipe && item->operation == AsyncWrite && item->started && status)
        wani_pipe_abort(item->id, worker);
    if (item->length && (!status || item->done || status == STATUS_END_OF_FILE))
        wani_count_io(item->operation == AsyncWrite, item->done);
    item->io->Information = item->done;
    __atomic_store_n(&item->io->Status, status, __ATOMIC_RELEASE);
    if (signal_event(item->event, WANI_EVENT_SET)) __builtin_trap();
    if (item->post) {
        const wani_completion packet = {owner->key, (uintptr_t)item->context, item->done, status, 0};
        if (wani_io_post(owner->port.id, WANI_POST_COMMIT, &packet)) __builtin_trap();
    }
    if (item->apc) wani_apc_ready(item->apc);
    wani_dereference(item->event);
    RtlFreeHeap(GetProcessHeap(), 0, item);
}

static NTSTATUS step(Request* item)
{
    if (item->operation == AsyncListen) {
        NTSTATUS status = wani_pipe_listen(item->id);
        return status == STATUS_PIPE_CONNECTED ? STATUS_SUCCESS : status;
    }
    const BOOL writing = item->operation == AsyncWrite;
    if (item->pipe) {
        item->started = TRUE;
        return wani_pipe_step(item->id, writing, item->buffer, item->length, &item->done, worker);
    }
    const ULONG chunk = min(item->length - item->done, WANI_MAX_TRANSFER_BYTES);
    BYTE* data = (BYTE*)item->buffer + item->done;
    uint32_t bytes = 0;
    const uint64_t at = item->offset + item->done;
    NTSTATUS status = writing ? (NTSTATUS)wani_io_write(item->id, item->append ? WANI_IO_APPEND : WANI_IO_AT,
        item->append ? 0 : at, data, chunk, &bytes) :
        (NTSTATUS)wani_io_read(item->id, WANI_IO_AT, at, data, chunk, &bytes);
    if (status == STATUS_END_OF_FILE && item->done) return STATUS_SUCCESS;
    item->done += bytes;
    return !status && bytes == chunk && item->done < item->length ? STATUS_PENDING : status;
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
        BOOL progress = FALSE;
        for (Request** link = &requests; *link;) {
            Request* item = *link;
            /* Preserve message boundaries and FIFO order on each pipe direction. */
            if (item->pipe) {
                Request* prior = requests;
                while (prior != item && (prior->owner != item->owner || prior->operation != item->operation))
                    prior = prior->next;
                if (prior != item) { link = &item->next; continue; }
            }
            const ULONG_PTR before = item->done;
            const NTSTATUS status = step(item);
            if (status == STATUS_PENDING) {
                progress |= item->done != before;
                link = &item->next;
            } else {
                finish(link, status);
                progress = TRUE;
            }
        }
        const BOOL idle = !requests;
        LONG expected = __atomic_load_n(&sequence, __ATOMIC_ACQUIRE);
        RtlLeaveCriticalSection(lock);
        LARGE_INTEGER delay = {.QuadPart = -10000};
        if (idle || !progress) RtlWaitOnAddress(&sequence, &expected, sizeof(expected), idle ? NULL : &delay);
        else SwitchToThread();
    }
}

static void wake_worker(void)
{
    __atomic_add_fetch(&sequence, 1, __ATOMIC_RELEASE);
    RtlWakeAddressSingle(&sequence);
}

NTSTATUS wani_submit(WaniAsync* owner, uint32_t id, BOOL pipe, WaniOperation operation, HANDLE event,
    PIO_APC_ROUTINE callback, void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    uint64_t offset, BOOL append)
{
    if (wani_pe32_io && sizeof(void*) == 8) return STATUS_NOT_SUPPORTED;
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
    if (count >= 128) return STATUS_QUOTA_EXCEEDED;
    if (!worker) {
        HANDLE thread = CreateThread(NULL, 0, dispatch, NULL, 0, &worker);
        if (!thread) return STATUS_INSUFFICIENT_RESOURCES;
        NtClose(thread);
    }
    Request* item = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*item));
    if (!item) return STATUS_NO_MEMORY;
    item->owner = owner;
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
    if (event && wani_pe32_io) event = (HANDLE)(uintptr_t)wani_pe_decode_handle(32, (uintptr_t)event);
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
