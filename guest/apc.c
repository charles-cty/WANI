/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

/* Reserve I/O callbacks at submission. Queue them in completion order. */
typedef struct WaniApc {
    struct WaniApc* next;
    DWORD target;
    PNTAPCFUNC routine;
    PIO_APC_ROUTINE io;
    ULONG_PTR args[3];
    uint64_t address;
    unsigned argc;
} WaniApc;
static WaniMutex lock;
static WaniApc* ready;
static WaniApc* reserved;
static unsigned count;
static LONG epoch;

LONG wani_wait_epoch(void) { return __atomic_load_n(&epoch, __ATOMIC_ACQUIRE); }

void wani_notify_waiters(void)
{
    __atomic_add_fetch(&epoch, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&epoch);
}

NTSTATUS wani_wait_change(LONG previous, const LARGE_INTEGER* interval)
{
    NTSTATUS status = RtlWaitOnAddress(&epoch, &previous, sizeof(previous), interval);
    return status == STATUS_TIMEOUT ? STATUS_SUCCESS : status;
}

static WaniApc* allocate(DWORD id)
{
    if (count == 256) return NULL;
    WaniApc* item = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*item));
    if (item) {
        ++count;
        item->target = id;
    }
    return item;
}

static void enqueue(WaniApc* item)
{
    WaniApc** tail = &ready;
    BOOL first = TRUE;
    while (*tail) {
        if ((*tail)->target == item->target) first = FALSE;
        tail = &(*tail)->next;
    }
    *tail = item;
    item->next = NULL;
    if (first && wani_wait_alert(item->target, TRUE)) __builtin_trap();
    wani_notify_waiters();
}

WaniApc* wani_io_apc(PIO_APC_ROUTINE callback, void* context, IO_STATUS_BLOCK* io)
{
    wani_mutex_lock(&lock);
    WaniApc* item = allocate(GetCurrentThreadId());
    if (item) {
        item->io = callback;
        item->args[0] = (uintptr_t)context;
        item->args[1] = (uintptr_t)io;
        item->next = reserved;
        reserved = item;
    }
    wani_mutex_unlock(&lock);
    return item;
}

static void complete(WaniApc* item, BOOL deliver)
{
    wani_mutex_lock(&lock);
    WaniApc** link = &reserved;
    while (*link != item) link = &(*link)->next;
    *link = item->next;
    if (deliver && item->target) enqueue(item);
    else {
        --count;
        RtlFreeHeap(GetProcessHeap(), 0, item);
    }
    wani_mutex_unlock(&lock);
}

void wani_apc_ready(WaniApc* item) { complete(item, TRUE); }
void wani_apc_discard(WaniApc* item) { complete(item, FALSE); }

static NTSTATUS queue(HANDLE thread, PNTAPCFUNC fn, ULONG_PTR a, ULONG_PTR b, ULONG_PTR c,
    uint64_t address, unsigned argc)
{
    if (!fn && !address) return STATUS_INVALID_PARAMETER;
    uint32_t id = GetCurrentThreadId();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* handles =
        thread == NtCurrentThread() ? NULL : wani_inheritance_lock();
    if (handles) {
        NTSTATUS status = wani_apc_target(thread, &id);
        if (status) return status;
    }
    wani_mutex_lock(&lock);
    WaniApc* item = allocate(id);
    if (item) {
        item->address = address;
        item->argc = argc;
        item->routine = fn;
        item->args[0] = a;
        item->args[1] = b;
        item->args[2] = c;
        enqueue(item);
    }
    wani_mutex_unlock(&lock);
    return item ? STATUS_SUCCESS : STATUS_QUOTA_EXCEEDED;
}

NTSTATUS WINAPI NtQueueApcThread(HANDLE thread, PNTAPCFUNC fn, ULONG_PTR a, ULONG_PTR b, ULONG_PTR c)
{
    return queue(thread, fn, a, b, c, 0, 0);
}

NTSTATUS wani_queue_pe_apc(HANDLE thread, uint64_t address, const uint64_t* args, unsigned argc)
{
    return queue(thread, NULL, args[0], argc == 3 ? args[1] : 0, argc == 3 ? args[2] : 0, address, argc);
}

static void CALLBACK invoke_user(ULONG_PTR fn, ULONG_PTR arg, ULONG_PTR unused)
{
    (void)unused;
    ((PAPCFUNC)fn)(arg);
}

DWORD WINAPI QueueUserAPC(PAPCFUNC fn, HANDLE thread, ULONG_PTR arg)
{
    return set_ntstatus(fn ? NtQueueApcThread(thread, invoke_user, (uintptr_t)fn, arg, 0) : STATUS_INVALID_PARAMETER);
}

static BOOL drain(BOOL deliver)
{
    DWORD id = GetCurrentThreadId();
    BOOL dispatched = FALSE;
    for (;;) {
        wani_mutex_lock(&lock);
        WaniApc** link = &ready;
        while (*link && (*link)->target != id) link = &(*link)->next;
        WaniApc* item = *link;
        if (!item) {
            if (!deliver) {
                for (item = reserved; item; item = item->next)
                    if (item->target == id) item->target = 0;
            }
            wani_mutex_unlock(&lock);
            return dispatched;
        }
        *link = item->next;
        /* A callback can enter another alertable wait. Publish the empty
         * queue before returning control to guest code. */
        WaniApc* next = *link;
        while (next && next->target != id) next = next->next;
        if (!next && wani_wait_alert(id, FALSE)) __builtin_trap();
        --count;
        WaniApc call = *item;
        RtlFreeHeap(GetProcessHeap(), 0, item);
        wani_mutex_unlock(&lock);
        if (!deliver) continue;
        dispatched = TRUE;
        if (call.address) {
            const uint64_t args[] = {call.args[0], call.args[1], call.args[2]};
            wani_call_pe_apc(call.address, args, call.argc, FALSE);
        } else if (call.io) call.io((void*)call.args[0], (IO_STATUS_BLOCK*)call.args[1], 0);
        else call.routine(call.args[0], call.args[1], call.args[2]);
    }
}

void wani_apc_detach(void) { drain(FALSE); }
BOOL wani_dispatch_apcs(void) { return drain(TRUE); }
NTSTATUS WINAPI NtTestAlert(void) { drain(TRUE); return STATUS_SUCCESS; }

LARGE_INTEGER wani_deadline(const LARGE_INTEGER* timeout)
{
    LARGE_INTEGER deadline = {.QuadPart = INT64_MAX};
    if (!timeout || timeout->QuadPart == INT64_MIN) return deadline;
    if (timeout->QuadPart >= 0) return *timeout;
    NtQuerySystemTime(&deadline);
    deadline.QuadPart = deadline.QuadPart > INT64_MAX + timeout->QuadPart ?
        INT64_MAX : deadline.QuadPart - timeout->QuadPart;
    return deadline;
}

NTSTATUS wani_wait_slice(LARGE_INTEGER deadline)
{
    LARGE_INTEGER now;
    NtQuerySystemTime(&now);
    if (now.QuadPart >= deadline.QuadPart) return STATUS_TIMEOUT;
    __attribute__((cleanup(wani_completion_resume))) BOOL paused = wani_completion_pause();
    return (NTSTATUS)wani_clock_wait(WANI_CLOCK_WAIT_RELATIVE, min(deadline.QuadPart - now.QuadPart, 10000));
}
