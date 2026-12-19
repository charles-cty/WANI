/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "threadpoolapiset.h"
#include "pe.h"

/* Each registration serializes callbacks on one guest thread. */
typedef struct Registration {
    struct Registration* next;
    PTP_WORK_CALLBACK work;
    PTP_WAIT_CALLBACK wait;
    PTP_WIN32_IO_CALLBACK io;
    void* context;
    HANDLE target, port;
    LARGE_INTEGER deadline;
    DWORD worker;
    LONG epoch;
    unsigned pending;
    BOOL running, closing, suppress;
    unsigned argc;
    uint64_t address;
    wani_pe_control_executor executor;
} Registration;

static WaniMutex lock;
static Registration* registrations;
static LONG workers;
static BOOL stopping;

static void notify(Registration* reg)
{
    __atomic_add_fetch(&reg->epoch, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&reg->epoch);
}

static void pause_worker(Registration* reg, BOOL poll)
{
    LONG epoch = __atomic_load_n(&reg->epoch, __ATOMIC_ACQUIRE);
    LARGE_INTEGER delay = {.QuadPart = -10000};
    wani_mutex_unlock(&lock);
    RtlWaitOnAddress(&reg->epoch, &epoch, sizeof(epoch), poll ? &delay : NULL);
    wani_mutex_lock(&lock);
}

static void invoke(Registration* reg, DWORD status, OVERLAPPED* op, DWORD bytes)
{
    PTP_CALLBACK_INSTANCE instance = (PTP_CALLBACK_INSTANCE)reg;
    if (!reg->address) {
        if (reg->work) reg->work(instance, reg->context, (TP_WORK*)reg);
        else if (reg->wait) reg->wait(instance, reg->context, (TP_WAIT*)reg, status);
        else reg->io(instance, reg->context, op, status, bytes, (TP_IO*)reg);
        return;
    }
    const wani_pe_control_executor* executor = &reg->executor;
    void* thread = NULL;
    uint32_t error = executor->thread_enter(executor->context, &thread);
    if (!error) {
        const uint8_t w = executor->address_bits / 8;
        const uint64_t args[] = {(uintptr_t)instance, (uintptr_t)reg->context,
            reg->port ? (uintptr_t)op : (uintptr_t)reg, status, bytes, (uintptr_t)reg};
        const uint8_t widths[] = {w, w, w, 4, w, w};
        uint64_t result;
        error = executor->invoke(thread, reg->address, args, widths,
            reg->argc, &result);
        executor->thread_leave(thread);
    }
    if (error) ExitProcess(error);
}

static DWORD WINAPI run(void* context)
{
    Registration* reg = context;
    wani_mutex_lock(&lock);
    while (!stopping && (!reg->closing || reg->pending)) {
        OVERLAPPED* op = NULL;
        DWORD bytes = 0, status = 0;
        if (reg->target) {
            status = WaitForSingleObject(reg->target, 0);
            if (status == WAIT_TIMEOUT) {
                LARGE_INTEGER now;
                NtQuerySystemTime(&now);
                if (reg->deadline.QuadPart > now.QuadPart) { pause_worker(reg, TRUE); continue; }
            }
            reg->target = NULL;
        } else if (!reg->pending) {
            pause_worker(reg, FALSE);
            continue;
        } else {
            if (reg->port) {
                ULONG_PTR key;
                if (!GetQueuedCompletionStatus(reg->port, &bytes, &key, &op, 0)) {
                    if (!op) { pause_worker(reg, TRUE); continue; }
                    status = GetLastError();
                }
            }
            --reg->pending;
        }
        if (!reg->suppress) {
            reg->running = TRUE;
            wani_mutex_unlock(&lock);
            invoke(reg, status, op, bytes);
            wani_mutex_lock(&lock);
            reg->running = FALSE;
        }
        notify(reg);
    }
    Registration** link = &registrations;
    while (*link != reg) link = &(*link)->next;
    *link = reg->next;
    wani_mutex_unlock(&lock);
    if (reg->port) CloseHandle(reg->port);
    RtlFreeHeap(GetProcessHeap(), 0, reg);
    __atomic_sub_fetch(&workers, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&workers);
    return 0;
}

static Registration* create(Registration init, HANDLE file, TP_CALLBACK_ENVIRON* env)
{
    if (env) { SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
    if (!init.work && !init.wait && !init.io && !init.address) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    wani_mutex_lock(&lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* guard = &lock;
    if (stopping || __atomic_load_n(&workers, __ATOMIC_ACQUIRE) >= 8) {
        SetLastError(ERROR_NOT_ENOUGH_QUOTA);
        return NULL;
    }
    Registration* reg = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*reg));
    if (!reg) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    *reg = init;
    HANDLE worker = CreateThread(NULL, 0, run, reg, 0, &reg->worker);
    if (!worker) { RtlFreeHeap(GetProcessHeap(), 0, reg); return NULL; }
    CloseHandle(worker);
    __atomic_add_fetch(&workers, 1, __ATOMIC_RELEASE);
    reg->next = registrations;
    registrations = reg;
    if (file) {
        reg->port = CreateIoCompletionPort(file, NULL, 0, 0);
        if (!reg->port) { reg->closing = TRUE; return NULL; }
    }
    return reg;
}

void* wani_pe_pool(unsigned argc, HANDLE file, uint64_t address, void* context,
    const wani_pe_control_executor* executor)
{
    if (argc == 6 && (!file || file == INVALID_HANDLE_VALUE)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return NULL;
    }
    return create((Registration){.address = address, .context = context, .argc = argc,
        .executor = *executor}, file, NULL);
}

TP_WORK* WINAPI CreateThreadpoolWork(PTP_WORK_CALLBACK fn, void* context, TP_CALLBACK_ENVIRON* env)
{
    return (TP_WORK*)create((Registration){.work = fn, .context = context}, NULL, env);
}
TP_WAIT* WINAPI CreateThreadpoolWait(PTP_WAIT_CALLBACK fn, void* context, TP_CALLBACK_ENVIRON* env)
{
    return (TP_WAIT*)create((Registration){.wait = fn, .context = context}, NULL, env);
}
TP_IO* WINAPI CreateThreadpoolIo(HANDLE file, PTP_WIN32_IO_CALLBACK fn, void* context, TP_CALLBACK_ENVIRON* env)
{
    if (!file || file == INVALID_HANDLE_VALUE) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    return (TP_IO*)create((Registration){.io = fn, .context = context}, file, env);
}

void WINAPI SetThreadpoolWait(TP_WAIT* wait, HANDLE target, FILETIME* timeout)
{
    Registration* reg = (Registration*)wait;
    LARGE_INTEGER ticks;
    if (timeout) memcpy(&ticks, timeout, sizeof(ticks));
    wani_mutex_lock(&lock);
    reg->target = target;
    reg->deadline = wani_deadline(timeout ? &ticks : NULL);
    notify(reg);
    wani_mutex_unlock(&lock);
}

static void submit(Registration* reg)
{
    wani_mutex_lock(&lock);
    ++reg->pending;
    notify(reg);
    wani_mutex_unlock(&lock);
}
void WINAPI SubmitThreadpoolWork(TP_WORK* work) { submit((Registration*)work); }
void WINAPI StartThreadpoolIo(TP_IO* io) { submit((Registration*)io); }
void WINAPI CancelThreadpoolIo(TP_IO* io)
{
    Registration* reg = (Registration*)io;
    wani_mutex_lock(&lock);
    if (reg->pending) --reg->pending;
    notify(reg);
    wani_mutex_unlock(&lock);
}

static void drain(Registration* reg, BOOL cancel)
{
    wani_mutex_lock(&lock);
    if (cancel && !reg->port) reg->pending = 0;
    if (cancel && reg->port) reg->suppress = TRUE;
    while ((reg->running || reg->pending) && reg->worker != GetCurrentThreadId())
        pause_worker(reg, FALSE);
    reg->suppress = FALSE;
    wani_mutex_unlock(&lock);
}

static void close_registration(Registration* reg)
{
    wani_mutex_lock(&lock);
    reg->target = NULL;
    reg->closing = TRUE;
    notify(reg);
    wani_mutex_unlock(&lock);
}

void WINAPI WaitForThreadpoolWorkCallbacks(TP_WORK* work, BOOL cancel) { drain((Registration*)work, cancel); }
void WINAPI WaitForThreadpoolWaitCallbacks(TP_WAIT* wait, BOOL cancel) { drain((Registration*)wait, cancel); }
void WINAPI WaitForThreadpoolIoCallbacks(TP_IO* io, BOOL cancel) { drain((Registration*)io, cancel); }
void WINAPI CloseThreadpoolWork(TP_WORK* work) { close_registration((Registration*)work); }
void WINAPI CloseThreadpoolWait(TP_WAIT* wait) { close_registration((Registration*)wait); }
void WINAPI CloseThreadpoolIo(TP_IO* io) { close_registration((Registration*)io); }

void wani_shutdown_pool(void)
{
    wani_mutex_lock(&lock);
    stopping = TRUE;
    LONG self = 0;
    for (Registration* reg = registrations; reg; reg = reg->next) {
        if (reg->worker == GetCurrentThreadId()) self = 1;
        notify(reg);
    }
    wani_mutex_unlock(&lock);
    LONG count;
    while ((count = __atomic_load_n(&workers, __ATOMIC_ACQUIRE)) > self)
        RtlWaitOnAddress(&workers, &count, sizeof(count), NULL);
}
