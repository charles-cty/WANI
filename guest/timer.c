/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "threadpoolapiset.h"
#include "pe.h"

/* Each timer serializes its callbacks. The worker owns the last reference. */
struct _TP_TIMER {
    TP_TIMER* next;
    PTP_TIMER_CALLBACK callback;
    void* context;
    uint64_t deadline, period, address;
    wani_pe_control_executor executor;
    LONG generation;
    BOOL armed, running, closing;
    DWORD worker;
};

static WaniMutex timer_lock;
static TP_TIMER* timers;
static BOOL stopping;
static LONG workers;

static void notify(TP_TIMER* timer)
{
    __atomic_add_fetch(&timer->generation, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&timer->generation);
}

static void wait_change(TP_TIMER* timer, const LARGE_INTEGER* timeout)
{
    LONG epoch = __atomic_load_n(&timer->generation, __ATOMIC_ACQUIRE);
    wani_mutex_unlock(&timer_lock);
    NTSTATUS status = RtlWaitOnAddress(&timer->generation, &epoch, sizeof(epoch), timeout);
    if (status && status != STATUS_TIMEOUT) __builtin_trap();
    wani_mutex_lock(&timer_lock);
}

static void invoke_timer(TP_TIMER* timer)
{
    if (timer->callback) {
        timer->callback((PTP_CALLBACK_INSTANCE)timer, timer->context, timer);
        return;
    }
    const wani_pe_control_executor* executor = &timer->executor;
    void* thread = NULL;
    uint32_t status = executor->thread_enter(executor->context, &thread);
    if (!status) {
        const uint64_t arguments[] = {(uintptr_t)timer, (uintptr_t)timer->context, (uintptr_t)timer};
        const uint8_t width = executor->address_bits / 8;
        const uint8_t widths[] = {width, width, width};
        uint64_t result;
        status = executor->invoke(thread, timer->address, arguments, widths, 3, &result);
        executor->thread_leave(thread);
    }
    if (status) ExitProcess(status);
}

static DWORD WINAPI run_timer(void* context)
{
    TP_TIMER* timer = context;
    wani_mutex_lock(&timer_lock);
    while (!timer->closing && !stopping) {
        if (!timer->armed) {
            wait_change(timer, NULL);
            continue;
        }
        const uint64_t now = GetTickCount64() * 10000;
        if (timer->deadline > now) {
            const LARGE_INTEGER delay = {.QuadPart = -(LONGLONG)(timer->deadline - now)};
            wait_change(timer, &delay);
            continue;
        }
        timer->running = TRUE;
        timer->armed = timer->period != 0;
        timer->deadline = now + timer->period;
        wani_mutex_unlock(&timer_lock);
        invoke_timer(timer);
        wani_mutex_lock(&timer_lock);
        timer->running = FALSE;
        notify(timer);
    }
    TP_TIMER** link = &timers;
    while (*link != timer) link = &(*link)->next;
    *link = timer->next;
    wani_mutex_unlock(&timer_lock);
    RtlFreeHeap(GetProcessHeap(), 0, timer);
    __atomic_sub_fetch(&workers, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&workers);
    return 0;
}

PTP_TIMER wani_create_timer(PTP_TIMER_CALLBACK callback, void* context, uint64_t address,
    const wani_pe_control_executor* executor)
{
    if (!callback && (!address || !executor || !executor->invoke)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    wani_mutex_lock(&timer_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &timer_lock;
    if (stopping || __atomic_load_n(&workers, __ATOMIC_ACQUIRE) >= 8) {
        SetLastError(ERROR_NOT_ENOUGH_QUOTA);
        return NULL;
    }
    TP_TIMER* timer = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*timer));
    if (!timer) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    timer->callback = callback;
    timer->context = context;
    timer->address = address;
    if (executor) timer->executor = *executor;
    HANDLE worker = CreateThread(NULL, 0, run_timer, timer, 0, &timer->worker);
    if (!worker) { RtlFreeHeap(GetProcessHeap(), 0, timer); return NULL; }
    __atomic_add_fetch(&workers, 1, __ATOMIC_RELEASE);
    timer->next = timers;
    timers = timer;
    NtClose(worker);
    return timer;
}

PTP_TIMER WINAPI CreateThreadpoolTimer(PTP_TIMER_CALLBACK callback, void* context, TP_CALLBACK_ENVIRON* env)
{
    if (env) { SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
    return wani_create_timer(callback, context, 0, NULL);
}

void WINAPI SetThreadpoolTimer(PTP_TIMER timer, FILETIME* due, DWORD period, DWORD window)
{
    (void)window;
    wani_mutex_lock(&timer_lock);
    timer->armed = due != NULL;
    if (due) {
        LARGE_INTEGER ticks, now;
        memcpy(&ticks, due, sizeof(ticks));
        NtQuerySystemTime(&now);
        uint64_t delay = ticks.QuadPart < 0 ? 0 - (uint64_t)ticks.QuadPart :
            ticks.QuadPart > now.QuadPart ? ticks.QuadPart - now.QuadPart : 0;
        timer->deadline = GetTickCount64() * 10000 + min(delay, (uint64_t)INT64_MAX);
        timer->period = (uint64_t)period * 10000;
    }
    notify(timer);
    wani_mutex_unlock(&timer_lock);
}

BOOL WINAPI IsThreadpoolTimerSet(PTP_TIMER timer)
{
    wani_mutex_lock(&timer_lock);
    BOOL armed = timer->armed;
    wani_mutex_unlock(&timer_lock);
    return armed;
}

void WINAPI WaitForThreadpoolTimerCallbacks(PTP_TIMER timer, BOOL cancel)
{
    /* There is no queue between selection and dispatch. */
    (void)cancel;
    wani_mutex_lock(&timer_lock);
    while (timer->running && timer->worker != GetCurrentThreadId()) wait_change(timer, NULL);
    wani_mutex_unlock(&timer_lock);
}

void WINAPI CloseThreadpoolTimer(PTP_TIMER timer)
{
    wani_mutex_lock(&timer_lock);
    timer->closing = TRUE;
    notify(timer);
    wani_mutex_unlock(&timer_lock);
}

void wani_shutdown_timers(void)
{
    wani_mutex_lock(&timer_lock);
    stopping = TRUE;
    LONG self = 0;
    for (TP_TIMER* timer = timers; timer; timer = timer->next) {
        if (timer->worker == GetCurrentThreadId()) self = 1;
        notify(timer);
    }
    wani_mutex_unlock(&timer_lock);
    LONG count;
    while ((count = __atomic_load_n(&workers, __ATOMIC_ACQUIRE)) > self)
        RtlWaitOnAddress(&workers, &count, sizeof(count), NULL);
}
