/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "consoleapi.h"
#include "wincon.h"

typedef struct ConsoleHandler {
    PHANDLER_ROUTINE function;
    struct ConsoleHandler* next;
} ConsoleHandler;

static RTL_CRITICAL_SECTION console_lock = {.LockCount = -1};
static ConsoleHandler* console_handlers;
static BOOL ignore_ctrl_c, console_closing;
static LONG console_ready;
static uint32_t control_thread;

static RTL_CRITICAL_SECTION* lock_console(void)
{
    RtlEnterCriticalSection(&console_lock);
    return &console_lock;
}

/* Snapshot the list so handlers can register or remove handlers during dispatch.
 * Removal affects subsequent snapshots; the current invocation retains its value. */
static BOOL dispatch_console(DWORD event)
{
    PHANDLER_ROUTINE* snapshot;
    SIZE_T count = 0;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_console();
        if (console_closing || (event == CTRL_C_EVENT && ignore_ctrl_c)) return TRUE;
        for (ConsoleHandler* h = console_handlers; h; h = h->next) ++count;
        snapshot = count ? RtlAllocateHeap(GetProcessHeap(), 0, count * sizeof(*snapshot)) : NULL;
        if (count && !snapshot) ExitProcess(ERROR_NOT_ENOUGH_MEMORY);
        SIZE_T i = 0;
        for (ConsoleHandler* h = console_handlers; h; h = h->next) snapshot[i++] = h->function;
    }
    BOOL handled = FALSE;
    for (SIZE_T i = 0; i < count && !handled; ++i) handled = snapshot[i](event);
    RtlFreeHeap(GetProcessHeap(), 0, snapshot);
    return handled;
}

static DWORD WINAPI console_event_thread(void* context)
{
#ifdef WANI_NATIVE_PE
    DWORD (WINAPI* routine)(void*) = (void*)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CtrlRoutine");
    if (!routine) ExitProcess(ERROR_PROC_NOT_FOUND);
    return routine(context);
#else
    if (!dispatch_console((DWORD)(uintptr_t)context)) ExitProcess((DWORD)STATUS_CONTROL_C_EXIT);
    return 0;
#endif
}

static DWORD WINAPI console_dispatcher(void* context)
{
    (void)context;
    uint32_t event;
    while (!wani_event_wait(&event)) {
        while (!__atomic_load_n(&console_ready, __ATOMIC_ACQUIRE)) {
            const LONG expected = 0;
            RtlWaitOnAddress(&console_ready, &expected, sizeof(expected), NULL);
        }
        /* A handler can duplicate its thread handle and retain it after return. */
        HANDLE thread = CreateThread(NULL, 0, console_event_thread, (void*)(uintptr_t)event, 0, NULL);
        if (!thread) ExitProcess(GetLastError());
        NTSTATUS status = NtWaitForSingleObject(thread, FALSE, NULL);
        NtClose(thread);
        if (status) ExitProcess(RtlNtStatusToDosError(status));
    }
    return 0;
}

#ifdef WANI_NATIVE_PE
NTSTATUS WINAPI wani_native_console_start(void)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_console();
    if (console_closing) return STATUS_SHUTDOWN_IN_PROGRESS;
    if (control_thread) return STATUS_SUCCESS;
    return (NTSTATUS)wani_event_start((wani_thread_entry)(uintptr_t)console_dispatcher, &control_thread);
}
#endif

BOOL WINAPI SetConsoleCtrlHandler(PHANDLER_ROUTINE function, BOOL add)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_console();
    if (console_closing) { SetLastError(ERROR_SHUTDOWN_IN_PROGRESS); return FALSE; }
    if (!control_thread) {
        const NTSTATUS status = (NTSTATUS)wani_event_start((wani_thread_entry)(uintptr_t)console_dispatcher, &control_thread);
        if (!set_ntstatus(status)) return FALSE;
    }
    if (!function) { ignore_ctrl_c = !!add; return TRUE; }
    if (add) {
        ConsoleHandler* handler = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*handler));
        if (!handler) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        *handler = (ConsoleHandler){function, console_handlers};
        console_handlers = handler;
        return TRUE;
    }
    ConsoleHandler** link = &console_handlers;
    while (*link && (*link)->function != function) link = &(*link)->next;
    if (!*link) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    ConsoleHandler* removed = *link;
    *link = removed->next;
    RtlFreeHeap(GetProcessHeap(), 0, removed);
    return TRUE;
}

void wani_console_ready(void)
{
    __atomic_store_n(&console_ready, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&console_ready);
}

extern void wani_shutdown_pool(void);
extern void wani_shutdown_timers(void);
extern void wani_async_shutdown(void);

void wani_console_shutdown(void)
{
    wani_shutdown_timers();
    wani_async_shutdown();
    wani_shutdown_pool();
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_console();
        if (console_closing) return;
        console_closing = TRUE;
    }
    wani_console_ready();
    if (wani_event_stop()) __builtin_trap();
    if (control_thread && control_thread != GetCurrentThreadId()) {
        uint32_t code;
        if (wani_thread_join(control_thread, &code)) __builtin_trap();
    }
}

BOOL is_console_handle(HANDLE handle)
{
    const DWORD saved = GetLastError();
    DWORD mode;
    const BOOL result = GetConsoleMode(handle, &mode);
    SetLastError(saved);
    return result;
}

/* A Wasm process has no WOW64 PEB, including wasm32 on a 64-bit host. */
BOOL is_wow64 = FALSE;
