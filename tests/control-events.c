/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#ifdef __wasm__
#include <wani-pe.h>
static LONG pe_enters, pe_leaves;
static wani_pe_context pe_context;
static BOOL pe_signals;
#endif

static volatile LONG received, failure, order;
static DWORD main_thread, tls_index, previous_control;
static DWORD expected_event = CTRL_C_EVENT;
static int expected_signal = SIGINT;
static BOOL mutate_handlers;
static BOOL exhaust_fuel;

static void emit(const char* text)
{
    DWORD written;
    const DWORD length = (DWORD)strlen(text);
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, length, &written, NULL) || written != length)
        ExitProcess(70);
}

static BOOL WINAPI first(DWORD event)
{
    if (event != expected_event) { InterlockedExchange(&failure, 8); return FALSE; }
    if (InterlockedCompareExchange(&order, 2, 1) != 1) InterlockedExchange(&failure, 1);
    if ((uintptr_t)TlsGetValue(tls_index) != 0x456u) InterlockedExchange(&failure, 2);
    emit("WANI-HANDLER-RAN\r\n");
    InterlockedIncrement(&received);
    return TRUE;
}

static BOOL check_control_thread(DWORD event)
{
    static HANDLE previous;
    if (event != expected_event) { InterlockedExchange(&failure, 8); return FALSE; }
    const DWORD thread = GetCurrentThreadId();
    if (thread == main_thread || thread == previous_control || TlsGetValue(tls_index))
        InterlockedExchange(&failure, 3);
    previous_control = thread;
    if (!previous) {
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                &previous, SYNCHRONIZE, FALSE, 0)) InterlockedExchange(&failure, 11);
    } else if (WaitForSingleObject(previous, 3000) != WAIT_OBJECT_0 || !CloseHandle(previous)) {
        InterlockedExchange(&failure, 12);
    }
    if (InterlockedCompareExchange(&order, 1, 0)) InterlockedExchange(&failure, 4);
    if (!TlsSetValue(tls_index, (void*)(uintptr_t)0x456u)) InterlockedExchange(&failure, 5);
    return FALSE;
}

static BOOL WINAPI replacement(DWORD event)
{
    return check_control_thread(event);
}

static BOOL WINAPI second(DWORD event)
{
    if (exhaust_fuel) for (;;) InterlockedIncrement(&order);
    check_control_thread(event);
    if (mutate_handlers && (!SetConsoleCtrlHandler(second, FALSE) ||
        !SetConsoleCtrlHandler(first, FALSE) || !SetConsoleCtrlHandler(first, TRUE) ||
        !SetConsoleCtrlHandler(replacement, TRUE))) InterlockedExchange(&failure, 9);
    return FALSE;
}

static DWORD WINAPI suspended_entry(void* context)
{
    (void)context;
    InterlockedExchange(&failure, 10);
    return 0;
}

#ifdef __wasm__
typedef struct PeThread { DWORD id; unsigned calls; } PeThread;
static uint32_t pe_enter(void* process, void** result)
{
    if (process != &pe_context) return 90;
    PeThread* thread = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*thread));
    if (!thread) return 91;
    thread->id = GetCurrentThreadId();
    *result = thread;
    InterlockedIncrement(&pe_enters);
    return 0;
}
static uint32_t pe_invoke(void* context, uint64_t address, const uint64_t* arguments,
    const uint8_t* widths, uint32_t count, uint64_t* result)
{
    PeThread* thread = context;
    if (thread->id != GetCurrentThreadId() || count != 1 || widths[0] != 4) return 92;
    ++thread->calls;
    if (address == UINT64_C(0x12345678)) *result = second((DWORD)arguments[0]);
    else if (address == UINT64_C(0x23456789)) *result = first((DWORD)arguments[0]);
    else return 93;
    return 0;
}
static void pe_leave(void* context)
{
    PeThread* thread = context;
    if (thread->calls != (pe_signals ? 1u : 2u) || thread->id != GetCurrentThreadId()) InterlockedExchange(&failure, 7);
    HeapFree(GetProcessHeap(), 0, thread);
    InterlockedIncrement(&pe_leaves);
}
static BOOL pe_handler(uint64_t address, BOOL add)
{
    const uint64_t args[] = {address, add};
    uint64_t result;
    return !wani_pe_invoke(&pe_context, wani_pe_find_export("kernel32.dll", "SetConsoleCtrlHandler", pe_context.address_bits), args, 2, &result) && result;
}
#endif

static void on_signal(int number)
{
    if (number != expected_signal || GetCurrentThreadId() == main_thread) InterlockedExchange(&failure, 6);
    signal(expected_signal, on_signal);
    InterlockedIncrement(&received);
}

#ifdef __wasm__
static uint32_t pe_signal(void* context, uint32_t number, uint32_t* handled)
{
    PeThread* thread = context;
    if (thread->id != GetCurrentThreadId() || number != (uint32_t)expected_signal) return 94;
    ++thread->calls;
    on_signal(number);
    *handled = TRUE;
    return 0;
}
#endif

int main(int argc, char** argv)
{
    const BOOL signals = argc > 1 && (!strcmp(argv[1], "signal") || !strcmp(argv[1], "break-signal") ||
        !strcmp(argv[1], "pe-signal32") || !strcmp(argv[1], "pe-signal64"));
    const BOOL defaults = argc > 1 && !strcmp(argv[1], "default");
    const BOOL blocked = argc > 1 && !strcmp(argv[1], "blocked");
    const BOOL pe = argc > 1 && (!strcmp(argv[1], "pe32") || !strcmp(argv[1], "pe64"));
    const BOOL breaks = argc > 1 && (!strcmp(argv[1], "break") || !strcmp(argv[1], "break-signal"));
    const BOOL exhausted = argc > 1 && !strcmp(argv[1], "exhausted");
    exhaust_fuel = argc > 1 && !strcmp(argv[1], "fuel");
    mutate_handlers = argc > 1 && !strcmp(argv[1], "mutations");
    if (breaks) { expected_event = CTRL_BREAK_EVENT; expected_signal = SIGBREAK; }
    if (!SetConsoleCtrlHandler(NULL, TRUE) || (!breaks && !SetConsoleCtrlHandler(NULL, FALSE))) return 97;
    main_thread = GetCurrentThreadId();
    tls_index = TlsAlloc();
    if (tls_index == TLS_OUT_OF_INDEXES || !TlsSetValue(tls_index, (void*)(uintptr_t)0x123u)) return 71;
    if (signals) {
#ifdef __wasm__
        pe_signals = !strcmp(argv[1], "pe-signal32") || !strcmp(argv[1], "pe-signal64");
        if (pe_signals) {
            pe_context.address_bits = !strcmp(argv[1], "pe-signal32") ? 32 : 64;
            const wani_pe_control_executor executor = {.address_bits = pe_context.address_bits,
                .context = &pe_context, .thread_enter = pe_enter, .invoke = pe_invoke,
                .thread_leave = pe_leave, .signal = pe_signal};
            if (wani_pe_register_control_executor(&executor)) return 99;
        }
#endif
        if (on_signal == SIG_DFL || on_signal == SIG_IGN || on_signal == SIG_ERR) return 78;
        signal(expected_signal, on_signal);
    }
    else if (!defaults && !pe && (!SetConsoleCtrlHandler(first, TRUE) || !SetConsoleCtrlHandler(second, TRUE))) return 72;
#ifdef __wasm__
    if (pe) {
        pe_context = (wani_pe_context){.address_bits = !strcmp(argv[1], "pe32") ? 32 : 64};
        if (pe_handler(UINT64_C(0x23456789), TRUE) || GetLastError() != ERROR_NOT_SUPPORTED) return 98;
        const wani_pe_control_executor executor = {pe_context.address_bits, &pe_context, pe_enter, pe_invoke, pe_leave};
        if (wani_pe_register_control_executor(&executor) || !pe_handler(UINT64_C(0x23456789), TRUE) ||
            !pe_handler(UINT64_C(0x12345678), TRUE)) return 94;
    }
#else
    if (pe) return 95;
#endif
    if (exhausted) {
        unsigned count = 0;
        while (count < 128 && CreateThread(NULL, 0, suspended_entry, NULL, CREATE_SUSPENDED, NULL)) ++count;
        if (!count || count == 128 || GetLastError() != ERROR_NOT_ENOUGH_QUOTA || failure) return 99;
    }
    SetLastError(0x1234);
    emit("WANI-CONTROL-READY\r\n");
    if (blocked) {
        WCHAR input[8];
        DWORD count;
        if (!ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), input, 8, &count, NULL)) return 79;
    }
    /* The observed event must enter while this thread performs only computation. */
    while (!InterlockedCompareExchange(&received, 0, 0)) {
        if (exhaust_fuel) Sleep(10);
    }
    if (defaults) return 73;
    if ((!blocked && GetLastError() != 0x1234) || (uintptr_t)TlsGetValue(tls_index) != 0x123u) return 74;
    if (!signals && InterlockedCompareExchange(&order, 0, 2) != 2) return 75;
    emit("WANI-CONTROL-AGAIN\r\n");
    while (InterlockedCompareExchange(&received, 0, 0) != 2) {}
#ifdef __wasm__
    if (pe_signals) {
        while (InterlockedCompareExchange(&pe_leaves, 0, 0) != 2) {}
        if (pe_enters != 2) return 100;
    }
#endif
    if (failure) return 80 + (int)failure;
    if (!signals && !pe && (!SetConsoleCtrlHandler(mutate_handlers ? replacement : second, FALSE) ||
        !SetConsoleCtrlHandler(first, FALSE))) return 76;
#ifdef __wasm__
    if (pe) {
        while (InterlockedCompareExchange(&pe_leaves, 0, 0) != 2) SwitchToThread();
        if (pe_enters != 2 || failure || !pe_handler(UINT64_C(0x12345678), FALSE) ||
            !pe_handler(UINT64_C(0x23456789), FALSE)) return 96;
        wani_pe_shutdown_controls();
        wani_pe_shutdown_controls();
    }
#endif
    if (!TlsFree(tls_index)) return 77;
    emit("WANI-CONTROL-PASSED\r\n");
    return 0;
}
