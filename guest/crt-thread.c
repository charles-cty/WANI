/* SPDX-License-Identifier: Apache-2.0 */
#include "crt-platform.h"
#include <process.h>

static wani_crt_locale_state locales[WANI_CRT_DOMAIN_COUNT] = {
    {.mb_cur_max = 1, .initial = TRUE}, {.mb_cur_max = 1, .initial = TRUE},
    {.mb_cur_max = 1, .initial = TRUE}, {.mb_cur_max = 1, .initial = TRUE}
};
wani_crt_locale_state* wani_crt_current_locale(void)
{
    return &locales[wani_crt_current_domain()];
}

void* wani_crt_allocate_thread_data(SIZE_T bytes)
{
    /* CRT field addresses can be returned to PE32 code by a wasm64 SDK. */
    wani_vm_range range = {0, bytes};
    if (wani_vm_allocate(&range, MEM_RESERVE | MEM_COMMIT | WANI_VM_ADDRESS32, PAGE_READWRITE))
        return NULL;
    return (void*)(uintptr_t)range.address;
}

uintptr_t wani_crt_thread_data_bytes(void) { return sizeof(thread_data_t); }

void wani_crt_free_thread_data(void* data)
{
    if (!data) return;
    wani_vm_range range = {(uintptr_t)data, 0};
    if (wani_vm_free(&range, MEM_RELEASE)) __builtin_trap();
}

typedef struct CrtThreadStart {
    HANDLE handle;
    union {
        _beginthread_start_routine_t detached;
        _beginthreadex_start_routine_t joinable;
    } entry;
    void* argument;
    LONG ready;
    BOOL closes_handle;
} CrtThreadStart;

static DWORD WINAPI crt_thread_start(void* context)
{
    CrtThreadStart* shared = context;
    /* A running child must not close its handle before the parent publishes it. */
    while (!__atomic_load_n(&shared->ready, __ATOMIC_ACQUIRE)) SwitchToThread();
    const CrtThreadStart start = *shared;
    free(shared);
    thread_data_t* data = msvcrt_get_thread_data();
    data->handle = start.handle;
    if (start.closes_handle) {
        start.entry.detached(start.argument);
        _endthread();
    } else {
        _endthreadex(start.entry.joinable(start.argument));
    }
    __builtin_unreachable();
}

static uintptr_t start_crt_thread(CrtThreadStart* start, void* security, unsigned stack_size,
    unsigned flags, unsigned* thread_id)
{
    HANDLE handle = CreateThread(security, stack_size, crt_thread_start, start, flags, (DWORD*)thread_id);
    if (!handle) {
        const DWORD error = GetLastError();
        free(start);
        msvcrt_set_errno(error);
        return 0;
    }
    start->handle = start->closes_handle ? handle : INVALID_HANDLE_VALUE;
    __atomic_store_n(&start->ready, 1, __ATOMIC_RELEASE);
    return (uintptr_t)handle;
}

uintptr_t wani_crt_beginthread(_beginthread_start_routine_t entry, unsigned stack_size, void* argument)
{
    if (!MSVCRT_CHECK_PMT(entry)) return (uintptr_t)-1;
    CrtThreadStart* start = calloc(1, sizeof(*start));
    if (!start) { *_errno() = EAGAIN; return (uintptr_t)-1; }
    start->entry.detached = entry;
    start->argument = argument;
    start->closes_handle = TRUE;
    const uintptr_t handle = start_crt_thread(start, NULL, stack_size, 0, NULL);
    return handle ? handle : (uintptr_t)-1;
}

uintptr_t wani_crt_beginthreadex(void* security, unsigned stack_size, _beginthreadex_start_routine_t entry,
    void* argument, unsigned flags, unsigned* thread_id)
{
    if (!MSVCRT_CHECK_PMT(entry)) return 0;
    CrtThreadStart* start = calloc(1, sizeof(*start));
    if (!start) return 0;
    start->entry.joinable = entry;
    start->argument = argument;
    return start_crt_thread(start, security, stack_size, flags, thread_id);
}
