/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

enum { tls_fixed_slots = 64, tls_expansion_slots = 1024, tls_slots = tls_fixed_slots + tls_expansion_slots };
static WaniMutex tls_lock;
/* Odd generations are allocated. Reuse changes the generation in every TEB. */
static uint64_t tls_generations[tls_slots];
static _Thread_local uint64_t thread_generations[tls_slots];
static _Thread_local void* expansion[tls_expansion_slots];

DWORD WINAPI TlsAlloc(void)
{
    wani_mutex_lock(&tls_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &tls_lock;
    for (DWORD index = 0; index < tls_slots; ++index) {
        const uint64_t generation = __atomic_load_n(&tls_generations[index], __ATOMIC_RELAXED);
        if (!(generation & 1)) {
            __atomic_store_n(&tls_generations[index], generation + 1, __ATOMIC_RELEASE);
            return index;
        }
    }
    SetLastError(ERROR_NO_MORE_ITEMS);
    return TLS_OUT_OF_INDEXES;
}

BOOL WINAPI TlsFree(DWORD index)
{
    if (index < tls_slots) {
        wani_mutex_lock(&tls_lock);
        __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &tls_lock;
        const uint64_t generation = __atomic_load_n(&tls_generations[index], __ATOMIC_RELAXED);
        if (generation & 1) {
            __atomic_store_n(&tls_generations[index], generation + 1, __ATOMIC_RELEASE);
            return TRUE;
        }
    }
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static void** tls_slot(DWORD index)
{
    TEB* teb = NtCurrentTeb();
    if (index < tls_fixed_slots) return &teb->TlsSlots[index];
    teb->TlsExpansionSlots = expansion;
    return &expansion[index - tls_fixed_slots];
}

BOOL WINAPI TlsSetValue(DWORD index, void* value)
{
    const uint64_t generation = index < tls_slots ? __atomic_load_n(&tls_generations[index], __ATOMIC_ACQUIRE) : 0;
    if (!(generation & 1)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *tls_slot(index) = value;
    thread_generations[index] = generation;
    return TRUE;
}

void* WINAPI TlsGetValue(DWORD index)
{
    const uint64_t generation = index < tls_slots ? __atomic_load_n(&tls_generations[index], __ATOMIC_ACQUIRE) : 0;
    if (!(generation & 1)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    SetLastError(ERROR_SUCCESS);
    return thread_generations[index] == generation ? *tls_slot(index) : NULL;
}

DWORD WINAPI GetCurrentThreadId(void)
{
    return wani_thread_id();
}

HANDLE WINAPI GetCurrentThread(void)
{
    return NtCurrentThread();
}

uint32_t wani_thread_start(uint32_t function, uintptr_t argument)
{
    LPTHREAD_START_ROUTINE entry = (LPTHREAD_START_ROUTINE)(uintptr_t)function;
    return entry((void*)argument);
}

HANDLE WINAPI CreateThread(SECURITY_ATTRIBUTES* attributes, SIZE_T stack_size, LPTHREAD_START_ROUTINE entry,
    void* argument, DWORD flags, DWORD* id)
{
    if (!entry) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (attributes || stack_size || flags) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    uint32_t thread;
    const NTSTATUS status = (NTSTATUS)wani_thread_spawn((uint32_t)(uintptr_t)entry, (uintptr_t)argument, &thread);
    if (!set_ntstatus(status)) return NULL;
    if (id) *id = thread;
    return (HANDLE)(uintptr_t)(WANI_THREAD_HANDLE_BASE + thread);
}

void WINAPI ExitThread(DWORD code)
{
    wani_thread_exit(code);
    __builtin_unreachable();
}

BOOL WINAPI GetExitCodeThread(HANDLE handle, DWORD* code)
{
    if (!code) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    if (handle == NtCurrentThread()) {
        *code = STILL_ACTIVE;
        return TRUE;
    }
    const uint32_t thread = wani_thread_handle_id(handle);
    if (!thread) return set_ntstatus(STATUS_INVALID_HANDLE);
    uint32_t value;
    const NTSTATUS status = (NTSTATUS)wani_thread_exit_code(thread, &value);
    if (!set_ntstatus(status)) return FALSE;
    *code = value;
    return TRUE;
}
