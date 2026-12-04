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

NTSTATUS WINAPI NtYieldExecution(void)
{
    return (NTSTATUS)wani_thread_yield();
}

BOOL WINAPI SwitchToThread(void)
{
    return NtYieldExecution() == STATUS_SUCCESS;
}

uint32_t wani_thread_start(uint32_t function, uintptr_t argument)
{
    LPTHREAD_START_ROUTINE entry = (LPTHREAD_START_ROUTINE)(uintptr_t)function;
    return entry((void*)argument);
}

NTSTATUS WINAPI NtCreateThreadEx(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    HANDLE process, PRTL_THREAD_START_ROUTINE entry, void* argument, ULONG flags, ULONG_PTR zero_bits,
    SIZE_T stack_commit, SIZE_T stack_reserve, PS_ATTRIBUTE_LIST* list)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (!entry) return STATUS_INVALID_PARAMETER;
    if (access != THREAD_ALL_ACCESS || flags || zero_bits || stack_commit || stack_reserve)
        return STATUS_NOT_SUPPORTED;
    if (attributes) {
        if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
        if (attributes->RootDirectory || attributes->ObjectName || attributes->Attributes ||
            attributes->SecurityDescriptor || attributes->SecurityQualityOfService)
            return STATUS_NOT_SUPPORTED;
    }

    CLIENT_ID* client = NULL;
    SIZE_T* returned = NULL;
    if (list && list->TotalLength != offsetof(PS_ATTRIBUTE_LIST, Attributes)) {
        if (list->TotalLength != sizeof(*list)) return STATUS_INVALID_PARAMETER;
        const PS_ATTRIBUTE* item = &list->Attributes[0];
        if (item->Attribute != PS_ATTRIBUTE_CLIENT_ID) return STATUS_NOT_SUPPORTED;
        if (item->Size != sizeof(*client)) return STATUS_INVALID_PARAMETER;
        if (!item->ValuePtr) return STATUS_ACCESS_VIOLATION;
        client = item->ValuePtr;
        returned = item->ReturnLength;
    }

    const NTSTATUS permission = wani_check_process_access(process, PROCESS_CREATE_THREAD);
    if (permission) return permission;
    uint32_t thread;
    const NTSTATUS status = (NTSTATUS)wani_thread_spawn((uint32_t)(uintptr_t)entry, (uintptr_t)argument, &thread);
    if (status) return status;
    if (client) *client = (CLIENT_ID){NtCurrentTeb()->ClientId.UniqueProcess, ULongToHandle(thread)};
    if (returned) *returned = sizeof(*client);
    *result = (HANDLE)(uintptr_t)(WANI_THREAD_HANDLE_BASE + thread);
    return STATUS_SUCCESS;
}

HANDLE WINAPI CreateRemoteThreadEx(HANDLE process, SECURITY_ATTRIBUTES* attributes, SIZE_T stack_size,
    LPTHREAD_START_ROUTINE entry, void* argument, DWORD flags, LPPROC_THREAD_ATTRIBUTE_LIST thread_attributes,
    DWORD* id)
{
    if (!entry) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (attributes || thread_attributes) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    CLIENT_ID client;
    PS_ATTRIBUTE_LIST list = {
        .TotalLength = sizeof(list),
        .Attributes = {{.Attribute = PS_ATTRIBUTE_CLIENT_ID, .Size = sizeof(client), .ValuePtr = &client}},
    };
    HANDLE thread;
    const NTSTATUS status = NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, process,
        (PRTL_THREAD_START_ROUTINE)entry, argument, flags, 0, stack_size, 0, id ? &list : NULL);
    if (!set_ntstatus(status)) return NULL;
    if (id) *id = HandleToULong(client.UniqueThread);
    return thread;
}

HANDLE WINAPI CreateRemoteThread(HANDLE process, SECURITY_ATTRIBUTES* attributes, SIZE_T stack_size,
    LPTHREAD_START_ROUTINE entry, void* argument, DWORD flags, DWORD* id)
{
    return CreateRemoteThreadEx(process, attributes, stack_size, entry, argument, flags, NULL, id);
}

HANDLE WINAPI CreateThread(SECURITY_ATTRIBUTES* attributes, SIZE_T stack_size, LPTHREAD_START_ROUTINE entry,
    void* argument, DWORD flags, DWORD* id)
{
    return CreateRemoteThread(GetCurrentProcess(), attributes, stack_size, entry, argument, flags, id);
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
