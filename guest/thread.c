/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "execution.h"

enum { tls_fixed_slots = 64, tls_expansion_slots = 1024, tls_slots = tls_fixed_slots + tls_expansion_slots };
static WaniMutex tls_lock;
/* Odd generations are allocated. Reuse changes the generation in every TEB. */
static uint64_t tls_generations[tls_slots];
static _Thread_local uint64_t thread_generations[tls_slots];
static _Thread_local void* expansion[tls_expansion_slots];

DWORD WINAPI TlsAlloc(void)
{
#ifdef WANI_NATIVE_PE
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int peb_lock = 0;
    const DWORD index = RtlFindClearBitsAndSet(NtCurrentTeb()->Peb->TlsBitmap, 1, 1);
    if (index != TLS_OUT_OF_INDEXES) NtCurrentTeb()->TlsSlots[index] = NULL;
    else SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return index;
#else
    wani_mutex_lock(&tls_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &tls_lock;
    for (DWORD index = 0; index < tls_slots; ++index) {
        const uint64_t generation = __atomic_load_n(&tls_generations[index], __ATOMIC_RELAXED);
        if (!(generation & 1)) {
            __atomic_store_n(&tls_generations[index], generation + 1, __ATOMIC_RELEASE);
            return index;
        }
    }
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return TLS_OUT_OF_INDEXES;
#endif
}

BOOL WINAPI TlsFree(DWORD index)
{
#ifdef WANI_NATIVE_PE
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int peb_lock = 0;
    if (index < 64 && RtlAreBitsSet(NtCurrentTeb()->Peb->TlsBitmap, index, 1)) {
        RtlClearBits(NtCurrentTeb()->Peb->TlsBitmap, index, 1);
        NtCurrentTeb()->TlsSlots[index] = NULL;
        return TRUE;
    }
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
#else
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
#endif
}

static void** tls_slot(DWORD index, BOOL create)
{
    TEB* teb = NtCurrentTeb();
    if (index < tls_fixed_slots) return &teb->TlsSlots[index];
    if (create) teb->TlsExpansionSlots = expansion;
    return &expansion[index - tls_fixed_slots];
}

/* Get and set check the index range. Only free requires an allocated slot.
 * The next allocation invalidates writes made during a free generation. */
BOOL WINAPI TlsSetValue(DWORD index, void* value)
{
    if (index >= tls_slots) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const uint64_t generation = __atomic_load_n(&tls_generations[index], __ATOMIC_ACQUIRE);
    *tls_slot(index, TRUE) = value;
    thread_generations[index] = generation;
    return TRUE;
}

void* WINAPI TlsGetValue(DWORD index)
{
    if (index >= tls_slots) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    SetLastError(ERROR_SUCCESS);
#ifdef WANI_NATIVE_PE
    return *tls_slot(index, FALSE);
#else
    const uint64_t generation = __atomic_load_n(&tls_generations[index], __ATOMIC_ACQUIRE);
    return thread_generations[index] == generation ? *tls_slot(index, FALSE) : NULL;
#endif
}

DWORD WINAPI GetCurrentThreadId(void)
{
    uint32_t id;
    if (wani_thread_id(&id)) __builtin_trap();
    return id;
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

static void finish_thread(void)
{
    extern void wani_fls_detach(void);
    wani_runtime_thread_leave();
    wani_fls_detach();
    wani_runtime_detach();
    wani_thread_detach();
    RtlFreeThreadActivationContextStack();
#ifdef WANI_NATIVE_PE
    extern void* wani_native_thread_environment(uint32_t);
    RtlFreeHeap(GetProcessHeap(), 0, wani_native_thread_environment(0));
#endif
}

uint32_t wani_thread_start(wani_thread_entry function, uintptr_t argument)
{
    LPTHREAD_START_ROUTINE entry = (LPTHREAD_START_ROUTINE)(uintptr_t)function;
    const uint32_t result = entry((void*)argument);
    finish_thread();
    return result;
}

typedef struct ThreadCreate {
    wani_thread_entry function;
    uintptr_t argument;
    BOOL suspended;
} ThreadCreate;

static NTSTATUS create_thread_object(const void* context, uint32_t* id)
{
    const ThreadCreate* options = context;
    return (NTSTATUS)(options->suspended ? wani_thread_spawn_suspended(options->function, options->argument, id) :
        wani_thread_spawn(options->function, options->argument, id));
}

NTSTATUS WINAPI NtCreateThreadEx(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    HANDLE process, PRTL_THREAD_START_ROUTINE entry, void* argument, ULONG flags, ULONG_PTR zero_bits,
    SIZE_T stack_commit, SIZE_T stack_reserve, PS_ATTRIBUTE_LIST* list)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (!entry) return STATUS_INVALID_PARAMETER;
    if (access != THREAD_ALL_ACCESS || (flags & ~THREAD_CREATE_FLAGS_CREATE_SUSPENDED) || zero_bits ||
        stack_commit > 65536 || stack_reserve > 65536 || (stack_reserve && stack_commit > stack_reserve))
        return STATUS_NOT_SUPPORTED;
    if (attributes) {
        if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
        if (attributes->RootDirectory || attributes->ObjectName || attributes->Attributes ||
            attributes->SecurityDescriptor || attributes->SecurityQualityOfService)
            return STATUS_NOT_SUPPORTED;
    }

    CLIENT_ID* client = NULL;
    SIZE_T* returned = NULL;
    TEB** requested_teb = NULL;
    SIZE_T* teb_returned = NULL;
    if (list && list->TotalLength != offsetof(PS_ATTRIBUTE_LIST, Attributes)) {
        const SIZE_T header = offsetof(PS_ATTRIBUTE_LIST, Attributes);
        if (list->TotalLength < header || (list->TotalLength - header) % sizeof(PS_ATTRIBUTE)) return STATUS_INVALID_PARAMETER;
        const SIZE_T count = (list->TotalLength - header) / sizeof(PS_ATTRIBUTE);
        if (count > 2) return STATUS_NOT_SUPPORTED;
        for (SIZE_T i = 0; i < count; ++i) {
            const PS_ATTRIBUTE* item = &list->Attributes[i];
            if (!item->ValuePtr) return STATUS_ACCESS_VIOLATION;
            if (item->Attribute == PS_ATTRIBUTE_CLIENT_ID && !client) {
                if (item->Size != sizeof(*client)) return STATUS_INVALID_PARAMETER;
                client = item->ValuePtr;
                returned = item->ReturnLength;
            }
#ifdef WANI_NATIVE_PE
            else if (item->Attribute == PS_ATTRIBUTE_TEB_ADDRESS && !requested_teb) {
                if (item->Size != sizeof(*requested_teb)) return STATUS_INVALID_PARAMETER;
                requested_teb = item->ValuePtr;
                teb_returned = item->ReturnLength;
            }
#endif
            else return STATUS_NOT_SUPPORTED;
        }
    }

    const NTSTATUS permission = wani_check_process_access(process, PROCESS_CREATE_THREAD);
    if (permission) return permission;
    TEB* new_teb = NULL;
#ifdef WANI_NATIVE_PE
    if (requested_teb) {
        new_teb = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(TEB) + sizeof(ACTIVATION_CONTEXT_STACK));
        if (!new_teb) return STATUS_NO_MEMORY;
        new_teb->ActivationContextStackPointer = (ACTIVATION_CONTEXT_STACK*)(new_teb + 1);
        InitializeListHead(&new_teb->ActivationContextStackPointer->FrameListCache);
    }
#endif
    const ThreadCreate options = {(wani_thread_entry)(uintptr_t)entry, (uintptr_t)argument,
        requested_teb || !!(flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED)};
    uint32_t thread;
    const NTSTATUS status = wani_create_object(WANI_OBJECT_THREAD, 0, access, 0,
        create_thread_object, &options, &thread, result);
    if (status) { RtlFreeHeap(GetProcessHeap(), 0, new_teb); return status; }
#ifdef WANI_NATIVE_PE
    if (requested_teb) {
        extern void wani_native_set_thread_environment(uint32_t, void*);
        wani_native_set_thread_environment(thread, new_teb);
        *requested_teb = new_teb;
        if (teb_returned) *teb_returned = sizeof(*requested_teb);
        if (!(flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED)) {
            uint32_t previous;
            wani_thread_resume(thread, &previous);
        }
    }
#endif
    if (client) *client = (CLIENT_ID){NtCurrentTeb()->ClientId.UniqueProcess, ULongToHandle(thread)};
    if (returned) *returned = sizeof(*client);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtResumeThread(HANDLE handle, ULONG* previous)
{
    if (wani_is_child(handle, TRUE)) return wani_child_resume(handle, previous);
    uint32_t id, count;
    NTSTATUS status = handle == NtCurrentThread() ? STATUS_SUCCESS :
        wani_object_id(handle, WANI_OBJECT_THREAD, THREAD_SUSPEND_RESUME, &id);
    if (status) return status;
    if (handle == NtCurrentThread()) id = GetCurrentThreadId();
    status = (NTSTATUS)wani_thread_resume(id, &count);
    if (!status && previous) *previous = count;
    return status;
}

DWORD WINAPI ResumeThread(HANDLE handle)
{
    ULONG previous;
    return set_ntstatus(NtResumeThread(handle, &previous)) ? previous : UINT32_MAX;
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
    if (flags & ~CREATE_SUSPENDED) { SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
    CLIENT_ID client;
    PS_ATTRIBUTE_LIST list = {
        .TotalLength = sizeof(list),
        .Attributes = {{.Attribute = PS_ATTRIBUTE_CLIENT_ID, .Size = sizeof(client), .ValuePtr = &client}},
    };
    HANDLE thread;
    const NTSTATUS status = NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, process,
        (PRTL_THREAD_START_ROUTINE)entry, argument, flags & CREATE_SUSPENDED ? THREAD_CREATE_FLAGS_CREATE_SUSPENDED : 0,
        0, stack_size, 0, id ? &list : NULL);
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
    finish_thread();
    wani_thread_exit(code);
    __builtin_unreachable();
}

static NTSTATUS thread_exit_status(HANDLE handle, uint32_t* id, uint32_t* code)
{
    if (handle == NtCurrentThread()) {
        *id = GetCurrentThreadId();
        *code = STILL_ACTIVE;
        return STATUS_SUCCESS;
    }
    if (handle == NtCurrentProcess()) return STATUS_OBJECT_TYPE_MISMATCH;
    const NTSTATUS status = wani_object_id(handle, WANI_OBJECT_THREAD, THREAD_QUERY_LIMITED_INFORMATION, id);
    return status ? status : (NTSTATUS)wani_thread_exit_code(*id, code);
}

NTSTATUS WINAPI NtQueryInformationThread(HANDLE handle, THREADINFOCLASS kind, void* result,
    ULONG length, ULONG* returned)
{
    if (wani_is_child(handle, TRUE)) {
        if (kind != ThreadBasicInformation) return STATUS_INVALID_INFO_CLASS;
        if (returned) *returned = sizeof(THREAD_BASIC_INFORMATION);
        if (length != sizeof(THREAD_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!result) return STATUS_ACCESS_VIOLATION;
        wani_process_state state;
        NTSTATUS status = wani_child_query(handle, TRUE, THREAD_QUERY_LIMITED_INFORMATION, &state);
        if (status) return status;
        const THREAD_BASIC_INFORMATION info = {.ExitStatus = state.complete ? (NTSTATUS)state.exit_code : STATUS_PENDING,
            .ClientId = {ULongToHandle(state.process_id), ULongToHandle(state.thread_id)}, .AffinityMask = 1,
            .Priority = 8, .BasePriority = 8};
        memcpy(result, &info, sizeof(info));
        return STATUS_SUCCESS;
    }
    ULONG size;
    switch (kind) {
    case ThreadBasicInformation: size = sizeof(THREAD_BASIC_INFORMATION); break;
    case ThreadGroupInformation: size = sizeof(GROUP_AFFINITY); break;
    case ThreadIdealProcessorEx: size = sizeof(PROCESSOR_NUMBER); break;
    default: return STATUS_INVALID_INFO_CLASS;
    }
    if (length != size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!result) return STATUS_ACCESS_VIOLATION;
    uint32_t id, code;
    const NTSTATUS status = thread_exit_status(handle, &id, &code);
    if (status) return status;

    if (kind == ThreadBasicInformation) {
        int32_t priority = 0;
        const NTSTATUS queried = (NTSTATUS)wani_thread_priority(id, FALSE, &priority);
        if (queried) return queried;
        TEB* current = NtCurrentTeb();
        const BOOL is_current = ULongToHandle(id) == current->ClientId.UniqueThread;
        const THREAD_BASIC_INFORMATION info = {
            .ExitStatus = (NTSTATUS)code,
            .TebBaseAddress = is_current ? current : NULL,
            .ClientId = {current->ClientId.UniqueProcess, ULongToHandle(id)},
            .AffinityMask = wani_guest_processor_mask(),
            .Priority = wani_process_base_priority() + priority,
            .BasePriority = priority,
        };
        memcpy(result, &info, size);
    } else if (kind == ThreadGroupInformation) {
        const GROUP_AFFINITY affinity = {.Mask = wani_guest_processor_mask()};
        memcpy(result, &affinity, size);
    } else {
        const PROCESSOR_NUMBER processor = {0};
        memcpy(result, &processor, size);
    }
    if (returned) *returned = size;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationThread(HANDLE handle, THREADINFOCLASS kind, const void* value, ULONG length)
{
    switch (kind) {
    case ThreadBasePriority: {
        if (length != sizeof(LONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!value) return STATUS_ACCESS_VIOLATION;
        int32_t priority;
        memcpy(&priority, value, sizeof(priority));
        if (priority < THREAD_PRIORITY_LOWEST || priority > THREAD_PRIORITY_HIGHEST) return STATUS_NOT_SUPPORTED;
        uint32_t id = GetCurrentThreadId();
        if (handle != NtCurrentThread()) {
            NTSTATUS status = wani_object_id(handle, WANI_OBJECT_THREAD, THREAD_SET_INFORMATION, &id);
            if (status) return status;
        }
        return (NTSTATUS)wani_thread_priority(id, TRUE, &priority);
    }
    case ThreadAffinityMask: {
        if (length != sizeof(ULONG_PTR)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!value) return STATUS_ACCESS_VIOLATION;
        ULONG_PTR mask;
        memcpy(&mask, value, sizeof(mask));
        if (!mask || (mask & ~wani_guest_processor_mask())) return STATUS_INVALID_PARAMETER;
        break;
    }
    case ThreadGroupInformation: {
        if (length != sizeof(GROUP_AFFINITY)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!value) return STATUS_ACCESS_VIOLATION;
        GROUP_AFFINITY affinity;
        memcpy(&affinity, value, sizeof(affinity));
        if ((affinity.Mask & ~wani_guest_processor_mask()) || affinity.Group ||
            affinity.Reserved[0] || affinity.Reserved[1] || affinity.Reserved[2])
            return STATUS_INVALID_PARAMETER;
        break;
    }
    default: return STATUS_INVALID_INFO_CLASS;
    }
    if (handle == NtCurrentThread()) return STATUS_SUCCESS;
    uint32_t id;
    return wani_object_id(handle, WANI_OBJECT_THREAD, THREAD_SET_INFORMATION, &id);
}

BOOL WINAPI GetExitCodeThread(HANDLE handle, DWORD* code)
{
    if (!code) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    THREAD_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationThread(handle, ThreadBasicInformation, &info, sizeof(info), NULL)))
        return FALSE;
    *code = (DWORD)info.ExitStatus;
    return TRUE;
}

DWORD WINAPI GetThreadId(HANDLE handle)
{
    THREAD_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationThread(handle, ThreadBasicInformation, &info, sizeof(info), NULL))) return 0;
    return HandleToULong(info.ClientId.UniqueThread);
}

DWORD WINAPI GetProcessIdOfThread(HANDLE handle)
{
    THREAD_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationThread(handle, ThreadBasicInformation, &info, sizeof(info), NULL))) return 0;
    return HandleToULong(info.ClientId.UniqueProcess);
}

BOOL WINAPI SetThreadPriority(HANDLE handle, INT priority)
{
    const LONG value = priority;
    return set_ntstatus(NtSetInformationThread(handle, ThreadBasePriority, &value, sizeof(value)));
}

INT WINAPI GetThreadPriority(HANDLE handle)
{
    THREAD_BASIC_INFORMATION info;
    if (!set_ntstatus(NtQueryInformationThread(handle, ThreadBasicInformation, &info, sizeof(info), NULL)))
        return THREAD_PRIORITY_ERROR_RETURN;
    return info.BasePriority;
}

BOOL WINAPI GetThreadGroupAffinity(HANDLE handle, GROUP_AFFINITY* affinity)
{
    if (!affinity) return set_ntstatus(STATUS_INVALID_PARAMETER);
    return set_ntstatus(NtQueryInformationThread(handle, ThreadGroupInformation, affinity, sizeof(*affinity), NULL));
}

BOOL WINAPI GetThreadIdealProcessorEx(HANDLE handle, PROCESSOR_NUMBER* processor)
{
    return set_ntstatus(NtQueryInformationThread(handle, ThreadIdealProcessorEx, processor, sizeof(*processor), NULL));
}

DWORD_PTR WINAPI SetThreadAffinityMask(HANDLE handle, DWORD_PTR mask)
{
    if (!set_ntstatus(NtSetInformationThread(handle, ThreadAffinityMask, &mask, sizeof(mask)))) return 0;
    return wani_guest_processor_mask();
}

BOOL WINAPI SetThreadGroupAffinity(HANDLE handle, const GROUP_AFFINITY* affinity, GROUP_AFFINITY* previous)
{
    if (!set_ntstatus(NtSetInformationThread(handle, ThreadGroupInformation, affinity, sizeof(*affinity)))) return FALSE;
    if (previous) *previous = (GROUP_AFFINITY){.Mask = wani_guest_processor_mask()};
    return TRUE;
}
