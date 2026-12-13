/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

typedef struct DebugEvent {
    struct DebugEvent* next;
    DBGUI_WAIT_STATE_CHANGE state;
    LONG completed;
    NTSTATUS continuation;
    BOOL delivered;
} DebugEvent;
typedef struct DebugObject {
    struct DebugObject* next;
    uint32_t id;
    ULONG references;
    BOOL closed, kill_on_close;
    DebugEvent* events;
} DebugObject;

static RTL_CRITICAL_SECTION debug_lock = {.LockCount = -1};
static DebugObject* debug_objects;
static DebugObject* process_debugger;
static uint32_t next_debug_id = 1;
static LONG debug_generation;

BOOL WINAPI IsDebuggerPresent(void)
{
    return __atomic_load_n(&NtCurrentTeb()->Peb->BeingDebugged, __ATOMIC_ACQUIRE);
}

static RTL_CRITICAL_SECTION* lock_debug(void)
{
    RtlEnterCriticalSection(&debug_lock);
    return &debug_lock;
}
static void changed(void)
{
    __atomic_add_fetch(&debug_generation, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&debug_generation);
}
static void release_debug(DebugObject* object)
{
    if (--object->references) return;
    DebugObject** link = &debug_objects;
    while (*link != object) link = &(*link)->next;
    *link = object->next;
    RtlFreeHeap(GetProcessHeap(), 0, object);
}
static DebugObject* find_debug(uint32_t id)
{
    for (DebugObject* object = debug_objects; object; object = object->next)
        if (object->id == id && !object->closed) return object;
    return NULL;
}
static NTSTATUS create_debug(const void* context, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    if (next_debug_id == UINT32_MAX) return STATUS_TOO_MANY_OPENED_FILES;
    DebugObject* object = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
    if (!object) return STATUS_NO_MEMORY;
    object->id = next_debug_id++;
    object->references = 1;
    object->kill_on_close = *(const ULONG*)context & DEBUG_KILL_ON_CLOSE;
    object->next = debug_objects;
    debug_objects = object;
    *id = object->id;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtCreateDebugObject(HANDLE* output, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes, ULONG flags)
{
    if (!output) return STATUS_ACCESS_VIOLATION;
    if (flags & ~DEBUG_KILL_ON_CLOSE) return STATUS_INVALID_PARAMETER;
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | DEBUG_ALL_ACCESS;
    if (access & ~DEBUG_ALL_ACCESS) return STATUS_ACCESS_DENIED;
    if (attributes && (attributes->Length != sizeof(*attributes) || attributes->ObjectName ||
        attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~OBJ_INHERIT))) return STATUS_INVALID_PARAMETER;
    return wani_create_object(WANI_OBJECT_DEBUG, 0, access, attributes ? attributes->Attributes : 0,
        create_debug, &flags, NULL, output);
}

static void cancel_events(DebugObject* object)
{
    DebugEvent* event = object->events;
    object->events = NULL;
    while (event) {
        DebugEvent* next = event->next;
        event->continuation = DBG_EXCEPTION_NOT_HANDLED;
        __atomic_store_n(&event->completed, 1, __ATOMIC_RELEASE);
        RtlWakeAddressAll(&event->completed);
        event = next;
    }
    changed();
}

NTSTATUS wani_debug_close(uint32_t id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    DebugObject* object = find_debug(id);
    if (!object) return STATUS_INVALID_HANDLE;
    object->closed = TRUE;
    if (process_debugger == object) {
        process_debugger = NULL;
        __atomic_store_n(&NtCurrentTeb()->Peb->BeingDebugged, FALSE, __ATOMIC_RELEASE);
        if (object->kill_on_close) ExitProcess(STATUS_DEBUGGER_INACTIVE);
        release_debug(object);
    }
    cancel_events(object);
    release_debug(object);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtDebugActiveProcess(HANDLE process, HANDLE handle)
{
    NTSTATUS status = wani_check_process_access(process, PROCESS_ALL_ACCESS);
    if (status) return status;
    uint32_t id;
    status = wani_object_id(handle, WANI_OBJECT_DEBUG, DEBUG_PROCESS_ASSIGN, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    DebugObject* object = find_debug(id);
    if (!object) return STATUS_INVALID_HANDLE;
    if (process_debugger) return STATUS_PORT_ALREADY_SET;
    process_debugger = object;
    __atomic_store_n(&NtCurrentTeb()->Peb->BeingDebugged, TRUE, __ATOMIC_RELEASE);
    ++object->references;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtRemoveProcessDebug(HANDLE process, HANDLE handle)
{
    NTSTATUS status = wani_check_process_access(process, PROCESS_ALL_ACCESS);
    if (status) return status;
    uint32_t id;
    status = wani_object_id(handle, WANI_OBJECT_DEBUG, DEBUG_PROCESS_ASSIGN, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    if (!process_debugger || process_debugger->id != id) return STATUS_PORT_NOT_SET;
    DebugObject* object = process_debugger;
    process_debugger = NULL;
    __atomic_store_n(&NtCurrentTeb()->Peb->BeingDebugged, FALSE, __ATOMIC_RELEASE);
    cancel_events(object);
    release_debug(object);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationDebugObject(HANDLE handle, DEBUGOBJECTINFOCLASS kind,
    void* input, ULONG bytes, ULONG* required)
{
    if (required) *required = sizeof(ULONG);
    if (kind != DebugObjectKillProcessOnExitInformation) return STATUS_INVALID_INFO_CLASS;
    if (bytes != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!input) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_DEBUG, DEBUG_SET_INFORMATION, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    DebugObject* object = find_debug(id);
    if (!object) return STATUS_INVALID_HANDLE;
    if (*(const ULONG*)input > 1) return STATUS_INVALID_PARAMETER;
    object->kill_on_close = *(const ULONG*)input;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtWaitForDebugEvent(HANDLE handle, BOOLEAN alertable, LARGE_INTEGER* timeout,
    DBGUI_WAIT_STATE_CHANGE* output)
{
    if (alertable) return STATUS_NOT_SUPPORTED;
    if (!output) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_DEBUG, DEBUG_READ_EVENT, &id);
    if (status) return status;
    LARGE_INTEGER deadline;
    if (timeout) {
        deadline = *timeout;
        if (timeout->QuadPart < 0) {
            LARGE_INTEGER now;
            NtQuerySystemTime(&now);
            deadline.QuadPart = timeout->QuadPart == INT64_MIN || now.QuadPart > INT64_MAX + timeout->QuadPart ?
                INT64_MAX : now.QuadPart - timeout->QuadPart;
        }
    }
    RtlEnterCriticalSection(&debug_lock);
    DebugObject* object = find_debug(id);
    if (!object) { RtlLeaveCriticalSection(&debug_lock); return STATUS_INVALID_HANDLE; }
    ++object->references;
    for (;;) {
        if (object->closed) { status = STATUS_DEBUGGER_INACTIVE; break; }
        DebugEvent* event = object->events;
        while (event && event->delivered) event = event->next;
        if (event) { *output = event->state; event->delivered = TRUE; status = STATUS_SUCCESS; break; }
        LARGE_INTEGER remaining;
        if (timeout) {
            LARGE_INTEGER now;
            NtQuerySystemTime(&now);
            if (now.QuadPart >= deadline.QuadPart) { status = STATUS_TIMEOUT; break; }
            remaining.QuadPart = now.QuadPart - deadline.QuadPart;
        }
        const LONG expected = __atomic_load_n(&debug_generation, __ATOMIC_ACQUIRE);
        RtlLeaveCriticalSection(&debug_lock);
        status = RtlWaitOnAddress(&debug_generation, &expected, sizeof(expected), timeout ? &remaining : NULL);
        RtlEnterCriticalSection(&debug_lock);
        if (status && status != STATUS_TIMEOUT) break;
    }
    release_debug(object);
    RtlLeaveCriticalSection(&debug_lock);
    return status;
}

NTSTATUS WINAPI NtDebugContinue(HANDLE handle, CLIENT_ID* client, NTSTATUS continuation)
{
    if (!client) return STATUS_ACCESS_VIOLATION;
    if (continuation != DBG_CONTINUE && continuation != DBG_EXCEPTION_NOT_HANDLED) return STATUS_INVALID_PARAMETER;
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_DEBUG, DEBUG_READ_EVENT, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_debug();
    DebugObject* object = find_debug(id);
    if (!object) return STATUS_INVALID_HANDLE;
    DebugEvent** link = &object->events;
    while (*link && (!(*link)->delivered || (*link)->state.AppClientId.UniqueProcess != client->UniqueProcess ||
        (*link)->state.AppClientId.UniqueThread != client->UniqueThread)) link = &(*link)->next;
    if (!*link) return STATUS_INVALID_PARAMETER;
    DebugEvent* event = *link;
    *link = event->next;
    event->continuation = continuation;
    __atomic_store_n(&event->completed, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&event->completed);
    return STATUS_SUCCESS;
}

BOOL wani_debug_exception(DWORD code, DWORD flags, DWORD count, const ULONG_PTR* arguments)
{
    DebugEvent event = {0};
    event.state.NewState = code == EXCEPTION_BREAKPOINT ? DbgBreakpointStateChange : DbgExceptionStateChange;
    event.state.AppClientId = NtCurrentTeb()->ClientId;
    event.state.StateInfo.Exception.ExceptionRecord.ExceptionCode = code;
    event.state.StateInfo.Exception.ExceptionRecord.ExceptionFlags = flags;
    event.state.StateInfo.Exception.ExceptionRecord.NumberParameters = count;
    if (count) memcpy(event.state.StateInfo.Exception.ExceptionRecord.ExceptionInformation, arguments, count * sizeof(ULONG_PTR));
    event.state.StateInfo.Exception.FirstChance = 1;
    RtlEnterCriticalSection(&debug_lock);
    DebugObject* object = process_debugger;
    if (!object) { RtlLeaveCriticalSection(&debug_lock); return FALSE; }
    ++object->references;
    DebugEvent** link = &object->events;
    while (*link) link = &(*link)->next;
    *link = &event;
    changed();
    RtlLeaveCriticalSection(&debug_lock);
    while (!__atomic_load_n(&event.completed, __ATOMIC_ACQUIRE)) {
        const LONG expected = 0;
        if (RtlWaitOnAddress(&event.completed, &expected, sizeof(expected), NULL)) __builtin_trap();
    }
    RtlEnterCriticalSection(&debug_lock);
    release_debug(object);
    RtlLeaveCriticalSection(&debug_lock);
    return event.continuation == DBG_CONTINUE;
}

HANDLE WINAPI DbgUiGetThreadDebugObject(void) { return NtCurrentTeb()->DbgSsReserved[1]; }
void WINAPI DbgUiSetThreadDebugObject(HANDLE handle) { NtCurrentTeb()->DbgSsReserved[1] = handle; }
NTSTATUS WINAPI DbgUiConnectToDbg(void)
{
    if (DbgUiGetThreadDebugObject()) return STATUS_SUCCESS;
    HANDLE object;
    NTSTATUS status = NtCreateDebugObject(&object, DEBUG_ALL_ACCESS, NULL, DEBUG_KILL_ON_CLOSE);
    if (!status) DbgUiSetThreadDebugObject(object);
    return status;
}
NTSTATUS WINAPI DbgUiWaitStateChange(DBGUI_WAIT_STATE_CHANGE* event, LARGE_INTEGER* timeout)
{
    return NtWaitForDebugEvent(DbgUiGetThreadDebugObject(), FALSE, timeout, event);
}
NTSTATUS WINAPI DbgUiContinue(CLIENT_ID* client, NTSTATUS continuation)
{
    return NtDebugContinue(DbgUiGetThreadDebugObject(), client, continuation);
}
