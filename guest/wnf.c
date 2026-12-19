/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"

_Static_assert(sizeof(WANI_WNF_STATE_NAME) == 8, "Windows WNF name layout");

enum { wnf_max_payload = 4096, wnf_max_names = 64, wnf_data_changed = 1 };

typedef struct {
    WANI_WNF_STATE_NAME name;
    GUID type;
    BOOLEAN typed;
    ULONG maximum;
    ULONG stamp;
    ULONG size;
    BYTE* data;
    ULONGLONG subscription;
    ULONG event_mask;
} WnfState;

static BYTE feature_configuration[] = {8, 0, 0, 0, 0, 0, 0, 0};
/* Native startup uses these names for feature configuration, WIL, and ETW. */
static WnfState well_known[] = {
    {{.Data = {0xa3bc0875, 0x0280032e}}, {0x48f96463, 0x52d6, 0x4e85, {0x9c, 0x02, 0xf2, 0xc1, 0x4e, 0x17, 0x26, 0x4e}},
        TRUE, sizeof(feature_configuration), 8, sizeof(feature_configuration), feature_configuration},
    {.name.Data = {0xa3bc1c75, 0x418a073a}},
    {.name.Data = {0xa3bc10b5, 0x41911a28}}
};
static WnfState states[wnf_max_names];
static RTL_CRITICAL_SECTION wnf_lock = {.LockCount = -1};
static ULONGLONG next_name = 1;
static ULONGLONG next_subscription = 1;
static HANDLE notification_event;

static BOOL same_name(const WANI_WNF_STATE_NAME* left, const WANI_WNF_STATE_NAME* right)
{
    return !memcmp(left, right, sizeof(*left));
}

static WnfState* find_created_state(const WANI_WNF_STATE_NAME* name)
{
    for (unsigned i = 0; i < ARRAYSIZE(states); ++i)
        if (states[i].name.Data[1] && same_name(&states[i].name, name)) return &states[i];
    return NULL;
}

static WnfState* find_state(const WANI_WNF_STATE_NAME* name)
{
    for (unsigned i = 0; i < ARRAYSIZE(well_known); ++i)
        if (same_name(&well_known[i].name, name)) return &well_known[i];
    return find_created_state(name);
}

static BOOL type_matches(const WnfState* state, const GUID* type)
{
    if (!type) return !state->typed;
    return !memcmp(&state->type, type, sizeof(*type));
}

NTSTATUS WINAPI NtCreateWnfStateName(WANI_WNF_STATE_NAME* name, ULONG lifetime, ULONG scope,
    BOOLEAN persist, const GUID* type, ULONG maximum, PSECURITY_DESCRIPTOR descriptor)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    if (!lifetime || lifetime > 3 || scope > 5 || maximum > wnf_max_payload) return STATUS_INVALID_PARAMETER;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    for (unsigned i = 0; i < ARRAYSIZE(states); ++i) {
        WnfState* state = &states[i];
        if (state->name.Data[1]) continue;
        if (next_name > UINT32_MAX >> 11) return STATUS_INSUFFICIENT_RESOURCES;
        const ULONG instance = ((ULONG)next_name++ << 11) | ((ULONG)!!persist << 10) |
            (scope << 6) | (lifetime << 4) | 1;
        state->name = (WANI_WNF_STATE_NAME){{instance ^ 0xa3bc0074, 0x41c64e6d}};
        state->maximum = maximum;
        if (type) {
            const GUID empty = {0};
            state->typed = memcmp(type, &empty, sizeof(*type)) != 0;
            state->type = *type;
        }
        *name = state->name;
        return STATUS_SUCCESS;
    }
    return STATUS_INSUFFICIENT_RESOURCES;
}

NTSTATUS WINAPI NtDeleteWnfStateName(const WANI_WNF_STATE_NAME* name)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    WnfState* state = find_created_state(name);
    if (!state) return STATUS_OBJECT_NAME_NOT_FOUND;
    RtlFreeHeap(GetProcessHeap(), 0, state->data);
    *state = (WnfState){0};
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryWnfStateData(const WANI_WNF_STATE_NAME* name, const GUID* type,
    const void* scope, ULONG* stamp, void* data, ULONG* size)
{
    if (!name || !stamp || !size) return STATUS_ACCESS_VIOLATION;
    if (scope) return STATUS_NOT_SUPPORTED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    const WnfState* state = find_state(name);
    if (!state) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!type_matches(state, type)) return STATUS_INVALID_PARAMETER;
    const ULONG capacity = *size;
    *size = state->size;
    *stamp = state->stamp;
    if (capacity < state->size) return STATUS_BUFFER_TOO_SMALL;
    if (state->size) {
        if (!data) return STATUS_ACCESS_VIOLATION;
        memcpy(data, state->data, state->size);
    }
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetWnfProcessNotificationEvent(HANDLE event)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(event, WANI_OBJECT_EVENT, EVENT_MODIFY_STATE, &id);
    if (status) return status;
    HANDLE retained;
    status = NtDuplicateObject(NtCurrentProcess(), event, NtCurrentProcess(), &retained, 0, 0, DUPLICATE_SAME_ACCESS);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    if (notification_event) NtClose(notification_event);
    notification_event = retained;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSubscribeWnfStateChange(const WANI_WNF_STATE_NAME* name, ULONG stamp, ULONG mask, ULONGLONG* id)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    if (!mask) return STATUS_INVALID_PARAMETER;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    WnfState* state = find_state(name);
    if (!state) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!state->subscription) state->subscription = next_subscription++;
    state->event_mask = mask;
    if (id) *id = state->subscription;
    if (notification_event && (mask & wnf_data_changed) && state->stamp > stamp)
        NtSetEvent(notification_event, NULL);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtUnsubscribeWnfStateChange(const WANI_WNF_STATE_NAME* name)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    WnfState* state = find_state(name);
    if (!state || !state->subscription) return STATUS_OBJECT_NAME_NOT_FOUND;
    state->subscription = 0;
    state->event_mask = 0;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtUpdateWnfStateData(const WANI_WNF_STATE_NAME* name, const void* data, ULONG size,
    const GUID* type, const void* scope, ULONG stamp, ULONG check_stamp)
{
    if (!name || (!data && size)) return STATUS_ACCESS_VIOLATION;
    if (scope) return STATUS_NOT_SUPPORTED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &wnf_lock;
    RtlEnterCriticalSection(lock);
    WnfState* state = find_created_state(name);
    if (!state) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!type_matches(state, type) || size > state->maximum) return STATUS_INVALID_PARAMETER;
    if (check_stamp && state->stamp != stamp) return STATUS_UNSUCCESSFUL;
    BYTE* copy = NULL;
    if (size) {
        copy = RtlAllocateHeap(GetProcessHeap(), 0, size);
        if (!copy) return STATUS_NO_MEMORY;
        memcpy(copy, data, size);
    }
    RtlFreeHeap(GetProcessHeap(), 0, state->data);
    state->data = copy;
    state->size = size;
    ++state->stamp;
    if (notification_event && (state->event_mask & wnf_data_changed)) NtSetEvent(notification_event, NULL);
    return STATUS_SUCCESS;
}
