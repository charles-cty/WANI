/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

enum { FLS_SLOTS = 128, FLS_PASSES = 4 };
typedef struct FlsSlot { ULONGLONG generation; PFLS_CALLBACK_FUNCTION callback; BOOL used; } FlsSlot;
typedef struct FlsValue { ULONGLONG generation; void* value; } FlsValue;
typedef struct FlsThread { struct FlsThread* next; FlsValue values[FLS_SLOTS]; } FlsThread;
static FlsSlot slots[FLS_SLOTS];
static FlsThread* threads;
static _Thread_local FlsThread* current;
static RTL_CRITICAL_SECTION fls_lock = {.LockCount = -1};

DWORD WINAPI FlsAlloc(PFLS_CALLBACK_FUNCTION callback)
{
    RtlEnterCriticalSection(&fls_lock);
    DWORD index;
    for (index = 0; index < FLS_SLOTS; ++index) if (!slots[index].used && slots[index].generation != UINT64_MAX) {
        ++slots[index].generation;
        slots[index].callback = callback;
        slots[index].used = TRUE;
        break;
    }
    RtlLeaveCriticalSection(&fls_lock);
    if (index == FLS_SLOTS) { SetLastError(ERROR_NO_MORE_ITEMS); return FLS_OUT_OF_INDEXES; }
    return index;
}

BOOL WINAPI FlsSetValue(DWORD index, void* value)
{
    RtlEnterCriticalSection(&fls_lock);
    if (index >= FLS_SLOTS || !slots[index].used) {
        RtlLeaveCriticalSection(&fls_lock);
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!current) {
        current = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*current));
        if (!current) { RtlLeaveCriticalSection(&fls_lock); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        current->next = threads;
        threads = current;
    }
    current->values[index] = (FlsValue){slots[index].generation, value};
    RtlLeaveCriticalSection(&fls_lock);
    return TRUE;
}

void* WINAPI FlsGetValue2(DWORD index)
{
    void* result = NULL;
    RtlEnterCriticalSection(&fls_lock);
    const BOOL valid = index < FLS_SLOTS && slots[index].used;
    if (valid && current && current->values[index].generation == slots[index].generation)
        result = current->values[index].value;
    RtlLeaveCriticalSection(&fls_lock);
    if (!valid) SetLastError(ERROR_INVALID_PARAMETER);
    return result;
}

void* WINAPI FlsGetValue(DWORD index)
{
    SetLastError(ERROR_SUCCESS);
    return FlsGetValue2(index);
}

BOOL WINAPI FlsFree(DWORD index)
{
    RtlEnterCriticalSection(&fls_lock);
    if (index >= FLS_SLOTS || !slots[index].used) {
        RtlLeaveCriticalSection(&fls_lock); SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
    }
    const FlsSlot slot = slots[index];
    slots[index].used = FALSE;
    for (;;) {
        void* value = NULL;
        for (FlsThread* thread = threads; thread; thread = thread->next) {
            FlsValue* entry = &thread->values[index];
            if (entry->generation == slot.generation && entry->value) {
                value = entry->value;
                entry->value = NULL;
                break;
            }
        }
        if (!value) break;
        RtlLeaveCriticalSection(&fls_lock);
        if (slot.callback) slot.callback(value);
        RtlEnterCriticalSection(&fls_lock);
    }
    RtlLeaveCriticalSection(&fls_lock);
    return TRUE;
}

void wani_fls_detach(void)
{
    if (!current) return;
    for (unsigned pass = 0; pass < FLS_PASSES; ++pass) {
        BOOL called = FALSE;
        for (unsigned index = 0; index < FLS_SLOTS; ++index) {
            RtlEnterCriticalSection(&fls_lock);
            FlsValue* entry = &current->values[index];
            const FlsSlot slot = slots[index];
            void* value = entry->value;
            entry->value = NULL;
            const BOOL invoke = slot.used && slot.callback && value && entry->generation == slot.generation;
            RtlLeaveCriticalSection(&fls_lock);
            if (invoke) { called = TRUE; slot.callback(value); }
        }
        if (!called) break;
    }
    RtlEnterCriticalSection(&fls_lock);
    FlsThread** link = &threads;
    while (*link != current) link = &(*link)->next;
    *link = current->next;
    RtlLeaveCriticalSection(&fls_lock);
    RtlFreeHeap(GetProcessHeap(), 0, current);
    current = NULL;
}
