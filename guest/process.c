/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include <stdint.h>

/* A single-threaded free-list heap backed only by guest linear memory. */
typedef struct HeapBlock {
    uint32_t capacity;
    uint32_t size;
    struct HeapBlock* next;
    BOOL allocated;
} HeapBlock;
static HeapBlock* blocks;

static HeapBlock* find_live_block(const void* pointer)
{
    for (HeapBlock* block = blocks; block; block = block->next)
        if (block + 1 == pointer && block->allocated) return block;
    return NULL;
}

BOOL wani_heap_contains(const void* pointer, size_t minimum)
{
    const HeapBlock* block = find_live_block(pointer);
    return block && minimum <= block->size;
}

void* WINAPI RtlAllocateHeap(HANDLE heap, ULONG flags, SIZE_T size)
{
    if (heap != (HANDLE)(uintptr_t)1 || (flags & ~HEAP_ZERO_MEMORY)) return NULL;
    if (size > UINT32_MAX - 65536 - sizeof(HeapBlock)) return NULL;
    uint32_t capacity = ((size ? size : 1) + 15) & ~15u;
    HeapBlock* selected = NULL;
    HeapBlock* tail = NULL;
    for (HeapBlock* block = blocks; block; block = block->next) {
        if (!block->allocated && block->capacity >= capacity) { selected = block; break; }
        tail = block;
    }
    if (!selected) {
        uint32_t pages = (capacity + sizeof(HeapBlock) + 65535) / 65536;
        size_t previous = __builtin_wasm_memory_grow(0, pages);
        if (previous == (size_t)-1) return NULL;
        selected = (HeapBlock*)(uintptr_t)(previous * 65536);
        selected->capacity = pages * 65536 - sizeof(HeapBlock);
        selected->next = NULL;
        if (tail) tail->next = selected;
        else blocks = selected;
    }
    if (selected->capacity >= capacity + sizeof(HeapBlock) + 16) {
        HeapBlock* rest = (HeapBlock*)((unsigned char*)(selected + 1) + capacity);
        rest->capacity = selected->capacity - capacity - sizeof(HeapBlock);
        rest->allocated = FALSE;
        rest->next = selected->next;
        selected->capacity = capacity;
        selected->next = rest;
    }
    selected->allocated = TRUE;
    selected->size = size;
    void* result = selected + 1;
    if (flags & HEAP_ZERO_MEMORY) memset(result, 0, size);
    return result;
}

BOOLEAN WINAPI RtlFreeHeap(HANDLE heap, ULONG flags, void* pointer)
{
    if (heap != (HANDLE)(uintptr_t)1 || flags) return FALSE;
    if (!pointer) return TRUE;
    HeapBlock* released = find_live_block(pointer);
    if (!released) return FALSE;
    released->allocated = FALSE;
    for (HeapBlock* block = blocks; block && block->next;) {
        HeapBlock* next = block->next;
        if (!block->allocated && !next->allocated &&
            (unsigned char*)(block + 1) + block->capacity == (unsigned char*)next) {
            block->capacity += sizeof(HeapBlock) + next->capacity;
            block->next = next->next;
        } else block = next;
    }
    return TRUE;
}

void* WINAPI RtlReAllocateHeap(HANDLE heap, ULONG flags, void* pointer, SIZE_T size)
{
    if (heap != GetProcessHeap() || (flags & ~(HEAP_ZERO_MEMORY | HEAP_REALLOC_IN_PLACE_ONLY))) return NULL;
    HeapBlock* block = find_live_block(pointer);
    if (!block) return NULL;
    const SIZE_T old_size = block->size;
    if (size <= block->capacity) {
        if ((flags & HEAP_ZERO_MEMORY) && size > old_size)
            memset((unsigned char*)pointer + old_size, 0, size - old_size);
        block->size = size;
        return pointer;
    }
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) return NULL;
    void* replacement = RtlAllocateHeap(heap, flags, size);
    if (!replacement) return NULL;
    memcpy(replacement, pointer, old_size);
    RtlFreeHeap(heap, 0, pointer);
    return replacement;
}

SIZE_T WINAPI RtlSizeHeap(HANDLE heap, ULONG flags, const void* pointer)
{
    if (heap != GetProcessHeap() || flags) return (SIZE_T)-1;
    const HeapBlock* block = find_live_block(pointer);
    return block ? block->size : (SIZE_T)-1;
}

NTSTATUS WINAPI RtlInitializeCriticalSectionEx(RTL_CRITICAL_SECTION* section, ULONG spin, ULONG flags)
{
    (void)spin;
    if (flags & ~RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO) return STATUS_INVALID_PARAMETER;
    memset(section, 0, sizeof(*section));
    section->LockCount = -1;
    section->DebugInfo = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*section->DebugInfo));
    if (!section->DebugInfo) return STATUS_NO_MEMORY;
    section->DebugInfo->CriticalSection = section;
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlEnterCriticalSection(RTL_CRITICAL_SECTION* section)
{
    ++section->RecursionCount;
    ++section->LockCount;
    section->OwningThread = (HANDLE)(uintptr_t)1;
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlLeaveCriticalSection(RTL_CRITICAL_SECTION* section)
{
    if (section->RecursionCount <= 0) __builtin_trap();
    --section->LockCount;
    if (!--section->RecursionCount) section->OwningThread = NULL;
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlDeleteCriticalSection(RTL_CRITICAL_SECTION* section)
{
    if (section->RecursionCount) __builtin_trap();
    RtlFreeHeap(GetProcessHeap(), 0, section->DebugInfo);
    section->DebugInfo = NULL;
    return STATUS_SUCCESS;
}

void WINAPI RtlInitUnicodeString(UNICODE_STRING* string, const WCHAR* value)
{
    size_t length = 0;
    if (value) while (value[length]) ++length;
    if (length > 32766) length = 32766;
    string->Buffer = (WCHAR*)value;
    string->Length = (USHORT)(length * sizeof(WCHAR));
    string->MaximumLength = value ? string->Length + sizeof(WCHAR) : 0;
}
size_t wcslen(const WCHAR* string)
{
    size_t length = 0;
    while (string[length]) ++length;
    return length;
}
WCHAR* wcspbrk(const WCHAR* string, const WCHAR* choices)
{
    for (; *string; ++string)
        for (const WCHAR* choice = choices; *choice; ++choice)
            if (*string == *choice) return (WCHAR*)string;
    return NULL;
}
WCHAR* WINAPI PathFindFileNameW(const WCHAR* path)
{
    const WCHAR* result = path;
    for (; *path; ++path)
        if ((*path == '/' || *path == '\\' || *path == ':') && path[1]) result = path + 1;
    return (WCHAR*)result;
}
/* The guest namespace contains grant paths only. Devices never resolve here. */
ULONG WINAPI RtlIsDosDeviceName_U(const WCHAR* name) { (void)name; return 0; }
