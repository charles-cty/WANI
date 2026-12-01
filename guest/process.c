/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include <stdint.h>
#include "common/guest_abi.h"

/* All heap storage belongs to guest linear memory. Free private regions keep
 * their owner until the heap is destroyed. */
#define HEAP_BLOCK_FREE UINT32_MAX
static const HANDLE process_heap = (HANDLE)(uintptr_t)1;
typedef struct HeapBlock {
    uint32_t capacity;
    uint32_t size;
    struct HeapBlock* next;
    HANDLE owner;
} HeapBlock;
typedef struct PrivateHeap {
    struct PrivateHeap* next;
    BOOL growable;
} PrivateHeap;
static HeapBlock* blocks;
static PrivateHeap* private_heaps;
_Static_assert(sizeof(HeapBlock) == 16, "Heap block alignment");

static PrivateHeap** find_private_heap(HANDLE heap)
{
    PrivateHeap** link = &private_heaps;
    while (*link && *link != heap) link = &(*link)->next;
    return link;
}

static HeapBlock* find_live_block(HANDLE heap, const void* pointer)
{
    for (HeapBlock* block = blocks; block; block = block->next)
        if (block + 1 == pointer && block->owner == heap && block->size != HEAP_BLOCK_FREE) return block;
    return NULL;
}

BOOL wani_heap_contains(const void* pointer, size_t minimum)
{
    const HeapBlock* block = find_live_block(process_heap, pointer);
    return block && minimum <= block->size;
}

static HeapBlock* allocate_block(HANDLE heap, SIZE_T size)
{
    const PrivateHeap* private_heap = heap == process_heap ? NULL : *find_private_heap(heap);
    if (heap != process_heap && !private_heap) return NULL;
    if (size > UINT32_MAX - 65536 - sizeof(HeapBlock)) return NULL;
    const uint32_t capacity = ((size ? size : 1) + 15) & ~15u;
    const HANDLE free_owner = private_heap ? heap : NULL;
    HeapBlock* shared = NULL;
    HeapBlock* selected = NULL;
    HeapBlock* tail = NULL;
    for (HeapBlock* block = blocks; block; block = block->next) {
        if (block->size == HEAP_BLOCK_FREE && block->capacity >= capacity) {
            if (block->owner == free_owner) { selected = block; break; }
            if (!block->owner && !shared) shared = block;
        }
        tail = block;
    }
    if (!selected && private_heap && !private_heap->growable) return NULL;
    if (!selected) selected = shared;
    if (!selected) {
        uint32_t pages = (capacity + sizeof(HeapBlock) + 65535) / 65536;
        size_t previous = __builtin_wasm_memory_grow(0, pages);
        if (previous == (size_t)-1) return NULL;
        selected = (HeapBlock*)(uintptr_t)(previous * 65536);
        selected->capacity = pages * 65536 - sizeof(HeapBlock);
        selected->next = NULL;
        selected->owner = NULL;
        if (tail) tail->next = selected;
        else blocks = selected;
    }
    if (selected->capacity >= capacity + sizeof(HeapBlock) + 16) {
        HeapBlock* rest = (HeapBlock*)((unsigned char*)(selected + 1) + capacity);
        rest->capacity = selected->capacity - capacity - sizeof(HeapBlock);
        rest->size = HEAP_BLOCK_FREE;
        rest->owner = selected->owner;
        rest->next = selected->next;
        selected->capacity = capacity;
        selected->next = rest;
    }
    selected->owner = heap;
    selected->size = size;
    return selected;
}

void* WINAPI RtlAllocateHeap(HANDLE heap, ULONG flags, SIZE_T size)
{
    if (flags & ~(HEAP_ZERO_MEMORY | HEAP_NO_SERIALIZE)) return NULL;
    HeapBlock* block = allocate_block(heap, size);
    if (!block) return NULL;
    void* result = block + 1;
    if (flags & HEAP_ZERO_MEMORY) memset(result, 0, size);
    return result;
}

static void coalesce_free_blocks(void)
{
    for (HeapBlock* block = blocks; block && block->next;) {
        HeapBlock* next = block->next;
        if (block->size == HEAP_BLOCK_FREE && next->size == HEAP_BLOCK_FREE && block->owner == next->owner &&
            (unsigned char*)(block + 1) + block->capacity == (unsigned char*)next) {
            block->capacity += sizeof(HeapBlock) + next->capacity;
            block->next = next->next;
        } else block = next;
    }
}

BOOLEAN WINAPI RtlFreeHeap(HANDLE heap, ULONG flags, void* pointer)
{
    if (flags & ~HEAP_NO_SERIALIZE) return FALSE;
    if (heap != process_heap && !*find_private_heap(heap)) return FALSE;
    if (!pointer) return TRUE;
    HeapBlock* released = find_live_block(heap, pointer);
    if (!released) return FALSE;
    released->size = HEAP_BLOCK_FREE;
    if (heap == process_heap) released->owner = NULL;
    coalesce_free_blocks();
    return TRUE;
}

void* WINAPI RtlReAllocateHeap(HANDLE heap, ULONG flags, void* pointer, SIZE_T size)
{
    if (flags & ~(HEAP_ZERO_MEMORY | HEAP_REALLOC_IN_PLACE_ONLY | HEAP_NO_SERIALIZE)) return NULL;
    HeapBlock* block = find_live_block(heap, pointer);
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
    if (flags & ~HEAP_NO_SERIALIZE) return (SIZE_T)-1;
    const HeapBlock* block = find_live_block(heap, pointer);
    return block ? block->size : (SIZE_T)-1;
}

HANDLE WINAPI RtlCreateHeap(ULONG flags, void* base, SIZE_T reserve, SIZE_T commit,
    void* lock, RTL_HEAP_PARAMETERS* parameters)
{
    if ((flags & ~(HEAP_NO_SERIALIZE | HEAP_GROWABLE)) || base || lock || parameters) return NULL;
    if (reserve && commit > reserve) return NULL;
    PrivateHeap* heap = RtlAllocateHeap(process_heap, 0, sizeof(*heap));
    if (!heap) return NULL;
    const SIZE_T initial = reserve ? reserve : commit;
    if (initial) {
        HeapBlock* block = allocate_block(process_heap, initial);
        if (!block) {
            RtlFreeHeap(process_heap, 0, heap);
            return NULL;
        }
        block->owner = heap;
        block->size = HEAP_BLOCK_FREE;
    }
    heap->growable = !reserve || (flags & HEAP_GROWABLE);
    heap->next = private_heaps;
    private_heaps = heap;
    return heap;
}

HANDLE WINAPI RtlDestroyHeap(HANDLE heap)
{
    PrivateHeap** link = find_private_heap(heap);
    if (!*link) return heap;
    *link = (*link)->next;
    for (HeapBlock* block = blocks; block; block = block->next) {
        if (block->owner == heap) {
            block->owner = NULL;
            block->size = HEAP_BLOCK_FREE;
        }
    }
    RtlFreeHeap(process_heap, 0, heap);
    return NULL;
}

ULONG WINAPI RtlGetProcessHeaps(ULONG capacity, HANDLE* output)
{
    ULONG count = 1;
    if (capacity) output[0] = process_heap;
    for (PrivateHeap* heap = private_heaps; heap; heap = heap->next) {
        if (count < capacity) output[count] = heap;
        ++count;
    }
    return count;
}

BOOLEAN WINAPI RtlValidateHeap(HANDLE heap, ULONG flags, const void* pointer)
{
    if (flags & ~HEAP_NO_SERIALIZE) return FALSE;
    if (heap != process_heap && !*find_private_heap(heap)) return FALSE;
    const uint64_t committed = (uint64_t)__builtin_wasm_memory_size(0) * 65536;
    uint64_t previous_end = 0;
    for (const HeapBlock* block = blocks; block; block = block->next) {
        const uintptr_t address = (uintptr_t)block;
        const uint64_t payload = (uint64_t)address + sizeof(*block);
        if (address < previous_end || (address & 15) || payload > committed) return FALSE;
        const uint64_t end = payload + block->capacity;
        if (!block->capacity || (block->capacity & 15) || end > committed) return FALSE;
        previous_end = end;
        if (block->size == HEAP_BLOCK_FREE) continue;
        if (block->size > block->capacity) return FALSE;
        if (block + 1 == pointer) return block->owner == heap;
    }
    return pointer == NULL;
}

NTSTATUS WINAPI RtlQueryHeapInformation(HANDLE heap, HEAP_INFORMATION_CLASS kind,
    void* output, SIZE_T capacity, SIZE_T* required)
{
    if (kind != HeapCompatibilityInformation) return STATUS_INVALID_INFO_CLASS;
    if (heap != process_heap && !*find_private_heap(heap)) return STATUS_ACCESS_VIOLATION;
    if (required) *required = sizeof(ULONG);
    if (capacity < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;
    if (!output) return STATUS_ACCESS_VIOLATION;
    const ULONG standard_heap = 0;
    memcpy(output, &standard_heap, sizeof(standard_heap));
    return STATUS_SUCCESS;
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

void WINAPI RtlInitAnsiString(ANSI_STRING* string, const char* value)
{
    size_t length = 0;
    if (value) while (length < UINT16_MAX - 1 && value[length]) ++length;
    string->Buffer = (char*)value;
    string->Length = (USHORT)length;
    string->MaximumLength = value ? (USHORT)(length + 1) : 0;
}

static NTSTATUS convert_text(uint32_t direction, const void* source, ULONG length,
    void* destination, ULONG capacity, ULONG* result)
{
    uint32_t count;
    const NTSTATUS status = (NTSTATUS)wani_text_convert(direction, source, length, destination, capacity, &count);
    if (!status && result) *result = count;
    return status;
}

static NTSTATUS multibyte_string_to_unicode(UNICODE_STRING* destination, const ANSI_STRING* source,
    BOOLEAN allocate, uint32_t direction)
{
    ULONG length;
    NTSTATUS status = convert_text(direction, source->Buffer, source->Length, NULL, 0, &length);
    if (status) return status;
    if (length > UINT16_MAX - sizeof(WCHAR)) return STATUS_INVALID_PARAMETER_2;
    const ULONG total = length + sizeof(WCHAR);
    destination->Length = (USHORT)length;
    if (allocate) {
        destination->MaximumLength = (USHORT)total;
        destination->Buffer = RtlAllocateHeap(GetProcessHeap(), 0, total);
        if (!destination->Buffer) return STATUS_NO_MEMORY;
    } else if (total > destination->MaximumLength) return STATUS_BUFFER_OVERFLOW;

    if (length) {
        status = convert_text(direction, source->Buffer, source->Length, destination->Buffer, length, NULL);
        if (status) {
            if (allocate) RtlFreeUnicodeString(destination);
            return status;
        }
    }
    destination->Buffer[length / sizeof(WCHAR)] = 0;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlAnsiStringToUnicodeString(UNICODE_STRING* destination, const ANSI_STRING* source, BOOLEAN allocate)
{
    return multibyte_string_to_unicode(destination, source, allocate, WANI_ANSI_TO_UTF16);
}

NTSTATUS WINAPI RtlOemStringToUnicodeString(UNICODE_STRING* destination, const ANSI_STRING* source, BOOLEAN allocate)
{
    return multibyte_string_to_unicode(destination, source, allocate, WANI_OEM_TO_UTF16);
}

NTSTATUS WINAPI RtlUnicodeToMultiByteSize(ULONG* result, const WCHAR* source, ULONG length)
{
    return convert_text(WANI_UTF16_TO_ANSI, source, length & ~1u, NULL, 0, result);
}

static NTSTATUS unicode_to_multibyte(char* destination, ULONG capacity, ULONG* result,
    const WCHAR* source, ULONG length, uint32_t direction)
{
    if (capacity) return convert_text(direction, source, length & ~1u, destination, capacity, result);
    if (result) *result = 0;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlUnicodeToMultiByteN(char* destination, DWORD capacity, DWORD* result,
    const WCHAR* source, DWORD length)
{
    return unicode_to_multibyte(destination, capacity, result, source, length, WANI_UTF16_TO_ANSI);
}

NTSTATUS WINAPI RtlUnicodeToOemN(char* destination, DWORD capacity, DWORD* result,
    const WCHAR* source, DWORD length)
{
    return unicode_to_multibyte(destination, capacity, result, source, length, WANI_UTF16_TO_OEM);
}

static ULONG unicode_string_multibyte_size(const UNICODE_STRING* source, uint32_t direction)
{
    ULONG length;
    const NTSTATUS status = convert_text(direction, source->Buffer, source->Length & ~1u, NULL, 0, &length);
    return status ? 0 : length + 1;
}

DWORD WINAPI RtlUnicodeStringToAnsiSize(const UNICODE_STRING* source)
{
    return unicode_string_multibyte_size(source, WANI_UTF16_TO_ANSI);
}

DWORD WINAPI RtlUnicodeStringToOemSize(const UNICODE_STRING* source)
{
    return unicode_string_multibyte_size(source, WANI_UTF16_TO_OEM);
}

static NTSTATUS unicode_string_to_multibyte(ANSI_STRING* destination, const UNICODE_STRING* source,
    BOOLEAN allocate, uint32_t direction)
{
    ULONG total = unicode_string_multibyte_size(source, direction);
    if (!total || total > UINT16_MAX) return STATUS_INVALID_PARAMETER_2;
    destination->Length = (USHORT)(total - 1);
    if (allocate) {
        destination->MaximumLength = (USHORT)total;
        destination->Buffer = RtlAllocateHeap(GetProcessHeap(), 0, total);
        if (!destination->Buffer) return STATUS_NO_MEMORY;
    }
    if (!destination->MaximumLength) return STATUS_BUFFER_OVERFLOW;
    const ULONG capacity = destination->MaximumLength - 1;
    ULONG count = 0;
    const NTSTATUS status = unicode_to_multibyte(destination->Buffer, capacity, &count,
        source->Buffer, source->Length, direction);
    if (status) {
        if (allocate) {
            RtlFreeHeap(GetProcessHeap(), 0, destination->Buffer);
            *destination = (ANSI_STRING){0};
        }
        return status;
    }
    destination->Length = (USHORT)count;
    destination->Buffer[count] = 0;
    return count + 1 == total ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

NTSTATUS WINAPI RtlUnicodeStringToAnsiString(ANSI_STRING* destination, const UNICODE_STRING* source, BOOLEAN allocate)
{
    return unicode_string_to_multibyte(destination, source, allocate, WANI_UTF16_TO_ANSI);
}

NTSTATUS WINAPI RtlUnicodeStringToOemString(ANSI_STRING* destination, const UNICODE_STRING* source, BOOLEAN allocate)
{
    return unicode_string_to_multibyte(destination, source, allocate, WANI_UTF16_TO_OEM);
}

size_t wcslen(const WCHAR* string)
{
    size_t length = 0;
    while (string[length]) ++length;
    return length;
}

LONG WINAPI RtlCompareUnicodeString(const UNICODE_STRING* left, const UNICODE_STRING* right, BOOLEAN ignore_case)
{
    int32_t order;
    const uint32_t status = wani_text_compare(ignore_case != 0, left->Buffer, left->Length / sizeof(WCHAR),
        right->Buffer, right->Length / sizeof(WCHAR), &order);
    if (status) __builtin_trap();
    return order;
}

INT WINAPI CompareStringOrdinal(const WCHAR* left, INT left_units, const WCHAR* right, INT right_units, BOOL ignore_case)
{
    if (!left || !right || left_units < -1 || right_units < -1 || (ignore_case != FALSE && ignore_case != TRUE)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const size_t left_length = left_units == -1 ? wcslen(left) : (size_t)left_units;
    const size_t right_length = right_units == -1 ? wcslen(right) : (size_t)right_units;
    int32_t order;
    const NTSTATUS status = (NTSTATUS)wani_text_compare(ignore_case, left, left_length, right, right_length, &order);
    if (!set_ntstatus(status)) return 0;
    return CSTR_EQUAL + order;
}

WCHAR* wcschr(const WCHAR* string, WCHAR value)
{
    while (*string && *string != value) ++string;
    return *string == value ? (WCHAR*)string : NULL;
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
