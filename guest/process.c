/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include <stdint.h>
#include "common/guest_abi.h"
#include "bcrypt.h"
#include "ntsecapi.h"

static NTSTATUS fill_random_bytes(void* buffer, ULONG length)
{
    if (length && !buffer) return STATUS_INVALID_PARAMETER;
    unsigned char* next = buffer;
    while (length) {
        const ULONG count = min(length, WANI_MAX_TRANSFER_BYTES);
        const NTSTATUS status = (NTSTATUS)wani_random_bytes(next, count);
        if (status) return status;
        next += count;
        length -= count;
    }
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI SystemFunction036(void* buffer, ULONG length)
{
    return set_ntstatus(fill_random_bytes(buffer, length));
}

NTSTATUS WINAPI BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, UCHAR* buffer, ULONG length, ULONG flags)
{
    if (algorithm && algorithm != BCRYPT_RNG_ALG_HANDLE) return STATUS_INVALID_HANDLE;
    if (!algorithm && !(flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return STATUS_INVALID_HANDLE;
    const ULONG allowed = BCRYPT_RNG_USE_ENTROPY_IN_BUFFER | (algorithm ? 0 : BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!buffer || (flags & ~allowed)) return STATUS_INVALID_PARAMETER;
    return fill_random_bytes(buffer, length);
}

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
    if (size > UINT32_MAX - WANI_PAGE_BYTES - sizeof(HeapBlock)) return NULL;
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
        uint32_t pages = (capacity + sizeof(HeapBlock) + WANI_PAGE_BYTES - 1) / WANI_PAGE_BYTES;
        size_t previous = __builtin_wasm_memory_grow(0, pages);
        if (previous == (size_t)-1) return NULL;
        selected = (HeapBlock*)(uintptr_t)(previous * WANI_PAGE_BYTES);
        selected->capacity = pages * WANI_PAGE_BYTES - sizeof(HeapBlock);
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

size_t wcslen(const WCHAR* string)
{
    size_t length = 0;
    while (string[length]) ++length;
    return length;
}

/* Each change publishes a complete environment block, so allocation failure
 * preserves the previous block. */
void WINAPI RtlAcquirePebLock(void) {}
void WINAPI RtlReleasePebLock(void) {}

static RTL_USER_PROCESS_PARAMETERS* current_parameters(void)
{
    return NtCurrentTeb()->Peb->ProcessParameters;
}

static WCHAR* environment_end(WCHAR* block)
{
    while (*block) block += wcslen(block) + 1;
    return block;
}

static const WCHAR* environment_entry(const WCHAR* block, const UNICODE_STRING* name)
{
    const size_t units = name->Length / sizeof(WCHAR);
    if (!units) return NULL;
    for (; *block; block += wcslen(block) + 1) {
        const WCHAR* separator = block + 1;
        while (*separator && *separator != '=') ++separator;
        if (!*separator || (size_t)(separator - block) != units) continue;
        const UNICODE_STRING candidate = {name->Length, name->Length, (WCHAR*)block};
        if (!RtlCompareUnicodeString(name, &candidate, TRUE)) return block;
    }
    return NULL;
}

NTSTATUS WINAPI RtlQueryEnvironmentVariable_U(WCHAR* environment, UNICODE_STRING* name, UNICODE_STRING* value)
{
    value->Length = 0;
    const WCHAR* entry = environment_entry(environment ? environment : current_parameters()->Environment, name);
    if (!entry) return STATUS_VARIABLE_NOT_FOUND;
    const WCHAR* text = entry + name->Length / sizeof(WCHAR) + 1;
    const size_t bytes = wcslen(text) * sizeof(WCHAR);
    if (bytes > UINT16_MAX - 1) return STATUS_INVALID_PARAMETER;
    value->Length = (USHORT)bytes;
    if (bytes > value->MaximumLength) {
        if (value->MaximumLength >= sizeof(WCHAR)) value->Buffer[0] = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (bytes) memmove(value->Buffer, text, bytes);
    if (value->MaximumLength - bytes >= sizeof(WCHAR)) value->Buffer[bytes / sizeof(WCHAR)] = 0;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlCreateEnvironment(BOOLEAN inherit, WCHAR** result)
{
    WCHAR* source = inherit ? current_parameters()->Environment : NULL;
    const size_t units = source && *source ? environment_end(source) - source + 1 : 2;
    WCHAR* block = RtlAllocateHeap(GetProcessHeap(), 0, units * sizeof(WCHAR));
    if (!block) return STATUS_NO_MEMORY;
    if (source && *source) memcpy(block, source, units * sizeof(WCHAR));
    else block[0] = block[1] = 0;
    *result = block;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlDestroyEnvironment(WCHAR* environment)
{
    RtlFreeHeap(GetProcessHeap(), 0, environment);
    return STATUS_SUCCESS;
}

void WINAPI RtlSetCurrentEnvironment(WCHAR* environment, WCHAR** previous)
{
    RTL_USER_PROCESS_PARAMETERS* params = current_parameters();
    WCHAR* old = params->Environment;
    params->Environment = environment;
    if (previous) *previous = old;
    else if (old != environment) RtlDestroyEnvironment(old);
}

NTSTATUS WINAPI RtlSetEnvironmentVariable(WCHAR** environment, UNICODE_STRING* name, UNICODE_STRING* value)
{
    if (!name || !name->Buffer || !name->Length) return STATUS_INVALID_PARAMETER_1;
    if ((name->Length & 1) || (value && (value->Length & 1))) return STATUS_INVALID_PARAMETER;
    const size_t name_units = name->Length / sizeof(WCHAR);
    for (size_t i = 0; i < name_units; ++i)
        if (!name->Buffer[i] || (i && name->Buffer[i] == '=')) return STATUS_INVALID_PARAMETER;
    const size_t value_units = value ? value->Length / sizeof(WCHAR) : 0;
    for (size_t i = 0; i < value_units; ++i)
        if (!value->Buffer[i]) return STATUS_INVALID_PARAMETER;

    WCHAR** target = environment ? environment : &current_parameters()->Environment;
    WCHAR* old = *target;
    const WCHAR* entry = environment_entry(old, name);
    if (!entry && !value) return STATUS_SUCCESS;
    WCHAR* end = environment_end(old);
    if (!entry) entry = end;
    const WCHAR* tail = entry == end ? end : entry + wcslen(entry) + 1;
    const size_t prefix = entry - old, suffix = end - tail;
    const size_t added = value ? name_units + value_units + 2 : 0;
    const size_t units = prefix + added + suffix;
    WCHAR* block = RtlAllocateHeap(GetProcessHeap(), 0, (units ? units + 1 : 2) * sizeof(WCHAR));
    if (!block) return STATUS_NO_MEMORY;
    memcpy(block, old, prefix * sizeof(WCHAR));
    if (value) {
        memcpy(block + prefix, name->Buffer, name->Length);
        block[prefix + name_units] = '=';
        if (value_units) memcpy(block + prefix + name_units + 1, value->Buffer, value->Length);
        block[prefix + added - 1] = 0;
    }
    memcpy(block + prefix + added, tail, suffix * sizeof(WCHAR));
    block[units] = 0;
    if (!units) block[1] = 0;
    *target = block;
    RtlDestroyEnvironment(old);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlExpandEnvironmentStrings_U(const WCHAR* environment, const UNICODE_STRING* source,
    UNICODE_STRING* destination, ULONG* required)
{
    if (!environment) environment = current_parameters()->Environment;
    const size_t units = source->Length / sizeof(WCHAR);
    const size_t capacity = destination->MaximumLength / sizeof(WCHAR);
    WCHAR* output = destination->Buffer;
    uint64_t total = 0;
    size_t written = 0;
    for (size_t i = 0; i < units;) {
        const WCHAR* entry = NULL;
        size_t end = i;
        if (source->Buffer[i] == '%') {
            end = i + 1;
            while (end < units && source->Buffer[end] != '%') ++end;
            if (end < units) {
                const USHORT bytes = (USHORT)((end - i - 1) * sizeof(WCHAR));
                const UNICODE_STRING name = {bytes, bytes, source->Buffer + i + 1};
                entry = environment_entry(environment, &name);
            }
        }
        if (!entry) {
            if (written + 1 < capacity) output[written++] = source->Buffer[i];
            ++total;
            ++i;
            continue;
        }
        const WCHAR* value = entry + (end - i);
        const size_t length = wcslen(value);
        if (written < capacity) {
            if (length < capacity - written) {
                memcpy(output + written, value, length * sizeof(WCHAR));
                written += length;
                output[written] = 0;
            } else {
                output[written] = 0;
                written = capacity;
            }
        }
        total += length;
        i = end + 1;
    }
    if (total >= UINT32_MAX / sizeof(WCHAR)) return STATUS_INTEGER_OVERFLOW;
    if (required) *required = (ULONG)((total + 1) * sizeof(WCHAR));
    if (total >= capacity) return STATUS_BUFFER_TOO_SMALL;
    output[total] = 0;
    destination->Length = (USHORT)(total * sizeof(WCHAR));
    return STATUS_SUCCESS;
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

BOOLEAN WINAPI RtlCreateUnicodeStringFromAsciiz(UNICODE_STRING* result, const char* source)
{
    *result = (UNICODE_STRING){0};
    size_t length = 0;
    if (source) {
        while (length < UINT16_MAX && source[length]) ++length;
        if (length == UINT16_MAX) return FALSE;
    }
    const ANSI_STRING narrow = {(USHORT)length, (USHORT)(length + 1), (char*)source};
    return RtlAnsiStringToUnicodeString(result, &narrow, TRUE) == STATUS_SUCCESS;
}

INT WINAPI WideCharToMultiByte(UINT page, DWORD flags, const WCHAR* source, INT units,
    char* output, INT capacity, const char* default_character, BOOL* used_default)
{
    const DWORD supported_flags = page == CP_UTF8 ? WC_ERR_INVALID_CHARS : 0;
    if (flags & ~supported_flags) {
        SetLastError(ERROR_INVALID_FLAGS);
        return 0;
    }
    if ((page != CP_ACP && page != CP_OEMCP && page != CP_UTF8) ||
        !source || units < -1 || units == 0 || capacity < 0 ||
        (capacity && (!output || (const void*)source == (void*)output)) || default_character || used_default) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint32_t direction = page == CP_UTF8 ? WANI_UTF16_TO_UTF8 :
        page == CP_ACP ? WANI_UTF16_TO_ANSI : WANI_UTF16_TO_OEM;
    if (flags) direction |= WANI_TEXT_STRICT;
    const size_t length = units == -1 ? wcslen(source) + 1 : (size_t)units;
    if (length > UINT16_MAX / sizeof(WCHAR)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const ULONG source_bytes = length * sizeof(WCHAR);
    ULONG required;
    NTSTATUS status = convert_text(direction, source, source_bytes, NULL, 0, &required);
    if (!set_ntstatus(status)) return 0;
    if (!capacity) return required;
    if ((ULONG)capacity < required || required > UINT16_MAX) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    ULONG written;
    status = convert_text(direction, source, source_bytes, output, required, &written);
    return set_ntstatus(status) ? (INT)written : 0;
}

INT WINAPI MultiByteToWideChar(UINT page, DWORD flags, const char* source, INT bytes,
    WCHAR* output, INT capacity)
{
    const DWORD supported_flags = page == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0;
    if (flags & ~supported_flags) {
        SetLastError(ERROR_INVALID_FLAGS);
        return 0;
    }
    if ((page != CP_ACP && page != CP_OEMCP && page != CP_UTF8) ||
        !source || bytes < -1 || !bytes || capacity < 0 ||
        (capacity && (!output || (const void*)source == (void*)output))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint32_t direction = page == CP_UTF8 ? WANI_UTF8_TO_UTF16 :
        page == CP_ACP ? WANI_ANSI_TO_UTF16 : WANI_OEM_TO_UTF16;
    if (flags) direction |= WANI_TEXT_STRICT;
    size_t length = bytes;
    if (bytes == -1) {
        length = 0;
        while (length < UINT16_MAX && source[length]) ++length;
        ++length;
    }
    if (length > UINT16_MAX) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    ULONG required;
    NTSTATUS status = convert_text(direction, source, (ULONG)length, NULL, 0, &required);
    if (!set_ntstatus(status)) return 0;
    if (!capacity) return required / sizeof(WCHAR);
    if ((ULONG)capacity < required / sizeof(WCHAR) || required > UINT16_MAX) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    ULONG written;
    status = convert_text(direction, source, (ULONG)length, output, required, &written);
    return set_ntstatus(status) ? (INT)(written / sizeof(WCHAR)) : 0;
}

DWORD WINAPI GetEnvironmentVariableA(const char* name, char* output, DWORD capacity)
{
    if (!name || !*name) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    UNICODE_STRING wide_name;
    if (!RtlCreateUnicodeStringFromAsciiz(&wide_name, name)) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    const WCHAR* entry = environment_entry(current_parameters()->Environment, &wide_name);
    const size_t value_offset = wide_name.Length / sizeof(WCHAR) + 1;
    RtlFreeUnicodeString(&wide_name);
    if (!entry) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    const WCHAR* value = entry + value_offset;
    const INT required = WideCharToMultiByte(CP_ACP, 0, value, -1, NULL, 0, NULL, NULL);
    if (!required) return 0;
    if (capacity < (DWORD)required) return (DWORD)required;
    const INT written = WideCharToMultiByte(CP_ACP, 0, value, -1, output, required, NULL, NULL);
    return written ? (DWORD)(written - 1) : 0;
}

BOOL WINAPI FreeEnvironmentStringsA(char* block)
{
    return FreeEnvironmentStringsW((WCHAR*)block);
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
