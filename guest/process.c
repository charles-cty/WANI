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

uint64_t wani_pointer_transform(uint64_t value, unsigned bits, BOOL decode)
{
    static WaniMutex mutex;
    static ULONG cookie;
    wani_mutex_lock(&mutex);
    while (!cookie) {
        if (fill_random_bytes(&cookie, sizeof(cookie))) __builtin_trap();
    }
    const ULONG key = cookie;
    wani_mutex_unlock(&mutex);
    const unsigned rotate = key % bits, reverse = (bits - rotate) % bits;
    if (bits == 32) value = (uint32_t)value;
    if (decode) value = ((value << rotate) | (value >> reverse)) ^ key;
    else {
        value ^= key;
        value = (value >> rotate) | (value << reverse);
    }
    return bits == 32 ? (uint32_t)value : value;
}

void* WINAPI RtlEncodePointer(void* pointer)
{
    return (void*)(uintptr_t)wani_pointer_transform((uintptr_t)pointer, sizeof(pointer) * 8, FALSE);
}

void* WINAPI RtlDecodePointer(void* pointer)
{
    return (void*)(uintptr_t)wani_pointer_transform((uintptr_t)pointer, sizeof(pointer) * 8, TRUE);
}

void* WINAPI EncodePointer(void* pointer) { return RtlEncodePointer(pointer); }
void* WINAPI DecodePointer(void* pointer) { return RtlDecodePointer(pointer); }

void WINAPI RtlInitializeSListHead(SLIST_HEADER* list)
{
    memset(list, 0, sizeof(*list));
#ifdef _WIN64
    list->Header16.HeaderType = 1;
#endif
}

void WINAPI InitializeSListHead(SLIST_HEADER* list) { RtlInitializeSListHead(list); }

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

/* Free private blocks retain their owner and capacity until heap destruction.
 * Native heaps can return backing pages without losing that capacity. */
#define HEAP_BLOCK_FREE UINT32_MAX
/* SPARSE requires commitment before reuse. TRIMMED means that every complete
 * payload page is already decommitted; merging blocks clears that guarantee. */
#define HEAP_BLOCK_SPARSE 1u
#define HEAP_BLOCK_TRIMMED 2u
#define HEAP_BLOCK_REUSED 4u
#define HEAP_BLOCK_USED 8u
/* Offered pages can be reclaimed by any VM user. SPARSE requires a commit
 * handshake before reuse, even while the backing is still resident. */
#define HEAP_BLOCK_OFFERED 16u
#define WANI_HEAP_USER_INFO 0x00000100u
#define HEAP_CACHE_BYTES (256u * 1024u)
#define HEAP_REUSE_CACHE_MAX_BYTES (8u * 1024u * 1024u)
#define HEAP_SPARSE_CACHE_BYTES (32u * 1024u * 1024u)
#define HEAP_SPARSE_CACHE_COUNT 32u
#define HEAP_TRIM_BATCH_BYTES (64u * 1024u)
static const HANDLE process_heap = (HANDLE)(uintptr_t)1;
typedef struct __attribute__((aligned(16))) HeapBlock {
    uint32_t capacity;
    uint32_t size;
    uint32_t flags;
    struct HeapBlock* next;
    HANDLE owner;
    void* arena;
    void* user_value;
    ULONG user_flags;
} HeapBlock;
typedef struct PrivateHeap {
    struct PrivateHeap* next;
    BOOL growable;
    ULONG explicit_locks;
    uint32_t lock_owner;
} PrivateHeap;
static HeapBlock* blocks;
static PrivateHeap* private_heaps;
static WaniMutex heap_mutex;
static _Thread_local ULONG heap_lock_depth;
static ULONG process_heap_locks;
static uint32_t process_heap_owner;
static LONG heap_generation;
static SIZE_T pending_trim_bytes;
static SIZE_T reuse_cache_limit;
static _Thread_local BOOL heap_address32;
_Static_assert(sizeof(HeapBlock) % 16 == 0, "Heap block alignment");

BOOL wani_heap_address32(BOOL enabled)
{
    const BOOL previous = heap_address32;
    heap_address32 = enabled;
    return previous;
}

static BOOL heap_range_fits(const HeapBlock* block, SIZE_T bytes)
{
    return !heap_address32 || ((uintptr_t)(block + 1) <= UINT32_MAX &&
        bytes <= UINT32_MAX - (uintptr_t)(block + 1) + UINT64_C(1));
}

void wani_mutex_lock(WaniMutex* mutex)
{
    LONG unlocked = 0;
    if (__atomic_compare_exchange_n(&mutex->state, &unlocked, 1, FALSE, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return;
    while (__atomic_exchange_n(&mutex->state, 2, __ATOMIC_ACQUIRE) != 0) {
        const LONG contended = 2;
        if (RtlWaitOnAddress(&mutex->state, &contended, sizeof(contended), NULL)) __builtin_trap();
    }
}

void wani_mutex_unlock(WaniMutex* mutex)
{
    if (__atomic_exchange_n(&mutex->state, 0, __ATOMIC_RELEASE) == 2)
        RtlWakeAddressSingle(&mutex->state);
}

static WaniMutex* lock_heap(void)
{
    if (!heap_lock_depth++) wani_mutex_lock(&heap_mutex);
    return &heap_mutex;
}

static void unlock_heap(WaniMutex** lock)
{
    (void)lock;
    if (!heap_lock_depth) __builtin_trap();
    if (!--heap_lock_depth) wani_mutex_unlock(&heap_mutex);
}

static PrivateHeap** find_private_heap(HANDLE heap)
{
    PrivateHeap** link = &private_heaps;
    while (*link && *link != heap) link = &(*link)->next;
    return link;
}

/* Explicit heap locks gate one heap. The allocator's metadata mutex is held
 * only during an operation, so another heap can still make progress. */
static void await_heap_access(HANDLE heap)
{
    const uint32_t self = GetCurrentThreadId();
    for (;;) {
        const PrivateHeap* private = heap == process_heap ? NULL : *find_private_heap(heap);
        const uint32_t owner = private ? private->lock_owner : heap == process_heap ? process_heap_owner : 0;
        if (!owner || owner == self) return;
        if (heap_lock_depth != 1) __builtin_trap();
        const LONG expected = __atomic_load_n(&heap_generation, __ATOMIC_ACQUIRE);
        WaniMutex* lock = &heap_mutex;
        unlock_heap(&lock);
        const NTSTATUS status = RtlWaitOnAddress(&heap_generation, &expected, sizeof(expected), NULL);
        if (status) __builtin_trap();
        lock_heap();
    }
}

static HeapBlock* find_live_block(HANDLE heap, const void* pointer, HeapBlock** previous)
{
    HeapBlock* before = NULL;
    for (HeapBlock* block = blocks; block; before = block, block = block->next) {
        if (previous) *previous = before;
        if (block + 1 == pointer && block->owner == heap && block->size != HEAP_BLOCK_FREE) return block;
    }
    return NULL;
}

BOOL wani_heap_contains(const void* pointer, size_t minimum)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(process_heap);
    const HeapBlock* block = find_live_block(process_heap, pointer, NULL);
    return block && minimum <= block->size;
}

static void offer_free_pages(HeapBlock* block, uintptr_t start, SIZE_T bytes)
{
    const NTSTATUS status = wani_vm_offer(start, bytes);
    if (!status) {
        block->flags |= HEAP_BLOCK_SPARSE | HEAP_BLOCK_OFFERED;
        return;
    }
    if (status != STATUS_NO_MEMORY) __builtin_trap();
    /* Cache metadata is optional. Return the backing if its allocation fails. */
    wani_vm_range range = {start, bytes};
    if (wani_vm_free(&range, MEM_DECOMMIT)) __builtin_trap();
    block->flags = (block->flags & HEAP_BLOCK_USED) | HEAP_BLOCK_SPARSE | HEAP_BLOCK_TRIMMED;
}

static void trim_heap(BOOL pressure)
{
    if (sizeof(void*) == 4) return;
    pending_trim_bytes = 0;
    if (!reuse_cache_limit) {
        wani_memory_usage usage;
        if (wani_get_memory_usage(&usage)) __builtin_trap();
        reuse_cache_limit = min(usage.limit_bytes / 8, HEAP_REUSE_CACHE_MAX_BYTES);
    }
    SIZE_T cache = pressure ? 0 : HEAP_CACHE_BYTES;
    SIZE_T reuse_cache = pressure ? 0 : reuse_cache_limit;
    SIZE_T sparse_bytes = pressure ? 0 : HEAP_SPARSE_CACHE_BYTES;
    unsigned sparse_count = pressure ? 0 : HEAP_SPARSE_CACHE_COUNT;
    HeapBlock** link = &blocks;
    while (*link) {
        HeapBlock* block = *link;
        if (block->size != HEAP_BLOCK_FREE) {
            link = &block->next;
            continue;
        }
        const BOOL whole_arena = !block->owner && block->arena == block &&
            (!block->next || block->next->arena != block->arena);
        const uintptr_t mask = WANI_VM_PAGE_BYTES - 1;
        const uintptr_t start = ((uintptr_t)(block + 1) + mask) & ~mask;
        const uintptr_t end = ((uintptr_t)(block + 1) + block->capacity) & ~mask;
        const SIZE_T reclaimable = whole_arena ? sizeof(*block) + block->capacity :
            (end > start ? end - start : 0);
        const BOOL cached = !(block->flags & HEAP_BLOCK_SPARSE) || (block->flags & HEAP_BLOCK_OFFERED);
        BOOL retain = FALSE;
        if (cached && reclaimable <= cache) {
            cache -= reclaimable;
            retain = TRUE;
        } else if (!block->owner && (block->flags & HEAP_BLOCK_REUSED) &&
            cached && reclaimable <= reuse_cache) {
            reuse_cache -= reclaimable;
            retain = TRUE;
        } else if (whole_arena && (!sparse_count || reclaimable > sparse_bytes)) {
            HeapBlock* next = block->next;
            wani_vm_range range = {(uintptr_t)block, 0};
            if (wani_vm_free(&range, MEM_RELEASE)) __builtin_trap();
            *link = next;
            continue;
        } else {
            if (whole_arena) {
                --sparse_count;
                sparse_bytes -= reclaimable;
            }
            if (end > start && !(block->flags & HEAP_BLOCK_TRIMMED)) {
                wani_vm_range range = {start, end - start};
                if (wani_vm_free(&range, MEM_DECOMMIT)) __builtin_trap();
                block->flags = (block->flags & HEAP_BLOCK_USED) | HEAP_BLOCK_SPARSE | HEAP_BLOCK_TRIMMED;
            }
        }
        if (retain && end > start && !(block->flags & HEAP_BLOCK_OFFERED)) {
            offer_free_pages(block, start, end - start);
        }
        link = &block->next;
    }
}

static void schedule_heap_trim(SIZE_T bytes)
{
    if (sizeof(void*) == 4) return;
    pending_trim_bytes += bytes;
    if (pending_trim_bytes >= HEAP_TRIM_BATCH_BYTES) trim_heap(FALSE);
}

static BOOL split_block(HeapBlock* block, uint32_t capacity)
{
    if (block->capacity < capacity + sizeof(HeapBlock) + 16) return FALSE;
    HeapBlock* rest = (HeapBlock*)((unsigned char*)(block + 1) + capacity);
    rest->capacity = block->capacity - capacity - sizeof(HeapBlock);
    rest->size = HEAP_BLOCK_FREE;
    rest->flags = block->flags;
    rest->owner = block->owner;
    rest->arena = block->arena;
    rest->next = block->next;
    block->capacity = capacity;
    block->next = rest;
    return TRUE;
}

static BOOL grow_block_in_place(HeapBlock* block, uint32_t capacity)
{
    HeapBlock* next = block->next;
    const HANDLE free_owner = block->owner == process_heap ? NULL : block->owner;
    if (!next || next->size != HEAP_BLOCK_FREE || next->owner != free_owner ||
        next->arena != block->arena || (unsigned char*)(block + 1) + block->capacity != (unsigned char*)next)
        return FALSE;
    const uint32_t combined = block->capacity + sizeof(HeapBlock) + next->capacity;
    if (combined < capacity) return FALSE;
    const BOOL split = combined >= capacity + sizeof(HeapBlock) + 16;
    if (next->flags & HEAP_BLOCK_SPARSE) {
        const uintptr_t start = (uintptr_t)next;
        const uintptr_t end = (uintptr_t)(block + 1) + (split ? capacity + sizeof(HeapBlock) : combined);
        wani_vm_range range = {start, end - start};
        if (wani_vm_allocate(&range, MEM_COMMIT, PAGE_READWRITE)) {
            trim_heap(TRUE);
            range = (wani_vm_range){start, end - start};
            if (wani_vm_allocate(&range, MEM_COMMIT, PAGE_READWRITE)) return FALSE;
        }
    }
    const uint32_t live_flags = block->flags & (HEAP_BLOCK_USED | HEAP_BLOCK_REUSED);
    block->capacity = combined;
    block->flags = next->flags;
    block->next = next->next;
    if (split_block(block, capacity)) block->next->owner = free_owner;
    block->flags = live_flags;
    return TRUE;
}

static HeapBlock* try_allocate_block(HANDLE heap, SIZE_T size)
{
    const PrivateHeap* private_heap = heap == process_heap ? NULL : *find_private_heap(heap);
    if (heap != process_heap && !private_heap) return NULL;
    if (size > WANI_MAX_MEMORY_BYTES) return NULL;
    const uint32_t capacity = ((size ? size : 1) + 15) & ~15u;
    const HANDLE free_owner = private_heap ? heap : NULL;
    HeapBlock* shared = NULL;
    HeapBlock* selected = NULL;
    HeapBlock* tail = NULL;
    for (HeapBlock* block = blocks; block; block = block->next) {
        if (block->size == HEAP_BLOCK_FREE && block->capacity >= capacity && heap_range_fits(block, capacity)) {
            if (block->owner == free_owner) { selected = block; break; }
            if (!block->owner && !shared) shared = block;
        }
        tail = block;
    }
    if (!selected && private_heap && !private_heap->growable) return NULL;
    if (!selected) selected = shared;
    const BOOL reused = selected && (selected->flags & HEAP_BLOCK_USED);
    if (!selected) {
        wani_vm_range range = {0, capacity + sizeof(HeapBlock)};
        if (wani_vm_allocate(&range, MEM_RESERVE | MEM_COMMIT | (heap_address32 ? WANI_VM_ADDRESS32 : 0), PAGE_READWRITE)) return NULL;
        selected = (HeapBlock*)(uintptr_t)range.address;
        selected->capacity = range.bytes - sizeof(HeapBlock);
        selected->flags = 0;
        selected->next = NULL;
        selected->owner = NULL;
        selected->arena = selected;
        if (tail) tail->next = selected;
        else blocks = selected;
    }
    const BOOL split = selected->capacity >= capacity + sizeof(HeapBlock) + 16;
    if (selected->flags & HEAP_BLOCK_SPARSE) {
        /* Commit the live payload and the next block header. Include a small
         * trailing remainder so a nearly exact reuse stays fully committed
         * and can enter the bounded reuse cache on its next free. */
        const BOOL complete = selected->capacity - capacity <= 65536;
        wani_vm_range range = {(uintptr_t)(selected + 1),
            split && !complete ? capacity + sizeof(HeapBlock) : selected->capacity};
        if (wani_vm_allocate(&range, MEM_COMMIT, PAGE_READWRITE)) {
            /* Spare backing is optional. A request that fits the quota must
             * still succeed when the trailing cache remainder does not fit. */
            if (!complete || !split) return NULL;
            range = (wani_vm_range){(uintptr_t)(selected + 1), capacity + sizeof(HeapBlock)};
            if (wani_vm_allocate(&range, MEM_COMMIT, PAGE_READWRITE)) return NULL;
        } else if (complete) selected->flags &= HEAP_BLOCK_USED | HEAP_BLOCK_REUSED;
    }
    split_block(selected, capacity);
    selected->flags = HEAP_BLOCK_USED | (reused ? HEAP_BLOCK_REUSED : 0);
    selected->owner = heap;
    selected->size = size;
    return selected;
}

static HeapBlock* allocate_block(HANDLE heap, SIZE_T size)
{
    HeapBlock* block = try_allocate_block(heap, size);
    if (!block && sizeof(void*) == 8) {
        trim_heap(TRUE);
        block = try_allocate_block(heap, size);
    }
    return block;
}

void* WINAPI RtlAllocateHeap(HANDLE heap, ULONG flags, SIZE_T size)
{
    const ULONG user_flags = 0x00000e00u;
    if (flags & ~(HEAP_ZERO_MEMORY | HEAP_NO_SERIALIZE | HEAP_GENERATE_EXCEPTIONS | user_flags | WANI_HEAP_USER_INFO)) return NULL;
    void* result = NULL;
    {
        __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
        await_heap_access(heap);
        HeapBlock* block = allocate_block(heap, size);
        if (block) {
            block->user_value = NULL;
            block->user_flags = flags & user_flags;
            result = block + 1;
            if (flags & HEAP_ZERO_MEMORY) memset(result, 0, size);
        }
    }
    if (!result && (flags & HEAP_GENERATE_EXCEPTIONS)) RtlRaiseStatus(STATUS_NO_MEMORY);
    return result;
}

static void coalesce_free_successors(HeapBlock* block)
{
    while (block->next) {
        HeapBlock* next = block->next;
        if (block->size == HEAP_BLOCK_FREE && next->size == HEAP_BLOCK_FREE && block->owner == next->owner &&
            block->arena == next->arena &&
            (unsigned char*)(block + 1) + block->capacity == (unsigned char*)next) {
            block->capacity += sizeof(HeapBlock) + next->capacity;
            const uint32_t combined_flags = block->flags | next->flags;
            const BOOL cached = (combined_flags & HEAP_BLOCK_SPARSE) &&
                (!(block->flags & HEAP_BLOCK_SPARSE) || (block->flags & HEAP_BLOCK_OFFERED)) &&
                (!(next->flags & HEAP_BLOCK_SPARSE) || (next->flags & HEAP_BLOCK_OFFERED));
            /* The removed header can now be reclaimed too. Existing holes
             * still require commitment before this block is reused. */
            block->flags = combined_flags &
                (HEAP_BLOCK_SPARSE | HEAP_BLOCK_REUSED | HEAP_BLOCK_USED);
            block->next = next->next;
            /* Re-offer the merged range, including the removed header. */
            if (cached) {
                const uintptr_t mask = WANI_VM_PAGE_BYTES - 1;
                const uintptr_t start = ((uintptr_t)(block + 1) + mask) & ~mask;
                const uintptr_t end = ((uintptr_t)(block + 1) + block->capacity) & ~mask;
                if (end > start) offer_free_pages(block, start, end - start);
            }
        } else break;
    }
}

static BOOLEAN free_heap_block(HANDLE heap, void* pointer)
{
    if (heap != process_heap && !*find_private_heap(heap)) return FALSE;
    if (!pointer) return TRUE;
    HeapBlock* previous;
    HeapBlock* released = find_live_block(heap, pointer, &previous);
    if (!released) return FALSE;
    const SIZE_T capacity = released->capacity;
    released->size = HEAP_BLOCK_FREE;
    if (heap == process_heap) released->owner = NULL;
    coalesce_free_successors(released);
    if (previous) coalesce_free_successors(previous);
    schedule_heap_trim(capacity);
    return TRUE;
}

BOOLEAN WINAPI RtlFreeHeap(HANDLE heap, ULONG flags, void* pointer)
{
    if (flags & ~HEAP_NO_SERIALIZE) return FALSE;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    return free_heap_block(heap, pointer);
}

static void* reallocate_heap(HANDLE heap, ULONG flags, void* pointer, SIZE_T size)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    HeapBlock* block = find_live_block(heap, pointer, NULL);
    if (!block) return NULL;
    if (size > WANI_MAX_MEMORY_BYTES) return NULL;
    const uint32_t capacity = ((size ? size : 1) + 15) & ~15u;
    const SIZE_T old_size = block->size;
    if (heap_range_fits(block, capacity) && (size <= block->capacity || grow_block_in_place(block, capacity))) {
        if ((flags & HEAP_ZERO_MEMORY) && size > old_size)
            memset((unsigned char*)pointer + old_size, 0, size - old_size);
        block->size = size;
        const SIZE_T previous_capacity = block->capacity;
        if (split_block(block, capacity)) {
            if (heap == process_heap) block->next->owner = NULL;
            coalesce_free_successors(block->next);
            schedule_heap_trim(previous_capacity - capacity);
        }
        return pointer;
    }
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) return NULL;
    HeapBlock* allocated = allocate_block(heap, size);
    if (!allocated) return NULL;
    allocated->user_value = block->user_value;
    allocated->user_flags = block->user_flags;
    void* replacement = allocated + 1;
    memcpy(replacement, pointer, min(old_size, size));
    if ((flags & HEAP_ZERO_MEMORY) && size > old_size) memset((unsigned char*)replacement + old_size, 0, size - old_size);
    free_heap_block(heap, pointer);
    return replacement;
}

void* WINAPI RtlReAllocateHeap(HANDLE heap, ULONG flags, void* pointer, SIZE_T size)
{
    if (flags & ~(HEAP_ZERO_MEMORY | HEAP_REALLOC_IN_PLACE_ONLY | HEAP_NO_SERIALIZE |
        HEAP_GENERATE_EXCEPTIONS | 0xe00u | WANI_HEAP_USER_INFO)) return NULL;
    void* result = reallocate_heap(heap, flags, pointer, size);
    if (!result && (flags & HEAP_GENERATE_EXCEPTIONS)) RtlRaiseStatus(STATUS_NO_MEMORY);
    return result;
}

SIZE_T WINAPI RtlSizeHeap(HANDLE heap, ULONG flags, const void* pointer)
{
    if (flags & ~HEAP_NO_SERIALIZE) return (SIZE_T)-1;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    const HeapBlock* block = find_live_block(heap, pointer, NULL);
    return block ? block->size : (SIZE_T)-1;
}

HANDLE WINAPI RtlCreateHeap(ULONG flags, void* base, SIZE_T reserve, SIZE_T commit,
    void* lock, RTL_HEAP_PARAMETERS* parameters)
{
    if ((flags & ~(HEAP_NO_SERIALIZE | HEAP_GROWABLE)) || base || lock || parameters) return NULL;
    if ((reserve && commit > reserve) || reserve > WANI_MAX_MEMORY_BYTES || commit > WANI_MAX_MEMORY_BYTES) return NULL;
    __attribute__((cleanup(unlock_heap))) WaniMutex* guard = lock_heap();
    await_heap_access(process_heap);
    HeapBlock* header = allocate_block(process_heap, sizeof(PrivateHeap));
    if (!header) return NULL;
    PrivateHeap* heap = (PrivateHeap*)(header + 1);
    const SIZE_T initial = reserve ? reserve : commit;
    if (initial) {
        HeapBlock* block = NULL;
        if (sizeof(void*) == 8) {
            wani_vm_range reservation = {0, initial + sizeof(HeapBlock)};
            if (!wani_vm_allocate(&reservation, MEM_RESERVE | (heap_address32 ? WANI_VM_ADDRESS32 : 0), PAGE_READWRITE)) {
                wani_vm_range backing = {reservation.address, commit + sizeof(HeapBlock)};
                NTSTATUS status = wani_vm_allocate(&backing, MEM_COMMIT, PAGE_READWRITE);
                if (status) {
                    trim_heap(TRUE);
                    backing = (wani_vm_range){reservation.address, commit + sizeof(HeapBlock)};
                    status = wani_vm_allocate(&backing, MEM_COMMIT, PAGE_READWRITE);
                }
                if (!status) {
                    block = (HeapBlock*)(uintptr_t)reservation.address;
                    block->capacity = reservation.bytes - sizeof(HeapBlock);
                    block->flags = HEAP_BLOCK_SPARSE;
                    block->arena = block;
                    block->next = blocks;
                    blocks = block;
                } else {
                    reservation.bytes = 0;
                    if (wani_vm_free(&reservation, MEM_RELEASE)) __builtin_trap();
                }
            }
        } else block = allocate_block(process_heap, initial);
        if (!block) {
            free_heap_block(process_heap, heap);
            return NULL;
        }
        block->owner = heap;
        block->size = HEAP_BLOCK_FREE;
    }
    heap->growable = !reserve || (flags & HEAP_GROWABLE);
    heap->explicit_locks = 0;
    heap->lock_owner = 0;
    heap->next = private_heaps;
    private_heaps = heap;
    return heap;
}

HANDLE WINAPI RtlDestroyHeap(HANDLE heap)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    await_heap_access(process_heap);
    PrivateHeap** link = find_private_heap(heap);
    if (!*link) return heap;
    if ((*link)->explicit_locks) return heap;
    *link = (*link)->next;
    for (HeapBlock* block = blocks; block; block = block->next) {
        if (block->owner == heap) {
            block->owner = NULL;
            block->size = HEAP_BLOCK_FREE;
        }
    }
    for (HeapBlock* block = blocks; block; block = block->next) coalesce_free_successors(block);
    free_heap_block(process_heap, heap);
    trim_heap(FALSE);
    return NULL;
}

ULONG WINAPI RtlGetProcessHeaps(ULONG capacity, HANDLE* output)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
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
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    if (heap != process_heap && !*find_private_heap(heap)) return FALSE;
    for (const HeapBlock* block = blocks; block; block = block->next) {
        const uintptr_t address = (uintptr_t)block;
        if ((address & 15) || wani_vm_readable(block, sizeof(*block))) return FALSE;
        if (!block->capacity || (block->capacity & 15)) return FALSE;
        if (block->size == HEAP_BLOCK_FREE) continue;
        if (wani_vm_readable(block + 1, block->capacity)) return FALSE;
        if (block->size > block->capacity) return FALSE;
        if (block + 1 == pointer) return block->owner == heap;
    }
    return pointer == NULL;
}

NTSTATUS WINAPI RtlQueryHeapInformation(HANDLE heap, HEAP_INFORMATION_CLASS kind,
    void* output, SIZE_T capacity, SIZE_T* required)
{
    if (kind != HeapCompatibilityInformation) return STATUS_INVALID_INFO_CLASS;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    if (heap != process_heap && !*find_private_heap(heap)) return STATUS_ACCESS_VIOLATION;
    if (required) *required = sizeof(ULONG);
    if (capacity < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;
    if (!output) return STATUS_ACCESS_VIOLATION;
    const ULONG standard_heap = 0;
    memcpy(output, &standard_heap, sizeof(standard_heap));
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI RtlLockHeap(HANDLE heap)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    PrivateHeap* private = heap == process_heap ? NULL : *find_private_heap(heap);
    if (heap != process_heap && !private) return FALSE;
    ULONG* count = private ? &private->explicit_locks : &process_heap_locks;
    if (*count == UINT32_MAX) __builtin_trap();
    ++*count;
    if (private) private->lock_owner = GetCurrentThreadId();
    else process_heap_owner = GetCurrentThreadId();
    return TRUE;
}

BOOLEAN WINAPI RtlSetUserValueHeap(HANDLE heap, ULONG flags, void* pointer, void* value)
{
    (void)flags;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    HeapBlock* block = find_live_block(heap, pointer, NULL);
    if (!block) return FALSE;
    block->user_value = value;
    return TRUE;
}

BOOLEAN WINAPI RtlGetUserInfoHeap(HANDLE heap, ULONG flags, void* pointer, void** value, ULONG* user_flags)
{
    (void)flags;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    HeapBlock* block = find_live_block(heap, pointer, NULL);
    if (!block) return FALSE;
    if (value) *value = block->user_value;
    if (user_flags) *user_flags = block->user_flags;
    return TRUE;
}

BOOLEAN WINAPI RtlUnlockHeap(HANDLE heap)
{
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    PrivateHeap* private = heap == process_heap ? NULL : *find_private_heap(heap);
    if (heap != process_heap && !private) return FALSE;
    ULONG* count = private ? &private->explicit_locks : &process_heap_locks;
    uint32_t* owner = private ? &private->lock_owner : &process_heap_owner;
    if (!*count || *owner != GetCurrentThreadId()) return FALSE;
    if (!--*count) {
        *owner = 0;
        __atomic_add_fetch(&heap_generation, 1, __ATOMIC_RELEASE);
        RtlWakeAddressAll(&heap_generation);
    }
    return TRUE;
}

ULONG WINAPI RtlCompactHeap(HANDLE heap, ULONG flags)
{
    if (flags & ~HEAP_NO_SERIALIZE) return 0;
    __attribute__((cleanup(unlock_heap))) WaniMutex* lock = lock_heap();
    await_heap_access(heap);
    if (heap != process_heap && !*find_private_heap(heap)) return 0;
    ULONG largest = 0;
    for (HeapBlock* block = blocks; block; block = block->next) {
        coalesce_free_successors(block);
        if (block->size == HEAP_BLOCK_FREE &&
            (block->owner == heap || (heap == process_heap && !block->owner)))
            largest = max(largest, block->capacity);
    }
    return largest;
}

NTSTATUS WINAPI RtlInitializeCriticalSectionEx(RTL_CRITICAL_SECTION* section, ULONG spin, ULONG flags)
{
    flags &= RTL_CRITICAL_SECTION_ALL_FLAG_BITS;
    if ((flags & ~(RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO | RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO)) ||
        (flags & RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO && flags & RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO))
        return STATUS_INVALID_PARAMETER;
    memset(section, 0, sizeof(*section));
    section->LockCount = -1;
    section->SpinCount = (spin & 0x00ffffff) | (flags & RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO);
    if (flags & RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO) return STATUS_SUCCESS;
    section->DebugInfo = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*section->DebugInfo));
    if (!section->DebugInfo) return STATUS_NO_MEMORY;
    section->DebugInfo->CriticalSection = section;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlInitializeCriticalSectionAndSpinCount(RTL_CRITICAL_SECTION* section, ULONG spin)
{
    return RtlInitializeCriticalSectionEx(section, spin, 0);
}

ULONG WINAPI RtlSetCriticalSectionSpinCount(RTL_CRITICAL_SECTION* section, ULONG spin)
{
    const ULONG previous = section->SpinCount & 0x00ffffff;
    section->SpinCount = (section->SpinCount & RTL_CRITICAL_SECTION_ALL_FLAG_BITS) | (spin & 0x00ffffff);
    return previous;
}

DWORD WINAPI SetCriticalSectionSpinCount(CRITICAL_SECTION* section, DWORD spin)
{
    return RtlSetCriticalSectionSpinCount(section, spin);
}

NTSTATUS WINAPI RtlInitializeCriticalSection(RTL_CRITICAL_SECTION* section)
{
    return RtlInitializeCriticalSectionEx(section, 0, 0);
}

BOOL WINAPI RtlTryEnterCriticalSection(RTL_CRITICAL_SECTION* section)
{
    const HANDLE self = (HANDLE)(uintptr_t)GetCurrentThreadId();
    if (__atomic_load_n(&section->OwningThread, __ATOMIC_RELAXED) != self) {
        LONG unlocked = -1;
        if (!__atomic_compare_exchange_n(&section->LockCount, &unlocked, 0, FALSE,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return FALSE;
        __atomic_store_n(&section->OwningThread, self, __ATOMIC_RELAXED);
    }
    ++section->RecursionCount;
    return TRUE;
}

NTSTATUS WINAPI RtlEnterCriticalSection(RTL_CRITICAL_SECTION* section)
{
    if (!RtlTryEnterCriticalSection(section)) {
        const LONG contended = 1;
        while (__atomic_exchange_n(&section->LockCount, contended, __ATOMIC_ACQUIRE) != -1) {
            if (RtlWaitOnAddress(&section->LockCount, &contended, sizeof(contended), NULL)) __builtin_trap();
        }
        __atomic_store_n(&section->OwningThread, (HANDLE)(uintptr_t)GetCurrentThreadId(), __ATOMIC_RELAXED);
        section->RecursionCount = 1;
    }
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlLeaveCriticalSection(RTL_CRITICAL_SECTION* section)
{
    if (__atomic_load_n(&section->OwningThread, __ATOMIC_RELAXED) != (HANDLE)(uintptr_t)GetCurrentThreadId())
        __builtin_trap();
    if (!--section->RecursionCount) {
        __atomic_store_n(&section->OwningThread, NULL, __ATOMIC_RELAXED);
        if (__atomic_exchange_n(&section->LockCount, -1, __ATOMIC_RELEASE) == 1)
            RtlWakeAddressSingle(&section->LockCount);
    }
    return STATUS_SUCCESS;
}
NTSTATUS WINAPI RtlDeleteCriticalSection(RTL_CRITICAL_SECTION* section)
{
    if (__atomic_load_n(&section->LockCount, __ATOMIC_RELAXED) != -1) __builtin_trap();
    if (section->DebugInfo) RtlFreeHeap(GetProcessHeap(), 0, section->DebugInfo);
    section->DebugInfo = NULL;
    return STATUS_SUCCESS;
}

void WINAPI InitializeCriticalSection(CRITICAL_SECTION* section)
{
    if (RtlInitializeCriticalSection(section)) __builtin_trap();
}

void WINAPI EnterCriticalSection(CRITICAL_SECTION* section)
{
    RtlEnterCriticalSection(section);
}

void WINAPI LeaveCriticalSection(CRITICAL_SECTION* section)
{
    RtlLeaveCriticalSection(section);
}

void WINAPI DeleteCriticalSection(CRITICAL_SECTION* section)
{
    RtlDeleteCriticalSection(section);
}

BOOL WINAPI TryEnterCriticalSection(CRITICAL_SECTION* section)
{
    return RtlTryEnterCriticalSection(section);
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

/* Each change publishes a complete environment block, so allocation failure
 * preserves the previous block. */
static RTL_CRITICAL_SECTION peb_lock = {.LockCount = -1};

void WINAPI RtlAcquirePebLock(void) { RtlEnterCriticalSection(&peb_lock); }
void WINAPI RtlReleasePebLock(void) { RtlLeaveCriticalSection(&peb_lock); }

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
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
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
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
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
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    RTL_USER_PROCESS_PARAMETERS* params = current_parameters();
    WCHAR* old = params->Environment;
    params->Environment = environment;
    if (previous) *previous = old;
    else if (old != environment) RtlDestroyEnvironment(old);
}

NTSTATUS WINAPI RtlSetEnvironmentVariable(WCHAR** environment, UNICODE_STRING* name, UNICODE_STRING* value)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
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
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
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

/* The guest namespace contains grant paths only. Devices never resolve here. */
ULONG WINAPI RtlIsDosDeviceName_U(const WCHAR* name) { (void)name; return 0; }
