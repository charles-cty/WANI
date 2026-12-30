/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include "../src/common/guest_abi.h"

#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)
#define MIB (1024u * 1024u)

static SIZE_T committed_bytes(void)
{
    VM_COUNTERS_EX counters;
    if (NtQueryInformationProcess(GetCurrentProcess(), ProcessVmCounters,
            &counters, sizeof(counters), NULL)) __builtin_trap();
    /* WANI reports guest commitment here, not the Windows resident set. */
    return counters.PrivateUsage;
}

static SIZE_T budget_bytes(void)
{
    wani_memory_usage usage;
    if (wani_get_memory_usage(&usage)) __builtin_trap();
    return usage.limit_bytes;
}

static void mark(unsigned char* data, SIZE_T size, unsigned char value)
{
    for (SIZE_T offset = 0; offset < size; offset += 4096) data[offset] = value;
    if (size) data[size - 1] = value;
}

static BOOL preserved(const unsigned char* data, SIZE_T old_size, SIZE_T new_size, unsigned char value)
{
    const SIZE_T common = old_size < new_size ? old_size : new_size;
    for (SIZE_T offset = 0; offset < common; offset += 4096)
        if (data[offset] != value) return FALSE;
    return !old_size || old_size > new_size || data[old_size - 1] == value;
}

static int release_and_shrink(void)
{
    HANDLE heap = GetProcessHeap();
    const SIZE_T baseline = committed_bytes();
    const size_t linear = __builtin_wasm_memory_size(0);
    unsigned char* data = HeapAlloc(heap, 0, 4 * MIB);
    CHECK(data);
    mark(data, 4 * MIB, 71);
    CHECK(committed_bytes() >= baseline + 4 * MIB);
    CHECK(HeapFree(heap, 0, data));
    if (sizeof(void*) == 8) {
        CHECK(committed_bytes() < baseline + MIB);
        CHECK(__builtin_wasm_memory_size(0) == linear);
    }
    /* The oversized tail exceeds the reuse cache even after a second use. */
    data = HeapAlloc(heap, 0, 12 * MIB);
    CHECK(data);
    mark(data, 12 * MIB, 93);
    const size_t high_water = __builtin_wasm_memory_size(0);
    CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, data, 4097) == data);
    CHECK(HeapSize(heap, 0, data) == 4097 && data[0] == 93 && data[4096] == 93);
    if (sizeof(void*) == 8) {
        MEMORY_BASIC_INFORMATION info;
        CHECK(VirtualQuery(data + 65536, &info, sizeof(info)) && info.State == MEM_RESERVE);
        CHECK(committed_bytes() < baseline + MIB);
    }
    unsigned char* reused = HeapAlloc(heap, HEAP_ZERO_MEMORY, 2 * MIB);
    CHECK(reused);
    for (SIZE_T offset = 0; offset < 2 * MIB; offset += 4096) CHECK(!reused[offset]);
    CHECK(!reused[2 * MIB - 1] && data[4096] == 93);
    CHECK(__builtin_wasm_memory_size(0) == high_water);
    CHECK(HeapValidate(heap, 0, NULL));
    CHECK(HeapFree(heap, 0, reused) && HeapFree(heap, 0, data));
    return 0;
}

static int fixed_capacity(void)
{
    const SIZE_T baseline = committed_bytes();
    HANDLE heap = HeapCreate(0, 0, 8 * MIB);
    CHECK(heap);
    if (sizeof(void*) == 8) CHECK(committed_bytes() < baseline + MIB);
    for (unsigned cycle = 0; cycle < 4; ++cycle) {
        unsigned char* data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 7 * MIB);
        CHECK(data && !data[0] && !data[7 * MIB - 1]);
        mark(data, 7 * MIB, 137);
        CHECK(!HeapAlloc(heap, 0, 2 * MIB));
        CHECK(preserved(data, 7 * MIB, 7 * MIB, 137));
        CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, data, 4095) == data);
        CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, data, 7 * MIB) == data);
        CHECK(data[0] == 137 && !data[4095] && !data[7 * MIB - 1]);
        CHECK(HeapFree(heap, 0, data) && HeapValidate(heap, 0, NULL));
        if (sizeof(void*) == 8) CHECK(committed_bytes() < baseline + MIB);
    }
    CHECK(HeapDestroy(heap));
    return 0;
}

static int shared_arena(void)
{
    HANDLE process = GetProcessHeap();
    unsigned char* anchor = HeapAlloc(process, 0, 2 * MIB);
    CHECK(anchor);
    anchor[0] = 173;
    CHECK(HeapReAlloc(process, 0, anchor, 17) == anchor);
    HANDLE first = HeapCreate(0, 0, 0);
    HANDLE second = HeapCreate(0, 0, 0);
    CHECK(first && second);
    unsigned char* a = HeapAlloc(first, 0, 131073);
    unsigned char* b = HeapAlloc(second, 0, 131073);
    CHECK(a && b);
    mark(b, 131073, 211);
    MEMORY_BASIC_INFORMATION anchor_info, a_info, b_info;
    CHECK(VirtualQuery(anchor, &anchor_info, sizeof(anchor_info)));
    CHECK(VirtualQuery(a, &a_info, sizeof(a_info)) && VirtualQuery(b, &b_info, sizeof(b_info)));
    CHECK(a_info.AllocationBase == anchor_info.AllocationBase &&
        b_info.AllocationBase == anchor_info.AllocationBase);
    CHECK(HeapDestroy(first));
    CHECK(anchor[0] == 173 && preserved(b, 131073, 131073, 211));
    CHECK(HeapValidate(process, 0, anchor) && HeapValidate(second, 0, b));
    CHECK(HeapDestroy(second) && anchor[0] == 173);
    CHECK(HeapFree(process, 0, anchor));
    return 0;
}

static int interleaved_allocations(void)
{
    const SIZE_T sizes[] = {0, 1, 15, 16, 17, 4095, 4096, 4097, 65535, 65536, 65537, 524289};
    unsigned char* live[24] = {0};
    SIZE_T lengths[24] = {0};
    HANDLE heap = GetProcessHeap();
    uint32_t random = 1729;
    for (unsigned step = 0; step < 800; ++step) {
        random = random * 1664525u + 1013904223u;
        const unsigned slot = (random >> 16) % 24;
        const SIZE_T size = sizes[(random >> 8) % ARRAYSIZE(sizes)];
        const unsigned char value = slot * 7 + 19;
        if (!live[slot]) {
            live[slot] = HeapAlloc(heap, 0, size);
            CHECK(live[slot]);
            lengths[slot] = size;
        } else {
            CHECK(preserved(live[slot], lengths[slot], lengths[slot], value));
            if (random & 1) {
                CHECK(HeapFree(heap, 0, live[slot]));
                live[slot] = NULL;
                continue;
            }
            unsigned char* resized = HeapReAlloc(heap, HEAP_ZERO_MEMORY, live[slot], size);
            CHECK(resized && preserved(resized, lengths[slot], size, value));
            for (SIZE_T offset = lengths[slot]; offset < size; offset += 4096) CHECK(!resized[offset]);
            if (size > lengths[slot]) CHECK(!resized[size - 1]);
            live[slot] = resized;
            lengths[slot] = size;
        }
        mark(live[slot], lengths[slot], value);
        CHECK(HeapSize(heap, 0, live[slot]) == lengths[slot]);
        if (!(step % 17)) CHECK(HeapValidate(heap, 0, NULL));
    }
    for (unsigned slot = 0; slot < 24; ++slot) {
        if (!live[slot]) continue;
        CHECK(preserved(live[slot], lengths[slot], lengths[slot], slot * 7 + 19));
        CHECK(HeapFree(heap, 0, live[slot]));
    }
    return 0;
}

static int quota_recovery(void)
{
    HANDLE heap = GetProcessHeap();
    unsigned char* cached[3];
    for (unsigned i = 0; i < 3; ++i) {
        cached[i] = HeapAlloc(heap, 0, 48 * 1024);
        CHECK(cached[i]);
        mark(cached[i], 48 * 1024, 31);
    }
    for (unsigned i = 0; i < 3; ++i) CHECK(HeapFree(heap, 0, cached[i]));
    const SIZE_T bytes = (budget_bytes() - committed_bytes()) & ~(SIZE_T)65535;
    void* blocker = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blocker);
    /* No individual cached block fits. Recovery must return backing before
     * the VM manager can commit the new allocation. */
    unsigned char* data = HeapAlloc(heap, 0, 96 * 1024);
    CHECK(data);
    mark(data, 96 * 1024, 59);
    CHECK(!HeapReAlloc(heap, 0, data, 2 * MIB));
    CHECK(HeapSize(heap, 0, data) == 96 * 1024 && preserved(data, 96 * 1024, 96 * 1024, 59));
    CHECK(VirtualFree(blocker, 0, MEM_RELEASE));
    unsigned char* grown = HeapReAlloc(heap, HEAP_ZERO_MEMORY, data, 2 * MIB);
    CHECK(grown && preserved(grown, 96 * 1024, 2 * MIB, 59) && !grown[2 * MIB - 1]);
    CHECK(HeapFree(heap, 0, grown));

    HANDLE fixed = HeapCreate(0, 0, 4 * MIB);
    CHECK(fixed);
    data = HeapAlloc(fixed, 0, 65537);
    CHECK(data);
    mark(data, 65537, 113);
    blocker = VirtualAlloc(NULL, (budget_bytes() - committed_bytes()) & ~(SIZE_T)65535,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blocker);
    CHECK(!HeapAlloc(fixed, 0, MIB));
    CHECK(!HeapReAlloc(fixed, HEAP_REALLOC_IN_PLACE_ONLY, data, MIB));
    CHECK(HeapSize(fixed, 0, data) == 65537);
    CHECK(HeapValidate(fixed, 0, NULL) && preserved(data, 65537, 65537, 113));
    CHECK(VirtualFree(blocker, 0, MEM_RELEASE));
    CHECK(HeapReAlloc(fixed, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, data, MIB) == data);
    CHECK(preserved(data, 65537, MIB, 113) && !data[MIB - 1]);
    grown = HeapAlloc(fixed, HEAP_ZERO_MEMORY, 2 * MIB);
    CHECK(grown && !grown[0] && !grown[2 * MIB - 1] && data[65536] == 113);
    CHECK(HeapDestroy(fixed));
    return 0;
}

static int bounded_sparse_cache(void)
{
    if (sizeof(void*) == 4) return 0;
    HANDLE heap = GetProcessHeap();
    const SIZE_T baseline = committed_bytes();
    unsigned char* allocations[40];
    uintptr_t addresses[40];
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        for (unsigned i = 0; i < ARRAYSIZE(allocations); ++i) {
            allocations[i] = HeapAlloc(heap, 0, MIB);
            CHECK(allocations[i]);
            allocations[i][0] = i + 11;
            allocations[i][MIB - 1] = i + 19;
            addresses[i] = (uintptr_t)allocations[i];
        }
        for (unsigned i = 0; i < ARRAYSIZE(allocations); ++i) {
            CHECK(allocations[i][0] == i + 11 && allocations[i][MIB - 1] == i + 19);
            CHECK(HeapFree(heap, 0, allocations[i]));
        }
        CHECK(committed_bytes() < baseline + 9 * MIB);
        unsigned retained = 0, released = 0;
        for (unsigned i = 0; i < ARRAYSIZE(addresses); ++i) {
            MEMORY_BASIC_INFORMATION info;
            CHECK(VirtualQuery((void*)(addresses[i] + 65536), &info, sizeof(info)));
            if (info.State == MEM_RESERVE || info.State == MEM_COMMIT) ++retained;
            else if (info.State == MEM_FREE) ++released;
            else CHECK(FALSE);
        }
        /* The cache retains some reservations for reuse, but evicts excess
         * arenas. Guest commitment must remain low across both bursts. */
        CHECK(retained && released);
        CHECK(HeapValidate(heap, 0, NULL));
    }
    return 0;
}

static int reused_backing(void)
{
    if (sizeof(void*) == 4) return 0;
    const SIZE_T limit = budget_bytes();
    const SIZE_T cache_bound = limit / 8 < 8 * MIB ? limit / 8 : 8 * MIB;
    const SIZE_T bytes = limit / 32 < 2 * MIB ? limit / 32 : 2 * MIB;
    const SIZE_T baseline = committed_bytes();
    HANDLE heap = GetProcessHeap();
    unsigned char* blocks[12];
    for (unsigned cycle = 0; cycle < 4; ++cycle) {
        for (unsigned i = 0; i < ARRAYSIZE(blocks); ++i) {
            blocks[i] = HeapAlloc(heap, HEAP_ZERO_MEMORY, bytes);
            CHECK(blocks[i]);
            for (SIZE_T offset = 0; offset < bytes; offset += 4096) CHECK(!blocks[i][offset]);
            CHECK(!blocks[i][bytes - 1]);
            mark(blocks[i], bytes, i + 71);
        }
        for (unsigned i = 0; i < ARRAYSIZE(blocks); ++i) {
            CHECK(preserved(blocks[i], bytes, bytes, i + 71));
            CHECK(HeapFree(heap, 0, blocks[i]));
        }
        const SIZE_T retained = committed_bytes();
        CHECK(retained < baseline + cache_bound + MIB);
        if (!cycle) CHECK(retained < baseline + MIB);
        else CHECK(retained > baseline + bytes);
    }
    CHECK(HeapValidate(heap, 0, NULL));
    /* Fill the remaining quota outside the heap. A larger request cannot fit
     * any cached block and must release warm backing before it can succeed. */
    const SIZE_T available = (limit - committed_bytes()) & ~(SIZE_T)65535;
    void* blocker = VirtualAlloc(NULL, available, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blocker);
    const SIZE_T requested = bytes + bytes / 2;
    unsigned char* recovered = HeapAlloc(heap, HEAP_ZERO_MEMORY, requested);
    CHECK(recovered && !recovered[0] && !recovered[requested - 1]);
    CHECK(HeapFree(heap, 0, recovered) && VirtualFree(blocker, 0, MEM_RELEASE));
    return 0;
}

static int exact_commit_budget(void)
{
    HANDLE heap = GetProcessHeap();
    unsigned char* data = HeapAlloc(heap, 0, 4 * MIB);
    CHECK(data && HeapFree(heap, 0, data));
    const SIZE_T available = budget_bytes() - committed_bytes();
    const SIZE_T leave = 4 * MIB + 5 * 4096;
    CHECK(available > leave);
    void* blocker = VirtualAlloc(NULL, available, MEM_RESERVE, PAGE_READWRITE);
    CHECK(blocker && VirtualAlloc(blocker, available - leave, MEM_COMMIT, PAGE_READWRITE) == blocker);
    /* The requested payload and new header fit. Committing the entire spare
     * arena tail would exceed the remaining budget. */
    data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 4 * MIB + 4 * 4096);
    CHECK(data && !data[0] && !data[4 * MIB + 4 * 4096 - 1]);
    CHECK(HeapFree(heap, 0, data) && VirtualFree(blocker, 0, MEM_RELEASE));
    return 0;
}

static int external_pressure(void)
{
    HANDLE heap = GetProcessHeap();
    const SIZE_T baseline = committed_bytes();
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        unsigned char* data = HeapAlloc(heap, 0, 4 * MIB);
        CHECK(data);
        mark(data, 4 * MIB, 173);
        CHECK(HeapFree(heap, 0, data));
    }
    const SIZE_T bytes = (budget_bytes() - baseline) & ~(SIZE_T)65535;
    void* external = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(external && VirtualFree(external, 0, MEM_RELEASE));
    unsigned char* data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 4 * MIB);
    CHECK(data);
    for (SIZE_T i = 0; i < 4 * MIB; ++i) CHECK(data[i] == 0);
    CHECK(HeapFree(heap, 0, data));
    const size_t before = __builtin_wasm_memory_size(0);
    CHECK(__builtin_wasm_memory_grow(0, 61 * MIB / 65536) == before);
    CHECK(__builtin_wasm_memory_size(0) == before + 61 * MIB / 65536);
    CHECK(HeapValidate(heap, 0, NULL));
    return 0;
}

static int private_reservation(void)
{
    const SIZE_T baseline = committed_bytes();
    HANDLE heap = HeapCreate(0, 65536, 32 * MIB);
    CHECK(heap && committed_bytes() < baseline + MIB);
    unsigned char* data = HeapAlloc(heap, 0, 2 * MIB);
    CHECK(data);
    mark(data, 2 * MIB, 71);
    CHECK(!HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, data, 9 * MIB));
    CHECK(preserved(data, 2 * MIB, 2 * MIB, 71));
    CHECK(HeapFree(heap, 0, data));
    data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 3 * MIB);
    CHECK(data && !data[0] && !data[3 * MIB - 1]);
    CHECK(HeapDestroy(heap));
    return 0;
}

static int memory_probes(void)
{
    CHECK(IsBadStringPtrA(NULL, 0) && IsBadStringPtrW(NULL, 0));
    CHECK(!IsBadStringPtrA("text", 0) && !IsBadStringPtrW(L"text", 0));
    CHECK(!IsBadStringPtrA("text", 4) && !IsBadStringPtrW(L"text", 4));
    HLOCAL fixed = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 16);
    CHECK(fixed && LocalLock(fixed) == fixed && !LocalFree(fixed));
    const uintptr_t invalid = ~(uintptr_t)0;
    CHECK(IsBadStringPtrA((const char*)invalid, 1));
    CHECK(IsBadStringPtrW((const WCHAR*)(invalid - 1), 1));
    CHECK(!LocalLock((HLOCAL)(invalid & ~(uintptr_t)15)));
    if (sizeof(void*) == 8) {
        char* page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(page);
        WCHAR* wide = (WCHAR*)(page + 4096 - sizeof(WCHAR));
        *wide = 0;
        CHECK(!IsBadStringPtrW(wide, 2));
        *wide = 1;
        CHECK(!IsBadStringPtrW(wide, 1) && IsBadStringPtrW(wide, 2));
        page[4095] = 0;
        CHECK(!IsBadStringPtrA(page + 4095, 2));
        page[4095] = 1;
        CHECK(!IsBadStringPtrA(page + 4095, 1) && IsBadStringPtrA(page + 4095, 2));
        DWORD previous;
        CHECK(VirtualProtect(page, 4096, PAGE_NOACCESS, &previous));
        CHECK(IsBadStringPtrA(page, 1) && IsBadStringPtrW((const WCHAR*)page, 1));
        CHECK(!LocalLock(page));
        CHECK(VirtualFree(page, 0, MEM_RELEASE));
    }
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && argv[1][0] == 'p') return private_reservation();
    if (argc == 2 && argv[1][0] == 'x') return external_pressure();
    if (argc == 2 && argv[1][0] == 'q') return quota_recovery();
    if (argc == 2 && argv[1][0] == 'r') return reused_backing();
    if (argc == 2 && argv[1][0] == 'e') return exact_commit_budget();
    int error = memory_probes();
    if (!error) error = release_and_shrink();
    if (!error) error = fixed_capacity();
    if (!error) error = shared_arena();
    if (!error) error = interleaved_allocations();
    if (!error) error = bounded_sparse_cache();
    return error;
}
