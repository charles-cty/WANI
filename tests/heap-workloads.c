/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>

#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)
#define MIB (1024u * 1024u)
#define CYCLES 16
#define SLOTS 32

/* Keep this record layout in sync with heap-benchmark.ps1. Times are QPC ticks.
 * Commitment is WANI accounting, not the native resident working set. */
typedef struct Record {
    uint64_t version, scenario, cycle, frequency;
    uint64_t before, allocated, resized, released, live_bytes;
    uint64_t allocation_ticks, touch_ticks, resize_ticks, free_ticks;
    uint64_t failures, operations, checksum;
} Record;
static Record records[CYCLES];

static uint64_t now(void)
{
    LARGE_INTEGER value;
    if (!QueryPerformanceCounter(&value)) __builtin_trap();
    return value.QuadPart;
}

static SIZE_T committed(void)
{
    VM_COUNTERS_EX counters;
    if (NtQueryInformationProcess(GetCurrentProcess(), ProcessVmCounters,
            &counters, sizeof(counters), NULL)) __builtin_trap();
    return counters.PrivateUsage;
}

static unsigned char pattern(unsigned slot, SIZE_T offset)
{
    return (unsigned char)(slot * 19 + offset / 4096 * 7 + 31);
}

static void touch(unsigned char* pointer, SIZE_T size, unsigned slot, BOOL full)
{
    const SIZE_T stride = full ? 1 : 4096;
    for (SIZE_T i = 0; i < size; i += stride) pointer[i] = pattern(slot, i);
    pointer[size - 1] = pattern(slot, size - 1);
}

static BOOL verify(const unsigned char* pointer, SIZE_T size, unsigned slot, BOOL full)
{
    const SIZE_T stride = full ? 1 : 4096;
    for (SIZE_T i = 0; i < size; i += stride)
        if (pointer[i] != pattern(slot, i)) return FALSE;
    return pointer[size - 1] == pattern(slot, size - 1);
}

static int run(unsigned scenario)
{
    HANDLE process = GetProcessHeap();
    unsigned char* pointers[SLOTS] = {0};
    SIZE_T sizes[SLOTS] = {0};
    LARGE_INTEGER frequency;
    CHECK(QueryPerformanceFrequency(&frequency));
    void* blocker = NULL;
    if (scenario == 9) {
        MEMORYSTATUSEX memory = {.dwLength = sizeof(memory)};
        CHECK(GlobalMemoryStatusEx(&memory) && memory.ullAvailPhys > 8 * MIB);
        SIZE_T bytes = ((SIZE_T)memory.ullAvailPhys - 8 * MIB) & ~(SIZE_T)65535;
        blocker = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(blocker);
    }
    for (unsigned cycle = 0; cycle < CYCLES; ++cycle) {
        Record* record = &records[cycle];
        *record = (Record){.version = 1, .scenario = scenario, .cycle = cycle,
            .frequency = frequency.QuadPart, .before = committed()};
        HANDLE heap = process;
        uint64_t start = now();
        if (scenario == 7) {
            heap = HeapCreate(0, 0, 0);
            CHECK(heap);
        }
        unsigned count = scenario == 2 ? 1 : scenario == 9 ? 12 : SLOTS;
        if (scenario == 8) {
            for (unsigned i = 0; i < 20000; ++i) {
                unsigned char* a = HeapAlloc(heap, 0, 32);
                unsigned char* b = HeapAlloc(heap, 0, 33);
                CHECK(a && b);
                a[31] = 71;
                b[32] = 93;
                CHECK(a[31] == 71 && b[32] == 93);
                CHECK(HeapFree(heap, 0, b) && HeapFree(heap, 0, a));
            }
            record->allocation_ticks = now() - start;
            record->operations = 80000;
            record->allocated = record->resized = record->released = committed();
            continue;
        }
        for (unsigned i = 0; i < count; ++i) {
            if (pointers[i]) continue;
            sizes[i] = scenario == 2 ? 4 * MIB : scenario == 9 ? MIB : (i + 1) * 32768;
            /* Nonuniform sizes change every cycle while even slots survive. */
            if (scenario == 6) sizes[i] = (1 + (i * 17 + cycle * 13) % 32) * 32768 + (i % 3);
            pointers[i] = HeapAlloc(heap, scenario == 4 ? HEAP_ZERO_MEMORY : 0, sizes[i]);
            ++record->operations;
            if (!pointers[i]) {
                CHECK(scenario == 9);
                ++record->failures;
            }
        }
        record->allocation_ticks = now() - start;
        record->allocated = committed();
        for (unsigned i = 0; i < count; ++i) {
            if (!pointers[i]) continue;
            record->live_bytes += sizes[i];
            if (scenario == 4) {
                for (SIZE_T offset = 0; offset < sizes[i]; ++offset) CHECK(!pointers[i][offset]);
            }
            if (scenario == 6 && cycle && !(i & 1)) CHECK(verify(pointers[i], sizes[i], i, FALSE));
        }
        start = now();
        if (scenario != 3)
            for (unsigned i = 0; i < count; ++i)
                if (pointers[i]) touch(pointers[i], sizes[i], i, scenario == 5);
        record->touch_ticks = now() - start;
        /* Check every touched location outside the timing interval. */
        for (unsigned i = 0; i < count; ++i) {
            if (!pointers[i] || scenario == 3) continue;
            CHECK(verify(pointers[i], sizes[i], i, scenario == 5));
            record->checksum += pointers[i][0] + pointers[i][sizes[i] - 1];
        }
        start = now();
        if (scenario == 0) {
            for (unsigned i = 0; i < count; ++i) {
                CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, pointers[i], 65) == pointers[i]);
                CHECK(pointers[i][0] == pattern(i, 0));
                ++record->operations;
            }
        }
        record->resize_ticks = now() - start;
        record->resized = committed();
        start = now();
        if (scenario == 7) {
            CHECK(HeapDestroy(heap));
            for (unsigned i = 0; i < count; ++i) pointers[i] = NULL;
            ++record->operations;
        } else {
            /* Permute release order to expose neighbor and survivor handling. */
            for (unsigned n = 0; n < count; ++n) {
                const unsigned i = scenario == 6 ? (n * 13) % count : n;
                if (!pointers[i] || (scenario == 6 && cycle + 1 < CYCLES && !(i & 1))) continue;
                CHECK(HeapFree(heap, 0, pointers[i]));
                pointers[i] = NULL;
                ++record->operations;
            }
        }
        record->free_ticks = now() - start;
        record->released = committed();
        CHECK(HeapValidate(process, 0, NULL));
        if (scenario == 9) CHECK(record->failures && record->failures < count);
    }
    if (blocker) CHECK(VirtualFree(blocker, 0, MEM_RELEASE));
    HANDLE output = CreateFileW(L"output\\heap-workloads.bin", GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written;
    CHECK(output != INVALID_HANDLE_VALUE && WriteFile(output, records, sizeof(records), &written, NULL));
    CHECK(written == sizeof(records) && CloseHandle(output));
    return 0;
}

int main(int argc, char** argv)
{
    if (argc != 2 || argv[1][0] < '0' || argv[1][0] > '9' || argv[1][1]) return 1;
    return run((unsigned)(argv[1][0] - '0'));
}
