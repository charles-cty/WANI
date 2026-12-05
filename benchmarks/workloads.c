/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>
#include <string.h>

#define CHECK(value) do { if (!(value)) ExitProcess(__LINE__); } while (0)
#define BUFFER_BYTES (1024u * 1024u)
#define MAX_CYCLES 65

/* All fields are uint64_t on native, wasm32 and wasm64. */
typedef struct Record {
    uint64_t version, scenario, cycle, frequency, ticks, units, checksum, valid;
} Record;
static Record records[MAX_CYCLES];
static volatile unsigned char memory[BUFFER_BYTES];
static unsigned char io_buffer[65536];
static CRITICAL_SECTION lock;
static uint64_t shared_total;
static volatile LONG turn;
typedef struct ThreadWork { unsigned begin, end, kind; uint64_t result; } ThreadWork;

static uint64_t now(void)
{
    LARGE_INTEGER result;
    CHECK(QueryPerformanceCounter(&result));
    return (uint64_t)result.QuadPart;
}
static DWORD WINAPI thread_work(void* pointer)
{
    ThreadWork* work = pointer;
    uint64_t total = 0;
    for (unsigned i = work->begin; i < work->end; ++i) {
        if (work->kind) {
            EnterCriticalSection(&lock);
            ++shared_total;
            LeaveCriticalSection(&lock);
        } else total += (uint64_t)i * i;
    }
    work->result = total;
    return 0;
}
static uint64_t parallel(unsigned count, unsigned threads, unsigned kind)
{
    HANDLE handles[4];
    ThreadWork work[4];
    shared_total = 0;
    for (unsigned i = 0; i < threads; ++i) {
        work[i].begin = count * i / threads;
        work[i].end = count * (i + 1) / threads;
        work[i].kind = kind;
        work[i].result = 0;
        handles[i] = CreateThread(NULL, 0, thread_work, &work[i], 0, NULL);
        CHECK(handles[i]);
    }
    uint64_t total = 0;
    for (unsigned i = 0; i < threads; ++i) {
        DWORD code;
        CHECK(WaitForSingleObject(handles[i], INFINITE) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(handles[i], &code) && !code && CloseHandle(handles[i]));
        total += work[i].result;
    }
    return kind ? shared_total : total;
}
static DWORD WINAPI empty_thread(void* pointer) { (void)pointer; return 42; }
static DWORD WINAPI wake_thread(void* pointer)
{
    const unsigned count = *(const unsigned*)pointer;
    for (unsigned i = 0; i < count; ++i) {
        LONG expected = 0;
        while (InterlockedCompareExchange(&turn, 0, 0) == 0)
            CHECK(WaitOnAddress(&turn, &expected, sizeof(expected), INFINITE));
        InterlockedExchange(&turn, 0);
        WakeByAddressSingle((void*)&turn);
    }
    return 0;
}
static __declspec(noinline) unsigned twice(unsigned value) { return value * 2; }
static __declspec(noinline) unsigned thrice(unsigned value) { return value * 3; }
static unsigned (*volatile operations[2])(unsigned) = {twice, thrice};

static unsigned number(const char* text)
{
    unsigned value = 0;
    CHECK(*text);
    for (; *text; ++text) {
        CHECK(*text >= '0' && *text <= '9' && value <= 400000);
        value = value * 10 + (unsigned)(*text - '0');
    }
    return value;
}

static uint64_t run(unsigned scenario, unsigned count, const char* input, const char* scratch)
{
    uint64_t total = 0;
    switch (scenario) {
    case 0: return 0;
    case 1: {
        uint32_t value = 17;
        for (unsigned i = 0; i < count; ++i) value = value * 1664525u + 1013904223u;
        return value;
    }
    case 2: {
        double value = 0;
        for (unsigned i = 0; i < count; ++i) value += i * 0.5;
        return (uint64_t)(value * 2);
    }
    case 3:
        for (unsigned i = 0; i < count; ++i) total += operations[(i % 3) == 0](i);
        return total;
    case 4:
    case 5:
        for (unsigned i = 0; i < count; ++i) {
            const unsigned index = scenario == 4 ? i % BUFFER_BYTES : (i * 65537u + 17u) % BUFFER_BYTES;
            total += memory[index];
        }
        return total;
    case 6:
        for (unsigned i = 0; i < count; ++i) total += GetCurrentThreadId() != 0;
        return total;
    case 7:
    case 8:
    case 9:
    case 18: {
        HANDLE file = CreateFileA(input, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(file != INVALID_HANDLE_VALUE);
        const DWORD block = scenario == 7 ? 64 : scenario == 9 ? 4096 : sizeof(io_buffer);
        for (unsigned i = 0; i < count; ++i) {
            LARGE_INTEGER position;
            position.QuadPart = (uint64_t)(scenario == 9 ? (i * 73u) % (BUFFER_BYTES / block) :
                i % (BUFFER_BYTES / block)) * block;
            DWORD bytes;
            CHECK(SetFilePointerEx(file, position, NULL, FILE_BEGIN));
            CHECK(ReadFile(file, io_buffer, block, &bytes, NULL) && bytes == block);
            if (scenario == 18) {
                /* A text histogram combines broker I/O, branches and scattered updates. */
                unsigned histogram[256] = {0};
                for (DWORD j = 0; j < bytes; ++j) ++histogram[io_buffer[j]];
                for (unsigned j = 0; j < 256; ++j) total += (uint64_t)histogram[j] * j;
            } else {
                for (DWORD j = 0; j < bytes; ++j) total += io_buffer[j];
            }
        }
        CHECK(CloseHandle(file));
        return total;
    }
    case 10: {
        HANDLE file = CreateFileA(input, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(file != INVALID_HANDLE_VALUE);
        HANDLE mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
        CHECK(mapping);
        const volatile unsigned char* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        CHECK(view);
        for (unsigned i = 0; i < count; ++i) total += view[i % BUFFER_BYTES];
        CHECK(UnmapViewOfFile((const void*)view) && CloseHandle(mapping) && CloseHandle(file));
        return total;
    }
    case 11:
    case 19:
        for (unsigned i = 0; i < count; ++i) {
            const SIZE_T size = 1024u * 1024u + (i % 7) * 4096u;
            unsigned char* pointer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
            CHECK(pointer && !pointer[0] && !pointer[size - 1]);
            pointer[0] = 37;
            pointer[size - 1] = 71;
            total += pointer[0] + pointer[size - 1];
            CHECK(HeapFree(GetProcessHeap(), 0, pointer));
        }
        if (scenario == 19) Sleep(100);
        return total;
    case 12: return parallel(count, 1, 0);
    case 13: return parallel(count, 2, 0);
    case 14: return parallel(count, 4, 0);
    case 15:
        for (unsigned i = 0; i < count; ++i) {
            HANDLE thread = CreateThread(NULL, 0, empty_thread, NULL, 0, NULL);
            DWORD code;
            CHECK(thread && WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0);
            CHECK(GetExitCodeThread(thread, &code) && code == 42 && CloseHandle(thread));
            total += code;
        }
        return total;
    case 16:
        for (unsigned i = 0; i < count; ++i) { EnterCriticalSection(&lock); ++total; LeaveCriticalSection(&lock); }
        return total;
    case 17: return parallel(count, 4, 1);
    case 20:
    case 21: {
        HANDLE file = CreateFileA(scratch, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(file != INVALID_HANDLE_VALUE);
        const DWORD block = scenario == 20 ? 64 : sizeof(io_buffer);
        for (unsigned i = 0; i < count; ++i) {
            DWORD written;
            CHECK(WriteFile(file, io_buffer, block, &written, NULL) && written == block);
            total += written;
        }
        CHECK(CloseHandle(file));
        return total;
    }
    case 22:
        for (unsigned i = 0; i < count; ++i) {
            WIN32_FILE_ATTRIBUTE_DATA info;
            CHECK(GetFileAttributesExA(input, GetFileExInfoStandard, &info));
            total += ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
        }
        return total;
    case 23: {
        InterlockedExchange(&turn, 0);
        HANDLE thread = CreateThread(NULL, 0, wake_thread, &count, 0, NULL);
        CHECK(thread);
        for (unsigned i = 0; i < count; ++i) {
            InterlockedExchange(&turn, 1);
            WakeByAddressSingle((void*)&turn);
            LONG expected = 1;
            while (InterlockedCompareExchange(&turn, 0, 0) == 1)
                CHECK(WaitOnAddress(&turn, &expected, sizeof(expected), INFINITE));
        }
        DWORD code;
        CHECK(WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(thread, &code) && !code && CloseHandle(thread));
        return count;
    }
    default: CHECK(0); return 0;
    }
}

int main(int argc, char** argv)
{
    CHECK(argc == 7);
    const unsigned scenario = number(argv[1]);
    const unsigned count = number(argv[2]);
    const unsigned cycles = number(argv[3]);
    CHECK(scenario < 24 && count && count <= 4000000 && cycles >= 2 && cycles <= MAX_CYCLES);
    LARGE_INTEGER frequency;
    CHECK(QueryPerformanceFrequency(&frequency));
    InitializeCriticalSection(&lock);
    if (scenario == 4 || scenario == 5)
        for (unsigned i = 0; i < BUFFER_BYTES; ++i) memory[i] = (unsigned char)(i % 251);
    if (scenario == 20 || scenario == 21)
        for (unsigned i = 0; i < sizeof(io_buffer); ++i) io_buffer[i] = (unsigned char)(i % 251);
    for (unsigned cycle = 0; cycle < cycles; ++cycle) {
        Record* record = &records[cycle];
        record->version = 1;
        record->scenario = scenario;
        record->cycle = cycle;
        record->frequency = (uint64_t)frequency.QuadPart;
        record->units = count;
        const uint64_t start = now();
        record->checksum = run(scenario, count, argv[4], argv[6]);
        record->ticks = now() - start;
        record->valid = 1;
    }
    DeleteCriticalSection(&lock);
    HANDLE output = CreateFileA(argv[5], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD bytes;
    CHECK(output != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(output, records, cycles * sizeof(Record), &bytes, NULL) && bytes == cycles * sizeof(Record));
    CHECK(CloseHandle(output));
    return 0;
}
