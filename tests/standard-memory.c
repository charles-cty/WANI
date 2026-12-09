/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>

enum { growth_count = 48 };
static LONG begin_growth;
static unsigned char* guest_ranges[growth_count];

static DWORD WINAPI grow_memory(void* unused)
{
    (void)unused;
    while (!__atomic_load_n(&begin_growth, __ATOMIC_ACQUIRE)) SwitchToThread();
    for (unsigned i = 0; i < growth_count; ++i) {
        const size_t previous = __builtin_wasm_memory_grow(0, 1);
        if (previous == (size_t)-1) return 1;
        guest_ranges[i] = (unsigned char*)(uintptr_t)(previous * 65536);
        guest_ranges[i][0] = 73;
        guest_ranges[i][65535] = 149;
        SwitchToThread();
    }
    return 0;
}

static int concurrent_growth(void)
{
    HANDLE thread = CreateThread(NULL, 0, grow_memory, NULL, 0, NULL);
    if (!thread) return 20;
    unsigned char* host_ranges[growth_count];
    __atomic_store_n(&begin_growth, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < growth_count; ++i) {
        host_ranges[i] = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!host_ranges[i]) return 21;
        host_ranges[i][0] = 31;
        host_ranges[i][65535] = 211;
        SwitchToThread();
    }
    DWORD code = 99;
    if (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &code) || code || !CloseHandle(thread)) return 22;
    for (unsigned i = 0; i < growth_count; ++i) {
        if (host_ranges[i][0] != 31 || host_ranges[i][65535] != 211 ||
            guest_ranges[i][0] != 73 || guest_ranges[i][65535] != 149) return 23;
        for (unsigned j = 0; j < growth_count; ++j)
            if (host_ranges[i] == guest_ranges[j]) return 24;
        if (!VirtualFree(host_ranges[i], 0, MEM_RELEASE)) return 25;
    }
    return 0;
}

static int section_views(void)
{
    const DWORD sizes[] = {1, 4095, 4096, 4097, 65535, 65536, 65537, 131073};
    for (unsigned cycle = 0; cycle < sizeof(sizes) / sizeof(sizes[0]); ++cycle) {
        const DWORD last = sizes[cycle] - 1;
        HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizes[cycle], NULL);
        if (!section) return 8;
        unsigned char* mapped = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
        unsigned char* alias = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
        const unsigned char* readonly = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
        if (!mapped || !alias || !readonly || !CloseHandle(section) || mapped[last] || alias[last]) return 8;
        MEMORY_BASIC_INFORMATION info;
        if (!VirtualQuery(mapped + last, &info, sizeof(info)) || info.Type != MEM_MAPPED ||
            info.BaseAddress != mapped || info.RegionSize != ((sizes[cycle] + 4095u) & ~4095u)) return 8;
        mapped[last] = 0xa7;
        if (alias[last] != 0xa7 || readonly[last] != 0xa7) return 8;
        if (!VirtualQuery(readonly, &info, sizeof(info)) || info.Protect != PAGE_READONLY) return 8;
        if (!UnmapViewOfFile(readonly)) return 8;
        const size_t mapped_size = __builtin_wasm_memory_size(0);
        if (!UnmapViewOfFile(mapped) || __builtin_wasm_memory_size(0) != mapped_size || mapped[last]) return 8;
        if (!VirtualQuery(mapped, &info, sizeof(info)) || info.Type != MEM_PRIVATE) return 8;
        if (alias[last] != 0xa7 || !UnmapViewOfFile(alias) || alias[last]) return 8;
    }
    return 0;
}

static int memory_quota(void)
{
    const size_t limit = 8 * 1024 * 1024 / 65536;
    const size_t initial = __builtin_wasm_memory_size(0);
    if (initial >= limit) return 30;
    if (__builtin_wasm_memory_grow(0, limit - initial + 1) != (size_t)-1 ||
        __builtin_wasm_memory_size(0) != initial) return 31;
    if (__builtin_wasm_memory_grow(0, limit - initial) != initial ||
        __builtin_wasm_memory_size(0) != limit) return 32;
    if (__builtin_wasm_memory_grow(0, 1) != (size_t)-1) return 33;
    unsigned char* last = (unsigned char*)(uintptr_t)(limit * 65536 - 1);
    *last = 0xa7;
    if (VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) ||
        __builtin_wasm_memory_size(0) != limit || *last != 0xa7) return 34;
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && argv[1][0] == 'q') return memory_quota();
    const size_t initial = __builtin_wasm_memory_size(0);
    unsigned char* first = VirtualAlloc(NULL, 65537, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!first || (uintptr_t)first < initial * 65536 || first[0] || first[65536]) return 1;
    first[0] = 19;
    first[65536] = 71;
    const size_t grown = __builtin_wasm_memory_size(0);
    if (grown <= initial) return 2;
    DWORD previous = 0x1234;
    if (VirtualProtect(first, 4096, PAGE_READONLY, &previous) ||
        GetLastError() != ERROR_NOT_SUPPORTED || previous != 0x1234) return 3;
    if (VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS) || GetLastError() != ERROR_NOT_SUPPORTED) return 4;
    if (VirtualAlloc(first, 4096, MEM_COMMIT, PAGE_READWRITE) || GetLastError() != ERROR_NOT_SUPPORTED) return 5;
    if (VirtualAlloc((void*)(uintptr_t)1, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) ||
        GetLastError() != ERROR_INVALID_ADDRESS) return 16;
    if (VirtualAlloc((void*)(uintptr_t)0x40000000, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) ||
        GetLastError() != ERROR_INVALID_ADDRESS) return 17;
    if (VirtualFree(first, 4096, MEM_DECOMMIT) || GetLastError() != ERROR_NOT_SUPPORTED) return 6;
    if (VirtualLock(first, 4096) || GetLastError() != ERROR_NOT_SUPPORTED) return 7;
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(first + 65536, &info, sizeof(info)) || info.State != MEM_COMMIT ||
        info.Protect != PAGE_READWRITE || info.AllocationBase != first) return 9;
    if (!VirtualFree(first, 0, MEM_RELEASE) || __builtin_wasm_memory_size(0) != grown) return 10;
    if (*(volatile unsigned char*)first != 19) return 11;
    unsigned char* reused = VirtualAlloc(NULL, 65537, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (reused != first || reused[0] || reused[65536] || __builtin_wasm_memory_size(0) != grown) return 12;
    if (__builtin_wasm_memory_grow(0, 1) != grown) return 13;
    unsigned char* tail = (unsigned char*)(uintptr_t)(grown * 65536);
    tail[0] = 83;
    unsigned char* next = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!next || next <= tail || tail[0] != 83 || first[65536]) return 14;
    if (!VirtualQuery(tail, &info, sizeof(info)) || info.BaseAddress != tail ||
        info.RegionSize != 65536) return 18;
    if (!VirtualFree(next, 0, MEM_RELEASE) || !VirtualFree(first, 0, MEM_RELEASE)) return 15;
    const int concurrent = concurrent_growth();
    return concurrent ? concurrent : section_views();
}
