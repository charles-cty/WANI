/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <stdint.h>
#include <shlwapi.h>
#include <wchar.h>
#ifdef __wasm__
#include <winternl.h>
#endif

#define CHECK(condition, code) do { if (!(condition)) return (code); } while (0)
static unsigned char buffer[131077];

static int check_path_combinations(void)
{
    static const WCHAR* const directories[] = {
        NULL, L"", L"C:", L"C:\\base\\child", L"C:\\base\\child\\",
        L"relative\\child", L"\\root\\child", L"\\\\server\\share\\child"
    };
    static const WCHAR* const files[] = {
        NULL, L"", L"leaf", L".\\leaf", L"..\\leaf", L"..\\..\\leaf",
        L"\\leaf", L"D:leaf", L"D:\\leaf", L"\\\\other\\share\\leaf", L"a/b"
    };
    HANDLE output = CreateFileW(L"output\\path-combinations.bin", GENERIC_WRITE, 0,
        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE, 81);
    for (unsigned directory = 0; directory < sizeof(directories) / sizeof(*directories); ++directory) {
        for (unsigned file = 0; file < sizeof(files) / sizeof(*files); ++file) {
            struct { uint32_t before; WCHAR text[MAX_PATH]; uint32_t after; } value;
            value.before = 0x418013ff;
            value.after = 0xff138041;
            WCHAR* result = PathCombineW(value.text, directories[directory], files[file]);
            CHECK(!result || result == value.text, 82);
            CHECK(value.before == 0x418013ff && value.after == 0xff138041, 83);
            DWORD count;
            const unsigned char success = result != NULL;
            CHECK(WriteFile(output, &success, sizeof(success), &count, NULL) && count == sizeof(success), 84);
            const DWORD bytes = (DWORD)(wcslen(value.text) + 1) * (DWORD)sizeof(WCHAR);
            CHECK(WriteFile(output, value.text, bytes, &count, NULL) && count == bytes, 85);
        }
    }
    CHECK(CloseHandle(output), 86);
    WCHAR path[MAX_PATH];
    CHECK(PathCombineW(path, L"C:\\base\\child", L"..\\leaf") == path &&
        !wcscmp(path, L"C:\\base\\leaf"), 87);
    CHECK(PathCombineW(path, L"C:\\base\\child", L"\\leaf") == path && !wcscmp(path, L"C:\\leaf"), 88);
    for (unsigned index = 0; index < MAX_PATH - 3; ++index) path[index] = index % 2 ? '\\' : 'a';
    path[MAX_PATH - 3] = 0;
    CHECK(PathCombineW(path, path, L"b") == path && wcslen(path) == MAX_PATH - 1, 89);
    for (unsigned index = 0; index < MAX_PATH - 3; ++index) path[index] = index % 2 ? '\\' : 'a';
    path[MAX_PATH - 3] = 0;
    CHECK(!PathCombineW(path, path, L"bc") && !path[0], 90);
    path[0] = 'b';
    path[1] = 0;
    CHECK(PathCombineW(path, L"C:\\base", path) == path && !wcscmp(path, L"C:\\base\\b"), 91);
    CHECK(!wcscmp(PathFindFileNameW(L"C:\\a\\\\b\\\\"), L"b\\\\"), 92);
    return 0;
}

#ifdef __wasm__
static int check_memory_peaks(DWORD page_bytes)
{
    const HANDLE process = GetCurrentProcess();
    SIZE_T minimum = 33, maximum = 66;
    DWORD flags = 99;
    CHECK(!GetProcessWorkingSetSizeEx(process, &minimum, &maximum, &flags) &&
        GetLastError() == ERROR_NOT_SUPPORTED && minimum == 33 && maximum == 66 && flags == 99, 44);
    CHECK(!SetProcessWorkingSetSizeEx(process, 512 * 1024, 1024 * 1024, 0) &&
        GetLastError() == ERROR_NOT_SUPPORTED, 45);

    VM_COUNTERS before, after;
    SYSTEM_PERFORMANCE_INFORMATION system;
    CHECK(!NtQueryInformationProcess(process, ProcessVmCounters, &before, sizeof(before), NULL), 46);
    CHECK(!NtQuerySystemInformation(SystemPerformanceInformation, &system, sizeof(system), NULL), 47);
    const SIZE_T pages = 32;
    const SIZE_T bytes = pages * page_bytes;
    CHECK(system.TotalCommittedPages * (SIZE_T)page_bytes == before.WorkingSetSize &&
        system.PeakCommitment * (SIZE_T)page_bytes == before.PeakWorkingSetSize, 48);

    void* allocation = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(allocation, 49);
    CHECK(VirtualFree(allocation, 0, MEM_RELEASE), 50);
    const SIZE_T reached = before.WorkingSetSize + bytes;
    const SIZE_T peak = before.PeakWorkingSetSize > reached ? before.PeakWorkingSetSize : reached;
    CHECK(!NtQueryInformationProcess(process, ProcessVmCounters, &after, sizeof(after), NULL), 51);
#ifdef __wasm64__
    CHECK(
        after.WorkingSetSize == before.WorkingSetSize && after.PeakWorkingSetSize == peak &&
        after.PeakWorkingSetSize > after.WorkingSetSize, 51);
#else
    CHECK(after.WorkingSetSize >= reached && after.PeakWorkingSetSize == after.WorkingSetSize, 51);
#endif
    CHECK(!NtQuerySystemInformation(SystemPerformanceInformation, &system, sizeof(system), NULL) &&
        system.TotalCommittedPages * (SIZE_T)page_bytes == after.WorkingSetSize &&
        system.PeakCommitment == after.PeakWorkingSetSize / page_bytes, 52);
    return 0;
}
#endif

static int check_system_memory(void)
{
    SYSTEM_INFO system = {0};
    GetSystemInfo(&system);
    CHECK(system.dwPageSize && system.dwAllocationGranularity >= system.dwPageSize, 29);
    CHECK(system.dwNumberOfProcessors && system.dwActiveProcessorMask, 30);
    CHECK((uintptr_t)system.lpMaximumApplicationAddress > (uintptr_t)system.lpMinimumApplicationAddress, 31);
    MEMORYSTATUSEX memory = {0};
    CHECK(!GlobalMemoryStatusEx(&memory) && GetLastError() == ERROR_INVALID_PARAMETER, 32);
    memory.dwLength = sizeof(memory);
    CHECK(GlobalMemoryStatusEx(&memory), 33);
    CHECK(memory.ullTotalPhys && memory.ullAvailPhys <= memory.ullTotalPhys && memory.dwMemoryLoad <= 100, 34);
    CHECK(memory.ullAvailVirtual && memory.ullAvailVirtual <= memory.ullTotalVirtual, 35);
#ifdef __wasm__
    const SIZE_T limit = 3 * 1024 * 1024;
    VM_COUNTERS_EX counters = {.WorkingSetSize = 123};
    ULONG returned = 0;
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), ProcessVmCounters, &counters, sizeof(counters) - 1,
        &returned) == (NTSTATUS)0xc0000004 && counters.WorkingSetSize == 123, 39);
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), ProcessVmCounters, &counters, sizeof(counters),
        &returned) == 0 && returned == sizeof(counters), 40);
    const SIZE_T committed = counters.WorkingSetSize;
    const DWORD_PTR expected_mask = system.dwNumberOfProcessors >= sizeof(DWORD_PTR) * 8
        ? ~(DWORD_PTR)0 : ((DWORD_PTR)1 << system.dwNumberOfProcessors) - 1;
    CHECK(system.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_UNKNOWN && system.dwNumberOfProcessors >= 1 &&
        system.dwActiveProcessorMask == expected_mask && system.dwPageSize == 4096 && system.dwAllocationGranularity == 65536, 36);
    const uint64_t address_space = (uintptr_t)system.lpMaximumApplicationAddress -
        (uint64_t)(uintptr_t)system.lpMinimumApplicationAddress + 1;
    CHECK(memory.ullTotalPhys >= limit && memory.ullTotalPageFile == memory.ullTotalPhys &&
        memory.ullTotalVirtual == address_space, 37);
    CHECK(memory.ullAvailPhys == memory.ullTotalPhys - committed &&
        memory.ullAvailPageFile == memory.ullTotalPageFile - committed &&
        memory.ullAvailVirtual == address_space - committed, 38);

    void* allocation = HeapAlloc(GetProcessHeap(), 0, committed);
    CHECK(allocation, 41);
    VM_COUNTERS basic = {0};
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), ProcessVmCounters, &basic, sizeof(basic), NULL) == 0 &&
        basic.WorkingSetSize >= committed * 2, 42);
#ifdef __wasm64__
    CHECK(__builtin_wasm_memory_size(0) * 65536u <= committed + 65536u, 42);
#else
    CHECK(__builtin_wasm_memory_size(0) * 65536u == basic.WorkingSetSize, 42);
#endif
    CHECK(HeapFree(GetProcessHeap(), 0, allocation), 43);
    return check_memory_peaks(system.dwPageSize);
#else
    return 0;
#endif
}

int main(void)
{
    const int paths = check_path_combinations();
    if (paths) return paths;
    const int system = check_system_memory();
    if (system) return system;
    HANDLE missing = CreateFileW(L"input\\missing.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(missing == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, 1);
    HANDLE input = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE, 2);
    HANDLE independent = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(independent != INVALID_HANDLE_VALUE, 21);
    DWORD count = 123;
    CHECK(ReadFile(input, buffer, 0, &count, NULL) && count == 0, 3);
    CHECK(ReadFile(input, buffer, 3, &count, NULL) && count == 3, 4);
    CHECK(buffer[0] == 'a' && buffer[1] == 'B' && buffer[2] == 0, 5);
    CHECK(ReadFile(input, buffer, 20, &count, NULL) && count == 2, 6);
    CHECK(buffer[0] == 'z' && buffer[1] == 255, 7);
    CHECK(ReadFile(independent, buffer, 1, &count, NULL) && count == 1 && buffer[0] == 'a', 22);
    CHECK(CloseHandle(independent), 23);
    CHECK(ReadFile(input, buffer, 20, &count, NULL) && count == 0, 8);
    count = 123;
    CHECK(!WriteFile(input, buffer, 1, &count, NULL), 9);
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && count == 0, 10);
    CHECK(CloseHandle(input), 11);
    count = 123;
    CHECK(!ReadFile(input, buffer, 1, &count, NULL), 12);
    CHECK(GetLastError() == ERROR_INVALID_HANDLE && count == 0, 13);
    CHECK(!CloseHandle(input) && GetLastError() == ERROR_INVALID_HANDLE, 14);
    HANDLE output = CreateFileW(L"output\\unicode-\x03a9-\xd83d\xde00.bin", GENERIC_WRITE,
        FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE, 15);
    for (DWORD i = 0; i < sizeof(buffer); ++i) buffer[i] = (unsigned char)(i * 17 + 3);
    CHECK(WriteFile(output, buffer, sizeof(buffer), &count, NULL) && count == sizeof(buffer), 16);
    count = 123;
    CHECK(!ReadFile(output, buffer, 1, &count, NULL), 17);
    CHECK(GetLastError() == ERROR_ACCESS_DENIED && count == 0, 18);
    CHECK(CloseHandle(output), 19);
    output = CreateFileW(L"output\\unicode-\x03a9-\xd83d\xde00.bin", GENERIC_WRITE,
        FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, 20);
    input = CreateFileW(L"input\\large.bin", GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE, 24);
    CHECK(ReadFile(input, buffer, sizeof(buffer), &count, NULL) && count == sizeof(buffer), 25);
    for (DWORD i = 0; i < sizeof(buffer); ++i) CHECK(buffer[i] == (unsigned char)(i * 29 + 7), 26);
    CHECK(ReadFile(input, buffer, 1, &count, NULL) && count == 0, 27);
    CHECK(CloseHandle(input), 28);
    return 0;
}
