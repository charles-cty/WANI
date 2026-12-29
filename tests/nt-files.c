/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <realtimeapiset.h>
#include <bcrypt.h>
#include <stddef.h>
#include <stdint.h>
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define TEST_INVALID_HANDLE ((NTSTATUS)0xc0000008)
#define TEST_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define TEST_LENGTH_MISMATCH ((NTSTATUS)0xc0000004)
#define TEST_ACCESS_VIOLATION ((NTSTATUS)0xc0000005)
#define TEST_ACCESS_DENIED ((NTSTATUS)0xc0000022)
#define TEST_END_OF_FILE ((NTSTATUS)0xc0000011)
#define TEST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xc0000024)
#define TEST_NOT_FOUND ((NTSTATUS)0xc0000225)

typedef struct TestHandleFlags { BOOLEAN inherit, protect; } TestHandleFlags;
static const OBJECT_INFORMATION_CLASS handle_flag_information = (OBJECT_INFORMATION_CLASS)4;

#ifdef __wasm__
#include <winioctl.h>
#include "wani-pe.h"
static int pe_file_queries(void)
{
    const unsigned bits = 8 * sizeof(void*);
    wani_pe_context c = {.address_bits = bits};
    HANDLE dir = CreateFileW(L"input", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, NULL);
    uint64_t encoded, status;
    CHECK(dir != INVALID_HANDLE_VALUE && !wani_pe_encode_handle(bits, (uintptr_t)dir, &encoded));
    IO_STATUS_BLOCK io;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"large.bin");
    ULONG data[128];
    const uint64_t args[] = {encoded, 0, 0, 0, (uintptr_t)&io, (uintptr_t)data, sizeof(data),
        FileNamesInformation, 1, (uintptr_t)&name, 1};
    for (int i = 0; i < 2; ++i) {
        const uint32_t query = wani_pe_find_export("ntdll.dll", i ? "NtQueryDirectoryFileEx" : "NtQueryDirectoryFile", bits);
        CHECK(!wani_pe_invoke(&c, query, args, i ? 10 : 11, &status) && !status);
        CHECK(!io.Status && io.Information >= 12 + name.Length && data[2] == name.Length);
    }
    OBJECT_ATTRIBUTES attr;
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, (HANDLE)(uintptr_t)encoded, NULL);
    const uint64_t by_name[] = {(uintptr_t)&attr, (uintptr_t)&io, (uintptr_t)data, sizeof(data), FileStatInformation};
    const uint32_t query = wani_pe_find_export("ntdll.dll", "NtQueryInformationByName", bits);
    CHECK(!wani_pe_invoke(&c, query, by_name, 5, &status) && !status && !io.Status && io.Information);
    ULONG property[] = {6, 0, 0};
    const uint64_t device[] = {encoded, 0, 0, 0, (uintptr_t)&io, IOCTL_STORAGE_QUERY_PROPERTY,
        (uintptr_t)property, sizeof(property), (uintptr_t)data, sizeof(data)};
    const uint32_t control = wani_pe_find_export("ntdll.dll", "NtDeviceIoControlFile", bits);
    CHECK(!wani_pe_invoke(&c, control, device, 10, &status) && !status);
    CHECK(io.Information == 28 && data[0] == 28 && data[1] == 28 && data[4] && data[5]);
    CHECK(CloseHandle(dir));
    return 0;
}

typedef FILE_BASIC_INFORMATION TestBasicInfo;
#define Open NtOpenFile
#define Read NtReadFile
#define Write NtWriteFile
#define CopyChunk NtCopyFileChunk
NTSTATUS WINAPI NtCopyFileChunk(HANDLE, HANDLE, HANDLE, IO_STATUS_BLOCK*, ULONG,
    LARGE_INTEGER*, LARGE_INTEGER*, ULONG*, ULONG*, ULONG);
#define Query NtQueryInformationFile
#define Set NtSetInformationFile
#define QueryAttributes NtQueryAttributesFile
#define FlushEx NtFlushBuffersFileEx
#define CancelFile NtCancelIoFile
#define CancelFileEx NtCancelIoFileEx
#define QueryClock NtQuerySystemTime
#define QueryCounter NtQueryPerformanceCounter
#define Delay NtDelayExecution
#define NtTicks NtGetTickCount
#define InterruptTime QueryInterruptTime
#define PreciseInterruptTime QueryInterruptTimePrecise
#define PreciseActiveUptime QueryUnbiasedInterruptTimePrecise
#define CompareUnicode RtlCompareUnicodeString
#define QuerySystem NtQuerySystemInformation
#define QueryProcess NtQueryInformationProcess
#define SetProcess NtSetInformationProcess
#define QueryObject NtQueryObject
#define SetObject NtSetInformationObject
#define DuplicateObject NtDuplicateObject
#define GetPreciseAdjustment GetSystemTimeAdjustmentPrecise
#define Path RtlDosPathNameToNtPathName_U
#define FreePath RtlFreeUnicodeString
BOOL WINAPI ProcessPrng(BYTE*, SIZE_T);
BOOLEAN WINAPI SystemFunction036(PVOID, ULONG);
BOOL WINAPI GetSystemTimeAdjustmentPrecise(DWORD64*, DWORD64*, BOOL*);
#else
typedef FILE_BASIC_INFO TestBasicInfo;
#pragma warning(disable:4191) /* GetProcAddress uses an untyped function pointer. */
typedef NTSTATUS (NTAPI *OpenFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *ReadFn)(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,PLARGE_INTEGER,PULONG);
typedef NTSTATUS (NTAPI *CopyChunkFn)(HANDLE,HANDLE,HANDLE,PIO_STATUS_BLOCK,ULONG,
    PLARGE_INTEGER,PLARGE_INTEGER,PULONG,PULONG,ULONG);
typedef NTSTATUS (NTAPI *QueryFn)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG);
typedef NTSTATUS (NTAPI *AttributesFn)(POBJECT_ATTRIBUTES,PVOID);
typedef NTSTATUS (NTAPI *FlushExFn)(HANDLE,ULONG,PVOID,ULONG,PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *CancelFileFn)(HANDLE,PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *CancelFileExFn)(HANDLE,PIO_STATUS_BLOCK,PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *QueryClockFn)(PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *QueryCounterFn)(PLARGE_INTEGER,PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *DelayFn)(BOOLEAN,const LARGE_INTEGER*);
typedef ULONG (NTAPI *NtTicksFn)(void);
typedef void (WINAPI *InterruptTimeFn)(PULONGLONG);
typedef LONG (NTAPI *CompareUnicodeFn)(const UNICODE_STRING*,const UNICODE_STRING*,BOOLEAN);
typedef NTSTATUS (NTAPI *QuerySystemFn)(SYSTEM_INFORMATION_CLASS,PVOID,ULONG,PULONG);
typedef NTSTATUS (NTAPI *QueryProcessFn)(HANDLE,PROCESSINFOCLASS,PVOID,ULONG,PULONG);
typedef NTSTATUS (NTAPI *SetProcessFn)(HANDLE,PROCESSINFOCLASS,PVOID,ULONG);
typedef NTSTATUS (NTAPI *QueryObjectFn)(HANDLE,OBJECT_INFORMATION_CLASS,PVOID,ULONG,PULONG);
typedef NTSTATUS (NTAPI *SetObjectFn)(HANDLE,OBJECT_INFORMATION_CLASS,PVOID,ULONG);
typedef NTSTATUS (NTAPI *DuplicateObjectFn)(HANDLE,HANDLE,HANDLE,PHANDLE,ACCESS_MASK,ULONG,ULONG);
typedef BOOL (WINAPI *PreciseAdjustmentFn)(DWORD64*,DWORD64*,BOOL*);
typedef BOOLEAN (NTAPI *PathFn)(PCWSTR,PUNICODE_STRING,PWSTR*,PVOID);
typedef void (NTAPI *FreePathFn)(PUNICODE_STRING);
typedef BOOL (WINAPI *ProcessPrngFn)(BYTE*, SIZE_T);
WINADVAPI BOOLEAN WINAPI SystemFunction036(PVOID, ULONG);
static OpenFn Open;
static ReadFn Read, Write;
static QueryFn Query, Set;
static AttributesFn QueryAttributes;
static FlushExFn FlushEx;
static CancelFileFn CancelFile;
static CancelFileExFn CancelFileEx;
static CopyChunkFn CopyChunk;
static QueryClockFn QueryClock;
static QueryCounterFn QueryCounter;
static DelayFn Delay;
static NtTicksFn NtTicks;
static InterruptTimeFn InterruptTime, PreciseInterruptTime, PreciseActiveUptime;
static CompareUnicodeFn CompareUnicode;
static QuerySystemFn QuerySystem;
static QueryProcessFn QueryProcess;
static SetProcessFn SetProcess;
static QueryObjectFn QueryObject;
static SetObjectFn SetObject;
static DuplicateObjectFn DuplicateObject;
static PreciseAdjustmentFn GetPreciseAdjustment;
static PathFn Path;
static FreePathFn FreePath;
static ProcessPrngFn ProcessPrng;
#endif

static int check_random_bytes(void)
{
    static BYTE bytes[65536 + 18];
    const ULONG length = sizeof(bytes) - 2;
    const ULONG preferred = BCRYPT_USE_SYSTEM_PREFERRED_RNG;
    CHECK(SystemFunction036(NULL, 0) && ProcessPrng(NULL, 0));
    CHECK(BCryptGenRandom(NULL, bytes, 0, 0) == TEST_INVALID_HANDLE);
    CHECK(BCryptGenRandom(NULL, NULL, 0, preferred) == TEST_INVALID_PARAMETER);
    CHECK(BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, bytes, 0, preferred) == TEST_INVALID_PARAMETER);
    CHECK(BCryptGenRandom(NULL, bytes, 0, preferred | 4u) == TEST_INVALID_PARAMETER);
    bytes[0] = 0x5a;
    bytes[sizeof(bytes) - 1] = 0xa5;
    CHECK(BCryptGenRandom(NULL, bytes, 0, preferred) == 0 && bytes[0] == 0x5a);
    CHECK(BCryptGenRandom(NULL, bytes + 1, length, preferred) == 0);
    unsigned head = 0, tail = 0;
    for (unsigned i = 0; i < 16; ++i) {
        head |= bytes[1 + i];
        tail |= bytes[65537 + i];
    }
    CHECK(head && tail && bytes[0] == 0x5a && bytes[sizeof(bytes) - 1] == 0xa5);
    BYTE system[16], process[16], pseudo[16];
    CHECK(SystemFunction036(system, sizeof(system)));
    CHECK(ProcessPrng(process, sizeof(process)));
    CHECK(BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, pseudo, sizeof(pseudo), BCRYPT_RNG_USE_ENTROPY_IN_BUFFER) == 0);
    unsigned difference = 0, second_difference = 0;
    for (unsigned i = 0; i < sizeof(system); ++i) {
        difference |= system[i] ^ process[i];
        second_difference |= process[i] ^ pseudo[i];
    }
    CHECK(difference && second_difference);
    return 0;
}

static int check_process_information(HANDLE file)
{
    const HANDLE process = GetCurrentProcess();
    const DWORD id = GetCurrentProcessId();
    DWORD exit_code = 0, count = 0;
    CHECK(id && GetProcessId(process) == id);
    CHECK(GetExitCodeProcess(process, &exit_code) && exit_code == STILL_ACTIVE);
    CHECK(GetProcessHandleCount(process, &count) && count > 0);
    CHECK(!GetProcessId(file) && GetLastError() == ERROR_INVALID_HANDLE);
    PROCESS_BASIC_INFORMATION basic;
    ULONG returned = 99;
    CHECK(QueryProcess(process, ProcessBasicInformation, &basic, sizeof(basic) - 1,
        &returned) == TEST_LENGTH_MISMATCH && returned == 99);
    CHECK(QueryProcess(file, ProcessBasicInformation, &basic, sizeof(basic),
        &returned) == TEST_OBJECT_TYPE_MISMATCH && returned == 99);
    CHECK(QueryProcess(process, ProcessBasicInformation, &basic, sizeof(basic), &returned) == 0);
    CHECK(returned == sizeof(basic) && basic.UniqueProcessId == id && basic.PebBaseAddress);
    const PROCESSINFOCLASS handle_count = (PROCESSINFOCLASS)20;
    DWORD result = 99;
    CHECK(QueryProcess(process, handle_count, &result, sizeof(result) + 1,
        &returned) == TEST_LENGTH_MISMATCH && result == 99);
    HANDLE duplicate;
    CHECK(DuplicateHandle(process, file, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(QueryProcess(process, handle_count, &result, sizeof(result), &returned) == 0);
    CHECK(returned == sizeof(result) && result == count + 1);
    CHECK(CloseHandle(duplicate));
    CHECK(GetProcessHandleCount(process, &result) && result == count);

    const PROCESSINFOCLASS priority_class = (PROCESSINFOCLASS)18;
    BYTE priority[2] = {99, 99};
    returned = 99;
    CHECK(QueryProcess(process, priority_class, priority, 1, &returned) == TEST_LENGTH_MISMATCH);
    CHECK(returned == 99 && priority[0] == 99 && priority[1] == 99);
    CHECK(QueryProcess(process, priority_class, priority, sizeof(priority), &returned) == 0);
    CHECK(returned == sizeof(priority) && priority[1] == 2 && GetPriorityClass(process) == NORMAL_PRIORITY_CLASS);
    CHECK(GetPriorityClass(file) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    const PROCESSINFOCLASS wow64_information = (PROCESSINFOCLASS)26;
    ULONG_PTR wow64_peb = ~(ULONG_PTR)0;
    CHECK(QueryProcess(process, wow64_information, &wow64_peb, sizeof(wow64_peb), &returned) == 0);
    CHECK(returned == sizeof(wow64_peb) && wow64_peb == 0);
    BOOL wow64 = TRUE;
    CHECK(IsWow64Process(process, &wow64) && !wow64);
    wow64 = TRUE;
    CHECK(!IsWow64Process(file, &wow64) && GetLastError() == ERROR_INVALID_HANDLE && wow64);
    return 0;
}

static int check_process_image_name(void)
{
    const PROCESSINFOCLASS kind = (PROCESSINFOCLASS)27;
    const HANDLE process = GetCurrentProcess();
    ULONG required = 0;
    CHECK(QueryProcess(process, kind, NULL, 0, &required) == TEST_LENGTH_MISMATCH);
    CHECK(required > sizeof(UNICODE_STRING) + sizeof(WCHAR));

    HANDLE limited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE synchronize = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(limited && synchronize);
    ULONG returned = 99;
    CHECK(QueryProcess(synchronize, kind, NULL, 0, &returned) == TEST_ACCESS_DENIED && returned == 99);
    CHECK(QueryProcess(limited, kind, NULL, required, &returned) == TEST_ACCESS_VIOLATION && returned == 99);
    CHECK(CloseHandle(synchronize));

    const HANDLE heap = GetProcessHeap();
    UNICODE_STRING* name = HeapAlloc(heap, 0, required + 1);
    CHECK(name);
    name->Length = 99;
    ((BYTE*)name)[required] = 99;
    CHECK(QueryProcess(limited, kind, name, required - 1, &returned) == TEST_LENGTH_MISMATCH &&
        returned == required && name->Length == 99);
    CHECK(QueryProcess(limited, kind, name, required, NULL) == 0);
    CHECK(QueryProcess(limited, kind, name, required + 1, &returned) == 0 && returned == required);
    CHECK(CloseHandle(limited));
    CHECK(name->Buffer == (WCHAR*)(name + 1) && !(name->Length % sizeof(WCHAR)) &&
        name->MaximumLength == name->Length + sizeof(WCHAR) &&
        required == sizeof(*name) + name->MaximumLength && ((BYTE*)name)[required] == 99);
    const SIZE_T units = name->Length / sizeof(WCHAR);
    CHECK(name->Buffer[units] == 0);
#ifdef __wasm__
    const WCHAR expected[] = L"\\Device\\WaniImage\\nt-files.wasm";
    CHECK(units == sizeof(expected) / sizeof(WCHAR) - 1);
    for (SIZE_T index = 0; index < units; ++index) CHECK(name->Buffer[index] == expected[index]);
#else
    const WCHAR prefix[] = L"\\Device\\";
    const WCHAR suffix[] = L"\\nt-files-native.exe";
    const SIZE_T prefix_units = sizeof(prefix) / sizeof(WCHAR) - 1;
    const SIZE_T suffix_units = sizeof(suffix) / sizeof(WCHAR) - 1;
    CHECK(units > prefix_units + suffix_units);
    for (SIZE_T index = 0; index < prefix_units; ++index) CHECK(name->Buffer[index] == prefix[index]);
    for (SIZE_T index = 0; index < suffix_units; ++index)
        CHECK(name->Buffer[units - suffix_units + index] == suffix[index]);
#endif
    CHECK(HeapFree(heap, 0, name));
    return 0;
}

static int check_process_io_accounting(void)
{
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(process);
    DWORD_PTR affinity, system_affinity;
    CHECK(GetProcessAffinityMask(process, &affinity, &system_affinity));
    CHECK(affinity && (affinity & system_affinity) == affinity);
    DWORD_PTR direct_affinity;
    ULONG used = 99;
    CHECK(QueryProcess(process, (PROCESSINFOCLASS)21, &direct_affinity, sizeof(direct_affinity), &used) == 0);
    CHECK(used == sizeof(direct_affinity) && direct_affinity == affinity);
#ifdef __wasm__
    CHECK(affinity == 1 && system_affinity == 1);
#endif
    const HANDLE file = CreateFileW(L"output/io-accounting.tmp", GENERIC_READ | GENERIC_WRITE | DELETE,
        0, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    IO_COUNTERS before = {.ReadOperationCount = 123}, after;
    used = 99;
    const PROCESSINFOCLASS kind = (PROCESSINFOCLASS)2;
    CHECK(QueryProcess(process, kind, &before, sizeof(before) - 1, &used) == TEST_LENGTH_MISMATCH);
    CHECK(used == 99 && before.ReadOperationCount == 123);
    CHECK(GetProcessIoCounters(process, &before));
    static unsigned char data[65537];
    DWORD count;
    CHECK(WriteFile(file, data, sizeof(data), &count, NULL) && count == sizeof(data));
    LARGE_INTEGER start = {0};
    CHECK(SetFilePointerEx(file, start, NULL, FILE_BEGIN));
    CHECK(ReadFile(file, data, sizeof(data), &count, NULL) && count == sizeof(data));
    CHECK(ReadFile(file, data, 1, &count, NULL) && !count);
    CHECK(QueryProcess(process, kind, &after, sizeof(after), &used) == 0 && used == sizeof(after));
    CHECK(after.ReadOperationCount - before.ReadOperationCount == 2);
    CHECK(after.WriteOperationCount - before.WriteOperationCount == 1);
    CHECK(after.ReadTransferCount - before.ReadTransferCount == sizeof(data));
    CHECK(after.WriteTransferCount - before.WriteTransferCount == sizeof(data));
    CHECK(CloseHandle(file) && CloseHandle(process));
    return 0;
}

static int check_process_error_mode(HANDLE file)
{
    const HANDLE process = GetCurrentProcess();
    const PROCESSINFOCLASS kind = (PROCESSINFOCLASS)12; /* ProcessDefaultHardErrorMode */
    ULONG initial, returned;
    CHECK(QueryProcess(process, kind, &initial, sizeof(initial), &returned) == 0 && returned == sizeof(initial));
    CHECK(GetErrorMode() == (initial ^ SEM_FAILCRITICALERRORS));
#ifdef __wasm__
    CHECK(GetErrorMode() == 0);
#endif
    const UINT mode = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    CHECK(SetErrorMode(mode) == (initial ^ SEM_FAILCRITICALERRORS));
    ULONG raw;
    CHECK(QueryProcess(process, kind, &raw, sizeof(raw), &returned) == 0 && raw == (mode ^ SEM_FAILCRITICALERRORS));
    CHECK(GetErrorMode() == mode);
    CHECK(SetProcess(file, kind, &raw, sizeof(raw)) == TEST_OBJECT_TYPE_MISMATCH);
    CHECK(SetProcess(process, kind, &raw, sizeof(raw) - 1) == TEST_LENGTH_MISMATCH);
    CHECK(SetErrorMode(SEM_NOALIGNMENTFAULTEXCEPT) == mode);
    CHECK(SetErrorMode(0) == SEM_NOALIGNMENTFAULTEXCEPT && GetErrorMode() == SEM_NOALIGNMENTFAULTEXCEPT);
    CHECK(SetProcess(process, kind, &initial, sizeof(initial)) == 0 && GetErrorMode() == (initial ^ SEM_FAILCRITICALERRORS));
    return 0;
}

static int check_process_settings(void)
{
    const HANDLE self = GetCurrentProcess();
    const DWORD id = GetCurrentProcessId();
    const HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
    const HANDLE setter = OpenProcess(PROCESS_SET_INFORMATION, FALSE, id);
    CHECK(query && setter);

    const DWORD original_class = GetPriorityClass(query);
    CHECK(original_class);
    CHECK(!SetPriorityClass(query, BELOW_NORMAL_PRIORITY_CLASS) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(SetPriorityClass(setter, BELOW_NORMAL_PRIORITY_CLASS));
    CHECK(GetPriorityClass(query) == BELOW_NORMAL_PRIORITY_CLASS);
    struct {
        NTSTATUS exit_status;
        void* peb;
        ULONG_PTR affinity;
        LONG base_priority;
        ULONG_PTR process_id, parent_id;
    } basic;
    C_ASSERT(sizeof(basic) == sizeof(PROCESS_BASIC_INFORMATION));
    CHECK(QueryProcess(self, ProcessBasicInformation, &basic, sizeof(basic), NULL) == 0 && basic.base_priority == 6);
    CHECK(SetPriorityClass(setter, original_class));

    BOOL initial_boost, boost;
    CHECK(GetProcessPriorityBoost(query, &initial_boost));
    CHECK(SetProcessPriorityBoost(setter, !initial_boost));
    CHECK(GetProcessPriorityBoost(query, &boost) && boost == !initial_boost);
    CHECK(SetProcessPriorityBoost(setter, initial_boost));

    const PROCESSINFOCLASS page_priority = (PROCESSINFOCLASS)39;
    MEMORY_PRIORITY_INFORMATION initial, requested = {3};
    ULONG used = 0;
    CHECK(QueryProcess(query, page_priority, &initial, sizeof(initial), &used) == 0 && used == sizeof(initial));
    CHECK(SetProcessInformation(setter, ProcessMemoryPriority, &requested, sizeof(requested)));
    CHECK(QueryProcess(query, page_priority, &requested, sizeof(requested), NULL) == 0 && requested.MemoryPriority == 3);
    requested.MemoryPriority = 6;
    CHECK(!SetProcessInformation(setter, ProcessMemoryPriority, &requested, sizeof(requested)) &&
        GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(QueryProcess(query, page_priority, &requested, sizeof(requested), NULL) == 0 && requested.MemoryPriority == 3);
    CHECK(SetProcessInformation(setter, ProcessMemoryPriority, &initial, sizeof(initial)));

    BOOL job = TRUE;
    CHECK(IsProcessInJob(query, NULL, &job));
#ifdef __wasm__
    CHECK(!job && NtIsProcessInJob(query, NULL) == 0x00000123);
#endif
    CHECK(!IsProcessInJob(setter, NULL, &job) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!IsProcessInJob(query, (HANDLE)(uintptr_t)1, &job) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CloseHandle(query) && CloseHandle(setter));
    return 0;
}

static int check_process_handles(void)
{
    const HANDLE current = GetCurrentProcess();
    const DWORD id = GetCurrentProcessId();
    CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    DWORD count, flags;
    CHECK(GetProcessHandleCount(current, &count));
    HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, TRUE, id);
    CHECK(query && query != current && GetProcessId(query) == id);
    CHECK(GetHandleInformation(query, &flags) && (flags & HANDLE_FLAG_INHERIT));
    DWORD live;
    CHECK(GetProcessHandleCount(current, &live) && live == count + 1);
    DWORD session, direct;
    ULONG returned;
    CHECK(ProcessIdToSessionId(id, &session));
    CHECK(QueryProcess(query, (PROCESSINFOCLASS)24, &direct, sizeof(direct), &returned) == 0);
    CHECK(returned == sizeof(direct) && session == direct);

    HANDLE duplicator;
    CHECK(DuplicateHandle(current, current, current, &duplicator, PROCESS_DUP_HANDLE, FALSE, 0));
    CHECK(CompareObjectHandles(query, current) && CompareObjectHandles(duplicator, query));
    CHECK(!GetProcessId(duplicator) && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE copy;
    const DWORD move = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
    CHECK(!DuplicateHandle(query, query, duplicator, &copy, 0, FALSE, move) &&
        GetLastError() == ERROR_ACCESS_DENIED && GetProcessId(query) == id);
    CHECK(DuplicateHandle(duplicator, query, duplicator, &copy, 0, FALSE, move));
    CHECK(GetProcessId(copy) == id);
#ifdef __wasm__
    CHECK(query != copy && !GetProcessId(query) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!DuplicateHandle(current, copy, current, &query, PROCESS_TERMINATE, FALSE, 0) &&
        GetLastError() == ERROR_ACCESS_DENIED);
#endif
    HANDLE rejected;
    CHECK(DuplicateHandle(duplicator, copy, current, &rejected, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(!DuplicateHandle(duplicator, rejected, copy, &query, 0, FALSE, move) &&
        GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!GetProcessId(rejected) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CloseHandle(duplicator));
    CHECK(!TerminateProcess(copy, 99) && GetLastError() == ERROR_ACCESS_DENIED);
    const PROCESSINFOCLASS error_mode = (PROCESSINFOCLASS)12;
    ULONG mode;
    CHECK(QueryProcess(copy, error_mode, &mode, sizeof(mode), NULL) == 0);
    CHECK(SetProcess(copy, error_mode, &mode, sizeof(mode)) == (NTSTATUS)0xc0000022);
    HANDLE setter = OpenProcess(PROCESS_SET_INFORMATION, FALSE, id);
    CHECK(setter && SetProcess(setter, error_mode, &mode, sizeof(mode)) == 0 && CloseHandle(setter));
    HANDLE sync = OpenProcess(SYNCHRONIZE, FALSE, id);
    CHECK(sync && !GetProcessId(sync) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(sync) && CloseHandle(copy));
    CHECK(!GetProcessId(copy) && GetLastError() == ERROR_INVALID_HANDLE);
    DWORD after;
    CHECK(GetProcessHandleCount(current, &after) && after == count);
#ifdef __wasm__
    CHECK(!OpenProcess(PROCESS_SET_QUOTA, FALSE, id) && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(!OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, id ^ 1u) && GetLastError() == ERROR_INVALID_PARAMETER);
#endif
    return 0;
}

static void clear_name_tail(WCHAR* name, SIZE_T units)
{
    SIZE_T i = 0;
    while (i < units && name[i]) ++i;
    for (; i < units; ++i) name[i] = 0;
}

static int check_calendar_conversion(void)
{
    const TIME_ZONE_INFORMATION zone = {
        .Bias = 480, .DaylightBias = -60,
        .StandardDate = {.wMonth = 11, .wDay = 1, .wHour = 2},
        .DaylightDate = {.wMonth = 3, .wDay = 2, .wHour = 2}
    };
    SYSTEMTIME utc = {.wYear = 2024, .wMonth = 3, .wDay = 10,
        .wHour = 9, .wMinute = 59, .wSecond = 59, .wMilliseconds = 999};
    SYSTEMTIME local, back;
    CHECK(SystemTimeToTzSpecificLocalTime(&zone, &utc, &local) &&
        local.wHour == 1 && local.wMinute == 59 && local.wSecond == 59 && local.wMilliseconds == 999);
    utc.wHour = 10;
    utc.wMinute = utc.wSecond = utc.wMilliseconds = 0;
    CHECK(SystemTimeToTzSpecificLocalTime(&zone, &utc, &local) && local.wHour == 3 && !local.wMinute);
    CHECK(TzSpecificLocalTimeToSystemTime(&zone, &local, &back) && back.wHour == 10 && back.wDay == 10);

    DYNAMIC_TIME_ZONE_INFORMATION historical = {.Bias = INT32_MAX};
    CHECK(EnumDynamicTimeZoneInformation(UINT32_MAX, &historical) == ERROR_NO_MORE_ITEMS);
#ifdef __wasm__
    CHECK(historical.Bias == INT32_MAX);
#endif
    const WCHAR key[] = L"Pacific Standard Time";
    BOOL found = FALSE;
    for (DWORD i = 0; i < 1024 && EnumDynamicTimeZoneInformation(i, &historical) == ERROR_SUCCESS; ++i) {
        SIZE_T unit = 0;
        while (unit < ARRAYSIZE(key) && historical.TimeZoneKeyName[unit] == key[unit]) ++unit;
        if (unit == ARRAYSIZE(key)) {
            found = TRUE;
            break;
        }
    }
    CHECK(found);
    DWORD first = 0, last = 0;
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(&historical, &first, &last) == ERROR_SUCCESS &&
        first <= 2006 && last >= 2007);
    TIME_ZONE_INFORMATION rules;
    CHECK(GetTimeZoneInformationForYear(2006, &historical, &rules) && rules.DaylightDate.wMonth == 4);
    CHECK(GetTimeZoneInformationForYear(2007, &historical, &rules) && rules.DaylightDate.wMonth == 3);

    utc = (SYSTEMTIME){.wYear = 2006, .wMonth = 3, .wDay = 20, .wHour = 12};
    CHECK(SystemTimeToTzSpecificLocalTimeEx(&historical, &utc, &local) && local.wHour == 4);
    ++utc.wYear;
    CHECK(SystemTimeToTzSpecificLocalTimeEx(&historical, &utc, &local) && local.wHour == 5);
    CHECK(TzSpecificLocalTimeToSystemTimeEx(&historical, &local, &back) &&
        back.wYear == 2007 && back.wDay == 20 && back.wHour == 12);

    utc.wMonth = 13;
    CHECK(!SystemTimeToTzSpecificLocalTime(&zone, &utc, &local) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef __wasm__
    CHECK(local.wYear == 2007 && local.wMonth == 3 && local.wHour == 5);
    historical.TimeZoneKeyName[0] = L'\\';
    first = 111;
    last = 222;
    CHECK(GetDynamicTimeZoneInformationEffectiveYears(&historical, &first, &last) == ERROR_INVALID_PARAMETER &&
        first == 111 && last == 222);
#endif
    return 0;
}

static int check_time_zone(void)
{
    const SYSTEM_INFORMATION_CLASS current = (SYSTEM_INFORMATION_CLASS)44;
    const SYSTEM_INFORMATION_CLASS dynamic = (SYSTEM_INFORMATION_CLASS)102;
    TIME_ZONE_INFORMATION raw_current = {0}, win32_current = {0};
    DYNAMIC_TIME_ZONE_INFORMATION win32_dynamic = {0};
    struct {
        DYNAMIC_TIME_ZONE_INFORMATION info;
        ULONG sentinel;
    } raw_dynamic = {.sentinel = 99};
    ULONG returned = 0;
    raw_dynamic.info.Bias = INT32_MAX;
    CHECK(QuerySystem(dynamic, &raw_dynamic.info, sizeof(raw_dynamic.info) - 1, &returned) ==
        TEST_LENGTH_MISMATCH && returned == sizeof(raw_dynamic.info) && raw_dynamic.info.Bias == INT32_MAX);
    CHECK(QuerySystem(dynamic, &raw_dynamic, sizeof(raw_dynamic), &returned) == 0 &&
        returned == sizeof(raw_dynamic.info) && raw_dynamic.sentinel == 99);
    CHECK(QuerySystem(current, &raw_current, sizeof(raw_current), &returned) == 0 && returned == sizeof(raw_current));

    const DWORD state = GetTimeZoneInformation(&win32_current);
    const DWORD dynamic_state = GetDynamicTimeZoneInformation(&win32_dynamic);
    CHECK(state <= TIME_ZONE_ID_DAYLIGHT && dynamic_state <= TIME_ZONE_ID_DAYLIGHT);
    CHECK(win32_current.Bias == raw_current.Bias && win32_dynamic.Bias == raw_dynamic.info.Bias);
    clear_name_tail(win32_dynamic.TimeZoneKeyName, ARRAYSIZE(win32_dynamic.TimeZoneKeyName));
    clear_name_tail(raw_dynamic.info.TimeZoneKeyName, ARRAYSIZE(raw_dynamic.info.TimeZoneKeyName));
    for (SIZE_T i = 0; i < ARRAYSIZE(win32_dynamic.TimeZoneKeyName); ++i)
        CHECK(win32_dynamic.TimeZoneKeyName[i] == raw_dynamic.info.TimeZoneKeyName[i]);
    clear_name_tail(raw_current.StandardName, ARRAYSIZE(raw_current.StandardName));
    clear_name_tail(raw_current.DaylightName, ARRAYSIZE(raw_current.DaylightName));
    clear_name_tail(raw_dynamic.info.StandardName, ARRAYSIZE(raw_dynamic.info.StandardName));
    clear_name_tail(raw_dynamic.info.DaylightName, ARRAYSIZE(raw_dynamic.info.DaylightName));
    clear_name_tail(win32_current.StandardName, ARRAYSIZE(win32_current.StandardName));
    clear_name_tail(win32_current.DaylightName, ARRAYSIZE(win32_current.DaylightName));
    clear_name_tail(win32_dynamic.StandardName, ARRAYSIZE(win32_dynamic.StandardName));
    clear_name_tail(win32_dynamic.DaylightName, ARRAYSIZE(win32_dynamic.DaylightName));

    HANDLE output = CreateFileW(L"output/clock-zone.bin", GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    const DWORD dynamic_size = offsetof(DYNAMIC_TIME_ZONE_INFORMATION, DynamicDaylightTimeDisabled) + sizeof(BOOLEAN);
    DWORD count;
    CHECK(WriteFile(output, &raw_current, sizeof(raw_current), &count, NULL) && count == sizeof(raw_current));
    CHECK(WriteFile(output, &raw_dynamic.info, dynamic_size, &count, NULL) && count == dynamic_size);
    CHECK(WriteFile(output, &win32_current, sizeof(win32_current), &count, NULL) && count == sizeof(win32_current));
    CHECK(WriteFile(output, &win32_dynamic, dynamic_size, &count, NULL) && count == dynamic_size);
    CHECK(WriteFile(output, &state, sizeof(state), &count, NULL) && count == sizeof(state));
    CHECK(WriteFile(output, &dynamic_state, sizeof(dynamic_state), &count, NULL) && count == sizeof(dynamic_state));
    const SYSTEMTIME timestamp = {.wYear = 2024, .wMonth = 7, .wDay = 19, .wHour = 12, .wMinute = 23};
    SYSTEMTIME converted[4];
    CHECK(SystemTimeToTzSpecificLocalTime(NULL, &timestamp, &converted[0]) &&
        TzSpecificLocalTimeToSystemTime(NULL, &converted[0], &converted[1]));
    CHECK(SystemTimeToTzSpecificLocalTimeEx(NULL, &timestamp, &converted[2]) &&
        TzSpecificLocalTimeToSystemTimeEx(NULL, &converted[2], &converted[3]));
    CHECK(WriteFile(output, converted, sizeof(converted), &count, NULL) && count == sizeof(converted));
    TIME_ZONE_INFORMATION annual;
    CHECK(GetTimeZoneInformationForYear(timestamp.wYear, NULL, &annual));
    clear_name_tail(annual.StandardName, ARRAYSIZE(annual.StandardName));
    clear_name_tail(annual.DaylightName, ARRAYSIZE(annual.DaylightName));
    CHECK(WriteFile(output, &annual, sizeof(annual), &count, NULL) && count == sizeof(annual));
    CHECK(CloseHandle(output));
    return check_calendar_conversion();
}

static int check_handle_flags(HANDLE handle)
{
    const HANDLE process = GetCurrentProcess();
    TestHandleFlags flags = {9, 9};
    ULONG required = 0;
    CHECK(QueryObject(handle, handle_flag_information, &flags, 1, &required) == TEST_LENGTH_MISMATCH);
    CHECK(required == sizeof(flags) && flags.inherit == 9 && flags.protect == 9);
    CHECK(QueryObject(process, handle_flag_information, &flags, sizeof(flags), NULL) == 0);
    CHECK(!flags.inherit && !flags.protect);
    flags = (TestHandleFlags){1, 1};
    CHECK(SetObject(handle, handle_flag_information, &flags, sizeof(flags) + 1) == TEST_LENGTH_MISMATCH);
    CHECK(SetObject(handle, handle_flag_information, &flags, sizeof(flags)) == 0);
    HANDLE duplicate;
    CHECK(DuplicateObject(process, handle, process, &duplicate, 0, 0,
        DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE | 4u) == 0);
    DWORD duplicate_flags;
    CHECK(GetHandleInformation(duplicate, &duplicate_flags) &&
        duplicate_flags == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(SetHandleInformation(duplicate, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    CHECK(CloseHandle(duplicate));
    CHECK(QueryObject(handle, handle_flag_information, &flags, sizeof(flags), &required) == 0);
    CHECK(required == sizeof(flags) && flags.inherit && flags.protect);
    CHECK(SetHandleInformation(handle, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    return 0;
}

static uint64_t file_ticks(FILETIME time)
{
    return ((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime;
}

static int check_open_metadata(HANDLE handle, ACCESS_MASK expected_access, LONGLONG expected_size)
{
    IO_STATUS_BLOCK io;
    ULONG value = 123;
    CHECK(Query(handle, &io, &value, sizeof(value) - 1, 8 /* FileAccessInformation */) == TEST_LENGTH_MISMATCH);
    CHECK(value == 123);
    CHECK(Query(handle, &io, &value, sizeof(value), 8) == 0 && io.Information == sizeof(value));
    CHECK(value == expected_access);
    CHECK(Query(handle, &io, &value, sizeof(value), 16 /* FileModeInformation */) == 0);
    CHECK(io.Information == sizeof(value) && value == 0x20 /* synchronous nonalert */);

    struct {
        LARGE_INTEGER creation, access, write, change, allocation, size;
        ULONG attributes;
    } network = {0};
    CHECK(Query(handle, &io, &network, sizeof(network), 34 /* FileNetworkOpenInformation */) == 0);
    CHECK(io.Information == sizeof(network) && network.size.QuadPart == expected_size);
    BY_HANDLE_FILE_INFORMATION basic;
    CHECK(GetFileInformationByHandle(handle, &basic));
    CHECK(network.attributes == basic.dwFileAttributes);
    CHECK((uint64_t)network.creation.QuadPart == file_ticks(basic.ftCreationTime));
    CHECK((uint64_t)network.write.QuadPart == file_ticks(basic.ftLastWriteTime));
    return 0;
}

static int check_file_open_options(void)
{
    HANDLE input = CreateFileW(L"input/input.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_RANDOM_ACCESS, NULL);
    CHECK(input != INVALID_HANDLE_VALUE);
    IO_STATUS_BLOCK io;
    ULONG mode;
    CHECK(Query(input, &io, &mode, sizeof(mode), 16 /* FileModeInformation */) == 0 && mode == 0x24);
    HANDLE random = ReOpenFile(input, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_RANDOM_ACCESS);
    CHECK(random != INVALID_HANDLE_VALUE);
    CHECK(Query(random, &io, &mode, sizeof(mode), 16) == 0 && mode == 0x20);
    CHECK(CloseHandle(random) && CloseHandle(input));

    const WCHAR path[] = L"output/open-options.tmp";
    HANDLE output = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL, CREATE_NEW,
        FILE_FLAG_WRITE_THROUGH | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    CHECK(Query(output, &io, &mode, sizeof(mode), 16) == 0 && mode == 0x22);
    ULONG64 all[128];
    CHECK(Query(output, &io, all, sizeof(all), 18 /* FileAllInformation */) == 0);
    ULONG all_mode;
    memcpy(&all_mode, (const unsigned char*)all + 88, sizeof(all_mode));
    CHECK(all_mode == mode);

    DWORD count;
    CHECK(WriteFile(output, "ABC", 3, &count, NULL) && count == 3);
    CHECK(ReOpenFile(output, GENERIC_READ, FILE_SHARE_READ, 0) == INVALID_HANDLE_VALUE &&
        GetLastError() == ERROR_SHARING_VIOLATION);
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE reader = ReOpenFile(output, GENERIC_READ, sharing, FILE_FLAG_SEQUENTIAL_SCAN);
    CHECK(reader != INVALID_HANDLE_VALUE);
    CHECK(Query(reader, &io, &mode, sizeof(mode), 16) == 0 && mode == 0x24);
    char byte;
    CHECK(ReadFile(reader, &byte, 1, &count, NULL) && count == 1 && byte == 'A');
    LARGE_INTEGER offset = {0};
    CHECK(SetFilePointerEx(output, offset, &offset, FILE_CURRENT) && offset.QuadPart == 3);
    CHECK(!WriteFile(reader, "X", 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE shared_reader = CreateFileW(path, GENERIC_READ, sharing, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(shared_reader != INVALID_HANDLE_VALUE && CloseHandle(shared_reader));
    CHECK(CloseHandle(reader) && CloseHandle(output));
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    output = CreateFileW(path, GENERIC_WRITE | DELETE, sharing, NULL, CREATE_NEW,
        FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(output, "ABC", 3, &count, NULL) && count == 3);
    CHECK(CloseHandle(output) && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    return 0;
}

static int check_append_only(void)
{
    const WCHAR path[] = L"output/append-only.tmp";
    HANDLE file = CreateFileW(path, GENERIC_READ | FILE_APPEND_DATA, 0, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD count;
    CHECK(WriteFile(file, "A", 1, &count, NULL) && count == 1);
    LARGE_INTEGER offset = {.QuadPart = 0};
    CHECK(SetFilePointerEx(file, offset, NULL, FILE_BEGIN));
    CHECK(WriteFile(file, "B", 1, &count, NULL) && count == 1);
    IO_STATUS_BLOCK io;
    offset.QuadPart = 500;
    CHECK(Write(file, NULL, NULL, NULL, &io, (void*)"CD", 2, &offset, NULL) == 0 && io.Information == 2);
    offset.QuadPart = 0;
    LARGE_INTEGER actual;
    CHECK(SetFilePointerEx(file, offset, &actual, FILE_CURRENT) && actual.QuadPart == 4);
    CHECK(SetFilePointerEx(file, offset, NULL, FILE_BEGIN));
    CHECK(!SetEndOfFile(file) && GetLastError() == ERROR_ACCESS_DENIED);
    char result[5] = {0};
    CHECK(ReadFile(file, result, sizeof(result), &count, NULL) && count == 4);
    CHECK(result[0] == 'A' && result[1] == 'B' && result[2] == 'C' && result[3] == 'D');
    CHECK(CloseHandle(file));
    return 0;
}

static int check_file_metadata_classes(HANDLE file)
{
    const FILE_INFORMATION_CLASS priority_class = (FILE_INFORMATION_CLASS)43;
    const FILE_INFORMATION_CLASS ea_class = (FILE_INFORMATION_CLASS)7;
    const FILE_INFORMATION_CLASS remote_class = (FILE_INFORMATION_CLASS)51;
    const FILE_INFORMATION_CLASS protocol_class = (FILE_INFORMATION_CLASS)55;
    const FILE_INFORMATION_CLASS links_class = (FILE_INFORMATION_CLASS)54;
    IO_STATUS_BLOCK io;
    unsigned char remote[2] = {123, 45};
    CHECK(Query(file, &io, remote, sizeof(remote), remote_class) == 0);
    CHECK(io.Information == 1 && remote[0] == 0 && remote[1] == 45);

    ULONG ea_bytes[2] = {99, 98};
    CHECK(Query(file, &io, ea_bytes, sizeof(ea_bytes[0]) - 1, ea_class) == TEST_LENGTH_MISMATCH);
    CHECK(ea_bytes[0] == 99);
    CHECK(Query(file, &io, ea_bytes, sizeof(ea_bytes), ea_class) == 0);
    CHECK(io.Information == sizeof(ea_bytes[0]) && ea_bytes[0] == 0 && ea_bytes[1] == 98);

    FILE_REMOTE_PROTOCOL_INFO protocol = {.StructureVersion = 99};
    CHECK(Query(file, &io, &protocol, sizeof(protocol) - 1, protocol_class) == TEST_LENGTH_MISMATCH);
    CHECK(Query(file, &io, &protocol, sizeof(protocol), protocol_class) == TEST_INVALID_PARAMETER);
    CHECK(!io.Information && protocol.StructureVersion == 99);
    CHECK(!GetFileInformationByHandleEx(file, FileRemoteProtocolInfo, &protocol, sizeof(protocol)) &&
        GetLastError() == ERROR_INVALID_PARAMETER && protocol.StructureVersion == 99);

    struct { ULONG accessible, total; BOOLEAN delete_pending, directory; } links;
    CHECK(Query(file, &io, &links, sizeof(links), links_class) == 0);
    CHECK(io.Information == sizeof(links) && links.accessible == 1 && links.total == 1 &&
        !links.delete_pending && !links.directory);

    FILE_IO_PRIORITY_HINT_INFO hint = {IoPriorityHintLow};
    CHECK(SetFileInformationByHandle(file, FileIoPriorityHintInfo, &hint, sizeof(hint)));
    HANDLE duplicate;
    const HANDLE self = GetCurrentProcess();
    CHECK(DuplicateHandle(self, file, self, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS));
    hint.PriorityHint = IoPriorityHintNormal;
    CHECK(Query(duplicate, &io, &hint, sizeof(hint), priority_class) == 0);
    CHECK(io.Information == sizeof(hint) && hint.PriorityHint == IoPriorityHintLow);
    CHECK(CloseHandle(duplicate));

    HANDLE reopened = ReOpenFile(file, GENERIC_READ, FILE_SHARE_READ, 0);
    CHECK(reopened != INVALID_HANDLE_VALUE);
    CHECK(Query(reopened, &io, &hint, sizeof(hint), priority_class) == 0 && hint.PriorityHint == IoPriorityHintNormal);
    CHECK(CloseHandle(reopened));
    CHECK(Query(file, &io, &hint, sizeof(hint) - 1, priority_class) == TEST_LENGTH_MISMATCH);
    hint.PriorityHint = MaximumIoPriorityHintType;
    CHECK(!SetFileInformationByHandle(file, FileIoPriorityHintInfo, &hint, sizeof(hint)) &&
        GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(Query(file, &io, &hint, sizeof(hint), priority_class) == 0 && hint.PriorityHint == IoPriorityHintLow);

    HANDLE metadata = ReOpenFile(file, 0, FILE_SHARE_READ, 0);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    CHECK(Query(metadata, &io, &hint, sizeof(hint), priority_class) == (NTSTATUS)0xc0000022);
    CHECK(CloseHandle(metadata));
    return 0;
}

static int check_copy_chunk(HANDLE source)
{
    HANDLE output = CreateFileW(L"output/chunk.tmp", GENERIC_READ | GENERIC_WRITE | DELETE,
        0, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    LARGE_INTEGER from = {.QuadPart = 131075}, to = {.QuadPart = 1}, zero = {0}, position;
    IO_STATUS_BLOCK io;
    CHECK(CopyChunk(source, output, NULL, &io, 4, &from, &to, NULL, NULL, 0) == 0);
    CHECK(io.Status == 0 && io.Information == 2 && from.QuadPart == 131075 && to.QuadPart == 1);
    CHECK(SetFilePointerEx(output, zero, &position, FILE_CURRENT) && position.QuadPart == 3);
    CHECK(SetFilePointerEx(source, zero, &position, FILE_CURRENT) && position.QuadPart == 131077);
    from.QuadPart = 131080;
    CHECK(CopyChunk(source, output, NULL, &io, 1, &from, &to, NULL, NULL, 0) == TEST_END_OF_FILE);
    CHECK(io.Status == TEST_END_OF_FILE && !io.Information);
    CHECK(SetFilePointerEx(output, zero, &position, FILE_CURRENT) && position.QuadPart == 3);
    CHECK(SetFilePointerEx(source, zero, &position, FILE_CURRENT) && position.QuadPart == 131080);
    from.QuadPart = 0;
    to.QuadPart = -1;
    CHECK(CopyChunk(source, output, NULL, &io, 2, &from, &to, NULL, NULL, 0) == 0 && io.Information == 2);
    CHECK(SetFilePointerEx(output, zero, &position, FILE_CURRENT) && position.QuadPart == 5);
    to.QuadPart = 20;
    CHECK(CopyChunk(source, output, NULL, &io, 0, &from, &to, NULL, NULL, 0) == 0 && !io.Information);
    CHECK(SetFilePointerEx(source, zero, &position, FILE_CURRENT) && position.QuadPart == 2);
    CHECK(SetFilePointerEx(output, zero, &position, FILE_CURRENT) && position.QuadPart == 5);
    to.QuadPart = -2;
    io.Status = 99;
    io.Information = 7;
    CHECK(CopyChunk(source, output, NULL, &io, 1, &from, &to, NULL, NULL, 0) == TEST_INVALID_PARAMETER &&
        io.Status == 99 && io.Information == 7);
    CHECK(SetFilePointerEx(output, zero, NULL, FILE_BEGIN));
    unsigned char data[5];
    DWORD bytes;
    CHECK(ReadFile(output, data, sizeof(data), &bytes, NULL) && bytes == sizeof(data));
    CHECK(!data[0] && data[1] == (131075u * 29u + 7u) % 256u &&
        data[2] == (131076u * 29u + 7u) % 256u && data[3] == 7 && data[4] == 36);
    CHECK(SetFilePointerEx(source, zero, NULL, FILE_BEGIN) && CloseHandle(output));
    return 0;
}

static int check_cancel_io(HANDLE file)
{
    IO_STATUS_BLOCK io = {.Status = 99, .Information = 7};
    CHECK(CancelFile(NULL, &io) == TEST_INVALID_HANDLE && io.Status == 99 && io.Information == 7);
    CHECK(CancelFileEx(GetCurrentProcess(), NULL, &io) == TEST_OBJECT_TYPE_MISMATCH &&
        io.Status == 99 && io.Information == 7);
    CHECK(CancelFile(file, &io) == 0 && io.Status == 0 && io.Information == 0);
    CHECK(CancelFileEx(file, NULL, &io) == TEST_NOT_FOUND && io.Status == TEST_NOT_FOUND && io.Information == 0);
    CHECK(CancelIo(file));
    OVERLAPPED request = {.InternalHigh = 19};
    CHECK(!CancelIoEx(file, &request) && GetLastError() == ERROR_NOT_FOUND && request.InternalHigh == 19);
    return 0;
}

static int check_file_locks(HANDLE input)
{
    HANDLE peer = CreateFileW(L"input/large.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(peer != INVALID_HANDLE_VALUE);
    /* The high words of both the offset and the length affect the conflict. */
    CHECK(LockFile(input, 3, 1, 5, 1));
    CHECK(LockFile(peer, 3, 0, 5, 0) && UnlockFile(peer, 3, 0, 5, 0));
    CHECK(!LockFile(peer, 4, 2, 1, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    CHECK(!UnlockFile(input, 3, 1, 4, 1) && GetLastError() == ERROR_NOT_LOCKED);
    CHECK(UnlockFile(input, 3, 1, 5, 1));

    OVERLAPPED offset = {0};
    offset.Offset = 7;
    CHECK(LockFileEx(input, LOCKFILE_FAIL_IMMEDIATELY, 0, 2, 0, &offset));
    CHECK(LockFileEx(peer, LOCKFILE_FAIL_IMMEDIATELY, 0, 2, 0, &offset));
    CHECK(!LockFile(input, 7, 0, 2, 0) && GetLastError() == ERROR_LOCK_VIOLATION);
    CHECK(UnlockFileEx(input, 0, 2, 0, &offset));
    CHECK(CloseHandle(peer));
    CHECK(LockFile(input, 7, 0, 2, 0) && UnlockFile(input, 7, 0, 2, 0));
    return 0;
}

#ifdef __wasm__
static int check_processor_topology(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const DWORD_PTR expected_mask = system.dwNumberOfProcessors >= sizeof(DWORD_PTR) * 8
        ? ~(DWORD_PTR)0 : ((DWORD_PTR)1 << system.dwNumberOfProcessors) - 1;
    CHECK(system.dwNumberOfProcessors >= 1 && system.dwActiveProcessorMask == expected_mask);

    unsigned char legacy_buf[8192];
    DWORD length = 0;
    CHECK(!GetLogicalProcessorInformation(NULL, &length) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(length >= sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION) && length <= sizeof(legacy_buf) &&
        GetLogicalProcessorInformation((SYSTEM_LOGICAL_PROCESSOR_INFORMATION*)legacy_buf, &length));

    unsigned char data_buf[16384];
    length = 0;
    CHECK(!GetLogicalProcessorInformationEx(RelationAll, NULL, &length) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    const DWORD required = length;
    CHECK(required && required <= sizeof(data_buf));
    ((SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*)data_buf)->Size = 99;
    --length;
    CHECK(!GetLogicalProcessorInformationEx(RelationAll, (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*)data_buf, &length) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && length == required &&
        ((SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*)data_buf)->Size == 99);
    CHECK(GetLogicalProcessorInformationEx(RelationAll, (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*)data_buf, &length) &&
        length == required);
    DWORD seen = 0;
    for (DWORD offset = 0; offset < length;) {
        const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX* record = (void*)(data_buf + offset);
        CHECK(record->Size && record->Size <= length - offset);
        if (record->Relationship <= RelationGroup) seen |= 1u << record->Relationship;
        offset += record->Size;
    }
    CHECK(seen == ((1u << RelationProcessorCore) | (1u << RelationNumaNode) |
        (1u << RelationProcessorPackage) | (1u << RelationGroup)));

    ULONG node = 99;
    GROUP_AFFINITY affinity = {0};
    CHECK(GetNumaHighestNodeNumber(&node) && node == 0);
    CHECK(GetNumaNodeProcessorMaskEx(0, &affinity) && affinity.Mask == 1 && affinity.Group == 0);
    CHECK(!GetNumaNodeProcessorMaskEx(1, &affinity) && GetLastError() == ERROR_INVALID_PARAMETER && affinity.Mask == 1);
    SYSTEM_CPU_SET_INFORMATION cpu;
    CHECK(GetSystemCpuSetInformation(&cpu, sizeof(cpu), &length, GetCurrentProcess(), 0));
    CHECK(length == sizeof(cpu) && cpu.Size == sizeof(cpu) && cpu.Type == CpuSetInformation &&
        cpu.CpuSet.Group == 0 && cpu.CpuSet.LogicalProcessorIndex == 0 && cpu.CpuSet.NumaNodeIndex == node);
    PROCESSOR_NUMBER processor = {99, 99, 99};
    GetCurrentProcessorNumberEx(&processor);
    CHECK(processor.Group == cpu.CpuSet.Group && processor.Number == cpu.CpuSet.LogicalProcessorIndex &&
        processor.Reserved == 0 && GetCurrentProcessorNumber() == processor.Number);
    processor = (PROCESSOR_NUMBER){99, 99, 99};
    CHECK(NtGetCurrentProcessorNumberEx(&processor) == NtGetCurrentProcessorNumber() &&
        processor.Group == 0 && processor.Number == 0 && processor.Reserved == 0);
    return 0;
}
#endif

static int check_system_times(void)
{
    FILETIME idle, kernel, user;
    CHECK(GetSystemTimes(NULL, NULL, NULL));
    CHECK(GetSystemTimes(&idle, &kernel, &user));
    CHECK(file_ticks(kernel) >= file_ticks(idle));

    ULONG bytes = 0;
    CHECK(QueryIdleProcessorCycleTime(&bytes, NULL) && bytes && bytes % sizeof(ULONG64) == 0);
    ULONG64 untouched = 123;
    ULONG short_length = 1;
    CHECK(QueryIdleProcessorCycleTime(&short_length, NULL) && short_length == 1);
    CHECK(!QueryIdleProcessorCycleTime(&short_length, &untouched) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        short_length == bytes && untouched == 123);
    short_length = 0;
    CHECK(!QueryIdleProcessorCycleTime(&short_length, &untouched) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        short_length == bytes && untouched == 123);
    ULONG64* cycles = HeapAlloc(GetProcessHeap(), 0, bytes);
    CHECK(cycles);
    ULONG actual = bytes;
    CHECK(QueryIdleProcessorCycleTime(&actual, cycles) && actual == bytes);
#ifdef __wasm__
    CHECK(bytes == sizeof(*cycles) && !cycles[0] && !file_ticks(idle));
    ULONG64 result[2] = {123, 456};
    ULONG required = 99;
    const SYSTEM_INFORMATION_CLASS idle_class = SystemProcessorIdleCycleTimeInformation;
    CHECK(QuerySystem(idle_class, result, sizeof(*result) - 1, &required) == (NTSTATUS)0xc0000023);
    CHECK(required == sizeof(*result) && result[0] == 123);
    actual = sizeof(result);
    CHECK(QueryIdleProcessorCycleTimeEx(0, &actual, result) && actual == sizeof(*result));
    CHECK(!result[0] && result[1] == 456);
    USHORT group = 1;
    CHECK(NtQuerySystemInformationEx(idle_class, &group, sizeof(group), result, sizeof(result), &required) ==
        TEST_INVALID_PARAMETER && result[1] == 456);

    SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info;
    CHECK(QuerySystem(SystemProcessorPerformanceInformation, NULL, 0, &required) == TEST_LENGTH_MISMATCH &&
        required == sizeof(info));
    CHECK(QuerySystem(SystemProcessorPerformanceInformation, &info, sizeof(info), NULL) == 0);
    CHECK(!info.IdleTime.QuadPart && (uint64_t)info.KernelTime.QuadPart >= file_ticks(kernel) &&
        (uint64_t)info.UserTime.QuadPart >= file_ticks(user));
    FILETIME creation, exit;
    CHECK(GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user));
    CHECK(file_ticks(kernel) >= (uint64_t)info.KernelTime.QuadPart &&
        file_ticks(user) >= (uint64_t)info.UserTime.QuadPart);
#endif
    CHECK(HeapFree(GetProcessHeap(), 0, cycles));
    return 0;
}

static int check_process_times(void)
{
    const HANDLE process = GetCurrentProcess();
    const PROCESSINFOCLASS process_times = (PROCESSINFOCLASS)4;
    struct { LARGE_INTEGER creation, exit, kernel, user; } times = {0};
    ULONG returned = 99;
    CHECK(QueryProcess(process, process_times, &times, sizeof(times) + 1, &returned) ==
        TEST_LENGTH_MISMATCH && returned == 99 && times.creation.QuadPart == 0);
    CHECK(QueryProcess(process, process_times, &times, sizeof(times), &returned) == 0);
    CHECK(returned == sizeof(times) && times.creation.QuadPart > 0 && times.exit.QuadPart == 0);
    CHECK(times.kernel.QuadPart >= 0 && times.user.QuadPart >= 0);

    FILETIME creation, exit, kernel, user;
    CHECK(GetProcessTimes(process, &creation, &exit, &kernel, &user));
    CHECK(file_ticks(creation) == (uint64_t)times.creation.QuadPart && file_ticks(exit) == 0);
    CHECK(file_ticks(kernel) >= (uint64_t)times.kernel.QuadPart);
    CHECK(file_ticks(user) >= (uint64_t)times.user.QuadPart);
    LARGE_INTEGER now;
    CHECK(QueryClock(&now) == 0 && now.QuadPart >= times.creation.QuadPart);

    const PROCESSINFOCLASS cycle_time = (PROCESSINFOCLASS)38;
    struct { ULONG64 total, sample; } cycles = {11, 22};
    returned = 99;
    CHECK(QueryProcess(process, cycle_time, &cycles, sizeof(cycles.total), &returned) == TEST_LENGTH_MISMATCH &&
        returned == 99 && cycles.total == 11 && cycles.sample == 22);
    HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(query && QueryProcess(query, cycle_time, &cycles, sizeof(cycles), &returned) == 0);
    CHECK(returned == sizeof(cycles) && cycles.total && cycles.sample);
    ULONG64 total;
    CHECK(QueryProcessCycleTime(query, &total) && total >= cycles.total && CloseHandle(query));
    HANDLE sync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(sync);
    total = 99;
    CHECK(!QueryProcessCycleTime(sync, &total) && GetLastError() == ERROR_ACCESS_DENIED && total == 99);
    CHECK(CloseHandle(sync));
    return 0;
}

static int check_delay(void)
{
    LARGE_INTEGER before, after, rate, deadline;
    ULONGLONG uptime_before, uptime_after, precise_before, precise_after;
    ULONGLONG active_before, active_after;
    ULONGLONG precise_active_before = 0, precise_active_after = 0;
    const ULONGLONG ticks_before = GetTickCount64();
    InterruptTime(&uptime_before);
    CHECK(QueryUnbiasedInterruptTime(&active_before));
    PreciseActiveUptime(&precise_active_before);
    CHECK(QueryCounter(&before, &rate) == 0 && rate.QuadPart > 0);
    Sleep(50);
    CHECK(QueryCounter(&after, NULL) == 0);
    CHECK(after.QuadPart - before.QuadPart >= rate.QuadPart / 50);
    InterruptTime(&uptime_after);
    CHECK(QueryUnbiasedInterruptTime(&active_after) && active_after > active_before);
    PreciseActiveUptime(&precise_active_after);
    CHECK(precise_active_before && precise_active_after > precise_active_before &&
        active_after <= precise_active_after + 1000000);
    PreciseInterruptTime(&precise_before);
    const ULONGLONG ticks_after = GetTickCount64();
    const DWORD ticks32 = GetTickCount();
    const ULONG nt_ticks32 = NtTicks();
    const ULONGLONG ticks_end = GetTickCount64();
    PreciseInterruptTime(&precise_after);
    CHECK(uptime_after > uptime_before && precise_after >= precise_before);
    CHECK(active_before <= uptime_before + 1000000 && active_after <= precise_after + 1000000);
    CHECK(precise_active_after <= precise_after + 1000000);
    CHECK(ticks_after > ticks_before && ticks_end >= ticks_after);
    CHECK((DWORD)(ticks32 - (DWORD)ticks_after) <= ticks_end - ticks_after);
    CHECK((DWORD)(nt_ticks32 - (DWORD)ticks_after) <= ticks_end - ticks_after);
    /* Native coarse ticks may lag the precise clock by one timer interval. */
    CHECK(precise_before / 10000 <= ticks_after + 100 && ticks_end <= precise_after / 10000 + 100);
    CHECK(SleepEx(0, TRUE) == 0);
    deadline.QuadPart = 1;
    CHECK(Delay(FALSE, &deadline) == 0);
    CHECK(QueryCounter(&before, NULL) == 0 && QueryClock(&deadline) == 0);
    deadline.QuadPart += 500000; /* 50 ms in 100 ns units. */
    CHECK(Delay(FALSE, &deadline) == 0 && QueryCounter(&after, NULL) == 0);
    CHECK(after.QuadPart - before.QuadPart >= rate.QuadPart / 50);
    return 0;
}

static int check_ordinal_comparison(void)
{
    WCHAR upper[] = {0x00c4, 0, 'Z', 0}, lower[] = {0x00e4, 0, 'a', 0};
    CHECK(CompareStringOrdinal(upper, -1, lower, -1, TRUE) == CSTR_EQUAL);
    CHECK(CompareStringOrdinal(upper, -1, lower, -1, FALSE) == CSTR_LESS_THAN);
    CHECK(CompareStringOrdinal(upper, 3, lower, 3, TRUE) == CSTR_GREATER_THAN);
    CHECK(CompareStringOrdinal(upper, 1, lower, 2, TRUE) == CSTR_LESS_THAN);
    CHECK(!CompareStringOrdinal(upper, -2, lower, 3, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CompareStringOrdinal(upper, 1, lower, 1, 2) && GetLastError() == ERROR_INVALID_PARAMETER);
    const UNICODE_STRING a = {3 * sizeof(WCHAR), sizeof(upper), upper};
    const UNICODE_STRING b = {3 * sizeof(WCHAR), sizeof(lower), lower};
    CHECK(CompareUnicode(&a, &b, TRUE) > 0 && CompareUnicode(&a, &b, FALSE) < 0);
    return 0;
}

static int check_text_conversion(void)
{
    CHECK(CompareStringA(0x0409, NORM_IGNORECASE, "Alpha", -1, "alpha", -1) == CSTR_EQUAL);
    CHECK(CompareStringA(0x0409, 0, "aZ", 1, "aa", 2) == CSTR_LESS_THAN);
    CHECK(CompareStringA(0x0409, 0, "ab", 2, "aZ", 1) == CSTR_GREATER_THAN);
    CHECK(CompareStringA(0x0409, 0, "", 0, "x", 0) == CSTR_EQUAL);
    CHECK(CompareStringA(0x0409, 0, "", -1, "a", -1) == CSTR_LESS_THAN);
    CHECK(CompareStringA(0x0409, 0, "b", -2, "a", -3) == CSTR_GREATER_THAN);
    CHECK(CompareStringA(0x0409, NORM_IGNORECASE, "\xc4", 1, "\xe4", 1) == CSTR_EQUAL);
    CHECK(CompareStringA(0x0411, 0, "\x82\xa0", 2, "\x82\xa2", 2) == CSTR_LESS_THAN);
    CHECK(!CompareStringA(0x0409, 0, NULL, 0, "a", 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CompareStringA(0x0409, 0x80000000u, "a", 1, "b", 1) && GetLastError() == ERROR_INVALID_FLAGS);
    const char utf8[] = "A\0\xf0\x9f\x98\x80";
    const INT utf8_bytes = sizeof(utf8) - 1;
    WCHAR wide[4];
    char bytes[sizeof(utf8) - 1];
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, utf8_bytes, NULL, 0) == 4);
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, utf8_bytes, wide, 4) == 4);
    CHECK(wide[0] == 'A' && !wide[1] && wide[2] == 0xd83d && wide[3] == 0xde00);
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, 4,
        bytes, sizeof(bytes), NULL, NULL) == utf8_bytes);
    for (INT index = 0; index < utf8_bytes; ++index) CHECK(bytes[index] == utf8[index]);
    CHECK(!MultiByteToWideChar(CP_UTF8, 0, utf8, utf8_bytes, wide, 3) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    const char invalid[] = "\xff";
    CHECK(!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, invalid, -1, wide, 4) &&
        GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, invalid, -1, wide, 4) == 2 && wide[0] == 0xfffd && !wide[1]);
    const WCHAR unpaired[] = {0xd800, 0};
    CHECK(!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, unpaired, -1, bytes, sizeof(bytes), NULL, NULL) &&
        GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, unpaired, -1, bytes, sizeof(bytes), NULL, NULL) == 4);
    CHECK((unsigned char)bytes[0] == 0xef && (unsigned char)bytes[1] == 0xbf &&
        (unsigned char)bytes[2] == 0xbd && !bytes[3]);
    CHECK(MultiByteToWideChar(CP_ACP, 0, "ok", -1, wide, 4) == 3 && wide[0] == 'o' && wide[1] == 'k' && !wide[2]);
    CHECK(MultiByteToWideChar(CP_OEMCP, 0, "ok", -1, wide, 4) == 3 && wide[0] == 'o' && wide[1] == 'k' && !wide[2]);
    return 0;
}

static int check_clock_adjustment(void)
{
    const SYSTEM_INFORMATION_CLASS kind = (SYSTEM_INFORMATION_CLASS)28;
    struct { DWORD adjustment, interval; BOOLEAN disabled; } standard = {0};
    struct { DWORD64 adjustment, interval; BOOLEAN disabled; } exact = {0};
    ULONG required = 0;
    CHECK(QuerySystem(kind, &exact, sizeof(standard) + 1, &required) == TEST_LENGTH_MISMATCH);
    CHECK(required == sizeof(standard) && exact.interval == 0);

    CHECK(QuerySystem(kind, &standard, sizeof(standard), &required) == 0);
    CHECK(required == sizeof(standard) && standard.interval);
    DWORD adjustment, interval;
    BOOL disabled;
    CHECK(GetSystemTimeAdjustment(&adjustment, &interval, &disabled) && interval == standard.interval);

    CHECK(QuerySystem(kind, &exact, sizeof(exact), &required) == 0);
    CHECK(required == sizeof(exact) && exact.interval);
    DWORD64 precise_adjustment, precise_interval;
    CHECK(GetPreciseAdjustment(&precise_adjustment, &precise_interval, &disabled));
    CHECK(precise_interval == exact.interval);
#ifdef __wasm__
    CHECK(QuerySystem((SYSTEM_INFORMATION_CLASS)5, &exact, sizeof(exact), &required) == (NTSTATUS)0xc0000003);
#endif
    return 0;
}

static int check_calendar(uint64_t earliest, uint64_t latest)
{
    const FILETIME epoch = {0, 0};
    SYSTEMTIME fields;
    CHECK(FileTimeToSystemTime(&epoch, &fields));
    CHECK(fields.wYear == 1601 && fields.wMonth == 1 && fields.wDay == 1 && fields.wDayOfWeek == 1);

    const SYSTEMTIME leap_day = {2020, 2, 0, 29, 23, 58, 57, 321};
    FILETIME time;
    CHECK(SystemTimeToFileTime(&leap_day, &time));
    CHECK(file_ticks(time) == UINT64_C(132274943373210000));
    CHECK(FileTimeToSystemTime(&time, &fields));
    CHECK(fields.wYear == 2020 && fields.wMonth == 2 && fields.wDay == 29 && fields.wDayOfWeek == 6);
    CHECK(fields.wHour == 23 && fields.wMinute == 58 && fields.wSecond == 57 && fields.wMilliseconds == 321);

    fields = leap_day;
    fields.wYear = 2000;
    CHECK(SystemTimeToFileTime(&fields, &time));
    fields.wYear = 1900;
    CHECK(!SystemTimeToFileTime(&fields, &time) && GetLastError() == ERROR_INVALID_PARAMETER);
    const FILETIME invalid = {0, 0x80000000u};
    CHECK(!FileTimeToSystemTime(&invalid, &fields) && GetLastError() == ERROR_INVALID_PARAMETER);
    const FILETIME last_tick = {0xffffffffu, 0x7fffffffu};
    CHECK(FileTimeToSystemTime(&last_tick, &fields));
    CHECK(fields.wYear == 30828 && fields.wMonth == 9 && fields.wDay == 14);
    CHECK(fields.wHour == 2 && fields.wMinute == 48 && fields.wSecond == 5 && fields.wMilliseconds == 477);

    GetSystemTime(&fields);
    CHECK(SystemTimeToFileTime(&fields, &time));
    CHECK(file_ticks(time) >= earliest && file_ticks(time) <= latest);
    GetLocalTime(&fields);
    FILETIME local, utc;
    CHECK(SystemTimeToFileTime(&fields, &local));
    CHECK(LocalFileTimeToFileTime(&local, &utc));
    CHECK(file_ticks(utc) >= earliest && file_ticks(utc) <= latest);
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && argv[1][0] == 'w') {
        HANDLE marker = CreateFileW(L"output/waiting", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, 0, NULL);
        CHECK(marker != INVALID_HANDLE_VALUE && CloseHandle(marker));
        Sleep(INFINITE);
        return __LINE__;
    }
#ifdef __wasm__
    const int query_error = pe_file_queries();
    if (query_error) return query_error;
#else
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    HMODULE kernelbase = GetModuleHandleW(L"kernelbase.dll");
    HMODULE primitives = LoadLibraryExW(L"bcryptprimitives.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(primitives);
    ProcessPrng = (ProcessPrngFn)GetProcAddress(primitives, "ProcessPrng");
    CHECK(ProcessPrng);
    Open = (OpenFn)GetProcAddress(module, "NtOpenFile");
    Read = (ReadFn)GetProcAddress(module, "NtReadFile");
    Write = (ReadFn)GetProcAddress(module, "NtWriteFile");
    Query = (QueryFn)GetProcAddress(module, "NtQueryInformationFile");
    Set = (QueryFn)GetProcAddress(module, "NtSetInformationFile");
    QueryAttributes = (AttributesFn)GetProcAddress(module, "NtQueryAttributesFile");
    FlushEx = (FlushExFn)GetProcAddress(module, "NtFlushBuffersFileEx");
    CancelFile = (CancelFileFn)GetProcAddress(module, "NtCancelIoFile");
    CancelFileEx = (CancelFileExFn)GetProcAddress(module, "NtCancelIoFileEx");
    CopyChunk = (CopyChunkFn)GetProcAddress(module, "NtCopyFileChunk");
    QueryClock = (QueryClockFn)GetProcAddress(module, "NtQuerySystemTime");
    QueryCounter = (QueryCounterFn)GetProcAddress(module, "NtQueryPerformanceCounter");
    Delay = (DelayFn)GetProcAddress(module, "NtDelayExecution");
    NtTicks = (NtTicksFn)GetProcAddress(module, "NtGetTickCount");
    InterruptTime = (InterruptTimeFn)GetProcAddress(kernelbase, "QueryInterruptTime");
    PreciseInterruptTime = (InterruptTimeFn)GetProcAddress(kernelbase, "QueryInterruptTimePrecise");
    PreciseActiveUptime = (InterruptTimeFn)GetProcAddress(kernelbase, "QueryUnbiasedInterruptTimePrecise");
    CompareUnicode = (CompareUnicodeFn)GetProcAddress(module, "RtlCompareUnicodeString");
    QuerySystem = (QuerySystemFn)GetProcAddress(module, "NtQuerySystemInformation");
    QueryProcess = (QueryProcessFn)GetProcAddress(module, "NtQueryInformationProcess");
    SetProcess = (SetProcessFn)GetProcAddress(module, "NtSetInformationProcess");
    QueryObject = (QueryObjectFn)GetProcAddress(module, "NtQueryObject");
    SetObject = (SetObjectFn)GetProcAddress(module, "NtSetInformationObject");
    DuplicateObject = (DuplicateObjectFn)GetProcAddress(module, "NtDuplicateObject");
    GetPreciseAdjustment = (PreciseAdjustmentFn)GetProcAddress(kernelbase, "GetSystemTimeAdjustmentPrecise");
    Path = (PathFn)GetProcAddress(module, "RtlDosPathNameToNtPathName_U");
    FreePath = (FreePathFn)GetProcAddress(module, "RtlFreeUnicodeString");
    CHECK(Open && Read && Write && Query && Set && QueryAttributes && FlushEx && CancelFile && CancelFileEx &&
        Path && FreePath);
    CHECK(QueryClock && QueryCounter && Delay && CompareUnicode && QuerySystem && GetPreciseAdjustment);
    CHECK(NtTicks && InterruptTime && PreciseInterruptTime && PreciseActiveUptime);
    CHECK(QueryProcess && SetProcess && QueryObject && SetObject && DuplicateObject);
#endif
    const int random_error = check_random_bytes();
    if (random_error) return random_error;
    const int image_name_error = check_process_image_name();
    if (image_name_error) return image_name_error;
    const int io_accounting_error = check_process_io_accounting();
    if (io_accounting_error) return io_accounting_error;
    const int process_settings_error = check_process_settings();
    if (process_settings_error) return process_settings_error;
    const int text_error = check_ordinal_comparison();
    if (text_error) return text_error;
    const int file_options_error = check_file_open_options();
    if (file_options_error) return file_options_error;
    const int append_error = check_append_only();
    if (append_error) return append_error;
    const int conversion_error = check_text_conversion();
    if (conversion_error) return conversion_error;
    const int adjustment_error = check_clock_adjustment();
    if (adjustment_error) return adjustment_error;
    const int zone_error = check_time_zone();
    if (zone_error) return zone_error;
    const int delay_error = check_delay();
    if (delay_error) return delay_error;
    const int process_times_error = check_process_times();
    if (process_times_error) return process_times_error;
    const int system_times_error = check_system_times();
    if (system_times_error) return system_times_error;
#ifdef __wasm__
    const int topology_error = check_processor_topology();
    if (topology_error) return topology_error;
#endif
    LARGE_INTEGER realtime, first, last, rate, frequency;
    FILETIME ordinary, precise;
    CHECK(QueryClock(&realtime) == 0);
    GetSystemTimeAsFileTime(&ordinary);
    GetSystemTimePreciseAsFileTime(&precise);
    const uint64_t ordinary_ticks = file_ticks(ordinary);
    const uint64_t precise_ticks = file_ticks(precise);
    CHECK(realtime.QuadPart >= INT64_C(116444736000000000));
    const uint64_t earliest = (uint64_t)realtime.QuadPart - UINT64_C(600000000);
    const uint64_t latest = (uint64_t)realtime.QuadPart + UINT64_C(600000000);
    CHECK(ordinary_ticks >= earliest && ordinary_ticks <= latest);
    CHECK(precise_ticks >= earliest && precise_ticks <= latest);
    int calendar_error = check_calendar(earliest, latest);
    if (calendar_error) return calendar_error;
    CHECK(QueryCounter(&first, &rate) == 0 && rate.QuadPart > 0);
    CHECK(QueryPerformanceFrequency(&frequency) && frequency.QuadPart == rate.QuadPart);
    CHECK(QueryPerformanceCounter(&last) && last.QuadPart >= first.QuadPart);
    CHECK(QueryCounter(&first, NULL) == 0 && first.QuadPart >= last.QuadPart);

    UNICODE_STRING path;
    CHECK(Path(L"input/large.bin", &path, NULL, NULL));
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);
    TestBasicInfo basic;
    CHECK(QueryAttributes(&attributes, &basic) == 0 && basic.CreationTime.QuadPart > 0);
    HANDLE input;
    IO_STATUS_BLOCK io;
    CHECK(Open(&input, FILE_GENERIC_READ, &attributes, &io,
        FILE_SHARE_READ, 0x60 /* synchronous nonalert, non-directory */) == 0);
    FreePath(&path);
    int metadata_error = check_open_metadata(input, FILE_GENERIC_READ, 131077);
    if (metadata_error) return metadata_error;
    const int cancel_error = check_cancel_io(input);
    if (cancel_error) return cancel_error;
    CHECK(CopyChunk);
    const int copy_error = check_copy_chunk(input);
    if (copy_error) return copy_error;
    const int file_classes_error = check_file_metadata_classes(input);
    if (file_classes_error) return file_classes_error;
    const int locks_error = check_file_locks(input);
    if (locks_error) return locks_error;
    const int process_information_error = check_process_information(input);
    if (process_information_error) return process_information_error;
    const int process_handles_error = check_process_handles();
    if (process_handles_error) return process_handles_error;
    const int error_mode_error = check_process_error_mode(input);
    if (error_mode_error) return error_mode_error;
    const int handle_flags_error = check_handle_flags(input);
    if (handle_flags_error) return handle_flags_error;
    LARGE_INTEGER position;
    position.QuadPart = 2;
    unsigned char data[8] = {0};
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 2, &position, NULL) == 0);
    CHECK(io.Information == 2 && data[0] == 65 && data[1] == 94);
    CHECK(Query(input, &io, &position, sizeof(position), 14 /* position */) == 0 && position.QuadPart == 4);
    position.QuadPart = -2; /* FILE_USE_FILE_POINTER_POSITION */
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 1, &position, NULL) == 0 && data[0] == 123);
    position.QuadPart = -3;
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 1, &position, NULL) == TEST_INVALID_PARAMETER);
    CHECK(Set(input, &io, &position, sizeof(position), 14) == TEST_INVALID_PARAMETER);
    CHECK(Query(input, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 5);
    position.QuadPart = 123;
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 0, &position, NULL) == 0 && io.Information == 0);
    CHECK(Query(input, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 5);
    position.QuadPart = 123;
    CHECK(Query(input, &io, &position, sizeof(position) - 1, 14) == TEST_LENGTH_MISMATCH);
    CHECK(position.QuadPart == 123);
    position.QuadPart = 131075;
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 8, &position, NULL) == 0 && io.Information == 2);
    CHECK(Query(input, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 131077);
    CHECK(Read(input, NULL, NULL, NULL, &io, data, 1, NULL, NULL) == TEST_END_OF_FILE);
#ifdef __wasm__
    CHECK(FlushEx(input, 2, NULL, 0, &io) == (NTSTATUS)0xc0000022 && io.Information == 0);
#endif
    CHECK(CloseHandle(input));
    CHECK(Query(input, &io, &position, sizeof(position), 14) == TEST_INVALID_HANDLE);

    HANDLE output = CreateFileW(L"output/nt.bin", GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    position.QuadPart = 0;
    CHECK(Write(output, NULL, NULL, NULL, &io, "abc", 3, &position, NULL) == 0);
    position.QuadPart = -1; /* FILE_WRITE_TO_END_OF_FILE */
    CHECK(Write(output, NULL, NULL, NULL, &io, "!", 1, &position, NULL) == 0);
    metadata_error = check_open_metadata(output, FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES, 4);
    if (metadata_error) return metadata_error;
    CHECK(Query(output, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 4);
    position.QuadPart = 1;
    CHECK(Write(output, NULL, NULL, NULL, &io, data, 0, &position, NULL) == 0 && io.Information == 0);
    CHECK(Query(output, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 4);
#ifdef __wasm__
    CHECK(FlushEx(output, 8, NULL, 0, &io) == (NTSTATUS)0xc00000bb && io.Information == 0);
    CHECK(FlushEx(input, 2, NULL, 0, &io) == TEST_INVALID_HANDLE && io.Information == 0);
#endif
    CHECK(FlushEx(output, 0, NULL, 0, &io) == 0);
    CHECK(FlushEx(output, 1, NULL, 0, &io) == 0 && io.Information == 0);
    CHECK(FlushEx(output, 2, NULL, 0, &io) == 0 && io.Information == 0);
    CHECK(FlushEx(output, 4, NULL, 0, &io) == 0 && io.Information == 0);
    const SYSTEMTIME sample_date = {2020, 2, 0, 29, 16, 35, 10, 123};
    FILETIME sample_utc, sample_local, roundtrip;
    CHECK(SystemTimeToFileTime(&sample_date, &sample_utc));
    CHECK(FileTimeToLocalFileTime(&sample_utc, &sample_local));
    CHECK(LocalFileTimeToFileTime(&sample_local, &roundtrip));
    CHECK(file_ticks(roundtrip) == file_ticks(sample_utc));
    CHECK(SetFileTime(output, NULL, NULL, &sample_local));
    CHECK(CloseHandle(output));
    return 0;
}
