/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define TEST_INVALID_HANDLE ((NTSTATUS)0xc0000008)
#define TEST_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define TEST_LENGTH_MISMATCH ((NTSTATUS)0xc0000004)
#define TEST_END_OF_FILE ((NTSTATUS)0xc0000011)

#ifdef __wasm__
typedef FILE_BASIC_INFORMATION TestBasicInfo;
#define Open NtOpenFile
#define Read NtReadFile
#define Write NtWriteFile
#define Query NtQueryInformationFile
#define Set NtSetInformationFile
#define QueryAttributes NtQueryAttributesFile
#define FlushEx NtFlushBuffersFileEx
#define QueryClock NtQuerySystemTime
#define QueryCounter NtQueryPerformanceCounter
#define Path RtlDosPathNameToNtPathName_U
#define FreePath RtlFreeUnicodeString
#else
typedef FILE_BASIC_INFO TestBasicInfo;
#pragma warning(disable:4191) /* GetProcAddress uses an untyped function pointer. */
typedef NTSTATUS (NTAPI *OpenFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *ReadFn)(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,PLARGE_INTEGER,PULONG);
typedef NTSTATUS (NTAPI *QueryFn)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG);
typedef NTSTATUS (NTAPI *AttributesFn)(POBJECT_ATTRIBUTES,PVOID);
typedef NTSTATUS (NTAPI *FlushExFn)(HANDLE,ULONG,PVOID,ULONG,PIO_STATUS_BLOCK);
typedef NTSTATUS (NTAPI *QueryClockFn)(PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *QueryCounterFn)(PLARGE_INTEGER,PLARGE_INTEGER);
typedef BOOLEAN (NTAPI *PathFn)(PCWSTR,PUNICODE_STRING,PWSTR*,PVOID);
typedef void (NTAPI *FreePathFn)(PUNICODE_STRING);
static OpenFn Open;
static ReadFn Read, Write;
static QueryFn Query, Set;
static AttributesFn QueryAttributes;
static FlushExFn FlushEx;
static QueryClockFn QueryClock;
static QueryCounterFn QueryCounter;
static PathFn Path;
static FreePathFn FreePath;
#endif
int main(void)
{
#ifndef __wasm__
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    Open = (OpenFn)GetProcAddress(module, "NtOpenFile");
    Read = (ReadFn)GetProcAddress(module, "NtReadFile");
    Write = (ReadFn)GetProcAddress(module, "NtWriteFile");
    Query = (QueryFn)GetProcAddress(module, "NtQueryInformationFile");
    Set = (QueryFn)GetProcAddress(module, "NtSetInformationFile");
    QueryAttributes = (AttributesFn)GetProcAddress(module, "NtQueryAttributesFile");
    FlushEx = (FlushExFn)GetProcAddress(module, "NtFlushBuffersFileEx");
    QueryClock = (QueryClockFn)GetProcAddress(module, "NtQuerySystemTime");
    QueryCounter = (QueryCounterFn)GetProcAddress(module, "NtQueryPerformanceCounter");
    Path = (PathFn)GetProcAddress(module, "RtlDosPathNameToNtPathName_U");
    FreePath = (FreePathFn)GetProcAddress(module, "RtlFreeUnicodeString");
    CHECK(Open && Read && Write && Query && Set && QueryAttributes && FlushEx && Path && FreePath);
    CHECK(QueryClock && QueryCounter);
#endif
    LARGE_INTEGER realtime, first, last, rate, frequency;
    FILETIME ordinary, precise;
    CHECK(QueryClock(&realtime) == 0);
    GetSystemTimeAsFileTime(&ordinary);
    GetSystemTimePreciseAsFileTime(&precise);
    const uint64_t ordinary_ticks = ((uint64_t)ordinary.dwHighDateTime << 32) | ordinary.dwLowDateTime;
    const uint64_t precise_ticks = ((uint64_t)precise.dwHighDateTime << 32) | precise.dwLowDateTime;
    CHECK(realtime.QuadPart >= INT64_C(116444736000000000));
    const uint64_t earliest = (uint64_t)realtime.QuadPart - UINT64_C(600000000);
    const uint64_t latest = (uint64_t)realtime.QuadPart + UINT64_C(600000000);
    CHECK(ordinary_ticks >= earliest && ordinary_ticks <= latest);
    CHECK(precise_ticks >= earliest && precise_ticks <= latest);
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
    CHECK(CloseHandle(input));
    CHECK(Query(input, &io, &position, sizeof(position), 14) == TEST_INVALID_HANDLE);

    HANDLE output = CreateFileW(L"output/nt.bin", GENERIC_WRITE, FILE_SHARE_READ,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    position.QuadPart = 0;
    CHECK(Write(output, NULL, NULL, NULL, &io, "abc", 3, &position, NULL) == 0);
    position.QuadPart = -1; /* FILE_WRITE_TO_END_OF_FILE */
    CHECK(Write(output, NULL, NULL, NULL, &io, "!", 1, &position, NULL) == 0);
    CHECK(Query(output, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 4);
    position.QuadPart = 1;
    CHECK(Write(output, NULL, NULL, NULL, &io, data, 0, &position, NULL) == 0 && io.Information == 0);
    CHECK(Query(output, &io, &position, sizeof(position), 14) == 0 && position.QuadPart == 4);
#ifdef __wasm__
    CHECK(FlushEx(output, 1, NULL, 0, &io) == (NTSTATUS)0xc00000bb && io.Information == 0);
#endif
    CHECK(FlushEx(output, 0, NULL, 0, &io) == 0);
    CHECK(CloseHandle(output));
    return 0;
}
