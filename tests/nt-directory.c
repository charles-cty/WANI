/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#define CHECK(value) do { if (!(value)) return __LINE__; } while (0)
#ifdef __wasm__
#define TEST_ABORT() __builtin_trap()
#define QueryDirectory NtQueryDirectoryFile
#define OpenDirectory NtOpenFile
#define MakePath RtlDosPathNameToNtPathName_U
#define FreePath RtlFreeUnicodeString
#else
#define TEST_ABORT() ExitProcess(250)
#pragma warning(disable:4191)
typedef NTSTATUS (NTAPI *QueryFn)(HANDLE,HANDLE,PIO_APC_ROUTINE,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG,BOOLEAN,PUNICODE_STRING,BOOLEAN);
typedef NTSTATUS (NTAPI *OpenFn)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,ULONG,ULONG);
typedef BOOLEAN (NTAPI *PathFn)(PCWSTR,PUNICODE_STRING,PWSTR*,PVOID);
typedef void (NTAPI *FreeFn)(PUNICODE_STRING);
static QueryFn QueryDirectory;
static OpenFn OpenDirectory;
static PathFn MakePath;
static FreeFn FreePath;
#endif
static unsigned char buffer[65536];
static void emit(const void* bytes, DWORD length)
{
    DWORD count;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, length, &count, NULL) || count != length) TEST_ABORT();
}
static void word(uint32_t value) { emit(&value, sizeof(value)); }
static HANDLE directory(void)
{
    UNICODE_STRING name;
    if (!MakePath(L"input/", &name, NULL, NULL)) return INVALID_HANDLE_VALUE;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE handle;
    NTSTATUS status = OpenDirectory(&handle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes,
        &io, 7, 0x4021); /* directory, synchronous, backup intent */
    FreePath(&name);
    return status ? INVALID_HANDLE_VALUE : handle;
}
static NTSTATUS query(HANDLE handle, ULONG kind, ULONG capacity, BOOLEAN single, const WCHAR* pattern, BOOLEAN restart)
{
    UNICODE_STRING mask;
    mask.Buffer = (WCHAR*)pattern;
    mask.Length = 0;
    if (pattern) while (pattern[mask.Length / 2]) mask.Length += 2;
    mask.MaximumLength = mask.Length;
    IO_STATUS_BLOCK io;
    io.Information = 0;
    NTSTATUS status = QueryDirectory(handle, NULL, NULL, NULL, &io, buffer, capacity, kind,
        single, pattern ? &mask : NULL, restart);
    word((uint32_t)status);
    word((uint32_t)io.Information);
    /* Compare names and linkage lengths, not timestamps or filesystem IDs. */
    if ((status == 0 || (uint32_t)status == 0x80000005) && io.Information) {
        ULONG position = 0;
        ULONG name_offset = kind == 12 ? 12 : kind == 1 ? 64 : kind == 2 ? 68 : 94;
        ULONG length_offset = kind == 12 ? 8 : 60;
        for (;;) {
            if (position + name_offset > io.Information) break;
            uint32_t next = *(uint32_t*)(buffer + position);
            uint32_t bytes = *(uint32_t*)(buffer + position + length_offset);
            word(bytes);
            ULONG available = (ULONG)io.Information - position - name_offset;
            emit(buffer + position + name_offset, bytes < available ? bytes : available);
            if (!next) break;
            if (next > io.Information - position) TEST_ABORT();
            position += next;
        }
    }
    return status;
}
int main(void)
{
#ifndef __wasm__
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    QueryDirectory = (QueryFn)GetProcAddress(module, "NtQueryDirectoryFile");
    OpenDirectory = (OpenFn)GetProcAddress(module, "NtOpenFile");
    MakePath = (PathFn)GetProcAddress(module, "RtlDosPathNameToNtPathName_U");
    FreePath = (FreeFn)GetProcAddress(module, "RtlFreeUnicodeString");
    CHECK(QueryDirectory && OpenDirectory && MakePath && FreePath);
#endif
    const ULONG classes[] = {1, 2, 3, 12};
    const ULONG capacities[] = {0, 11, 12, 13, 14, 63, 64, 67, 68, 93, 94, 95, 96, 128};
    for (unsigned c = 0; c < 4; ++c) {
        for (unsigned n = 0; n < sizeof(capacities) / sizeof(capacities[0]); ++n) {
            HANDLE handle = directory();
            CHECK(handle != INVALID_HANDLE_VALUE);
            query(handle, classes[c], capacities[n], TRUE, L"file001.txt", TRUE);
            query(handle, classes[c], 512, TRUE, NULL, FALSE);
            query(handle, classes[c], 512, TRUE, L"plain", TRUE); /* captured mask stays fixed */
            CHECK(CloseHandle(handle));
        }
        HANDLE handle = directory();
        CHECK(handle != INVALID_HANDLE_VALUE);
        unsigned pages = 0;
        NTSTATUS status = query(handle, classes[c], 512, FALSE, L"*.txt", FALSE);
        while (!status && ++pages < 400) status = query(handle, classes[c], 512, FALSE, NULL, FALSE);
        CHECK((uint32_t)status == 0x80000006 && pages > 1 && pages < 400);
        query(handle, classes[c], 65536, FALSE, NULL, TRUE);
        CHECK(CloseHandle(handle));
    }
    HANDLE handle = directory();
    CHECK(handle != INVALID_HANDLE_VALUE);
    query(handle, 12, 512, FALSE, L"absent*", TRUE);
    query(handle, 12, 512, FALSE, NULL, FALSE);
    CHECK(CloseHandle(handle));
    query(handle, 12, 512, FALSE, NULL, FALSE);
    return 0;
}
