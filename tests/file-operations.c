/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <fileapi.h>
#include <memoryapi.h>
#include <winternl.h>
#include <winioctl.h>
#include <stddef.h>
#include <stdint.h>
#include "win32-check.h"
#ifndef __wasm__
NTSTATUS WINAPI NtQueryVirtualMemory(HANDLE, const void*, ULONG, void*, SIZE_T, SIZE_T*);
#endif

typedef struct CopyTrace {
    DWORD start, chunks, finish;
    ULONGLONG bytes;
    DWORD action;
    BOOL invalid;
    BOOL* cancel;
} CopyTrace;

static DWORD WINAPI copy_progress(LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER stream_size,
    LARGE_INTEGER stream_done, DWORD stream, DWORD reason, HANDLE source, HANDLE target, void* context)
{
    CopyTrace* trace = context;
    if (total.QuadPart != 131077 || stream != 1 || stream_size.QuadPart != total.QuadPart ||
        stream_done.QuadPart != done.QuadPart || !source || !target) trace->invalid = TRUE;
    if (reason == CALLBACK_STREAM_SWITCH) {
        if (trace->start++ || done.QuadPart) trace->invalid = TRUE;
    } else if (reason == CALLBACK_CHUNK_FINISHED) {
        ++trace->chunks;
        if ((ULONGLONG)done.QuadPart <= trace->bytes || done.QuadPart > total.QuadPart) trace->invalid = TRUE;
        trace->bytes = done.QuadPart;
        if (trace->cancel) *trace->cancel = TRUE;
    } else trace->invalid = TRUE;
    return trace->action;
}

static COPYFILE2_MESSAGE_ACTION WINAPI copy2_progress(const COPYFILE2_MESSAGE* message, void* context)
{
    CopyTrace* trace = context;
    switch (message->Type) {
    case COPYFILE2_CALLBACK_STREAM_STARTED:
        if (trace->start++ || message->Info.StreamStarted.uliTotalFileSize.QuadPart != 131077)
            trace->invalid = TRUE;
        break;
    case COPYFILE2_CALLBACK_CHUNK_FINISHED:
        ++trace->chunks;
        trace->bytes = message->Info.ChunkFinished.uliTotalBytesTransferred.QuadPart;
        break;
    case COPYFILE2_CALLBACK_STREAM_FINISHED:
        if (trace->finish++ || message->Info.StreamFinished.uliTotalBytesTransferred.QuadPart != 131077)
            trace->invalid = TRUE;
        break;
    default: break;
    }
    return COPYFILE2_PROGRESS_CONTINUE;
}

static int check_file_attributes(void)
{
    const WCHAR* path = L"output/attributes.bin";
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
    CHECK((GetFileAttributesW(path) & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN)) ==
        (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
    CHECK(CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE metadata = CreateFileW(path, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    DWORD bytes = 99;
    char byte = 0;
    CHECK(!ReadFile(metadata, &byte, 1, &bytes, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!WriteFile(metadata, &byte, 1, &bytes, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(metadata));
    CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL));
    CHECK(!(GetFileAttributesW(path) & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN)));
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file) && DeleteFileW(path));
    const WCHAR* directory = L"output/attributes-dir";
    CHECK(CreateDirectoryW(directory, NULL));
    CHECK(SetFileAttributesW(directory, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_DIRECTORY));
    CHECK(GetFileAttributesW(directory) & FILE_ATTRIBUTE_HIDDEN);
    CHECK(SetFileAttributesW(directory, FILE_ATTRIBUTE_NORMAL) && RemoveDirectoryW(directory));
#ifdef __wasm__
    CHECK(!SetFileAttributesW(L"input/input.bin", FILE_ATTRIBUTE_READONLY) &&
        GetLastError() == ERROR_ACCESS_DENIED);
#endif
    return 0;
}

static int check_copy_progress(void)
{
    const char source[] = "input/large.bin";
    const char canceled[] = "output/canceled.bin";
    CopyTrace trace = {.action = PROGRESS_CANCEL};
    CHECK(!CopyFileExA(source, canceled, copy_progress, &trace, NULL, COPY_FILE_FAIL_IF_EXISTS));
    CHECK(GetLastError() == ERROR_REQUEST_ABORTED && trace.start == 1 && !trace.chunks && !trace.invalid);
    CHECK(GetFileAttributesA(canceled) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

#ifdef __wasm__
    BOOL cancel_during_copy = FALSE;
    trace = (CopyTrace){.cancel = &cancel_during_copy};
    CHECK(!CopyFileExA(source, canceled, copy_progress, &trace, &cancel_during_copy, COPY_FILE_FAIL_IF_EXISTS));
    CHECK(GetLastError() == ERROR_REQUEST_ABORTED && trace.start == 1 && trace.chunks == 1 &&
        trace.bytes == 65536 && !trace.invalid);
    CHECK(GetFileAttributesA(canceled) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
#endif

    BOOL cancel = TRUE;
    COPYFILE2_EXTENDED_PARAMETERS params = {sizeof(params), COPY_FILE_FAIL_IF_EXISTS, &cancel, NULL, NULL};
    CHECK(CopyFile2(L"input/large.bin", L"output/canceled.bin", &params) == HRESULT_FROM_WIN32(ERROR_REQUEST_ABORTED));
    CHECK(GetFileAttributesA(canceled) == INVALID_FILE_ATTRIBUTES);

    trace = (CopyTrace){.action = PROGRESS_STOP};
    CHECK(!CopyFileExA(source, "output/stopped.bin", copy_progress, &trace, NULL, COPY_FILE_FAIL_IF_EXISTS));
    CHECK(GetLastError() == ERROR_REQUEST_ABORTED && trace.start == 1 && !trace.chunks && !trace.invalid);

    trace = (CopyTrace){0};
    cancel = FALSE;
    params.pProgressRoutine = copy2_progress;
    params.pvCallbackContext = &trace;
    CHECK(CopyFile2(L"input/large.bin", L"output/progress.bin", &params) == S_OK);
    CHECK(trace.start == 1 && trace.chunks && trace.finish == 1 && trace.bytes == 131077 && !trace.invalid);
    CHECK(CopyFileA("input/input.bin", "output/narrow.bin", TRUE));
    return 0;
}

static int check_reopen_file(void)
{
    HANDLE source = CreateFileW(L"input\\input.bin", GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(source != INVALID_HANDLE_VALUE);
    DWORD count;
    unsigned char data[2];
    CHECK(ReadFile(source, data, sizeof(data), &count, NULL) && count == 2 && data[0] == 'a' && data[1] == 'B');
    CHECK(ReOpenFile(source, GENERIC_READ, 0, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    HANDLE reopened = ReOpenFile(source, GENERIC_READ, FILE_SHARE_READ, 0);
    CHECK(reopened != INVALID_HANDLE_VALUE && reopened != source);
    CHECK(!CompareObjectHandles(source, reopened) && GetLastError() == ERROR_NOT_SAME_OBJECT);
    CHECK(ReadFile(reopened, data, 1, &count, NULL) && count == 1 && data[0] == 'a');
    CHECK(ReadFile(source, data, 1, &count, NULL) && count == 1 && data[0] == 0);
    CHECK(CloseHandle(source));
    CHECK(ReadFile(reopened, data, 1, &count, NULL) && count == 1 && data[0] == 'B');
    HANDLE metadata = ReOpenFile(reopened, 0, FILE_SHARE_READ, 0);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    LARGE_INTEGER size;
    CHECK(GetFileSizeEx(metadata, &size) && size.QuadPart == 5);
    CHECK(!ReadFile(metadata, data, 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(metadata) && CloseHandle(reopened));
    CHECK(ReOpenFile(reopened, GENERIC_READ, FILE_SHARE_READ, 0) == INVALID_HANDLE_VALUE &&
        GetLastError() == ERROR_INVALID_HANDLE);
    return 0;
}

static int check_timestamp_suppression(void)
{
    const HANDLE file = CreateFileW(L"output/timestamps.tmp", GENERIC_WRITE | DELETE, 0, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    const HANDLE process = GetCurrentProcess();
    HANDLE duplicate;
    CHECK(DuplicateHandle(process, file, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS));

    const FILETIME preserved = {0x1880c000, 0x01d5ee96};
    const FILETIME suppress = {UINT32_MAX, UINT32_MAX};
    CHECK(SetFileTime(file, NULL, &preserved, &preserved));
    CHECK(SetFileTime(file, NULL, &suppress, &suppress));
    DWORD bytes;
    CHECK(WriteFile(duplicate, "x", 1, &bytes, NULL) && bytes == 1);
    FILETIME access, write;
    CHECK(GetFileTime(duplicate, NULL, &access, &write));
    CHECK(!CompareFileTime(&access, &preserved) && !CompareFileTime(&write, &preserved));
    const FILETIME updated = {0x1880c100, 0x01d5ee96};
    CHECK(SetFileTime(duplicate, NULL, NULL, &updated));
    CHECK(GetFileTime(file, NULL, &access, &write) && !CompareFileTime(&write, &updated));
    CHECK(CloseHandle(duplicate) && CloseHandle(file));
    return 0;
}

static int check_unlink_on_close(void)
{
    const WCHAR path[] = L"output/unlink.tmp";
    const HANDLE file = CreateFileW(path, GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    const HANDLE observer = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(observer != INVALID_HANDLE_VALUE);
    HANDLE duplicate;
    const HANDLE process = GetCurrentProcess();
    CHECK(DuplicateHandle(process, file, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS));
    DWORD written;
    CHECK(WriteFile(file, "abc", 3, &written, NULL) && written == 3);

    DWORD flags = 3; /* DELETE | POSIX_SEMANTICS */
    CHECK(!SetFileInformationByHandle(observer, FileDispositionInfoEx, &flags, sizeof(flags)) &&
        GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(SetFileInformationByHandle(file, FileDispositionInfoEx, &flags, sizeof(flags)));
    FILE_STANDARD_INFO standard;
    CHECK(GetFileInformationByHandleEx(duplicate, FileStandardInfo, &standard, sizeof(standard)) && standard.DeletePending);
    FILE_DISPOSITION_INFO clear = {FALSE};
    CHECK(SetFileInformationByHandle(duplicate, FileDispositionInfo, &clear, sizeof(clear)));
    CHECK(GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard)) && !standard.DeletePending);
    CHECK(SetFileInformationByHandle(duplicate, FileDispositionInfoEx, &flags, sizeof(flags)));
    CHECK(CloseHandle(file));
    CHECK(GetFileInformationByHandleEx(duplicate, FileStandardInfo, &standard, sizeof(standard)) && standard.DeletePending);
    CHECK(CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE);
    CHECK(CloseHandle(duplicate));
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

    const HANDLE replacement = CreateFileW(path, GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(replacement != INVALID_HANDLE_VALUE);
    LARGE_INTEGER old_size, new_size;
    CHECK(GetFileSizeEx(observer, &old_size) && old_size.QuadPart == 3);
    CHECK(GetFileSizeEx(replacement, &new_size) && !new_size.QuadPart);
    CHECK(CloseHandle(observer) && CloseHandle(replacement));
    return 0;
}

static int check_process_heap(void)
{
    HANDLE heap = GetProcessHeap();
    CHECK(heap != NULL);
    unsigned char* data = HeapAlloc(heap, HEAP_ZERO_MEMORY, 17);
    CHECK(data && HeapSize(heap, 0, data) == 17);
    for (unsigned i = 0; i < 17; ++i) {
        CHECK(data[i] == 0);
        data[i] = (unsigned char)(i + 13);
    }
    void* neighbor = HeapAlloc(heap, 0, 32);
    CHECK(neighbor != NULL);
    unsigned char* grown = HeapReAlloc(heap, HEAP_ZERO_MEMORY, data, 4096);
    CHECK(grown && HeapSize(heap, 0, grown) == 4096);
    for (unsigned i = 0; i < 17; ++i) CHECK(grown[i] == (unsigned char)(i + 13));
    for (unsigned i = 17; i < 4096; ++i) CHECK(grown[i] == 0);
    volatile SIZE_T unavailable = (SIZE_T)-1;
    CHECK(!HeapReAlloc(heap, 0, grown, unavailable));
    CHECK(HeapSize(heap, 0, grown) == 4096 && grown[16] == 29);
    CHECK(HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, grown, 17) == grown);
    CHECK(HeapSize(heap, 0, grown) == 17 && grown[16] == 29);
    CHECK(HeapFree(heap, 0, neighbor));
    CHECK(HeapFree(heap, 0, grown));
    void* empty = HeapAlloc(heap, 0, 0);
    CHECK(empty && HeapSize(heap, 0, empty) == 0);
    CHECK(HeapFree(heap, 0, empty));
    return 0;
}

static BOOL rename_output(HANDLE file, FILE_INFO_BY_HANDLE_CLASS kind, const WCHAR* target)
{
    union {
        FILE_RENAME_INFO info;
        unsigned char bytes[offsetof(FILE_RENAME_INFO, FileName) + MAX_PATH * sizeof(WCHAR)];
    } request = {0};
    DWORD count = 0;
    while (count < MAX_PATH && target[count]) ++count;
    if (count >= MAX_PATH) return FALSE;
    WCHAR* name = (WCHAR*)(request.bytes + offsetof(FILE_RENAME_INFO, FileName));
    for (DWORD i = 0; i < count; ++i) name[i] = target[i];
#ifdef __wasm__
    name[count] = L'X'; /* A counted guest name must ignore the following code unit. */
#endif
    request.info.FileNameLength = count * sizeof(WCHAR);
    return SetFileInformationByHandle(file, kind, &request,
        (DWORD)offsetof(FILE_RENAME_INFO, FileName) + request.info.FileNameLength);
}

static int check_private_heaps(void)
{
    const DWORD original_count = GetProcessHeaps(0, NULL);
    CHECK(original_count >= 1);
    HANDLE fixed = HeapCreate(HEAP_NO_SERIALIZE, 4096, 262144);
    HANDLE growing = HeapCreate(0, 0, 0);
    CHECK(fixed && growing && fixed != growing && fixed != GetProcessHeap());
    HANDLE short_list[2] = {NULL, INVALID_HANDLE_VALUE};
    CHECK(GetProcessHeaps(1, short_list) == original_count + 2);
    CHECK(short_list[0] == GetProcessHeap() && short_list[1] == INVALID_HANDLE_VALUE);
    HANDLE heaps[32];
    const DWORD count = GetProcessHeaps(ARRAYSIZE(heaps), heaps);
    CHECK(count == original_count + 2 && count <= ARRAYSIZE(heaps));
    BOOL found_fixed = FALSE, found_growing = FALSE;
    for (DWORD i = 0; i < count; ++i) {
        if (heaps[i] == fixed) found_fixed = TRUE;
        if (heaps[i] == growing) found_growing = TRUE;
    }
    CHECK(found_fixed && found_growing);
    ULONG mode = 99;
    SIZE_T required = 0;
    CHECK(!HeapQueryInformation(fixed, HeapCompatibilityInformation, &mode, sizeof(mode) - 1, &required));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && required == sizeof(mode) && mode == 99);
    CHECK(HeapQueryInformation(fixed, HeapCompatibilityInformation, &mode, sizeof(mode), &required));
    CHECK(mode == 0 && required == sizeof(mode));
    unsigned char* data = HeapAlloc(fixed, HEAP_ZERO_MEMORY, 17);
    CHECK(data && HeapSize(fixed, 0, data) == 17 && data[0] == 0 && data[16] == 0);
    data[16] = 77;
    unsigned char* larger = HeapReAlloc(fixed, HEAP_ZERO_MEMORY, data, 4097);
    CHECK(larger && larger[16] == 77 && larger[17] == 0 && larger[4096] == 0);
    CHECK(!HeapAlloc(fixed, 0, 524288));
    CHECK(HeapSize(fixed, 0, larger) == 4097);
    CHECK(HeapValidate(fixed, 0, NULL) && HeapValidate(fixed, 0, larger));
#ifdef __wasm__
    CHECK(HeapSize(growing, 0, larger) == (SIZE_T)-1);
    CHECK(!HeapFree(growing, 0, larger));
    CHECK(!HeapValidate(growing, 0, larger) && !HeapValidate(fixed, 0, larger + 1));
#endif
    unsigned char* other = HeapAlloc(growing, 0, 524288);
    CHECK(other && HeapSize(growing, 0, other) == 524288);
    other[524287] = 61;
    CHECK(HeapDestroy(fixed));
    CHECK(other[524287] == 61 && HeapFree(growing, 0, other));
    CHECK(HeapDestroy(growing));
    CHECK(GetProcessHeaps(0, NULL) == original_count);
#ifdef __wasm__
    CHECK(!HeapAlloc(fixed, 0, 32));
    CHECK(!HeapDestroy(growing) && GetLastError() == ERROR_INVALID_HANDLE);
    const size_t pages = __builtin_wasm_memory_size(0);
    void* reclaimed = HeapAlloc(GetProcessHeap(), 0, 524288);
    CHECK(reclaimed && __builtin_wasm_memory_size(0) == pages);
    CHECK(HeapFree(GetProcessHeap(), 0, reclaimed));
#endif
    return 0;
}

static int check_temporary_paths(void)
{
    WCHAR path[MAX_PATH], output[MAX_PATH];
#ifdef __wasm__
    CHECK(GetTempPathW(MAX_PATH, path) == 3 && path[0] == 'C' && path[1] == ':' && path[2] == '\\' && !path[3]);
#endif
    const DWORD units = GetFullPathNameW(L"output\\", MAX_PATH, output, NULL);
    CHECK(units && units < MAX_PATH);
    CHECK(SetEnvironmentVariableW(L"TMP", output));
    CHECK(GetTempPathW(0, NULL) == units + 1);
    CHECK(GetTempPathW(MAX_PATH, path) == units);
    for (DWORD index = 0; index <= units; ++index) CHECK(path[index] == output[index]);
#ifdef __wasm__
    CHECK(GetTempPath2W(MAX_PATH, path) == units);
#endif
    char narrow[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, narrow) == units);

    char candidate[MAX_PATH];
    CHECK(GetTempFileNameA(narrow, "named", 0xabcd, candidate) == 0xabcd);
    CHECK(GetFileAttributesA(candidate) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
    HANDLE file = CreateFileA(candidate, GENERIC_WRITE, 0, NULL,
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    CHECK(GetFileAttributesA(candidate) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

    WCHAR generated[MAX_PATH];
    CHECK(GetTempFileNameW(path, L"generated", 0, generated) != 0);
    CHECK(GetFileAttributesW(generated) != INVALID_FILE_ATTRIBUTES);
#ifdef __wasm__
    CHECK(GetTempFileNameW(L"input", L"gen", 0, generated) == 0 && GetLastError() == ERROR_ACCESS_DENIED);
#endif
    return 0;
}

#ifndef __wasm32__
static int check_virtual_memory(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const SIZE_T page = system.dwPageSize;
    unsigned char* memory = VirtualAlloc(NULL, page + 3, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(memory && (uintptr_t)memory % system.dwAllocationGranularity == 0);
    CHECK(memory[0] == 0 && memory[page + 2] == 0);
    memory[page + 2] = 93;

    MEMORY_BASIC_INFORMATION info;
    CHECK(VirtualQuery(memory + page + 2, &info, sizeof(info)) == sizeof(info));
    CHECK(info.BaseAddress == memory + page && info.AllocationBase == memory && info.RegionSize == page &&
        info.State == MEM_COMMIT && info.Protect == PAGE_READWRITE && info.Type == MEM_PRIVATE);
    CHECK(VirtualAlloc(memory + page + 2, 1, MEM_COMMIT, PAGE_READWRITE) == memory + page && memory[page + 2] == 93);
    CHECK(!VirtualAlloc(memory + 2 * page - 1, 2, MEM_COMMIT, PAGE_READWRITE) &&
        GetLastError() == ERROR_INVALID_ADDRESS && memory[page + 2] == 93);
    CHECK(!VirtualFree(memory + page, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
    CHECK(!VirtualFree(memory, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualQuery(memory, &info, sizeof(info)) == sizeof(info) && info.State == MEM_FREE);

#ifdef __wasm__
    const SIZE_T backed = __builtin_wasm_memory_size(0);
    void* executable = VirtualAlloc(NULL, page, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    MEMORY_BASIC_INFORMATION executable_info;
    CHECK(executable && VirtualQuery(executable, &executable_info, sizeof(executable_info)) == sizeof(executable_info) &&
        executable_info.Protect == PAGE_EXECUTE_READWRITE && VirtualFree(executable, 0, MEM_RELEASE));
    CHECK(!VirtualAlloc(NULL, 17 * 1024 * 1024, MEM_COMMIT, PAGE_READWRITE) &&
        GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    unsigned char* recycled = VirtualAlloc2(NULL, NULL, page + 3, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0);
    CHECK(recycled && __builtin_wasm_memory_size(0) == backed && recycled[page + 2] == 0);
    CHECK(VirtualFreeEx(GetCurrentProcess(), recycled, 0, MEM_RELEASE));
#endif
    memory = VirtualAlloc(NULL, 3 * page, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(memory && VirtualQuery(memory, &info, sizeof(info)) == sizeof(info));
    CHECK(info.State == MEM_RESERVE && info.AllocationProtect == PAGE_NOACCESS &&
        info.RegionSize == 3 * page && info.Type == MEM_PRIVATE);
    CHECK(!VirtualAlloc(memory, 3 * page, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualAlloc(memory + page + 3, 1, MEM_COMMIT, PAGE_READWRITE) == memory + page);
    CHECK(memory[page + 3] == 0);
    memory[page + 3] = 55;
    CHECK(VirtualAlloc(memory + 2 * page, 1, MEM_COMMIT, PAGE_READWRITE) == memory + 2 * page);
    memory[2 * page] = 66;
    CHECK(VirtualQuery(memory, &info, sizeof(info)) == sizeof(info) &&
        info.State == MEM_RESERVE && info.RegionSize == page);
    CHECK(VirtualQuery(memory + page, &info, sizeof(info)) == sizeof(info) &&
        info.State == MEM_COMMIT && info.RegionSize == 2 * page && info.AllocationBase == memory &&
        info.AllocationProtect == PAGE_NOACCESS && info.Protect == PAGE_READWRITE);
    CHECK(!VirtualFree(memory + 3 * page - 1, 2, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(memory[2 * page] == 66);
    CHECK(VirtualFree(memory + page + 3, 1, MEM_DECOMMIT));
    CHECK(VirtualQuery(memory + page, &info, sizeof(info)) == sizeof(info) &&
        info.State == MEM_RESERVE && info.RegionSize == page && memory[2 * page] == 66);
    CHECK(VirtualAlloc(memory + page, 2 * page, MEM_COMMIT, PAGE_READWRITE) == memory + page);
    CHECK(memory[page + 3] == 0 && memory[2 * page] == 66);
    CHECK(VirtualFree(memory, 0, MEM_DECOMMIT));
    CHECK(VirtualQuery(memory, &info, sizeof(info)) == sizeof(info) &&
        info.State == MEM_RESERVE && info.RegionSize == 3 * page);
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
    CHECK(VirtualAlloc(memory, 3 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == memory);
    CHECK(memory[page + 3] == 0 && memory[2 * page] == 0);
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
#ifdef __wasm__
    unsigned char* fixed = (void*)(uintptr_t)UINT64_C(0x300000000);
    CHECK(VirtualAlloc(fixed, 2 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == fixed);
    CHECK(!VirtualAlloc(fixed + page, page, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_INVALID_ADDRESS);
    DWORD previous = 0;
    CHECK(VirtualProtect(fixed + page + 1, 1, PAGE_READONLY, &previous) && previous == PAGE_READWRITE);
    CHECK(VirtualQuery(fixed + page, &info, sizeof(info)) == sizeof(info) && info.Protect == PAGE_READONLY);
    CHECK(VirtualFree(fixed, 0, MEM_RELEASE));
#endif
    return 0;
}

static int check_virtual_memory_handles(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const SIZE_T page = system.dwPageSize;
    const DWORD id = GetCurrentProcessId();
    HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
    HANDLE operation = OpenProcess(PROCESS_VM_OPERATION, FALSE, id);
    CHECK(query && operation);
    CHECK(!VirtualAllocEx(query, NULL, page, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_ACCESS_DENIED);
    unsigned char* base = VirtualAllocEx(operation, NULL, 3 * page, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base);
    CHECK(VirtualAllocEx(operation, base + page, page, MEM_COMMIT, PAGE_READWRITE) == base + page);
    CHECK(VirtualAllocEx(operation, base + 2 * page, page, MEM_COMMIT, PAGE_READWRITE) == base + 2 * page);

    MEMORY_BASIC_INFORMATION basic;
    CHECK(!VirtualQueryEx(operation, base, &basic, sizeof(basic)) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(VirtualQueryEx(query, base + page, &basic, sizeof(basic)) == sizeof(basic) &&
        basic.AllocationBase == base && basic.State == MEM_COMMIT && basic.RegionSize == 2 * page);
    CHECK(!VirtualFreeEx(query, base, 0, MEM_RELEASE) && GetLastError() == ERROR_ACCESS_DENIED);

    WIN32_MEMORY_REGION_INFORMATION region = {.CommitSize = 123};
    SIZE_T returned = 99;
    const SIZE_T prefix = offsetof(WIN32_MEMORY_REGION_INFORMATION, CommitSize);
    CHECK(!QueryVirtualMemoryInformation(query, base + page, MemoryRegionInfo, &region, sizeof(region) - 1, &returned) &&
        GetLastError() == ERROR_BAD_LENGTH && returned == 99 && region.CommitSize == 123);
    CHECK(NtQueryVirtualMemory(query, base + page, 3 /* MemoryRegionInformation */,
        &region, prefix + 1, &returned) == 0);
    CHECK(returned == prefix && region.CommitSize == 123 && region.RegionSize == 3 * page);
    CHECK(QueryVirtualMemoryInformation(query, base + 1, MemoryRegionInfo, &region, sizeof(region), &returned) &&
        returned == sizeof(region) && region.AllocationBase == base && region.AllocationProtect == PAGE_NOACCESS &&
        region.RegionSize == 3 * page && region.CommitSize == 2 * page && region.Private);
    CHECK(VirtualFreeEx(operation, base + page, page, MEM_DECOMMIT));
    CHECK(QueryVirtualMemoryInformation(query, base + 2 * page + 1, MemoryRegionInfo, &region, sizeof(region), &returned) &&
        region.AllocationBase == base && region.RegionSize == 3 * page && region.CommitSize == page);
    CHECK(VirtualFreeEx(operation, base, 0, MEM_RELEASE));
    CHECK(!QueryVirtualMemoryInformation(query, base, MemoryRegionInfo, &region, sizeof(region), &returned) &&
        GetLastError() == ERROR_UNEXP_NET_ERR && region.CommitSize == page);
    CHECK(CloseHandle(query) && CloseHandle(operation));
    return 0;
}

#endif

static int check_process_memory_copy(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const SIZE_T page = system.dwPageSize;
    const DWORD id = GetCurrentProcessId();
    HANDLE reader = OpenProcess(PROCESS_VM_READ, FALSE, id);
    HANDLE writer = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, id);
    CHECK(reader && writer);
#ifdef __wasm32__
    unsigned char* base = VirtualAlloc(NULL, 2 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base);
    unsigned char* end = (unsigned char*)(uintptr_t)(__builtin_wasm_memory_size(0) * 65536u - 3);
#else
    unsigned char* base = VirtualAlloc(NULL, 2 * page, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base && VirtualAlloc(base, page, MEM_COMMIT, PAGE_READWRITE) == base);
    unsigned char* end = base + page - 3;
#endif
    const unsigned char input[] = {13, 47, 191};
    unsigned char output[sizeof(input)] = {0};
    SIZE_T copied = 99;
    CHECK(WriteProcessMemory(writer, end, input, sizeof(input), &copied) && copied == sizeof(input));
    CHECK(ReadProcessMemory(reader, end, output, sizeof(output), &copied) && copied == sizeof(output));
    CHECK(output[0] == 13 && output[1] == 47 && output[2] == 191);
    CHECK(FlushInstructionCache(GetCurrentProcess(), NULL, 0));
    CHECK(!ReadProcessMemory(writer, end, output, sizeof(output), &copied) && GetLastError() == ERROR_ACCESS_DENIED);

#ifdef __wasm__
    CHECK(ReadProcessMemory(reader, end, end + 1, 2, NULL));
    CHECK(end[0] == 13 && end[1] == 13 && end[2] == 47);
    CHECK(!ReadProcessMemory(reader, end + 1, output, sizeof(output), &copied) &&
        GetLastError() == ERROR_PARTIAL_COPY && copied == 0);
    CHECK(output[0] == 13 && output[1] == 47 && output[2] == 191);
    const unsigned char pattern[] = {23, 53, 79, 107, 151};
    CHECK(!WriteProcessMemory(writer, end + 1, pattern, 3, &copied) &&
        GetLastError() == ERROR_PARTIAL_COPY && copied == 2);
    CHECK(end[0] == 13 && end[1] == 23 && end[2] == 53);
    for (SIZE_T size = 4; size <= sizeof(pattern); ++size) {
        end[0] = end[1] = end[2] = 0;
        CHECK(!ReadProcessMemory(reader, pattern, end, size, &copied) &&
            GetLastError() == ERROR_PARTIAL_COPY && copied == 3);
        CHECK(end[0] == 23 && end[1] == 53 && end[2] == 79);
        end[0] = end[1] = end[2] = 0;
        CHECK(!WriteProcessMemory(writer, end, pattern, size, &copied) &&
            GetLastError() == ERROR_PARTIAL_COPY && copied == 3);
        CHECK(end[0] == 23 && end[1] == 53 && end[2] == 79);
    }
    CHECK(!ReadProcessMemory(reader, end, (void*)UINTPTR_MAX, 1, &copied) &&
        GetLastError() == ERROR_PARTIAL_COPY && copied == 0);
#endif

    CHECK(VirtualFree(base, 0, MEM_RELEASE));
    CHECK(CloseHandle(reader) && CloseHandle(writer));
    return 0;
}

#ifndef __wasm32__
static int check_virtual_memory_advice(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const SIZE_T page = system.dwPageSize;
    unsigned char* memory = VirtualAlloc(NULL, 3 * page, MEM_RESERVE, PAGE_READWRITE);
    CHECK(memory && VirtualAlloc(memory + page, 2 * page, MEM_COMMIT, PAGE_READWRITE) == memory + page);
    memory[page] = 43;
    memory[2 * page] = 91;
    WIN32_MEMORY_RANGE_ENTRY ranges[] = {{memory + page + 1, 1}, {memory, page}};
    HANDLE operation = OpenProcess(PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
    HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(operation && query);
    CHECK(PrefetchVirtualMemory(operation, ARRAYSIZE(ranges), ranges, 0));
    CHECK(PrefetchVirtualMemory(operation, ARRAYSIZE(ranges), ranges, 1));
    CHECK(!PrefetchVirtualMemory(query, ARRAYSIZE(ranges), ranges, 0) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!PrefetchVirtualMemory(operation, ARRAYSIZE(ranges), ranges, 2) && GetLastError() == ERROR_INVALID_PARAMETER);
    ranges[1].NumberOfBytes = 0;
    CHECK(!PrefetchVirtualMemory(operation, ARRAYSIZE(ranges), ranges, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CloseHandle(query) && CloseHandle(operation));
    CHECK(memory[page] == 43 && memory[2 * page] == 91);

    CHECK(DiscardVirtualMemory(memory + page + 1, page - 1) == ERROR_INVALID_PARAMETER);
    CHECK(DiscardVirtualMemory(memory, 2 * page) == ERROR_INVALID_PARAMETER);
    CHECK(DiscardVirtualMemory(memory + page, page) == ERROR_SUCCESS);
    MEMORY_BASIC_INFORMATION basic;
    CHECK(VirtualQuery(memory + page, &basic, sizeof(basic)) == sizeof(basic) &&
        basic.State == MEM_COMMIT && basic.Protect == PAGE_READWRITE && basic.RegionSize == 2 * page);
    CHECK(memory[2 * page] == 91);
    CHECK(VirtualAlloc(memory, 2 * page, MEM_RESET, PAGE_READWRITE) == memory);
    CHECK(VirtualQuery(memory, &basic, sizeof(basic)) == sizeof(basic) && basic.State == MEM_RESERVE);
    CHECK(VirtualQuery(memory + page, &basic, sizeof(basic)) == sizeof(basic) && basic.State == MEM_COMMIT);
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
    return 0;
}

static int check_virtual_lock(void)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const SIZE_T page = system.dwPageSize;
    unsigned char* memory = VirtualAlloc(NULL, 2 * page, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(memory && VirtualAlloc(memory, page, MEM_COMMIT, PAGE_READWRITE) == memory);
    CHECK(!VirtualLock(memory + page - 1, 2) && GetLastError() == ERROR_NOACCESS);
    CHECK(!VirtualLock(memory, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(VirtualLock(memory + 17, 21));
    CHECK(VirtualLock(memory + 23, 1));
    CHECK(VirtualUnlock(memory + page - 1, 1));
    CHECK(!VirtualUnlock(memory + 17, 21) && GetLastError() == ERROR_NOT_LOCKED);
#ifdef __wasm__
    HANDLE operation = OpenProcess(PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
    HANDLE query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(operation && query);
    void* address = memory + 17;
    SIZE_T bytes = 21;
    CHECK((uint32_t)NtLockVirtualMemory(query, &address, &bytes, 1) == 0xc0000022 &&
        address == memory + 17 && bytes == 21);
    CHECK(NtLockVirtualMemory(operation, &address, &bytes, 1) == 0 && address == memory && bytes == page);
    CHECK((uint32_t)NtLockVirtualMemory(operation, &address, &bytes, 1) == 0x40000019);
    CHECK(NtUnlockVirtualMemory(operation, &address, &bytes, 1) == 0);
    CHECK(CloseHandle(operation) && CloseHandle(query));
#endif
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
    return 0;
}

#endif

static int check_address_waits(void)
{
    volatile LONG64 word = 0x1234567800000000;
    LONG64 expected = 0;
    CHECK(WaitOnAddress(&word, &expected, sizeof(word), 0));
    expected = word;
    CHECK(!WaitOnAddress(&word, &expected, sizeof(word), 1) && GetLastError() == ERROR_TIMEOUT);
    CHECK(!WaitOnAddress(&word, &expected, 3, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    WakeByAddressSingle((void*)&word);
    WakeByAddressAll((void*)&word);
    return 0;
}

static int check_sparse_ranges(HANDLE source)
{
    const LONGLONG second = 1024 * 1024, eof = 2 * second;
    LARGE_INTEGER position;
    DWORD count;
    position.QuadPart = second;
    CHECK(SetFilePointerEx(source, position, NULL, FILE_BEGIN));
    CHECK(WriteFile(source, "Z", 1, &count, NULL) && count == 1);
    position.QuadPart = eof;
    CHECK(SetFilePointerEx(source, position, NULL, FILE_BEGIN) && SetEndOfFile(source));
    FILE_COMPRESSION_INFO storage;
    CHECK(GetFileInformationByHandleEx(source, FileCompressionInfo, &storage, sizeof(storage)));
    CHECK(storage.CompressedFileSize.QuadPart > 0 && storage.CompressedFileSize.QuadPart < eof);
    DWORD high = UINT32_MAX;
    CHECK(GetCompressedFileSizeW(L"output/sparse.tmp", &high) == (DWORD)storage.CompressedFileSize.QuadPart && high == 0);

    FILE_ALLOCATED_RANGE_BUFFER query = {0}, records[2];
    query.Length.QuadPart = eof;
    struct { FILE_ALLOCATED_RANGE_BUFFER record; unsigned char tail; } page = {0};
    page.record.FileOffset.QuadPart = -1;
    page.tail = 0x5a;
    count = 99;
    CHECK(!DeviceIoControl(source, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query), &page,
        sizeof(page.record) - 1, &count, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        count == 99 && page.record.FileOffset.QuadPart == -1);
    CHECK(!DeviceIoControl(source, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query), &page,
        sizeof(page.record) + 1, &count, NULL) && GetLastError() == ERROR_MORE_DATA &&
        count == sizeof(page.record) && page.tail == 0x5a);
    records[0] = page.record;
    CHECK(records[0].FileOffset.QuadPart == 0 &&
        records[0].Length.QuadPart >= 8 && records[0].Length.QuadPart < second / 2);

    query.FileOffset = records[0].Length;
    query.Length.QuadPart = eof - query.FileOffset.QuadPart;
    CHECK(DeviceIoControl(source, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query),
        &records[1], sizeof(records[1]), &count, NULL) && count == sizeof(records[1]));
    const LONGLONG next = records[1].FileOffset.QuadPart, length = records[1].Length.QuadPart;
    CHECK(next > second / 2 && next <= second && length > second - next && length <= eof - next);

    query.FileOffset.QuadPart = second / 2;
    query.Length.QuadPart = 1;
    CHECK(DeviceIoControl(source, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query),
        NULL, 0, &count, NULL) && count == 0);
    position.QuadPart = 0;
    CHECK(SetFilePointerEx(source, position, &position, FILE_CURRENT) && position.QuadPart == eof);

    HANDLE copy = CreateFileW(L"output/sparse-copy.tmp", GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(copy != INVALID_HANDLE_VALUE);
    CHECK(DeviceIoControl(copy, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &count, NULL));
    CHECK(SetFilePointerEx(copy, position, NULL, FILE_BEGIN) && SetEndOfFile(copy));
    char data[4096];
    for (unsigned index = 0; index < 2; ++index) {
        position = records[index].FileOffset;
        CHECK(SetFilePointerEx(source, position, NULL, FILE_BEGIN) &&
            SetFilePointerEx(copy, position, NULL, FILE_BEGIN));
        LONGLONG remaining = records[index].Length.QuadPart;
        while (remaining) {
            const DWORD size = remaining < (LONGLONG)sizeof(data) ? (DWORD)remaining : (DWORD)sizeof(data);
            CHECK(ReadFile(source, data, size, &count, NULL) && count == size);
            CHECK(WriteFile(copy, data, size, &count, NULL) && count == size);
            remaining -= size;
        }
    }
    CHECK(DeviceIoControl(copy, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query),
        NULL, 0, &count, NULL) && count == 0);
    CHECK(GetFileSizeEx(copy, &position) && position.QuadPart == eof);
    position.QuadPart = second;
    CHECK(SetFilePointerEx(copy, position, NULL, FILE_BEGIN) && ReadFile(copy, data, 1, &count, NULL) &&
        count == 1 && data[0] == 'Z');
    CHECK(CloseHandle(copy));
    return 0;
}

static int check_sparse_file(void)
{
    HANDLE file = CreateFileW(L"output/sparse.tmp", GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);

    DWORD count = 99;
    CHECK(DeviceIoControl(file, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &count, NULL) && count == 0);
    FILE_SET_SPARSE_BUFFER sparse = {TRUE};
    CHECK(DeviceIoControl(file, FSCTL_SET_SPARSE, &sparse, sizeof(sparse), NULL, 0, &count, NULL) && count == 0);
    FILE_BASIC_INFO basic;
    CHECK(GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)) &&
        (basic.FileAttributes & FILE_ATTRIBUTE_SPARSE_FILE));
    CHECK(WriteFile(file, "ABCDEFGH", 8, &count, NULL) && count == 8);
    LARGE_INTEGER distance, position;
    distance.QuadPart = 3;
    CHECK(SetFilePointerEx(file, distance, NULL, FILE_BEGIN));

    FILE_ZERO_DATA_INFORMATION range;
    range.FileOffset.QuadPart = 1;
    range.BeyondFinalZero.QuadPart = 3;
    CHECK(DeviceIoControl(file, FSCTL_SET_ZERO_DATA, &range, sizeof(range), NULL, 0, &count, NULL) && count == 0);
    range.FileOffset.QuadPart = 6;
    range.BeyondFinalZero.QuadPart = 12;
    OVERLAPPED completion = {0};
    CHECK(DeviceIoControl(file, FSCTL_SET_ZERO_DATA, &range, sizeof(range), NULL, 0, &count, &completion) && count == 0);
    CHECK(GetOverlappedResult(file, &completion, &count, FALSE) && count == 0);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(file, distance, &position, FILE_CURRENT) && position.QuadPart == 3);
    CHECK(SetFilePointerEx(file, distance, NULL, FILE_BEGIN));
    char data[10] = {0};
    CHECK(ReadFile(file, data, sizeof(data), &count, NULL) && count == 8);
    const char expected[] = "A\0\0DEF\0\0";
    for (DWORD i = 0; i < count; ++i) CHECK(data[i] == expected[i]);
    const int ranges_error = check_sparse_ranges(file);
    if (ranges_error) return ranges_error;

    LARGE_INTEGER before_clear;
    CHECK(SetFilePointerEx(file, distance, &before_clear, FILE_CURRENT));
    sparse.SetSparse = FALSE;
    CHECK(DeviceIoControl(file, FSCTL_SET_SPARSE, &sparse, sizeof(sparse), NULL, 0, &count, NULL) && count == 0);
    CHECK(GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)) &&
        !(basic.FileAttributes & FILE_ATTRIBUTE_SPARSE_FILE));
    CHECK(SetFilePointerEx(file, distance, &position, FILE_CURRENT) && position.QuadPart == before_clear.QuadPart);
    CHECK(GetFileSizeEx(file, &position) && position.QuadPart == 2 * 1024 * 1024);
#ifdef __wasm__
    CHECK(!DeviceIoControl(file, CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS),
        NULL, 0, NULL, 0, &count, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
#endif
    CHECK(CloseHandle(file));
    return 0;
}

static int check_output_lifecycle(void)
{
    const WCHAR original[] = L"output/lifecycle.bin";
    const WCHAR replacement[] = L"output/lifecycle.tmp";
    LARGE_INTEGER size;
    HANDLE file = CreateFileW(original, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(GetFileSizeEx(file, &size) && size.QuadPart == 6 && CloseHandle(file));
    file = CreateFileW(original, GENERIC_WRITE, FILE_SHARE_READ, NULL, TRUNCATE_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetFileSizeEx(file, &size) && !size.QuadPart && CloseHandle(file));
    file = CreateFileW(original, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS);
    DWORD count;
    CHECK(WriteFile(file, "old", 3, &count, NULL) && count == 3 && CloseHandle(file));
    file = CreateFileW(replacement, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && GetLastError() == ERROR_SUCCESS);
    CHECK(WriteFile(file, "new", 3, &count, NULL) && count == 3 && CloseHandle(file));
    CHECK(!MoveFileExW(replacement, original, 0) && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(MoveFileExW(replacement, original, MOVEFILE_REPLACE_EXISTING));
    file = CreateFileW(original, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    char data[4];
    CHECK(file != INVALID_HANDLE_VALUE && ReadFile(file, data, sizeof(data), &count, NULL) &&
        count == 3 && data[0] == 'n' && data[1] == 'e' && data[2] == 'w');
    CHECK(CloseHandle(file) && DeleteFileW(original));
    CHECK(CreateDirectoryW(L"output/staging", NULL));
    CHECK(MoveFileA("output/staging", "output/ready"));
    CHECK(CreateDirectoryW(L"output/ready/child", NULL));
    CHECK(!RemoveDirectoryW(L"output/ready") && GetLastError() == ERROR_DIR_NOT_EMPTY);
    CHECK(RemoveDirectoryW(L"output/ready/child") && RemoveDirectoryW(L"output/ready"));
#ifdef __wasm__
    CHECK(!DeleteFileW(L"input/input.bin") && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!MoveFileExW(L"output/a", L"output/b", MOVEFILE_DELAY_UNTIL_REBOOT) &&
        GetLastError() == ERROR_NOT_SUPPORTED);
#endif
    return 0;
}

#ifdef __wasm__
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

static DWORD completed_on;
static void CALLBACK read_complete(DWORD error, DWORD bytes, OVERLAPPED* op)
{
    if (!error && bytes == 3 && op->Offset == 2) completed_on = GetCurrentThreadId();
}

static int async_file(void)
{
    HANDLE file = CreateFileW(L"output/async.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
        FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    OVERLAPPED op = {.Offset = 2, .hEvent = CreateEventW(NULL, TRUE, FALSE, NULL)};
    CHECK(op.hEvent && !WriteFile(file, "ABC", 3, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    DWORD bytes;
    CHECK(GetOverlappedResultEx(file, &op, &bytes, 3000, FALSE) && bytes == 3);
    LARGE_INTEGER zero = {0}, position;
    CHECK(SetFilePointerEx(file, zero, &position, FILE_CURRENT) && !position.QuadPart);
    char data[3] = {0};
    CHECK(ReadFileEx(file, data, 3, &op, read_complete));
    CHECK(SleepEx(3000, TRUE) == WAIT_IO_COMPLETION && completed_on == GetCurrentThreadId());
    CHECK(!memcmp(data, "ABC", 3));
    HANDLE port = CreateIoCompletionPort(file, NULL, 123, 0);
    CHECK(port);
    CHECK(!ReadFile(file, data, 3, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    OVERLAPPED* item;
    ULONG_PTR key;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000));
    CHECK(bytes == 3 && item == &op && key == 123);
    op.hEvent = (HANDLE)((ULONG_PTR)op.hEvent | 1);
    CHECK(!ReadFile(file, data, 3, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResultEx(file, &op, &bytes, 3000, FALSE) && bytes == 3);
    op.hEvent = (HANDLE)((ULONG_PTR)op.hEvent & ~(ULONG_PTR)1);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &item, 0) && !item);
    OVERLAPPED reads[16] = {0};
    char buffers[16][3];
    unsigned seen = 0;
    for (int i = 0; i < 16; ++i) {
        reads[i].Offset = 2;
        CHECK(!ReadFile(file, buffers[i], 3, NULL, &reads[i]) && GetLastError() == ERROR_IO_PENDING);
    }
    for (int i = 0; i < 16; ++i) {
        CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000));
        CHECK(item >= reads && item < reads + 16 && bytes == 3 && key == 123);
        unsigned slot = item - reads;
        CHECK(!(seen & (1u << slot)) && !memcmp(buffers[slot], "ABC", 3));
        seen |= 1u << slot;
    }
    CHECK(seen == 65535);
    CHECK(CloseHandle(file) && CloseHandle(op.hEvent) && CloseHandle(port));
    return 0;
}
#endif

int main(int argc, char** argv)
{
    if (argc == 2 && argv[1][0] == 'q') {
        CHECK(!CopyFileW(L"input/large.bin", L"output/partial.bin", FALSE));
        CHECK(GetLastError() == ERROR_NOT_ENOUGH_QUOTA);
        return 0;
    }
#ifdef __wasm__
    const int query_error = pe_file_queries();
    if (query_error) return query_error;
    const int async_error = async_file();
    if (async_error) return async_error;
#endif
    const int reopen_error = check_reopen_file();
    if (reopen_error) return reopen_error;
    const int timestamp_error = check_timestamp_suppression();
    if (timestamp_error) return timestamp_error;
    const int unlink_error = check_unlink_on_close();
    if (unlink_error) return unlink_error;
    const int temporary_paths_error = check_temporary_paths();
    if (temporary_paths_error) return temporary_paths_error;
    int heap_error = check_process_heap();
    if (heap_error) return heap_error;
    heap_error = check_private_heaps();
    if (heap_error) return heap_error;
#ifndef __wasm32__
    const int virtual_error = check_virtual_memory();
    if (virtual_error) return virtual_error;
#endif
    const int wait_error = check_address_waits();
    if (wait_error) return wait_error;
#ifndef __wasm32__
    const int virtual_handles_error = check_virtual_memory_handles();
    if (virtual_handles_error) return virtual_handles_error;
#endif
    const int process_memory_error = check_process_memory_copy();
    if (process_memory_error) return process_memory_error;
#ifndef __wasm32__
    const int virtual_advice_error = check_virtual_memory_advice();
    if (virtual_advice_error) return virtual_advice_error;
    const int virtual_lock_error = check_virtual_lock();
    if (virtual_lock_error) return virtual_lock_error;
#endif
    const int sparse_error = check_sparse_file();
    if (sparse_error) return sparse_error;
    HANDLE input = CreateFileW(L"input/large.bin", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(input != INVALID_HANDLE_VALUE);
    FILE_COMPRESSION_INFO compression;
    CHECK(GetFileInformationByHandleEx(input, FileCompressionInfo, &compression, sizeof(compression)));
    USHORT format = UINT16_MAX;
    DWORD control_bytes = 99;
    CHECK(DeviceIoControl(input, FSCTL_GET_COMPRESSION, NULL, 0, &format, sizeof(format), &control_bytes, NULL) &&
        control_bytes == sizeof(format) && format == compression.CompressionFormat);
    OVERLAPPED control = {0};
    format = UINT16_MAX;
    CHECK(DeviceIoControl(input, FSCTL_GET_COMPRESSION, NULL, 0, &format, sizeof(format), &control_bytes, &control) &&
        control.Internal == 0 && control.InternalHigh == sizeof(format) && format == compression.CompressionFormat);
    CHECK(GetOverlappedResult(input, &control, &control_bytes, FALSE) && control_bytes == sizeof(format));
#ifdef __wasm__
    control.hEvent = input;
    format = UINT16_MAX;
    CHECK(!DeviceIoControl(input, FSCTL_GET_COMPRESSION, NULL, 0, &format, sizeof(format), &control_bytes, &control) &&
        GetLastError() == ERROR_NOT_SUPPORTED && format == UINT16_MAX);
#endif
    LARGE_INTEGER size, distance, position;
    CHECK(GetFileSizeEx(input, &size) && size.QuadPart == 131077);
    DWORD high = UINT32_MAX;
    CHECK(GetCompressedFileSizeA("input/large.bin", &high) == 131077 && high == 0);
    CHECK(GetCompressedFileSizeW(L"input", NULL) == 0);
    high = UINT32_MAX;
    CHECK(GetCompressedFileSizeA("input/missing.bin", &high) == INVALID_FILE_SIZE &&
        GetLastError() == ERROR_FILE_NOT_FOUND && high == UINT32_MAX);
    WIN32_FILE_ATTRIBUTE_DATA attributes;
    CHECK(GetFileAttributesExW(L"input/large.bin", GetFileExInfoStandard, &attributes));
    CHECK(attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 131077);
    CHECK(GetFileAttributesW(L"input/large.bin") == attributes.dwFileAttributes);
    CHECK(GetFileAttributesA("input/large.bin") == attributes.dwFileAttributes);
    CHECK(GetFileAttributesExA("input/large.bin", GetFileExInfoStandard, &attributes));
    CHECK(attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 131077);
    CHECK(GetFileAttributesW(L"input/large.bin/") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_DIRECTORY);
    CHECK(!GetFileAttributesExW(L"input/missing.bin", GetFileExInfoStandard, &attributes));
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GetFileType(input) == FILE_TYPE_DISK);
    FILE_STANDARD_INFO standard;
    FILE_BASIC_INFO basic;
    CHECK(GetFileInformationByHandleEx(input, FileStandardInfo, &standard, sizeof(standard)));
    CHECK(standard.EndOfFile.QuadPart == 131077 && !standard.Directory && standard.NumberOfLinks >= 1);
    CHECK(GetFileInformationByHandleEx(input, FileBasicInfo, &basic, sizeof(basic)));
    CHECK(basic.CreationTime.QuadPart > 0 && !(basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY));
    FILETIME created, accessed, written;
    CHECK(GetFileTime(input, &created, &accessed, &written));
    CHECK(created.dwLowDateTime == basic.CreationTime.LowPart && created.dwHighDateTime == (DWORD)basic.CreationTime.HighPart);
    distance.QuadPart = -3;
    CHECK(SetFilePointerEx(input, distance, &position, FILE_END) && position.QuadPart == 131074);
    unsigned char data[8] = {0};
    DWORD count;
    CHECK(ReadFile(input, data, sizeof(data), &count, NULL) && count == 3);
    for (unsigned i = 0; i < count; ++i) CHECK(data[i] == (unsigned char)((131074 + i) * 29 + 7));
    CHECK(ReadFile(input, data, 1, &count, NULL) && count == 0);
    distance.QuadPart = -131078;
    CHECK(!SetFilePointerEx(input, distance, &position, FILE_CURRENT) && GetLastError() == ERROR_NEGATIVE_SEEK);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(input, distance, &position, FILE_CURRENT) && position.QuadPart == 131077);
    distance.QuadPart = 2;
    CHECK(SetFilePointerEx(input, distance, NULL, FILE_BEGIN));
    CHECK(ReadFile(input, data, 1, &count, NULL) && count == 1 && data[0] == 65);
    HANDLE file_copy;
    const HANDLE process = GetCurrentProcess();
    DWORD handle_flags = 0;
    CHECK(GetHandleInformation(input, &handle_flags) && handle_flags == 0);
    CHECK(SetHandleInformation(input, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
    CHECK(!CloseHandle(input) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(DuplicateHandle(process, input, process, &file_copy, 0, TRUE, DUPLICATE_SAME_ACCESS));
    CHECK(CompareObjectHandles(input, file_copy));
    CHECK(GetHandleInformation(file_copy, &handle_flags) && handle_flags == HANDLE_FLAG_INHERIT);
    CHECK(GetHandleInformation(input, &handle_flags) && handle_flags == HANDLE_FLAG_PROTECT_FROM_CLOSE);
    CHECK(file_copy != input && ReadFile(file_copy, data, 1, &count, NULL) && count == 1 && data[0] == 94);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(input, distance, &position, FILE_CURRENT) && position.QuadPart == 4);
    CHECK(!SetEndOfFile(input) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!SetFileTime(input, &created, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(SetHandleInformation(input, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
    CHECK(CloseHandle(input));
    CHECK(!GetFileSizeEx(input, &size) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!DuplicateHandle(process, input, process, &input, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
        GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(ReadFile(file_copy, data, 1, &count, NULL) && count == 1 && data[0] == 123);
    HANDLE moved;
    CHECK(DuplicateHandle(process, file_copy, process, &moved, 0, FALSE,
        DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    CHECK(ReadFile(moved, data, 1, &count, NULL) && count == 1 && data[0] == 152);
#ifdef __wasm__
    CHECK(moved != file_copy && !GetHandleInformation(file_copy, &handle_flags) &&
        GetLastError() == ERROR_INVALID_HANDLE);
#endif
    CHECK(DuplicateHandle(process, moved, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE));
    CHECK(!GetHandleInformation(moved, &handle_flags) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!CompareObjectHandles(moved, moved) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(handle_flags == HANDLE_FLAG_PROTECT_FROM_CLOSE);

    SECURITY_ATTRIBUTES inheritable = {sizeof(inheritable), NULL, TRUE};
    HANDLE metadata = CreateFileA("input/large.bin", 0, FILE_SHARE_READ,
        &inheritable, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    CHECK(GetHandleInformation(metadata, &handle_flags) && handle_flags == HANDLE_FLAG_INHERIT);
    CHECK(GetFileSizeEx(metadata, &size) && size.QuadPart == 131077);
    CHECK(!ReadFile(metadata, data, 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(metadata));

    CHECK(!CreateDirectoryW(L"output/missing/child", NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);
    CHECK(CreateDirectoryW(L"output/tree", NULL));
    CHECK(!CreateDirectoryW(L"output/tree", NULL) && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(CreateDirectoryA("output/tree/child", NULL));
    CHECK(GetFileAttributesExW(L"output/tree/child/", GetFileExInfoStandard, &attributes));
    CHECK(attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    WCHAR original[MAX_PATH], active[MAX_PATH];
    DWORD length = GetCurrentDirectoryW(MAX_PATH, original);
    CHECK(length && length < MAX_PATH);
    CHECK(SetCurrentDirectoryW(L"output/tree"));
    CHECK(SetCurrentDirectoryA("child"));
    length = GetCurrentDirectoryW(MAX_PATH, active);
    CHECK(length >= 6 && length < MAX_PATH);
    CHECK(active[length - 6] == '\\' && active[length - 5] == 'c' && active[length - 1] == 'd');
    char narrow[MAX_PATH], *narrow_part = NULL;
    CHECK(GetCurrentDirectoryA(MAX_PATH, narrow) >= 6);
    DWORD narrow_length = GetFullPathNameA("positions.bin", MAX_PATH, narrow, &narrow_part);
    CHECK(narrow_length > 13 && narrow_length < MAX_PATH && narrow_part == narrow + narrow_length - 13);
    CHECK(narrow_part[0] == 'p' && narrow_part[12] == 'n' && !narrow_part[13]);
    CHECK(!SetCurrentDirectoryW(L"missing") && GetLastError() == ERROR_FILE_NOT_FOUND);
    WCHAR short_buffer[1] = {L'X'};
    CHECK(GetCurrentDirectoryW(1, short_buffer) == length + 1);
    WCHAR full[MAX_PATH], *part = NULL;
    const WCHAR leaf[] = L"positions.bin";
    const WCHAR source[] = L".\\unused\\..\\positions.bin";
    DWORD full_length = GetFullPathNameW(source, MAX_PATH, full, &part);
    const DWORD expected_length = length + sizeof(leaf) / sizeof(leaf[0]);
    CHECK(full_length == expected_length && part == full + length + 1);
    for (DWORD index = 0; index < length; ++index) CHECK(full[index] == active[index]);
    CHECK(full[length] == '\\');
    for (DWORD index = 0; index < sizeof(leaf) / sizeof(leaf[0]); ++index) CHECK(part[index] == leaf[index]);
    CHECK(GetFullPathNameW(source, 1, short_buffer, NULL) > full_length);
    CHECK(GetFullPathNameW(leaf, 1, short_buffer, NULL) == expected_length + 1);
    SetLastError(ERROR_GEN_FAILURE);
    HANDLE output = CreateFile2(full, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, CREATE_ALWAYS, NULL);
    CHECK(output != INVALID_HANDLE_VALUE && GetLastError() == ERROR_SUCCESS);
    CHECK(WriteFile(output, "abcdefgh", 8, &count, NULL) && count == 8);
    FILE_ALLOCATION_INFO allocation;
    allocation.AllocationSize.QuadPart = 131073;
    CHECK(SetFileInformationByHandle(output, FileAllocationInfo, &allocation, sizeof(allocation)));
    CHECK(GetFileInformationByHandleEx(output, FileStandardInfo, &standard, sizeof(standard)));
    CHECK(standard.AllocationSize.QuadPart >= allocation.AllocationSize.QuadPart && standard.EndOfFile.QuadPart == 8);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 8);
    OVERLAPPED request = {.Offset = 2};
    CHECK(WaitForSingleObject(output, 0) == WAIT_OBJECT_0);
    CHECK(WriteFile(output, "XY", 2, &count, &request) && count == 2);
    CHECK(request.Internal == 0 && request.InternalHigh == 2);
    CHECK(GetOverlappedResultEx(output, &request, &count, 20, FALSE) && count == 2);
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 4);
    CHECK(SetEndOfFile(output));
    CHECK(GetFileSizeEx(output, &size) && size.QuadPart == 4);
    FILE_END_OF_FILE_INFO eof;
    eof.EndOfFile.QuadPart = 6;
    CHECK(SetFilePointerEx(output, eof.EndOfFile, NULL, FILE_BEGIN));
    CHECK(SetFileInformationByHandle(output, FileEndOfFileInfo, &eof, sizeof(eof)));
    CHECK(GetFileSizeEx(output, &size) && size.QuadPart == 6);
    distance.QuadPart = 0;
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 6);
    CHECK(WriteFile(output, "!", 1, &count, NULL) && count == 1);
    request = (OVERLAPPED){.Offset = 4};
    CHECK(ReadFile(output, data, sizeof(data), &count, &request) && count == 3);
    CHECK(data[0] == 0 && data[1] == 0 && data[2] == '!');
    CHECK(GetOverlappedResult(output, &request, &count, FALSE) && count == 3);
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 7);
    request = (OVERLAPPED){.Offset = 9, .InternalHigh = 123};
    CHECK(!ReadFile(output, data, 1, &count, &request) && GetLastError() == ERROR_HANDLE_EOF && !count);
    CHECK(request.Internal == 0xc0000011u && request.InternalHigh == 0);
    CHECK(!GetOverlappedResultEx(output, &request, &count, 20, FALSE) && GetLastError() == ERROR_HANDLE_EOF);
    CHECK(SetFilePointerEx(output, distance, &position, FILE_CURRENT) && position.QuadPart == 7);
    CHECK(ReadFile(output, data, 1, &count, NULL) && !count);
    CHECK(FlushFileBuffers(output));
    ULARGE_INTEGER write_ticks;
    write_ticks.QuadPart = 132274080000000000ULL; /* 2020-02-29 00:00:00 UTC */
    const FILETIME expected_write = {write_ticks.LowPart, write_ticks.HighPart};
    FILETIME initial_creation, updated_creation, updated_write;
    CHECK(GetFileTime(output, &initial_creation, NULL, NULL));
    basic = (FILE_BASIC_INFO){0};
    basic.LastWriteTime.QuadPart = (LONGLONG)write_ticks.QuadPart;
    basic.ChangeTime.QuadPart = (LONGLONG)write_ticks.QuadPart + 10000000;
    basic.FileAttributes = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE;
    CHECK(SetFileInformationByHandle(output, FileBasicInfo, &basic, sizeof(basic)));
    CHECK(GetFileInformationByHandleEx(output, FileBasicInfo, &basic, sizeof(basic)));
    CHECK(basic.ChangeTime.QuadPart == (LONGLONG)write_ticks.QuadPart + 10000000);
    CHECK((basic.FileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE)) ==
        (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE));
    CHECK(GetFileTime(output, &updated_creation, NULL, &updated_write));
    CHECK(updated_creation.dwLowDateTime == initial_creation.dwLowDateTime &&
        updated_creation.dwHighDateTime == initial_creation.dwHighDateTime);
    CHECK(updated_write.dwLowDateTime == expected_write.dwLowDateTime &&
        updated_write.dwHighDateTime == expected_write.dwHighDateTime);
    CHECK(CloseHandle(output));
    const HANDLE occupied = CreateFileW(full, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(occupied == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS);
    CHECK(GetFileAttributesExW(leaf, GetFileExInfoStandard, &attributes));
    CHECK(attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 7);
    CHECK(attributes.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN);
    CHECK(!FlushFileBuffers(output) && GetLastError() == ERROR_INVALID_HANDLE);
    metadata = CreateFileW(leaf, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(metadata != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandleEx(metadata, FileStandardInfo, &standard, sizeof(standard)) &&
        standard.EndOfFile.QuadPart == 7 && !standard.Directory);
    CHECK(!ReadFile(metadata, data, 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(!WriteFile(metadata, "X", 1, &count, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CloseHandle(metadata));
    CHECK(!CreateDirectoryW(L"positions.bin", NULL) && GetLastError() == ERROR_ALREADY_EXISTS);

    SetLastError(ERROR_GEN_FAILURE);
    HANDLE temporary = CreateFileW(L"scratch.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM |
        FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(temporary != INVALID_HANDLE_VALUE && GetLastError() == ERROR_SUCCESS);
    CHECK(GetFileInformationByHandleEx(temporary, FileBasicInfo, &basic, sizeof(basic)));
    const DWORD temporary_attributes = FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    CHECK((basic.FileAttributes & temporary_attributes) == temporary_attributes);
    CHECK(WriteFile(temporary, "abc", 3, &count, NULL) && count == 3);
    distance.QuadPart = 1;
    CHECK(SetFilePointerEx(temporary, distance, NULL, FILE_BEGIN));
    CHECK(ReadFile(temporary, data, sizeof(data), &count, NULL) && count == 2 && data[0] == 'b' && data[1] == 'c');
    CHECK(DuplicateHandle(process, temporary, process, &file_copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(CloseHandle(temporary));
    CHECK(GetFileSizeEx(file_copy, &size) && size.QuadPart == 3);
    CHECK(CloseHandle(file_copy));
    CHECK(GetFileAttributesW(L"scratch.tmp") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

    HANDLE removable = CreateFileW(L"remove.tmp", GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(removable != INVALID_HANDLE_VALUE);
    CHECK(DuplicateHandle(process, removable, process, &file_copy, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(!rename_output(removable, FileRenameInfo, full) && GetLastError() == ERROR_ALREADY_EXISTS);
    WCHAR renamed[MAX_PATH];
    const DWORD intermediate = GetFullPathNameW(L"intermediate.tmp", MAX_PATH, renamed, NULL);
    CHECK(intermediate && intermediate < MAX_PATH);
    CHECK(rename_output(removable, FileRenameInfo, renamed));
    CHECK(GetFileAttributesW(L"remove.tmp") == INVALID_FILE_ATTRIBUTES);
    const DWORD parent_name = GetFullPathNameW(L"..\\..\\moved.tmp", MAX_PATH, renamed, NULL);
    CHECK(parent_name && parent_name < MAX_PATH);
    CHECK(rename_output(file_copy, FileRenameInfoEx, renamed));
    CHECK(GetFileAttributesW(L"intermediate.tmp") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesW(renamed) != INVALID_FILE_ATTRIBUTES);
    const DWORD renamed_length = GetFullPathNameW(L"renamed.tmp", MAX_PATH, renamed, NULL);
    CHECK(renamed_length && renamed_length < MAX_PATH);
    CHECK(rename_output(removable, FileRenameInfoEx, renamed));
    CHECK(GetFileAttributesW(L"intermediate.tmp") == INVALID_FILE_ATTRIBUTES);
    struct { DWORD bytes; WCHAR name[MAX_PATH]; } renamed_file;
    CHECK(GetFileInformationByHandleEx(file_copy, FileNameInfo, &renamed_file, sizeof(renamed_file)));
    const WCHAR renamed_suffix[] = L"\\tree\\child\\renamed.tmp";
    const DWORD suffix_bytes = sizeof(renamed_suffix) - sizeof(WCHAR);
    CHECK(renamed_file.bytes >= suffix_bytes && renamed_file.bytes <= sizeof(renamed_file.name));
    for (DWORD i = 0; i < suffix_bytes / sizeof(WCHAR); ++i)
        CHECK(renamed_file.name[(renamed_file.bytes - suffix_bytes) / sizeof(WCHAR) + i] == renamed_suffix[i]);
    WCHAR final_name[MAX_PATH];
    const DWORD final_units = GetFinalPathNameByHandleW(file_copy, final_name, ARRAYSIZE(final_name), VOLUME_NAME_NONE);
    CHECK(final_units >= ARRAYSIZE(renamed_suffix) - 1 && final_units < ARRAYSIZE(final_name));
    for (DWORD i = 0; i < ARRAYSIZE(renamed_suffix); ++i)
        CHECK(final_name[final_units + 1 - ARRAYSIZE(renamed_suffix) + i] == renamed_suffix[i]);
    FILE_DISPOSITION_INFO disposition = {TRUE};
    CHECK(SetFileInformationByHandle(removable, FileDispositionInfo, &disposition, sizeof(disposition)));
    CHECK(GetFileInformationByHandleEx(file_copy, FileStandardInfo, &standard, sizeof(standard)) && standard.DeletePending);
    DWORD disposition_flags = 0;
    CHECK(SetFileInformationByHandle(file_copy, FileDispositionInfoEx, &disposition_flags, sizeof(disposition_flags)));
    CHECK(GetFileInformationByHandleEx(removable, FileStandardInfo, &standard, sizeof(standard)) && !standard.DeletePending);
#ifdef __wasm__
    disposition_flags = 0x11; /* DELETE | IGNORE_READONLY_ATTRIBUTE */
    CHECK(!SetFileInformationByHandle(removable, FileDispositionInfoEx, &disposition_flags, sizeof(disposition_flags)) &&
        GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(GetFileInformationByHandleEx(file_copy, FileStandardInfo, &standard, sizeof(standard)) && !standard.DeletePending);
#endif
    disposition_flags = 1; /* DELETE */
    CHECK(SetFileInformationByHandle(removable, FileDispositionInfoEx, &disposition_flags, sizeof(disposition_flags)));
    CHECK(CloseHandle(removable));
    CHECK(GetFileSizeEx(file_copy, &size) && !size.QuadPart);
    CHECK(CloseHandle(file_copy));
    CHECK(GetFileAttributesW(renamed) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

    CHECK(SetCurrentDirectoryW(original));
    const WCHAR copied_path[] = L"output/tree/child/copy.bin";
    CHECK(CopyFileW(L"input/large.bin", copied_path, FALSE));
    COPYFILE2_EXTENDED_PARAMETERS copy_parameters = {sizeof(copy_parameters), COPY_FILE_FAIL_IF_EXISTS, NULL, NULL, NULL};
    CHECK(CopyFile2(L"input/input.bin", copied_path, &copy_parameters) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS));
#ifdef __wasm__
    CHECK(!CopyFileExW(L"input/input.bin", L"output/unsupported.bin", NULL, NULL, NULL, COPY_FILE_RESTARTABLE) &&
        GetLastError() == ERROR_NOT_SUPPORTED);
#endif
    const int lifecycle_error = check_output_lifecycle();
    if (lifecycle_error) return lifecycle_error;
    const int attribute_error = check_file_attributes();
    return attribute_error ? attribute_error : check_copy_progress();
}
