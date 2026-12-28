/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

__declspec(dllimport) NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, void*, void*, IO_STATUS_BLOCK*, void*, ULONG, LARGE_INTEGER*, ULONG*);
__declspec(dllimport) ULONG NTAPI RtlGetLastWin32Error(void);
__declspec(dllimport) void NTAPI RtlSetLastWin32Error(ULONG);
__declspec(dllimport) int companion(void);
__declspec(dllimport) int __cdecl _crt_atexit(void (__cdecl*)(void));

#ifdef WANI_TEST_DELAY
FARPROC WINAPI __delayLoadHelper2(void* descriptor, FARPROC* slot)
{
    typedef struct { DWORD flags, name, handle, iat, names, bound, unload, stamp; } Delay;
    const Delay* delay = descriptor;
    BYTE* image = (BYTE*)GetModuleHandleW(NULL);
    if (delay->flags != 1) ExitProcess(98);
    HMODULE* cached = (HMODULE*)(image + delay->handle);
    if (!*cached) *cached = LoadLibraryA((const char*)(image + delay->name));
    if (!*cached) ExitProcess(99);
    SIZE_T index = slot - (FARPROC*)(image + delay->iat);
    ULONG_PTR value = ((ULONG_PTR*)(image + delay->names))[index];
    const char* name = IMAGE_SNAP_BY_ORDINAL64(value) ? (const char*)IMAGE_ORDINAL64(value) :
        (const char*)(image + value + 2);
    FARPROC result = GetProcAddress(*cached, name);
    if (!result) ExitProcess(99);
    *slot = result;
    return result;
}
#endif

static DWORD tls_index, tls_initial = 37;
static DWORD callback_count, detach_count, fls_index;
static volatile LONG fls_count;
static DWORD* tls_value(void)
{
    void** modules = (void**)__readgsqword(0x58);
    return (DWORD*)modules[tls_index];
}
static void NTAPI tls_callback(void* image, DWORD reason, void* reserved)
{
    (void)image; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH || reason == DLL_THREAD_ATTACH) {
        if (*tls_value() != 37) ExitProcess(70);
        *tls_value() = 41;
        InterlockedIncrement((LONG*)&callback_count);
    } else if (reason == DLL_THREAD_DETACH) {
        if ((*tls_value() != 41 && *tls_value() != 55) ||
            (DWORD)__readgsqword(0x48) != GetCurrentThreadId()) ExitProcess(71);
        InterlockedIncrement((LONG*)&detach_count);
    }
}
static PIMAGE_TLS_CALLBACK callbacks[] = {tls_callback, NULL};
const IMAGE_TLS_DIRECTORY64 _tls_used = {
    (ULONGLONG)&tls_initial, (ULONGLONG)(&tls_initial + 1), (ULONGLONG)&tls_index,
    (ULONGLONG)callbacks, 0, 0
};

static void NTAPI fls_cleanup(void* value)
{
    if ((ULONG_PTR)value != 55 || *tls_value() != 55 || !detach_count ||
        (DWORD)__readgsqword(0x48) != GetCurrentThreadId()) ExitProcess(74);
    InterlockedIncrement(&fls_count);
}

static DWORD WINAPI child(void* argument)
{
    if (*tls_value() != 41 || (DWORD)__readgsqword(0x48) != GetCurrentThreadId()) return 80;
    *tls_value() = (DWORD)(ULONG_PTR)argument;
    if (!FlsSetValue(fls_index, argument)) return 82;
    SetLastError(91);
    return __readgsdword(0x68) == 91 && RtlGetLastWin32Error() == 91 ? 73 : 81;
}

static void __cdecl exit_check(void)
{
    if ((DWORD)__readgsqword(0x48) != GetCurrentThreadId() || *tls_value() != 41 || companion() != 67)
        ExitProcess(72);
}

int pe_start(void)
{
    DWORD actual;
    if (_crt_atexit(exit_check)) return 29;
    const char text[] = "native PE through Wine and WANI\r\n";
    HMODULE nt = GetModuleHandleW(L"NTDLL.DLL");
    if (!nt || *(WORD*)nt != IMAGE_DOS_SIGNATURE || !GetProcAddress(nt, "NtCreateFile")) return 1;
    if (GetProcAddress(nt, "WaniMissingExport") || GetLastError() != ERROR_PROC_NOT_FOUND) return 2;
    if ((DWORD)__readgsqword(0x40) != GetCurrentProcessId() ||
        (DWORD)__readgsqword(0x48) != GetCurrentThreadId()) return 3;
    if (*(HMODULE*)(__readgsqword(0x60) + 0x10) != GetModuleHandleW(NULL)) return 4;
    PEB* peb = (PEB*)__readgsqword(0x60);
    LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    unsigned found = 0, count = 0;
    for (LIST_ENTRY* link = head->Flink; link != head; link = link->Flink) {
        LDR_DATA_TABLE_ENTRY* item = CONTAINING_RECORD(link, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (item->DllBase == nt || item->DllBase == GetModuleHandleW(NULL)) ++found;
        if (++count > 32) return 17;
    }
    if (found != 2 || LoadLibraryW(L"C:\\Windows\\System32\\ntdll.dll") != nt) return 18;
    typedef NTSTATUS (NTAPI* FindEntry)(const void*, LDR_DATA_TABLE_ENTRY**);
    FindEntry find_entry = (FindEntry)GetProcAddress(nt, "LdrFindEntryForAddress");
    LDR_DATA_TABLE_ENTRY* record;
    if (!find_entry || find_entry((BYTE*)nt + 1, &record) || record->DllBase != nt) return 23;
    MEMORY_BASIC_INFORMATION memory;
    if (!VirtualQuery(nt, &memory, sizeof(memory)) || memory.AllocationBase != nt || memory.Type != MEM_IMAGE) return 24;
    if (!SetCurrentDirectoryW(L"C:\\output")) return 25;
    UNICODE_STRING* current = (UNICODE_STRING*)((BYTE*)peb->ProcessParameters + 0x38);
    const WCHAR expected_directory[] = L"C:\\output";
    if (current->Length != sizeof(expected_directory) - sizeof(WCHAR)) return 26;
    for (unsigned unit = 0; unit < current->Length / sizeof(WCHAR); ++unit)
        if (current->Buffer[unit] != expected_directory[unit]) return 27;
    if (!SetCurrentDirectoryW(L"C:\\")) return 28;
    SetLastError(42);
    if (__readgsdword(0x68) != 42 || RtlGetLastWin32Error() != 42) return 5;
    RtlSetLastWin32Error(43);
    if (GetLastError() != 43 || __readgsdword(0x68) != 43) return 6;
    if (*tls_value() != 41 || callback_count < 1 || companion() != 67) return 7;
    HMODULE dll = LoadLibraryW(L"native-pe-companion.dll");
    int (*call)(void) = dll ? (int (*)(void))GetProcAddress(dll, "companion") : NULL;
    if (!call || call() != 67 || !FreeLibrary(dll)) return 8;
    call = (int (*)(void))GetProcAddress(dll, (const char*)7);
    DWORD (WINAPI* ticks)(void) = (DWORD (WINAPI*)(void))GetProcAddress(dll, "companion_tick");
    if (!call || call() != 67 || !ticks || GetTickCount() - ticks() > 1000) return 19;
    wchar_t dll_path[512];
    if (!GetModuleFileNameW(dll, dll_path, 512)) return 20;
    typedef NTSTATUS (NTAPI* LdrProc)(HMODULE, ANSI_STRING*, ULONG, void**);
    LdrProc ldr = (LdrProc)GetProcAddress(nt, "LdrGetProcedureAddress");
    ANSI_STRING symbol = {12, 13, "NtCreateFile"};
    void* address;
    if (!ldr || ldr(nt, &symbol, 0, &address) < 0 || address != (void*)GetProcAddress(nt, "NtCreateFile")) return 21;
    if (GetProcAddress(nt, "ZwCreateFile") == NULL) return 22;
    HMODULE retained;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (const WCHAR*)((BYTE*)nt + 1), &retained) || retained != nt) return 31;
    if (LoadLibraryExW(L"ntdll.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32) != nt) return 32;
    if (LoadLibraryExW(L"native-pe-companion.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32) != dll) return 33;
    if (LoadLibraryExW(L"native-pe-unused.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32) ||
        GetLastError() != ERROR_MOD_NOT_FOUND) return 33;
    HMODULE api = LoadLibraryW(L"api-ms-win-core-file-l1-1-0.dll");
    if (!api || !GetProcAddress(api, "CreateFileW")) return 9;
    HANDLE file = CreateFileW(L"C:\\output\\win32.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 10;
    if (!WriteFile(file, text, sizeof(text) - 1, &actual, NULL) || actual != sizeof(text) - 1 || !CloseHandle(file)) return 11;
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\output\\nt.bin");
    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), NULL, &path, OBJ_CASE_INSENSITIVE, NULL, NULL};
    IO_STATUS_BLOCK io;
    NTSTATUS status = NtCreateFile(&file, FILE_GENERIC_WRITE, &attributes, &io, NULL,
        FILE_ATTRIBUTE_NORMAL, 0, 2, 0x60, NULL, 0);
    if (status < 0) return 12;
    if (NtWriteFile(file, NULL, NULL, NULL, &io, (void*)text, sizeof(text) - 1, NULL, NULL) < 0 ||
        io.Information != sizeof(text) - 1 || NtClose(file) < 0) return 13;
    fls_index = FlsAlloc(fls_cleanup);
    if (fls_index == FLS_OUT_OF_INDEXES) return 30;
    DWORD id, code;
    HANDLE thread = CreateThread(NULL, 0, child, (void*)55, 0, &id);
    if (!thread || WaitForSingleObject(thread, 5000) || !GetExitCodeThread(thread, &code) || code != 73) return 14;
    if (*tls_value() != 41 || callback_count < 2 || detach_count < 1 || fls_count != 1 || !FlsFree(fls_index) || !CloseHandle(thread)) return 15;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, sizeof(text) - 1, &actual, NULL)) return 16;
    return 0;
}
