/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

__declspec(dllimport) NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, void*, void*, IO_STATUS_BLOCK*, void*, ULONG, LARGE_INTEGER*, ULONG*);
__declspec(dllimport) ULONG NTAPI RtlGetLastWin32Error(void);
__declspec(dllimport) void NTAPI RtlSetLastWin32Error(ULONG);
__declspec(dllimport) int companion(void);

#ifdef WANI_TEST_DELAY
FARPROC WINAPI __delayLoadHelper2(void* descriptor, FARPROC* slot)
{
    (void)descriptor; (void)slot;
    ExitProcess(99);
    return NULL;
}
#endif

static DWORD tls_index, tls_initial = 37;
static DWORD callback_count;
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
    }
}
static PIMAGE_TLS_CALLBACK callbacks[] = {tls_callback, NULL};
const IMAGE_TLS_DIRECTORY64 _tls_used = {
    (ULONGLONG)&tls_initial, (ULONGLONG)(&tls_initial + 1), (ULONGLONG)&tls_index,
    (ULONGLONG)callbacks, 0, 0
};

static DWORD WINAPI child(void* argument)
{
    if (*tls_value() != 41 || (DWORD)__readgsqword(0x48) != GetCurrentThreadId()) return 80;
    *tls_value() = (DWORD)(ULONG_PTR)argument;
    SetLastError(91);
    return __readgsdword(0x68) == 91 && RtlGetLastWin32Error() == 91 ? 73 : 81;
}

int pe_start(void)
{
    DWORD actual;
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
    SetLastError(42);
    if (__readgsdword(0x68) != 42 || RtlGetLastWin32Error() != 42) return 5;
    RtlSetLastWin32Error(43);
    if (GetLastError() != 43 || __readgsdword(0x68) != 43) return 6;
    if (*tls_value() != 41 || callback_count != 1 || companion() != 67) return 7;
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
    DWORD id, code;
    HANDLE thread = CreateThread(NULL, 0, child, (void*)55, 0, &id);
    if (!thread || WaitForSingleObject(thread, 5000) || !GetExitCodeThread(thread, &code) || code != 73) return 14;
    if (*tls_value() != 41 || callback_count != 2 || !CloseHandle(thread)) return 15;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, sizeof(text) - 1, &actual, NULL)) return 16;
    return 0;
}
