/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <string.h>
#include "../src/common/guest_abi.h"
#include "win32-check.h"

static _Thread_local volatile DWORD tls_value = 11;
static LONG ready;
static LONG release_worker;
static CRITICAL_SECTION section;
static DWORD total;
static DWORD slot;
static HANDLE output;
static volatile LONG* section_value;
static volatile LONG exit_ready, exit_counter, exit_release, exit_resumed, exit_begin, exit_owners;
static HANDLE exit_suspended;
static HANDLE primary_completion, primary_mutex;

static DWORD WINAPI after_primary(void* argument)
{
    DWORD code;
    if (WaitForSingleObject(primary_completion, INFINITE) != WAIT_OBJECT_0) ExitProcess(86);
    if (!GetExitCodeThread(primary_completion, &code)) ExitProcess(87);
    if (code != 17) ExitProcess(88);
    if (WaitForSingleObject(primary_mutex, 0) != WAIT_ABANDONED) ExitProcess(84);
    if (!ReleaseMutex(primary_mutex) || !CloseHandle(primary_mutex)) ExitProcess(85);
    if (argument) ExitThread(83);
    return 81;
}

static int check_primary_exit(char mode)
{
    HANDLE duplicate;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
        &primary_completion, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(GetCurrentProcess(), primary_completion, GetCurrentProcess(),
        &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS) && CloseHandle(duplicate));
    primary_mutex = CreateMutexW(NULL, TRUE, NULL);
    CHECK(primary_mutex);
    CHECK(CreateThread(NULL, 0, after_primary, (void*)(uintptr_t)(mode == 'e'), 0, NULL));
    ExitThread(17);
    return 89;
}

static DWORD WINAPI exit_probe(void* argument)
{
    const ULONG_PTR mode = (ULONG_PTR)argument;
    if (mode == 0) {
        InterlockedOr(&exit_ready, 1);
        for (;;) InterlockedIncrement(&exit_counter);
    }
    if (mode == 1) {
        InterlockedOr(&exit_ready, 2);
        LONG expected = 0;
        while (!InterlockedCompareExchange(&exit_release, 0, 0))
            WaitOnAddress(&exit_release, &expected, sizeof(expected), INFINITE);
    }
    InterlockedIncrement(&exit_resumed);
    return 97;
}

static DWORD WINAPI finish_prepared_exit(void* argument)
{
    (void)argument;
    while (!InterlockedCompareExchange(&exit_begin, 0, 0)) SwitchToThread();
    if (wani_process_exit_prepare() || wani_process_exit_prepare()) ExitProcess(90);
    if (InterlockedIncrement(&exit_owners) != 1) ExitProcess(91);
    const DWORD id = GetCurrentThreadId();
    SetLastError(555);
    if (!id || GetLastError() != 555) ExitProcess(92);
    const LONG before = InterlockedCompareExchange(&exit_counter, 0, 0);
    InterlockedExchange(&exit_release, 1);
    WakeByAddressAll((void*)&exit_release);
    if (ResumeThread(exit_suspended) != 1) ExitProcess(93);
    for (unsigned index = 0; index < 200; ++index) SwitchToThread();
    if (before != InterlockedCompareExchange(&exit_counter, 0, 0) || exit_resumed) ExitProcess(94);
    if (CreateThread(NULL, 0, exit_probe, (void*)2, 0, NULL)) ExitProcess(95);
    ExitProcess(79);
    return 96;
}

static int check_prepare_exit(char mode)
{
    CHECK(CreateThread(NULL, 0, exit_probe, NULL, 0, NULL));
    CHECK(CreateThread(NULL, 0, exit_probe, (void*)1, 0, NULL));
    exit_suspended = CreateThread(NULL, 0, exit_probe, (void*)2, CREATE_SUSPENDED, NULL);
    CHECK(exit_suspended);
    while (InterlockedCompareExchange(&exit_ready, 0, 0) != 3 ||
        InterlockedCompareExchange(&exit_counter, 0, 0) < 100) SwitchToThread();
    if (mode == 'm') {
        InterlockedExchange(&exit_begin, 1);
        finish_prepared_exit(NULL);
    }
    CHECK(CreateThread(NULL, 0, finish_prepared_exit, NULL, 0, NULL));
    if (mode == 'r') CHECK(CreateThread(NULL, 0, finish_prepared_exit, NULL, 0, NULL));
    InterlockedExchange(&exit_begin, 1);
    Sleep(INFINITE);
    return 98;
}

static BOOL exercise_shared_state(void)
{
    const HANDLE heap = GetProcessHeap();
    for (DWORD i = 0; i < 200; ++i) {
        DWORD* value = HeapAlloc(heap, 0, sizeof(*value));
        if (!value) return FALSE;
        *value = i;
        value = HeapReAlloc(heap, HEAP_ZERO_MEMORY, value, (i % 57 + 2) * sizeof(*value));
        if (!value || *value != i || value[1] || !HeapFree(heap, 0, value)) return FALSE;
        EnterCriticalSection(&section);
        if (!TryEnterCriticalSection(&section)) return FALSE;
        ++total;
        LeaveCriticalSection(&section);
        LeaveCriticalSection(&section);
    }
    return TRUE;
}

static BOOL write_records(char record)
{
    for (unsigned index = 0; index < 16; ++index) {
        HANDLE duplicate;
        if (!DuplicateHandle(GetCurrentProcess(), output, GetCurrentProcess(),
            &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) return FALSE;
        DWORD count;
        if (!WriteFile(duplicate, &record, 1, &count, NULL) || count != 1 || !CloseHandle(duplicate)) return FALSE;
    }
    return TRUE;
}

struct Context {
    DWORD parent;
    TEB* teb;
    BOOL explicit_exit;
};

static DWORD WINAPI run(void* argument)
{
    const struct Context* context = argument;
    TEB* teb = NtCurrentTeb();
    MEMORY_BASIC_INFORMATION guard;
    if (GetCurrentThreadId() == context->parent || teb == context->teb ||
        teb->Peb != context->teb->Peb || teb->ClientId.UniqueThread != ULongToHandle(GetCurrentThreadId()) ||
        tls_value != 11 || GetLastError() != 0) return 1;
    if (teb->Tib.Self != &teb->Tib || (uintptr_t)&guard < (uintptr_t)teb->Tib.StackLimit ||
        (uintptr_t)&guard >= (uintptr_t)teb->Tib.StackBase ||
        (uintptr_t)teb->Tib.StackBase - (uintptr_t)teb->Tib.StackLimit != 65536 ||
        !VirtualQuery(teb->DeallocationStack, &guard, sizeof(guard))) return 26;
#ifdef __wasm64__
    if (guard.State != MEM_RESERVE ||
        (uintptr_t)guard.BaseAddress + guard.RegionSize != (uintptr_t)teb->Tib.StackLimit) return 26;
#else
    if (guard.State != MEM_COMMIT || guard.Protect != PAGE_READWRITE ||
        teb->DeallocationStack != teb->Tib.StackLimit) return 26;
#endif
    if (TlsGetValue(slot) || GetLastError() || !TlsSetValue(slot, (void*)(uintptr_t)61)) return 13;
    tls_value = 29;
    SetLastError(31);
    __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    WakeByAddressSingle(&ready);
    LONG expected = 0;
    while (!__atomic_load_n(&release_worker, __ATOMIC_ACQUIRE))
        if (!WaitOnAddress(&release_worker, &expected, sizeof(expected), INFINITE)) return 2;
    if (tls_value != 29 || GetLastError() != 31) return 3;
    if (TlsGetValue(slot) != (void*)(uintptr_t)61) return 14;
    if (!exercise_shared_state()) return 10;
    if (!write_records('C')) return 22;
    InterlockedIncrement(section_value);
    if (context->explicit_exit) ExitThread(47);
    return 53;
}

static DWORD WINAPI exit_process(void* argument)
{
    if (argument) {
        ExitProcess(73);
    }
    LONG expected = 0;
    while (!__atomic_load_n(&release_worker, __ATOMIC_ACQUIRE))
        WaitOnAddress(&release_worker, &expected, sizeof(expected), INFINITE);
    return 1;
}

static DWORD WINAPI identify_thread(void* argument)
{
    DWORD* observed = argument;
    __atomic_store_n(observed, GetCurrentThreadId(), __ATOMIC_RELEASE);
    return 59;
}

static int check_thread_information(void)
{
    const HANDLE current = GetCurrentThread();
    DWORD_PTR process_mask = 0, system_mask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask) || !system_mask) return 46;
    THREAD_BASIC_INFORMATION info = {.ExitStatus = 87};
    ULONG returned = 91;
    if (NtQueryInformationThread(current, ThreadBasicInformation, &info, sizeof(info) - 1, &returned) !=
            (NTSTATUS)0xc0000004 || info.ExitStatus != 87 || returned != 91) return 45;
    if (NtQueryInformationThread(current, ThreadBasicInformation, &info, sizeof(info) + 1, &returned) !=
            (NTSTATUS)0xc0000004 || info.ExitStatus != 87 || returned != 91) return 45;
    if (NtQueryInformationThread(current, ThreadBasicInformation, &info, sizeof(info), &returned) ||
        returned != sizeof(info) || info.ExitStatus != STILL_ACTIVE || info.TebBaseAddress != NtCurrentTeb() ||
        info.AffinityMask != system_mask || GetThreadId(current) != GetCurrentThreadId() ||
        GetProcessIdOfThread(current) != GetCurrentProcessId() || GetThreadPriority(current) != THREAD_PRIORITY_NORMAL ||
        HandleToULong(NtCurrentTeb()->ClientId.UniqueThread) != GetCurrentThreadId())
        return 46;

    const int priorities[] = {THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_NORMAL};
    for (unsigned i = 0; i < ARRAYSIZE(priorities); ++i)
        if (!SetThreadPriority(current, priorities[i]) || GetThreadPriority(current) != priorities[i]) return 63;

    PROCESSOR_NUMBER ideal = {.Group = 8, .Number = 9, .Reserved = 1};
    GROUP_AFFINITY group = {.Mask = system_mask}, previous = {0};
    if (!GetThreadIdealProcessorEx(current, &ideal) || ideal.Group || ideal.Number || ideal.Reserved ||
        !SetThreadGroupAffinity(current, &group, &previous) || previous.Mask != system_mask || previous.Group ||
        SetThreadAffinityMask(current, system_mask) != system_mask) return 47;
    group.Mask = 0;
    if (!SetThreadGroupAffinity(current, &group, &previous) || previous.Mask != system_mask ||
        SetThreadAffinityMask(current, 0) || GetLastError() != ERROR_INVALID_PARAMETER) return 47;
    group.Group = 1;
    previous.Mask = 89;
    if (SetThreadGroupAffinity(current, &group, &previous) || GetLastError() != ERROR_INVALID_PARAMETER ||
        previous.Mask != 89) return 48;
    const DWORD_PTR invalid_mask = ~system_mask;
    if (invalid_mask && (SetThreadAffinityMask(current, invalid_mask) ||
        GetLastError() != ERROR_INVALID_PARAMETER)) return 48;
    if (!GetThreadGroupAffinity(current, &group) || group.Mask != system_mask || group.Group ||
        group.Reserved[0] || group.Reserved[1] || group.Reserved[2]) return 48;
    return 0;
}

static BOOL check_started_thread(HANDLE thread, DWORD id, const DWORD* observed)
{
    DWORD code;
    if (!thread || !id || id == GetCurrentThreadId() || WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
        __atomic_load_n(observed, __ATOMIC_ACQUIRE) != id || !GetExitCodeThread(thread, &code) || code != 59)
        return FALSE;
    const HANDLE process = GetCurrentProcess();
    HANDLE query, limited, sync;
    if (!DuplicateHandle(process, thread, process, &query, THREAD_QUERY_INFORMATION, FALSE, 0) ||
        !GetExitCodeThread(query, &code) || code != 59 || GetThreadId(query) != id ||
        !DuplicateHandle(process, query, process, &limited, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) ||
        !CloseHandle(query) || GetThreadId(limited) != id || !CloseHandle(limited) ||
        !DuplicateHandle(process, thread, process, &sync, SYNCHRONIZE, FALSE, 0) ||
        GetExitCodeThread(sync, &code) || GetLastError() != ERROR_ACCESS_DENIED || !CloseHandle(sync))
        return FALSE;
    THREAD_BASIC_INFORMATION info;
    ULONG returned;
    return !NtQueryInformationThread(thread, ThreadBasicInformation, &info, sizeof(info), &returned) &&
        returned == sizeof(info) && info.ExitStatus == 59 && !info.TebBaseAddress &&
        HandleToULong(info.ClientId.UniqueThread) == id && GetThreadId(thread) == id &&
        GetProcessIdOfThread(thread) == GetCurrentProcessId() && CloseHandle(thread) &&
        !GetThreadId(thread) && GetLastError() == ERROR_INVALID_HANDLE;
}

static int check_thread_entry_points(void)
{
    SetLastError(43);
    const NTSTATUS yielded = NtYieldExecution();
    if (yielded && yielded != (NTSTATUS)0x40000024) return 43;
    SwitchToThread();
    if (GetLastError() != 43) return 44;

    const DWORD pid = GetCurrentProcessId();
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD, FALSE, pid);
    HANDLE query_only = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process || !query_only) return 36;

    DWORD observed = 0;
    DWORD id = 0;
    HANDLE thread = CreateRemoteThread(process, NULL, 256, identify_thread, &observed, CREATE_SUSPENDED, &id);
    if (!thread || !SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST) ||
        GetThreadPriority(thread) != THREAD_PRIORITY_HIGHEST || ResumeThread(thread) != 1) return 64;
    if (!check_started_thread(thread, id, &observed)) return 37;
    thread = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, identify_thread, &observed, 0, NULL, &id);
    if (!check_started_thread(thread, id, &observed)) return 38;

    CLIENT_ID client = {0};
    SIZE_T returned = 0;
    PS_ATTRIBUTE_LIST list = {
        .TotalLength = sizeof(list),
        .Attributes = {{.Attribute = PS_ATTRIBUTE_CLIENT_ID, .Size = sizeof(client),
            .ValuePtr = &client, .ReturnLength = &returned}},
    };
    PRTL_THREAD_START_ROUTINE entry = (PRTL_THREAD_START_ROUTINE)identify_thread;
    thread = NULL;
    if (NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, query_only, entry, &observed, 0, 0, 0, 0, &list) !=
            (NTSTATUS)0xc0000022 || thread || returned) return 39;
    if (NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, process, entry, &observed,
            0x80000000u, 0, 0, 0, &list) != (NTSTATUS)0xc00000bb || thread || returned)
        return 40;
    if (NtCreateThreadEx(&thread, THREAD_ALL_ACCESS, NULL, process, entry, &observed, 0, 0, 0, 0, &list) ||
        returned != sizeof(client) || HandleToULong(client.UniqueProcess) != pid ||
        !check_started_thread(thread, HandleToULong(client.UniqueThread), &observed)) return 41;
    return CloseHandle(query_only) && CloseHandle(process) ? 0 : 42;
}

static int check_dynamic_tls(void)
{
    /* The CRT owns slots before main starts. Only release our own slots. */
    BYTE acquired[1088] = {0};
    const DWORD boundaries[] = {63, 64, 1087};
    for (unsigned i = 0; i < ARRAYSIZE(boundaries); ++i) {
        SetLastError(555);
        CHECK(!TlsGetValue(boundaries[i]) && GetLastError() == ERROR_SUCCESS);
    }
    CHECK(!TlsGetValue(1088) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!TlsSetValue(TLS_OUT_OF_INDEXES, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    for (;;) {
        const DWORD index = TlsAlloc();
        if (index == TLS_OUT_OF_INDEXES) break;
        CHECK(index < ARRAYSIZE(acquired) && !acquired[index]);
        acquired[index] = 1;
    }
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    for (unsigned i = 0; i < ARRAYSIZE(boundaries); ++i) {
        const DWORD index = boundaries[i];
        CHECK(acquired[index]);
        CHECK(TlsSetValue(index, (void*)(uintptr_t)123));
        CHECK(TlsFree(index));
        CHECK(!TlsGetValue(index) && GetLastError() == ERROR_SUCCESS);
        CHECK(!TlsFree(index) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(555);
        CHECK(TlsSetValue(index, (void*)(uintptr_t)60) && GetLastError() == 555);
        CHECK(TlsGetValue(index) == (void*)(uintptr_t)60 && GetLastError() == ERROR_SUCCESS);
        CHECK(TlsAlloc() == index);
        CHECK(!TlsGetValue(index) && GetLastError() == ERROR_SUCCESS);
    }
    for (unsigned i = 0; i < ARRAYSIZE(acquired); ++i)
        if (acquired[i]) CHECK(TlsFree(i));
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && !strncmp(argv[1], "prepare-", 8)) return check_prepare_exit(argv[1][8]);
    if (argc == 2 && !strncmp(argv[1], "primary-", 8)) return check_primary_exit(argv[1][8]);
    if (argc == 2) {
        const BOOL use_child = argv[1][0] == 'c';
        HANDLE thread = CreateThread(NULL, 0, exit_process, (void*)(uintptr_t)use_child, 0, NULL);
        if (!thread) return 20;
        if (!use_child) ExitProcess(71);
        WaitForSingleObject(thread, INFINITE);
        return 21;
    }
    const int tls_error = check_dynamic_tls();
    if (tls_error) return tls_error;
    const int query_error = check_thread_information();
    if (query_error) return query_error;
    const int entry_error = check_thread_entry_points();
    if (entry_error) return entry_error;
    for (unsigned iteration = 0; iteration < 96; ++iteration) {
        DWORD observed = 0, code = STILL_ACTIVE;
        HANDLE thread = CreateThread(NULL, 0, identify_thread, &observed, 0, NULL);
        if (!thread) return 65;
        while (code == STILL_ACTIVE) {
            if (!GetExitCodeThread(thread, &code)) return 66;
            SwitchToThread();
        }
        if (code != 59 || !observed || !CloseHandle(thread)) return 67;
    }
    struct Context context = {GetCurrentThreadId(), NtCurrentTeb(), FALSE};
    if ((uintptr_t)&context < (uintptr_t)context.teb->Tib.StackLimit ||
        (uintptr_t)&context >= (uintptr_t)context.teb->Tib.StackBase) return 27;
    tls_value = 13;
    SetLastError(17);
    InitializeCriticalSection(&section);
    DWORD slots[65];
    for (unsigned index = 0; index < 65; ++index) {
        slots[index] = TlsAlloc();
        if (slots[index] == TLS_OUT_OF_INDEXES) return 15;
    }
    slot = slots[64];
    if (!TlsSetValue(slot, (void*)(uintptr_t)67)) return 16;
    output = CreateFileW(L"output\\threads.bin", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (output == INVALID_HANDLE_VALUE) return 23;
#ifdef __wasm64__
    HANDLE mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536 + 4096, NULL);
    if (!mapping) return 28;
    volatile LONG* primary = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 65536, 0);
    section_value = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 65536, sizeof(*section_value));
    if (!primary || !section_value || primary == section_value || *primary || *section_value) return 29;
    if (MapViewOfFile(mapping, FILE_MAP_READ, 0, 4096, 0) || GetLastError() != ERROR_MAPPED_ALIGNMENT)
        return 30;
    if (!CloseHandle(mapping) || MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) ||
        GetLastError() != ERROR_INVALID_HANDLE) return 31;
#else
    volatile LONG* primary = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!primary) return 28;
    section_value = primary;
#endif
    *primary = 100;
    if (*section_value != 100) return 32;
    for (unsigned iteration = 0; iteration < 36; ++iteration) {
        ready = 0;
        release_worker = 0;
        context.explicit_exit = iteration % 2;
        DWORD id, code;
        HANDLE thread = CreateThread(NULL, 0, run, &context, 0, &id);
        if (!thread || id == context.parent) return 4;
        LONG expected = 0;
        while (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) {
            if (!GetExitCodeThread(thread, &code) || code != STILL_ACTIVE) return 5;
            if (!WaitOnAddress(&ready, &expected, sizeof(expected), 100) && GetLastError() != ERROR_TIMEOUT) return 6;
        }
        SetLastError(17);
        if (!GetExitCodeThread(thread, &code) || code != STILL_ACTIVE ||
            WaitForSingleObject(thread, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(thread, 1) != WAIT_TIMEOUT) return 7;
        __atomic_store_n(&release_worker, 1, __ATOMIC_RELEASE);
        WakeByAddressSingle(&release_worker);
        if (!exercise_shared_state()) return 11;
        if (!write_records('M')) return 24;
        if (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
            WaitForSingleObject(thread, 0) != WAIT_OBJECT_0 ||
            !GetExitCodeThread(thread, &code) || code != (context.explicit_exit ? 47 : 53)) return 8;
        if (tls_value != 13 || GetLastError() != 17 ||
            !CloseHandle(thread) || CloseHandle(thread) || GetLastError() != ERROR_INVALID_HANDLE) return 9;
        if (TlsGetValue(slot) != (void*)(uintptr_t)67) return 17;
        SetLastError(17);
    }
    DeleteCriticalSection(&section);
    if (!CloseHandle(output)) return 25;
    if (*primary != 136) return 33;
#ifdef __wasm64__
    if (!UnmapViewOfFile((void*)section_value) || !UnmapViewOfFile((void*)primary)) return 33;
    void* replacement = VirtualAlloc((void*)primary, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (replacement != primary || *(volatile LONG*)replacement || !VirtualFree(replacement, 0, MEM_RELEASE)) return 34;
#else
    if (!VirtualFree((void*)primary, 0, MEM_RELEASE)) return 34;
#endif
    if (total != 36 * 400) return 12;
    if (!TlsFree(slot) || TlsAlloc() != slot || TlsGetValue(slot) || GetLastError()) return 18;
    for (unsigned index = 0; index < 65; ++index) if (!TlsFree(slots[index])) return 19;
    return 0;
}
