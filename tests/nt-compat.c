/* SPDX-License-Identifier: Apache-2.0 */
#include "windows.h"
#include "threadpoolapiset.h"
#include "winnls.h"
#include "ntstatus.h"
#include "wani-nt.h"
#include "wani-pe.h"
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define CHECK(expression) do { if (!(expression)) { puts(#expression); return __LINE__; } } while (0)

static int tokens(void)
{
    HANDLE token, alias, duplicate, process;
    CHECK(!NtDuplicateObject(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
        &process, SYNCHRONIZE, 0, 0));
    CHECK(NtOpenProcessToken(process, TOKEN_QUERY, &token) == STATUS_ACCESS_DENIED);
    CHECK(!NtClose(process));
    HANDLE thread = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    CHECK(thread && NtOpenThreadToken(thread, TOKEN_QUERY, FALSE, &token) == STATUS_ACCESS_DENIED);
    CHECK(!NtClose(thread));
    thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(thread && NtOpenThreadTokenEx(thread, TOKEN_QUERY, FALSE, 0, &token) == STATUS_NO_TOKEN);
    CHECK(!NtClose(thread));
    CHECK(NtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &token) == STATUS_NO_TOKEN);
    CHECK(NtOpenThreadTokenEx(GetCurrentThread(), TOKEN_QUERY, TRUE, 0, &token) == STATUS_NO_TOKEN);
    CHECK(!NtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(!NtOpenProcessTokenEx(GetCurrentProcess(), TOKEN_ALL_ACCESS, 0, &alias));
    CHECK(!NtCompareObjects(token, alias));
    TOKEN_PRIVILEGES privileges = {1, {{{17, 0}, SE_PRIVILEGE_ENABLED}}};
    TOKEN_PRIVILEGES previous = {1};
    ULONG privilege_bytes = 0;
    CHECK(NtAdjustPrivilegesToken(token, FALSE, &privileges, sizeof(previous), &previous,
        &privilege_bytes) == STATUS_ACCESS_DENIED);
    CHECK(NtQueryInformationToken(token, TokenPrivileges, NULL, 0, &privilege_bytes) == STATUS_BUFFER_TOO_SMALL);
    CHECK(privilege_bytes == sizeof(TOKEN_PRIVILEGES));
    CHECK(!NtQueryInformationToken(token, TokenPrivileges, &previous, sizeof(previous), &privilege_bytes));
    CHECK(previous.PrivilegeCount == 1 && previous.Privileges[0].Luid.LowPart == SE_CHANGE_NOTIFY_PRIVILEGE &&
        previous.Privileges[0].Attributes == (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT));
    CHECK(NtAdjustPrivilegesToken(alias, FALSE, &privileges, 0, &previous, &privilege_bytes) == STATUS_BUFFER_TOO_SMALL);
    CHECK(privilege_bytes == sizeof(DWORD));
    CHECK(NtAdjustPrivilegesToken(alias, FALSE, &privileges, sizeof(previous), &previous,
        &privilege_bytes) == STATUS_NOT_ALL_ASSIGNED);
    CHECK(!previous.PrivilegeCount);
    CHECK(!NtAdjustPrivilegesToken(alias, TRUE, NULL, 0, NULL, NULL));
    CHECK(!NtQueryInformationToken(token, TokenPrivileges, &previous, sizeof(previous), &privilege_bytes));
    CHECK(previous.PrivilegeCount == 1 && previous.Privileges[0].Attributes == SE_PRIVILEGE_ENABLED_BY_DEFAULT);
    privileges.Privileges[0].Luid.LowPart = SE_CHANGE_NOTIFY_PRIVILEGE;
    CHECK(!NtAdjustPrivilegesToken(alias, FALSE, &privileges, sizeof(previous), &previous, &privilege_bytes));
    CHECK(previous.PrivilegeCount == 1 && previous.Privileges[0].Attributes == SE_PRIVILEGE_ENABLED_BY_DEFAULT);
    HANDLE privilege_copy, privilege_alias;
    CHECK(!NtDuplicateToken(alias, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, NULL, FALSE, TokenPrimary, &privilege_copy));
    CHECK(!NtDuplicateObject(GetCurrentProcess(), privilege_copy, GetCurrentProcess(), &privilege_alias,
        0, 0, DUPLICATE_SAME_ACCESS));
    CHECK(!NtAdjustPrivilegesToken(privilege_copy, TRUE, NULL, 0, NULL, NULL));
    CHECK(!NtQueryInformationToken(privilege_alias, TokenPrivileges, &previous, sizeof(previous), &privilege_bytes));
    CHECK(previous.PrivilegeCount == 1 && previous.Privileges[0].Attributes == SE_PRIVILEGE_ENABLED_BY_DEFAULT);
    CHECK(!NtQueryInformationToken(token, TokenPrivileges, &previous, sizeof(previous), &privilege_bytes));
    CHECK(previous.Privileges[0].Attributes == (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT));
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
    CHECK(!NtAdjustPrivilegesToken(privilege_alias, FALSE, &privileges, sizeof(previous), &previous, &privilege_bytes));
    CHECK(!previous.PrivilegeCount && privilege_bytes == sizeof(DWORD));
    CHECK(!NtQueryInformationToken(privilege_copy, TokenPrivileges, &previous, sizeof(previous), &privilege_bytes));
    CHECK(!previous.PrivilegeCount && privilege_bytes == sizeof(DWORD));
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    CHECK(NtAdjustPrivilegesToken(privilege_copy, FALSE, &privileges, 0, NULL, NULL) == STATUS_NOT_ALL_ASSIGNED);
    CHECK(!NtClose(privilege_alias) && !NtClose(privilege_copy));
    ULONG claims[4] = {0};
    CHECK(NtQueryInformationToken(token, TokenUserClaimAttributes, NULL, 0, &privilege_bytes) == STATUS_BUFFER_TOO_SMALL);
    CHECK(privilege_bytes == 8 + sizeof(void*));
    CHECK(!NtQueryInformationToken(token, TokenUserClaimAttributes, claims, sizeof(claims), &privilege_bytes));
    CHECK(claims[0] == 1 && !claims[1] && !claims[2] && !claims[3]);
    CHECK(NtDuplicateToken(token, TOKEN_QUERY, NULL, FALSE, TokenImpersonation, &duplicate) == STATUS_ACCESS_DENIED);
    CHECK(!NtDuplicateToken(alias, TOKEN_QUERY, NULL, FALSE, TokenImpersonation, &duplicate));
    CHECK(!NtClose(alias));
    HANDLE only_duplicate, inherited;
    CHECK(!NtOpenProcessTokenEx(GetCurrentProcess(), TOKEN_DUPLICATE, 0, &only_duplicate));
    CHECK(!NtDuplicateToken(only_duplicate, 0, NULL, FALSE, TokenPrimary, &inherited));
    ULONG kind, required;
    CHECK(NtQueryInformationToken(only_duplicate, TokenType, &kind, sizeof(kind), &required) == STATUS_ACCESS_DENIED);
    CHECK(NtQueryInformationToken(inherited, TokenType, &kind, sizeof(kind), &required) == STATUS_ACCESS_DENIED);
    CHECK(NtQuerySecurityAttributesToken(inherited, NULL, 0, NULL, 0, &required) == STATUS_ACCESS_DENIED);
    CHECK(!NtClose(only_duplicate) && !NtClose(inherited));
    CHECK(!NtDuplicateObject(GetCurrentProcess(), token, GetCurrentProcess(), &alias, 0, 0, DUPLICATE_SAME_ACCESS));
    CHECK(!NtClose(token));

    ULONG bytes = 0;
    union { TOKEN_USER user; TOKEN_MANDATORY_LABEL label; BYTE data[128]; } info;
    CHECK(NtQueryInformationToken(alias, TokenUser, NULL, 0, &bytes) == STATUS_BUFFER_TOO_SMALL);
    CHECK(bytes == sizeof(TOKEN_USER) + 28);
    CHECK(!NtQueryInformationToken(alias, TokenUser, &info, sizeof(info), &bytes));
    const SID* user = info.user.User.Sid;
    const DWORD* subauthorities = (const DWORD*)((const BYTE*)user + offsetof(SID, SubAuthority));
    CHECK((BYTE*)user == info.data + sizeof(TOKEN_USER) && user->SubAuthorityCount == 5);
    WCHAR path[128];
    CHECK(swprintf(path, ARRAYSIZE(path), L"S-1-5-%lu-%lu-%lu-%lu-%lu", subauthorities[0],
        subauthorities[1], subauthorities[2], subauthorities[3], subauthorities[4]) > 0);
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_USERS, path, 0, KEY_READ, &key));
    CHECK(!RegCloseKey(key));
    union { TOKEN_OWNER owner; BYTE data[64]; } owner_info;
    CHECK(!NtQueryInformationToken(alias, TokenOwner, &owner_info, sizeof(owner_info), &bytes));
    CHECK(!memcmp(owner_info.owner.Owner, user, 28));
    CHECK(!NtQueryInformationToken(alias, TokenIntegrityLevel, &info, sizeof(info), &bytes));
    const SID* sid = info.label.Label.Sid;
    CHECK(sid->IdentifierAuthority.Value[5] == 16 && sid->SubAuthority[0] == SECURITY_MANDATORY_HIGH_RID);

    ULONG value;
    CHECK(!NtQueryInformationToken(GetCurrentThreadEffectiveToken(), TokenType, &value, sizeof(value), &bytes) &&
        value == TokenPrimary);
    CHECK(!NtQueryInformationToken(alias, TokenElevation, &value, sizeof(value), &bytes) && value == 1);
    CHECK(!NtQueryInformationToken(alias, TokenElevationType, &value, sizeof(value), &bytes) &&
        value == TokenElevationTypeDefault);
    CHECK(!NtQueryInformationToken(alias, TokenIsAppContainer, &value, sizeof(value), &bytes) && !value);
    CHECK(!NtQueryInformationToken(alias, TokenPrivateNameSpace, &value, sizeof(value), &bytes) && !value);
    CHECK(!NtQueryInformationToken(alias, TokenBnoIsolation, &info, sizeof(info), &bytes) &&
        bytes == 2 * sizeof(void*) && !memcmp(info.data, &(const ULONGLONG[2]){0}, bytes));
    CHECK(!NtQueryInformationToken(alias, TokenSessionId, &value, sizeof(value), &bytes) &&
        value == NtCurrentTeb()->Peb->SessionId);
    CHECK(!NtQueryInformationToken(duplicate, TokenType, &value, sizeof(value), &bytes) && value == TokenImpersonation);
    CHECK(NtQuerySecurityAttributesToken(alias, NULL, 0, NULL, 0, &bytes) == STATUS_NOT_FOUND);
    CHECK(!NtClose(duplicate) && !NtClose(alias));
    CHECK(NtQueryInformationToken(alias, TokenType, &value, sizeof(value), &bytes) == STATUS_INVALID_HANDLE);
    return 0;
}

static int pe32_token(void)
{
    struct { uint32_t sid, attributes; BYTE data[28]; ULONG guard; } local, *info = &local;
#ifdef _WIN64
    info = VirtualAlloc((void*)0x3000000, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(info);
#endif
    info->guard = 0xbad12345;
    wani_pe_context context = {.address_bits = 32};
    const uint32_t open = wani_pe_find_export("ntdll.dll", "NtOpenProcessToken", 32);
    const uint32_t query = wani_pe_find_export("ntdll.dll", "NtQueryInformationToken", 32);
    const uint32_t close = wani_pe_find_export("ntdll.dll", "NtClose", 32);
    CHECK(open != UINT32_MAX && query != UINT32_MAX && close != UINT32_MAX);
    uint32_t token = 0;
    ULONG bytes;
    uint64_t status;
    const uint64_t open_args[] = {UINT32_MAX, TOKEN_QUERY, (uintptr_t)&token};
    CHECK(!wani_pe_invoke(&context, open, open_args, ARRAYSIZE(open_args), &status) && !status && token);
    const uint64_t query_args[] = {token, TokenUser, (uintptr_t)info, sizeof(*info), (uintptr_t)&bytes};
    CHECK(!wani_pe_invoke(&context, query, query_args, ARRAYSIZE(query_args), &status) && !status);
    CHECK(bytes == 36 && info->sid == (uintptr_t)info->data && info->guard == 0xbad12345);
    const uint64_t close_args[] = {token};
    CHECK(!wani_pe_invoke(&context, close, close_args, ARRAYSIZE(close_args), &status) && !status);
#ifdef _WIN64
    CHECK(VirtualFree(info, 0, MEM_RELEASE));
#endif
    return 0;
}

static int pe32_sync(void)
{
    wani_pe_context context = {.address_bits = 32};
    const uint32_t open = wani_pe_find_export("ntdll.dll", "NtOpenThread", 32);
    const uint32_t close = wani_pe_find_export("ntdll.dll", "NtClose", 32);
    const uint32_t create = wani_pe_find_export("ntdll.dll", "NtCreateIoCompletion", 32);
    const uint32_t post = wani_pe_find_export("ntdll.dll", "NtSetIoCompletion", 32);
    const uint32_t remove = wani_pe_find_export("ntdll.dll", "NtRemoveIoCompletionEx", 32);
    uint32_t client[] = {GetCurrentProcessId(), GetCurrentThreadId()};
    uint32_t attributes[6] = {24}, handle[2] = {0, 0xbeef}, count;
    uint64_t status;
    const uint64_t open_args[] = {(uintptr_t)handle, THREAD_ALL_ACCESS, (uintptr_t)attributes, (uintptr_t)client};
    CHECK(!wani_pe_invoke(&context, open, open_args, 4, &status) && !status && handle[0] && handle[1] == 0xbeef);
    uint64_t close_args[] = {handle[0]};
    CHECK(!wani_pe_invoke(&context, close, close_args, 1, &status) && !status);
    const uint64_t create_args[] = {(uintptr_t)handle, IO_COMPLETION_ALL_ACCESS, (uintptr_t)attributes, 1};
    CHECK(!wani_pe_invoke(&context, create, create_args, 4, &status) && !status);
    const uint64_t post_args[] = {handle[0], 11, 22, (uint32_t)STATUS_CANCELLED, 33};
    CHECK(!wani_pe_invoke(&context, post, post_args, 5, &status) && !status);
    uint32_t packet[5] = {0, 0, 0, 0, 0xbeef};
    LARGE_INTEGER poll = {0};
    const uint64_t remove_args[] = {handle[0], (uintptr_t)packet, 1, (uintptr_t)&count, (uintptr_t)&poll, FALSE};
    CHECK(!wani_pe_invoke(&context, remove, remove_args, 6, &status) && !status && count == 1);
    CHECK(packet[0] == 11 && packet[1] == 22 && packet[2] == (uint32_t)STATUS_CANCELLED &&
        packet[3] == 33 && packet[4] == 0xbeef);
    close_args[0] = handle[0];
    CHECK(!wani_pe_invoke(&context, close, close_args, 1, &status) && !status);

    const uint32_t directory = wani_pe_find_export("ntdll.dll", "NtOpenDirectoryObject", 32);
    const uint32_t semaphore = wani_pe_find_export("ntdll.dll", "NtOpenSemaphore", 32);
    struct { USHORT length, maximum; uint32_t buffer; WCHAR text[32]; } local, *name = &local;
#ifdef _WIN64
    name = VirtualAlloc((void*)0x3000000, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(name);
#endif
    attributes[2] = (uint32_t)(uintptr_t)name;
    name->buffer = (uint32_t)(uintptr_t)name->text;
    name->maximum = sizeof(name->text);
    name->length = sizeof(L"\\BaseNamedObjects") - sizeof(WCHAR);
    memcpy(name->text, L"\\BaseNamedObjects", name->length);
    const uint64_t directory_args[] = {(uintptr_t)handle, 2, (uintptr_t)attributes};
    CHECK(!wani_pe_invoke(&context, directory, directory_args, 3, &status) && !status && handle[1] == 0xbeef);
    attributes[1] = close_args[0] = handle[0];
    name->length = sizeof(L"Missing") - sizeof(WCHAR);
    memcpy(name->text, L"Missing", name->length);
    const uint64_t semaphore_args[] = {(uintptr_t)handle, SYNCHRONIZE, (uintptr_t)attributes};
    CHECK(!wani_pe_invoke(&context, semaphore, semaphore_args, 3, &status) &&
        (NTSTATUS)status == STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(!wani_pe_invoke(&context, close, close_args, 1, &status) && !status);
#ifdef _WIN64
    CHECK(VirtualFree(name, 0, MEM_RELEASE));
#endif
    return 0;
}

static int nls(void)
{
    LCID locale;
    LANGID language;
    CHECK(!NtQueryDefaultLocale(TRUE, &locale) && locale == GetUserDefaultLCID());
    CHECK(!NtQueryInstallUILanguage(&language) && language == LANGIDFROMLCID(locale));
    CHECK(locale == 0x0409 && !NtIsUILanguageComitted());
    WCHAR decoded;
    CHECK(MultiByteToWideChar(CP_ACP, 0, "\x80", 1, &decoded, 1) == 1 && decoded == 0x20ac);
    CHECK(MultiByteToWideChar(CP_OEMCP, 0, "\x82", 1, &decoded, 1) == 1 && decoded == 0x00e9);
    ULONG bytes = 0;
    CHECK(!NtGetMUIRegistryInfo(0, &bytes, NULL) && bytes > 8);
    ULONG info[256];
    ULONG short_size = 4;
    CHECK(NtGetMUIRegistryInfo(0, &short_size, info) == STATUS_BUFFER_TOO_SMALL && short_size == bytes);
    CHECK(!NtGetMUIRegistryInfo(0, &bytes, info) && info[1] == language);

    void* address;
    SIZE_T size;
    CHECK(!NtGetNlsSectionPtr(11, GetACP(), NULL, &address, &size));
    CHECK(size >= 65536 && ((USHORT*)address)[1] == 1252 && GetOEMCP() == 437);
    MEMORY_BASIC_INFORMATION region;
    CHECK(VirtualQuery(address, &region, sizeof(region)) && region.Protect == PAGE_READONLY);
    CHECK(!NtUnmapViewOfSection(GetCurrentProcess(), address));
    CHECK(!NtGetNlsSectionPtr(11, 936, NULL, &address, &size) && ((USHORT*)address)[1] == 936);
    CHECK(!NtUnmapViewOfSection(GetCurrentProcess(), address));
    CHECK(!NtGetNlsSectionPtr(14, 0, NULL, &address, &size) && size > 0 && ((USHORT*)address)[0] == 1);
    CHECK(!NtUnmapViewOfSection(GetCurrentProcess(), address));
    CHECK(NtGetNlsSectionPtr(11, 99999, NULL, &address, &size) == STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(!NtInitializeNlsFiles(&address, &locale, NULL) && ((ULONG*)address)[0] == 0x20);
    CHECK(!NtUnmapViewOfSection(GetCurrentProcess(), address));
    return 0;
}

static int notifications(void)
{
    const WANI_WNF_STATE_NAME feature = {{0xa3bc0875, 0x0280032e}};
    const GUID feature_type = {0x48f96463, 0x52d6, 0x4e85, {0x9c, 0x02, 0xf2, 0xc1, 0x4e, 0x17, 0x26, 0x4e}};
    ULONG stamp, size = sizeof(ULONGLONG);
    ULONGLONG data;
    CHECK(!NtQueryWnfStateData(&feature, &feature_type, NULL, &stamp, &data, &size) && data == 8 && stamp == 8);
    const WANI_WNF_STATE_NAME wil = {{0xa3bc1c75, 0x418a073a}};
    const GUID empty_type = {0};
    CHECK(!NtQueryWnfStateData(&wil, &empty_type, NULL, &stamp, &data, &size) && !size && !stamp);

    WANI_WNF_STATE_NAME name;
    CHECK(!NtCreateWnfStateName(&name, 3, 3, FALSE, NULL, 8, NULL));
    CHECK(!NtQueryWnfStateData(&name, NULL, NULL, &stamp, NULL, &size) && !stamp && !size);
    HANDLE event;
    CHECK(!NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE));
    CHECK(!NtSetWnfProcessNotificationEvent(event));
    ULONGLONG id;
    CHECK(!NtSubscribeWnfStateChange(&name, stamp, 1, &id) && id);
    const LARGE_INTEGER poll = {0};
    CHECK(NtWaitForSingleObject(event, FALSE, &poll) == STATUS_TIMEOUT);
    const ULONG value = 42;
    CHECK(!NtUpdateWnfStateData(&name, &value, sizeof(value), NULL, NULL, stamp, TRUE));
    CHECK(!NtWaitForSingleObject(event, FALSE, &poll));
    CHECK(NtQueryWnfStateData(&name, NULL, NULL, &stamp, NULL, &size) == STATUS_BUFFER_TOO_SMALL);
    CHECK(stamp == 1 && size == sizeof(value));
    ULONG output;
    CHECK(!NtQueryWnfStateData(&name, NULL, NULL, &stamp, &output, &size) && output == value);
    CHECK(NtUpdateWnfStateData(&name, &value, sizeof(value), NULL, NULL, 0, TRUE) == STATUS_UNSUCCESSFUL);
    CHECK(!NtUnsubscribeWnfStateChange(&name));
    CHECK(!NtUpdateWnfStateData(&name, NULL, 0, NULL, NULL, stamp, TRUE));
    CHECK(NtWaitForSingleObject(event, FALSE, &poll) == STATUS_TIMEOUT);
    CHECK(!NtClose(event));
    CHECK(!NtDeleteWnfStateName(&name));
    CHECK(NtQueryWnfStateData(&name, NULL, NULL, &stamp, NULL, &size) == STATUS_OBJECT_NAME_NOT_FOUND);
    return 0;
}

static int compatibility(void)
{
    CHECK(!NtApphelpCacheControl(6, NULL));
    CHECK(NtApphelpCacheControl(12, NULL) == STATUS_INVALID_PARAMETER);
    ULONG hotpatch[] = {1, 1}, returned;
    CHECK(!NtManageHotPatch(9, hotpatch, sizeof(hotpatch), &returned) && !hotpatch[1] && !returned);
    const ULONG input = 123;
    ULONG output;
    CHECK(NtTraceControl(15, (void*)&input, sizeof(input), &output, 0, &returned) == STATUS_BUFFER_TOO_SMALL);
    CHECK(returned == sizeof(input));
    CHECK(!NtTraceControl(15, (void*)&input, sizeof(input), &output, sizeof(output), &returned) && output == input);
    CHECK(!NtTraceControl(30, NULL, 0, &output, sizeof(output), &returned) && !output && !returned);
    ULONG_PTR partition[sizeof(void*) == 8 ? 30 : 32];
    CHECK(!NtManagePartition(GetCurrentProcess(), NULL, 0, partition, sizeof(partition)));
    CHECK(partition[16 / sizeof(void*) + 4] > 0);
    return 0;
}

static void CALLBACK on_timer(PTP_CALLBACK_INSTANCE instance, void* context, PTP_TIMER timer)
{
    if (instance && timer) SetEvent((HANDLE)context);
}

static int pool_timer(void)
{
    HANDLE signal = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(signal);
    PTP_TIMER timer = CreateThreadpoolTimer(on_timer, signal, NULL);
    CHECK(timer && !IsThreadpoolTimerSet(timer));
    LARGE_INTEGER delay = {.QuadPart = -3000000000LL};
    SetThreadpoolTimer(timer, (FILETIME*)&delay, 0, 0);
    CHECK(IsThreadpoolTimerSet(timer));
    SetThreadpoolTimer(timer, NULL, 0, 0);
    CHECK(!IsThreadpoolTimerSet(timer));
    delay.QuadPart = -20000;
    SetThreadpoolTimer(timer, (FILETIME*)&delay, 0, 0);
    CHECK(WaitForSingleObject(signal, 2000) == WAIT_OBJECT_0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CHECK(!IsThreadpoolTimerSet(timer));
    CloseThreadpoolTimer(timer);
    CHECK(CloseHandle(signal));
    return 0;
}

static int named_sections(void)
{
    HANDLE first = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"shared");
    CHECK(first);
    HANDLE second = OpenFileMappingW(FILE_MAP_READ, FALSE, L"shared");
    CHECK(second && !NtCompareObjects(first, second));
    DWORD* writer = MapViewOfFile(first, FILE_MAP_WRITE, 0, 0, 4096);
    const DWORD* reader = MapViewOfFile(second, FILE_MAP_READ, 0, 0, 4096);
    CHECK(writer && reader && !MapViewOfFile(second, FILE_MAP_WRITE, 0, 0, 4096));
    CHECK(!NtClose(first) && !NtClose(second));
    *writer = 42;
    CHECK(*reader == 42);
    CHECK(UnmapViewOfFile(reader) && UnmapViewOfFile(writer));
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"shared"));
    return 0;
}

static int completion(void)
{
    HANDLE port, event, packet, timer;
    CHECK(!NtCreateIoCompletion(&port, IO_COMPLETION_ALL_ACCESS, NULL, 0));
    CHECK(!NtCreateWaitCompletionPacket(&packet, 1, NULL));
    CHECK(!NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE));
    BOOLEAN signaled = TRUE;
    CHECK(!NtAssociateWaitCompletionPacket(packet, port, event, (void*)11, (void*)22, STATUS_CANCELLED, 33, &signaled));
    CHECK(!signaled && !NtSetEvent(event, NULL) && !NtResetEvent(event, NULL));
    CHECK(!NtSetIoCompletion(port, 44, 55, STATUS_SUCCESS, 66));
    FILE_IO_COMPLETION_INFORMATION items[2];
    ULONG count;
    LARGE_INTEGER poll = {0}, timeout = {.QuadPart = -20000000};
    CHECK(!NtRemoveIoCompletionEx(port, items, 2, &count, &poll, FALSE) && count == 2);
    CHECK(items[0].CompletionKey == 11 && items[0].CompletionValue == 22 &&
        items[0].IoStatusBlock.Status == STATUS_CANCELLED && items[0].IoStatusBlock.Information == 33);
    CHECK(items[1].CompletionKey == 44 && items[1].IoStatusBlock.Information == 66);
    CHECK(!NtSetEvent(event, NULL));
    CHECK(!NtAssociateWaitCompletionPacket(packet, port, event, NULL, NULL, 0, 0, &signaled) && signaled);
    CHECK(!NtCancelWaitCompletionPacket(packet, TRUE));
    CHECK(NtRemoveIoCompletionEx(port, items, 2, &count, &poll, FALSE) == STATUS_TIMEOUT && !count);
    CHECK(!NtCreateTimer2(&timer, NULL, NULL, 8, TIMER_ALL_ACCESS));
    CHECK(!NtAssociateWaitCompletionPacket(packet, port, timer, NULL, NULL, 0, 7, NULL));
    LARGE_INTEGER due = {.QuadPart = -20000};
    CHECK(!NtSetTimer2(timer, &due, NULL, NULL));
    CHECK(!NtRemoveIoCompletionEx(port, items, 2, &count, &timeout, FALSE));
    CHECK(count == 1 && items[0].IoStatusBlock.Information == 7);
    CHECK(!NtCancelTimer2(timer, NULL));
    CHECK(!NtClose(timer) && !NtClose(event) && !NtClose(packet) && !NtClose(port));
    return 0;
}

static void CALLBACK count_apc(ULONG_PTR value)
{
    ++*(ULONG*)value;
}

static DWORD WINAPI check_primary(void* arg)
{
    DWORD* data = arg;
    HANDLE primary = OpenThread(THREAD_QUERY_INFORMATION, FALSE, data[0]);
    DWORD code;
    CHECK(primary && GetExitCodeThread(primary, &code) && code == STILL_ACTIVE);
    CHECK(CloseHandle(primary));
    if (data[1]) ExitThread(42);
    return 42;
}

static int thread_lifetime(void)
{
    ULONG received = 0;
    for (DWORD explicit_exit = 0; explicit_exit <= 1; ++explicit_exit) {
        DWORD id, code;
        DWORD data[] = {GetCurrentThreadId(), explicit_exit};
        HANDLE thread = CreateThread(NULL, 0, check_primary, data, CREATE_SUSPENDED, &id);
        CHECK(thread && CloseHandle(thread));
        thread = OpenThread(THREAD_ALL_ACCESS, FALSE, id);
        CHECK(thread && ResumeThread(thread) == 1);
        CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
        HANDLE retained = OpenThread(THREAD_ALL_ACCESS, FALSE, id);
        CHECK(retained && !NtCompareObjects(thread, retained) && CloseHandle(thread));
        thread = retained;
        CHECK(GetExitCodeThread(thread, &code) && code == 42);
        for (int i = 0; i < 256; ++i) CHECK(!QueueUserAPC(count_apc, thread, (uintptr_t)&received));
        CHECK(CloseHandle(thread));
        CHECK(!OpenThread(THREAD_ALL_ACCESS, FALSE, id));
        CHECK(QueueUserAPC(count_apc, GetCurrentThread(), (uintptr_t)&received));
        CHECK(!NtTestAlert() && received == explicit_exit + 1);
    }
    return 0;
}

typedef struct {
    HANDLE port, ready, wake, other;
    LONG release;
} PortTest;

static DWORD WINAPI active_consumer(void* context)
{
    PortTest* test = context;
    OVERLAPPED* op;
    DWORD bytes;
    ULONG_PTR key;
    CHECK(GetQueuedCompletionStatus(test->port, &bytes, &key, &op, 3000) && key == 1);
    CHECK(SetEvent(test->ready));
    while (!__atomic_load_n(&test->release, __ATOMIC_ACQUIRE)) SwitchToThread();
    if (test->other) {
        CHECK(GetQueuedCompletionStatus(test->other, &bytes, &key, &op, 0) && key == 3);
        while (__atomic_load_n(&test->release, __ATOMIC_ACQUIRE) == 1) SwitchToThread();
    }
    if (test->wake) CHECK(WaitForSingleObject(test->wake, 3000) == WAIT_OBJECT_0);
    return 0;
}

enum ConsumerAction { exit_consumer, block_consumer, switch_port };

static int port_concurrency(ULONG limit, enum ConsumerAction action)
{
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const ULONG concurrency = limit ? limit : system.dwNumberOfProcessors;
    PortTest test = {.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, limit),
        .ready = CreateEventW(NULL, TRUE, FALSE, NULL)};
    if (action == block_consumer) {
        test.wake = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(test.wake);
    } else if (action == switch_port) {
        test.other = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(test.other && PostQueuedCompletionStatus(test.other, 0, 3, NULL));
    }
    HANDLE alias;
    CHECK(test.port && test.ready);
    CHECK(DuplicateHandle(GetCurrentProcess(), test.port, GetCurrentProcess(), &alias, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(PostQueuedCompletionStatus(test.port, 0, 1, NULL));
    CHECK(PostQueuedCompletionStatus(test.port, 0, 2, NULL));
    HANDLE thread = CreateThread(NULL, 0, active_consumer, &test, 0, NULL);
    CHECK(thread && WaitForSingleObject(test.ready, 3000) == WAIT_OBJECT_0);
    OVERLAPPED* op;
    DWORD bytes, code;
    ULONG_PTR key;
    BOOL second = GetQueuedCompletionStatus(alias, &bytes, &key, &op, 30);
    DWORD error = GetLastError();
    __atomic_store_n(&test.release, 1, __ATOMIC_RELEASE);
    if (concurrency > 1) CHECK(second && key == 2);
    else {
        CHECK(!second && error == WAIT_TIMEOUT);
        second = GetQueuedCompletionStatus(alias, &bytes, &key, &op, 3000);
        __atomic_store_n(&test.release, 2, __ATOMIC_RELEASE);
        CHECK(second && key == 2);
    }
    if (test.wake) CHECK(SetEvent(test.wake));
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code) && !code);
    CHECK(CloseHandle(thread) && CloseHandle(test.ready) && CloseHandle(alias) && CloseHandle(test.port));
    if (test.wake) CHECK(CloseHandle(test.wake));
    if (test.other) CHECK(CloseHandle(test.other));
    return 0;
}

typedef struct {
    HANDLE factory, done;
    NTSTATUS status;
    LONG starts;
    WANI_WORKER_FACTORY_DEFERRED_WORK deferred;
} Work;

static void WINAPI work(void* context)
{
    Work* w = context;
    FILE_IO_COMPLETION_INFORMATION item;
    WANI_WORKER_FACTORY_DEFERRED_WORK deferred = {.Flags = 0x80000000};
    ULONG count = 99, received = 0;
    w->status = NtWorkerFactoryWorkerReady(w->factory);
    if (!w->status && (NtWaitForWorkViaWorkerFactory(w->factory, &item, 1, &count, &deferred) !=
        STATUS_NOT_SUPPORTED || count)) w->status = STATUS_UNSUCCESSFUL;
    deferred.Flags = 0;
    if (!w->status && (!QueueUserAPC(count_apc, GetCurrentThread(), (uintptr_t)&received) ||
        NtWaitForWorkViaWorkerFactory(w->factory, &item, 1, &count, &deferred) != STATUS_USER_APC ||
        count || received != 1)) w->status = STATUS_UNSUCCESSFUL;
    if (!w->status) w->status = NtWorkerFactoryWorkerReady(w->factory);
    if (!w->status) w->status = NtWaitForWorkViaWorkerFactory(w->factory, &item, 1, &count, &w->deferred);
    if (!w->status && (count != 1 || item.CompletionKey != 42)) w->status = STATUS_UNSUCCESSFUL;
    SetEvent(w->done);
}

static void WINAPI replace_worker(void* context)
{
    Work* w = context;
    if (InterlockedIncrement(&w->starts) == 1) ExitThread(0);
    ULONG minimum = 0;
    w->status = NtSetInformationWorkerFactory(w->factory, 4, &minimum, sizeof(minimum));
    SetEvent(w->done);
}

static int worker_factory(void)
{
    Work w = {.done = CreateEventW(NULL, TRUE, FALSE, NULL), .status = STATUS_PENDING};
    HANDLE port;
    CHECK(w.done && !NtCreateIoCompletion(&port, IO_COMPLETION_ALL_ACCESS, NULL, 1));
    CHECK(!NtCreateWorkerFactory(&w.factory, 0xf00ff, NULL, port, GetCurrentProcess(), work, &w, 1, 0, 0));
    CHECK(NtWorkerFactoryWorkerReady(w.factory) == STATUS_INVALID_PARAMETER);
    ULONG value = 2;
    CHECK(!NtSetInformationWorkerFactory(w.factory, 5, &value, sizeof(value)));
    CHECK(!NtSetInformationWorkerFactory(w.factory, 3, &value, sizeof(value)));
    CHECK(NtSetInformationWorkerFactory(w.factory, 6, &value, sizeof(value)) == STATUS_NOT_IMPLEMENTED);
    CHECK(NtSetInformationWorkerFactory(w.factory, 13, &value, 1) == STATUS_INFO_LENGTH_MISMATCH);
    value = 1;
    CHECK(!NtSetInformationWorkerFactory(w.factory, 13, &value, sizeof(value)));
    CHECK(!NtSetInformationWorkerFactory(w.factory, 14, &value, sizeof(value)));
    CHECK(!NtReleaseWorkerFactoryWorker(w.factory));
    CHECK(NtReleaseWorkerFactoryWorker(w.factory) == STATUS_QUOTA_EXCEEDED);
    CHECK(!NtSetIoCompletion(port, 42, 0, 0, 0) && !NtClose(port));
    CHECK(WaitForSingleObject(w.done, 3000) == WAIT_OBJECT_0 && w.status == STATUS_SUCCESS);
    CHECK(!NtClose(w.factory) && !NtClose(w.done));

    w.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(w.done && !NtCreateIoCompletion(&port, IO_COMPLETION_ALL_ACCESS, NULL, 1));
    CHECK(!NtCreateWorkerFactory(&w.factory, 0xf00ff, NULL, port, GetCurrentProcess(), replace_worker, &w, 1, 0, 0));
    CHECK(!NtSetInformationWorkerFactory(w.factory, 4, &value, sizeof(value)));
    CHECK(WaitForSingleObject(w.done, 3000) == WAIT_OBJECT_0 && !w.status && w.starts == 2);
    CHECK(!NtClose(w.factory) && !NtClose(w.done) && !NtClose(port));
    return 0;
}

static int named_semaphore(void)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attr;
    HANDLE directory, limited, sem, alias;
    RtlInitUnicodeString(&name, L"\\Sessions\\0\\BaseNamedObjects");
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(!NtOpenDirectoryObject(&directory, 0xf, &attr));
    CHECK(!NtDuplicateObject(GetCurrentProcess(), directory, GetCurrentProcess(), &limited, 2, 0, 0));
    RtlInitUnicodeString(&name, L"Local\\WaniCount");
    attr.RootDirectory = limited;
    CHECK(NtOpenSemaphore(&sem, SYNCHRONIZE, &attr) == STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(NtCreateSemaphore(&sem, SEMAPHORE_ALL_ACCESS, &attr, 1, 2) == STATUS_ACCESS_DENIED);
    attr.RootDirectory = directory;
    CHECK(!NtCreateSemaphore(&sem, SEMAPHORE_ALL_ACCESS, &attr, 1, 2));
    attr.RootDirectory = limited;
    CHECK(!NtOpenSemaphore(&alias, SYNCHRONIZE, &attr) && !NtCompareObjects(sem, alias));
    CHECK(!NtClose(limited) && !NtClose(directory));
    CHECK(NtOpenSemaphore(&directory, SYNCHRONIZE, &attr) == STATUS_INVALID_HANDLE);
    CHECK(WaitForSingleObject(alias, 0) == WAIT_OBJECT_0 && WaitForSingleObject(sem, 0) == WAIT_TIMEOUT);
    CHECK(!NtClose(alias) && !NtClose(sem));
    return 0;
}

static int synchronization(void)
{
    HANDLE thread = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId());
    CHECK(thread && GetThreadId(thread) == GetCurrentThreadId());
    IO_STATUS_BLOCK io;
    CHECK(NtCancelSynchronousIoFile(thread, NULL, &io) == STATUS_NOT_FOUND);
    CHECK(!NtClose(thread) && !NtTestAlert());
    CHECK(NtCancelSynchronousIoFile(thread, NULL, &io) == STATUS_INVALID_HANDLE);
    LUID a, b;
    CHECK(!NtAllocateLocallyUniqueId(&a) && AllocateLocallyUniqueId(&b));
    CHECK(a.LowPart != b.LowPart || a.HighPart != b.HighPart);
    const LARGE_INTEGER poll = {0};
    HANDLE event, alias, sem;
    CHECK(!OpenSemaphoreW(SYNCHRONIZE, FALSE, L"count") && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!NtCreateEvent(&event, EVENT_ALL_ACCESS, NULL, SynchronizationEvent, FALSE));
    CHECK((sem = CreateSemaphoreA(NULL, 1, 2, "count")) != NULL);
    CHECK((alias = OpenSemaphoreW(SYNCHRONIZE, FALSE, L"count")) != NULL);
    CHECK(!NtCompareObjects(sem, alias));
    CHECK(NtReleaseSemaphore(alias, 1, NULL) == STATUS_ACCESS_DENIED);
    HANDLE pair[] = {alias, event};
    CHECK(NtWaitForMultipleObjects(2, pair, WaitAll, FALSE, &poll) == STATUS_TIMEOUT);
    CHECK(!NtWaitForSingleObject(alias, FALSE, &poll));
    CHECK(NtWaitForSingleObject(sem, FALSE, &poll) == STATUS_TIMEOUT);
    LONG old;
    CHECK(ReleaseSemaphore(sem, 2, &old) && !old);
    CHECK(NtReleaseSemaphore(sem, 1, NULL) == STATUS_SEMAPHORE_LIMIT_EXCEEDED);
    CHECK(SetEvent(event) && !NtWaitForMultipleObjects(2, pair, WaitAll, FALSE, &poll));
    SEMAPHORE_BASIC_INFORMATION info;
    CHECK(!NtQuerySemaphore(sem, SemaphoreBasicInformation, &info, sizeof(info), NULL));
    CHECK(info.CurrentCount == 1 && info.MaximumCount == 2);
    CHECK(!NtClose(sem) && !NtWaitForSingleObject(alias, FALSE, &poll));
    CHECK(!NtClose(alias) && !NtClose(event));
    CHECK(!OpenSemaphoreW(SYNCHRONIZE, FALSE, L"count"));
    return 0;
}

static int registry_watch(void)
{
    HANDLE key, event = CreateEventW(NULL, TRUE, TRUE, NULL);
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\Registry\\Machine\\Notify");
    OBJECT_ATTRIBUTES attr;
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(event && !NtCreateKey(&key, KEY_ALL_ACCESS, &attr, 0, NULL, 0, NULL));
    ULONG tag = 0x100, value, bytes;
    CHECK(!NtSetInformationKey(key, 5, &tag, sizeof(tag)));
    CHECK(!NtQueryKey(key, KeyHandleTagsInformation, &value, sizeof(value), &bytes) && value == tag);
    IO_STATUS_BLOCK io;
    CHECK(NtNotifyChangeKey(key, event, NULL, NULL, &io, 0x10000004, FALSE, NULL, 0, TRUE) == STATUS_PENDING);
    CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT);
    RtlInitUnicodeString(&name, L"Test");
    CHECK(!NtSetValueKey(key, &name, 0, REG_DWORD, &value, sizeof(value)));
    CHECK(WaitForSingleObject(event, 3000) == WAIT_OBJECT_0 && io.Status == STATUS_SUCCESS);
    CHECK(NtNotifyChangeKey(key, event, NULL, NULL, &io, 0x10000001, TRUE, NULL, 0, TRUE) == STATUS_PENDING);
    CHECK(!NtClose(key));
    CHECK(WaitForSingleObject(event, 3000) == WAIT_OBJECT_0 && io.Status == STATUS_NOTIFY_CLEANUP);
    CHECK(!NtClose(event));
    RtlInitUnicodeString(&name, L"Kernel-MUI-Number-Allowed");
    CHECK(NtQueryLicenseValue(&name, NULL, NULL, 0, &bytes) == STATUS_BUFFER_TOO_SMALL && bytes == 4);
    CHECK(!NtQueryLicenseValue(&name, &tag, &value, sizeof(value), &bytes) && tag == REG_DWORD && value == 1);
    return 0;
}

typedef struct { HANDLE pipe; IO_STATUS_BLOCK io; NTSTATUS status; } Read;

static DWORD WINAPI blocked_read(void* context)
{
    Read* read = context;
    BYTE byte;
    read->status = NtReadFile(read->pipe, NULL, NULL, NULL, &read->io, &byte, 1, NULL, NULL);
    return 0;
}

static int cancellation(void)
{
    Read read;
    HANDLE writer;
    CHECK(CreatePipe(&read.pipe, &writer, NULL, 64));
    HANDLE thread = CreateThread(NULL, 0, blocked_read, &read, 0, NULL);
    CHECK(thread);
    IO_STATUS_BLOCK io;
    ULONGLONG start = GetTickCount64();
    NTSTATUS status;
    while ((status = NtCancelSynchronousIoFile(thread, &read.io, &io)) == STATUS_NOT_FOUND &&
        GetTickCount64() - start < 3000) Sleep(1);
    CHECK(!status && !io.Status);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    CHECK(read.status == STATUS_CANCELLED && read.io.Status == STATUS_CANCELLED);
    CHECK(!NtClose(thread) && !NtClose(writer) && !NtClose(read.pipe));
    return 0;
}

static DWORD apc_thread;
static void CALLBACK record_apc(ULONG_PTR value)
{
    apc_thread = GetCurrentThreadId() + value;
}

static DWORD WINAPI empty_thread(void* arg) { (void)arg; return 0; }

static SRWLOCK srw = SRWLOCK_INIT;
static CONDITION_VARIABLE changed = CONDITION_VARIABLE_INIT;
static BOOL ready;

static DWORD WINAPI signal_condition(void* unused)
{
    (void)unused;
    AcquireSRWLockExclusive(&srw);
    ready = TRUE;
    WakeConditionVariable(&changed);
    ReleaseSRWLockExclusive(&srw);
    return 0;
}

static int lock_tests(void)
{
    InitializeSRWLock(&srw);
    InitializeConditionVariable(&changed);
    AcquireSRWLockShared(&srw);
    CHECK(!TryAcquireSRWLockExclusive(&srw));
    HANDLE thread = CreateThread(NULL, 0, signal_condition, NULL, 0, NULL);
    CHECK(thread);
    while (!ready) CHECK(SleepConditionVariableSRW(&changed, &srw, 3000, CONDITION_VARIABLE_LOCKMODE_SHARED));
    CHECK(!TryAcquireSRWLockExclusive(&srw));
    ReleaseSRWLockShared(&srw);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && CloseHandle(thread));
    CHECK(TryAcquireSRWLockExclusive(&srw) && !TryAcquireSRWLockShared(&srw));
    CHECK(!SleepConditionVariableSRW(&changed, &srw, 0, 0) && GetLastError() == ERROR_TIMEOUT);
    CHECK(!TryAcquireSRWLockShared(&srw));
    ReleaseSRWLockExclusive(&srw);
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    CHECK(!SleepConditionVariableCS(&changed, &cs, 0) && GetLastError() == ERROR_TIMEOUT);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    HANDLE timer = CreateWaitableTimerW(NULL, FALSE, NULL);
    LARGE_INTEGER due = {.QuadPart = -10000};
    CHECK(timer && SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(timer, 3000) == WAIT_OBJECT_0 && CloseHandle(timer));
    return 0;
}

static int signal_wait(void)
{
    HANDLE signal = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE target = CreateSemaphoreW(NULL, 1, 1, NULL);
    CHECK(signal && target);
    CHECK(SignalObjectAndWait(signal, target, 0, FALSE) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(target, 0) == WAIT_TIMEOUT);
    CHECK(SignalObjectAndWait(target, signal, 0, FALSE) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(signal, 0) == WAIT_TIMEOUT);
    CHECK(SignalObjectAndWait(target, signal, 0, FALSE) == WAIT_FAILED);
    CHECK(WaitForSingleObject(target, 0) == WAIT_OBJECT_0);
    CHECK(SignalObjectAndWait(signal, target, 0, FALSE) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(signal, 0) == WAIT_OBJECT_0);
    CHECK(SignalObjectAndWait(signal, NULL, 0, FALSE) == WAIT_FAILED);
    CHECK(WaitForSingleObject(signal, 0) == WAIT_TIMEOUT);
    CHECK(CloseHandle(signal) && CloseHandle(target));
    return 0;
}

typedef struct {
    HANDLE registered, target;
    ULONG apcs;
} BlockingWait;

static void CALLBACK nested_wait(ULONG_PTR argument)
{
    ULONG* calls = (ULONG*)argument;
    if (SleepEx(0, TRUE) == 0) ++*calls;
}

static DWORD WINAPI wait_until_signaled(void* argument)
{
    BlockingWait* test = argument;
    if (SignalObjectAndWait(test->registered, test->target, 5000, TRUE) != WAIT_IO_COMPLETION ||
        test->apcs != 1) return 1;
    if (SleepEx(0, TRUE) != 0) return 2;
    return SignalObjectAndWait(test->registered, test->target, 5000, FALSE);
}

static int blocking_wait(void)
{
    const WCHAR name[] = L"wani-pinned-wait";
    BlockingWait test = {CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, name), 0};
    CHECK(test.registered && test.target);
    HANDLE thread = CreateThread(NULL, 0, wait_until_signaled, &test, 0, NULL);
    CHECK(thread && WaitForSingleObject(test.registered, 3000) == WAIT_OBJECT_0);
    CHECK(QueueUserAPC(nested_wait, thread, (ULONG_PTR)&test.apcs));
    CHECK(WaitForSingleObject(test.registered, 3000) == WAIT_OBJECT_0);
    /* The registered wait keeps the named object live after its last close. */
    CHECK(CloseHandle(test.target));
    HANDLE reopened = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, name);
    CHECK(reopened && SetEvent(reopened));
    DWORD result;
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &result) && !result);
    CHECK(WaitForSingleObject(reopened, 0) == WAIT_TIMEOUT);
    CHECK(CloseHandle(thread) && CloseHandle(reopened) && CloseHandle(test.registered));
    return 0;
}

static int mixed_wait(void)
{
    HANDLE pair[] = {CreateThread(NULL, 0, empty_thread, NULL, CREATE_SUSPENDED, NULL),
        CreateEventW(NULL, FALSE, TRUE, NULL)};
    CHECK(pair[0] && pair[1]);
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 0) == WAIT_TIMEOUT);
    CHECK(WaitForMultipleObjects(2, pair, FALSE, 0) == WAIT_OBJECT_0 + 1);
    CHECK(QueueUserAPC(record_apc, GetCurrentThread(), 1));
    CHECK(WaitForSingleObjectEx(pair[1], 1000, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_thread == GetCurrentThreadId() + 1);
    CHECK(ResumeThread(pair[0]) == 1 && SetEvent(pair[1]));
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 3000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(pair[1], 0) == WAIT_TIMEOUT);
    CHECK(CloseHandle(pair[0]) && CloseHandle(pair[1]));
    return 0;
}

static void CALLBACK work_callback(PTP_CALLBACK_INSTANCE instance, void* context, PTP_WORK work)
{
    if (instance && work) ++*(DWORD*)context;
}

static void CALLBACK wait_callback(PTP_CALLBACK_INSTANCE instance, void* context, PTP_WAIT wait, TP_WAIT_RESULT result)
{
    if (instance && wait && result == WAIT_OBJECT_0) SetEvent(context);
}

static void CALLBACK io_callback(PTP_CALLBACK_INSTANCE instance, void* context, void* operation,
    ULONG error, ULONG_PTR bytes, PTP_IO io)
{
    if (instance && io && operation && !error && bytes == 1) SetEvent(context);
}

static int pool_objects(void)
{
    DWORD calls = 0;
    PTP_WORK work = CreateThreadpoolWork(work_callback, &calls, NULL);
    CHECK(work);
    SubmitThreadpoolWork(work);
    SubmitThreadpoolWork(work);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CHECK(calls == 2);
    CloseThreadpoolWork(work);
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT wait = CreateThreadpoolWait(wait_callback, done, NULL);
    CHECK(ready && done && wait);
    SetThreadpoolWait(wait, ready, NULL);
    CHECK(SetEvent(ready) && WaitForSingleObject(done, 3000) == WAIT_OBJECT_0);
    SetThreadpoolWait(wait, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(wait, TRUE);
    CloseThreadpoolWait(wait);
    CHECK(CloseHandle(done) && CloseHandle(ready));
    return 0;
}

static uint32_t apc_probe(void* context, uint64_t address, const uint64_t* args, const uint8_t* widths,
    uint32_t count, uint64_t* result)
{
    if (address != 123 || count != 3 || widths[0] != sizeof(void*) || args[1] != 20 || args[2] != 30)
        return 1;
    *(DWORD*)context = args[0];
    *result = 0;
    return 0;
}

static int pe_apc(void)
{
    const unsigned bits = sizeof(void*) * 8;
    DWORD received = 0;
    wani_pe_context c = {.address_bits = bits, .context = &received, .callback = apc_probe};
    const uint32_t enqueue = wani_pe_find_export("ntdll.dll", "NtQueueApcThread", bits);
    const uint32_t sleep = wani_pe_find_export("kernel32.dll", "SleepEx", bits);
    CHECK(enqueue != UINT32_MAX && sleep != UINT32_MAX);
    const uint64_t params[] = {(uintptr_t)GetCurrentThread(), 123, 10, 20, 30};
    const uint64_t wait[] = {0, TRUE};
    uint64_t value;
    CHECK(!wani_pe_invoke(&c, enqueue, params, 5, &value) && !value && !received);
    wani_pe_context* previous = wani_pe_select_context(&c);
    uint32_t status = wani_pe_invoke(&c, sleep, wait, 2, &value);
    wani_pe_select_context(previous);
    CHECK(!status && !c.callback_status && value == WAIT_IO_COMPLETION && received == 10);
    return 0;
}

static uint32_t pe_io_probe(void* context, uint64_t address, const uint64_t* args, const uint8_t* widths,
    uint32_t count, uint64_t* result)
{
    if (address != 456 || count != 3 || widths[0] != 4 || widths[1] != 4 || widths[2] != sizeof(void*) ||
        args[0] || args[1] != 1) return 1;
    *(OVERLAPPED**)context = (OVERLAPPED*)(uintptr_t)args[2];
    *result = 0;
    return 0;
}

static int pe_pending(HANDLE server, HANDLE client, HANDLE port)
{
    const unsigned bits = sizeof(void*) * 8;
    wani_pe_context c = {.address_bits = bits};
    uint64_t handle, event, result;
    HANDLE signal = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(signal && !wani_pe_encode_handle(bits, (uintptr_t)server, &handle));
    CHECK(!wani_pe_encode_handle(bits, (uintptr_t)signal, &event));
    OVERLAPPED op = {.hEvent = (HANDLE)(uintptr_t)event};
    BYTE data;
    const uint64_t params[] = {handle, (uintptr_t)&data, 1, 0, (uintptr_t)&op};
    const uint32_t read = wani_pe_find_export("kernel32.dll", "ReadFile", bits);
    CHECK(!wani_pe_invoke(&c, read, params, 5, &result) && !result && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(server, &op) && WaitForSingleObject(signal, 3000) == WAIT_OBJECT_0);
    CHECK((NTSTATUS)op.Internal == STATUS_CANCELLED);
    DWORD bytes;
    ULONG_PTR key;
    OVERLAPPED* item;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000) &&
        GetLastError() == ERROR_OPERATION_ABORTED && item == &op && key == 77);
    const uint32_t nt_read = wani_pe_find_export("ntdll.dll", "NtReadFile", bits);
    const uint64_t request[] = {handle, event, 0, (uintptr_t)&op, (uintptr_t)&op, (uintptr_t)&data, 1, 0, 0};
    CHECK(!wani_pe_invoke(&c, nt_read, request, 9, &result) && result == STATUS_PENDING);
    CHECK(WaitForSingleObject(signal, 0) == WAIT_TIMEOUT);
    uint64_t writer;
    CHECK(!wani_pe_encode_handle(bits, (uintptr_t)client, &writer));
    OVERLAPPED write = {0}, *completed = NULL;
    c.callback = pe_io_probe;
    c.context = &completed;
    const uint32_t write_ex = wani_pe_find_export("kernel32.dll", "WriteFileEx", bits);
    const uint64_t send[] = {writer, (uintptr_t)"P", 1, (uintptr_t)&write, 456};
    CHECK(!wani_pe_invoke(&c, write_ex, send, 5, &result) && result && !completed);
    const uint32_t sleep = wani_pe_find_export("kernel32.dll", "SleepEx", bits);
    const uint64_t wait[] = {3000, TRUE};
    wani_pe_context* previous = wani_pe_select_context(&c);
    uint32_t status = wani_pe_invoke(&c, sleep, wait, 2, &result);
    wani_pe_select_context(previous);
    CHECK(!status && !c.callback_status && result == WAIT_IO_COMPLETION && completed == &write);
    CHECK(WaitForSingleObject(signal, 3000) == WAIT_OBJECT_0 && !op.Internal && op.InternalHigh == 1);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000));
    CHECK(item == &op && key == 77 && bytes == 1 && data == 'P');
    CHECK(CloseHandle(signal));
    return 0;
}

static int async_pipe(void)
{
    const WCHAR* name = L"\\\\.\\pipe\\async";
    HANDLE server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE, 1, 64, 64, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    OVERLAPPED first = {.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL)}, second = {0};
    CHECK(first.hEvent && !ConnectNamedPipe(server, &first) && GetLastError() == ERROR_IO_PENDING);
    HANDLE client = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    DWORD bytes;
    CHECK(GetOverlappedResultEx(server, &first, &bytes, 3000, FALSE));
    HANDLE port = CreateIoCompletionPort(server, NULL, 77, 0);
    CHECK(port && !CreateIoCompletionPort(server, port, 0, 0));
    CHECK(!pe_pending(server, client, port));
    BYTE data[2] = {0};
    CHECK(!ReadFile(server, data, 1, NULL, &first) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!ReadFile(server, data + 1, 1, NULL, &second) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(first.hEvent, 0) == WAIT_TIMEOUT && WaitForSingleObject(server, 0) == WAIT_TIMEOUT);
    CHECK(CancelIoEx(server, &second));
    ULONG_PTR key;
    OVERLAPPED* item;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000));
    CHECK(GetLastError() == ERROR_OPERATION_ABORTED && item == &second && key == 77 && !bytes);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_IO pool = CreateThreadpoolIo(client, io_callback, done, NULL);
    CHECK(done && pool);
    StartThreadpoolIo(pool);
    CancelThreadpoolIo(pool);
    WaitForThreadpoolIoCallbacks(pool, FALSE);
    StartThreadpoolIo(pool);
    OVERLAPPED write = {0};
    CHECK(!WriteFile(client, "Q", 1, NULL, &write) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0);
    WaitForThreadpoolIoCallbacks(pool, FALSE);
    CloseThreadpoolIo(pool);
    CHECK(CloseHandle(done));
    CHECK(GetOverlappedResultEx(client, &write, &bytes, 3000, FALSE) && bytes == 1);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000));
    CHECK(item == &first && bytes == 1 && key == 77 && data[0] == 'Q');
    CHECK(GetOverlappedResult(server, &first, &bytes, FALSE) && bytes == 1);
    CHECK(!ReadFile(server, data, 1, NULL, &first) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CloseHandle(server));
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &item, 3000) &&
        GetLastError() == ERROR_OPERATION_ABORTED && item == &first);
    CHECK(CloseHandle(client) && CloseHandle(port) && CloseHandle(first.hEvent));
    return 0;
}

typedef struct { ALPC_PORT_MESSAGE header; BYTE data[8]; } Packet;

static DWORD WINAPI port_server(void* listener)
{
    LARGE_INTEGER limit = {.QuadPart = -30000000};
    Packet packet;
    SIZE_T size = sizeof(packet);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, NULL, NULL, &packet.header, &size, NULL, &limit));
    CHECK(packet.header.Type == ALPC_MESSAGE_TYPE_CONNECTION_REQUEST && packet.header.DataLength == 1 &&
        packet.data[0] == 42 && packet.header.ClientId.UniqueProcess == ULongToHandle(GetCurrentProcessId()));
    HANDLE peer;
    packet.data[0] = 43;
    CHECK(!NtAlpcAcceptConnectPort(&peer, listener, 0, NULL, NULL, NULL, &packet.header, NULL, TRUE));
    size = sizeof(packet.header);
    CHECK(NtAlpcSendWaitReceivePort(peer, 0, NULL, NULL, &packet.header, &size, NULL, &limit) == STATUS_BUFFER_TOO_SMALL);
    CHECK(size == sizeof(packet.header) + 4);
    CHECK(!NtAlpcSendWaitReceivePort(peer, 0, NULL, NULL, &packet.header, &size, NULL, &limit));
    CHECK(packet.header.Type == ALPC_MESSAGE_TYPE_REQUEST && !memcmp(packet.data, "ping", 4));
    memcpy(packet.data, "pong", 4);
    Work w = {.done = CreateEventW(NULL, TRUE, FALSE, NULL),
        .deferred = {&packet.header, peer, ALPC_MSGFLG_REPLY_MESSAGE, 0}};
    HANDLE port;
    CHECK(w.done && !NtCreateIoCompletion(&port, IO_COMPLETION_ALL_ACCESS, NULL, 1));
    CHECK(!NtCreateWorkerFactory(&w.factory, 0xf00ff, NULL, port, GetCurrentProcess(), work, &w, 1, 0, 0));
    CHECK(!NtSetIoCompletion(port, 42, 0, 0, 0) && !NtReleaseWorkerFactoryWorker(w.factory));
    CHECK(WaitForSingleObject(w.done, 3000) == WAIT_OBJECT_0 && !w.status);
    CHECK(!NtClose(w.factory) && !NtClose(w.done) && !NtClose(port));
    CHECK(!NtClose(peer));
    return 0;
}

static int port_exchange(void)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\RPC Control\\WaniPort");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, 0, NULL, NULL);
    HANDLE listener, client;
    CHECK(!NtAlpcCreatePort(&listener, &attributes, NULL));
    CHECK(NtAlpcCreatePort(&client, &attributes, NULL) == STATUS_OBJECT_NAME_COLLISION);
    LARGE_INTEGER poll = {0}, limit = {.QuadPart = -30000000};
    CHECK(NtAlpcConnectPort(&client, &name, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, &poll) == STATUS_TIMEOUT);
    HANDLE thread = CreateThread(NULL, 0, port_server, listener, 0, NULL);
    CHECK(thread);
    Packet packet = {.header = {.DataLength = 1, .TotalLength = sizeof(ALPC_PORT_MESSAGE) + 1}, .data = {42}};
    SIZE_T size = sizeof(packet);
    CHECK(!NtAlpcConnectPort(&client, &name, NULL, NULL, 0, NULL, &packet.header, &size, NULL, NULL, &limit));
    CHECK(packet.data[0] == 43);
    packet.header.DataLength = 4;
    packet.header.TotalLength = sizeof(packet.header) + 4;
    memcpy(packet.data, "ping", 4);
    size = sizeof(packet);
    CHECK(!NtAlpcSendWaitReceivePort(client, ALPC_MSGFLG_SYNC_REQUEST, &packet.header, NULL, &packet.header,
        &size, NULL, &limit));
    CHECK(packet.header.Type == ALPC_MESSAGE_TYPE_REPLY && !memcmp(packet.data, "pong", 4));
    DWORD code;
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code) && !code);
    CHECK(NtAlpcSendWaitReceivePort(client, 0, NULL, NULL, &packet.header, &size, NULL, &poll) == STATUS_PORT_DISCONNECTED);
    CHECK(!NtAlpcDisconnectPort(client, 0));
    CHECK(!NtClose(thread) && !NtClose(client) && !NtClose(listener));
    return 0;
}

static int port_boundary(void)
{
    HANDLE port = (HANDLE)123;
    UNICODE_STRING name;
    SECURITY_QUALITY_OF_SERVICE qos = {.Length = sizeof(qos)};
    RtlInitUnicodeString(&name, L"\\Sessions\\2\\Windows\\ApiPort");
    CHECK(NtConnectPort(&port, &name, &qos, NULL, NULL, NULL, NULL, NULL) == STATUS_NOT_SUPPORTED);
    CHECK(port == (HANDLE)123);
    SIZE_T size = 12;
    CHECK(NtAlpcSendWaitReceivePort(NULL, 0, NULL, NULL, NULL, &size, NULL, NULL) == STATUS_INVALID_HANDLE);
    CHECK(size == 12);
    return 0;
}

static uint32_t enter_thread(void* process, void** thread) { *thread = process; return 0; }
static void leave_thread(void* thread) { (void)thread; }
static uint32_t execute_thread(void* process, uint64_t entry, uint64_t arg)
{
    (void)process;
    wani_pe_complete_thread();
    return entry == 123 && arg == 456 ? 42 : 1;
}

static int pe_thread(void)
{
    const unsigned bits = 8 * sizeof(void*);
    wani_pe_context c = {.address_bits = bits};
    const wani_pe_control_executor executor = {.address_bits = bits, .thread_enter = enter_thread,
        .thread_leave = leave_thread, .invoke = apc_probe, .worker = execute_thread};
    CHECK(!wani_pe_register_control_executor(&executor));
    const uint32_t create = wani_pe_find_export("ntdll.dll", "NtCreateThreadEx", bits);
    uintptr_t encoded = 0;
    const uint64_t args[] = {(uintptr_t)&encoded, THREAD_ALL_ACCESS, 0, (uintptr_t)GetCurrentProcess(),
        123, 456, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, 0, 0, 0, 0};
    uint64_t result;
    CHECK(!wani_pe_invoke(&c, create, args, 11, &result) && !result && encoded);
    HANDLE thread = (HANDLE)(uintptr_t)wani_pe_decode_handle(bits, encoded);
    CHECK(WaitForSingleObject(thread, 0) == WAIT_TIMEOUT && ResumeThread(thread) == 1);
    CHECK(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeThread(thread, &code) && code == 42 && CloseHandle(thread));
    return 0;
}

int main(void)
{
    int status = thread_lifetime();
    if (!status) status = named_sections();
    if (!status) status = lock_tests();
    if (!status) status = signal_wait();
    if (!status) status = mixed_wait();
    if (!status) status = blocking_wait();
    if (!status) status = pe_apc();
    if (!status) status = pool_objects();
    if (!status) status = async_pipe();
    if (!status) status = port_boundary();
    if (!status) status = port_exchange();
    if (!status) status = registry_watch();
    if (!status) status = cancellation();
    if (!status) status = completion();
    if (!status) status = port_concurrency(1, exit_consumer);
    if (!status) status = port_concurrency(1, block_consumer);
    if (!status) status = port_concurrency(1, switch_port);
    if (!status) status = port_concurrency(2, exit_consumer);
    if (!status) status = port_concurrency(0, exit_consumer);
    if (!status) status = worker_factory();
    if (!status) status = named_semaphore();
    if (!status) status = pool_timer();
    if (!status) status = synchronization();
    if (!status) status = tokens();
    if (!status) status = pe32_token();
    if (!status) status = pe32_sync();
    if (!status) status = nls();
    if (!status) status = notifications();
    if (!status) status = compatibility();
    if (!status) status = pe_thread();
    return status;
}
