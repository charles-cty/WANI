#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <secext.h>
#include <ntsecapi.h>
#include <intrin.h>

static DWORD WINAPI check_heap_after_exception(void* context)
{
    unsigned char* allocation = HeapAlloc(context, 0, 16);
    return !allocation || !HeapFree(context, 0, allocation);
}

int pe_start(void)
{
    HMODULE security = LoadLibraryW(L"sspicli.dll");
    HMODULE authorization = LoadLibraryW(L"authz.dll");
    HMODULE sockets = LoadLibraryW(L"ws2_32.dll");
    if (!security || !authorization || !sockets) return 1;
    BOOLEAN (WINAPI* user_name)(EXTENDED_NAME_FORMAT, WCHAR*, ULONG*) =
        (void*)GetProcAddress(security, "GetUserNameExW");
    LONG (WINAPI* connect)(HANDLE*) = (void*)GetProcAddress(security, "LsaConnectUntrusted");
    LONG (WINAPI* disconnect)(HANDLE) = (void*)GetProcAddress(security, "LsaDeregisterLogonProcess");
    LONG (WINAPI* lookup_package)(HANDLE, LSA_STRING*, ULONG*) =
        (void*)GetProcAddress(security, "LsaLookupAuthenticationPackage");
    LONG (WINAPI* call_package)(HANDLE, ULONG, void*, ULONG, void**, ULONG*, LONG*) =
        (void*)GetProcAddress(security, "LsaCallAuthenticationPackage");
    LONG (WINAPI* free_response)(void*) = (void*)GetProcAddress(security, "LsaFreeReturnBuffer");
    LONG (WINAPI* initialize_claims)(void*, DWORD, void**) = (void*)GetProcAddress(authorization, "InitializeClaimDictionary");
    int (WINAPI* startup)(WORD, void*) = (void*)GetProcAddress(sockets, "WSAStartup");
    if (!user_name || !connect || !disconnect || !lookup_package || !call_package ||
        !free_response || !initialize_claims || !startup) return 2;
    ULONG units = 0;
    if (user_name(NameSamCompatible, NULL, &units) || GetLastError() != ERROR_MORE_DATA || units != 17) return 3;
    WCHAR name[32];
    units = ARRAYSIZE(name);
    if (!user_name(NameSamCompatible, name, &units) || units != 16 || lstrcmpW(name, L"WORKSTATION\\User")) return 4;
    if (user_name(NameUserPrincipal, name, &units) || GetLastError() != ERROR_NONE_MAPPED) return 5;
    HANDLE connection = (HANDLE)1;
    if (connect(&connection) || !connection) return 6;
    LSA_STRING package_name = {8, 8, "Kerberos"};
    ULONG package_id = 0;
    if (lookup_package(connection, &package_name, &package_id) || !package_id) return 31;
    struct { ULONG message, flags; LSA_UNICODE_STRING domain; } policy = {32};
    void* response = (void*)1;
    ULONG response_size = 1;
    LONG protocol_status = 1;
    if (call_package(connection, package_id, &policy, sizeof(policy), &response, &response_size,
        &protocol_status) || protocol_status || !response || response_size != 16) return 32;
    const ULONG* fields = response;
    if (fields[0] != 32 || fields[1] != 1 || fields[2] || fields[3] || free_response(response)) return 33;
    policy.flags = 1;
    if (call_package(connection, package_id, &policy, sizeof(policy), &response, &response_size,
        &protocol_status) || protocol_status != (LONG)0xc000000d || response || response_size) return 34;
    policy.flags = 0;
    policy.domain = (LSA_UNICODE_STRING){12, 14, L"remote"};
    if (call_package(connection, package_id, &policy, sizeof(policy), &response, &response_size,
        &protocol_status) || protocol_status != (LONG)0xc00000bb || response || response_size) return 35;
    policy.message = 0;
    if (call_package(connection, package_id, &policy, sizeof(policy), &response, &response_size,
        &protocol_status) || protocol_status != (LONG)0xc00000bb || response || response_size) return 36;
    package_name = (LSA_STRING){7, 7, "Missing"};
    if (lookup_package(connection, &package_name, &package_id) != (LONG)0xc00000fe || package_id) return 37;
    if (disconnect(connection) || disconnect(connection) != (LONG)0xc0000008) return 38;
    void* dictionary = (void*)1;
    if (initialize_claims(NULL, 0, &dictionary) != HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) || dictionary) return 7;
    if (startup(0x202, NULL) != 10091) return 8;
    DWORD size = 0;
    if (GetComputerNameExW(ComputerNameNetBIOS, NULL, &size) || GetLastError() != ERROR_MORE_DATA || size != 12) return 9;
    size = ARRAYSIZE(name);
    if (!GetComputerNameExW(ComputerNameNetBIOS, name, &size) || size != 11 || lstrcmpW(name, L"WORKSTATION")) return 10;
    size = ARRAYSIZE(name);
    if (!GetComputerNameExW(ComputerNameDnsDomain, name, &size) || size || name[0]) return 11;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (GetProcAddress(nt, "wine_get_version") || GetProcAddress(nt, "wani_native_bridge") ||
        GetProcAddress(nt, "wani_native_main") || GetProcAddress(nt, "wani_native_computer_name")) return 12;
    LONG (WINAPI* version)(OSVERSIONINFOEXW*) = (void*)GetProcAddress(nt, "RtlGetVersion");
    LONG (WINAPI* verify)(const OSVERSIONINFOEXW*, DWORD, ULONGLONG) =
        (void*)GetProcAddress(nt, "RtlVerifyVersionInfo");
    ULONGLONG (WINAPI* condition)(ULONGLONG, DWORD, BYTE) = (void*)GetProcAddress(nt, "VerSetConditionMask");
    if (!version || !verify || !condition) return 13;
    OSVERSIONINFOEXW info = {sizeof(info)};
    if (version(&info) || info.dwMajorVersion != 10 || info.dwMinorVersion || !info.dwBuildNumber) return 14;
    ULONGLONG mask = condition(0, VER_MAJORVERSION, VER_EQUAL);
    mask = condition(mask, VER_MINORVERSION, VER_EQUAL);
    if (verify(&info, VER_MAJORVERSION | VER_MINORVERSION, mask)) return 15;
    BOOL (WINAPI* query_token)(HANDLE, TOKEN_INFORMATION_CLASS, void*, DWORD, DWORD*) =
        (void*)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "GetTokenInformation");
    if (!query_token) return 16;
    DWORD claims[4] = {0}, required = 0;
    if (query_token(GetCurrentProcessToken(), TokenUserClaimAttributes, NULL, 0, &required) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || required != sizeof(claims)) return 17;
    if (!query_token(GetCurrentProcessToken(), TokenUserClaimAttributes, claims, sizeof(claims), &required) ||
        claims[0] != 1 || claims[1] || claims[2] || claims[3]) return 18;
    TOKEN_PRIVILEGES privileges;
    if (!query_token(GetCurrentProcessToken(), TokenPrivileges, &privileges, sizeof(privileges), &required) ||
        privileges.PrivilegeCount != 1 || privileges.Privileges[0].Luid.LowPart != 23 ||
        privileges.Privileges[0].Luid.HighPart || privileges.Privileges[0].Attributes !=
        (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT)) return 19;
    BOOL (WINAPI* description)(const WCHAR*, const WCHAR*, WCHAR*, DWORD*, DWORD*) =
        (void*)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "LookupPrivilegeDisplayNameW");
    BOOL (WINAPI* description_a)(const char*, const char*, char*, DWORD*, DWORD*) =
        (void*)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "LookupPrivilegeDisplayNameA");
    if (!description || !description_a) return 20;
    size = 0;
    DWORD language = 0;
    if (description(NULL, L"SeChangeNotifyPrivilege", NULL, &size, &language) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || size != 25 || language != 0x409) return 21;
    size = ARRAYSIZE(name);
    if (!description(NULL, L"SeChangeNotifyPrivilege", name, &size, &language) ||
        size != 24 || lstrcmpW(name, L"Bypass traverse checking")) return 22;
    char text[32];
    size = sizeof(text);
    if (!description_a(NULL, "SeChangeNotifyPrivilege", text, &size, &language) ||
        size != 24 || lstrcmpA(text, "Bypass traverse checking")) return 23;
    if (description(NULL, L"WaniMissingPrivilege", name, &size, &language) ||
        GetLastError() != ERROR_NO_SUCH_PRIVILEGE) return 24;
    HANDLE heap = GetProcessHeap();
    unsigned char* allocation = HeapAlloc(heap, HEAP_GENERATE_EXCEPTIONS, 3);
    if (!allocation) return 25;
    allocation[0] = 0x5a;
    allocation = HeapReAlloc(heap, HEAP_GENERATE_EXCEPTIONS | HEAP_ZERO_MEMORY, allocation, 4096);
    if (!allocation || allocation[0] != 0x5a) return 26;
    for (unsigned index = 3; index < 4096; ++index) if (allocation[index]) return 27;
    BOOL raised = FALSE;
    __try { HeapReAlloc(heap, HEAP_GENERATE_EXCEPTIONS, allocation, (SIZE_T)-1); }
    __except (GetExceptionCode() == (DWORD)0xc0000017 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        raised = TRUE;
    }
    if (!raised || allocation[0] != 0x5a || HeapSize(heap, 0, allocation) != 4096) return 28;
    raised = FALSE;
    __try { HeapAlloc(heap, HEAP_GENERATE_EXCEPTIONS, (SIZE_T)-1); }
    __except (GetExceptionCode() == (DWORD)0xc0000017 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        raised = TRUE;
    }
    if (!raised || !HeapFree(heap, 0, allocation)) return 29;
    allocation = HeapAlloc(heap, 0, 16);
    if (!allocation || !HeapFree(heap, 0, allocation)) return 30;
    HANDLE thread = CreateThread(NULL, 0, check_heap_after_exception, heap, 0, NULL);
    DWORD thread_result = 1;
    if (!thread || WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &thread_result) || thread_result || !CloseHandle(thread)) return 39;
    return (DWORD)__readgsqword(0x48) == GetCurrentThreadId() ? 0 : 12;
}
