/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <wani-pe.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

static int read_number(HKEY key, const WCHAR* subkey, DWORD expected)
{
    DWORD value = 0, bytes = sizeof(value), type = 0;
    CHECK(!RegGetValueW(key, subkey, L"number", RRF_RT_REG_DWORD, &type, &value, &bytes));
    CHECK(value == expected && bytes == sizeof(value) && type == REG_DWORD);
    return 0;
}

static const WCHAR test_key[] = L"Software\\WaniRegistry";

static int child(void)
{
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, test_key, 0, KEY_READ | KEY_WRITE, &key));
    CHECK(!read_number(key, NULL, 42));
    DWORD number = 84;
    CHECK(!RegSetValueExW(key, L"number", 0, REG_DWORD, (const BYTE*)&number, sizeof(number)));
    CHECK(!RegOverridePredefKey(HKEY_CURRENT_USER, key) && !RegCloseKey(key));
    CHECK(!read_number(HKEY_CURRENT_USER, NULL, 84));
    return 0;
}

static int exercise(const char* child_image)
{
    HKEY key, duplicate, native;
    DWORD disposition;
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, test_key, 0, NULL, 0,
        KEY_READ | KEY_WRITE, NULL, &key, &disposition));
    CHECK(disposition == REG_CREATED_NEW_KEY);
    DWORD number = 42;
    CHECK(!RegSetValueExW(key, L"number", 0, REG_DWORD, (const BYTE*)&number, sizeof(number)));
    CHECK(!RegSetValueExA(key, "text", 0, REG_SZ, (const BYTE*)"test", 5));
    DWORD type, bytes = 0;
    CHECK(!RegQueryValueExA(key, "TEXT", NULL, &type, NULL, &bytes) && type == REG_SZ && bytes == 5);
    char text[8] = {0};
    bytes = 2;
    CHECK(RegQueryValueExA(key, "text", NULL, NULL, (BYTE*)text, &bytes) == ERROR_MORE_DATA && bytes == 5);
    CHECK(!RegQueryValueExA(key, "text", NULL, NULL, (BYTE*)text, &bytes) && !strcmp(text, "test"));
    DWORD values = 0;
    CHECK(!RegQueryInfoKeyW(key, NULL, NULL, NULL, NULL, NULL, NULL, &values, NULL, NULL, NULL, NULL));
    CHECK(values == 2);
    WCHAR name[64];
    DWORD units = ARRAYSIZE(name);
    CHECK(!RegEnumValueW(key, 0, name, &units, NULL, &type, NULL, NULL) && units);
    HKEY subkey;
    CHECK(!RegCreateKeyW(key, L"child", &subkey) && !RegCloseKey(subkey));
    units = ARRAYSIZE(name);
    CHECK(!RegEnumKeyExW(key, 0, name, &units, NULL, NULL, NULL, NULL));
    CHECK(units == 5 && !memcmp(name, L"child", units * sizeof(WCHAR)));
    CHECK(!RegDeleteKeyW(key, L"child"));
    CHECK(!RegDeleteValueA(key, "text"));

    UNICODE_STRING path, value_name;
    OBJECT_ATTRIBUTES object;
    RtlInitUnicodeString(&path, L"\\Registry\\User\\S-1-5-21-0-0-0-1000\\Software\\WaniRegistry");
    InitializeObjectAttributes(&object, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(!NtOpenKey((HANDLE*)&native, KEY_READ, &object));
    RtlInitUnicodeString(&value_name, L"number");
    DWORD required = 0;
    CHECK(NtQueryValueKey(native, &value_name, KeyValuePartialInformation, NULL, 0, &required) && required >= 16);
    union { KEY_VALUE_PARTIAL_INFORMATION info; BYTE storage[32]; } value;
    CHECK(!NtQueryValueKey(native, &value_name, KeyValuePartialInformation, value.storage, sizeof(value), &required));
    CHECK(value.info.Type == REG_DWORD && value.info.DataLength == 4 && value.info.Data[0] == 42);
    CHECK(NtSetValueKey(native, &value_name, 0, REG_DWORD, &number, sizeof(number)) == (NTSTATUS)0xc0000022);
    WCHAR key_name[128];
    CHECK(!NtQueryKey(native, KeyNameInformation, key_name, sizeof(key_name), &required));
    CHECK(required && required <= sizeof(key_name));
    CHECK(DuplicateHandle(GetCurrentProcess(), native, GetCurrentProcess(), (HANDLE*)&duplicate, 0, FALSE,
        DUPLICATE_SAME_ACCESS) && !NtClose(native));
    CHECK(!read_number(duplicate, NULL, 42) && !RegCloseKey(duplicate));

    CHECK(!RegOverridePredefKey(HKEY_LOCAL_MACHINE, key) && !RegCloseKey(key));
    CHECK(!read_number(HKEY_LOCAL_MACHINE, NULL, 42));
    CHECK(!RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL));
    CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, NULL, L"number", RRF_RT_ANY, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);

    if (child_image) {
        WCHAR image[512], command[576];
        CHECK(MultiByteToWideChar(CP_UTF8, 0, child_image, -1, image, ARRAYSIZE(image)));
        CHECK(swprintf(command, ARRAYSIZE(command), L"\"%ls\" child", image) > 0);
        STARTUPINFOW startup = {.cb = sizeof(startup)};
        PROCESS_INFORMATION process;
        CHECK(CreateProcessW(image, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process));
        CHECK(WaitForSingleObject(process.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD code;
        CHECK(GetExitCodeProcess(process.hProcess, &code) && !code);
        CHECK(CloseHandle(process.hThread) && CloseHandle(process.hProcess));
        CHECK(RegGetValueW(HKEY_CURRENT_USER, NULL, L"number", RRF_RT_ANY, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
        CHECK(!read_number(HKEY_CURRENT_USER, test_key, 84));
    }
    return 0;
}

static int pe_registry(void)
{
    wani_pe_context context = {.address_bits = 32};
    const uint32_t create = wani_pe_find_export("advapi32.dll", "RegCreateKeyExW", 32);
    const uint32_t close = wani_pe_find_export("advapi32.dll", "RegCloseKey", 32);
    const uint32_t open_nt = wani_pe_find_export("ntdll.dll", "NtOpenKey", 32);
    CHECK(create != UINT32_MAX && close != UINT32_MAX && open_nt != UINT32_MAX);
    struct { uint32_t key, guard; } result = {0, 0x5137};
    DWORD disposition = 0;
    uint64_t status;
    const uint64_t create_args[] = {0x80000001, (uintptr_t)L"PeRegistry", 0, 0, 0,
        KEY_ALL_ACCESS, 0, (uintptr_t)&result.key, (uintptr_t)&disposition};
    CHECK(!wani_pe_invoke(&context, create, create_args, ARRAYSIZE(create_args), &status));
    CHECK(!status && result.key && result.guard == 0x5137 && disposition == REG_CREATED_NEW_KEY);
    const uint64_t close_args[] = {result.key};
    CHECK(!wani_pe_invoke(&context, close, close_args, ARRAYSIZE(close_args), &status) && !status);
#ifdef _WIN64
    const uint32_t allocate = wani_pe_find_export("kernel32.dll", "VirtualAlloc", 32);
    CHECK(allocate != UINT32_MAX);
    const uint64_t allocation_args[] = {0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE};
    uint64_t address = 0;
    CHECK(!wani_pe_invoke(&context, allocate, allocation_args, ARRAYSIZE(allocation_args), &address));
    CHECK(address && address <= UINT32_MAX - 4095);
    WCHAR* location = (WCHAR*)(uintptr_t)address;
    const WCHAR path[] = L"\\Registry\\User\\S-1-5-21-0-0-0-1000\\PeRegistry";
    memcpy(location, path, sizeof(path));
    uint32_t* unicode = (uint32_t*)(location + 128);
    unicode[0] = ((uint32_t)sizeof(path) << 16) | (sizeof(path) - sizeof(WCHAR));
    unicode[1] = (uintptr_t)location;
    const uint32_t object[] = {24, 0, (uintptr_t)unicode, OBJ_CASE_INSENSITIVE, 0, 0};
    const uint64_t open_args[] = {(uintptr_t)&result.key, KEY_READ, (uintptr_t)object};
    CHECK(!wani_pe_invoke(&context, open_nt, open_args, ARRAYSIZE(open_args), &status));
    CHECK(!status && result.key && result.guard == 0x5137);
    const uint64_t opened_args[] = {result.key};
    CHECK(!wani_pe_invoke(&context, close, opened_args, ARRAYSIZE(opened_args), &status) && !status);
    CHECK(VirtualFree(location, 0, MEM_RELEASE));
#endif
    return 0;
}

int main(int argc, char** argv)
{
    CHECK(argc >= 2);
    if (!strcmp(argv[1], "child")) return child();
    if (!strcmp(argv[1], "pe")) return pe_registry();
    if (!strcmp(argv[1], "read")) return read_number(HKEY_CURRENT_USER, test_key, 84);
    if (!strcmp(argv[1], "isolated")) {
        HKEY key;
        CHECK(RegOpenKeyW(HKEY_CURRENT_USER, test_key, &key) == ERROR_FILE_NOT_FOUND);
        CHECK(RegOpenKeyW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &key) == ERROR_FILE_NOT_FOUND);
        WCHAR guid[64];
        DWORD bytes = sizeof(guid);
        CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Cryptography",
            L"MachineGuid", RRF_RT_REG_SZ, NULL, guid, &bytes) && bytes == 37 * sizeof(WCHAR));
        return 0;
    }
    return exercise(argc > 2 ? argv[2] : NULL);
}
