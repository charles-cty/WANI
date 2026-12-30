// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include "host/registry.hpp"
#include "host/windows/handle.hpp"
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Reply {
    wani::FileResult result;
    wani_registry_result registry;
};

Reply call(wani::host::RegistrySession& session, std::uint32_t operation, std::uint32_t key,
    std::wstring_view name = {}, std::uint32_t argument = 0, std::uint32_t limit = 16)
{
    wani_registry_request request{operation, key, argument, 0,
        static_cast<std::uint32_t>(name.size() * sizeof(wchar_t)), 0};
    alignas(std::uint64_t) unsigned char input[WANI_MAX_TRANSFER_BYTES]{}, output[256]{};
    std::memcpy(input, &request, sizeof(request));
    if (!name.empty()) std::memcpy(input + sizeof(request), name.data(), request.name_bytes);
    std::uint32_t transmitted = 0;
    Reply reply{session.request(input, sizeof(request) + request.name_bytes, output,
        sizeof(output) - sizeof(wani_registry_result), limit, transmitted), {}};
    std::memcpy(&reply.registry, output, sizeof(reply.registry));
    return reply;
}

void run(const std::filesystem::path& hive_path)
{
    {
        HKEY raw = nullptr, user = nullptr, link = nullptr;
        check(!RegLoadAppKeyW(hive_path.c_str(), &raw, KEY_READ | KEY_WRITE, REG_PROCESS_APPKEY, 0),
            "Cannot create test hive");
        wani::UniqueHandle hive(raw);
        check(!RegCreateKeyExW(raw, L"User\\" WANI_REGISTRY_USER_SID, 0, nullptr, 0,
            KEY_READ | KEY_WRITE, nullptr, &user, nullptr), "Cannot create test HKCU");
        wani::UniqueHandle user_key(user);
        check(!RegCreateKeyExW(user, L"Outside", 0, nullptr, REG_OPTION_CREATE_LINK,
            KEY_SET_VALUE, nullptr, &link, nullptr), "Cannot create test registry link");
        wani::UniqueHandle link_key(link);
        const wchar_t target[] = L"\\Registry\\Machine\\Software";
        check(!RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK,
            reinterpret_cast<const BYTE*>(target), sizeof(target) - sizeof(wchar_t)), "Cannot set test link");
    }
    wani::host::RegistryHive hive(hive_path, 4096);
    wani::host::RegistrySession first(hive), second(hive);
    constexpr auto cu = WANI_REGISTRY_CURRENT_USER;
    const auto created = call(first, WANI_REGISTRY_CREATE, cu, L"Shared", KEY_READ);
    check(!created.result.status && created.registry.disposition == REG_CREATED_NEW_KEY, "Cannot create shared key");
    check(!call(second, WANI_REGISTRY_OPEN, cu, L"Shared", KEY_READ).result.status, "Second session cannot see key");
    check(call(second, WANI_REGISTRY_CLOSE, 77).result.status == STATUS_INVALID_HANDLE, "Unknown key closed");
    check(call(first, WANI_REGISTRY_SET_VALUE, created.registry.value).result.status == STATUS_ACCESS_DENIED,
        "Read-only key changed");
    check(call(first, WANI_REGISTRY_OPEN, cu, L"Shared", KEY_READ, 1).result.status == STATUS_QUOTA_EXCEEDED,
        "Handle limit was bypassed");
    check(call(first, WANI_REGISTRY_OPEN, cu, L"Outside", KEY_READ).result.status != STATUS_SUCCESS &&
        call(first, WANI_REGISTRY_OPEN, cu, L"Outside\\Microsoft", KEY_READ).result.status != STATUS_SUCCESS &&
        call(first, WANI_REGISTRY_CREATE, cu, L"Outside\\Microsoft", KEY_READ).result.status != STATUS_SUCCESS,
        "A registry link escaped the private hive");
    check(call(first, WANI_REGISTRY_OPEN, cu, L"\\Registry\\Machine", KEY_READ).result.status == STATUS_INVALID_PARAMETER,
        "Broker accepted absolute registry path");
}

void remove_hive(const wchar_t* file)
{
    DeleteFileW(file);
    DeleteFileW((std::wstring(file) + L".LOG1").c_str());
    DeleteFileW((std::wstring(file) + L".LOG2").c_str());
}

void profile_values(const std::filesystem::path& hive_path, bool change)
{
    HKEY raw = nullptr, key = nullptr;
    check(!RegLoadAppKeyW(hive_path.c_str(), &raw, KEY_READ | KEY_WRITE, REG_PROCESS_APPKEY, 0),
        "Cannot reopen test hive");
    wani::UniqueHandle hive(raw);
    check(!RegOpenKeyExW(raw, L"Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", 0,
        KEY_READ | KEY_WRITE, &key), "Machine profile was not seeded");
    wani::UniqueHandle version_key(key);
    WCHAR value[256]{};
    DWORD bytes = sizeof(value), type = 0;
    check(!RegQueryValueExW(key, L"CurrentBuildNumber", nullptr, &type,
        reinterpret_cast<BYTE*>(value), &bytes) && type == REG_SZ && bytes > sizeof(WCHAR),
        "Missing machine profile value was not seeded");
    const WCHAR marker[] = L"Saved guest product";
    if (change) {
        check(!RegSetValueExW(key, L"ProductName", 0, REG_SZ,
            reinterpret_cast<const BYTE*>(marker), sizeof(marker)), "Cannot change machine profile value");
        check(!RegDeleteValueW(key, L"CurrentBuildNumber"), "Cannot remove machine profile value");
    } else {
        bytes = sizeof(value);
        check(!RegQueryValueExW(key, L"ProductName", nullptr, &type,
            reinterpret_cast<BYTE*>(value), &bytes) && type == REG_SZ && bytes == sizeof(marker) &&
            !std::memcmp(value, marker, sizeof(marker)), "Hive initialization replaced a saved value");
    }
}

void seed_persistence(const std::filesystem::path& hive_path)
{
    profile_values(hive_path, true);
    {
        wani::host::RegistryHive hive(hive_path, 4096);
        wani::host::RegistrySession session(hive);
        check(!call(session, WANI_REGISTRY_OPEN, WANI_REGISTRY_LOCAL_MACHINE,
            L"Software\\Microsoft\\Windows NT\\CurrentVersion", KEY_READ).result.status,
            "Cannot initialize a saved hive");
    }
    profile_values(hive_path, false);
}

void host_security_values(const std::filesystem::path& hive_path)
{
    HKEY raw = nullptr;
    check(!RegLoadAppKeyW(hive_path.c_str(), &raw, KEY_READ, REG_PROCESS_APPKEY, 0), "Cannot open security state hive");
    wani::UniqueHandle hive(raw);
    static constexpr struct { const wchar_t* path; const wchar_t* name; } values[] = {
        {L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled"},
        {L"SYSTEM\\CurrentControlSet\\Control\\BitlockerStatus", L"BootStatus"},
        {L"SOFTWARE\\Microsoft\\Windows Defender", L"IsServiceRunning"},
        {L"SOFTWARE\\Microsoft\\Windows Defender", L"PassiveMode"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Features", L"TamperProtection"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates", L"SignaturesLastUpdated"}
    };
    for (const auto& value : values) {
        unsigned char expected[4096]{}, actual[4096]{};
        DWORD expected_bytes = sizeof(expected), actual_bytes = sizeof(actual), expected_type = 0, actual_type = 0;
        const auto host_status = RegGetValueW(HKEY_LOCAL_MACHINE, value.path, value.name, RRF_RT_ANY | RRF_NOEXPAND,
            &expected_type, expected, &expected_bytes);
        const auto path = L"Machine\\" + std::wstring(value.path);
        const auto guest_status = RegGetValueW(raw, path.c_str(), value.name, RRF_RT_ANY | RRF_NOEXPAND,
            &actual_type, actual, &actual_bytes);
        if (host_status == ERROR_SUCCESS)
            check(guest_status == ERROR_SUCCESS && expected_type == actual_type && expected_bytes == actual_bytes &&
                !std::memcmp(expected, actual, expected_bytes), "Guest security state differs from the host");
        else check(guest_status == ERROR_FILE_NOT_FOUND || guest_status == ERROR_PATH_NOT_FOUND,
            "An unreadable host security value was fabricated");
    }
}
}

int main()
{
    wchar_t file[MAX_PATH]{};
    try {
        wchar_t temp[MAX_PATH]{};
        check(GetTempPathW(MAX_PATH, temp) && GetTempFileNameW(temp, L"wnr", 0, file) && DeleteFileW(file),
            "Cannot prepare registry test path");
        run(file);
        host_security_values(file);
        seed_persistence(file);
        remove_hive(file);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        remove_hive(file);
        return 1;
    }
}
