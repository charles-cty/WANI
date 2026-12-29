// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include "host/registry.hpp"
#include "host/machine.hpp"
#include "handle.hpp"
#include <winternl.h>
#include <bcrypt.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <cstring>
#include <cwchar>
#include <objbase.h>
#include <algorithm>
#include <array>
#include <mutex>
#include <unordered_map>
#include <stdexcept>
#include <string_view>

extern "C" {
__declspec(dllimport) NTSTATUS NTAPI NtLoadKeyEx(POBJECT_ATTRIBUTES, POBJECT_ATTRIBUTES,
    ULONG, HANDLE, HANDLE, ACCESS_MASK, PHANDLE, PIO_STATUS_BLOCK);
__declspec(dllimport) NTSTATUS NTAPI NtOpenKeyEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtCreateKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    ULONG, PUNICODE_STRING, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtQueryKey(HANDLE, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtEnumerateKey(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtQueryValueKey(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtEnumerateValueKey(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtSetValueKey(HANDLE, PUNICODE_STRING, ULONG, ULONG, const void*, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtDeleteKey(HANDLE);
__declspec(dllimport) NTSTATUS NTAPI NtDeleteValueKey(HANDLE, PUNICODE_STRING);
__declspec(dllimport) NTSTATUS NTAPI NtFlushKey(HANDLE);
__declspec(dllimport) BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR*, void*);
}

namespace {
using wani::UniqueHandle;
constexpr ACCESS_MASK native_access = KEY_READ | KEY_WRITE | DELETE;
constexpr ACCESS_MASK allowed_access = KEY_ALL_ACCESS;
constexpr ULONG dont_reparse = 0x1000;
constexpr wchar_t user_key[] = L"User\\" WANI_REGISTRY_USER_SID;
constexpr const wchar_t* root_paths[] = {
    L"Machine", L"User", user_key, L"Machine\\Software\\Classes",
    L"Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current"
};

struct NativeError { NTSTATUS status; };
void require(NTSTATUS status)
{
    if (status < 0) throw NativeError{status};
}

UNICODE_STRING counted(std::wstring_view name)
{
    const auto bytes = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    return {bytes, bytes, const_cast<wchar_t*>(name.data())};
}

UniqueHandle open_path(HANDLE root, std::wstring_view path, ACCESS_MASK access, bool create,
    ULONG options, ULONG& disposition)
{
    UniqueHandle current;
    for (;;) {
        const auto separator = path.find(L'\\');
        const auto component = path.substr(0, separator);
        const bool last = separator == path.npos;
        auto name = counted(component);
        OBJECT_ATTRIBUTES attributes{};
        InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE | dont_reparse, root, nullptr);
        HANDLE opened = nullptr;
        const auto rights = last ? access : KEY_ENUMERATE_SUB_KEYS | (create ? KEY_CREATE_SUB_KEY : 0);
        if (create && !component.empty()) {
            require(NtCreateKey(&opened, rights, &attributes, 0, nullptr, last ? options : 0, &disposition));
        } else {
            require(NtOpenKeyEx(&opened, rights, &attributes, 0));
            disposition = REG_OPENED_EXISTING_KEY;
        }
        current.reset(opened);
        if (last) return current;
        root = current.get();
        path.remove_prefix(separator + 1);
    }
}

bool valid_path(std::wstring_view name)
{
    if (name.empty()) return true;
    if (name.front() == L'\\' || name.back() == L'\\' || name.find(L"\\\\") != name.npos) return false;
    return true;
}

ACCESS_MASK map_access(ACCESS_MASK access)
{
    GENERIC_MAPPING mapping{KEY_READ, KEY_WRITE, KEY_EXECUTE, allowed_access};
    MapGenericMask(&access, &mapping);
    return access;
}

std::wstring unique_name()
{
    GUID id{};
    if (CoCreateGuid(&id) != S_OK) throw std::runtime_error("Cannot create registry hive name");
    wchar_t name[40];
    if (!StringFromGUID2(id, name, 40)) throw std::runtime_error("Cannot format registry hive name");
    return name;
}

void copy_host_values(HKEY source, HANDLE destination, const wchar_t* const* whitelist, std::size_t whitelist_count)
{
    wchar_t name[256];
    std::array<unsigned char, 4096> data{};
    for (DWORD index = 0;; ++index) {
        DWORD name_units = static_cast<DWORD>(std::size(name));
        DWORD type = 0;
        DWORD bytes = static_cast<DWORD>(data.size());
        const auto error = RegEnumValueW(source, index, name, &name_units, nullptr, &type, data.data(), &bytes);
        if (error == ERROR_NO_MORE_ITEMS) break;
        if (error != ERROR_SUCCESS) continue;
        if (whitelist) {
            bool allowed = false;
            for (std::size_t i = 0; i < whitelist_count; ++i)
                if (_wcsicmp(name, whitelist[i]) == 0) { allowed = true; break; }
            if (!allowed) continue;
        }
        auto value_name = counted(std::wstring_view(name, name_units));
        NtSetValueKey(destination, &value_name, 0, type, data.data(), bytes);
    }
}

void set_if_absent(HANDLE key, std::wstring_view name, ULONG type, const void* data, ULONG bytes)
{
    auto value_name = counted(name);
    ULONG required = 0;
    const auto status = NtQueryValueKey(key, &value_name, 1, nullptr, 0, &required);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND) return;
    NtSetValueKey(key, &value_name, 0, type, data, bytes);
}

void set_sz_if_absent(HANDLE key, std::wstring_view name, std::wstring_view value)
{
    std::wstring terminated(value);
    terminated.push_back(L'\0');
    set_if_absent(key, name, REG_SZ, terminated.data(), static_cast<ULONG>(terminated.size() * sizeof(wchar_t)));
}

void set_dword_if_absent(HANDLE key, std::wstring_view name, DWORD value)
{
    set_if_absent(key, name, REG_DWORD, &value, sizeof(value));
}

std::array<unsigned char, 32> derive_registry_bytes(const wani::host::ResourceIdentity* identities, std::uint32_t domain)
{
    if (identities) {
        const std::uint32_t tag = domain;
        return identities->derive(0x2000u + domain, &tag, sizeof(tag));
    }
    std::array<unsigned char, 32> output{};
    BCryptGenRandom(nullptr, output.data(), static_cast<ULONG>(output.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return output;
}

std::wstring format_guid(const std::array<unsigned char, 32>& bytes, bool braces, bool uppercase)
{
    auto raw = bytes;
    raw[6] = static_cast<unsigned char>((raw[6] & 0x0f) | 0x40);
    raw[8] = static_cast<unsigned char>((raw[8] & 0x3f) | 0x80);
    const wchar_t* hex = uppercase ? L"0123456789ABCDEF" : L"0123456789abcdef";
    const wchar_t* pattern = L"00000000-0000-0000-0000-000000000000";
    std::wstring result;
    if (braces) result.push_back(L'{');
    unsigned digit = 0;
    for (unsigned pos = 0; pattern[pos]; ++pos) {
        if (pattern[pos] == L'0') {
            const unsigned byte = raw[digit / 2];
            result.push_back(hex[(digit & 1) ? (byte & 0x0f) : (byte >> 4)]);
            ++digit;
        } else {
            result.push_back(pattern[pos]);
        }
    }
    if (braces) result.push_back(L'}');
    return result;
}

void seed_host_hardware_and_os(HANDLE machine_root, const wani::host::ResourceIdentity* identities)
{
    static constexpr const wchar_t* cpu_values[] = {
        L"Component Information", L"Configuration Data", L"FeatureSet", L"Identifier",
        L"Platform Specific Field 1", L"Previous Update Revision", L"ProcessorNameString",
        L"Update Revision", L"Update Status", L"VendorIdentifier", L"~MHz"
    };
    HKEY cpu_root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor", 0, KEY_READ, &cpu_root) == ERROR_SUCCESS) {
        wchar_t subkey_name[64];
        for (DWORD index = 0;; ++index) {
            DWORD units = static_cast<DWORD>(std::size(subkey_name));
            if (RegEnumKeyExW(cpu_root, index, subkey_name, &units, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY source_cpu = nullptr;
            if (RegOpenKeyExW(cpu_root, subkey_name, 0, KEY_READ, &source_cpu) != ERROR_SUCCESS) continue;
            try {
                ULONG disposition = 0;
                const std::wstring dest_path = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\" + std::wstring(subkey_name, units);
                auto dest = open_path(machine_root, dest_path, KEY_READ | KEY_WRITE, true, 0, disposition);
                copy_host_values(source_cpu, dest.get(), cpu_values, std::size(cpu_values));
            } catch (...) {}
            RegCloseKey(source_cpu);
        }
        RegCloseKey(cpu_root);
    }

    static constexpr const wchar_t* bios_values[] = {
        L"BIOSReleaseDate", L"BIOSVendor", L"BIOSVersion",
        L"BaseBoardManufacturer", L"BaseBoardProduct",
        L"SystemFamily", L"SystemManufacturer", L"SystemProductName"
    };
    HKEY bios_key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &bios_key) == ERROR_SUCCESS) {
        try {
            ULONG disposition = 0;
            auto dest = open_path(machine_root, L"HARDWARE\\DESCRIPTION\\System\\BIOS", KEY_READ | KEY_WRITE, true, 0, disposition);
            copy_host_values(bios_key, dest.get(), bios_values, std::size(bios_values));
        } catch (...) {}
        RegCloseKey(bios_key);
    }

    static constexpr const wchar_t* os_values[] = {
        L"CurrentMajorVersionNumber", L"CurrentMinorVersionNumber", L"CurrentBuildNumber",
        L"CurrentBuild", L"UBR", L"EditionID", L"BuildLabEx", L"ProductName",
        L"InstallationType", L"SystemRoot"
    };
    HKEY os_key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &os_key) == ERROR_SUCCESS) {
        try {
            ULONG disposition = 0;
            auto dest = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", KEY_READ | KEY_WRITE, true, 0, disposition);
            copy_host_values(os_key, dest.get(), os_values, std::size(os_values));
        } catch (...) {}
        RegCloseKey(os_key);
    }

    HKEY fonts_key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0, KEY_READ, &fonts_key) == ERROR_SUCCESS) {
        try {
            ULONG disposition = 0;
            auto dest = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", KEY_READ | KEY_WRITE, true, 0, disposition);
            copy_host_values(fonts_key, dest.get(), nullptr, 0);
        } catch (...) {}
        RegCloseKey(fonts_key);
    }

    // Derived per-namespace device identifiers (never copied from host).
    try {
        ULONG disposition = 0;
        auto crypto = open_path(machine_root, L"SOFTWARE\\Microsoft\\Cryptography", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(crypto.get(), L"MachineGuid", format_guid(derive_registry_bytes(identities, 1), false, false));

        auto sqm = open_path(machine_root, L"SOFTWARE\\Microsoft\\SQMClient", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(sqm.get(), L"MachineId", format_guid(derive_registry_bytes(identities, 2), true, true));

        auto hwprof = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(hwprof.get(), L"HwProfileGuid", format_guid(derive_registry_bytes(identities, 3), true, false));

        const auto prod_bytes = derive_registry_bytes(identities, 4);
        std::uint32_t p1 = 0, p2 = 0, install_offset = 0, boot_id = 0;
        std::memcpy(&p1, prod_bytes.data(), sizeof(p1));
        std::memcpy(&p2, prod_bytes.data() + 4, sizeof(p2));
        std::memcpy(&install_offset, prod_bytes.data() + 8, sizeof(install_offset));
        std::memcpy(&boot_id, prod_bytes.data() + 12, sizeof(boot_id));
        wchar_t product_id[32];
        swprintf(product_id, std::size(product_id), L"00330-%05u-%05u-AAOEM", p1 % 100000u, p2 % 100000u);
        auto current_ver = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(current_ver.get(), L"ProductId", product_id);
        set_dword_if_absent(current_ver.get(), L"InstallDate", 1704067200u + (install_offset % 63072000u));

        auto prefetch = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(prefetch.get(), L"BootId", 12u + (boot_id % 240u));

        auto secure_boot = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(secure_boot.get(), L"UEFISecureBootEnabled", 1);

        auto bitlocker = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\BitlockerStatus", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(bitlocker.get(), L"BootStatus", 1);

        auto ts = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(ts.get(), L"fDenyTSConnections", 1);

        auto w32time = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(w32time.get(), L"Type", L"NTP");
        set_sz_if_absent(w32time.get(), L"NtpServer", L"time.windows.com,0x9");

        auto defender = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows Defender", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(defender.get(), L"IsServiceRunning", 1);
        set_dword_if_absent(defender.get(), L"PassiveMode", 0);

        auto rtp = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(rtp.get(), L"DisableRealtimeMonitoring", 0);

        auto features = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows Defender\\Features", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(features.get(), L"TamperProtection", 5);

        auto windefend = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Services\\WinDefend", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(windefend.get(), L"Start", 2);

        auto sig_updates = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates", KEY_READ | KEY_WRITE, true, 0, disposition);
        FILETIME now_ft{};
        GetSystemTimeAsFileTime(&now_ft);
        set_if_absent(sig_updates.get(), L"SignaturesLastUpdated", REG_BINARY, &now_ft, sizeof(now_ft));

        auto control = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(control.get(), L"SystemStartOptions", L" NOEXECUTE=OPTIN");

        auto ci_policy = open_path(machine_root, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(ci_policy.get(), L"VerifiedAndReputablePolicyState", 0);

        auto setup = open_path(machine_root, L"SYSTEM\\Setup", KEY_READ | KEY_WRITE, true, 0, disposition);
        (void)setup;

        auto profile_list = open_path(machine_root, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" WANI_REGISTRY_USER_SID, KEY_READ | KEY_WRITE, true, 0, disposition);
        set_dword_if_absent(profile_list.get(), L"State", 0);

        const auto hwcfg_guid = format_guid(derive_registry_bytes(identities, 5), true, false);
        auto hwcfg = open_path(machine_root, L"SYSTEM\\HardwareConfig", KEY_READ | KEY_WRITE, true, 0, disposition);
        set_sz_if_absent(hwcfg.get(), L"LastConfig", hwcfg_guid);
        auto hwcfg_sub = open_path(machine_root, L"SYSTEM\\HardwareConfig\\" + hwcfg_guid, KEY_READ | KEY_WRITE, true, 0, disposition);
        (void)hwcfg_sub;

        std::array<unsigned char, 1272> dpid4{};
        const std::uint32_t dpid4_size = static_cast<std::uint32_t>(dpid4.size());
        std::memcpy(dpid4.data(), &dpid4_size, sizeof(dpid4_size));
        const auto dpid_seed = derive_registry_bytes(identities, 6);
        std::memcpy(dpid4.data() + 8, dpid_seed.data(), dpid_seed.size());
        set_if_absent(current_ver.get(), L"DigitalProductId4", REG_BINARY, dpid4.data(), static_cast<ULONG>(dpid4.size()));
    } catch (...) {}
}
}

namespace wani::host {
struct RegistryHive::State {
    explicit State(std::filesystem::path path, std::uint64_t write_budget,
        std::shared_ptr<const ResourceIdentity> identities)
        : path(std::move(path)), write_budget(write_budget), identities(std::move(identities)) {}
    ~State();
    void initialize();
    bool charge(std::uint32_t bytes);
    std::filesystem::path path, temporary;
    std::wstring native_name;
    UniqueHandle hive;
    std::array<UniqueHandle, WANI_REGISTRY_ROOTS> roots;
    std::mutex mutex;
    std::uint64_t write_budget;
    std::shared_ptr<const ResourceIdentity> identities;
};

struct RegistrySession::State {
    struct Key {
        UniqueHandle handle;
        ACCESS_MASK access;
        ULONG tags = 0;
        UniqueHandle watch, changed;
    };
    struct Override {
        std::shared_ptr<Key> key;
        ACCESS_MASK access = 0;
    };
    explicit State(RegistryHive::State& hive) : hive(hive) {}
    RegistryHive::State& hive;
    std::unordered_map<std::uint32_t, std::shared_ptr<Key>> keys;
    std::array<Override, WANI_REGISTRY_ROOTS> overrides;
    std::uint32_t override_count = 0;
    std::uint32_t next_key = WANI_REGISTRY_FIRST_KEY;
};

RegistryHive::RegistryHive(std::filesystem::path path, std::uint64_t write_budget,
    std::shared_ptr<const ResourceIdentity> identities)
    : state_(std::make_unique<State>(std::move(path), write_budget, std::move(identities))) {}
RegistryHive::~RegistryHive() = default;

RegistrySession::RegistrySession(RegistryHive& hive) : state_(std::make_unique<State>(*hive.state_)) {}
RegistrySession::~RegistrySession() = default;

std::uint32_t RegistrySession::size() const noexcept
{
    return static_cast<std::uint32_t>(state_->keys.size()) + state_->override_count;
}

RegistryHive::State::~State()
{
    for (auto& root : roots) root.reset();
    hive.reset();
    if (!temporary.empty()) {
        std::error_code ignored;
        std::filesystem::remove_all(temporary, ignored);
    }
}

void RegistryHive::State::initialize()
{
    if (hive) return;
    const auto unique = unique_name();
    if (path.empty()) {
        auto directory = std::filesystem::temp_directory_path() / (L"wani-registry-" + unique);
        if (!std::filesystem::create_directory(directory)) throw std::runtime_error("Cannot create registry directory");
        temporary = std::move(directory);
        path = temporary / L"registry.hiv";
    }
    native_name = L"\\Registry\\A\\" + unique;
    UNICODE_STRING source{};
    if (!RtlDosPathNameToNtPathName_U(path.c_str(), &source, nullptr, nullptr))
        throw NativeError{STATUS_OBJECT_PATH_SYNTAX_BAD};
    auto target = counted(native_name);
    OBJECT_ATTRIBUTES from{}, to{};
    InitializeObjectAttributes(&from, &source, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    InitializeObjectAttributes(&to, &target, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE raw = nullptr;
    IO_STATUS_BLOCK io{};
    const auto status = NtLoadKeyEx(&to, &from, REG_APP_HIVE | REG_PROCESS_PRIVATE, nullptr,
        nullptr, KEY_READ | KEY_WRITE, &raw, &io);
    RtlFreeUnicodeString(&source);
    require(status);
    UniqueHandle loaded(raw);
    decltype(roots) opened;
    for (std::size_t index = 0; index < opened.size(); ++index) {
        ULONG disposition = 0;
        opened[index] = open_path(loaded.get(), root_paths[index], KEY_READ | KEY_WRITE, true, 0, disposition);
    }
    seed_host_hardware_and_os(opened[0].get(), identities.get());
    roots = std::move(opened);
    hive = std::move(loaded);
}

bool RegistryHive::State::charge(std::uint32_t bytes)
{
    if (bytes > write_budget) return false;
    write_budget -= bytes;
    return true;
}

FileResult RegistrySession::request(const void* input, std::uint32_t bytes, void* output,
    std::uint32_t capacity, std::uint32_t limit, std::uint32_t& transmitted)
{
    auto& [hive, keys, overrides, override_count, next_key] = *state_;
    transmitted = sizeof(wani_registry_result);
    wani_registry_result result{};
    auto finish = [&](NTSTATUS status, ULONG required = 0, ULONG used = 0) {
        if (required) result.value = required;
        std::memcpy(output, &result, sizeof(result));
        transmitted += used;
        return FileResult{static_cast<std::uint32_t>(status)};
    };
    if (bytes < sizeof(wani_registry_request) || capacity > WANI_MAX_TRANSFER_BYTES - sizeof(result))
        return finish(STATUS_INVALID_PARAMETER);
    wani_registry_request request;
    std::memcpy(&request, input, sizeof(request));
    if ((request.name_bytes & 1) || request.name_bytes > WANI_REGISTRY_MAX_NAME_BYTES ||
        request.name_bytes > bytes - sizeof(request) || request.data_bytes != bytes - sizeof(request) - request.name_bytes)
        return finish(STATUS_INVALID_PARAMETER);
    const auto name_data = static_cast<const unsigned char*>(input) + sizeof(request);
    std::wstring name(request.name_bytes / sizeof(wchar_t), L'\0');
    std::memcpy(name.data(), name_data, request.name_bytes);
    if (name.find(L'\0') != name.npos) return finish(STATUS_INVALID_PARAMETER);
    const auto operation = request.operation;
    const bool open = operation == WANI_REGISTRY_OPEN || operation == WANI_REGISTRY_CREATE;
    const bool create = operation == WANI_REGISTRY_CREATE;
    const bool has_name = open || operation == WANI_REGISTRY_QUERY_VALUE ||
        operation == WANI_REGISTRY_SET_VALUE || operation == WANI_REGISTRY_DELETE_VALUE;
    if ((!has_name && request.name_bytes) || (operation != WANI_REGISTRY_SET_VALUE && request.data_bytes))
        return finish(STATUS_INVALID_PARAMETER);
    if (operation == WANI_REGISTRY_CLOSE)
        return finish(keys.erase(request.key) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE);
    if (operation == WANI_REGISTRY_OVERRIDE) {
        if (request.key <= WANI_REGISTRY_WIN_ROOT || request.key > WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_ROOTS)
            return finish(STATUS_INVALID_HANDLE);
        auto& slot = overrides[request.key - WANI_REGISTRY_WIN_ROOT - 1];
        if (!request.argument) {
            if (slot.key) --override_count;
            slot = {};
            return finish(STATUS_SUCCESS);
        }
        const auto key = keys.find(request.argument);
        if (key == keys.end()) return finish(STATUS_INVALID_HANDLE);
        if (!slot.key && size() >= limit) return finish(STATUS_QUOTA_EXCEEDED);
        if (request.extra & ~key->second->access) return finish(STATUS_ACCESS_DENIED);
        if (!slot.key) ++override_count;
        slot = {key->second, request.extra};
        return finish(STATUS_SUCCESS);
    }

    try {
        std::lock_guard lock(hive.mutex);
        hive.initialize();
        auto id = request.key;
        std::shared_ptr<State::Key> grant;
        ACCESS_MASK override_access = allowed_access;
        if (id > WANI_REGISTRY_WIN_ROOT && id <= WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_ROOTS) {
            id -= WANI_REGISTRY_WIN_ROOT;
            const auto& override = overrides[id - 1];
            grant = override.key;
            if (grant) override_access = override.access;
        }
        const bool logical_root = id && id <= WANI_REGISTRY_ROOTS && !grant;
        if (!logical_root && !grant) {
            const auto key = keys.find(id);
            if (key == keys.end()) return finish(STATUS_INVALID_HANDLE);
            grant = key->second;
        }
        HANDLE handle = logical_root ? hive.roots[id - 1].get() : grant->handle.get();
        const auto access = logical_root ? allowed_access : grant->access & override_access;
        if (open) {
            const auto desired = map_access(request.argument);
            if (!valid_path(name) || (request.extra & ~REG_OPTION_VOLATILE) || (!create && request.extra))
                return finish(STATUS_INVALID_PARAMETER);
            if (desired & ~(allowed_access | KEY_WOW64_32KEY | KEY_WOW64_64KEY))
                return finish(STATUS_ACCESS_DENIED);
            if ((desired & (KEY_WOW64_32KEY | KEY_WOW64_64KEY)) == (KEY_WOW64_32KEY | KEY_WOW64_64KEY))
                return finish(STATUS_INVALID_PARAMETER);
            const auto rights = desired & allowed_access;
            const auto child_access = !name.empty() && (access & KEY_CREATE_SUB_KEY) ? access | DELETE : access;
            if ((rights & ~child_access) || (create && !(access & KEY_CREATE_SUB_KEY)))
                return finish(STATUS_ACCESS_DENIED);
            if (size() >= limit || next_key == UINT32_MAX) return finish(STATUS_QUOTA_EXCEEDED);
            if (create && !hive.charge(bytes)) return finish(STATUS_QUOTA_EXCEEDED);
            auto key = std::make_shared<State::Key>();
            auto entry = keys.emplace(next_key, key);
            try {
                ULONG disposition = 0;
                key->handle = open_path(handle, name, rights & native_access, create, request.extra, disposition);
                result.disposition = disposition;
            } catch (...) {
                keys.erase(entry.first);
                throw;
            }
            key->access = rights;
            result.value = next_key++;
            return finish(STATUS_SUCCESS);
        }

        auto value_name = counted(name);
        auto* data = static_cast<unsigned char*>(output) + sizeof(result);
        ULONG required = 0;
        NTSTATUS status = STATUS_INVALID_PARAMETER;
        switch (operation) {
        case WANI_REGISTRY_SET_TAGS:
            if (request.key < WANI_REGISTRY_FIRST_KEY || request.extra) break;
            grant->tags = request.argument;
            return finish(STATUS_SUCCESS);
        case WANI_REGISTRY_WATCH: {
            constexpr ULONG filters = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
            if (request.key < WANI_REGISTRY_FIRST_KEY || request.extra > 1 || !request.argument ||
                request.argument & ~filters) break;
            if (!(access & KEY_NOTIFY)) return finish(STATUS_ACCESS_DENIED);
            if (grant->watch) return finish(STATUS_DEVICE_BUSY);
            ULONG disposition = 0;
            auto watch = open_path(handle, {}, KEY_NOTIFY, false, 0, disposition);
            UniqueHandle changed(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!changed) return finish(STATUS_INSUFFICIENT_RESOURCES);
            const auto error = RegNotifyChangeKeyValue(static_cast<HKEY>(watch.get()), request.extra != 0,
                request.argument | REG_NOTIFY_THREAD_AGNOSTIC, changed.get(), TRUE);
            if (error != ERROR_SUCCESS) return finish(error == ERROR_ACCESS_DENIED ? STATUS_ACCESS_DENIED : STATUS_NOT_SUPPORTED);
            grant->watch = std::move(watch);
            grant->changed = std::move(changed);
            return finish(STATUS_SUCCESS);
        }
        case WANI_REGISTRY_POLL: {
            if (request.key < WANI_REGISTRY_FIRST_KEY || !grant->watch || request.argument || request.extra) break;
            const auto wait = WaitForSingleObject(grant->changed.get(), 0);
            if (wait == WAIT_TIMEOUT) return finish(STATUS_PENDING);
            grant->watch.reset();
            grant->changed.reset();
            return finish(wait == WAIT_OBJECT_0 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL);
        }
        case WANI_REGISTRY_QUERY_KEY:
            if (request.argument == 7 && request.key >= WANI_REGISTRY_FIRST_KEY) {
                if (capacity < sizeof(ULONG)) return finish(STATUS_BUFFER_TOO_SMALL, sizeof(ULONG));
                std::memcpy(data, &grant->tags, sizeof(ULONG));
                return finish(STATUS_SUCCESS, sizeof(ULONG), sizeof(ULONG));
            }
            if (request.argument > 3) break;
            if (request.argument == 3) {
                // Replace the name of the private hive with the guest root.
                alignas(std::uint64_t) unsigned char native[WANI_MAX_TRANSFER_BYTES];
                status = NtQueryKey(handle, 3, native, sizeof(native), &required);
                if (status) break;
                std::wstring_view path(reinterpret_cast<const wchar_t*>(native + sizeof(ULONG)),
                    (required - sizeof(ULONG)) / sizeof(wchar_t));
                const auto prefix_units = static_cast<int>(hive.native_name.size());
                if (path.size() <= hive.native_name.size() || path[hive.native_name.size()] != L'\\' ||
                    CompareStringOrdinal(path.data(), prefix_units, hive.native_name.data(), prefix_units, TRUE) != CSTR_EQUAL)
                    return finish(STATUS_ACCESS_DENIED);
                path.remove_prefix(hive.native_name.size());
                constexpr std::wstring_view prefix = L"\\Registry";
                const auto name_bytes = static_cast<ULONG>((prefix.size() + path.size()) * sizeof(wchar_t));
                required = sizeof(ULONG) + name_bytes;
                if (capacity < sizeof(ULONG)) return finish(STATUS_BUFFER_TOO_SMALL, required);
                const auto used = (std::min<ULONG>)(capacity, required);
                const auto prefix_bytes = (std::min<std::size_t>)(used - sizeof(ULONG), prefix.size() * sizeof(wchar_t));
                std::memcpy(data, &name_bytes, sizeof(name_bytes));
                std::memcpy(data + sizeof(ULONG), prefix.data(), prefix_bytes);
                std::memcpy(data + sizeof(ULONG) + prefix_bytes, path.data(), used - sizeof(ULONG) - prefix_bytes);
                return finish(used == required ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW, required, used);
            }
            if (!(access & KEY_QUERY_VALUE)) return finish(STATUS_ACCESS_DENIED);
            status = NtQueryKey(handle, request.argument, data, capacity, &required);
            break;
        case WANI_REGISTRY_ENUM_KEY:
            if (!(access & KEY_ENUMERATE_SUB_KEYS)) return finish(STATUS_ACCESS_DENIED);
            if (request.argument <= 2)
                status = NtEnumerateKey(handle, request.extra, request.argument, data, capacity, &required);
            break;
        case WANI_REGISTRY_QUERY_VALUE:
        case WANI_REGISTRY_ENUM_VALUE:
            if (!(access & KEY_QUERY_VALUE)) return finish(STATUS_ACCESS_DENIED);
            if (request.argument > 4) break;
            status = operation == WANI_REGISTRY_QUERY_VALUE
                ? NtQueryValueKey(handle, &value_name, request.argument, data, capacity, &required)
                : NtEnumerateValueKey(handle, request.extra, request.argument, data, capacity, &required);
            break;
        case WANI_REGISTRY_SET_VALUE:
            if (!(access & KEY_SET_VALUE)) return finish(STATUS_ACCESS_DENIED);
            if (request.argument == REG_LINK) return finish(STATUS_NOT_SUPPORTED);
            if (!hive.charge(bytes)) return finish(STATUS_QUOTA_EXCEEDED);
            return finish(NtSetValueKey(handle, &value_name, 0, request.argument,
                name_data + request.name_bytes, request.data_bytes));
        case WANI_REGISTRY_DELETE_KEY: {
            if (logical_root || !(access & DELETE)) return finish(STATUS_ACCESS_DENIED);
            // Protect system roots even when opened through another root.
            alignas(std::uint64_t) unsigned char native[WANI_MAX_TRANSFER_BYTES];
            require(NtQueryKey(handle, 3, native, sizeof(native), &required));
            const auto* text = reinterpret_cast<const wchar_t*>(native + sizeof(ULONG));
            const auto units = static_cast<int>((required - sizeof(ULONG)) / sizeof(wchar_t));
            for (const auto* root_path : root_paths) {
                const auto full = hive.native_name + L"\\" + root_path;
                if (CompareStringOrdinal(text, units, full.data(), static_cast<int>(full.size()), TRUE) == CSTR_EQUAL)
                    return finish(STATUS_ACCESS_DENIED);
            }
            return finish(NtDeleteKey(handle));
        }
        case WANI_REGISTRY_DELETE_VALUE:
            if (!(access & KEY_SET_VALUE)) return finish(STATUS_ACCESS_DENIED);
            return finish(NtDeleteValueKey(handle, &value_name));
        case WANI_REGISTRY_FLUSH:
            return finish(NtFlushKey(handle));
        default:
            break;
        }
        if (status == STATUS_BUFFER_TOO_SMALL) return finish(status, required);
        if (status == STATUS_BUFFER_OVERFLOW) return finish(status, required, capacity);
        if (!status && required <= capacity) return finish(status, required, required);
        return finish(status ? status : STATUS_UNSUCCESSFUL);
    } catch (const NativeError& error) {
        return finish(error.status);
    } catch (const std::bad_alloc&) {
        return finish(STATUS_NO_MEMORY);
    } catch (const std::filesystem::filesystem_error&) {
        return finish(STATUS_ACCESS_DENIED);
    }
}
}
