#include "host/machine.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <iterator>
#include <stdexcept>

namespace wani::host {
namespace {
void require(bool success, const char* message)
{
    if (!success) throw std::invalid_argument(message);
}
std::uint32_t host_numa_nodes()
{
    std::uint32_t nodes = 0;
    ULONG highest = 0;
    if (GetNumaHighestNodeNumber(&highest) != 0) {
        for (ULONG node = 0; node <= highest; ++node) {
            GROUP_AFFINITY affinity{};
            if (GetNumaNodeProcessorMaskEx(static_cast<USHORT>(node), &affinity) && affinity.Mask) ++nodes;
        }
    }
    return nodes ? nodes : 1u;
}
std::uint32_t host_os_build()
{
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOEXW*);
    if (const auto nt = GetModuleHandleW(L"ntdll.dll")) {
        if (const auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(nt, "RtlGetVersion"))) {
            OSVERSIONINFOEXW info{};
            info.dwOSVersionInfoSize = sizeof(info);
            if (fn(&info) == 0 && info.dwBuildNumber) return info.dwBuildNumber;
        }
    }
    return 26100u;
}
std::wstring wide(const std::string& text)
{
    return {text.begin(), text.end()};
}
std::string narrow(const wchar_t* text)
{
    std::string result;
    for (; *text; ++text) {
        require(*text < 128, "Machine property must use an ASCII identifier");
        result += static_cast<char>(*text);
    }
    return result;
}
LCID locale_id(const std::string& text)
{
    const auto id = LocaleNameToLCID(wide(text).c_str(), 0);
    require(id && id != LOCALE_CUSTOM_UNSPECIFIED && id != LOCALE_CUSTOM_DEFAULT,
        "Machine locale must have a supported Windows LCID");
    return id;
}
UINT locale_page(const std::string& text, LCTYPE type)
{
    DWORD page = 0;
    require(GetLocaleInfoEx(wide(text).c_str(), type | LOCALE_RETURN_NUMBER | LOCALE_NOUSEROVERRIDE,
        reinterpret_cast<wchar_t*>(&page), sizeof(page) / sizeof(wchar_t)) != 0, "Cannot resolve machine code page");
    return page;
}
DYNAMIC_TIME_ZONE_INFORMATION zone_definition(const MachineProfile& profile)
{
    DYNAMIC_TIME_ZONE_INFORMATION zone{};
    if (profile.time_zone == "host") {
        require(GetDynamicTimeZoneInformation(&zone) != TIME_ZONE_ID_INVALID, "Cannot query host time zone");
        return zone;
    }
    for (DWORD index = 0;; ++index) {
        const auto error = EnumDynamicTimeZoneInformation(index, &zone);
        require(error == ERROR_SUCCESS, "Unknown machine time zone");
        if (wide(profile.time_zone) == zone.TimeZoneKeyName) return zone;
    }
}
void check_page(UINT page)
{
    static const UINT supported[] = {
#define WANI_NLS_CODE_PAGE(id) id,
#include "common/nls_code_pages.inc"
#undef WANI_NLS_CODE_PAGE
        65001};
    require(std::find(std::begin(supported), std::end(supported), page) != std::end(supported) && IsValidCodePage(page),
        "Machine code page has no packaged NLS data");
}
std::uint32_t parse_ipv4(const std::string& text)
{
    unsigned char octets[4]{};
    std::size_t pos = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const auto dot = text.find('.', pos);
        const auto part = dot == std::string::npos ? text.substr(pos) : text.substr(pos, dot - pos);
        octets[i] = static_cast<unsigned char>(std::stoul(part));
        if (dot != std::string::npos) pos = dot + 1;
    }
    std::uint32_t value = 0;
    std::memcpy(&value, octets, sizeof(value));
    return value;
}
void parse_mac(const std::string& text, std::uint8_t (&out)[6])
{
    const auto hex = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        return static_cast<std::uint8_t>(c - 'A' + 10);
    };
    for (unsigned i = 0; i < 6; ++i)
        out[i] = static_cast<std::uint8_t>((hex(text[i * 3]) << 4) | hex(text[i * 3 + 1]));
}
}

ResourceIdentity::ResourceIdentity(const MachineProfile& profile) : scoped_(profile.storage_identity == "scoped")
{
    validate_machine(profile);
    if (!scoped_ || profile.identity_namespace == "session") {
        require(BCryptGenRandom(nullptr, key_.data(), static_cast<ULONG>(key_.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0,
            "Cannot create resource identity namespace");
    } else {
        const auto digit = [](char value) { return value <= '9' ? value - '0' : value - 'a' + 10; };
        for (std::size_t index = 0; index < key_.size(); ++index)
            key_[index] = static_cast<unsigned char>((digit(profile.identity_namespace[index * 2]) << 4) |
                digit(profile.identity_namespace[index * 2 + 1]));
    }
}

std::array<unsigned char, 32> ResourceIdentity::derive(std::uint32_t domain, const void* data, std::uint32_t bytes) const
{
    std::array<unsigned char, 32> output{};
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    auto status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status >= 0) status = BCryptCreateHash(algorithm, &hash, nullptr, 0,
        const_cast<unsigned char*>(key_.data()), static_cast<ULONG>(key_.size()), 0);
    if (status >= 0) status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(&domain), sizeof(domain), 0);
    if (status >= 0) status = BCryptHashData(hash, static_cast<PUCHAR>(const_cast<void*>(data)), bytes, 0);
    if (status >= 0) status = BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0);
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) throw std::runtime_error("Cannot derive resource identity");
    return output;
}

std::uint64_t ResourceIdentity::volume(unsigned drive) const
{
    const auto digest = derive(1, &drive, sizeof(drive));
    std::uint64_t value;
    std::memcpy(&value, digest.data(), sizeof(value));
    return value;
}

void ResourceIdentity::volume_guid(unsigned drive, std::uint16_t (&output)[49]) const
{
    auto digest = derive(2, &drive, sizeof(drive));
    digest[6] = (digest[6] & 15) | 0x80;
    digest[8] = (digest[8] & 63) | 0x80;
    const char* pattern = "\\??\\Volume{00000000-0000-0000-0000-000000000000}";
    static const char hex[] = "0123456789abcdef";
    unsigned digit = 0;
    for (unsigned position = 0; pattern[position]; ++position) {
        output[position] = pattern[position] == '0' ? hex[(digit & 1) ? digest[digit / 2] & 15 : digest[digit / 2] >> 4] : pattern[position];
        if (pattern[position] == '0') ++digit;
    }
    output[48] = 0;
}

void ResourceIdentity::file(unsigned drive, wani_file_identity& identity, std::uint64_t& index) const
{
    const auto digest = derive(0x100u + drive, &identity, sizeof(identity));
    identity.volume = volume(drive);
    std::memcpy(identity.file, digest.data(), sizeof(identity.file));
    std::memcpy(&index, digest.data(), sizeof(index));
}

Machine resolve_machine(const MachineProfile& profile)
{
    validate_machine(profile);
    Machine machine;
    machine.profile = profile;
    auto& effective = machine.profile;
    auto& guest = machine.guest;
    guest.version = WANI_MACHINE_VERSION;
    guest.system_lcid = locale_id(profile.system_locale);
    guest.user_lcid = locale_id(profile.user_locale);
    guest.ui_language = LANGIDFROMLCID(locale_id(profile.ui_locale));
    require(profile.ui_locale.size() < 39, "Machine UI locale exceeds the MUI record limit");
    const auto canonical = [](LCID id) {
        wchar_t name[LOCALE_NAME_MAX_LENGTH];
        require(LCIDToLocaleName(id, name, LOCALE_NAME_MAX_LENGTH, 0) != 0, "Cannot resolve canonical locale name");
        return narrow(name);
    };
    effective.system_locale = canonical(guest.system_lcid);
    effective.user_locale = canonical(guest.user_lcid);
    effective.ui_locale = canonical(guest.ui_language);
    SYSTEM_INFO info{};
    GetNativeSystemInfo(&info);
    guest.processor_architecture = info.wProcessorArchitecture;
    guest.processor_level = info.wProcessorLevel;
    guest.processor_revision = info.wProcessorRevision;
    std::uint64_t features = 0;
    for (DWORD feature = 0; feature < 64; ++feature)
        if (IsProcessorFeaturePresent(feature)) features |= UINT64_C(1) << feature;
    guest.processor_features_low = static_cast<std::uint32_t>(features);
    guest.processor_features_high = static_cast<std::uint32_t>(features >> 32);
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory) && memory.ullTotalPhys >= 4096) {
        const auto pages = memory.ullTotalPhys / 4096;
        guest.physical_pages = pages > UINT32_MAX ? UINT32_MAX : static_cast<std::uint32_t>(pages);
    }
    FIRMWARE_TYPE fw = FirmwareTypeUefi;
    if (!GetFirmwareType(&fw) || fw == FirmwareTypeUnknown) fw = FirmwareTypeUefi;
    guest.firmware_type = static_cast<std::uint32_t>(fw);
    guest.platform_role = 1; /* PlatformRoleDesktop */
    if (const auto mod = LoadLibraryW(L"powrprof.dll")) {
        using RoleFn = ULONG(WINAPI*)(ULONG);
        if (const auto fn = reinterpret_cast<RoleFn>(GetProcAddress(mod, "PowerDeterminePlatformRoleEx")))
            guest.platform_role = fn(2u);
        FreeLibrary(mod);
    }
    guest.audio_devs = 1;
    if (const auto mod = LoadLibraryW(L"winmm.dll")) {
        using AudioFn = UINT(WINAPI*)();
        if (const auto fn = reinterpret_cast<AudioFn>(GetProcAddress(mod, "waveOutGetNumDevs")))
            guest.audio_devs = fn();
        FreeLibrary(mod);
    }
    if (!effective.processors)
        effective.processors = std::clamp<std::uint32_t>(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS), 1u, 64u);
    if (!effective.numa_nodes)
        effective.numa_nodes = std::min(host_numa_nodes(), effective.processors);
    require(effective.numa_nodes <= effective.processors, "Machine NUMA nodes exceed logical processors");
    if (!effective.os_build) effective.os_build = host_os_build();
    if (!effective.ansi_code_page) effective.ansi_code_page = locale_page(profile.system_locale, LOCALE_IDEFAULTANSICODEPAGE);
    if (!effective.oem_code_page) effective.oem_code_page = locale_page(profile.system_locale, LOCALE_IDEFAULTCODEPAGE);
    check_page(effective.ansi_code_page);
    check_page(effective.oem_code_page);
    zone_definition(profile);
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) guest.name = effective.name;
#define WANI_MACHINE_STRING(name, key, value, capacity) \
    std::copy(effective.name.begin(), effective.name.end(), guest.name);
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
    std::fill(std::begin(guest.identity_namespace), std::end(guest.identity_namespace), std::uint16_t{0});
    machine.identities = std::make_shared<ResourceIdentity>(profile);
    guest.network_ip_v4 = parse_ipv4(effective.network_ip);
    guest.network_dns_v4 = parse_ipv4(effective.network_dns);
    const std::uint32_t mac_tag = 1;
    const auto mac_digest = machine.identities->derive(0x2200u, &mac_tag, sizeof(mac_tag));
    if (effective.network_mac == "auto") {
        std::memcpy(guest.network_mac_bytes, mac_digest.data(), 6);
        guest.network_mac_bytes[0] = static_cast<std::uint8_t>((guest.network_mac_bytes[0] & 0xfeu) | 0x02u);
    } else {
        parse_mac(effective.network_mac, guest.network_mac_bytes);
    }
    const std::uint32_t fw_tag = 1;
    const auto fw_digest = machine.identities->derive(0x2100u, &fw_tag, sizeof(fw_tag));
    std::memcpy(guest.firmware_seed, fw_digest.data(), sizeof(guest.firmware_seed));
    if (machine.identities->scoped()) {
        for (unsigned drive = 0; drive < 26; ++drive) machine.identities->volume_guid(drive, guest.volume_guids[drive]);
    }
    return machine;
}

MachineProfile probe_machine()
{
    MachineProfile profile;
    SYSTEM_INFO info{};
    GetNativeSystemInfo(&info);
    profile.processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    profile.numa_nodes = host_numa_nodes();
    profile.os_build = host_os_build();
    profile.page_bytes = info.dwPageSize;
    profile.allocation_granularity = info.dwAllocationGranularity;
    wchar_t name[LOCALE_NAME_MAX_LENGTH];
    require(GetSystemDefaultLocaleName(name, LOCALE_NAME_MAX_LENGTH) != 0, "Cannot query system locale");
    profile.system_locale = narrow(name);
    require(GetUserDefaultLocaleName(name, LOCALE_NAME_MAX_LENGTH) != 0, "Cannot query user locale");
    profile.user_locale = narrow(name);
    require(LCIDToLocaleName(GetUserDefaultUILanguage(), name, LOCALE_NAME_MAX_LENGTH, 0) != 0, "Cannot query UI language");
    profile.ui_locale = narrow(name);
    profile.ansi_code_page = GetACP();
    profile.oem_code_page = GetOEMCP();
    const auto zone = zone_definition(profile);
    profile.time_zone = narrow(zone.TimeZoneKeyName);
    profile.storage_identity = "scoped";
    return profile;
}

std::uint32_t machine_time_zone(const Machine& machine, bool dynamic, wani_time_zone& result)
{
    if (machine.profile.time_zone == "host") {
        result = {};
        if (dynamic) {
            DYNAMIC_TIME_ZONE_INFORMATION info{};
            result.active_rule = GetDynamicTimeZoneInformation(&info);
            std::memcpy(&result, &info, offsetof(wani_time_zone, reserved));
        } else {
            TIME_ZONE_INFORMATION info{};
            result.active_rule = GetTimeZoneInformation(&info);
            std::memcpy(&result, &info, sizeof(info));
        }
        return result.active_rule == TIME_ZONE_ID_INVALID ? 0xc0000001u : 0;
    }
    auto definition = zone_definition(machine.profile);
    SYSTEMTIME utc{}, local{};
    GetSystemTime(&utc);
    TIME_ZONE_INFORMATION rules{};
    if (!GetTimeZoneInformationForYear(utc.wYear, &definition, &rules) ||
        !SystemTimeToTzSpecificLocalTimeEx(&definition, &utc, &local)) return 0xc0000001u;
    if (local.wYear != utc.wYear && !GetTimeZoneInformationForYear(local.wYear, &definition, &rules)) return 0xc0000001u;
    result = {};
    std::memcpy(&result, &rules, sizeof(rules));
    if (dynamic) {
        std::memcpy(result.key_name, definition.TimeZoneKeyName, sizeof(result.key_name));
        result.dynamic_daylight_disabled = definition.DynamicDaylightTimeDisabled;
    }
    if (rules.StandardDate.wMonth && rules.DaylightDate.wMonth) {
        FILETIME utc_file{}, local_file{};
        if (!SystemTimeToFileTime(&utc, &utc_file) || !SystemTimeToFileTime(&local, &local_file)) return 0xc0000001u;
        ULARGE_INTEGER utc_ticks{}, local_ticks{};
        std::memcpy(&utc_ticks, &utc_file, sizeof(utc_ticks));
        std::memcpy(&local_ticks, &local_file, sizeof(local_ticks));
        const auto bias = (static_cast<LONGLONG>(utc_ticks.QuadPart) - static_cast<LONGLONG>(local_ticks.QuadPart)) / 600000000;
        result.active_rule = bias == rules.Bias + rules.DaylightBias ? TIME_ZONE_ID_DAYLIGHT : TIME_ZONE_ID_STANDARD;
    }
    return 0;
}
}
