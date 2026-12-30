#include "broker/files.hpp"
#include "common/file_modes.h"
#include "common/network.h"
#include "common/native_bridge.h"
#include "host/machine.hpp"
#include "host/text.hpp"
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <algorithm>
#include <iterator>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void nls()
{
    wani::MachineProfile profile;
    profile.system_locale = "zh-CN";
    profile.user_locale = "de-DE";
    profile.time_zone = "UTC";
    const auto machine = wani::host::resolve_machine(profile);
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    require(machine.guest.processors == system.dwNumberOfProcessors &&
        machine.guest.processor_mask == system.dwActiveProcessorMask,
        "Guest processors differ from the host");
    require(machine.guest.system_lcid == 0x0804 && machine.guest.user_lcid == 0x0407 &&
        machine.guest.ansi_code_page == 936 && machine.guest.oem_code_page == 936, "NLS defaults differ");
    require(machine.guest.identity_namespace[0] == 0, "Identity namespace reached the guest");
    const char chinese[] = {static_cast<char>(0xd6), static_cast<char>(0xd0)};
    wani_text_request request{};
    request.operation = WANI_TEXT_DECODE;
    request.id = CP_ACP;
    request.source_bytes = sizeof(chinese);
    unsigned char input[sizeof(request) + sizeof(chinese)];
    std::memcpy(input, &request, sizeof(request));
    std::memcpy(input + sizeof(request), chinese, sizeof(chinese));
    wchar_t output[128]{};
    auto result = wani::host::text_service(input, sizeof(input), output, sizeof(output), &machine.guest);
    require(!result.error && result.value == 1 && output[0] == 0x4e2d, "ACP conversion used host defaults");
    std::uint32_t written = 0;
    require(!wani::host::profile_text(WANI_ANSI_TO_UTF16, 936, chinese, sizeof(chinese), output, sizeof(output), written) &&
        written == 2 && output[0] == 0x4e2d, "PAL conversion ignored the selected code page");
    char short_text[4]{};
    require(!wani::host::profile_text(WANI_UTF16_TO_ANSI, 936, output, written, short_text, 1, written) && !written,
        "Partial conversion split a multibyte character");
    request = {};
    request.operation = WANI_TEXT_DEFAULT_LOCALE;
    result = wani::host::text_service(&request, sizeof(request), output, sizeof(output), &machine.guest);
    require(!result.error && !wcscmp(output, L"de-DE"), "Guest user locale differs");
    request.id = 1;
    result = wani::host::text_service(&request, sizeof(request), output, sizeof(output), &machine.guest);
    require(!result.error && !wcscmp(output, L"zh-CN"), "Guest system locale differs");
    wani_time_zone zone{};
    require(!wani::host::machine_time_zone(machine, true, zone) && zone.bias_minutes == 0 &&
        !wcscmp(reinterpret_cast<const wchar_t*>(zone.key_name), L"UTC"), "Guest time zone differs");
    profile.ansi_code_page = profile.oem_code_page = 65001;
    require(wani::host::resolve_machine(profile).guest.ansi_code_page == 65001, "UTF-8 profile was rejected");
    profile.time_zone = "China Standard Time";
    const auto china = wani::host::resolve_machine(profile);
    require(!wani::host::machine_time_zone(china, true, zone) && zone.bias_minutes == -480,
        "Selected time zone uses the host bias");
    profile.time_zone = "Invalid Time Zone";
    bool rejected = false;
    try { wani::host::resolve_machine(profile); }
    catch (const std::invalid_argument&) { rejected = true; }
    require(rejected, "Unknown time zone was accepted");
}

void host_queries()
{
    const auto machine = wani::host::resolve_machine(wani::MachineProfile{});
    MIB_IF_TABLE2* native = nullptr;
    require(!GetIfTable2(&native), "Cannot query host interfaces");
    std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> release(native, FreeMibTable);
    std::uint32_t required = 0;
    require(wani::host::query_machine(machine, WANI_SYSINFO_NETWORK_INTERFACES, 0, nullptr, 0, required) ==
        static_cast<std::uint32_t>(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)), "Network size query differs");
    std::vector<unsigned char> data(required);
    require(!wani::host::query_machine(machine, WANI_SYSINFO_NETWORK_INTERFACES, 0, data.data(),
        static_cast<std::uint32_t>(data.size()), required), "Cannot query guest interfaces");
    std::vector<unsigned char> chunks(data.size());
    for (std::uint32_t offset = 0; offset < chunks.size();) {
        const auto capacity = static_cast<std::uint32_t>(std::min<std::size_t>(8192, chunks.size() - offset));
        std::uint32_t copied = 0;
        require(!wani::host::query_machine(machine, WANI_SYSINFO_NETWORK_INTERFACES, offset + 1,
            chunks.data() + offset, capacity, copied) && copied == capacity, "Network chunk query differs");
        offset += copied;
    }
    require(chunks == data, "Network chunks changed the snapshot");
    const auto* table = reinterpret_cast<const wani_network_interfaces*>(data.data());
    require(table->count == native->NumEntries &&
        required == offsetof(wani_network_interfaces, rows) + table->count * sizeof(*table->rows), "Interface count differs");
    for (ULONG index = 0; index < table->count; ++index) {
        const auto& actual = table->rows[index];
        const auto& expected = native->Table[index];
        require(actual.mtu == expected.Mtu && actual.type == expected.Type &&
            actual.transmit_speed == expected.TransmitLinkSpeed && actual.receive_speed == expected.ReceiveLinkSpeed &&
            actual.oper_status == static_cast<std::uint32_t>(expected.OperStatus) &&
            actual.admin_status == static_cast<std::uint32_t>(expected.AdminStatus) &&
            actual.media_connect_state == static_cast<std::uint32_t>(expected.MediaConnectState) &&
            !std::memcmp(actual.description, expected.Description, sizeof(actual.description)), "Interface properties differ");
        require(actual.index == index + 1 && !std::memcmp(actual.address, actual.permanent_address, actual.address_length),
            "Guest interface identity differs");
    }
    const auto security = LoadLibraryW(L"wscapi.dll");
    if (!security) {
        const auto error = static_cast<std::uint32_t>(HRESULT_FROM_WIN32(GetLastError()));
        DWORD health = 99;
        require(wani::host::query_machine(machine, WANI_SYSINFO_SECURITY_HEALTH, 1, &health, sizeof(health), required) == error,
            "Missing security provider error was discarded");
        return;
    }
    using HealthFn = HRESULT(WINAPI*)(DWORD, DWORD*);
    const auto health = reinterpret_cast<HealthFn>(GetProcAddress(security, "WscGetSecurityProviderHealth"));
    require(health != nullptr, "Cannot resolve security health query");
    DWORD expected = 99, actual = 99;
    const auto status = health(1, &expected);
    const auto received = wani::host::query_machine(machine, WANI_SYSINFO_SECURITY_HEALTH, 1, &actual, sizeof(actual), required);
    FreeLibrary(security);
    require(received == static_cast<std::uint32_t>(status) && (FAILED(status) || actual == expected),
        "Security health differs from the host");
}

void resources(const std::filesystem::path& root)
{
    wani::MachineProfile profile;
    profile.storage_identity = "scoped";
    profile.identity_namespace = "00112233445566778899aabbccddeeff";
    const auto machine = wani::host::resolve_machine(profile);
    const auto same = wani::host::resolve_machine(profile);
    std::uint16_t direct_guid[49];
    std::fill(std::begin(direct_guid), std::end(direct_guid), std::uint16_t{0xffff});
    machine.identities->volume_guid(2, direct_guid);
    require(!direct_guid[48], "Volume GUID lacks a terminator");
    require(!std::memcmp(machine.guest.volume_guids, same.guest.volume_guids, sizeof(machine.guest.volume_guids)),
        "Persistent namespace changed volume GUIDs");
    require(std::memcmp(machine.guest.volume_guids[2], machine.guest.volume_guids[3], sizeof(machine.guest.volume_guids[2])) != 0,
        "Different guest volumes have the same GUID");
    profile.identity_namespace = "session";
    const auto session = wani::host::resolve_machine(profile);
    require(std::memcmp(machine.guest.volume_guids, session.guest.volume_guids, sizeof(machine.guest.volume_guids)) != 0,
        "Session namespaces have the same GUIDs");
    std::ofstream(root / "data") << "content";
    std::filesystem::create_hard_link(root / "data", root / "alias");
    const std::vector<wani::Mount> mounts{{"C:/", root, true}};
    wani::Files files(mounts, 32, 4096, {false, false, false}, nullptr, machine.identities);
    const auto opened = files.open(0, "C:/data", WANI_OPEN_METADATA);
    require(!opened.status, "Cannot open test resource");
    wani_file_identity identity{}, after{};
    wani_file_stat alias{};
    require(!files.query_file(opened.value, WANI_FILE_IDENTITY, &identity).status, "Cannot query resource identity");
    require(!files.path_information(0, "C:/alias", WANI_FILE_STAT, &alias).status, "Cannot query hard link metadata");
    require(!std::memcmp(&identity, &alias.identity, sizeof(identity)), "Hard link identity differs");
    std::uint64_t index;
    require(!files.query_file(opened.value, WANI_FILE_INDEX, &index).status &&
        !std::memcmp(&index, identity.file, sizeof(index)), "Index and file identity differ");
    wani_file_summary summary{};
    wani_file_stat stat{};
    require(!files.query_file(opened.value, WANI_FILE_SUMMARY_WITH_VOLUME, &summary).status &&
        !files.query_file(opened.value, WANI_FILE_STAT, &stat).status && summary.index == index &&
        !std::memcmp(&identity, &stat.identity, sizeof(identity)), "Combined metadata identity differs");
    std::uint32_t serial;
    require(!files.query_volume(opened.value, WANI_VOLUME_SERIAL, &serial).status && serial == summary.serial &&
        serial == static_cast<std::uint32_t>(identity.volume), "Volume serial differs across APIs");
    wani_volume_attributes attributes{};
    require(!files.query_volume(opened.value, WANI_VOLUME_ATTRIBUTES, &attributes).status && attributes.serial == serial,
        "Volume attributes identity differs");
    const HANDLE backing_file = CreateFileW((root / "data").c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    require(backing_file != INVALID_HANDLE_VALUE, "Cannot open backing file for filesystem query");
    WCHAR filesystem_name[256]{};
    DWORD filesystem_flags = 0, maximum_component = 0;
    const BOOL filesystem_ok = GetVolumeInformationByHandleW(backing_file, nullptr, 0, nullptr,
        &maximum_component, &filesystem_flags, filesystem_name, static_cast<DWORD>(std::size(filesystem_name)));
    CloseHandle(backing_file);
    const auto name_bytes = wcslen(filesystem_name) * sizeof(WCHAR);
    require(filesystem_ok && !attributes.filesystem_status && attributes.filesystem.attributes == filesystem_flags &&
        attributes.filesystem.max_component_units == maximum_component && attributes.filesystem.name_bytes == name_bytes &&
        !std::memcmp(attributes.filesystem.name, filesystem_name, name_bytes), "Filesystem facts differ from the host");
    wani::Files child(mounts, 32, 4096, {false, false, false}, nullptr, machine.identities);
    require(!child.inherit_from(files, {opened.value}).status &&
        !child.query_file(opened.value, WANI_FILE_IDENTITY, &after).status && !std::memcmp(&identity, &after, sizeof(identity)),
        "Inherited resource identity changed");
    const auto directory = files.open(0, "C:/", WANI_OPEN_DIRECTORY);
    require(!directory.status, "Cannot open resource directory");
    alignas(8) unsigned char entries[4096];
    const auto listed = files.query_directory(directory.value, WANI_DIRECTORY_RESTART, nullptr, 0, entries, sizeof(entries));
    require(!listed.status && listed.value, "Cannot enumerate resource directory");
    bool found = false;
    for (std::uint32_t offset = 0; offset < listed.value;) {
        wani_directory_entry entry;
        std::memcpy(&entry, entries + offset, sizeof(entry));
        const auto* name = reinterpret_cast<const wchar_t*>(entries + offset + sizeof(entry));
        if (entry.name_bytes == 8 && !wcsncmp(name, L"data", 4)) {
            require(entry.index == index && !std::memcmp(entry.id, identity.file, sizeof(entry.id)), "Directory identity differs");
            found = true;
        }
        offset += wani_directory_entry_bytes(entry.name_bytes);
    }
    require(found, "Resource directory omitted the file");
    wani::Files another(mounts, 32, 4096, {false, false, false}, nullptr, same.identities);
    require(!another.path_information(0, "C:/data", WANI_FILE_STAT, &alias).status &&
        !std::memcmp(&identity, &alias.identity, sizeof(identity)), "Persistent file identity changed");
    wani::Files isolated(mounts, 32, 4096, {false, false, false}, nullptr, session.identities);
    require(!isolated.path_information(0, "C:/data", WANI_FILE_STAT, &alias).status &&
        std::memcmp(&identity, &alias.identity, sizeof(identity)) != 0, "Separate namespaces share file identity");
    const std::vector<wani::Mount> nested_mounts{{"C:/", root, true}, {"C:/nested", root, true}};
    wani::Files nested(nested_mounts, 32, 4096, {false, false, false}, nullptr, machine.identities);
    require(!nested.path_information(0, "C:/nested/data", WANI_FILE_STAT, &alias).status &&
        !std::memcmp(&identity, &alias.identity, sizeof(identity)), "Nested mount changed same-volume file identity");
    wani::Files backing(mounts, 32, 4096, {false, false, false});
    wani_volume_sectors actual{}, mapped{};
    const auto raw = backing.open(0, "C:/data", WANI_OPEN_METADATA);
    require(!raw.status && !backing.query_volume(raw.value, WANI_VOLUME_SECTORS, &actual).status &&
        !files.query_volume(opened.value, WANI_VOLUME_SECTORS, &mapped).status &&
        !std::memcmp(&actual, &mapped, sizeof(actual)), "Identity mapping changed hardware I/O constraints");
    const auto rename = files.open(0, "C:/rename-source", WANI_CREATE_READ_WRITE | WANI_CREATE_DELETE_ACCESS);
    wani_file_identity rename_identity{};
    require(!rename.status && !files.query_file(rename.value, WANI_FILE_IDENTITY, &rename_identity).status &&
        !files.rename(rename.value, "C:/renamed").status, "Cannot rename mapped resource");
    require(!files.query_file(rename.value, WANI_FILE_IDENTITY, &after).status && !std::memcmp(&rename_identity, &after, sizeof(after)),
        "Rename changed open-handle identity");
    require(!files.path_information(0, "C:/renamed", WANI_FILE_STAT, &alias).status &&
        !std::memcmp(&rename_identity, &alias.identity, sizeof(rename_identity)), "Rename changed path identity");
}
}

int main()
{
    const auto root = std::filesystem::temp_directory_path() /
        (L"wani-machine-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    try {
        nls();
        host_queries();
        require(std::filesystem::create_directory(root), "Cannot create resource test directory");
        resources(root);
        std::filesystem::remove_all(root);
        std::cout << "Machine resource tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
