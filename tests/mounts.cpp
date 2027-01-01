// SPDX-License-Identifier: Apache-2.0
#include "broker/files.hpp"
#include "common/protocol.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
void routing_properties()
{
    std::mt19937 random(9137);
    for (unsigned trial = 0; trial < 2000; ++trial) {
        std::vector<wani::Mount> mounts;
        std::vector<std::vector<unsigned>> components;
        for (unsigned index = 0; index < 12; ++index) {
            std::string path = "C:/";
            std::vector<unsigned> parts;
            const auto depth = random() % 4;
            for (unsigned level = 0; level < depth; ++level) {
                const auto part = random() % 4;
                if (level) path += '/';
                path += static_cast<char>('a' + part);
                parts.push_back(part);
            }
            mounts.push_back({path, {}, false});
            components.push_back(std::move(parts));
        }
        std::vector<unsigned> target;
        std::string path = "c:/";
        for (unsigned level = 0; level < 4; ++level) {
            const auto part = random() % 4;
            if (level) path += '/';
            path += static_cast<char>('A' + part);
            target.push_back(part);
        }
        auto expected = mounts.size();
        for (std::size_t index = 0; index < mounts.size(); ++index) {
            const auto& parts = components[index];
            if (std::equal(parts.begin(), parts.end(), target.begin()) &&
                (expected == mounts.size() || parts.size() >= components[expected].size())) expected = index;
        }
        require(wani::select_mount(mounts, path) == expected, "Mount selection disagrees with component reference");
    }
    require(wani::guest_path("c:\\app/./config/../file") == "C:/app/file", "Path normalization failed");
    require(!wani::path_contains("C:/app", "C:/apple/file"), "A partial component matched a mount");
    require(wani::path_contains(u8"C:/\u03a9", u8"c:/\u03c9/file"), "Unicode mount comparison changed case rules");
    require(wani::path_relative("C:/app", "C:/APP/file") == "file", "Relative mount suffix is incorrect");
    const auto volume = wani::guest_path("\\Device\\HarddiskVolume3");
    require(volume == "/Device/HarddiskVolume3/", "NT volume root normalization failed");
    require(wani::path_contains(volume, volume + "file"), "NT volume root lost its children");
    require(!wani::path_contains(volume, "/Device/HarddiskVolume30/file"), "NT volume matched a different number");
}
void file_view(const std::filesystem::path& root)
{
    namespace fs = std::filesystem;
    fs::create_directories(root / "base" / "app");
    fs::create_directories(root / "base" / "apple");
    fs::create_directories(root / "base" / "other");
    fs::create_directories(root / "patch");
    fs::create_directories(root / "replacement");
    std::ofstream(root / "base" / "app" / "hidden") << 'L';
    std::ofstream(root / "base" / "apple" / "visible") << 'P';
    std::ofstream(root / "patch" / "value") << 'A';
    std::ofstream(root / "replacement" / "value") << 'B';
    wani::Files files({{"C:/", root / "base", false}, {"C:/app", root / "patch", false},
        {"C:/APP", root / "replacement", true}, {"C:/other", root / "patch", true}}, 16, 1024);
    require(files.open(0, "C:/app/hidden", WANI_OPEN_READ).status != 0, "A hidden lower file leaked through");
    const auto parent = files.open(0, "C:/", WANI_OPEN_DIRECTORY);
    require(!parent.status, "Cannot open mounted drive root");
    const auto child = files.open(parent.value, "app/value", WANI_OPEN_READ);
    require(!child.status, "Handle-relative lookup missed a submount");
    char value = 0;
    require(!files.io_read(child.value, WANI_IO_AT, 0, &value, 1).status && value == 'B', "Same-point replacement failed");
    const auto duplicate = files.duplicate(child.value);
    require(!duplicate.status && !files.close(child.value).status, "Cannot duplicate or close a mounted object");
    require(!files.io_read(duplicate.value, WANI_IO_SEQUENTIAL, 0, &value, 1).status && value == 'B', "Duplicate lost its object");
    require(files.io_read(duplicate.value, WANI_IO_SEQUENTIAL, 0, &value, 1).status == WANI_STATUS_END_OF_FILE,
        "Sequential position did not advance");
    require(!files.open(0, "C:/apple/visible", WANI_OPEN_READ).status, "Mount matched a partial component");
    require(files.open(0, "C:/denied", WANI_CREATE_NEW).status == WANI_STATUS_ACCESS_DENIED, "Read-only mount allowed creation");
    const auto output = files.open(0, "C:/app/new", WANI_CREATE_READ_WRITE | WANI_CREATE_DELETE_ACCESS);
    require(!output.status, "Writable mount rejected creation");
    require(files.rename(output.value, "C:/other/new").status == 0xc00000d4, "Cross-mount rename was accepted");
    require(!files.rename(output.value, "C:/app/renamed").status, "Same-mount rename failed");
    require(files.io_write(output.value, WANI_IO_APPEND, 0, "XY", 2).value == 2, "Append failed");
    require(files.io_write(output.value, WANI_IO_AT, 0, "Z", 1).value == 1, "Positioned write failed");
    char data[2]{};
    require(files.io_read(output.value, WANI_IO_AT, 0, data, 2).value == 2 && data[0] == 'Z' && data[1] == 'Y',
        "Positioned write used the sequential position");
    wchar_t name[64]{};
    const auto named = files.normalized_name(output.value, name, sizeof(name));
    require(!named.status && std::wstring_view(name, named.value / 2) == L"\\APP\\renamed", "Mounted name lost its namespace prefix");
    wani_file_stat opened{}, listed{};
    require(!files.path_information(0, "C:/app", WANI_FILE_STAT, &opened).status, "Mount metadata query failed");
    alignas(8) unsigned char batch[4096];
    const auto entries = files.query_directory(parent.value, WANI_DIRECTORY_RESTART, nullptr, 0, batch, sizeof(batch));
    require(!entries.status, "Mounted parent enumeration failed");
    bool found = false;
    for (std::uint32_t offset = 0; offset < entries.value;) {
        wani_directory_entry record;
        std::memcpy(&record, batch + offset, sizeof(record));
        const auto item = wani::host::directory_name(reinterpret_cast<const std::uint16_t*>(batch + offset + sizeof(record)), record.name_bytes / 2);
        if (wani::host::equal_path(item, "app")) {
            found = true;
            std::memcpy(listed.identity.file, record.id, sizeof(record.id));
        }
        offset += wani_directory_entry_bytes(record.name_bytes);
    }
    require(found && !std::memcmp(opened.identity.file, listed.identity.file, 16), "Enumeration exposed the hidden mount-point identity");
}

struct Listed {
    std::string name;
    wani_directory_entry facts;
};
std::vector<Listed> list(wani::Files& files, std::uint32_t directory, std::uint32_t options = WANI_DIRECTORY_RESTART,
    std::wstring_view mask = {})
{
    std::vector<Listed> result;
    alignas(8) unsigned char buffer[WANI_DIRECTORY_MIN_BATCH_BYTES];
    for (;;) {
        const auto batch = files.query_directory(directory, options, mask.data(), static_cast<std::uint32_t>(mask.size() * 2), buffer, sizeof(buffer));
        if (batch.status == 0x80000006 || batch.status == 0xc000000f) break;
        require(!batch.status && batch.value, "Cannot enumerate namespace directory");
        for (std::uint32_t offset = 0; offset < batch.value;) {
            wani_directory_entry facts;
            std::memcpy(&facts, buffer + offset, sizeof(facts));
            result.push_back({wani::host::directory_name(reinterpret_cast<const std::uint16_t*>(buffer + offset + sizeof(facts)), facts.name_bytes / 2), facts});
            offset += wani_directory_entry_bytes(facts.name_bytes);
        }
        options = options & (WANI_DIRECTORY_PEEK | WANI_DIRECTORY_PEEK_NEXT) ? WANI_DIRECTORY_PEEK_NEXT : 0;
        mask = {};
    }
    return result;
}

void virtual_mounts(const std::filesystem::path& root)
{
    namespace fs = std::filesystem;
    const auto base = root / "virtual-base", target = root / "virtual-target", replaced = root / "virtual-replaced";
    fs::create_directories(base / "existing");
    fs::create_directories(base / "oracle");
    fs::create_directories(target);
    fs::create_directories(replaced);
    std::ofstream(target / "value") << 'V';
    std::ofstream(replaced / "value") << 'R';
    std::ofstream(base / "collision") << "hidden file";
    std::ofstream(base / "plain.txt") << "plain";
    std::ofstream(base / "existing" / "sibling.txt") << "sibling";
    std::vector<wani::Mount> mounts{{"C:/", base, true}, {"C:/Windows", target, false},
        {"C:/missing/deep", target, false}, {"C:/collision/child", target, false},
        {"C:/existing/nested", target, false}, {"C:/WINDOWS", replaced, true},
        {u8"C:/\u03a9", target, false}};
    for (unsigned index = 0; index < 20; ++index) {
        mounts.push_back({"C:/mount" + std::to_string(index), target, false});
        fs::create_directory(base / "oracle" / ("mount" + std::to_string(index)));
    }
    wani::Files files(mounts, 64, 1024);
    require(!fs::exists(base / "Windows") && !fs::exists(base / "missing"), "Mount setup changed host directories");
    const auto parent = files.open(0, "C:/", WANI_OPEN_DIRECTORY);
    require(!parent.status, "Cannot open namespace root");
    const auto windows = files.open(parent.value, "windows", WANI_OPEN_DIRECTORY);
    require(!windows.status, "Cannot open missing mount point");
    const auto value = files.open(windows.value, "value", WANI_OPEN_READ);
    char byte;
    require(!value.status && files.read(value.value, 0, &byte, 1).value == 1 && byte == 'R', "Last mount did not replace missing point");
    const auto missing = files.open(parent.value, "missing", WANI_OPEN_DIRECTORY);
    require(!missing.status, "Missing intermediate directory is unavailable");
    const auto deep = files.open(missing.value, "deep", WANI_OPEN_DIRECTORY);
    require(!deep.status && !files.open(deep.value, "value", WANI_OPEN_READ).status, "Handle-relative traversal missed deep mount");
    const auto collision = files.open(0, "C:/collision", WANI_OPEN_DIRECTORY);
    require(!collision.status && files.open(0, "C:/collision", WANI_OPEN_READ).status == 0xc00000ba,
        "Namespace directory exposed the hidden file");
    require(!files.open(collision.value, "child/value", WANI_OPEN_READ).status, "File collision blocked deeper mount");
    wani_file_stat info{};
    require(!files.path_information(0, "C:/missing", WANI_FILE_STAT, &info).status && (info.info.attributes & 0x10),
        "Virtual directory has no metadata");
    wani_file_stat opened{};
    require(!files.query_file(missing.value, WANI_FILE_STAT, &opened).status &&
        !std::memcmp(&info.identity, &opened.identity, sizeof(info.identity)), "Path and handle identities differ");
    wchar_t normalized[64];
    const auto named = files.normalized_name(missing.value, normalized, sizeof(normalized));
    require(!named.status && std::wstring_view(normalized, named.value / 2) == L"\\missing", "Virtual directory name differs");
    const auto partial_name = files.normalized_name(missing.value, normalized, 2);
    require(partial_name.status == WANI_STATUS_BUFFER_OVERFLOW && partial_name.value == named.value && normalized[0] == L'\\',
        "Short virtual name query differs from native name query");
    const auto children = list(files, parent.value);
    unsigned mount_count = 0, windows_count = 0, collision_count = 0;
    for (const auto& child : children) {
        if (child.name.find("mount") == 0) ++mount_count;
        if (wani::host::equal_path(child.name, "windows")) {
            ++windows_count;
            wani_file_stat expected{};
            require(!files.query_file(windows.value, WANI_FILE_STAT, &expected).status &&
                !std::memcmp(child.facts.id, expected.identity.file, 16), "Mount enumeration reports a different identity");
        }
        if (child.name == "collision") {
            ++collision_count;
            require(child.facts.attributes & 0x10, "Enumeration leaked a hidden file");
        }
    }
    require(mount_count == 20 && windows_count == 1 && collision_count == 1, "Merged pagination lost or duplicated mount entries");
    const auto exact = list(files, parent.value, WANI_DIRECTORY_RESTART, L"wInDoWs");
    require(exact.size() == 1, "Exact mask missed mount name");
    const auto wildcard = list(files, parent.value, WANI_DIRECTORY_RESTART, L"mount?");
    require(wildcard.size() == 10, "Wildcard matching differs for mount names");
    const auto unicode = list(files, parent.value, WANI_DIRECTORY_RESTART, L"\x03c9");
    require(unicode.size() == 1, "Unicode case matching missed mount name");
    const auto oracle = files.open(0, "C:/oracle", WANI_OPEN_DIRECTORY);
    require(!oracle.status, "Cannot open native wildcard reference directory");
    for (const auto* mask : {L"mount*", L"mount?", L"mount>", L"mount\"", L"*.*", L"MOUNT<", L"*.txt"}) {
        std::vector<std::string> actual, expected;
        for (const auto& item : list(files, parent.value, WANI_DIRECTORY_RESTART, mask))
            if (item.name.find("mount") == 0) actual.push_back(item.name);
        for (const auto& item : list(files, oracle.value, WANI_DIRECTORY_RESTART, mask)) expected.push_back(item.name);
        expected.erase(std::remove_if(expected.begin(), expected.end(), [](const auto& name) {
            return name == "." || name == "..";
        }), expected.end());
        std::sort(actual.begin(), actual.end());
        std::sort(expected.begin(), expected.end());
        require(actual == expected, "Virtual wildcard results differ from native NT results");
    }
    const auto peek = list(files, parent.value, WANI_DIRECTORY_PEEK, L"Windows");
    require(peek.size() == 1 && list(files, parent.value, 0).empty(), "Peek changed the ordinary cursor");
    const auto only = list(files, missing.value);
    require(only.size() == 1 && only[0].name == "deep", "Virtual intermediate enumeration differs");
    const auto duplicate = files.duplicate(missing.value);
    require(!duplicate.status && list(files, duplicate.value, 0).empty(), "Duplicate did not share virtual cursor");
    require(list(files, duplicate.value).size() == 1, "Virtual directory restart failed");
    const auto independent = files.open(0, "C:/missing", WANI_OPEN_DIRECTORY);
    require(!independent.status && list(files, independent.value, 0).size() == 1,
        "Independent virtual open shared the previous cursor");
    alignas(8) unsigned char batch[WANI_DIRECTORY_MIN_BATCH_BYTES];
    const auto unmatched = files.query_directory(missing.value, WANI_DIRECTORY_RESTART, L"absent", 12, batch, sizeof(batch));
    require(unmatched.status == 0xc000000f && files.query_directory(missing.value, 0, nullptr, 0, batch, sizeof(batch)).status == 0x80000006,
        "Virtual no-match and end statuses differ from NT");
    const auto first = files.query_directory(parent.value, WANI_DIRECTORY_RESTART, L"mount*", 12, batch, sizeof(batch));
    require(!first.status && first.value, "Cannot start paged mount search");
    unsigned first_count = 0;
    for (std::uint32_t offset = 0; offset < first.value; ++first_count) {
        wani_directory_entry record;
        std::memcpy(&record, batch + offset, sizeof(record));
        offset += wani_directory_entry_bytes(record.name_bytes);
    }
    require(list(files, parent.value, WANI_DIRECTORY_PEEK, L"Windows").size() == 1,
        "Independent search missed the mount");
    require(list(files, parent.value, 0, L"plain.txt").size() + first_count == 20,
        "Peek or a later mask changed the ordinary search");
    const auto existing = files.open(0, "C:/existing", WANI_OPEN_DIRECTORY);
    const auto existing_children = list(files, existing.value);
    require(std::any_of(existing_children.begin(), existing_children.end(), [](const auto& child) { return child.name == "nested"; }) &&
        std::any_of(existing_children.begin(), existing_children.end(), [](const auto& child) { return child.name == "sibling.txt"; }),
        "Mount hid unrelated lower children");
    require(files.open(0, "C:/missing", WANI_CREATE_DIRECTORY).status == 0xc0000035 && !fs::exists(base / "missing"),
        "CreateDirectory materialized a virtual directory");
    require(files.open(0, "C:/Windows", WANI_OPEN_DELETE_DIRECTORY).status == WANI_STATUS_ACCESS_DENIED &&
        files.open(0, "C:/existing", WANI_OPEN_DELETE_DIRECTORY).status == WANI_STATUS_ACCESS_DENIED,
        "Namespace ancestor accepted removal");
    require(files.open(missing.value, "../plain.txt", WANI_OPEN_READ).status == WANI_STATUS_ACCESS_DENIED,
        "Relative lookup escaped virtual directory");
    const auto source = files.open(0, "C:/plain.txt", WANI_OPEN_DELETE_FILE);
    require(!source.status && files.rename(source.value, "C:/collision", true).status == WANI_STATUS_ACCESS_DENIED,
        "Rename replaced a namespace directory");
    require(files.open(0, "C:/missing/not-mounted", WANI_OPEN_READ).status != 0, "Virtual parent granted an unrelated child");
    require(!fs::exists(base / "Windows") && !fs::exists(base / "missing"), "Namespace operations created host placeholders");
}
}
int main()
{
    const auto root = std::filesystem::temp_directory_path() / ("wani-mounts-" + std::to_string(GetCurrentProcessId()));
    try {
        routing_properties();
        file_view(root);
        virtual_mounts(root);
        std::filesystem::remove_all(root);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
