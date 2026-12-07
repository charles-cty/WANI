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
}
int main()
{
    const auto root = std::filesystem::temp_directory_path() / ("wani-mounts-" + std::to_string(GetCurrentProcessId()));
    try {
        routing_properties();
        file_view(root);
        std::filesystem::remove_all(root);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
