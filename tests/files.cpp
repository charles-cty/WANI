// SPDX-License-Identifier: Apache-2.0
#include "common/file_modes.h"
#include "broker/files.hpp"
#include "common/protocol.hpp"
#include "host/windows/handle.hpp"
#include "host/windows/native.hpp"
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <winioctl.h>
#include <atomic>
#include <thread>

namespace fs = std::filesystem;
static void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

static void junction(const fs::path& link, const fs::path& target)
{
    require(fs::create_directory(link), "Junction directory already exists");
    wani::UniqueHandle directory(CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    require(static_cast<bool>(directory), "Cannot open junction directory");
    const std::wstring substitute = L"\\??\\" + target.wstring();
    struct MountPoint {
        ULONG tag;
        USHORT data_length, reserved;
        USHORT substitute_offset, substitute_length, print_offset, print_length;
        wchar_t paths[2048];
    } record{};
    require(substitute.size() + 2 < 2048, "Junction target too long");
    record.tag = IO_REPARSE_TAG_MOUNT_POINT;
    record.substitute_length = static_cast<USHORT>(substitute.size() * sizeof(wchar_t));
    record.print_offset = record.substitute_length + sizeof(wchar_t);
    record.data_length = static_cast<USHORT>(8 + record.print_offset + sizeof(wchar_t));
    memcpy(record.paths, substitute.data(), record.substitute_length);
    DWORD returned = 0;
    require(DeviceIoControl(directory.get(), FSCTL_SET_REPARSE_POINT, &record, 8 + record.data_length,
        nullptr, 0, &returned, nullptr) != 0, "Cannot create junction");
}

static void reparse_tests(const fs::path& root)
{
    fs::create_directory(root / "external");
    std::ofstream(root / "external" / "data") << "secret";
    junction(root / "input" / "junction", root / "external");
    junction(root / "output" / "junction", root / "external");
    {
        wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 128);
        require(files.open(0, std::string("I:/") + "junction/data", 1).status != 0, "Input junction followed");
        require(files.open(0, std::string("O:/") + "junction/new", 2).status != 0, "Output junction followed");
        require(files.open(0, std::string("O:/") + "junction/data", WANI_OPEN_METADATA).status != 0,
            "Output junction followed on a metadata open");
        require(files.open(0, std::string("I:/") + "junction", WANI_OPEN_DIRECTORY).status != 0, "Input junction directory opened");
        require(files.open(0, std::string("O:/") + "junction", WANI_OPEN_DIRECTORY).status != 0, "Output junction directory opened");
        const auto source = files.open(0, std::string("O:/") + "rename-source", WANI_CREATE_NEW | WANI_CREATE_DELETE_ACCESS);
        require(source.status == 0, "Could not create rename source");
        require(files.rename(source.value, "O:/junction/new").status != 0, "Rename traversed output junction");
        require(files.rename(source.value, "O:/../outside").status == WANI_STATUS_INVALID_PARAMETER,
            "Rename traversed output parent");
        require(files.set_delete_pending(source.value, true).status == 0 && files.close(source.value).status == 0,
            "Failed rename lost the source handle");
        require(!fs::exists(root / "external" / "new"), "External file created");
        bool denied_root = false;
        try { wani::Files invalid({{"I:/", (root / "input" / "junction").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 128); }
        catch (const std::runtime_error&) { denied_root = true; }
        require(denied_root, "Junction grant accepted");
    }
    // Alternate a valid directory and a junction at the same guest-visible name.
    // A successful open must always refer to the valid directory's file.
    const auto nested = root / "input" / "nested";
    const auto parked = root / "input" / "parked";
    const auto link = root / "input" / "junction";
    std::atomic<bool> stop{false};
    std::atomic<unsigned> swaps{0};
    std::thread attacker([&] {
        while (!stop.load()) {
            if (MoveFileExW(nested.c_str(), parked.c_str(), 0)) {
                if (MoveFileExW(link.c_str(), nested.c_str(), 0)) {
                    ++swaps;
                    SwitchToThread();
                    while (!MoveFileExW(nested.c_str(), link.c_str(), 0)) SwitchToThread();
                }
                while (!MoveFileExW(parked.c_str(), nested.c_str(), 0)) SwitchToThread();
            }
        }
    });
    bool escaped = false;
    {
        wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 128);
        for (unsigned iteration = 0; iteration < 2000; ++iteration) {
            const auto opened = files.open(0, std::string("I:/") + "nested/data", 1);
            if (opened.status == 0) {
                char byte = 0;
                const auto read = files.read(opened.value, 0, &byte, 1);
                if (read.status != 0 || read.value != 1 || byte != 'a') escaped = true;
                files.close(opened.value);
            }
        }
    }
    stop.store(true);
    attacker.join();
    require(swaps.load() > 0, "Concurrent path replacement was not exercised");
    require(!escaped, "Concurrent path replacement escaped directory grant");
    require(RemoveDirectoryW(link.c_str()) != 0, "Cannot remove input junction");
    require(RemoveDirectoryW((root / "output" / "junction").c_str()) != 0, "Cannot remove output junction");
}

static void share_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 8, 8);
    const auto path = root / "input" / "nested" / "data";
    const auto open_for_update = [&] {
        return wani::UniqueHandle(CreateFileW(path.c_str(), FILE_WRITE_DATA | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    };
    const auto default_reader = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    require(default_reader.status == 0, "Default read open failed");
    require(!open_for_update() && GetLastError() == ERROR_SHARING_VIOLATION,
        "Default read open shared write or delete");
    require(files.close(default_reader.value).status == 0, "Default reader close failed");
    const auto shared_reader = files.open(0, std::string("I:/") + "nested/data",
        WANI_OPEN_READ | WANI_OPEN_SHARING | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE);
    require(shared_reader.status == 0, "Explicit read open failed");
    require(files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ).status == 0xc0000043u,
        "Explicit read open did not deny read sharing");
    const auto updater = open_for_update();
    require(static_cast<bool>(updater), "Explicit read open blocked write or delete sharing");
    require(files.write(shared_reader.value, 0, "X", 1).status == WANI_STATUS_ACCESS_DENIED,
        "Share flags granted data write access");

    constexpr auto sharing = WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE | WANI_OPEN_SHARE_DELETE;
    const auto shared_output = files.open(0, "O:/shared-writers", WANI_CREATE_READ_WRITE | sharing);
    require(!shared_output.status, "Cannot create a write-shared file");
    const auto peer = files.open(0, "O:/shared-writers", WANI_CREATE_READ_WRITE | WANI_OPEN_EXISTING | sharing);
    require(!peer.status, "Explicit write sharing blocked another writer");
    require(!files.write(shared_output.value, 0, "ABCD", 4).status &&
        !files.write(peer.value, 2, "xy", 2).status, "Shared writers cannot update the same file");
    char bytes[4]{};
    require(!files.read(shared_output.value, 0, bytes, sizeof(bytes)).status &&
        !std::memcmp(bytes, "ABxy", sizeof(bytes)), "Shared writes are not visible to independent opens");
    require(!files.lock_range(shared_output.value, 1, 1, WANI_LOCK_EXCLUSIVE).status &&
        files.lock_range(peer.value, 1, 1, WANI_LOCK_EXCLUSIVE).status == 0xc0000055u,
        "Independent writer did not conflict with the existing range lock");
    require(!files.lock_range(peer.value, 2, 1, WANI_LOCK_EXCLUSIVE).status &&
        !files.lock_range(peer.value, 2, 1, WANI_UNLOCK).status &&
        !files.lock_range(shared_output.value, 1, 1, WANI_UNLOCK).status &&
        !files.lock_range(peer.value, 1, 1, WANI_LOCK_EXCLUSIVE).status &&
        !files.lock_range(peer.value, 1, 1, WANI_UNLOCK).status,
        "Range lock release or adjacent range ownership failed");
    require(!files.close(shared_output.value).status && !files.close(peer.value).status,
        "Cannot close shared writers");
    const auto output = files.open(0, std::string("O:/") + "shared-output", WANI_CREATE_NEW);
    require(!output.status, "Cannot create a read-shared output");
    const auto output_path = root / "output" / "shared-output";
    const auto open_output = [&](DWORD access) {
        return wani::UniqueHandle(CreateFileW(output_path.c_str(), access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
    };
    require(static_cast<bool>(open_output(GENERIC_READ)), "Host cannot read a read-shared output");
    require(!open_output(GENERIC_WRITE) && GetLastError() == ERROR_SHARING_VIOLATION,
        "Output sharing permitted an outside writer");
    require(!open_output(DELETE) && GetLastError() == ERROR_SHARING_VIOLATION,
        "Output sharing permitted outside deletion");
}

static void lock_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 2, 8);
    const auto file = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    require(file.status == 0, "Cannot open file for range locks");
    require(files.lock_range(file.value, INT64_MAX - 1, 2, WANI_LOCK_SHARED).status == WANI_STATUS_INVALID_PARAMETER &&
        files.lock_range(file.value, 1, 0, WANI_LOCK_SHARED).status == WANI_STATUS_INVALID_PARAMETER,
        "Invalid lock range accepted");
    const auto duplicate = files.duplicate(file.value);
    require(duplicate.status == 0, "Cannot duplicate range lock handle");
    require(files.lock_range(file.value, 0, 1, WANI_LOCK_SHARED).status == 0 &&
        files.lock_range(duplicate.value, 2, 1, WANI_LOCK_EXCLUSIVE).status == 0, "Cannot lock two ranges");
    require(files.close(file.value).status == 0, "Cannot close range lock handle");
    require(files.lock_range(duplicate.value, 4, 1, WANI_LOCK_SHARED).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Closing one duplicate released the lock budget");
    require(files.lock_range(duplicate.value, 0, 1, WANI_UNLOCK).status == 0 &&
        files.lock_range(duplicate.value, 4, 1, WANI_LOCK_SHARED).status == 0, "Unlock did not release lock budget");
    require(files.close(duplicate.value).status == 0, "Cannot close final range lock handle");
    const auto reopened = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    require(reopened.status == 0 && files.lock_range(reopened.value, 2, 1, WANI_LOCK_EXCLUSIVE).status == 0,
        "Final close did not release outstanding locks");
    const auto metadata = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_METADATA);
    require(metadata.status == 0 &&
        files.lock_range(metadata.value, 4, 1, WANI_LOCK_SHARED).status == WANI_STATUS_ACCESS_DENIED,
        "Metadata-only handle locked a range");
}

static void metadata_write_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 8, 4096);
    const auto file = files.open(0, "O:/attributes", WANI_CREATE_NEW);
    require(!file.status && !files.close(file.value).status, "Cannot create attribute fixture");
    require(files.open(0, "I:/nested/data", WANI_OPEN_WRITE_METADATA).status == WANI_STATUS_ACCESS_DENIED,
        "Metadata writes escaped read-only mount authority");
    const auto reader = files.open(0, "O:/attributes", WANI_OPEN_METADATA);
    const auto writer = files.open(0, "O:/attributes", WANI_OPEN_WRITE_METADATA);
    require(!reader.status && !writer.status, "Cannot open metadata handles");
    wani_file_basic_update update{};
    update.attributes = WANI_FILE_ATTR_READONLY;
    require(files.set_basic(reader.value, update).status == WANI_STATUS_ACCESS_DENIED,
        "Read-only metadata handle changed attributes");
    require(!files.set_basic(writer.value, update).status, "Metadata writer could not set attributes");
    char byte = 0;
    require(files.read(writer.value, 0, &byte, 1).status == WANI_STATUS_ACCESS_DENIED &&
        files.write(writer.value, 0, &byte, 1).status == WANI_STATUS_ACCESS_DENIED &&
        files.resize(writer.value, 1).status == WANI_STATUS_ACCESS_DENIED,
        "Metadata writer acquired data authority");
    require(!files.close(reader.value).status && !files.close(writer.value).status, "Cannot close metadata handles");
    const auto clearer = files.open(0, "O:/attributes", WANI_OPEN_WRITE_METADATA);
    update.attributes = WANI_FILE_ATTR_NORMAL;
    require(!clearer.status && !files.set_basic(clearer.value, update).status && !files.close(clearer.value).status,
        "Read-only file prevented metadata write access");
}

static void writable_section_tests(const fs::path& root)
{
    constexpr auto page = WANI_VM_PAGE_BYTES;
    constexpr auto sharing = WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ | WANI_OPEN_SHARE_WRITE;
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 8, 3 * page);
    const auto file = files.open(0, "O:/mapped-output", WANI_CREATE_READ_WRITE | sharing);
    const auto reader = files.open(0, "O:/mapped-output", WANI_OPEN_READ | sharing);
    const auto input = files.open(0, "I:/nested/data", WANI_OPEN_READ);
    const auto append = files.open(0, "O:/mapped-append", WANI_CREATE_READ_WRITE | WANI_CREATE_APPEND_ONLY);
    require(!file.status && !reader.status && !input.status && !append.status, "Cannot open section fixtures");
    wani::host::Object section;
    require(files.section(reader.value, page, page, true, section).status == WANI_STATUS_ACCESS_DENIED &&
        files.section(input.value, page, page, true, section).status == WANI_STATUS_ACCESS_DENIED &&
        files.section(append.value, page, page, true, section).status == WANI_STATUS_ACCESS_DENIED,
        "Writable mapping increased file authority");
    require(files.section(file.value, page + 1, page, true, section).status == WANI_STATUS_QUOTA_EXCEEDED &&
        files.section(file.value, 4 * page, 4 * page, true, section).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Writable mapping ignored capacity or write budget");
    wani_file_info info{};
    require(!files.query_file(file.value, WANI_FILE_BASIC, &info).status && !info.size,
        "Rejected section grew the file");
    require(!files.section(file.value, page + 1, 2 * page, true, section).status,
        "Cannot create a writable file section");
    require(!files.query_file(file.value, WANI_FILE_BASIC, &info).status && info.size == page + 1,
        "Writable section did not extend the file to its requested size");
    const auto handle = wani::host::NativeAccess::get(section);
    auto* first = static_cast<unsigned char*>(MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, 0));
    auto* second = static_cast<const unsigned char*>(MapViewOfFile(handle, FILE_MAP_READ, 0, 0, 0));
    require(first && second, "Cannot map writable section aliases");
    first[17] = 0xa7;
    first[page] = 0x39;
    require(second[17] == 0xa7 && second[page] == 0x39, "Mapped aliases do not share bytes");
    auto* executable = MapViewOfFile(handle, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0);
    if (executable) UnmapViewOfFile(executable);
    require(!executable, "Writable section gained execute permission");
    require(!files.close(file.value).status, "Cannot close mapped file");
    section.reset();
    first[18] = 0x81;
    require(FlushViewOfFile(first, 0) && UnmapViewOfFile(first) && UnmapViewOfFile(second),
        "Views did not survive file and section handle close");
    unsigned char byte = 0;
    require(!files.read(reader.value, 18, &byte, 1).status && byte == 0x81,
        "Mapped store did not persist through file I/O");
    const auto reopened = files.open(0, "O:/mapped-output", WANI_CREATE_READ_WRITE | WANI_OPEN_EXISTING | sharing);
    require(!reopened.status &&
        files.section(reopened.value, 2 * page, 2 * page, true, section).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Closing a writable section refunded its write exposure budget");
}

static void inheritance_tests(const fs::path& root)
{
    const std::vector<wani::Mount> mounts{{"I:/", root / "input", false}, {"O:/", root / "output", true}};
    constexpr std::uint32_t words = 4096;
    {
        std::ofstream source(root / "input" / "positions", std::ios::binary);
        for (std::uint32_t i = 0; i < words; ++i) {
            const auto value = i ^ 0x81378059u;
            source.write(reinterpret_cast<const char*>(&value), sizeof(value));
        }
    }
    wani::Files parent(mounts, 8, 65536), child(mounts, 8, 3);
    const auto input = parent.open(0, "I:/positions", WANI_OPEN_READ);
    const auto output = parent.open(0, "O:/inherited-quota", WANI_CREATE_READ_WRITE);
    const auto hidden = parent.open(0, "I:/nested/data", WANI_OPEN_READ);
    require(!input.status && !output.status && !hidden.status, "Cannot open inheritance fixtures");
    require(child.inherit_from(parent, {input.value, output.value}).status == 0, "Cannot inherit file grants");
    unsigned char byte;
    require(child.read(hidden.value, 0, &byte, 1).status == WANI_STATUS_INVALID_HANDLE,
        "Child obtained an unselected file grant");
    require(child.write(input.value, 0, "x", 1).status == WANI_STATUS_ACCESS_DENIED,
        "Inheritance increased file access");
    require(child.write(output.value, 0, "abc", 3).value == 3 &&
        child.write(output.value, 0, "x", 1).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Child write partition was bypassed");
    require(parent.write(output.value, 0, "z", 1).value == 1, "Child exhausted the parent's write partition");
    std::vector<std::uint32_t> parent_values, child_values;
    std::atomic<bool> failed{false};
    std::atomic<unsigned> first_reads{0};
    const auto consume = [&](wani::Files& files, std::vector<std::uint32_t>& values) {
        std::uint32_t random = 0x138081u;
        bool first_read = true;
        for (;;) {
            random = random * 1664525u + 1013904223u;
            std::uint32_t data[9];
            const auto wanted = 1 + random % 9;
            const auto result = files.io_read(input.value, WANI_IO_SEQUENTIAL, 0, data, wanted * sizeof(*data));
            if (first_read) {
                first_read = false;
                ++first_reads;
                while (first_reads != 2) SwitchToThread();
            }
            if (result.status == WANI_STATUS_END_OF_FILE) break;
            if (result.status || !result.value || result.value % sizeof(*data)) { failed = true; break; }
            values.insert(values.end(), data, data + result.value / sizeof(*data));
        }
    };
    std::thread first(consume, std::ref(parent), std::ref(parent_values));
    std::thread second(consume, std::ref(child), std::ref(child_values));
    first.join();
    second.join();
    require(!failed && !parent_values.empty() && !child_values.empty() &&
        parent_values.size() + child_values.size() == words, "Shared position lost or repeated a read");
    parent_values.insert(parent_values.end(), child_values.begin(), child_values.end());
    for (auto& value : parent_values) value ^= 0x81378059u;
    std::sort(parent_values.begin(), parent_values.end());
    for (std::uint32_t i = 0; i < words; ++i)
        require(parent_values[i] == i, "Concurrent inherited reads did not partition the source");
    require(!parent.seek(input.value, 7).status, "Parent seek failed");
    std::uint64_t position;
    require(!child.query_file(input.value, WANI_FILE_POSITION, &position).status && position == 7,
        "Child did not observe the parent position");
    require(child.io_read(input.value, WANI_IO_AT_UPDATE, 65537, &byte, 1).status == WANI_STATUS_END_OF_FILE &&
        !parent.query_file(input.value, WANI_FILE_POSITION, &position).status && position == 7,
        "EOF at an explicit offset changed the shared position");
    require(!child.io_read(input.value, WANI_IO_AT_UPDATE, 31, &byte, 0).status &&
        !parent.query_file(input.value, WANI_FILE_POSITION, &position).status && position == 7,
        "Zero-byte transfer changed the shared position");
    require(!parent.close(input.value).status && child.io_read(input.value, WANI_IO_SEQUENTIAL, 0, &byte, 1).value == 1,
        "Parent close invalidated the child's open file");
    require(!parent.lock_range(output.value, 1, 1, WANI_LOCK_EXCLUSIVE).status &&
        !child.lock_range(output.value, 1, 1, WANI_UNLOCK).status,
        "Inherited lock ownership or accounting changed");
    wani::Files limited(mounts, 1, 3);
    require(limited.inherit_from(parent, {output.value, hidden.value}).status == WANI_STATUS_TOO_MANY_OPENED_FILES &&
        limited.read(hidden.value, 0, &byte, 1).status == WANI_STATUS_INVALID_HANDLE,
        "Failed inheritance changed the child grant table");
    wani::Files absent_input(mounts, 8, 8, {false, true, true}), redirected_input(mounts, 8, 8);
    const auto low_file = absent_input.open(0, "I:/positions", WANI_OPEN_READ);
    require(!low_file.status && !redirected_input.inherit_from(absent_input, {low_file.value}).status,
        "Cannot inherit low-ID file across different startup stream grants");
    const auto standards = redirected_input.standard_handles();
    require(low_file.value != standards.input && low_file.value != standards.output && low_file.value != standards.error,
        "Inherited file collided with a startup stream ID");
    require(!redirected_input.read(low_file.value, 0, &byte, 1).status && byte == 0x59,
        "Low-ID file lost its grant during inheritance");
}

static void allocation_tests(const fs::path& root)
{
    constexpr std::uint64_t budget = 65536;
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 2, budget);
    const auto file = files.open(0, std::string("O:/") + "reserved", WANI_CREATE_NEW);
    const auto input = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    require(file.status == 0 && input.status == 0, "Cannot open allocation fixtures");
    require(files.allocate(input.value, 0).status == WANI_STATUS_ACCESS_DENIED, "Input allocation changed");
    require(files.allocate(file.value, UINT64_MAX).status == WANI_STATUS_INVALID_PARAMETER, "Negative allocation accepted");
    require(files.allocate(file.value, budget + 1).status == WANI_STATUS_QUOTA_EXCEEDED, "Allocation extent exceeded");
    require(files.allocate(file.value, budget).status == 0, "Exact allocation quota rejected");
    wani_file_info info{};
    require(files.query_file(file.value, WANI_FILE_BASIC, &info).status == 0 &&
        !info.size && info.allocation_size >= budget, "Preallocation changed EOF or failed to reserve space");
    require(files.allocate(file.value, 0).status == 0, "Allocation release failed");
    require(files.allocate(file.value, 1).status == WANI_STATUS_QUOTA_EXCEEDED, "Allocation release refunded quota");
}

static void zero_range_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 2, 10);
    const auto input = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    const auto output = files.open(0, std::string("O:/") + "zeroed", WANI_CREATE_READ_WRITE);
    require(input.status == 0 && output.status == 0, "Cannot open zero-range fixtures");
    require(files.set_sparse(input.value, true).status == WANI_STATUS_ACCESS_DENIED &&
        files.set_sparse(input.value, false).status == WANI_STATUS_ACCESS_DENIED &&
        files.zero_range(input.value, 1, 3).status == WANI_STATUS_ACCESS_DENIED,
        "Input file allowed storage controls");
    require(files.write(output.value, 0, "abcdef", 6).value == 6, "Cannot initialize zero-range fixture");
    require(files.zero_range(output.value, 1, UINT64_C(1) << 63).status == WANI_STATUS_INVALID_PARAMETER,
        "Signed range overflow accepted");
    require(files.zero_range(output.value, 1, 6).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Zeroing exceeded remaining write budget");
    require(files.zero_range(output.value, 2, INT64_MAX).status == 0,
        "Zeroing did not clip the range to EOF or honor the exact quota");
    char data[8]{};
    const auto read = files.read(output.value, 0, data, sizeof(data));
    require(read.status == 0 && read.value == 6 && std::memcmp(data, "ab\0\0\0\0", 6) == 0,
        "Zeroing changed EOF or neighboring bytes");
    require(files.zero_range(output.value, 1, 2).status == WANI_STATUS_QUOTA_EXCEEDED &&
        files.zero_range(output.value, 6, 7).status == 0, "Zeroing skipped a quota charge or charged past EOF");
}

static void sparse_clear_quota_tests(const fs::path& root)
{
    constexpr std::uint64_t extent = 131073;
    const auto check = [&](std::string_view name, std::uint64_t budget, bool allowed) {
        wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 1, budget);
        const auto output = files.open(0, std::string("O:/") + std::string(name), WANI_CREATE_READ_WRITE);
        require(output.status == 0 && files.set_sparse(output.value, true).status == 0,
            "Cannot create sparse-clear fixture");
        require(files.write(output.value, extent - 1, "Z", 1).value == 1, "Cannot create sparse extent");
        const auto result = files.set_sparse(output.value, false);
        require(result.status == (allowed ? WANI_STATUS_SUCCESS : WANI_STATUS_QUOTA_EXCEEDED),
            "Sparse clear ignored the logical extent budget");
        wani_file_info info{};
        require(files.query_file(output.value, WANI_FILE_BASIC, &info).status == 0 && info.size == extent &&
            ((info.attributes & WANI_FILE_ATTR_SPARSE) != 0) == !allowed,
            "Sparse clear changed unexpected file metadata");
        char last = 0, hole = 'X';
        require(files.read(output.value, 0, &hole, 1).value == 1 && !hole &&
            files.read(output.value, extent - 1, &last, 1).value == 1 && last == 'Z',
            "Sparse clear changed file data");
        if (allowed) {
            require(files.set_sparse(output.value, false).status == 0 &&
                files.write(output.value, 0, "X", 1).status == WANI_STATUS_QUOTA_EXCEEDED,
                "Sparse clear charged an already dense file or left writable budget");
        }
    };
    check("sparse-short", extent, false);
    check("sparse-exact", extent + 1, true);
}

static void allocated_range_authority_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 3, 8);
    const auto input = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    const auto metadata = files.reopen(input.value, WANI_OPEN_METADATA);
    const auto output = files.open(0, std::string("O:/") + "write-only", WANI_CREATE_NEW);
    require(input.status == 0 && metadata.status == 0 && output.status == 0, "Cannot open range query fixtures");
    wani_file_range range{};
    require(files.allocated_ranges(metadata.value, 0, 2, &range, sizeof(range)).status == WANI_STATUS_ACCESS_DENIED &&
        files.allocated_ranges(output.value, 0, 2, &range, sizeof(range)).status == WANI_STATUS_ACCESS_DENIED,
        "Allocated range query accepted a handle without data read access");
    require(files.allocated_ranges(input.value, INT64_MAX, 1, &range, sizeof(range)).status == WANI_STATUS_INVALID_PARAMETER &&
        files.allocated_ranges(input.value, 0, 2, &range, WANI_MAX_TRANSFER_BYTES + 1).status == WANI_STATUS_INVALID_PARAMETER,
        "Allocated range query accepted a range or buffer over the limit");
    const auto result = files.allocated_ranges(input.value, 1, 2, &range, sizeof(range));
    require(result.status == 0 && result.value == sizeof(range) && range.offset <= 1 &&
        range.offset + range.length >= 3, "Allocated range query failed on authorized input data");
}

static void async_tests(const fs::path& root)
{
    auto event = wani::host::NativeAccess::adopt(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    const auto native = wani::host::NativeAccess::get(event);
    require(native != nullptr, "Cannot create disk event");
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 4, 8);
    const auto input = files.open(0, "I:/nested/data", WANI_OPEN_READ | WANI_OPEN_ASYNC);
    const auto output = files.open(0, "O:/async", WANI_CREATE_READ_WRITE | WANI_OPEN_ASYNC);
    require(!input.status && !output.status, "Cannot open async fixtures");
    require(files.submit(input.value, true, false, 0, "x", 1, event).status == WANI_STATUS_ACCESS_DENIED,
        "Read-only grant accepted a write");
    require(files.submit(input.value, false, false, INT64_MAX, nullptr, 1, event).status == WANI_STATUS_INVALID_PARAMETER,
        "Read offset wrapped");
    auto collect = [&](unsigned ticket, char* data, unsigned capacity, bool cancel = false) {
        std::uint32_t bytes;
        for (;;) {
            const auto result = files.collect(ticket, cancel, data, capacity, bytes);
            if (result.status != 0x103u) {
                require(bytes == (capacity ? result.value : 0), "Wrong completion payload size");
                return result;
            }
            require(WaitForSingleObject(native, 3000) == WAIT_OBJECT_0, "Missing disk wake");
        }
    };
    const auto first = files.submit(output.value, true, false, 0, "abcd", 4, event);
    const auto second = files.submit(output.value, true, false, 4, "efgh", 4, event);
    require(!first.status && !second.status && first.value != second.value && !files.remaining_write_budget(),
        "Concurrent writes did not reserve quota");
    require(files.submit(output.value, true, false, 0, "X", 1, event).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Write reservation reused");
    require(WaitForSingleObject(native, 3000) == WAIT_OBJECT_0, "No native disk completion");
    require(collect(second.value, nullptr, 0).value == 4 && collect(first.value, nullptr, 0).value == 4,
        "Cannot collect writes in reverse order");
    char buffer[8]{};
    const auto read = files.submit(output.value, false, false, 0, nullptr, 8, event);
    require(!read.status && collect(read.value, buffer, 7).status == WANI_STATUS_BUFFER_TOO_SMALL,
        "Short read buffer consumed ticket");
    require(!files.close(output.value).status && collect(read.value, buffer, 8).value == 8 &&
        !std::memcmp(buffer, "abcdefgh", 8), "Pending transfer lost its grant");
    require(collect(read.value, buffer, 8).status == WANI_STATUS_INVALID_HANDLE, "Ticket collected twice");
    // An inherited open uses the family port and the submitting worker's own event.
    {
        auto child_event = wani::host::NativeAccess::adopt(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        wani::Files child({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 4, 8);
        require(!child.inherit_from(files, {input.value}).status, "Cannot inherit async handle");
        const auto parent_read = files.submit(input.value, false, false, 1, nullptr, 1, event);
        const auto child_read = child.submit(input.value, false, false, 2, nullptr, 1, child_event);
        require(!parent_read.status && !child_read.status &&
            WaitForSingleObject(wani::host::NativeAccess::get(child_event), 3000) == WAIT_OBJECT_0,
            "Child did not get its own completion wake");
        std::uint32_t received;
        require(!child.collect(child_read.value, false, buffer, 1, received).status && received == 1 &&
            buffer[0] == 'c', "Child collected the wrong read");
        require(!collect(parent_read.value, buffer, 1).status && buffer[0] == 'B', "Parent lost its read");
    }
    std::uint32_t tickets[WANI_ASYNC_LIMIT];
    for (auto& ticket : tickets) {
        const auto submitted = files.submit(input.value, false, false, 1, nullptr, 1, event);
        require(!submitted.status, "Premature disk queue overflow");
        ticket = submitted.value;
    }
    require(files.submit(input.value, false, false, 1, nullptr, 1, event).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Disk queue exceeded its limit");
    const auto cancelled = collect(tickets[0], buffer, 1, true);
    require(cancelled.status == 0xc0000120u || (!cancelled.status && cancelled.value == 1 && buffer[0] == 'B'),
        "Cancel race lost terminal status");
    files.drain();
    require(collect(tickets[1], buffer, 1).status == WANI_STATUS_INVALID_HANDLE, "Drain retained a ticket");
}

static void append_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 2, 3);
    const auto mode = WANI_CREATE_NEW | WANI_CREATE_APPEND_ONLY;
    require(files.open(0, std::string("I:/") + "append", mode).status == WANI_STATUS_ACCESS_DENIED,
        "Append creation accepted under the input grant");
    const auto file = files.open(0, std::string("O:/") + "append", mode);
    require(file.status == 0, "Cannot create append-only fixture");
    require(files.write(file.value, 0, "AB", 2).value == 2, "Initial append failed");
    const auto copy = files.duplicate(file.value);
    require(copy.status == 0, "Cannot duplicate append-only handle");
    require(files.write(copy.value, 0, "Z", 1).status == WANI_STATUS_ACCESS_DENIED &&
        files.resize(copy.value, 0).status == WANI_STATUS_ACCESS_DENIED &&
        files.zero_range(copy.value, 0, 1).status == WANI_STATUS_ACCESS_DENIED,
        "Append-only handle changed existing bytes");
    require(files.write(copy.value, 2, "CD", 2).status == WANI_STATUS_QUOTA_EXCEEDED &&
        files.write(copy.value, 2, "C", 1).value == 1, "Append did not enforce the write and extent budget");
    require(files.close(file.value).status == 0 && files.close(copy.value).status == 0, "Cannot close append fixture");
    std::ifstream input(root / "output" / "append", std::ios::binary);
    char contents[3];
    require(input.read(contents, sizeof(contents)) && !std::memcmp(contents, "ABC", sizeof(contents)),
        "Append fixture has the wrong contents");
}

static void copy_range_tests(const fs::path& root)
{
    wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 3, 4);
    const auto source = files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ);
    const auto destination = files.open(0, std::string("O:/") + "range-copy", WANI_CREATE_READ_WRITE);
    const auto append = files.open(0, std::string("O:/") + "range-append", WANI_CREATE_NEW | WANI_CREATE_APPEND_ONLY);
    require(!source.status && !destination.status && !append.status, "Cannot open range copy files");
    require(files.copy_range(source.value, source.value, 0, {0, 1, 0}).status == WANI_STATUS_ACCESS_DENIED &&
        files.copy_range(source.value, append.value, 0, {0, 1, 0}).status == WANI_STATUS_ACCESS_DENIED,
        "Range copy bypassed destination rights");
    require(files.copy_range(source.value, destination.value, INT64_MAX, {0, 1, 0}).status ==
        WANI_STATUS_INVALID_PARAMETER, "Range copy accepted signed offset overflow");
    require(files.copy_range(source.value, destination.value, 0, {2, 3, 0}).status ==
        WANI_STATUS_QUOTA_EXCEEDED, "Range copy bypassed the extent limit");
    const auto short_copy = files.copy_range(source.value, destination.value, 7, {1, 3, 0});
    require(!short_copy.status && short_copy.value == 1, "Range copy crossed EOF");
    const auto exact_copy = files.copy_range(source.value, destination.value, 0, {0, 3, 0});
    require(!exact_copy.status && exact_copy.value == 3 &&
        files.copy_range(source.value, destination.value, 0, {0, 1, 0}).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Range copy did not charge the bytes written");
    char data[3];
    const auto read = files.read(destination.value, 0, data, sizeof(data));
    require(!read.status && read.value == sizeof(data) && !memcmp(data, "aBc", sizeof(data)), "Range copy data differs");
}

static void rename_tests(const fs::path& root)
{
    const auto output = root / "output";
    const auto origin = output / "origin", nested = output / "nested", destination = nested / "destination";
    fs::create_directory(origin);
    fs::create_directories(destination);
    std::ofstream(destination / "occupied") << "keep";
    wani::Files files({{"I:/", root / "input", false}, {"O:/", output, true}}, 2, 8);
    const auto directory = files.open(0, std::string("O:/") + "origin", WANI_OPEN_DIRECTORY);
    require(directory.status == 0, "Cannot open the rename source directory");
    const auto mode = WANI_CREATE_NEW | WANI_CREATE_DELETE_ACCESS;
    require(files.open(directory.value, "../escaped", mode).status == WANI_STATUS_ACCESS_DENIED,
        "Rooted open accepted a parent component");
    const auto source = files.open(directory.value, "file", mode);
    require(source.status == 0, "Cannot create rename source");
    require(files.close(directory.value).status == 0, "Cannot close the rename source directory");
    require(files.open(directory.value, "stale", mode).status == WANI_STATUS_INVALID_HANDLE,
        "Rooted open accepted a closed directory handle");
    const auto duplicate = files.duplicate(source.value);
    require(duplicate.status == 0, "Cannot duplicate rename source");
    require(files.rename(source.value, "O:/origin/renamed").status == 0 && fs::exists(origin / "renamed"),
        "Same-directory rename failed for rooted open");
    require(files.rename(source.value, "O:/nested/destination/occupied").status == 0xc0000035u,
        "Rename did not report an existing destination");
    require(!MoveFileExW(origin.c_str(), (output / "old-origin").c_str(), 0),
        "Failed rename lost the source directory anchor");
    require(files.rename(duplicate.value, "O:/nested/destination/new").status == 0, "Cross-directory rename failed");
    require(!fs::exists(origin / "renamed") && fs::exists(destination / "new") &&
        fs::file_size(destination / "occupied") == 4, "Cross-directory rename changed the wrong file");
    require(MoveFileExW(origin.c_str(), (output / "old-origin").c_str(), 0) != 0,
        "Rename retained the old directory anchor");
    require(files.close(duplicate.value).status == 0, "Cannot close duplicate");
    require(!MoveFileExW(destination.c_str(), (nested / "escaped").c_str(), 0) &&
        !MoveFileExW(nested.c_str(), (root / "escaped").c_str(), 0),
        "Rename lost a destination directory anchor");
    require(files.write(source.value, 0, "a", 1).value == 1 && files.close(source.value).status == 0,
        "Rename invalidated the original handle");
    require(MoveFileExW(nested.c_str(), (output / "finished").c_str(), 0) != 0,
        "Final close retained the destination directory anchors");
}

static void console_title_tests(const fs::path& root)
{
    wani::Files parent({{"I:/", root / "input", false}}, 2, 0, {false, false, false});
    wani::Files child({{"I:/", root / "input", false}}, 2, 0, {false, false, false});
    require(!child.inherit_from(parent, {}).status && child.console_access() == parent.console_access(),
        "Child console association differs from its parent");
    WCHAR title[64]{};
    std::uint32_t transferred = UINT32_MAX;
    const auto queried = parent.console_title(WANI_CONSOLE_TITLE_CURRENT, title, sizeof(title), transferred);
    require(parent.console_access() ? !queried.status : queried.status == WANI_STATUS_INVALID_HANDLE,
        "Console title query ignored the session association");
    child.detach_console();
    title[0] = L'!';
    require(!child.console_access() &&
        child.console_title(WANI_CONSOLE_TITLE_CURRENT, title, sizeof(title), transferred).status == WANI_STATUS_INVALID_HANDLE &&
        !transferred && title[0] == L'!', "Detached child accessed the host title");
    if (parent.console_access()) {
        require(!parent.console_title(WANI_CONSOLE_TITLE_CURRENT, title, sizeof(title), transferred).status,
            "Detaching a child changed its parent association");
        require(parent.console_title(WANI_CONSOLE_TITLE_SET, title, WANI_CONSOLE_TITLE_MAX_BYTES + 2, transferred).status ==
            WANI_STATUS_INVALID_PARAMETER, "Console title service accepted an excessive size");
    }
}

static void volume_device_tests(const fs::path& root)
{
    const auto source = root / "input";
    const auto host = wani::host::File::mount_root(source);
    wani_volume_device expected{};
    require(!host.volume_device(expected).status, "Cannot query host volume device");
    std::wstring volume(32768, L'\0');
    require(GetVolumePathNameW(source.c_str(), volume.data(), static_cast<DWORD>(volume.size())) != 0,
        "Cannot locate host reference volume");
    require(expected.drive_type == GetDriveTypeW(volume.c_str()), "Host drive type differs from Windows");
    wani::Files files({{"I:/", source, false}}, 2, 0);
    const auto directory = files.open(0, "I:/", WANI_OPEN_DIRECTORY);
    require(!directory.status, "Cannot open remapped volume root");
    wani_volume_device actual{};
    require(!files.query_volume(directory.value, WANI_VOLUME_DEVICE, &actual).status &&
        actual.type == expected.type && actual.characteristics == expected.characteristics &&
        actual.drive_type == expected.drive_type, "Broker changed backing volume device information");
    require(!files.close(directory.value).status, "Cannot close remapped volume root");
    actual = {UINT32_MAX, UINT32_MAX, UINT32_MAX};
    require(files.query_volume(directory.value, WANI_VOLUME_DEVICE, &actual).status == WANI_STATUS_INVALID_HANDLE &&
        actual.type == UINT32_MAX && actual.characteristics == UINT32_MAX && actual.drive_type == UINT32_MAX,
        "Stale volume query changed its output");
}

int main()
{
    const auto root = fs::temp_directory_path() / (L"wani-files-" + std::to_wstring(GetCurrentProcessId()));
    try {
        require(fs::create_directory(root), "Test directory already exists");
        fs::create_directories(root / "input" / "nested");
        fs::create_directory(root / "output");
        std::ofstream(root / "input" / "nested" / "data", std::ios::binary).write("aBc\0tail", 8);
        std::ofstream(root / "outside") << "private";
        reparse_tests(root);
        share_tests(root);
        lock_tests(root);
        metadata_write_tests(root);
        writable_section_tests(root);
        inheritance_tests(root);
        allocation_tests(root);
        zero_range_tests(root);
        sparse_clear_quota_tests(root);
        allocated_range_authority_tests(root);
        append_tests(root);
        async_tests(root);
        copy_range_tests(root);
        rename_tests(root);
        volume_device_tests(root);
        console_title_tests(root);
        {
            wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 3);
            for (const char* path : {"../outside", "/outside", "C:outside",
                "nested/data:stream", "nested/data.", "nested/data "})
                require(files.open(0, std::string("I:/") + path, 1).status != 0, "Invalid path accepted");
            require(files.open(0, std::string("I:/") + "data", 2).status == WANI_STATUS_ACCESS_DENIED, "Input write accepted");
            require(files.open(0, std::string("I:/") + "new", WANI_CREATE_READ_WRITE).status == WANI_STATUS_ACCESS_DENIED, "Input read-write creation accepted");
            const auto input = files.open(0, std::string("I:/") + "nested/data", 1);
            require(input.status == 0, "Nested input open failed");
            char buffer[8]{};
            auto read = files.read(input.value, 1, buffer, 2);
            require(read.status == 0 && read.value == 2 && buffer[0] == 'B' && buffer[1] == 'c', "Offset read failed");
            require(files.read(input.value, 3, buffer, 1).value == 1 && buffer[0] == 0, "Binary read failed");
            require(files.read(input.value, 8, buffer, 1).status == WANI_STATUS_END_OF_FILE, "EOF missing");
            require(files.read(input.value, 8, buffer, 0).status == 0, "Empty read at EOF failed");
            require(files.read(input.value, INT64_MAX, buffer, 0).status == 0, "Empty maximum-offset read failed");
            require(files.read(input.value, INT64_MAX, buffer, 1).status == WANI_STATUS_INVALID_PARAMETER,
                "Signed offset end overflow accepted");
            require(files.read(input.value, UINT64_MAX, buffer, 1).status == WANI_STATUS_INVALID_PARAMETER, "Offset overflow accepted");
            const auto output = files.open(0, std::string("O:/") + "result", 2);
            require(output.status == 0, "Output create failed");
            require(files.reopen(input.value, WANI_OPEN_READ).status == WANI_STATUS_TOO_MANY_OPENED_FILES,
                "Reopen exceeded the handle limit");
            require(files.reopen(output.value, WANI_OPEN_READ).status == WANI_STATUS_ACCESS_DENIED,
                "Reopen granted read access to output");
            require(files.open(0, std::string("I:/") + "nested/data", 1).status == WANI_STATUS_TOO_MANY_OPENED_FILES, "Handle quota ignored");
            require(files.write(input.value, 0, "x", 1).status == WANI_STATUS_ACCESS_DENIED, "Input handle writable");
            require(files.read(output.value, 0, buffer, 1).status == WANI_STATUS_ACCESS_DENIED, "Output handle readable");
            require(files.write(output.value, 1000000000, "X", 1).status == WANI_STATUS_QUOTA_EXCEEDED, "File extent quota ignored");
            require(files.write(output.value, 0, "AB", 2).value == 2, "Output write failed");
            require(files.write(output.value, 2, "CD", 2).status == WANI_STATUS_QUOTA_EXCEEDED, "Write quota ignored");
            require(files.write(output.value, 2, "C", 1).value == 1, "Exact quota write failed");
            require(files.write(output.value, 3, "", 0).status == 0, "Empty write at extent limit failed");
            require(files.write(output.value, 4, "", 0).status == WANI_STATUS_QUOTA_EXCEEDED,
                "Empty write bypassed extent limit");
            require(files.close(input.value).status == 0, "Close failed");
            require(files.close(input.value).status == WANI_STATUS_INVALID_HANDLE, "Stale close accepted");
            require(files.reopen(input.value, WANI_OPEN_READ).status == WANI_STATUS_INVALID_HANDLE,
                "Reopen accepted a closed handle");
            const auto metadata = files.reopen(output.value, WANI_OPEN_METADATA | WANI_OPEN_SHARING | WANI_OPEN_SHARE_WRITE);
            require(metadata.status == 0 && files.close(output.value).status == 0, "Output metadata reopen failed");
            wani_file_info reopened_info{};
            require(files.query_file(metadata.value, WANI_FILE_BASIC, &reopened_info).status == 0 && reopened_info.size == 3 &&
                files.close(metadata.value).status == 0, "Reopened metadata handle lost the output");
            const auto reopened = files.open(0, std::string("I:/") + "nested/data", 1);
            require(reopened.status == 0 && reopened.value != input.value, "Handle reused");
            require(files.read(input.value, 0, buffer, 1).status == WANI_STATUS_INVALID_HANDLE, "Stale read accepted");
        }
        // Destruction releases unclosed handles, including the output file.
        require(fs::file_size(root / "output" / "result") == 3, "Output length mismatch");
        {
            wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 8);
            require(files.open(0, std::string("O:/") + "result", 2).status != 0, "Existing output overwritten");
            require(CreateHardLinkW((root / "output" / "alias").c_str(), (root / "outside").c_str(), nullptr) != 0,
                "Could not set up hard-link test");
            require(files.open(0, std::string("O:/") + "alias", WANI_CREATE_NEW | WANI_OVERWRITE_EXISTING).status == WANI_STATUS_ACCESS_DENIED &&
                fs::file_size(root / "outside") == 7, "Overwrite changed a hard-linked file");
            require(files.open(0, std::string("O:/") + "alias", 2).status != 0, "Output hard link overwritten");
            require(files.open(0, std::string("O:/") + "alias", WANI_CREATE_READ_WRITE).status != 0, "Output hard link opened for read-write");
            require(files.open(0, std::string("O:/") + "alias", WANI_CREATE_NEW | WANI_CREATE_DELETE_ON_CLOSE).status != 0,
                "Existing hard link opened for deletion");
            require(fs::exists(root / "output" / "alias"), "Existing hard link removed");
            require(files.open(0, std::string("I:/") + "nested/data", WANI_OPEN_READ | WANI_CREATE_DELETE_ON_CLOSE).status ==
                WANI_STATUS_INVALID_PARAMETER, "Delete-on-close accepted for an existing input");
            require(files.open(0, std::string("O:/") + "alias", WANI_CREATE_NEW | WANI_CREATE_DELETE_ACCESS).status != 0,
                "Existing output hard link opened with delete access");
            const auto retained = files.open(0, std::string("O:/") + "retained.tmp", WANI_CREATE_NEW | WANI_CREATE_DELETE_ACCESS);
            require(retained.status == 0 && files.set_delete_pending(retained.value, true).status == 0 &&
                files.set_delete_pending(retained.value, false).status == 0 && files.close(retained.value).status == 0,
                "Could not cancel removal");
            require(fs::exists(root / "output" / "retained.tmp"), "File was removed after cancellation");
            const auto temporary = files.open(0, std::string("O:/") + "session.tmp", WANI_CREATE_NEW | WANI_CREATE_DELETE_ON_CLOSE);
            require(temporary.status == 0 && files.write(temporary.value, 0, "abc", 3).value == 3,
                "Could not create temporary output");
        }
        require(!fs::exists(root / "output" / "session.tmp"), "Temporary output survived session cleanup");
        {
            wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 4, 8);
            auto a = files.open(0, std::string("I:/") + "", WANI_OPEN_DIRECTORY);
            auto b = files.open(0, std::string("I:/") + "", WANI_OPEN_DIRECTORY);
            auto output = files.open(0, std::string("O:/") + "", WANI_OPEN_DIRECTORY);
            require(a.status == 0 && b.status == 0 && output.status == 0, "Grant directory open failed");
            alignas(8) unsigned char first[1024]{}, second[1024]{};
            const wchar_t mask[] = L"nested";
            const auto flags = 0u;
            require(files.query_directory(a.value, WANI_DIRECTORY_PEEK_NEXT, nullptr, 0, first, sizeof(first)).status ==
                WANI_STATUS_INVALID_PARAMETER, "Peek continuation accepted before a search");
            require(!wani::valid_directory_query(WANI_DIRECTORY_PEEK_NEXT, 2, sizeof(first)) &&
                !wani::valid_directory_query(WANI_DIRECTORY_PEEK_NEXT | WANI_DIRECTORY_RESTART, 0, sizeof(first)),
                "Peek continuation accepted a new filter or restart");
            auto one = files.query_directory(a.value, flags, mask, 12, first, sizeof(first));
            auto two = files.query_directory(b.value, flags, mask, 12, second, sizeof(second));
            require(one.status == 0 && one.value == wani_directory_entry_bytes(12) &&
                one.value == two.value && !memcmp(first, second, one.value),
                "Directory cursors not independent");
            require(files.query_directory(a.value, 0, nullptr, 0, first, sizeof(first)).status == 0x80000006,
                "Directory end status missing");
            require(files.query_directory(a.value, WANI_DIRECTORY_RESTART, nullptr, 0,
                first, sizeof(first)).status == 0, "Directory restart failed");
            require(files.query_directory(a.value, flags, L"../*", 8, first, sizeof(first)).status == WANI_STATUS_INVALID_PARAMETER,
                "Directory mask traversed parent");
            require(files.query_directory(a.value, flags, mask, 11, first, sizeof(first)).status == WANI_STATUS_INVALID_PARAMETER,
                "Odd UTF-16 mask accepted");
            require(files.query_directory(a.value, 0, nullptr, 0, first, WANI_DIRECTORY_MIN_BATCH_BYTES - 1).status ==
                WANI_STATUS_INVALID_PARAMETER, "Directory batch smaller than one maximum entry accepted");
            require(files.read(a.value, 0, first, 0).status == 0xc00000ba, "Directory accepted file read");
            require(files.write(output.value, 0, "x", 1).status == WANI_STATUS_ACCESS_DENIED, "Directory writable");
            require(files.resize(output.value, 0).status == WANI_STATUS_ACCESS_DENIED, "Directory resized");
            require(files.open(0, std::string("I:/") + "../outside", WANI_OPEN_DIRECTORY).status != 0, "Directory traversal accepted");
            require(files.close(a.value).status == 0, "Directory close failed");
            require(files.query_directory(a.value, 0, nullptr, 0, first, sizeof(first)).status == WANI_STATUS_INVALID_HANDLE,
                "Stale directory cursor accepted");
            auto child = files.open(0, std::string("I:/") + "nested", WANI_OPEN_DIRECTORY);
            require(child.status == 0, "Nested directory open failed");
            require(!MoveFileExW((root / "input" / "nested").c_str(), (root / "outside-moved").c_str(), 0),
                "Live directory renamed outside grant");
            require(files.close(child.value).status == 0, "Nested directory close failed");
        }
        {
            const std::wstring name = L"\u012f-entry";
            std::ofstream(root / "input" / name) << "unicode";
            wani::Files files({{"I:/", root / "input", false}, {"O:/", root / "output", true}}, 1, 8);
            const auto directory = files.open(0, std::string("I:/") + "", WANI_OPEN_DIRECTORY);
            require(directory.status == 0, "Mask fixture open failed");
            alignas(8) unsigned char record[1024]{};
            const auto flags = WANI_DIRECTORY_RESTART;
            alignas(2) const unsigned char invalid[] = {0xff, '/', 0};
            alignas(2) const unsigned char mask[] = {0xff, 0x2f, 0x01, '*', 0};
            require(files.query_directory(directory.value, flags, invalid + 1, 2, record, sizeof(record)).status ==
                WANI_STATUS_INVALID_PARAMETER, "Unaligned separator mask accepted");
            const auto result = files.query_directory(directory.value, flags, mask + 1, 4, record, sizeof(record));
            const auto bytes = static_cast<uint32_t>(name.size() * sizeof(wchar_t));
            require(result.status == 0 && result.value == wani_directory_entry_bytes(bytes) &&
                !memcmp(record + sizeof(wani_directory_entry), name.data(), bytes), "Unaligned UTF-16 mask changed");
            require(files.query_directory(directory.value, flags, invalid + 1, 2, record, sizeof(record)).status ==
                WANI_STATUS_INVALID_PARAMETER, "Invalid restart mask accepted");
            require(files.query_directory(directory.value, 0, nullptr, 0, record, sizeof(record)).status ==
                0x80000006, "Invalid query reset the captured cursor");
        }
        require(wani::valid_range(65536, 65536, 0), "Empty end range rejected");
        {
            wani::Files files({{"I:/", (root / "input").wstring(), false}, {"O:/", (root / "output").wstring(), true}}, 2, 8);
            const auto input = files.open(0, std::string("I:/") + "nested/data", 1);
            const auto output = files.open(0, std::string("O:/") + "resized", 2);
            require(input.status == 0 && output.status == 0, "Resize fixture failed");
            wani_file_info info{};
            require(files.query_file(input.value, WANI_FILE_BASIC, &info).status == 0 && info.size == 8 && info.links > 0,
                "Input metadata mismatch");
            wani::host::Object section;
            require(files.section(input.value, 0, WANI_VM_PAGE_BYTES - 1, false, section).status ==
                WANI_STATUS_QUOTA_EXCEEDED, "File section accepted a partial page of quota");
            require(files.section(input.value, info.size + 1, WANI_VM_PAGE_BYTES, false, section).status ==
                WANI_STATUS_INVALID_PARAMETER, "File section grew the source");
            require(files.section(output.value, 0, WANI_VM_PAGE_BYTES, false, section).status ==
                WANI_STATUS_ACCESS_DENIED, "Write-only output acquired read mapping authority");
            const auto mapped = files.section(input.value, 3, WANI_VM_PAGE_BYTES, false, section);
            require(mapped.status == 0 && mapped.value == 3, "Read-only file section failed");
            const auto native_section = wani::host::NativeAccess::get(section);
            auto* view = MapViewOfFile(native_section, FILE_MAP_READ, 0, 0, 0);
            require(view && UnmapViewOfFile(view), "Read-only section could not be mapped and unmapped");
            view = MapViewOfFile(native_section, FILE_MAP_WRITE, 0, 0, 0);
            if (view) UnmapViewOfFile(view);
            require(!view, "Read-only section carries write permission");
            view = MapViewOfFile(native_section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0);
            if (view) UnmapViewOfFile(view);
            require(!view, "Read-only section carries execute permission");
            require(files.resize(input.value, 0).status == WANI_STATUS_ACCESS_DENIED, "Input truncated");
            require(files.flush(input.value).status == WANI_STATUS_ACCESS_DENIED, "Read-only flush accepted");
            require(files.resize(output.value, UINT64_MAX).status == WANI_STATUS_INVALID_PARAMETER, "Negative size accepted");
            require(files.resize(output.value, 9).status == WANI_STATUS_QUOTA_EXCEEDED, "Extent exceeded");
            require(files.resize(output.value, 7).status == 0, "Extension failed");
            require(files.resize(output.value, 8).status == 0, "Exact growth quota failed");
            require(files.resize(output.value, 3).status == 0, "Truncation failed");
            require(files.resize(output.value, 4).status == WANI_STATUS_QUOTA_EXCEEDED, "Truncation refunded quota");
            require(files.query_file(output.value, WANI_FILE_BASIC, &info).status == 0 && info.size == 3, "Failed resize changed size");
            require(files.flush(output.value).status == 0, "Flush failed");
            require(files.close(output.value).status == 0, "Resize fixture close failed");
            require(files.query_file(output.value, WANI_FILE_BASIC, &info).status == WANI_STATUS_INVALID_HANDLE, "Stale metadata accepted");
            require(files.resize(output.value, 0).status == WANI_STATUS_INVALID_HANDLE, "Stale resize accepted");
            require(files.flush(output.value).status == WANI_STATUS_INVALID_HANDLE, "Stale flush accepted");
        }
        require(!wani::valid_range(65536, 65536, 1), "End overflow accepted");
        require(!wani::valid_range(65536, UINT32_MAX, 2), "Wrapped range accepted");
        wani::Request request{wani::protocol_magic, wani::transport_version, wani::Operation::read,
            1, 3, 0, 0, 65536, 0};
        require(wani::valid_request(request, 1), "Valid request rejected");
        request.offset = INT64_MAX;
        require(!wani::valid_request(request, 1), "Request offset overflow accepted");
        request.operation = wani::Operation::terminal_read;
        request.offset = 0;
        for (const auto mode : {WANI_TERMINAL_RECORDS_ANSI, WANI_TERMINAL_RECORDS_UTF16}) {
            request.flags = mode;
            for (const auto length : {0u, 20u, 40u}) {
                request.length = length;
                require(wani::valid_request(request, 1), "Whole console records rejected");
            }
            for (const auto length : {19u, 21u, WANI_MAX_TRANSFER_BYTES + 20u}) {
                request.length = length;
                require(!wani::valid_request(request, 1), "Invalid console record byte capacity accepted");
            }
            require(!wani::valid_stream_transfer(mode, 20), "Console records accepted as output text");
        }
        request.operation = wani::Operation::terminal_set_mode;
        request.flags = UINT32_MAX;
        request.length = 0;
        require(wani::valid_request(request, 1), "Console mode flags rejected before host validation");
        request.length = 1;
        require(!wani::valid_request(request, 1), "Console mode request accepted a payload");
        request.operation = wani::Operation::console_title_read;
        request.handle = 0;
        request.flags = 0;
        request.length = 64;
        require(wani::valid_request(request, 1) && !wani::request_has_payload(request.operation),
            "Console title read framing differs");
        request.length = 63;
        require(!wani::valid_request(request, 1), "Odd UTF-16 title capacity accepted");
        request.flags = WANI_CONSOLE_TITLE_ANSI;
        require(wani::valid_request(request, 1), "Odd ANSI title capacity rejected");
        request.operation = wani::Operation::console_title_set;
        require(wani::valid_request(request, 1) && wani::request_has_payload(request.operation),
            "Console title set framing differs");
        request.flags |= 1;
        require(!wani::valid_request(request, 1), "Original title write accepted");
        request.flags = 0;
        request.length = WANI_CONSOLE_TITLE_MAX_BYTES + 2;
        require(!wani::valid_request(request, 1), "Excessive title length accepted");
        request.handle = 3;
        request.operation = wani::Operation::io_query;
        request.offset = WANI_QUERY_VOLUME;
        request.length = 0;
        request.flags = WANI_VOLUME_ATTRIBUTES;
        require(wani::valid_request(request, 1), "Volume attributes selector rejected");
        request.flags = WANI_VOLUME_DEVICE;
        require(wani::valid_request(request, 1) &&
            wani::metadata_size(request.operation, request.flags, WANI_QUERY_VOLUME) == sizeof(wani_volume_device),
            "Volume device selector rejected");
        request.flags = UINT32_MAX;
        require(!wani::valid_request(request, 1), "Unknown volume selector accepted");
        request.operation = wani::Operation::file_section;
        request.flags = 0;
        request.offset = WANI_MAX_MEMORY_BYTES;
        require(wani::valid_request(request, 1), "Valid file section request rejected");
        ++request.offset;
        require(!wani::valid_request(request, 1), "Excessive file section request accepted");
        request.offset = 0;
        request.flags = 2;
        require(!wani::valid_request(request, 1), "File section request accepted authority flags");
        request.flags = 0;
        require(!wani::valid_request(request, 2), "Wrong sequence accepted");
        fs::remove_all(root);
        std::cout << "File authority and protocol checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::error_code ignored;
        fs::remove_all(root, ignored);
        return 1;
    }
}
