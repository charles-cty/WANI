// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace wani {
struct Mount {
    std::string path;
    std::filesystem::path source;
    bool writable = false;
};

// Canonical guest DOS paths use an uppercase drive and '/' separators.
// Dot components are resolved here, before selecting a mount.
std::string guest_path(std::string_view path);
bool path_contains(std::string_view parent, std::string_view child);
std::string_view path_relative(std::string_view parent, std::string_view child);
std::size_t select_mount(const std::vector<Mount>& mounts, std::string_view path);
}
