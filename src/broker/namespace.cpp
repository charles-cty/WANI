// SPDX-License-Identifier: Apache-2.0
#include "namespace.hpp"
#include "host/files.hpp"
#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace wani {
namespace {
char fold(char value)
{
    return value >= 'a' && value <= 'z' ? static_cast<char>(value - 'a' + 'A') : value;
}
std::size_t depth(std::string_view path)
{
    const auto root = guest_root_length(path);
    return static_cast<std::size_t>(std::count(path.begin() + root, path.end(), '/')) + (path.size() > root);
}
std::size_t prefix_end(std::string_view parent, std::string_view child)
{
    std::size_t end = guest_root_length(child);
    for (std::size_t count = 0; count < depth(parent); ++count) {
        end = child.find('/', end + (count != 0));
        if (end == child.npos) return child.size();
    }
    return end;
}
}
std::size_t guest_root_length(std::string_view path)
{
    if (path.size() >= 3 && path[1] == ':') return 3;
    constexpr std::string_view prefix = "/Device/HarddiskVolume";
    if (path.substr(0, prefix.size()) != prefix) throw std::invalid_argument("Invalid guest volume root");
    const auto end = path.find('/', prefix.size());
    return end == path.npos ? path.size() : end + 1;
}
unsigned guest_volume_id(std::string_view path)
{
    if (path[1] == ':') return static_cast<unsigned>(fold(path[0]) - 'A');
    constexpr std::size_t prefix = sizeof("/Device/HarddiskVolume") - 1;
    return 26u + static_cast<unsigned>(std::stoul(std::string(path.substr(prefix))));
}
std::string guest_path(std::string_view path)
{
    std::string spelling(path);
    std::replace(spelling.begin(), spelling.end(), '\\', '/');
    path = spelling;
    std::string result;
    std::size_t begin;
    if (path.size() >= 3 && fold(path[0]) >= 'A' && fold(path[0]) <= 'Z' && path[1] == ':' && path[2] == '/') {
        result = {fold(path[0]), ':', '/'};
        begin = 3;
    } else {
        constexpr std::string_view prefix = "/Device/HarddiskVolume";
        if (path.size() <= prefix.size() || !host::equal_path(path.substr(0, prefix.size()), prefix))
            throw std::invalid_argument("Expected a guest drive path or numbered NT volume path");
        begin = prefix.size();
        std::uint64_t number = 0;
        const auto digits = begin;
        while (begin < path.size() && path[begin] >= '0' && path[begin] <= '9') {
            number = number * 10 + static_cast<unsigned>(path[begin++] - '0');
            if (number > UINT32_MAX - 26u) throw std::invalid_argument("NT volume number exceeds its limit");
        }
        if (begin == digits || (begin < path.size() && path[begin] != '/') ||
            (begin - digits > 1 && path[digits] == '0')) throw std::invalid_argument("Invalid NT volume number");
        result = std::string(prefix) + std::to_string(number) + '/';
        if (begin < path.size()) ++begin;
    }
    const auto root = result.size();
    for (; begin < path.size();) {
        auto end = path.find_first_of("/\\", begin);
        if (end == std::string_view::npos) end = path.size();
        const auto part = path.substr(begin, end - begin);
        if (part == "..") {
            if (result.size() == root) throw std::invalid_argument("Guest path escapes its volume root");
            const auto separator = result.find_last_of('/');
            result.resize(separator < root ? root : separator);
        } else if (!part.empty() && part != ".") {
            for (unsigned char value : part)
                if (value < 32 || value == ':' || value == '*' || value == '?' || value == '"' ||
                    value == '<' || value == '>' || value == '|') throw std::invalid_argument("Invalid guest path component");
            if (result.size() > root) result += '/';
            result.append(part);
        }
        begin = end + 1;
    }
    host::equal_path(result, result);
    return result;
}
bool path_contains(std::string_view parent, std::string_view child)
{
    return host::equal_path(parent, child.substr(0, prefix_end(parent, child)));
}
std::string_view path_relative(std::string_view parent, std::string_view child)
{
    auto result = child.substr(prefix_end(parent, child));
    if (!result.empty() && result.front() == '/') result.remove_prefix(1);
    return result;
}
std::size_t select_mount(const std::vector<Mount>& mounts, std::string_view path)
{
    auto selected = mounts.size();
    for (std::size_t index = 0; index < mounts.size(); ++index)
        if (path_contains(mounts[index].path, path) &&
            (selected == mounts.size() || depth(mounts[index].path) >= depth(mounts[selected].path))) selected = index;
    return selected;
}
}
