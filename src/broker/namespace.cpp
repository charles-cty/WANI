// SPDX-License-Identifier: Apache-2.0
#include "namespace.hpp"
#include "host/files.hpp"
#include <algorithm>
#include <stdexcept>

namespace wani {
namespace {
char fold(char value)
{
    return value >= 'a' && value <= 'z' ? static_cast<char>(value - 'a' + 'A') : value;
}
std::size_t depth(std::string_view path)
{
    return path.size() == 3 ? 0 : static_cast<std::size_t>(std::count(path.begin(), path.end(), '/'));
}
std::size_t prefix_end(std::string_view parent, std::string_view child)
{
    if (parent.size() == 3) return (std::min)(std::size_t{3}, child.size());
    std::size_t end = 2;
    for (std::size_t count = 0; count < depth(parent); ++count) {
        end = child.find('/', end + 1);
        if (end == child.npos) return child.size();
    }
    return end;
}
}
std::string guest_path(std::string_view path)
{
    if (path.size() < 3 || fold(path[0]) < 'A' || fold(path[0]) > 'Z' || path[1] != ':' ||
        (path[2] != '/' && path[2] != '\\')) throw std::invalid_argument("Expected an absolute guest drive path");
    std::string result{fold(path[0]), ':', '/'};
    for (std::size_t begin = 3; begin < path.size();) {
        auto end = path.find_first_of("/\\", begin);
        if (end == std::string_view::npos) end = path.size();
        const auto part = path.substr(begin, end - begin);
        if (part == "..") {
            if (result.size() == 3) throw std::invalid_argument("Guest path escapes its drive root");
            const auto separator = result.find_last_of('/');
            result.resize(separator < 3 ? 3 : separator);
        } else if (!part.empty() && part != ".") {
            for (unsigned char value : part)
                if (value < 32 || value == ':' || value == '*' || value == '?' || value == '"' ||
                    value == '<' || value == '>' || value == '|') throw std::invalid_argument("Invalid guest path component");
            if (part.back() == '.' || part.back() == ' ') throw std::invalid_argument("Invalid guest path suffix");
            if (result.size() > 3) result += '/';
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
