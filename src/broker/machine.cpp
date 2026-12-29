#include "machine.hpp"
#include <charconv>
#include <fstream>
#include <istream>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string_view>

namespace wani {
namespace {
std::string_view trim(std::string_view value)
{
    const auto first = value.find_first_not_of(" \t\r");
    return first == value.npos ? std::string_view{} : value.substr(first, value.find_last_not_of(" \t\r") - first + 1);
}
void field_error(const char* key)
{
    throw std::invalid_argument(std::string("Unsupported machine property: ") + key);
}
bool in_range(std::uint32_t value, std::uint32_t minimum, std::uint32_t maximum)
{
    return value >= minimum && value <= maximum;
}
bool valid_ipv4(std::string_view text)
{
    unsigned octets = 0;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const auto dot = text.find('.', pos);
        const auto part = dot == text.npos ? text.substr(pos) : text.substr(pos, dot - pos);
        if (part.empty() || part.size() > 3) return false;
        unsigned value = 0;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || value > 255) return false;
        ++octets;
        if (dot == text.npos) break;
        pos = dot + 1;
    }
    return octets == 4;
}
bool valid_mac(std::string_view text)
{
    if (text == "auto") return true;
    if (text.size() != 17) return false;
    for (std::size_t i = 0; i < 17; ++i) {
        if ((i % 3) == 2) {
            if (text[i] != '-') return false;
        } else {
            const char c = text[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
    }
    return true;
}
}

void validate_machine(const MachineProfile& profile, bool supported)
{
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) \
    if (supported && !in_range(profile.name, minimum, maximum)) field_error(key);
#define WANI_MACHINE_STRING(name, key, value, capacity) \
    if (profile.name.empty() || profile.name.size() >= capacity || \
        profile.name.find_first_of("\r\n\0", 0, 3) != std::string::npos || \
        profile.name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_. ") != std::string::npos) field_error(key);
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
    if (supported && profile.processors && profile.numa_nodes > profile.processors) field_error("processor.numa_nodes");
    if (profile.computer_name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos)
        field_error("identity.computer");
    if (profile.storage_identity != "backing" && profile.storage_identity != "scoped") field_error("storage.identity");
    if (profile.identity_namespace != "session" && (profile.identity_namespace.size() != 32 ||
        profile.identity_namespace.find_first_not_of("0123456789abcdef") != std::string::npos)) field_error("storage.namespace");
    if (profile.storage_identity == "backing" && profile.identity_namespace != "session") field_error("storage.namespace requires scoped identity");
    if (!valid_ipv4(profile.network_ip)) field_error("network.ip");
    if (!valid_ipv4(profile.network_dns)) field_error("network.dns");
    if (!valid_mac(profile.network_mac)) field_error("network.mac");
}

MachineProfile read_machine(std::istream& input)
{
    MachineProfile profile;
    std::set<std::string> seen;
    std::string line;
    std::size_t total = 0;
    bool header = false;
    while (input.peek() != std::char_traits<char>::eof()) {
        line.clear();
        char character;
        while (input.get(character)) {
            if (++total > 65536) throw std::invalid_argument("Machine profile exceeds 64 KiB");
            if (character == '\n') break;
            line += character;
        }
        const auto text = trim(line);
        if (text.empty() || text.front() == '#') continue;
        if (!header) {
            if (text != "WANI-MACHINE 1") throw std::invalid_argument("Expected WANI-MACHINE 1");
            header = true;
            continue;
        }
        const auto separator = text.find('=');
        if (separator == text.npos) throw std::invalid_argument("Expected machine property=value");
        const auto key = trim(text.substr(0, separator));
        const auto value = trim(text.substr(separator + 1));
        if (!seen.emplace(key).second) throw std::invalid_argument("Duplicate machine property: " + std::string(key));
        bool found = false;
#define WANI_MACHINE_UINT(name, property, initial, minimum, maximum) \
        if (key == property) { \
            if (value.empty()) field_error(property); \
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(), profile.name); \
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) field_error(property); \
            found = true; \
        }
#define WANI_MACHINE_STRING(name, property, initial, capacity) \
        if (key == property) { profile.name = value; found = true; }
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
        if (!found) throw std::invalid_argument("Unknown machine property: " + std::string(key));
    }
    if (!header || input.bad()) throw std::invalid_argument("Cannot read machine profile");
    validate_machine(profile, false);
    return profile;
}

MachineProfile load_machine(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open machine profile");
    return read_machine(input);
}

void write_machine(std::ostream& output, const MachineProfile& profile)
{
    output << "WANI-MACHINE 1\n";
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) output << key << '=' << profile.name << '\n';
#define WANI_MACHINE_STRING(name, key, value, capacity) output << key << '=' << profile.name << '\n';
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
    if (!output) throw std::runtime_error("Cannot write machine profile");
}

void diff_machine(std::ostream& output, const MachineProfile& left, const MachineProfile& right)
{
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) \
    if (left.name != right.name) output << key << ": " << left.name << " -> " << right.name << '\n';
#define WANI_MACHINE_STRING(name, key, value, capacity) WANI_MACHINE_UINT(name, key, value, 0, 0)
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
}
}
