#include "host/smbios.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void append_record(std::vector<unsigned char>& table, unsigned char type, unsigned char length,
    unsigned serial_offset, unsigned asset_offset)
{
    const auto start = table.size();
    table.resize(start + length);
    table[start] = type;
    table[start + 1] = length;
    table[start + serial_offset] = 1;
    if (asset_offset) table[start + asset_offset] = 2;
    const char serial[] = "HOST-SERIAL";
    const char asset[] = "HOST-ASSET";
    const char vendor[] = "Vendor";
    table.insert(table.end(), serial, serial + sizeof(serial));
    if (asset_offset) table.insert(table.end(), asset, asset + sizeof(asset));
    table.insert(table.end(), vendor, vendor + sizeof(vendor));
    table.push_back(0);
}

std::vector<unsigned char> fixture()
{
    std::vector<unsigned char> table(8);
    table[1] = 3;
    table[2] = 6;
    append_record(table, 1, 24, 7, 0);
    append_record(table, 2, 9, 7, 8);
    append_record(table, 3, 9, 7, 8);
    append_record(table, 4, 34, 32, 33);
    append_record(table, 17, 26, 24, 25);
    append_record(table, 22, 8, 7, 0);
    append_record(table, 39, 10, 8, 9);
    append_record(table, 1, 8, 7, 0);
    append_record(table, 2, 8, 7, 0);
    append_record(table, 4, 33, 32, 0);
    append_record(table, 17, 25, 24, 0);
    append_record(table, 39, 9, 8, 0);
    table.insert(table.end(), {127, 4, 0, 0, 0, 0});
    const auto length = static_cast<std::uint32_t>(table.size() - 8);
    std::memcpy(table.data() + 4, &length, sizeof(length));
    return table;
}

void identities()
{
    const auto original = fixture();
    auto first = original;
    auto repeated = original;
    auto other = original;
    std::array<std::uint8_t, 16> seed{};
    wani::host::sanitize_smbios(first.data(), first.size(), seed.data());
    wani::host::sanitize_smbios(repeated.data(), repeated.size(), seed.data());
    seed.fill(0xff);
    wani::host::sanitize_smbios(other.data(), other.size(), seed.data());
    require(first == repeated, "Same namespace changed SMBIOS identities");
    require(first != other, "Different namespaces kept the same SMBIOS identities");
    require(std::equal(original.begin(), original.begin() + 8, first.begin()), "Raw SMBIOS header changed");
    const char host[] = "HOST-";
    require(std::search(first.begin(), first.end(), host, host + sizeof(host) - 1) == first.end(),
        "SMBIOS serial or asset tag reached the guest");
    const char vendor[] = "Vendor";
    require(std::search(first.begin(), first.end(), vendor, vendor + sizeof(vendor)) != first.end(),
        "SMBIOS vendor changed");
    for (std::size_t offset = 0; offset < original.size(); ++offset) {
        if (offset >= 16 && offset < 32) continue;
        require(original[offset] || !first[offset], "SMBIOS terminator or zero field changed");
    }
}

void bounds()
{
    const auto original = fixture();
    const std::array<std::uint8_t, 16> seed{};
    for (std::size_t length = 0; length <= original.size(); ++length) {
        auto table = original;
        wani::host::sanitize_smbios(table.data(), length, seed.data());
        require(std::equal(original.begin() + length, original.end(), table.begin() + length),
            "SMBIOS sanitizer wrote past the returned data");
        std::vector<unsigned char> truncated(original.begin(), original.begin() + length);
        wani::host::sanitize_smbios(truncated.data(), truncated.size(), seed.data());
        require(std::equal(truncated.begin(), truncated.end(), table.begin()),
            "SMBIOS sanitizer read past the returned data");
    }
    std::vector<unsigned char> battery(8);
    append_record(battery, 22, 26, 7, 0);
    battery[24] = 0x34;
    battery[25] = 0x12;
    wani::host::sanitize_smbios(battery.data(), battery.size(), seed.data());
    require(battery[24] != 0x34 || battery[25] != 0x12, "SBDS battery serial reached the guest");
    auto table = original;
    wani::host::sanitize_smbios(table.data(), table.size(), nullptr);
    require(table == original, "Missing seed changed SMBIOS data");
    table[9] = 3;
    auto malformed = table;
    wani::host::sanitize_smbios(malformed.data(), malformed.size(), seed.data());
    require(malformed == table, "Invalid SMBIOS record was changed");
    table[9] = 24;
    table[15] = 255;
    wani::host::sanitize_smbios(table.data(), table.size(), seed.data());
}
}

int main()
{
    try {
        identities();
        bounds();
        std::cout << "SMBIOS identity tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
