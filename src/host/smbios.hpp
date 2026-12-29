#pragma once
#include <cstddef>
#include <cstdint>

namespace wani::host {
namespace detail {
inline void scrub_smbios_string(unsigned char* strings_start, unsigned char* end, unsigned index,
    const std::uint8_t* seed, std::uint32_t salt)
{
    if (!index || strings_start >= end) return;
    unsigned char* cursor = strings_start;
    for (unsigned current = 1; cursor < end && *cursor; ++current) {
        unsigned char* next = cursor;
        while (next < end && *next) ++next;
        if (current == index) {
            static const char hex[] = "0123456789ABCDEF";
            for (std::size_t position = 0; position < static_cast<std::size_t>(next - cursor); ++position) {
                const auto value = static_cast<unsigned>(seed[(position + salt) & 15u] ^
                    static_cast<std::uint8_t>(position * 31u + salt));
                cursor[position] = static_cast<unsigned char>(hex[value & 15u]);
            }
            return;
        }
        cursor = next + 1;
    }
}
}

inline void sanitize_smbios(unsigned char* table, std::size_t bytes, const std::uint8_t* seed)
{
    if (!seed || bytes < 12) return;
    unsigned char* cursor = table + 8;
    unsigned char* const end = table + bytes;
    std::uint32_t instance = 0;
    while (static_cast<std::size_t>(end - cursor) >= 4) {
        const unsigned type = cursor[0];
        const unsigned length = cursor[1];
        if (length < 4 || length > static_cast<std::size_t>(end - cursor)) break;
        unsigned char* strings = cursor + length;
        unsigned char* next = strings;
        while (static_cast<std::size_t>(end - next) >= 2 && !(next[0] == 0 && next[1] == 0)) ++next;
        if (static_cast<std::size_t>(end - next) < 2) break;
        const auto scrub_field = [&](unsigned offset, std::uint32_t salt) {
            if (offset < length) detail::scrub_smbios_string(strings, next, cursor[offset], seed, salt);
        };
        switch (type) {
        case 1:
            if (length >= 24) {
                for (unsigned index = 0; index < 16; ++index) cursor[8 + index] = seed[index];
                cursor[14] = static_cast<unsigned char>((cursor[14] & 0x0fu) | 0x40u);
                cursor[16] = static_cast<unsigned char>((cursor[16] & 0x3fu) | 0x80u);
            }
            scrub_field(7, 11u);
            break;
        case 2:
            scrub_field(7, 23u);
            scrub_field(8, 29u);
            break;
        case 3:
            scrub_field(7, 37u);
            scrub_field(8, 41u);
            break;
        case 4:
            scrub_field(32, 43u + instance);
            scrub_field(33, 47u + instance);
            break;
        case 17:
            scrub_field(24, 53u + instance);
            scrub_field(25, 67u + instance);
            break;
        case 22:
            scrub_field(7, 71u + instance);
            if (length >= 18 && (cursor[16] || cursor[17])) {
                cursor[16] = static_cast<unsigned char>(seed[(instance + 7u) & 15u] | 1u);
                cursor[17] = seed[(instance + 8u) & 15u];
            }
            break;
        case 39:
            scrub_field(8, 73u + instance);
            scrub_field(9, 79u + instance);
            break;
        }
        ++instance;
        cursor = next + 2;
        if (type == 127) break;
    }
}
}
