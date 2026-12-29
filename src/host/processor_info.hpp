#pragma once
#include <cstdint>
#include <cstring>
#include <vector>

namespace wani::host {
template<class Value>
Value processor_field(const unsigned char* source)
{
    Value value;
    std::memcpy(&value, source, sizeof(value));
    return value;
}

inline void processor_affinity32(unsigned char* destination, const unsigned char* source)
{
    std::memcpy(destination, source, 4);
    std::memcpy(destination + 4, source + 8, 8);
}

inline std::uint32_t processor_info32(std::uint32_t kind, const unsigned char* source,
    std::uint32_t source_bytes, void* destination, std::uint32_t capacity, std::uint32_t& required)
{
    constexpr std::uint32_t mismatch = 0xc0000004u, invalid_data = 0xc000003eu;
    std::vector<unsigned char> converted;
    required = 0;
    if (kind == 73) {
        if (source_bytes % 32) return invalid_data;
        converted.resize(source_bytes / 32 * 24);
        for (std::uint32_t index = 0; index < source_bytes / 32; ++index) {
            auto* target = converted.data() + index * 24;
            const auto* record = source + index * 32;
            std::memcpy(target, record, 4);
            std::memcpy(target + 4, record + 8, 4);
            std::memcpy(target + 8, record + 16, 16);
        }
    } else if (kind == 55) {
        required = 4;
        if (source_bytes < 4) return invalid_data;
        const auto highest = processor_field<std::uint32_t>(source);
        if (capacity < 4) return mismatch;
        if (highest > (UINT32_MAX - 8) / 16 - 1) return invalid_data;
        const auto nodes = highest + 1;
        if (source_bytes < 8 + nodes * 16) return invalid_data;
        if (capacity < 8 + nodes * 12) {
            std::memcpy(destination, source, 4);
            return 0;
        }
        converted.resize(8 + nodes * 12);
        std::memcpy(converted.data(), source, 8);
        for (std::uint32_t node = 0; node < nodes; ++node)
            processor_affinity32(converted.data() + 8 + node * 12, source + 8 + node * 16);
    } else if (kind == 107) {
        for (std::uint32_t offset = 0; offset < source_bytes;) {
            if (source_bytes - offset < 8) return invalid_data;
            const auto* record = source + offset;
            const auto relationship = processor_field<std::uint32_t>(record);
            const auto bytes = processor_field<std::uint32_t>(record + 4);
            if (bytes < 8 || bytes > source_bytes - offset) return invalid_data;
            std::uint32_t prefix = 32, native_stride = 16, guest_stride = 12;
            switch (relationship) {
            case 0:
            case 1:
            case 3:
            case 5:
            case 6:
            case 7:
                break;
            case 2:
                prefix = 40;
                break;
            case 4:
                native_stride = 48;
                guest_stride = 44;
                break;
            default:
                return 0xc00000bbu;
            }
            if (bytes < prefix || (bytes - prefix) % native_stride) return invalid_data;
            const auto count = (bytes - prefix) / native_stride;
            const auto target_bytes = prefix + count * guest_stride;
            const auto target_offset = converted.size();
            converted.resize(target_offset + target_bytes);
            auto* target = converted.data() + target_offset;
            std::memcpy(target, record, prefix);
            std::memcpy(target + 4, &target_bytes, sizeof(target_bytes));
            for (std::uint32_t index = 0; index < count; ++index) {
                auto* entry = target + prefix + index * guest_stride;
                const auto* original = record + prefix + index * native_stride;
                if (relationship == 4) std::memcpy(entry, original, 44);
                else processor_affinity32(entry, original);
            }
            offset += bytes;
        }
    } else return 0xc0000003u;

    required = static_cast<std::uint32_t>(converted.size());
    if (capacity < required) return mismatch;
    if (required) std::memcpy(destination, converted.data(), required);
    return 0;
}
}
