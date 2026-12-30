#pragma once
#include <cstdint>
#include <cstring>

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
    required = 0;
    if (kind == 73) {
        if (source_bytes % 32) return invalid_data;
        required = source_bytes / 32 * 24;
        if (capacity < required) return mismatch;
        for (std::uint32_t index = 0; index < source_bytes / 32; ++index) {
            auto* target = static_cast<unsigned char*>(destination) + index * 24;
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
        required = 8 + nodes * 12;
        std::memcpy(destination, source, 8);
        for (std::uint32_t node = 0; node < nodes; ++node)
            processor_affinity32(static_cast<unsigned char*>(destination) + 8 + node * 12, source + 8 + node * 16);
    } else if (kind == 107) {
        for (unsigned pass = 0; pass < 2; ++pass) {
            std::uint32_t target_offset = 0;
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
                if (pass) {
                    auto* target = static_cast<unsigned char*>(destination) + target_offset;
                    std::memcpy(target, record, prefix);
                    std::memcpy(target + 4, &target_bytes, sizeof(target_bytes));
                    for (std::uint32_t index = 0; index < count; ++index) {
                        auto* entry = target + prefix + index * guest_stride;
                        const auto* original = record + prefix + index * native_stride;
                        if (relationship == 4) std::memcpy(entry, original, 44);
                        else processor_affinity32(entry, original);
                    }
                }
                target_offset += target_bytes;
                offset += bytes;
            }
            required = target_offset;
            if (capacity < required) return mismatch;
        }
    } else return 0xc0000003u;

    return 0;
}
}
