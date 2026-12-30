#include "host/processor_info.hpp"
#include <array>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool condition)
{
    if (!condition) throw std::runtime_error("Processor ABI conversion differs");
}

template<class Value, std::size_t Size>
void field(std::array<unsigned char, Size>& data, std::size_t offset, Value value)
{
    std::memcpy(data.data() + offset, &value, sizeof(value));
}

void legacy()
{
    std::array<unsigned char, 32> source{};
    field(source, 0, UINT64_C(0x1122334455667788));
    field(source, 8, UINT32_C(2));
    for (unsigned index = 16; index < source.size(); ++index) source[index] = static_cast<unsigned char>(index);
    std::array<unsigned char, 32> target;
    target.fill(0xa5);
    std::uint32_t required = 0;
    require(wani::host::processor_info32(73, source.data(), 32, nullptr, 0, required) == 0xc0000004u && required == 24);
    require(wani::host::processor_info32(73, source.data(), 32, target.data(), 23, required) == 0xc0000004u && target[0] == 0xa5);
    require(!wani::host::processor_info32(73, source.data(), 32, target.data(), 32, required));
    require(required == 24 && wani::host::processor_field<std::uint32_t>(target.data()) == 0x55667788u);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 4) == 2);
    require(!std::memcmp(target.data() + 8, source.data() + 16, 16) && target[24] == 0xa5);
    require(wani::host::processor_info32(73, source.data(), 31, target.data(), 32, required) == 0xc000003eu);
}

void numa()
{
    std::array<unsigned char, 40> source{};
    field(source, 0, UINT32_C(1));
    field(source, 8, UINT64_C(0x100000001));
    field(source, 16, UINT16_C(3));
    field(source, 24, UINT64_C(0x800000002));
    field(source, 32, UINT16_C(5));
    std::array<unsigned char, 40> target;
    target.fill(0xa5);
    std::uint32_t required = 0;
    require(wani::host::processor_info32(55, source.data(), 40, nullptr, 0, required) == 0xc0000004u && required == 4);
    require(!wani::host::processor_info32(55, source.data(), 40, target.data(), 4, required) && required == 4);
    require(wani::host::processor_field<std::uint32_t>(target.data()) == 1 && target[4] == 0xa5);
    require(!wani::host::processor_info32(55, source.data(), 40, target.data(), 40, required));
    require(required == 32 && target[32] == 0xa5);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 8) == 1);
    require(wani::host::processor_field<std::uint16_t>(target.data() + 12) == 3);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 20) == 2);
    require(wani::host::processor_field<std::uint16_t>(target.data() + 24) == 5);
}

void extended()
{
    for (std::uint32_t relationship = 0; relationship < 8; ++relationship) {
        std::array<unsigned char, 160> source{};
        const std::uint32_t prefix = relationship == 2 ? 40u : 32u;
        const std::uint32_t native_stride = relationship == 4 ? 48u : 16u;
        const std::uint32_t guest_stride = relationship == 4 ? 44u : 12u;
        const std::uint32_t source_bytes = prefix + 2 * native_stride;
        field(source, 0, relationship);
        field(source, 4, source_bytes);
        for (unsigned index = 8; index < prefix; ++index) source[index] = static_cast<unsigned char>(index);
        if (relationship == 4) {
            field(source, 8, UINT16_C(2));
            field(source, 10, UINT16_C(2));
        } else field(source, prefix - 2, UINT16_C(2));
        for (std::uint32_t index = 0; index < 2; ++index) {
            const auto offset = prefix + index * native_stride;
            if (relationship == 4) {
                source[offset] = 64;
                source[offset + 1] = 12;
                field(source, offset + 40, UINT64_C(0x100000001) << index);
            } else {
                field(source, offset, UINT64_C(0x100000001) << index);
                field(source, offset + 8, static_cast<std::uint16_t>(index + 3));
            }
        }
        std::array<unsigned char, 160> target;
        target.fill(0xa5);
        std::uint32_t required = 0;
        const auto target_bytes = prefix + 2 * guest_stride;
        require(wani::host::processor_info32(107, source.data(), source_bytes, nullptr, 0, required) == 0xc0000004u && required == target_bytes);
        require(!wani::host::processor_info32(107, source.data(), source_bytes, target.data(), 160, required));
        require(required == target_bytes && target[target_bytes] == 0xa5);
        require(wani::host::processor_field<std::uint32_t>(target.data()) == relationship);
        require(wani::host::processor_field<std::uint32_t>(target.data() + 4) == target_bytes);
        require(!std::memcmp(target.data() + 8, source.data() + 8, prefix - 8));
        for (std::uint32_t index = 0; index < 2; ++index) {
            const auto offset = prefix + index * guest_stride;
            if (relationship == 4) {
                require(target[offset] == 64 && target[offset + 1] == 12);
                require(wani::host::processor_field<std::uint32_t>(target.data() + offset + 40) == (1u << index));
            } else {
                require(wani::host::processor_field<std::uint32_t>(target.data() + offset) == (1u << index));
                require(wani::host::processor_field<std::uint16_t>(target.data() + offset + 4) == index + 3);
            }
        }
        field(source, 4, UINT32_C(0));
        require(wani::host::processor_info32(107, source.data(), source_bytes, target.data(), 160, required) == 0xc000003eu);
    }
}

void multiple_records()
{
    std::array<unsigned char, 96> source{};
    field(source, 0, UINT32_C(0));
    field(source, 4, UINT32_C(48));
    field(source, 32, UINT64_C(0x100000001));
    field(source, 48, UINT32_C(1));
    field(source, 52, UINT32_C(48));
    field(source, 80, UINT64_C(0x200000002));
    std::array<unsigned char, 96> target;
    target.fill(0xa5);
    std::uint32_t required = 0;
    require(wani::host::processor_info32(107, source.data(), 96, nullptr, 0, required) == 0xc0000004u && required == 88);
    require(wani::host::processor_info32(107, source.data(), 96, target.data(), 87, required) == 0xc0000004u);
    for (auto value : target) require(value == 0xa5);
    require(!wani::host::processor_info32(107, source.data(), 96, target.data(), 88, required));
    require(required == 88 && target[88] == 0xa5);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 4) == 44);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 32) == 1);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 44) == 1);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 48) == 44);
    require(wani::host::processor_field<std::uint32_t>(target.data() + 76) == 2);
    target.fill(0xa5);
    field(source, 52, UINT32_C(0));
    require(wani::host::processor_info32(107, source.data(), 96, target.data(), 96, required) == 0xc000003eu);
    for (auto value : target) require(value == 0xa5);
    require(!wani::host::processor_info32(107, nullptr, 0, nullptr, 0, required) && !required);
}
}

int main()
{
    try {
        legacy();
        numa();
        extended();
        multiple_records();
        std::cout << "Processor ABI tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
