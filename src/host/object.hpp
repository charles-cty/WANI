// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <string_view>

namespace wani::host {
struct NativeAccess;
bool equal_names(std::u16string_view left, std::u16string_view right, bool ignore_case);
// Both clocks use 100 ns units. UTC starts at 1601-01-01.
std::uint64_t utc_ticks();
std::uint64_t monotonic_ticks();

// An owned host object. Only the selected host implementation can interpret it.
class Object {
public:
    Object() = default;
    ~Object();
    Object(const Object&) = delete;
    Object& operator=(const Object&) = delete;
    Object(Object&& other) noexcept;
    Object& operator=(Object&& other) noexcept;
    void reset() noexcept;
private:
    friend struct NativeAccess;
    std::uintptr_t value_ = 0;
};
std::uint32_t create_shared_section(std::uint32_t bytes, bool writable, Object& section);
}
