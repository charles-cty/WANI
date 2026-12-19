// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>

namespace wani::host {
struct NativeAccess;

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
