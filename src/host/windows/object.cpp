// SPDX-License-Identifier: Apache-2.0
#include "native.hpp"
#include <winternl.h>

namespace wani::host {
std::uint32_t create_shared_section(std::uint32_t bytes, bool writable, Object& section)
{
    const auto handle = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, writable ? PAGE_READWRITE : PAGE_READONLY,
        0, bytes, nullptr);
    if (!handle) return 0xc0000017u;
    section = NativeAccess::adopt(handle);
    return 0;
}

Object::~Object() { reset(); }
Object::Object(Object&& other) noexcept : value_(std::exchange(other.value_, 0)) {}
Object& Object::operator=(Object&& other) noexcept
{
    if (this != &other) {
        reset();
        value_ = std::exchange(other.value_, 0);
    }
    return *this;
}
void Object::reset() noexcept
{
    if (value_) NtClose(reinterpret_cast<HANDLE>(std::exchange(value_, 0)));
}
}
