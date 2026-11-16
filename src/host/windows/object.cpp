// SPDX-License-Identifier: Apache-2.0
#include "native.hpp"
#include <winternl.h>

namespace wani::host {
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
