// SPDX-License-Identifier: Apache-2.0
#include "native.hpp"
#include <winternl.h>

namespace wani::host {
bool equal_names(std::u16string_view left, std::u16string_view right, bool ignore_case)
{
    return CompareStringOrdinal(reinterpret_cast<const wchar_t*>(left.data()), static_cast<int>(left.size()),
        reinterpret_cast<const wchar_t*>(right.data()), static_cast<int>(right.size()), ignore_case) == CSTR_EQUAL;
}

std::uint64_t monotonic_ticks() { return GetTickCount64() * 10000; }

std::uint64_t utc_ticks()
{
    FILETIME time;
    GetSystemTimePreciseAsFileTime(&time);
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}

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
