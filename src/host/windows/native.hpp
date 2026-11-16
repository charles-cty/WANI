// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/object.hpp"
#include "host/channel.hpp"
#include <windows.h>
#include <utility>

namespace wani::host {
struct NativeAccess {
    static void bind(Channel& channel, HANDLE input, HANDLE output) noexcept
    {
        channel.input_ = reinterpret_cast<std::uintptr_t>(input);
        channel.output_ = reinterpret_cast<std::uintptr_t>(output);
    }
    static HANDLE input(const Channel& channel) noexcept
    {
        return reinterpret_cast<HANDLE>(channel.input_);
    }
    static HANDLE output(const Channel& channel) noexcept
    {
        return reinterpret_cast<HANDLE>(channel.output_);
    }
    static HANDLE get(const Object& object) noexcept
    {
        return reinterpret_cast<HANDLE>(object.value_);
    }
    static Object adopt(HANDLE handle) noexcept
    {
        Object result;
        result.value_ = reinterpret_cast<std::uintptr_t>(handle);
        return result;
    }
};
}
