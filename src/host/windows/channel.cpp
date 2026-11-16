// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include "native.hpp"
#include "nt_io.hpp"

namespace wani::host {
bool Channel::receive(void* buffer, std::uint32_t length) const
{
    return wani::receive(NativeAccess::input(*this), buffer, length);
}
bool Channel::send(const void* buffer, std::uint32_t length) const
{
    return wani::send(NativeAccess::output(*this), buffer, length);
}
}
