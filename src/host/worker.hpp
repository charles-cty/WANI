// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "channel.hpp"

namespace wani::host {
bool initialize_worker(Channel& channel);
bool worker_modules_valid();
void destroy_worker();
[[noreturn]] void exit_worker(std::uint32_t status);
}
