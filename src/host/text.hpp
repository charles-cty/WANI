// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include "common/text_service.h"
#include "common/machine.h"

namespace wani::host {
wani_text_result text_service(const void* input, std::uint32_t bytes,
    void* output, std::uint32_t capacity, const wani_machine* machine = nullptr);
std::uint32_t profile_text(std::uint32_t encoding, std::uint32_t code_page,
    const void* source, std::uint32_t bytes, void* output, std::uint32_t capacity, std::uint32_t& written);
}
