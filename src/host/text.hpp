// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include "common/text_service.h"

namespace wani::host {
wani_text_result text_service(const void* input, std::uint32_t bytes,
    void* output, std::uint32_t capacity);
}
