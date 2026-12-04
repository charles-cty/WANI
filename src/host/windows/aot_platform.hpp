// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>

namespace wani::host {
class GuestVm;
bool initialize_aot_platform();
}

extern "C" bool wani_aot_run(const unsigned char* artifact, std::size_t artifact_bytes,
    std::uint64_t fuel, std::size_t memory_bytes, std::uint32_t address_bits, wani::host::GuestVm* vm, std::uint32_t* exit_code,
    unsigned char* diagnostic, std::size_t diagnostic_bytes);
