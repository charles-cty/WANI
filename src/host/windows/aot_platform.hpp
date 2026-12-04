// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>

namespace wani::host {
class GuestVm;
bool initialize_aot_platform();
}

// The first signature character is the result, then one character per
// parameter. i is i32, I is i64, p is a guest address, and x exits the guest.
struct WaniImport {
    const char* signature;
    const char* (*call)(wani::host::GuestVm&, const std::uint64_t*, std::uint32_t&);
};
using WaniImportLookup = const WaniImport* (*)(const unsigned char*, std::size_t);

extern "C" bool wani_aot_run(const unsigned char* artifact, std::size_t artifact_bytes,
    std::uint64_t fuel, std::size_t memory_bytes, std::uint32_t address_bits, wani::host::GuestVm* vm,
    WaniImportLookup find_import, std::uint32_t* exit_code, unsigned char* diagnostic, std::size_t diagnostic_bytes);
