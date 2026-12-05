// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstdint>

namespace wani::host {
// The caller validates complete ranges and synchronizes guest mapping changes.
// These helpers catch late page faults only in the specified guest operands.
NTSTATUS read_guest_bytes(void* output, const void* guest, std::size_t bytes);
NTSTATUS write_guest_bytes(void* guest, const void* input, std::size_t bytes);
NTSTATUS copy_guest_bytes(void* destination, const void* source, std::size_t bytes);
NTSTATUS fill_guest_bytes(void* guest, unsigned char value, std::size_t bytes);
NTSTATUS compare_guest_word(std::uintptr_t guest, std::uint64_t expected,
    std::uint32_t bytes, bool& matches);
}
