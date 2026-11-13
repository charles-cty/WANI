// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <winternl.h>
#include <cstdint>

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtReadFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
extern "C" __declspec(dllimport) NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PIO_APC_ROUTINE,
    PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);

namespace wani {
// Handles must be synchronous. A zero-byte transfer means the peer disconnected.
inline bool transfer(HANDLE handle, void* buffer, std::uint32_t length, bool writing)
{
    auto cursor = static_cast<unsigned char*>(buffer);
    while (length) {
        IO_STATUS_BLOCK io{};
        const auto status = writing ?
            NtWriteFile(handle, nullptr, nullptr, nullptr, &io, cursor, length, nullptr, nullptr) :
            NtReadFile(handle, nullptr, nullptr, nullptr, &io, cursor, length, nullptr, nullptr);
        if (status < 0 || status == 0x103 /* STATUS_PENDING */ || !io.Information || io.Information > length)
            return false;
        const auto transferred = static_cast<std::uint32_t>(io.Information);
        cursor += transferred;
        length -= transferred;
    }
    return true;
}
inline bool receive(HANDLE handle, void* buffer, std::uint32_t length)
{
    return transfer(handle, buffer, length, false);
}
inline bool send(HANDLE handle, const void* buffer, std::uint32_t length)
{
    return transfer(handle, const_cast<void*>(buffer), length, true);
}
}
