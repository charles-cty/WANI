// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "result.hpp"

namespace wani::host {
struct NativeAccess;

// Borrowed process-lifetime endpoints, initialized by the host startup code.
class Channel {
public:
    bool receive(void* buffer, std::uint32_t length) const;
    bool send(const void* buffer, std::uint32_t length) const;
private:
    friend struct NativeAccess;
    std::uintptr_t input_ = 0, output_ = 0;
};
FileResult write_stream(std::uint32_t stream, const void* buffer, std::uint32_t length, std::uint32_t encoding);
FileResult read_stdin(void* buffer, std::uint32_t capacity, std::uint32_t mode, bool redirected, bool console);
FileResult stdin_kind(bool redirected, bool console);
FileResult stdin_file_standard(bool redirected, void* buffer);
FileResult stream_kind(std::uint32_t stream);
FileResult query_terminal(std::uint32_t stream, std::uint32_t kind, void* buffer);
}
