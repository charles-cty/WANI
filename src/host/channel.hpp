// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "result.hpp"
#include <memory>

namespace wani::host {
struct NativeAccess;
class Object;

class InputRead {
public:
    InputRead(std::uint32_t capacity, std::uint32_t mode, bool redirected, bool console);
    ~InputRead();
    InputRead(const InputRead&) = delete;
    InputRead& operator=(const InputRead&) = delete;
    FileResult poll(void* buffer, std::uint32_t capacity, std::uint32_t mode);
private:
    struct State;
    std::unique_ptr<State> state_;
};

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
FileResult stdin_file_position(bool redirected, void* buffer);
FileResult read_stdin_at(bool redirected, std::uint64_t offset, void* buffer, std::uint32_t length);
FileResult stdin_read_only_section(bool redirected, std::uint64_t requested, std::uint32_t available, Object& section);
FileResult stream_kind(std::uint32_t stream);
FileResult query_terminal(std::uint32_t stream, std::uint32_t kind, void* buffer);
FileResult set_terminal_attributes(std::uint32_t stream, std::uint16_t attributes);
FileResult set_terminal_mode(std::uint32_t stream, std::uint32_t mode);
}
