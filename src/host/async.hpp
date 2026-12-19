// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "files.hpp"

namespace wani::host {
// One native completion port serves the disk opens in a process family.
class AsyncPort {
public:
    AsyncPort();
    ~AsyncPort();
    std::uint32_t attach(const File& file);
private:
    struct State;
    std::unique_ptr<State> state_;
};

class AsyncTransfer {
public:
    AsyncTransfer(const File& file, const Object& event, std::uint32_t length);
    ~AsyncTransfer();
    std::uint32_t start(const void* input, std::uint64_t offset);
    FileResult finish(bool cancel, void* output);
private:
    struct State;
    std::unique_ptr<State> state_;
};
}
