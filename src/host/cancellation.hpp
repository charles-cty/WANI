// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <atomic>
#include <cstdint>

namespace wani::host {
class Cancellation {
public:
    void cancel(std::uint32_t code = 0xc0000120u)
    {
        std::uint64_t expected = 0;
        state_.compare_exchange_strong(expected, (std::uint64_t{1} << 32) | code);
    }
    bool cancelled() const { return state_.load() != 0; }
    std::uint32_t code() const { return static_cast<std::uint32_t>(state_.load()); }
private:
    std::atomic<std::uint64_t> state_{0};
};
}
