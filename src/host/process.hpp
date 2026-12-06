// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <memory>
#include <vector>
#include <filesystem>
#include "common/guest_abi.h"

namespace wani::host {
class Object;
struct CompiledGuest {
    std::uint32_t address_bits;
    std::vector<unsigned char> artifact;
};
CompiledGuest compile_aot(const std::vector<unsigned char>& module, std::uint32_t timeout_ms, bool code_module = false);
class TranslationCompiler {
public:
    TranslationCompiler(const std::filesystem::path& compiler, const std::filesystem::path& model,
        const std::filesystem::path& cache, std::uint32_t address_bits);
    ~TranslationCompiler();
    std::vector<unsigned char> compile(const unsigned char* request, std::uint32_t request_bytes, std::uint32_t timeout_ms);
private:
    struct State;
    std::unique_ptr<State> state_;
};
std::uint32_t random_bytes(void* buffer, std::uint32_t length);
std::uint32_t display_time_zone(bool dynamic, wani_time_zone& result);
std::uint32_t lookup_time_zone(std::uint32_t kind, std::uint32_t index_or_year, const wani_time_zone& zone, void* result);
std::uint32_t convert_calendar(std::uint32_t mode, const wani_calendar_time& input,
    const wani_time_zone& zone, wani_calendar_time& result);
std::uint32_t convert_code_page(std::uint32_t encoding, const void* source, std::uint32_t source_bytes,
    void* destination, std::uint32_t capacity, std::uint32_t& result_bytes);
// Owns the worker, its channels, resource limits, and deadline cancellation.
class Worker {
public:
    explicit Worker(std::uint32_t timeout_ms, std::uint32_t address_bits = 64);
    ~Worker();
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;
    bool receive(void* buffer, std::uint32_t length) const;
    bool send(const void* buffer, std::uint32_t length) const;
    std::uint32_t grant_read_only_section(const Object& section, std::uint64_t& worker_handle) const;
    bool expired() const noexcept;
    std::uint32_t wait() const;
private:
    struct State;
    std::unique_ptr<State> state_;
};
}
