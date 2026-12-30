// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <memory>
#include <vector>
#include <filesystem>
#include <string_view>
#include "common/guest_abi.h"
#include "cancellation.hpp"

namespace wani::host {
class Object;
std::string utf8(std::u16string_view value);
bool split_command_line(const std::u16string& command, std::vector<char>& arguments, std::uint32_t& count);
struct ProcessGroupStats {
    std::uint64_t memory_limit, peak_memory;
    std::uint32_t total_processes, active_processes;
};
class ProcessGroup {
public:
    ProcessGroup(std::uint64_t memory_bytes, std::uint32_t processes);
    ~ProcessGroup();
    void* native_handle() const;
    ProcessGroupStats statistics() const;
private:
    struct State;
    std::unique_ptr<State> state_;
};
enum class ExecutionBackend { wasm, native_pe };
struct CompiledGuest {
    std::uint32_t address_bits;
    std::vector<unsigned char> artifact;
    bool creates_processes = false;
    ExecutionBackend backend = ExecutionBackend::wasm;
};
CompiledGuest compile_aot(const std::vector<unsigned char>& module, std::uint32_t timeout_ms, bool code_module = false,
    std::shared_ptr<Cancellation> cancellation = nullptr, std::shared_ptr<ProcessGroup> group = nullptr);
class TranslationCompiler {
public:
    TranslationCompiler(const std::filesystem::path& compiler, const std::filesystem::path& model,
        const std::filesystem::path& cache, std::uint32_t address_bits, std::shared_ptr<Cancellation> cancellation = nullptr,
        std::shared_ptr<ProcessGroup> group = nullptr);
    ~TranslationCompiler();
    std::vector<unsigned char> compile(const unsigned char* request, std::uint32_t request_bytes, std::uint32_t timeout_ms);
    std::vector<unsigned char> compile_image(const std::vector<unsigned char>& image, std::string_view name,
        std::uint32_t timeout_ms);
private:
    std::vector<unsigned char> response();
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
class ConsoleEvents {
public:
    ConsoleEvents();
    ~ConsoleEvents();
    ConsoleEvents(const ConsoleEvents&) = delete;
    ConsoleEvents& operator=(const ConsoleEvents&) = delete;
    void transfer(void* process, std::uint64_t (&events)[2]) const;
    static bool broadcast(std::uint32_t event);
private:
    struct State;
    std::unique_ptr<State> state_;
};
// Owns the worker, its channels, resource limits, and deadline cancellation.
class Worker {
public:
    explicit Worker(std::uint32_t timeout_ms, std::uint32_t address_bits = 64,
        std::shared_ptr<Cancellation> cancellation = nullptr, std::shared_ptr<ProcessGroup> group = nullptr,
        const std::filesystem::path& native_image = {});
    ~Worker();
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;
    bool receive(void* buffer, std::uint32_t length) const;
    bool send(const void* buffer, std::uint32_t length) const;
    const Object& async_event(std::uint64_t& handle) const;
    void console_events(std::uint64_t (&events)[2]) const;
    std::uint32_t grant_wait(const Object& object, std::uint32_t kind, std::uint64_t& handle) const;
    std::uint32_t grant_section(const Object& section, bool writable, std::uint64_t& worker_handle) const;
    void grant_trace(const std::filesystem::path& path, std::uint64_t& worker_handle) const;
    bool expired() const noexcept;
    std::uint32_t wait() const;
    std::uint32_t process_id() const;
    void terminate(std::uint32_t code) const;
    void bind_service_thread();
private:
    struct State;
    std::unique_ptr<State> state_;
};
}
