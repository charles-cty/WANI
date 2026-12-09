// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "process.hpp"
#include <filesystem>
#include <string>

namespace wani::host {
enum class CachePolicy { automatic, off, require };
struct AotOptions {
    CachePolicy policy = CachePolicy::automatic;
    std::filesystem::path directory;
    std::filesystem::path metrics;
};
struct RunMetrics {
    std::string cache = "off";
    double module_ms = 0, prepare_ms = 0, compile_ms = 0, worker_ms = 0;
    std::size_t artifact_bytes = 0;
    std::uint32_t address_bits = 0;
};
CompiledGuest prepare_aot(const std::vector<unsigned char>& module, const AotOptions& options,
    RunMetrics& metrics, std::uint32_t timeout_ms = 30000,
    std::shared_ptr<Cancellation> cancellation = nullptr, std::shared_ptr<ProcessGroup> group = nullptr);
void write_metrics(const std::filesystem::path& path, const RunMetrics& metrics);
std::string file_sha256(const std::filesystem::path& path);
}
