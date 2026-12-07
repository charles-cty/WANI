// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <filesystem>
#include <vector>
#include "host/aot_cache.hpp"
#include "namespace.hpp"

namespace wani {
struct Limits {
    host::AotOptions aot;
    std::vector<Mount> mounts;
    std::string current_directory = "C:/";
    std::uint32_t memory_bytes = 16 * 1024 * 1024;
    std::uint32_t handles = 64;
    std::uint32_t timeout_ms = 30000;
    std::uint64_t gas = 10000000000;
    std::uint64_t write_bytes = 64 * 1024 * 1024;
    bool stdin_enabled = false;
    bool console_input_enabled = false;
    std::filesystem::path translator;
    std::filesystem::path translation_model;
    std::filesystem::path translation_cache;
    std::uint64_t sdk_abi = 0;
};
host::CompiledGuest prepare_module(const std::filesystem::path& module, const host::AotOptions& options,
    host::RunMetrics& metrics);
struct Arguments {
    std::vector<char> bytes;
    std::uint32_t count = 0;
};
int run(const std::filesystem::path& module, const Limits& config, const Arguments& arguments,
    const std::vector<char>& environment);
}
