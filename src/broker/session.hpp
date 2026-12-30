// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <filesystem>
#include <vector>
#include "host/aot_cache.hpp"
#include "namespace.hpp"
#include "files.hpp"
#include "objects.hpp"
#include "processes.hpp"
#include "host/machine.hpp"

namespace wani {
namespace host { class RegistryHive; }
struct Limits {
    MachineProfile machine_profile;
    std::shared_ptr<host::Machine> machine;
    host::AotOptions aot;
    host::ExecutionBackend backend = host::ExecutionBackend::wasm;
    std::vector<Mount> mounts;
    std::string current_directory = "C:/";
    std::uint32_t memory_bytes = 16 * 1024 * 1024;
    std::uint32_t handles = 64;
    std::uint32_t timeout_ms = 30000;
    std::uint32_t workers = 16;
    std::uint64_t host_memory_bytes = 8ull * 1024 * 1024 * 1024;
    std::uint64_t gas = 10000000000;
    std::uint64_t write_bytes = 64 * 1024 * 1024;
    StandardStreams streams;
    std::filesystem::path translator;
    std::filesystem::path translation_model;
    std::filesystem::path translation_cache;
    std::uint64_t sdk_abi = 0;
    std::filesystem::path process_report;
    std::filesystem::path ntapi_trace;
    std::filesystem::path registry_path;
    std::shared_ptr<host::RegistryHive> registry;
    std::shared_ptr<Processes> processes;
    std::shared_ptr<GuestProcess> process;
};
host::CompiledGuest prepare_module(const std::filesystem::path& module, const host::AotOptions& options,
    host::RunMetrics& metrics, std::uint32_t timeout_ms);
struct Arguments {
    std::vector<char> bytes;
    std::uint32_t count = 0;
};
int run(const std::filesystem::path& module, const Limits& config, const Arguments& arguments,
    const std::vector<char>& environment, bool native = false, bool native_pe = false);
int run_prepared(const host::CompiledGuest& compiled, const Limits& config, const Arguments& arguments,
    const std::vector<char>& environment, host::Worker& worker, const host::RunMetrics* initial_metrics = nullptr,
    std::uint64_t* unused_write = nullptr, std::unique_ptr<Files> inherited_files = nullptr,
    const std::vector<unsigned char>& inherited_handles = {}, std::unique_ptr<ObjectSession> inherited_objects = nullptr);
}
