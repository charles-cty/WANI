// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "common/registry_service.h"
#include "host/result.hpp"
#include <filesystem>
#include <memory>

namespace wani::host {
class ResourceIdentity;

class RegistryHive {
    friend class RegistrySession;
public:
    RegistryHive(std::filesystem::path path, std::uint64_t write_budget,
        std::shared_ptr<const ResourceIdentity> identities = nullptr);
    ~RegistryHive();
private:
    struct State;
    std::unique_ptr<State> state_;
};

class RegistrySession {
public:
    explicit RegistrySession(RegistryHive& hive);
    ~RegistrySession();
    std::uint32_t size() const noexcept;
    FileResult request(const void* input, std::uint32_t bytes, void* output,
        std::uint32_t capacity, std::uint32_t limit, std::uint32_t& transmitted);
private:
    struct State;
    std::unique_ptr<State> state_;
};
}
