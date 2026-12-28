// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "session.hpp"
#include "common/protocol.hpp"
#include "host/result.hpp"
#include <memory>
#include <vector>

namespace wani {
class Files;
class Children {
public:
    Children(const Limits& config, bool enabled, Files& files, ObjectSession& objects);
    ~Children();
    FileResult create(const void* data, std::uint32_t bytes, std::uint64_t fuel, ChildGrant& result, host::Worker& parent);
    FileResult control(Operation operation, std::uint32_t handle, std::uint32_t argument, void* output);
    std::uint64_t unused_write_budget() const;
private:
    const Limits& config_;
    Files& files_;
    ObjectSession& objects_;
    bool enabled_;
};
}
