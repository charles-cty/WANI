// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/result.hpp"
#include "common/guest_abi.h"
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace wani {
class ObjectSession;
class ObjectGroup {
    friend class ObjectSession;
    struct Mutant {
        std::uint32_t id;
        std::u16string name;
        std::uint32_t process = 0, thread = 0, recursion = 0;
        bool abandoned = false;
    };
    std::mutex mutex_;
    std::uint32_t next_id_ = 1;
    std::vector<std::shared_ptr<Mutant>> mutants_;
};

class ObjectSession {
public:
    ObjectSession(std::shared_ptr<ObjectGroup> group, std::uint32_t process, std::uint32_t limit)
        : group_(std::move(group)), process_(process), limit_(limit) {}
    ~ObjectSession();
    FileResult request(const void* data, std::uint32_t bytes, wani_object_state& output);
    FileResult inherit_from(const ObjectSession& parent, const std::vector<std::uint32_t>& ids);
    std::size_t size() const { return grants_.size(); }
    void handle_limit(std::uint32_t limit) { limit_ = limit; }
private:
    struct Grant { std::shared_ptr<ObjectGroup::Mutant> object; unsigned references; };
    void abandon(std::uint32_t thread);
    void collect();
    std::shared_ptr<ObjectGroup> group_;
    std::uint32_t process_, limit_;
    std::unordered_map<std::uint32_t, Grant> grants_;
};
}
