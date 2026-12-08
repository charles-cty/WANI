// SPDX-License-Identifier: Apache-2.0
#include "objects.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>

namespace wani {
void ObjectSession::collect()
{
    auto& mutants = group_->mutants_;
    mutants.erase(std::remove_if(mutants.begin(), mutants.end(), [](const auto& object) {
        return object.use_count() == 1 && !object->process;
    }), mutants.end());
}

void ObjectSession::abandon(std::uint32_t thread)
{
    for (const auto& object : group_->mutants_) {
        if (object->process != process_ || (thread && object->thread != thread)) continue;
        object->process = object->thread = object->recursion = 0;
        object->abandoned = true;
    }
}

ObjectSession::~ObjectSession()
{
    std::lock_guard<std::mutex> lock(group_->mutex_);
    abandon(0);
    grants_.clear();
    collect();
}

FileResult ObjectSession::inherit_from(const ObjectSession& parent, const std::vector<std::uint32_t>& ids)
{
    std::lock_guard<std::mutex> lock(group_->mutex_);
    if (ids.size() > limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
    for (const auto id : ids)
        if (parent.grants_.find(id) == parent.grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    for (const auto id : ids) grants_.try_emplace(id, Grant{parent.grants_.at(id).object, 1});
    return {};
}

FileResult ObjectSession::request(const void* data, std::uint32_t bytes, wani_object_state& output)
{
    if (bytes < sizeof(wani_object_request)) return {WANI_STATUS_INVALID_PARAMETER};
    wani_object_request request;
    std::memcpy(&request, data, sizeof(request));
    if (!request.thread || request.name_bytes != bytes - sizeof(request) || (request.name_bytes & 1) ||
        request.name_bytes > WANI_MAX_PATH_BYTES || request.operation < WANI_MUTANT_CREATE ||
        request.operation > WANI_MUTANT_ABANDON) return {WANI_STATUS_INVALID_PARAMETER};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    collect();
    if (request.operation == WANI_MUTANT_ABANDON) {
        if (request.object || request.flags || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        abandon(request.thread);
        collect();
        output = {};
        return {};
    }
    if (request.operation == WANI_MUTANT_CREATE || request.operation == WANI_MUTANT_OPEN) {
        if (request.object || request.flags & ~7u ||
            (request.operation == WANI_MUTANT_OPEN && (!request.name_bytes || request.flags & ~1u)))
            return {WANI_STATUS_INVALID_PARAMETER};
        std::u16string name(request.name_bytes / 2, 0);
        std::memcpy(name.data(), static_cast<const unsigned char*>(data) + sizeof(request), request.name_bytes);
        if (name.find(u'\0') != name.npos) return {0xc0000033u};
        std::shared_ptr<ObjectGroup::Mutant> object;
        for (const auto& candidate : group_->mutants_) {
            if (name.empty() || candidate->name.size() != name.size()) continue;
            const auto equal = CompareStringOrdinal(reinterpret_cast<const wchar_t*>(name.data()),
                static_cast<int>(name.size()), reinterpret_cast<const wchar_t*>(candidate->name.data()),
                static_cast<int>(candidate->name.size()), request.flags & 1);
            if (equal == CSTR_EQUAL) { object = candidate; break; }
        }
        const bool existed = bool(object);
        if (existed && request.operation == WANI_MUTANT_CREATE && !(request.flags & 2)) return {0xc0000035u};
        if (!existed) {
            if (request.operation == WANI_MUTANT_OPEN) return {0xc0000034u};
            if (group_->next_id_ == UINT32_MAX) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
            object = std::make_shared<ObjectGroup::Mutant>();
            object->id = group_->next_id_++;
            object->name = std::move(name);
        }
        std::size_t used = grants_.size();
        for (const auto& held : group_->mutants_)
            if (held->process == process_ && grants_.find(held->id) == grants_.end()) ++used;
        if (grants_.find(object->id) == grants_.end() && used >= limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
        if (!existed) {
            if (request.flags & 4) { object->process = process_; object->thread = request.thread; object->recursion = 1; }
            group_->mutants_.push_back(object);
        }
        const auto [entry, inserted] = grants_.try_emplace(object->id, Grant{object, 0});
        (void)inserted;
        if (entry->second.references == UINT32_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        ++entry->second.references;
        output = {object->id, existed, static_cast<std::uint32_t>(1 - object->recursion), object->abandoned};
        return {};
    }
    if (request.flags || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
    const auto entry = grants_.find(request.object);
    if (entry == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& object = *entry->second.object;
    output = {object.id, 0, static_cast<std::uint32_t>(1 - object.recursion), object.abandoned};
    const bool owner = object.process == process_ && object.thread == request.thread;
    switch (request.operation) {
    case WANI_MUTANT_QUERY: output.flags = owner; return {};
    case WANI_MUTANT_RELEASE:
        if (!owner) return {0xc0000046u};
        if (!--object.recursion) object.process = object.thread = 0;
        return {};
    case WANI_MUTANT_ACQUIRE:
        if (object.process && !owner) return {0x102u};
        if (object.recursion == INT32_MAX) return {0xc0000191u};
        output.flags = object.abandoned;
        object.abandoned = false;
        object.process = process_;
        object.thread = request.thread;
        ++object.recursion;
        return {};
    case WANI_MUTANT_CLOSE:
        if (!--entry->second.references) grants_.erase(entry);
        collect();
        return {};
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
}
}
