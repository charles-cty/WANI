// SPDX-License-Identifier: Apache-2.0
#include "objects.hpp"
#include <windows.h>
#include <algorithm>
#include <cstring>

namespace wani {
void ObjectSession::collect()
{
    auto& entries = group_->objects_;
    entries.erase(std::remove_if(entries.begin(), entries.end(), [](const auto& object) {
        return object.use_count() == 1 && !object->process;
    }), entries.end());
}

void ObjectSession::abandon(std::uint32_t thread)
{
    finish_pipe_writes(thread);
    for (const auto& object : group_->objects_) {
        if (object->kind != ObjectGroup::Kind::mutant || object->process != process_ || (thread && object->thread != thread)) continue;
        object->process = object->thread = object->recursion = 0;
        object->abandoned = true;
    }
}

ObjectSession::~ObjectSession()
{
    std::lock_guard<std::mutex> lock(group_->mutex_);
    abandon(0);
    grants_.clear();
    for (auto& entry : pipe_grants_) if (entry.second.open) {
        auto& endpoint = *entry.second.endpoint;
        --endpoint.grants;
        if (!endpoint.server && !endpoint.grants && endpoint.generation == endpoint.pipe->generation)
            endpoint.pipe->client_closed = true;
    }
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
        request.operation > WANI_ALLOCATE_LUID) return {WANI_STATUS_INVALID_PARAMETER};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    collect();
    using Kind = ObjectGroup::Kind;
    if (request.operation == WANI_ALLOCATE_LUID) {
        if (request.flags || request.object || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        if (group_->next_luid_ == UINT64_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        const auto id = group_->next_luid_++;
        output = {static_cast<std::uint32_t>(id), static_cast<std::uint32_t>(id >> 32), 0, 0};
        return {};
    }
    if (request.operation == WANI_OBJECT_WAIT) {
        if (request.object || request.flags > 1 || !request.name_bytes || request.name_bytes % 4 ||
            request.name_bytes > 64 * 4) return {WANI_STATUS_INVALID_PARAMETER};
        std::vector<std::shared_ptr<ObjectGroup::Object>> objects;
        for (unsigned offset = 0; offset < request.name_bytes; offset += 4) {
            std::uint32_t id;
            std::memcpy(&id, static_cast<const unsigned char*>(data) + sizeof(request) + offset, 4);
            const auto found = grants_.find(id);
            if (found == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
            if (std::find(objects.begin(), objects.end(), found->second.object) != objects.end())
                return {WANI_STATUS_INVALID_PARAMETER};
            objects.push_back(found->second.object);
        }
        const auto ready = [&](const auto& object) {
            if (object->kind == Kind::semaphore) return object->count != 0;
            return object->kind == Kind::event ? object->signaled : !object->process ||
                (object->process == process_ && object->thread == request.thread);
        };
        for (const auto& object : objects) if (object->kind == Kind::mutant && object->recursion == INT32_MAX) return {0xc0000191u};
        const auto acquire = [&](auto& object) {
            if (object->kind == Kind::semaphore) --object->count;
            else if (object->kind == Kind::event) { if (!object->manual) object->signaled = false; }
            else { object->process = process_; object->thread = request.thread; ++object->recursion; object->abandoned = false; }
        };
        output = {};
        if (request.flags) {
            if (!std::all_of(objects.begin(), objects.end(), ready)) return {0x102u};
            for (unsigned i = 0; i < objects.size(); ++i) {
                if (objects[i]->kind == Kind::mutant && objects[i]->abandoned && !output.flags) { output.flags = 1; output.count = i; }
            }
            for (auto& object : objects) acquire(object);
        } else {
            const auto found = std::find_if(objects.begin(), objects.end(), ready);
            if (found == objects.end()) return {0x102u};
            output.count = static_cast<std::uint32_t>(found - objects.begin());
            output.flags = (*found)->kind == Kind::mutant && (*found)->abandoned;
            acquire(*found);
        }
        return {};
    }
    if (request.operation == WANI_MUTANT_ABANDON) {
        if (request.object || request.flags || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        abandon(request.thread);
        collect();
        output = {};
        return {};
    }
    const bool event = request.operation == WANI_EVENT_CREATE || request.operation == WANI_EVENT_OPEN;
    const bool semaphore = request.operation == WANI_SEMAPHORE_CREATE || request.operation == WANI_SEMAPHORE_OPEN;
    const auto kind = semaphore ? Kind::semaphore : event ? Kind::event : Kind::mutant;
    const bool create = request.operation == WANI_MUTANT_CREATE || request.operation == WANI_EVENT_CREATE ||
        request.operation == WANI_SEMAPHORE_CREATE;
    if (create || request.operation == WANI_MUTANT_OPEN || request.operation == WANI_EVENT_OPEN || semaphore) {
        auto payload = static_cast<const unsigned char*>(data) + sizeof(request);
        wani_semaphore_counts counts{};
        if (semaphore && create) {
            if (request.name_bytes < sizeof(counts)) return {WANI_STATUS_INVALID_PARAMETER};
            std::memcpy(&counts, payload, sizeof(counts));
            if (!counts.maximum || counts.maximum > INT32_MAX || counts.initial > counts.maximum)
                return {WANI_STATUS_INVALID_PARAMETER};
            request.name_bytes -= static_cast<unsigned>(sizeof(counts));
            payload += sizeof(counts);
        }
        if (request.object || request.flags & ~(semaphore ? 3u : event ? 15u : 7u) ||
            (!create && (!request.name_bytes || request.flags & ~1u)))
            return {WANI_STATUS_INVALID_PARAMETER};
        std::u16string name(request.name_bytes / 2, 0);
        std::memcpy(name.data(), payload, request.name_bytes);
        if (name.find(u'\0') != name.npos) return {0xc0000033u};
        std::shared_ptr<ObjectGroup::Object> object;
        for (const auto& candidate : group_->objects_) {
            if (name.empty() || candidate->name.size() != name.size()) continue;
            const auto equal = CompareStringOrdinal(reinterpret_cast<const wchar_t*>(name.data()),
                static_cast<int>(name.size()), reinterpret_cast<const wchar_t*>(candidate->name.data()),
                static_cast<int>(candidate->name.size()), request.flags & 1);
            if (equal == CSTR_EQUAL) { object = candidate; break; }
        }
        const bool existed = bool(object);
        if (existed && object->kind != kind) return {0xc0000024u};
        if (existed && create && !(request.flags & 2)) return {0xc0000035u};
        if (!existed) {
            if (!create) return {0xc0000034u};
            if (group_->next_id_ == UINT32_MAX) return {WANI_STATUS_TOO_MANY_OPENED_FILES};
            object = std::make_shared<ObjectGroup::Object>();
            object->id = group_->next_id_++;
            object->name = std::move(name);
            object->kind = kind;
            object->count = counts.initial;
            object->maximum = counts.maximum;
            object->manual = event && (request.flags & 8);
            object->signaled = event && (request.flags & 4);
        }
        std::size_t used = size();
        for (const auto& held : group_->objects_)
            if (held->process == process_ && grants_.find(held->id) == grants_.end()) ++used;
        if (grants_.find(object->id) == grants_.end() && used >= limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
        if (!existed) {
            if (kind == Kind::mutant && (request.flags & 4)) { object->process = process_; object->thread = request.thread; object->recursion = 1; }
            group_->objects_.push_back(object);
        }
        const auto [entry, inserted] = grants_.try_emplace(object->id, Grant{object, 0});
        (void)inserted;
        if (entry->second.references == UINT32_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        ++entry->second.references;
        output = {object->id, existed, static_cast<std::uint32_t>(1 - object->recursion), object->abandoned};
        return {};
    }
    if ((request.flags && request.operation != WANI_SEMAPHORE_RELEASE) || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
    const auto entry = grants_.find(request.object);
    if (entry == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& object = *entry->second.object;
    const auto expected = request.operation >= WANI_SEMAPHORE_QUERY ? Kind::semaphore :
        request.operation >= WANI_EVENT_QUERY ? Kind::event : Kind::mutant;
    if (request.operation != WANI_MUTANT_CLOSE && object.kind != expected)
        return {0xc0000024u};
    output = {object.id, 0, static_cast<std::uint32_t>(1 - object.recursion), object.abandoned};
    const bool owner = object.process == process_ && object.thread == request.thread;
    switch (request.operation) {
    case WANI_SEMAPHORE_QUERY: output.count = object.count; output.flags = object.maximum; return {};
    case WANI_SEMAPHORE_RELEASE:
        if (!request.flags || request.flags > INT32_MAX) return {WANI_STATUS_INVALID_PARAMETER};
        if (request.flags > object.maximum - object.count) return {0xc0000047u};
        output.count = object.count;
        object.count += request.flags;
        return {};
    case WANI_EVENT_QUERY: output.count = object.signaled; output.flags = object.manual; return {};
    case WANI_EVENT_SET: output.count = object.signaled; object.signaled = true; return {};
    case WANI_EVENT_RESET: output.count = object.signaled; object.signaled = false; return {};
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
