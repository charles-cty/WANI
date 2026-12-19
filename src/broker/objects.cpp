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
    ports_.clear();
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
    for (const auto id : ids) {
        const auto found = parent.grants_.find(id);
        if (found == parent.grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
        const auto kind = found->second.object->kind;
        if (kind != ObjectGroup::Kind::event && kind != ObjectGroup::Kind::mutant &&
            kind != ObjectGroup::Kind::semaphore) return {0xc0000024u};
    }
    for (const auto id : ids) grants_.try_emplace(id, Grant{parent.grants_.at(id).object, 1});
    return {};
}

FileResult ObjectSession::request(const void* data, std::uint32_t bytes, wani_object_state& output, wani_completion* completion)
{
    if (bytes < sizeof(wani_object_request)) return {WANI_STATUS_INVALID_PARAMETER};
    wani_object_request request;
    std::memcpy(&request, data, sizeof(request));
    if (!request.thread || request.name_bytes != bytes - sizeof(request) || (request.name_bytes & 1) ||
        request.name_bytes > WANI_MAX_PATH_BYTES || request.operation < WANI_MUTANT_CREATE ||
        (request.operation > WANI_TIMER_CANCEL && request.operation != WANI_SIGNAL_WAIT)) return {WANI_STATUS_INVALID_PARAMETER};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    collect();
    using Kind = ObjectGroup::Kind;
    dispatch();
    if (request.operation >= WANI_PORT_CREATE && request.operation != WANI_SIGNAL_WAIT)
        return completion_request(request, static_cast<const unsigned char*>(data) + sizeof(request), output, completion);
    if (request.operation == WANI_ALLOCATE_LUID) {
        if (request.flags || request.object || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        if (group_->next_luid_ == UINT64_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        const auto id = group_->next_luid_++;
        output = {static_cast<std::uint32_t>(id), static_cast<std::uint32_t>(id >> 32), 0, 0};
        return {};
    }
    if (request.operation == WANI_OBJECT_WAIT || request.operation == WANI_SIGNAL_WAIT) {
        const bool signal = request.operation == WANI_SIGNAL_WAIT;
        if ((signal ? (!request.object || request.flags || request.name_bytes != 4) : request.object != 0) ||
            request.flags > 1 || !request.name_bytes || request.name_bytes % 4 ||
            request.name_bytes > 64 * 4) return {WANI_STATUS_INVALID_PARAMETER};
        std::vector<std::shared_ptr<ObjectGroup::Object>> objects;
        for (unsigned offset = 0; offset < request.name_bytes; offset += 4) {
            std::uint32_t id;
            std::memcpy(&id, static_cast<const unsigned char*>(data) + sizeof(request) + offset, 4);
            if (signal && !id) break; // The SDK waits on a local target.
            const auto found = grants_.find(id);
            if (found == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
            if (found->second.object->kind == Kind::section || found->second.object->kind == Kind::packet ||
                found->second.object->kind == Kind::port)
                return {0xc0000024u};
            if (std::find(objects.begin(), objects.end(), found->second.object) != objects.end())
                return {WANI_STATUS_INVALID_PARAMETER};
            objects.push_back(found->second.object);
        }
        const auto ready = [&](const auto& object) {
            if (object->kind == Kind::semaphore) return object->count != 0;
            return object->kind == Kind::event || object->kind == Kind::timer ? object->signaled : !object->process ||
                (object->process == process_ && object->thread == request.thread);
        };
        for (const auto& object : objects) if (object->kind == Kind::mutant && object->recursion == INT32_MAX) return {0xc0000191u};
        const auto acquire = [&](auto& object) {
            if (object->kind == Kind::semaphore) --object->count;
            else if (object->kind == Kind::event || object->kind == Kind::timer) { if (!object->manual) object->signaled = false; }
            else { object->process = process_; object->thread = request.thread; ++object->recursion; object->abandoned = false; }
        };
        output = {};
        if (signal) {
            const auto entry = grants_.find(request.object);
            if (entry == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
            auto& object = *entry->second.object;
            if (object.kind == Kind::event) object.signaled = true;
            else if (object.kind == Kind::semaphore) {
                if (object.count == object.maximum) return {0xc0000047u};
                ++object.count;
            } else if (object.kind == Kind::mutant) {
                if (object.process != process_ || object.thread != request.thread) return {0xc0000046u};
                if (!--object.recursion) object.process = object.thread = 0;
            } else return {0xc0000024u};
            dispatch();
        }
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
        dispatch();
        return {};
    case WANI_EVENT_QUERY: output.count = object.signaled; output.flags = object.manual; return {};
    case WANI_EVENT_SET: output.count = object.signaled; object.signaled = true; dispatch(); return {};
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
        if (!--entry->second.references) {
            if (object.target && entry->second.object.use_count() == 2) {
                if (auto port = object.port.lock()) --port->queue->reserved;
                object.target.reset();
            }
            grants_.erase(entry);
        }
        collect();
        return {};
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
}
}

namespace wani {
// Dispatch under the group lock. Reserve queue space at association so that
// a later signal cannot lose its packet, even if another worker resets it.
void ObjectSession::dispatch()
{
    using Kind = ObjectGroup::Kind;
    const auto now = GetTickCount64() * 10000;
    for (auto& timer : group_->objects_) {
        if (!timer->armed || timer->deadline > now) continue;
        timer->signaled = true;
        timer->armed = timer->period != 0;
        timer->deadline = now + timer->period;
    }
    for (auto& packet : group_->objects_) {
        if (!packet->target) continue;
        auto port = packet->port.lock();
        if (!port) { packet->target.reset(); continue; }
        auto& target = *packet->target;
        if (target.kind == Kind::semaphore) {
            if (!target.count) continue;
            --target.count;
        } else {
            if (!target.signaled) continue;
            if (!target.manual) target.signaled = false;
        }
        --port->queue->reserved;
        port->queue->items.push_back(packet->completion);
        packet->target.reset();
    }
}

FileResult ObjectSession::completion_request(wani_object_request request, const unsigned char* payload,
    wani_object_state& output, wani_completion* completion)
{
    using Kind = ObjectGroup::Kind;
    using Object = ObjectGroup::Object;
    constexpr unsigned capacity = 256;
    constexpr FileResult invalid{WANI_STATUS_INVALID_PARAMETER}, mismatch{0xc0000024u};
    const auto op = request.operation;
    output = {};
    if (op <= WANI_TIMER_CREATE) {
        if (request.object || request.name_bytes || request.flags > (op == WANI_TIMER_CREATE ? 1u : 0u)) return invalid;
        if (size() >= limit_ || group_->next_id_ == UINT32_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        auto object = std::make_shared<Object>();
        object->id = group_->next_id_++;
        object->kind = op == WANI_PORT_CREATE ? Kind::port : op == WANI_TIMER_CREATE ? Kind::timer : Kind::packet;
        if (object->kind == Kind::port) object->queue = std::make_unique<ObjectGroup::Queue>();
        object->manual = request.flags != 0;
        group_->objects_.push_back(object);
        grants_.emplace(object->id, Grant{object, 1});
        output.object = object->id;
        return {};
    }
    const auto found = grants_.find(request.object);
    if (found == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& object = *found->second.object;
    const auto expected = op <= WANI_PORT_QUERY ? Kind::port : op <= WANI_PACKET_CANCEL ? Kind::packet : Kind::timer;
    if (object.kind != expected) return mismatch;
    if (op == WANI_PORT_POST && request.flags) {
        auto& queue = *object.queue;
        if (request.flags == WANI_POST_RESERVE && !request.name_bytes) {
            if (queue.items.size() + queue.reserved >= capacity) return {WANI_STATUS_QUOTA_EXCEEDED};
            ++queue.reserved;
            ++queue.io_reserved;
            return {};
        }
        if (!queue.io_reserved) return invalid;
        if (request.flags == WANI_POST_RELEASE && !request.name_bytes) {
            --queue.io_reserved;
            --queue.reserved;
            return {};
        }
        if (request.flags != WANI_POST_COMMIT) return invalid;
    } else if (op != WANI_PACKET_ASSOCIATE && op != WANI_PACKET_CANCEL && request.flags) return invalid;
    if (op == WANI_TIMER_SET) {
        if (request.name_bytes != sizeof(wani_timer_setting)) return invalid;
        wani_timer_setting setting;
        std::memcpy(&setting, payload, sizeof(setting));
        if (setting.period < 0) return invalid;
        FILETIME time;
        GetSystemTimePreciseAsFileTime(&time);
        const auto utc = (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
        const auto due = static_cast<std::uint64_t>(setting.due);
        const auto delay = setting.due < 0 ? 0 - due : due > utc ? due - utc : 0;
        output.flags = object.signaled;
        object.deadline = GetTickCount64() * 10000 + delay;
        object.period = setting.period;
        object.armed = true;
        object.signaled = false;
        dispatch();
        return {};
    }
    if (op == WANI_PORT_POST || op == WANI_PACKET_ASSOCIATE) {
        if (request.name_bytes != sizeof(wani_completion)) return invalid;
        wani_completion item;
        std::memcpy(&item, payload, sizeof(item));
        if (op == WANI_PORT_POST) {
            if (item.packet) return invalid;
            if (request.flags == WANI_POST_COMMIT) {
                --object.queue->io_reserved;
                --object.queue->reserved;
            } else if (object.queue->items.size() + object.queue->reserved >= capacity) return {WANI_STATUS_QUOTA_EXCEEDED};
            object.queue->items.push_back(item);
            return {};
        }
        if (object.target || !object.port.expired()) return {0xc000000du};
        auto target = grants_.find(item.packet), port = grants_.find(request.flags);
        if (target == grants_.end() || port == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
        const auto kind = target->second.object->kind;
        if (port->second.object->kind != Kind::port ||
            (kind != Kind::timer && kind != Kind::event && kind != Kind::semaphore)) return mismatch;
        auto& queue = *port->second.object->queue;
        if (queue.items.size() + queue.reserved >= capacity) return {WANI_STATUS_QUOTA_EXCEEDED};
        ++queue.reserved;
        item.packet = object.id;
        object.completion = item;
        object.target = target->second.object;
        object.port = port->second.object;
        dispatch();
        output.flags = !object.target;
        return {};
    }
    if (request.name_bytes) return invalid;
    switch (op) {
    case WANI_TIMER_CANCEL:
        output.flags = object.signaled;
        object.armed = false;
        return {};
    case WANI_PORT_QUERY:
        output.count = static_cast<std::uint32_t>(object.queue->items.size());
        return {};
    case WANI_PORT_REMOVE: {
        if (!completion) return invalid;
        if (object.queue->items.empty()) return {0x102u};
        *completion = object.queue->items.front();
        object.queue->items.pop_front();
        if (completion->packet) {
            const auto packet = grants_.find(completion->packet);
            if (packet != grants_.end()) packet->second.object->port.reset();
        }
        return {};
    }
    case WANI_PACKET_CANCEL: {
        if (request.flags > 1) return invalid;
        auto port = object.port.lock();
        if (!port) return {0xc0000225u};
        if (object.target) {
            --port->queue->reserved;
            object.target.reset();
        } else {
            if (!request.flags) return {0x103u};
            auto& items = port->queue->items;
            const auto item = std::find_if(items.begin(), items.end(),
                [&](const auto& entry) { return entry.packet == object.id; });
            if (item == items.end()) return {0xc0000225u};
            items.erase(item);
        }
        object.port.reset();
        return {};
    }
    default: return invalid;
    }
}
}

namespace wani {
FileResult ObjectSession::named_section(const void* data, std::uint32_t bytes, std::uint32_t budget,
    wani_object_state& output, std::shared_ptr<host::Object>& backing)
{
    struct Header { wani_object_request request; wani_named_section options; } header;
    constexpr FileResult invalid{WANI_STATUS_INVALID_PARAMETER};
    if (bytes <= sizeof(header) || bytes > sizeof(header.request) + WANI_MAX_PATH_BYTES || bytes % 2) return invalid;
    std::memcpy(&header, data, sizeof(header));
    const auto& request = header.request;
    const auto& options = header.options;
    const bool create = (request.flags & WANI_SECTION_NEW) != 0;
    const bool writable = (request.flags & WANI_SECTION_WRITABLE) != 0;
    if (request.operation != WANI_SECTION_NAMED || request.object || !request.thread ||
        request.name_bytes != bytes - sizeof(request) || request.flags & ~15u ||
        options.access & ~(STANDARD_RIGHTS_REQUIRED | SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY) ||
        (create ? !options.bytes || options.bytes > WANI_MAX_MEMORY_BYTES :
            options.bytes || writable || (request.flags & WANI_SECTION_OPENIF))) return invalid;
    std::u16string name((bytes - sizeof(header)) / 2, 0);
    std::memcpy(name.data(), static_cast<const unsigned char*>(data) + sizeof(header), bytes - sizeof(header));
    if (name.find(u'\0') != name.npos) return {0xc0000033u};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    collect();
    std::shared_ptr<ObjectGroup::Object> object;
    for (const auto& candidate : group_->objects_) {
        if (candidate->name.size() == name.size() &&
            CompareStringOrdinal(reinterpret_cast<const wchar_t*>(name.data()), static_cast<int>(name.size()),
                reinterpret_cast<const wchar_t*>(candidate->name.data()), static_cast<int>(name.size()),
                !!(request.flags & WANI_SECTION_INSENSITIVE)) == CSTR_EQUAL) {
            object = candidate;
            break;
        }
    }
    const bool existed = bool(object);
    if (object && object->kind != ObjectGroup::Kind::section) return {0xc0000024u};
    if (existed && create && !(request.flags & WANI_SECTION_OPENIF)) return {0xc0000035u};
    if (!object && !create) return {0xc0000034u};
    if ((!object || !grants_.count(object->id)) && size() >= limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
    if ((options.access & SECTION_MAP_WRITE) && !(object ? object->writable : writable)) return {WANI_STATUS_ACCESS_DENIED};
    const auto length = object ? object->section_bytes : (options.bytes + 4095u) & ~4095u;
    if (length > budget) return {WANI_STATUS_QUOTA_EXCEEDED};
    if (!object) {
        if (group_->next_id_ == UINT32_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        object = std::make_shared<ObjectGroup::Object>();
        object->kind = ObjectGroup::Kind::section;
        object->id = group_->next_id_++;
        object->name = std::move(name);
        object->section_bytes = length;
        object->writable = writable;
        object->section = std::make_shared<host::Object>();
        const auto status = host::create_shared_section(length, writable, *object->section);
        if (status) return {status};
        group_->objects_.push_back(object);
    }
    auto& grant = grants_.try_emplace(object->id, Grant{object, 0}).first->second;
    ++grant.references;
    backing = object->section;
    output = {object->id, existed, length, options.access};
    return {};
}
}
