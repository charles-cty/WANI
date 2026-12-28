// SPDX-License-Identifier: Apache-2.0
#include "objects.hpp"
#include "host/object.hpp"
#include <algorithm>
#include "common/protocol.hpp"
#include <cstring>

namespace wani {
void ObjectSession::collect()
{
    auto& entries = group_->objects_;
    entries.erase(std::remove_if(entries.begin(), entries.end(), [](const auto& object) {
        return object.use_count() == 1 &&
            (object->kind != ObjectGroup::Kind::mutant || !host::mutant_owner(object->native));
    }), entries.end());
}

const host::Object* ObjectSession::wait_object(std::uint32_t id, std::uint32_t& kind) const
{
    using Kind = ObjectGroup::Kind;
    const auto found = grants_.find(id);
    if (found == grants_.end()) return nullptr;
    const auto& object = *found->second.object;
    switch (object.kind) {
    case Kind::event: kind = WANI_EVENT_CREATE; break;
    case Kind::semaphore: kind = WANI_SEMAPHORE_CREATE; break;
    case Kind::mutant: kind = WANI_MUTANT_CREATE; break;
    case Kind::timer: kind = WANI_TIMER_CREATE; break;
    default: return nullptr;
    }
    return &object.native;
}

ObjectSession::~ObjectSession()
{
    std::lock_guard<std::mutex> lock(group_->mutex_);
    finish_pipe_writes();
    for (const auto& entry : grants_)
        if (entry.second.object->creator == process_) entry.second.object->creator = 0;
    group_->published_.notify_all();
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
    for (const auto id : ids) grants_.try_emplace(id, Grant{parent.grants_.at(id).object, 1, true});
    return {};
}

FileResult ObjectSession::request(const void* data, std::uint32_t bytes, wani_object_state& output, wani_completion* completion)
{
    if (bytes < sizeof(wani_object_request)) return {WANI_STATUS_INVALID_PARAMETER};
    wani_object_request request;
    std::memcpy(&request, data, sizeof(request));
    if (!request.thread || request.name_bytes != bytes - sizeof(request) || (request.name_bytes & 1) ||
        request.name_bytes > WANI_MAX_PATH_BYTES || request.operation < WANI_MUTANT_CREATE ||
        request.operation > WANI_PACKET_CANCEL) return {WANI_STATUS_INVALID_PARAMETER};
    std::unique_lock<std::mutex> lock(group_->mutex_);
    collect();
    using Kind = ObjectGroup::Kind;
    if (request.operation >= WANI_PORT_CREATE)
        return completion_request(request, static_cast<const unsigned char*>(data) + sizeof(request), output, completion);
    if (request.operation == WANI_ALLOCATE_LUID) {
        if (request.flags || request.object || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        if (group_->next_luid_ == UINT64_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        const auto id = group_->next_luid_++;
        output = {static_cast<std::uint32_t>(id), static_cast<std::uint32_t>(id >> 32), 0, 0};
        return {};
    }
    if (request.operation == WANI_THREAD_DETACH) {
        if (request.object || request.flags || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        finish_pipe_writes(request.thread);
        return {};
    }
    if (request.operation == WANI_OBJECT_IMPORT || request.operation == wani::publish_mutant) {
        const auto entry = grants_.find(request.object);
        if (entry == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
        auto& object = *entry->second.object;
        if (request.flags || request.name_bytes) return {WANI_STATUS_INVALID_PARAMETER};
        if (request.operation == wani::publish_mutant) {
            if (object.creator != process_) return {WANI_STATUS_INVALID_PARAMETER};
            object.creator = 0;
            group_->published_.notify_all();
        } else {
            std::uint32_t kind;
            if (!entry->second.inherited || !wait_object(object.id, kind)) return {WANI_STATUS_INVALID_HANDLE};
            entry->second.inherited = false;
        }
        output = {object.id, 0, 0, 0};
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
            if (host::equal_names(name, candidate->name, request.flags & 1)) { object = candidate; break; }
        }
        // Only the creating worker thread can acquire initial ownership.
        // Do not expose the name until that thread acknowledges acquisition.
        if (object && object->creator) {
            if (object->creator == process_) return {WANI_STATUS_INVALID_PARAMETER};
            group_->published_.wait(lock, [&] { return !object->creator; });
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
            const auto status = host::create_wait_object(request.operation, request.flags,
                counts.initial, counts.maximum, object->native);
            if (status) return {status};
        }
        std::size_t used = size();
        for (const auto& held : group_->objects_) {
            if (held != object && held->kind == Kind::mutant && worker_id_ && !grants_.count(held->id) &&
                host::mutant_owner(held->native) == worker_id_) ++used;
        }
        if (grants_.find(object->id) == grants_.end() && used >= limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
        if (!existed) {
            if (kind == Kind::mutant && (request.flags & 4)) object->creator = process_;
            group_->objects_.push_back(object);
        }
        const auto entry = grants_.try_emplace(object->id, Grant{object, 0}).first;
        if (entry->second.references == UINT32_MAX) return {WANI_STATUS_QUOTA_EXCEEDED};
        ++entry->second.references;
        // Repeat opens only need a reference to the worker's existing grant.
        output = {object->id, existed, 0, 0};
        return {};
    }
    if (request.operation != WANI_OBJECT_CLOSE || request.flags || request.name_bytes)
        return {WANI_STATUS_INVALID_PARAMETER};
    const auto entry = grants_.find(request.object);
    if (entry == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& object = *entry->second.object;
    if (!--entry->second.references) {
        if (object.creator) {
            object.creator = 0;
            group_->published_.notify_all();
        }
        if (object.kind == Kind::port) {
            for (auto& candidate : group_->objects_) {
                if (candidate->port.lock().get() != &object) continue;
                if (candidate->target) host::cancel_packet(candidate->native, true);
                candidate->target.reset();
                candidate->port.reset();
            }
        }
        if (object.target) {
            if (auto port = object.port.lock()) {
                dispatch(*port);
                if (object.target) {
                    host::cancel_packet(object.native, true);
                    --port->queue->reserved;
                }
            }
            object.target.reset();
        }
        grants_.erase(entry);
    }
    collect();
    return {};
}

// The kernel selects each one-shot packet at signal time, including signals
// from other workers. Transfer completed reservations before inspecting a port.
void ObjectSession::dispatch(ObjectGroup::Object& port)
{
    while (port.queue->reserved > port.queue->io_reserved) {
        const auto id = host::take_packet(port.native);
        if (!id) break;
        const auto found = grants_.find(id);
        if (found == grants_.end()) continue;
        auto& packet = *found->second.object;
        if (!packet.target || packet.port.lock().get() != &port) continue;
        --port.queue->reserved;
        port.queue->items.push_back(packet.completion);
        packet.target.reset();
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
        const auto status = host::create_wait_object(op, request.flags, 0, 0, object->native);
        if (status) return {status};
        group_->objects_.push_back(object);
        grants_.emplace(object->id, Grant{object, 1});
        output.object = object->id;
        return {};
    }
    const auto found = grants_.find(request.object);
    if (found == grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& object = *found->second.object;
    const auto expected = op <= WANI_PORT_QUERY ? Kind::port : Kind::packet;
    if (object.kind != expected) return mismatch;
    if (expected == Kind::port) dispatch(object);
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
        const auto status = host::associate_packet(object.native, port->second.object->native,
            target->second.object->native, object.id, output.flags);
        if (status) return {status};
        ++queue.reserved;
        item.packet = object.id;
        object.completion = item;
        object.target = target->second.object;
        object.port = port->second.object;
        dispatch(*port->second.object);
        return {};
    }
    if (request.name_bytes) return invalid;
    switch (op) {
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
        dispatch(*port);
        if (object.target) {
            const auto status = host::cancel_packet(object.native, request.flags != 0);
            if (status) return {status};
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
// NT access mask for a named section.
constexpr std::uint32_t section_map_write = 2;
constexpr std::uint32_t section_rights = 0x000f0000u | 1u | section_map_write | 4u;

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
        options.access & ~section_rights ||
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
            host::equal_names(name, candidate->name, !!(request.flags & WANI_SECTION_INSENSITIVE))) {
            object = candidate;
            break;
        }
    }
    const bool existed = bool(object);
    if (object && object->kind != ObjectGroup::Kind::section) return {0xc0000024u};
    if (existed && create && !(request.flags & WANI_SECTION_OPENIF)) return {0xc0000035u};
    if (!object && !create) return {0xc0000034u};
    if ((!object || !grants_.count(object->id)) && size() >= limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
    if ((options.access & section_map_write) && !(object ? object->writable : writable)) return {WANI_STATUS_ACCESS_DENIED};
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
