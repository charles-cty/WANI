// SPDX-License-Identifier: Apache-2.0
#include "objects.hpp"
#include <algorithm>
#include <cstring>

namespace wani {
FileResult ObjectSession::port_request(const void* data, std::uint32_t bytes, void* output,
    std::uint32_t capacity, wani_pipe_result& result)
{
    static_assert(sizeof(wani_alpc_request) == sizeof(wani_pipe_request));
    using Port = ObjectGroup::Port;
    using Message = ObjectGroup::Message;
    constexpr FileResult invalid{WANI_STATUS_INVALID_PARAMETER}, quota{WANI_STATUS_QUOTA_EXCEEDED};
    constexpr FileResult pending{0x103u}, disconnected{0xc0000037u}, mismatch{0xc000021fu};
    wani_alpc_request req;
    std::memcpy(&req, data, sizeof(req));
    const auto op = req.operation;
    const auto payload = static_cast<const unsigned char*>(data) + sizeof(req);
    if (!req.thread || req.name_bytes > bytes - sizeof(req) || req.name_bytes > WANI_MAX_PATH_BYTES ||
        req.name_bytes % 2 || req.maximum > WANI_ALPC_MAX_DATA ||
        capacity > WANI_MAX_TRANSFER_BYTES - sizeof(result) || (capacity && !output)) return invalid;
    const auto begin = payload + req.name_bytes;
    const auto end = static_cast<const unsigned char*>(data) + bytes;
    if (end - begin > WANI_ALPC_MAX_DATA) return {0xc000002fu};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    const auto grant = [&](const std::shared_ptr<Port>& port) {
        result.object = group_->next_id_++;
        ports_.emplace(result.object, port);
    };
    const auto prune = [](Port& listener) {
        auto& queue = listener.messages;
        queue.erase(std::remove_if(queue.begin(), queue.end(), [](const Message& m) {
            auto client = m.client.lock();
            return !client || client->closed;
        }), queue.end());
    };
    if (op == WANI_ALPC_CREATE || op == WANI_ALPC_CONNECT) {
        if (req.object || !req.name_bytes || (op == WANI_ALPC_CREATE && begin != end)) return invalid;
        if (size() >= limit_ || group_->next_id_ == UINT32_MAX) return quota;
        std::u16string name(req.name_bytes / 2, 0);
        std::memcpy(name.data(), payload, req.name_bytes);
        if (name.front() != u'\\' || name.find(u'\0') != name.npos) return invalid;
        std::shared_ptr<Port> listener;
        auto& listeners = group_->listeners_;
        for (auto it = listeners.begin(); it != listeners.end();) {
            auto object = it->lock();
            if (!object || object->closed) { it = listeners.erase(it); continue; }
            if (object->name == name) listener = object;
            ++it;
        }
        auto port = std::make_shared<Port>();
        if (req.maximum) port->maximum = req.maximum;
        if (op == WANI_ALPC_CREATE) {
            if (listener) return {0xc0000035u};
            port->name = std::move(name);
            listeners.push_back(port);
        } else {
            if (!listener) return {0xc0000034u};
            if (end - begin > listener->maximum) return {0xc000002fu};
            prune(*listener);
            if (listener->messages.size() >= 32 || !group_->next_message_) return quota;
            port->peer = listener;
            port->connecting = true;
            const wani_alpc_message header{WANI_ALPC_CONNECTION, group_->next_message_++, process_, req.thread};
            listener->messages.push_back({header, {begin, end}, port});
        }
        grant(port);
        return {};
    }
    if (req.name_bytes || (begin != end && op != WANI_ALPC_SEND && op != WANI_ALPC_ACCEPT)) return invalid;
    auto found = ports_.find(req.object);
    if (found == ports_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& port = *found->second;
    if (op == WANI_ALPC_CLOSE) { ports_.erase(found); return {}; }
    if (op == WANI_ALPC_DISCONNECT) { port.closed = true; return {}; }
    if (port.closed) return disconnected;
    if (port.rejected) return {0xc0000041u};
    auto peer = port.peer.lock();
    const bool listener = !port.name.empty();
    if (listener) prune(port);
    auto& queue = port.messages;
    if (op == WANI_ALPC_ACCEPT || op == WANI_ALPC_REJECT) {
        if (!listener) return invalid;
        auto it = std::find_if(queue.begin(), queue.end(), [&](const Message& m) {
            return m.delivered && m.header.id == req.message_id;
        });
        if (it == queue.end()) return mismatch;
        auto client = it->client.lock();
        if (!client) return disconnected;
        if (op == WANI_ALPC_REJECT) client->rejected = true;
        else {
            if (size() >= limit_ || group_->next_id_ == UINT32_MAX) return quota;
            if (end - begin > client->maximum) return {0xc000002fu};
            auto server = std::make_shared<Port>();
            server->maximum = req.maximum ? (std::min)(req.maximum, port.maximum) : port.maximum;
            server->peer = client;
            client->peer = server;
            client->connecting = false;
            const wani_alpc_message header{WANI_ALPC_REPLY, req.message_id, process_, req.thread};
            client->messages.push_back({header, {begin, end}, {}});
            grant(server);
        }
        queue.erase(it);
        return {};
    }
    if (op == WANI_ALPC_SEND) {
        if (listener || port.connecting || !peer || peer->closed) return disconnected;
        if (end - begin > peer->maximum) return {0xc000002fu};
        if (peer->messages.size() >= 32) return quota;
        if (req.type == WANI_ALPC_REPLY) {
            auto reply = std::find(port.replies.begin(), port.replies.end(), req.message_id);
            if (reply == port.replies.end()) return mismatch;
            port.replies.erase(reply);
        } else {
            if (req.type != WANI_ALPC_REQUEST && req.type != WANI_ALPC_DATAGRAM) return invalid;
            if (!group_->next_message_) return quota;
            req.message_id = group_->next_message_++;
        }
        result.flags = req.message_id;
        const wani_alpc_message header{req.type, req.message_id, process_, req.thread};
        peer->messages.push_back({header, {begin, end}, {}});
        return {};
    }
    if (op != WANI_ALPC_RECEIVE) return invalid;
    auto it = std::find_if(queue.begin(), queue.end(), [&](const Message& m) {
        return !m.delivered && (!req.message_id || (m.header.id == req.message_id && m.header.type == WANI_ALPC_REPLY));
    });
    if (it == queue.end()) return listener || (peer && !peer->closed) ? pending : disconnected;
    result.flags = static_cast<std::uint32_t>(sizeof(it->header) + it->data.size());
    if (capacity < result.flags) return {WANI_STATUS_BUFFER_TOO_SMALL};
    if (it->header.type == WANI_ALPC_REQUEST) {
        if (port.replies.size() >= 32) return quota;
        port.replies.push_back(it->header.id);
    }
    result.bytes = result.flags;
    std::memcpy(output, &it->header, sizeof(it->header));
    if (!it->data.empty()) std::memcpy(static_cast<unsigned char*>(output) + sizeof(it->header), it->data.data(), it->data.size());
    if (listener) it->delivered = true;
    else queue.erase(it);
    return {};
}
}
