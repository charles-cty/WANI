// SPDX-License-Identifier: Apache-2.0
#include "objects.hpp"
#include <windows.h>
#include <winioctl.h>
#include <algorithm>
#include <cstring>

namespace wani {
void ObjectSession::finish_pipe_writes(std::uint32_t thread, std::uint32_t object)
{
    for (const auto& entry : pipe_grants_) {
        auto& pipe = *entry.second.endpoint->pipe;
        for (auto* queue : {&pipe.inbound, &pipe.outbound}) {
            if (queue->writer_process != process_ || (thread && queue->writer_thread != thread) ||
                (object && queue->writer_object != object)) continue;
            queue->messages.back().complete = true;
            queue->writer_process = 0;
        }
    }
}

FileResult ObjectSession::inherit_pipes_from(const ObjectSession& parent, const std::vector<std::uint32_t>& ids)
{
    std::lock_guard<std::mutex> lock(group_->mutex_);
    std::vector<std::uint32_t> unique = ids;
    std::sort(unique.begin(), unique.end());
    unique.erase(std::unique(unique.begin(), unique.end()), unique.end());
    std::size_t additional = 0;
    for (auto id : unique) if (!pipe_grants_.count(id)) ++additional;
    if (size() + additional > limit_) return {WANI_STATUS_QUOTA_EXCEEDED};
    for (auto id : ids) {
        const auto found = parent.pipe_grants_.find(id);
        if (found == parent.pipe_grants_.end() || !found->second.open) return {WANI_STATUS_INVALID_HANDLE};
    }
    for (auto id : ids) {
        const auto [entry, inserted] = pipe_grants_.try_emplace(id, parent.pipe_grants_.at(id));
        if (inserted) ++entry->second.endpoint->grants;
    }
    return {};
}

FileResult ObjectSession::pipe_request(const void* data, std::uint32_t bytes, void* output,
    std::uint32_t capacity, wani_pipe_result& result)
{
    constexpr std::uint32_t pending = 0x103, broken = 0xc000014b, empty = 0xc00000d9;
    result = {};
    if (bytes < sizeof(wani_pipe_request)) return {WANI_STATUS_INVALID_PARAMETER};
    wani_pipe_request request;
    std::memcpy(&request, data, sizeof(request));
    if (request.operation >= WANI_ALPC_CREATE)
        return port_request(data, bytes, output, capacity, result);
    const auto payload = static_cast<const unsigned char*>(data) + sizeof(request);
    const auto payload_bytes = bytes - sizeof(request);
    if (!request.thread || request.operation < WANI_PIPE_CREATE || request.operation > WANI_PIPE_PEERS ||
        request.length > WANI_MAX_TRANSFER_BYTES || capacity > WANI_MAX_TRANSFER_BYTES - sizeof(result))
        return {WANI_STATUS_INVALID_PARAMETER};
    std::lock_guard<std::mutex> lock(group_->mutex_);
    if (request.operation == WANI_PIPE_CREATE || request.operation == WANI_PIPE_OPEN || request.operation == WANI_PIPE_WAIT) {
        const bool wait = request.operation == WANI_PIPE_WAIT;
        if (request.object || (request.cursor && (request.operation != WANI_PIPE_CREATE || request.cursor > UINT32_MAX)) || !payload_bytes || payload_bytes % 2 ||
            payload_bytes > WANI_MAX_PATH_BYTES || request.flags & ~7u ||
            (request.access & ~(FILE_GENERIC_READ | FILE_GENERIC_WRITE)) ||
            (!wait && !(request.access & (FILE_READ_DATA | FILE_WRITE_DATA)))) return {WANI_STATUS_INVALID_PARAMETER};
        if (!wait && (size() >= limit_ || group_->next_id_ == UINT32_MAX)) return {WANI_STATUS_QUOTA_EXCEEDED};
        std::u16string name(payload_bytes / 2, 0);
        std::memcpy(name.data(), payload, payload_bytes);
        if (name.find(u'\0') != name.npos) return {WANI_STATUS_INVALID_PARAMETER};
        std::shared_ptr<ObjectGroup::Pipe> pipe;
        unsigned instances = 0;
        for (auto it = group_->pipes_.begin(); it != group_->pipes_.end();) {
            const auto candidate = it->lock();
            if (!candidate) { it = group_->pipes_.erase(it); continue; }
            ++it;
            const auto server = candidate->server.lock();
            if (!server || !server->grants || candidate->name.size() != name.size() ||
                CompareStringOrdinal(reinterpret_cast<const wchar_t*>(name.data()), static_cast<int>(name.size()),
                    reinterpret_cast<const wchar_t*>(candidate->name.data()), static_cast<int>(name.size()), TRUE) != CSTR_EQUAL)
                continue;
            ++instances;
            if (wait) result.flags = candidate->timeout_ms;
            const auto client = candidate->client.lock();
            if (candidate->listening && (!client || !client->grants) && !candidate->client_closed) pipe = candidate;
        }
        if (wait) return {pipe ? 0u : instances ? pending : 0xc0000034u};
        const bool create = request.operation == WANI_PIPE_CREATE;
        if (create) {
            if (!request.maximum || !request.sharing || request.sharing & ~3u ||
                request.inbound > WANI_MAX_TRANSFER_BYTES || request.outbound > WANI_MAX_TRANSFER_BYTES ||
                ((request.flags & WANI_PIPE_READ_MESSAGE) && !(request.flags & WANI_PIPE_MESSAGE)))
                return {WANI_STATUS_INVALID_PARAMETER};
            if (instances >= request.maximum) return {0xc00000abu};
            pipe = std::make_shared<ObjectGroup::Pipe>();
            pipe->name = std::move(name);
            pipe->sharing = request.sharing;
            pipe->maximum = request.maximum;
            if (request.cursor) pipe->timeout_ms = static_cast<std::uint32_t>(request.cursor);
            pipe->message = (request.flags & WANI_PIPE_MESSAGE) != 0;
            pipe->inbound.capacity = request.inbound ? request.inbound : 4096;
            pipe->outbound.capacity = request.outbound ? request.outbound : 4096;
            group_->pipes_.push_back(pipe);
        } else {
            if (!pipe) return {instances ? 0xc00000acu : 0xc0000034u};
            if (((request.access & FILE_READ_DATA) && !(pipe->sharing & FILE_SHARE_READ)) ||
                ((request.access & FILE_WRITE_DATA) && !(pipe->sharing & FILE_SHARE_WRITE))) return {WANI_STATUS_ACCESS_DENIED};
            pipe->listening = false;
        }
        auto endpoint = std::make_shared<ObjectGroup::PipeEndpoint>();
        endpoint->pipe = pipe;
        endpoint->id = group_->next_id_++;
        endpoint->generation = pipe->generation;
        endpoint->access = request.access;
        endpoint->process = process_;
        endpoint->server = create;
        endpoint->message_mode = (request.flags & WANI_PIPE_READ_MESSAGE) != 0;
        endpoint->nonblocking = (request.flags & WANI_PIPE_NOWAIT) != 0;
        if (create) pipe->server = endpoint;
        else pipe->client = endpoint;
        pipe_grants_.emplace(endpoint->id, PipeGrant{endpoint});
        result.object = endpoint->id;
        return {};
    }
    const auto found = pipe_grants_.find(request.object);
    if (found == pipe_grants_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& grant = found->second;
    auto endpoint = grant.endpoint;
    auto& pipe = *endpoint->pipe;
    result.object = endpoint->id;
    if (request.operation == WANI_PIPE_CANCEL || request.operation == WANI_PIPE_CLOSE) {
        if (grant.open) {
            finish_pipe_writes(0, endpoint->id);
            grant.open = false;
            --endpoint->grants;
            if (!endpoint->server && !endpoint->grants && endpoint->generation == pipe.generation) pipe.client_closed = true;
        }
        if (request.operation == WANI_PIPE_CLOSE) pipe_grants_.erase(found);
        return {};
    }
    if (!grant.open) return {0xc0000120u};
    if (request.operation == WANI_PIPE_ABORT_WRITE) {
        if (payload_bytes || request.flags || request.length || request.cursor) return {WANI_STATUS_INVALID_PARAMETER};
        finish_pipe_writes(request.thread, endpoint->id);
        return {};
    }
    const auto allowed_flags = request.operation == WANI_PIPE_WRITE ? 8u :
        request.operation == WANI_PIPE_SET ? 6u : request.operation == WANI_PIPE_QUERY ? 1u : 0u;
    if (request.flags & ~allowed_flags || (request.operation != WANI_PIPE_WRITE && payload_bytes))
        return {WANI_STATUS_INVALID_PARAMETER};
    if (endpoint->generation != pipe.generation) return {broken};
    const auto server = pipe.server.lock(), client = pipe.client.lock();
    const bool server_open = server && server->grants;
    const bool connected = server_open && client && client->grants && client->generation == pipe.generation;
    if (request.operation == WANI_PIPE_PEERS) {
        if (!connected) return {broken};
        result.object = server->process;
        result.flags = client->process;
        return {};
    }
    if (request.operation == WANI_PIPE_LISTEN) {
        if (!endpoint->server) return {0xc00000afu};
        if (connected) return {0xc00000b2u};
        if (pipe.client_closed) return {0xc00000b1u};
        pipe.listening = true;
        return {endpoint->nonblocking ? 0xc00000b3u : pending};
    }
    if (request.operation == WANI_PIPE_DISCONNECT) {
        if (!endpoint->server) return {0xc00000afu};
        ++pipe.generation;
        endpoint->generation = pipe.generation;
        pipe.client.reset();
        pipe.listening = pipe.client_closed = false;
        pipe.inbound.messages.clear(); pipe.outbound.messages.clear();
        pipe.inbound.bytes = pipe.outbound.bytes = 0;
        pipe.inbound.writer_process = pipe.outbound.writer_process = 0;
        return {};
    }
    if (request.operation == WANI_PIPE_SET) {
        if (request.flags & ~6u || ((request.flags & WANI_PIPE_READ_MESSAGE) && !pipe.message))
            return {WANI_STATUS_INVALID_PARAMETER};
        endpoint->message_mode = (request.flags & WANI_PIPE_READ_MESSAGE) != 0;
        endpoint->nonblocking = (request.flags & WANI_PIPE_NOWAIT) != 0;
        return {};
    }
    auto& input = endpoint->server ? pipe.inbound : pipe.outbound;
    auto& queue = request.operation == WANI_PIPE_WRITE ? (endpoint->server ? pipe.outbound : pipe.inbound) : input;
    result.flags = (pipe.message ? WANI_PIPE_MESSAGE : 0) | (endpoint->message_mode ? WANI_PIPE_READ_MESSAGE : 0) |
        (endpoint->nonblocking ? WANI_PIPE_NOWAIT : 0);
    if (request.operation == WANI_PIPE_QUERY) {
        // Fixed-width FILE_PIPE_INFORMATION or FILE_PIPE_LOCAL_INFORMATION.
        const std::uint32_t values[] = {endpoint->message_mode, endpoint->nonblocking};
        const std::uint32_t local[] = {pipe.message, pipe.sharing == FILE_SHARE_WRITE ? 0u :
            pipe.sharing == FILE_SHARE_READ ? 1u : 2u, pipe.maximum, 1, pipe.inbound.capacity,
            input.bytes, pipe.outbound.capacity, (endpoint->server ? pipe.outbound : pipe.inbound).capacity -
            (endpoint->server ? pipe.outbound : pipe.inbound).bytes,
            connected ? 3u : pipe.listening ? 2u : 1u, endpoint->server ? 1u : 0u};
        const auto size = request.flags ? sizeof(local) : sizeof(values);
        if (capacity < size) return {WANI_STATUS_BUFFER_TOO_SMALL};
        std::memcpy(output, request.flags ? local : values, size);
        result.bytes = static_cast<std::uint32_t>(size);
        return {};
    }
    if (request.operation == WANI_PIPE_PEEK) {
        if (!server_open || (!connected && !queue.bytes)) return {broken};
        if (!(endpoint->access & FILE_READ_DATA)) return {WANI_STATUS_ACCESS_DENIED};
        if (capacity < 16) return {WANI_STATUS_BUFFER_TOO_SMALL};
        const auto available = pipe.message && !queue.messages.empty() ? queue.messages.front().data.size() : queue.bytes;
        const std::uint32_t info[] = {connected ? 3u : 1u, queue.bytes,
            pipe.message ? static_cast<std::uint32_t>(queue.messages.size()) : 0u,
            pipe.message ? static_cast<std::uint32_t>(available) : 0u};
        std::memcpy(output, info, sizeof(info));
        auto* target = static_cast<unsigned char*>(output) + 16;
        std::uint32_t copied = 0;
        for (const auto& message : queue.messages) {
            for (auto byte : message.data) { if (copied == capacity - 16) break; target[copied++] = byte; }
            if (pipe.message || copied == capacity - 16) break;
        }
        result.bytes = 16 + copied;
        return {};
    }
    if (request.operation != WANI_PIPE_READ && request.operation != WANI_PIPE_WRITE) return {WANI_STATUS_INVALID_PARAMETER};
    const bool writing = request.operation == WANI_PIPE_WRITE;
    if (!(endpoint->access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return {WANI_STATUS_ACCESS_DENIED};
    if (!server_open || (writing && !connected)) return {broken};
    if (writing) {
        if (payload_bytes != request.length || request.cursor > UINT32_MAX || request.cursor + request.length > UINT32_MAX)
            return {WANI_STATUS_INVALID_PARAMETER};
        if (queue.writer_process && (queue.writer_process != process_ || queue.writer_thread != request.thread ||
            queue.writer_object != endpoint->id)) return {endpoint->nonblocking ? 0u : pending};
        if (!queue.writer_process) {
            if (request.cursor) return {WANI_STATUS_INVALID_PARAMETER};
            if (queue.messages.size() >= queue.capacity) return {WANI_STATUS_QUOTA_EXCEEDED};
            if (endpoint->nonblocking && request.length > queue.capacity - queue.bytes) return {};
            queue.messages.emplace_back();
            queue.writer_process = process_; queue.writer_thread = request.thread; queue.writer_object = endpoint->id;
            queue.writer_cursor = 0;
        }
        if (request.cursor != queue.writer_cursor) return {WANI_STATUS_INVALID_PARAMETER};
        auto& message = queue.messages.back();
        const auto count = (std::min)(request.length, queue.capacity - queue.bytes);
        message.data.insert(message.data.end(), payload, payload + count);
        queue.bytes += count;
        queue.writer_cursor += count;
        result.bytes = count;
        if (count == request.length && !(request.flags & 8u)) {
            message.complete = true;
            queue.writer_process = 0;
            return {};
        }
        return {pending};
    }
    if (!request.length) return {};
    auto* target = static_cast<unsigned char*>(output);
    const auto limit = (std::min)(capacity, request.length);
    while (!queue.messages.empty()) {
        auto& message = queue.messages.front();
        while (!message.data.empty() && result.bytes < limit) {
            target[result.bytes++] = message.data.front(); message.data.pop_front(); --queue.bytes;
        }
        const bool ended = message.data.empty() && message.complete;
        if (ended) queue.messages.pop_front();
        if (endpoint->message_mode) {
            if (ended) return {};
            if (result.bytes == request.length) return {WANI_STATUS_BUFFER_OVERFLOW};
        } else if (result.bytes && (!queue.bytes || result.bytes == limit)) return {};
        if (!ended || result.bytes == limit) break;
    }
    if (!connected) return {result.bytes ? 0u : broken};
    return {endpoint->nonblocking ? (result.bytes ? 0u : empty) : pending};
}
}
