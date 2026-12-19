// SPDX-License-Identifier: Apache-2.0
#include "files.hpp"
#include "common/file_modes.h"

namespace wani {
FileResult Files::submit(std::uint32_t id, bool writing, bool append, std::uint64_t offset,
    const void* input, std::uint32_t length, const host::Object& event)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const auto found = files_.find(id);
    if (found == files_.end()) return {WANI_STATUS_INVALID_HANDLE};
    const auto& grant = found->second;
    auto& opened = *grant.opened;
    auto guard = lock_open(grant.opened);
    if (!opened.file.asynchronous() || !length || length > WANI_MAX_TRANSFER_BYTES ||
        offset > static_cast<std::uint64_t>(INT64_MAX) - length || (append && (!writing || offset)) || (writing && !input))
        return {WANI_STATUS_INVALID_PARAMETER};
    if (grant.mode != WANI_CREATE_READ_WRITE && grant.mode != (writing ? WANI_CREATE_NEW : WANI_OPEN_READ))
        return {WANI_STATUS_ACCESS_DENIED};
    if (!next_ticket_ || pending_.size() >= WANI_ASYNC_LIMIT) return {WANI_STATUS_QUOTA_EXCEEDED};
    if (writing) {
        if (grant.append_only && !append) return {WANI_STATUS_ACCESS_DENIED};
        if (append) {
            wani_file_info info{};
            if (auto result = opened.file.information(info); result.status) return result;
            offset = info.size;
        }
        if (length > write_budget_ || offset > max_file_bytes_ || length > max_file_bytes_ - offset)
            return {WANI_STATUS_QUOTA_EXCEEDED};
    }
    if (!opened.attached) {
        std::lock_guard<std::recursive_mutex> family(shared_->mutex);
        if (!shared_->port) shared_->port = std::make_unique<host::AsyncPort>();
        if (auto status = shared_->port->attach(opened.file)) return {status};
        opened.attached = true;
    }
    const auto ticket = next_ticket_++;
    auto transfer = std::make_unique<host::AsyncTransfer>(opened.file, event, length);
    auto entry = pending_.emplace(ticket, Pending{grant.opened, std::move(transfer), length, writing}).first;
    const auto status = entry->second.transfer->start(writing ? input : nullptr, append ? UINT64_MAX : offset);
    if (status) {
        pending_.erase(entry);
        return {status};
    }
    if (writing) write_budget_ -= length;
    return {0, ticket};
}

FileResult Files::collect(std::uint32_t ticket, bool cancel, void* output,
    std::uint32_t capacity, std::uint32_t& bytes)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    bytes = 0;
    const auto entry = pending_.find(ticket);
    if (entry == pending_.end()) return {WANI_STATUS_INVALID_HANDLE};
    auto& item = entry->second;
    if (!item.writing && (!output || capacity < item.length)) return {WANI_STATUS_BUFFER_TOO_SMALL};
    const auto result = item.transfer->finish(cancel, item.writing ? nullptr : output);
    if (result.status == 0x103u) return result;
    if (item.writing) write_budget_ += item.length - result.value;
    else bytes = result.value;
    pending_.erase(entry);
    return result;
}

void Files::drain()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    for (auto& entry : pending_) {
        auto& item = entry.second;
        const auto result = item.transfer->finish(true, nullptr);
        if (item.writing) write_budget_ += item.length - result.value;
    }
    pending_.clear();
}
}
