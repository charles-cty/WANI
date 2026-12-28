// SPDX-License-Identifier: Apache-2.0
#include "processes.hpp"
#include "common/protocol.hpp"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace wani {
Processes::Processes(ProcessResources totals, std::uint32_t workers, bool creates, std::uint64_t host_memory)
    : worker_limit_(workers), free_memory_(creates ? totals.memory / 2 : 0),
      free_handles_(creates ? totals.handles / 2 : 0)
{
    if (!workers) throw std::invalid_argument("Worker limit must be positive");
    host_group_ = std::make_shared<host::ProcessGroup>(host_memory, workers * 17 + 2);
    root_ = std::make_shared<GuestProcess>();
    root_->id = 1;
    root_->parent = 0;
    root_->resources = totals;
    root_->resources.memory -= free_memory_;
    root_->resources.handles -= free_handles_;
    configure(root_, creates);
    processes_.emplace(1, root_);
}

Processes::Compilation::~Compilation()
{
    std::lock_guard<std::mutex> lock(owner_.mutex_);
    --owner_.compilations_;
    owner_.changed_.notify_all();
}

std::unique_ptr<Processes::Compilation> Processes::compilation(const std::shared_ptr<host::Cancellation>& cancellation)
{
    std::unique_lock<std::mutex> lock(mutex_);
    while (compilations_ >= 2 && !cancellation->cancelled()) changed_.wait_for(lock, std::chrono::milliseconds(10));
    if (cancellation->cancelled()) throw std::runtime_error("Compilation cancelled");
    auto lease = std::make_unique<Compilation>(*this);
    ++compilations_;
    return lease;
}

Processes::~Processes()
{
    stop_descendants(1, 0xc0000120u);
    join_descendants(1);
}

void Processes::configure(const std::shared_ptr<GuestProcess>& process, bool creates)
{
    std::lock_guard<std::mutex> lock(mutex_);
    process->write_available = creates ? process->resources.write / 2 : 0;
    process->fuel_available = creates ? process->resources.fuel / 2 : 0;
    process->execution_fuel = process->resources.fuel - process->fuel_available;
}

bool Processes::descendant(std::uint32_t id, std::uint32_t ancestor) const
{
    auto entry = processes_.find(id);
    while (entry != processes_.end() && entry->second->parent) {
        if (entry->second->parent == ancestor) return true;
        entry = processes_.find(entry->second->parent);
    }
    return false;
}

void Processes::join(const std::shared_ptr<GuestProcess>& process)
{
    std::lock_guard<std::mutex> lock(process->join_mutex);
    if (process->service.joinable()) process->service.join();
}

void Processes::reap()
{
    std::vector<std::shared_ptr<GuestProcess>> finished;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : processes_)
            if (item.first != 1 && item.second->phase == ProcessPhase::complete) finished.push_back(item.second);
    }
    for (const auto& process : finished) join(process);
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& process : finished) {
        if (process->granted) continue;
        bool children = false;
        for (const auto& item : processes_) if (item.second->parent == process->id) children = true;
        if (!children) processes_.erase(process->id);
    }
}

FileResult Processes::reserve(std::uint32_t parent_id, std::uint64_t fuel, std::shared_ptr<GuestProcess>& result)
{
    reap();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = processes_.find(parent_id);
    if (found == processes_.end() || found->second->cancellation->cancelled()) return {0xc0000120u};
    auto& parent = *found->second;
    if ((parent.resources.fuel && (!fuel || !parent.fuel_available)) || live_ >= worker_limit_ ||
        processes_.size() >= (std::max)(64u, worker_limit_ * 8) || next_id_ == UINT32_MAX)
        return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto memory = (std::min)(parent.resources.memory, free_memory_) / 2;
    const auto handles = (std::min)(parent.resources.handles, free_handles_) / 2;
    fuel = parent.resources.fuel ? (std::min)(fuel, (std::max)(UINT64_C(1), parent.fuel_available / 2)) : 0;
    if (memory < 2 * 1024 * 1024 || handles < 2) return {WANI_STATUS_QUOTA_EXCEEDED};
    auto process = std::make_shared<GuestProcess>();
    if (const auto error = host::create_wait_object(WANI_EVENT_CREATE, 8, 0, 0, process->completion))
        return {error};
    process->id = next_id_++;
    process->parent = parent_id;
    process->resources = {memory, handles, parent.write_available / 2, fuel};
    process->execution_fuel = fuel;
    process->write_available = process->fuel_available = 0;
    processes_.emplace(process->id, process);
    free_memory_ -= memory;
    free_handles_ -= handles;
    parent.write_available -= process->resources.write;
    parent.fuel_available -= fuel;
    ++live_;
    peak_live_ = (std::max)(peak_live_, live_);
    result = std::move(process);
    return {};
}

void Processes::attach(const std::shared_ptr<GuestProcess>& process, std::shared_ptr<host::Worker> worker)
{
    std::lock_guard<std::mutex> lock(mutex_);
    process->native_id = worker->process_id();
    process->worker = std::move(worker);
    if (!process->parent) process->phase = ProcessPhase::running;
    if (process->cancellation->cancelled()) process->worker->terminate(process->cancellation->code());
}

void Processes::start(const std::shared_ptr<GuestProcess>& process, bool suspended, std::function<ProcessResult()> execute)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (process->cancellation->cancelled()) throw std::runtime_error("Process creation cancelled");
    process->phase = suspended ? ProcessPhase::suspended : ProcessPhase::running;
    process->service = std::thread([this, process, execute = std::move(execute)] {
        {
            std::unique_lock<std::mutex> lock(mutex_);
            while (process->phase == ProcessPhase::suspended && !process->cancellation->cancelled())
                changed_.wait_for(lock, std::chrono::milliseconds(10));
            if (process->cancellation->cancelled()) process->phase = ProcessPhase::stopping;
        }
        ProcessResult result{process->cancellation->code(), process->resources.write};
        if (!process->cancellation->cancelled()) {
            try { result = execute(); }
            catch (...) { result = {process->cancellation->cancelled() ? process->cancellation->code() : 0xc0000001u, 0}; }
        }
        // The callable owns startup grants. Release those before completion.
        auto cleanup = std::move(execute);
        cleanup = {};
        complete(process, result.code, result.unused_write);
    });
}

void Processes::stop(std::uint32_t id, std::uint32_t code)
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& item : processes_) {
        auto& process = *item.second;
        if (item.first != id && !descendant(item.first, id)) continue;
        if (process.phase == ProcessPhase::complete) continue;
        process.cancellation->cancel(code);
        process.phase = ProcessPhase::stopping;
        if (process.worker) process.worker->terminate(process.cancellation->code());
    }
    changed_.notify_all();
}

void Processes::stop_descendants(std::uint32_t id, std::uint32_t code)
{
    std::vector<std::uint32_t> children;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : processes_) if (item.second->parent == id) children.push_back(item.first);
    }
    for (const auto child : children) stop(child, code);
}

void Processes::join_descendants(std::uint32_t id)
{
    std::vector<std::shared_ptr<GuestProcess>> children;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : processes_) if (descendant(item.first, id)) children.push_back(item.second);
    }
    // Deepest processes are created later. Their parents can also join them.
    for (auto it = children.rbegin(); it != children.rend(); ++it) join(*it);
}

void Processes::complete(const std::shared_ptr<GuestProcess>& process, std::uint32_t code, std::uint64_t unused_write)
{
    stop_descendants(process->id, 0xc0000120u);
    join_descendants(process->id);
    std::shared_ptr<host::Worker> worker;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (process->phase == ProcessPhase::complete) return;
        worker = process->worker;
    }
    if (worker) {
        worker->terminate(code);
        worker->wait();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (process->phase == ProcessPhase::complete) return;
    if (process->cancellation->cancelled()) code = process->cancellation->code();
    process->exit_code = code;
    for (const auto& item : processes_)
        if (descendant(item.first, process->id)) item.second->granted = false;
    if (completed_.size() == 4096) completed_.pop_front();
    completed_.push_back({process->id, process->parent, process->native_id, code,
        process->execution_fuel, process->unused_fuel, process->fuel_reported});
    ++completions_;
    process->worker.reset();
    process->phase = ProcessPhase::complete;
    if (process->parent) host::signal_event(process->completion);
    if (process->parent) {
        free_memory_ += process->resources.memory;
        free_handles_ += process->resources.handles;
        auto parent = processes_.find(process->parent);
        if (parent != processes_.end()) {
            parent->second->write_available += unused_write;
            parent->second->fuel_available += process->unused_fuel + process->fuel_available;
        }
    }
    --live_;
    changed_.notify_all();
}

void Processes::rollback(const std::shared_ptr<GuestProcess>& process)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        process->unused_fuel = process->resources.fuel;
        process->fuel_available = 0;
    }
    complete(process, 0xc0000001u, process->resources.write);
    std::lock_guard<std::mutex> lock(mutex_);
    process->granted = false;
}

std::uint64_t Processes::unused_write(std::uint32_t id) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return processes_.at(id)->write_available;
}

std::uint64_t Processes::claim_write(std::uint32_t id)
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto& available = processes_.at(id)->write_available;
    const auto bytes = available;
    available = 0;
    return bytes;
}

void Processes::return_write(std::uint32_t id, std::uint64_t bytes)
{
    std::lock_guard<std::mutex> lock(mutex_);
    processes_.at(id)->write_available += bytes;
}

FileResult Processes::report_fuel(std::uint32_t id, std::uint64_t unused)
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto& process = *processes_.at(id);
    if (process.fuel_reported || unused > process.execution_fuel) return {WANI_STATUS_INVALID_PARAMETER};
    process.fuel_reported = true;
    process.unused_fuel = unused;
    return {};
}

void Processes::write_report(const std::filesystem::path& path) const
{
    if (path.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto host = host_group_->statistics();
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) throw std::runtime_error("Cannot open process report");
    file << "{\"version\":1,\"live\":" << live_ << ",\"peak_live\":" << peak_live_
        << ",\"completed\":" << completions_ << ",\"omitted\":" << completions_ - completed_.size()
        << ",\"host_memory_limit\":" << host.memory_limit << ",\"host_peak_memory\":" << host.peak_memory
        << ",\"host_total_processes\":" << host.total_processes << ",\"host_active_processes\":" << host.active_processes
        << ",\"processes\":[";
    bool comma = false;
    for (const auto& process : completed_) {
        if (comma) file << ',';
        comma = true;
        file << "{\"id\":" << process.id << ",\"parent\":" << process.parent << ",\"native_id\":" << process.native_id
            << ",\"exit_code\":" << process.code << ",\"execution_fuel\":" << process.execution_fuel
            << ",\"unused_fuel\":" << process.unused_fuel
            << ",\"fuel_reported\":" << (process.fuel_reported ? "true" : "false") << '}';
    }
    file << "]}\n";
    if (!file) throw std::runtime_error("Cannot write process report");
}

FileResult Processes::control(std::uint32_t parent, std::uint32_t id, std::uint32_t operation,
    std::uint32_t argument, void* output)
{
    std::unique_lock<std::mutex> lock(mutex_);
    const auto found = processes_.find(id);
    if (found == processes_.end() || found->second->parent != parent || !found->second->granted)
        return {WANI_STATUS_INVALID_HANDLE};
    const auto process = found->second;
    if (operation == static_cast<std::uint32_t>(Operation::process_close)) { process->granted = false; return {}; }
    if (operation == static_cast<std::uint32_t>(Operation::process_terminate)) {
        lock.unlock();
        stop(id, argument);
        return {};
    }
    if (operation == static_cast<std::uint32_t>(Operation::process_resume)) {
        const std::uint32_t previous = process->phase == ProcessPhase::suspended;
        if (previous) process->phase = ProcessPhase::running;
        changed_.notify_all();
        std::memcpy(output, &previous, sizeof(previous));
        return {};
    }
    if (operation != static_cast<std::uint32_t>(Operation::process_query)) return {WANI_STATUS_INVALID_PARAMETER};
    const bool complete = process->phase == ProcessPhase::complete;
    const wani_process_state state{process->id, 1, complete ? process->exit_code : 259u,
        process->phase == ProcessPhase::suspended, complete};
    std::memcpy(output, &state, sizeof(state));
    return {};
}
}
