// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/cancellation.hpp"
#include "host/process.hpp"
#include "host/result.hpp"
#include "objects.hpp"
#include <condition_variable>
#include <functional>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

namespace wani {
enum class ProcessPhase { preparing, suspended, running, stopping, complete };
struct ProcessResources {
    std::uint32_t memory, handles;
    std::uint64_t write, fuel;
};
struct ProcessResult { std::uint32_t code; std::uint64_t unused_write; };
struct GuestProcess {
    std::uint32_t id, parent, native_id = 0;
    ProcessResources resources;
    ProcessPhase phase = ProcessPhase::preparing;
    std::shared_ptr<host::Cancellation> cancellation = std::make_shared<host::Cancellation>();
    std::shared_ptr<host::Worker> worker;
    host::Object completion;
    std::thread service;
    std::mutex join_mutex;
    std::uint32_t exit_code = 259;
    bool granted = true;
    std::uint64_t write_available, fuel_available;
    std::uint64_t execution_fuel = 0, unused_fuel = 0;
    bool fuel_reported = false;
};

// Registry locks protect metadata only. Native waits and service joins run
// after releasing the registry lock.
class Processes {
public:
    Processes(ProcessResources totals, std::uint32_t workers, bool root_creates,
        std::uint64_t host_memory = 8ull * 1024 * 1024 * 1024);
    ~Processes();
    std::shared_ptr<GuestProcess> root() const { return root_; }
    std::shared_ptr<ObjectGroup> objects() const { return objects_; }
    std::shared_ptr<host::ProcessGroup> host_group() const { return host_group_; }
    class Compilation {
    public:
        explicit Compilation(Processes& owner) : owner_(owner) {}
        ~Compilation();
    private:
        Processes& owner_;
    };
    std::unique_ptr<Compilation> compilation(const std::shared_ptr<host::Cancellation>& cancellation);
    FileResult reserve(std::uint32_t parent, std::uint64_t fuel, std::shared_ptr<GuestProcess>& result);
    void attach(const std::shared_ptr<GuestProcess>& process, std::shared_ptr<host::Worker> worker);
    void configure(const std::shared_ptr<GuestProcess>& process, bool creates);
    void start(const std::shared_ptr<GuestProcess>& process, bool suspended, std::function<ProcessResult()> execute);
    void complete(const std::shared_ptr<GuestProcess>& process, std::uint32_t code, std::uint64_t unused_write);
    void rollback(const std::shared_ptr<GuestProcess>& process);
    void stop(std::uint32_t id, std::uint32_t code);
    void stop_descendants(std::uint32_t id, std::uint32_t code);
    void join_descendants(std::uint32_t id);
    FileResult control(std::uint32_t parent, std::uint32_t id, std::uint32_t operation,
        std::uint32_t argument, void* output);
    std::uint64_t unused_write(std::uint32_t id) const;
    std::uint64_t claim_write(std::uint32_t id);
    void return_write(std::uint32_t id, std::uint64_t bytes);
    FileResult report_fuel(std::uint32_t id, std::uint64_t unused);
    void write_report(const std::filesystem::path& path) const;
private:
    bool descendant(std::uint32_t id, std::uint32_t ancestor) const;
    void join(const std::shared_ptr<GuestProcess>& process);
    void reap();
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint32_t, std::shared_ptr<GuestProcess>> processes_;
    std::shared_ptr<GuestProcess> root_;
    std::shared_ptr<ObjectGroup> objects_ = std::make_shared<ObjectGroup>();
    std::shared_ptr<host::ProcessGroup> host_group_;
    unsigned compilations_ = 0;
    struct Completion {
        std::uint32_t id, parent, native_id, code;
        std::uint64_t execution_fuel, unused_fuel;
        bool fuel_reported;
    };
    std::deque<Completion> completed_;
    std::uint64_t completions_ = 0;
    std::uint32_t peak_live_ = 1;
    std::uint32_t next_id_ = 2, worker_limit_, live_ = 1;
    std::uint32_t free_memory_, free_handles_;
};
}
