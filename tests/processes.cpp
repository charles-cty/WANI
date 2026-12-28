// SPDX-License-Identifier: Apache-2.0
#include "broker/processes.hpp"
#include "common/protocol.hpp"
#include <windows.h>
#include <atomic>
#include <iostream>
#include <stdexcept>

static void require(bool value, const char* text)
{
    if (!value) throw std::runtime_error(text);
}

int main()
try {
    {
        wani::Processes native({128 * 1024 * 1024, 256, 65536, 0}, 4, true);
        std::shared_ptr<wani::GuestProcess> child;
        require(!native.reserve(1, 0, child).status && !child->resources.fuel,
            "Native process creation required Wasm fuel");
        native.rollback(child);
        const auto returned = native.claim_write(1);
        require(returned && !native.claim_write(1), "Write credit was claimed twice");
        native.return_write(1, returned);
        require(native.unused_write(1) == returned, "Write credit transfer changed the family budget");
    }
    wani::Processes manager({128 * 1024 * 1024, 256, 65536, 1000000}, 4, true);
    const auto root = manager.root();
    const auto initial_fuel = root->fuel_available, initial_write = root->write_available;
    std::shared_ptr<wani::GuestProcess> children[3], rejected;
    for (auto& child : children) require(!manager.reserve(root->id, 1000, child).status, "Cannot reserve simultaneous siblings");
    require(manager.reserve(root->id, 1000, rejected).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Worker count limit was bypassed");
    manager.rollback(children[1]);
    require(!manager.reserve(root->id, 1000, rejected).status, "Failed creation did not refund worker capacity");
    require(rejected->id != children[1]->id, "Process identity was reused after rollback");
    manager.rollback(rejected);
    for (auto& child : children) if (child->phase != wani::ProcessPhase::complete) manager.rollback(child);
    for (unsigned i = 0; i < 128; ++i) {
        std::shared_ptr<wani::GuestProcess> child;
        require(!manager.reserve(root->id, 1000, child).status, "Repeated rollback exhausted a reservation");
        manager.rollback(child);
        require(root->fuel_available == initial_fuel && root->write_available == initial_write,
            "Failed creation changed the parent's fuel or write allowance");
    }
    std::shared_ptr<wani::GuestProcess> branch, descendant;
    for (unsigned i = 0; i < 96; ++i) {
        std::shared_ptr<wani::GuestProcess> child;
        require(!manager.reserve(root->id, initial_fuel, child).status, "Repeated execution exhausted unused fuel");
        manager.configure(child, true);
        const auto used = 13u + i;
        require(manager.report_fuel(child->id, child->execution_fuel + 1).status == WANI_STATUS_INVALID_PARAMETER,
            "Excess fuel refund was accepted");
        require(!manager.report_fuel(child->id, child->execution_fuel - used).status, "Cannot report remaining fuel");
        require(manager.report_fuel(child->id, 0).status == WANI_STATUS_INVALID_PARAMETER,
            "Fuel was refunded twice");
        const auto allocated = child->resources.fuel;
        const auto before = root->fuel_available;
        manager.complete(child, 0, child->resources.write);
        require(root->fuel_available == before + allocated - used, "Execution fuel was lost or duplicated");
        require(!manager.control(root->id, child->id, static_cast<std::uint32_t>(wani::Operation::process_close),
            0, nullptr).status, "Cannot close budget test child");
    }
    require(!manager.reserve(root->id, 1000, branch).status, "Cannot reserve branch");
    manager.configure(branch, true);
    require(!manager.reserve(branch->id, 100, descendant).status, "Cannot reserve nested child");
    manager.start(descendant, true, [] { return wani::ProcessResult{37, 0}; });
    manager.stop(branch->id, 73);
    std::uint32_t previous = 99;
    require(!manager.control(branch->id, descendant->id,
        static_cast<std::uint32_t>(wani::Operation::process_resume), 0, &previous).status && !previous,
        "Resume restarted a cancelled suspended process");
    manager.join_descendants(root->id);
    wani_process_state state;
    require(!manager.control(branch->id, descendant->id,
        static_cast<std::uint32_t>(wani::Operation::process_query), 0, &state).status && state.complete && state.exit_code == 73,
        "Subtree cancellation was not preserved through completion");
    require(manager.control(root->id, descendant->id,
        static_cast<std::uint32_t>(wani::Operation::process_query), 0, &state).status == WANI_STATUS_INVALID_HANDLE,
        "Ancestor acquired an ungranted descendant control handle");
    manager.rollback(branch);
    std::shared_ptr<wani::GuestProcess> suspended;
    require(!manager.reserve(root->id, 1000, suspended).status, "Cannot reserve suspended deadline case");
    std::atomic<bool> executed{false};
    manager.start(suspended, true, [&] { executed = true; return wani::ProcessResult{0, 0}; });
    // A native deadline sets the token without a process-control request.
    suspended->cancellation->cancel(15);
    manager.join_descendants(root->id);
    require(!executed && !manager.control(root->id, suspended->id,
        static_cast<std::uint32_t>(wani::Operation::process_query), 0, &state).status && state.complete && state.exit_code == 15,
        "Suspended cancellation required a resume or terminate request");
    require(!manager.control(root->id, suspended->id,
        static_cast<std::uint32_t>(wani::Operation::process_close), 0, nullptr).status,
        "Cannot close completed suspended process");
    auto cancellation = std::make_shared<wani::host::Cancellation>();
    auto first = manager.compilation(cancellation), second = manager.compilation(cancellation);
    std::atomic<bool> waiting{false}, cancelled{false};
    std::thread waiter([&] {
        waiting = true;
        try { auto third = manager.compilation(cancellation); }
        catch (const std::exception&) { cancelled = true; }
    });
    while (!waiting) SwitchToThread();
    cancellation->cancel();
    waiter.join();
    require(cancelled, "Queued compiler admission ignored cancellation");
    first.reset();
    second.reset();
    cancellation = std::make_shared<wani::host::Cancellation>();
    require(bool(manager.compilation(cancellation)), "Cancelled compiler wait leaked capacity");
    manager.complete(root, 0, 0);
    std::cout << "Process registry, resource and cancellation checks passed\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
