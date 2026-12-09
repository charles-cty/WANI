// SPDX-License-Identifier: Apache-2.0
#include <cstdint>
#include <windows.h>
#include "common/protocol.hpp"

namespace {
struct Run {
    std::uint32_t artifact_bytes;
    std::uint32_t memory_bytes;
    std::uint64_t fuel;
    std::uint32_t address_bits;
    std::uint32_t protection;
    std::uint32_t wake;
    std::uint32_t section;
};
struct Result {
    std::uint32_t exit_code;
    std::uint32_t success;
    unsigned char diagnostic[512];
};
}

#ifdef WANI_AOT_TEST_WORKER
#include "host/worker.hpp"
#include "host/windows/aot_platform.hpp"
#include "host/windows/vm.hpp"
#include "host/windows/memory_access.hpp"
#include <cstdlib>

// This engine fixture has no broker translation service. A request must fail.
extern "C" unsigned char* wani_translation_compile(const unsigned char*, std::size_t,
    std::uint32_t, std::size_t* bytes)
{
    *bytes = 0;
    return nullptr;
}
extern "C" void wani_translation_free(unsigned char*) {}
extern "C" bool wani_report_fuel(std::uint64_t) { return true; }
extern "C" [[noreturn]] void wani_control_failure(const unsigned char*, std::size_t)
{
    wani::host::exit_worker(12);
}

extern "C" {
__declspec(dllimport) NTSTATUS NTAPI NtCreateThreadEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
    PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
__declspec(dllimport) NTSTATUS NTAPI NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    PLARGE_INTEGER, ULONG, ULONG, HANDLE);
}

namespace {
struct Notify {
    wani::host::GuestVm& vm;
    std::uintptr_t address;
    volatile LONG stop = 0;
};

DWORD WINAPI notify_waiter(void* context)
{
    const auto& notify = *static_cast<const Notify*>(context);
    while (!ReadAcquire(&notify.stop)) {
        if (notify.vm.wake(notify.address, 1)) break;
        wani::host::wait_clock(WANI_CLOCK_WAIT_RELATIVE, 10000);
    }
    return 0;
}

void run_guest(const Run& run, const unsigned char* artifact, Result& result)
{
    using wani::host::GuestAddressWidth;
    wani::host::GuestVm vm(GuestAddressWidth::wasm64, run.memory_bytes);
    if (vm.initialize() < 0) wani::host::exit_worker(4);
    std::uintptr_t address = 0x300000000ull;
    const auto bytes = wani::host::host_page_bytes;
    if (run.section) {
        LARGE_INTEGER section_size{};
        section_size.QuadPart = bytes;
        HANDLE section = nullptr;
        if (NtCreateSection(&section, SECTION_MAP_READ | SECTION_MAP_WRITE, nullptr,
            &section_size, PAGE_READWRITE, SEC_COMMIT, nullptr) < 0) wani::host::exit_worker(5);
        auto alias = address + wani::host::host_allocation_granularity;
        const auto first = vm.map(address, bytes, section, 0, PAGE_READWRITE);
        const auto second = vm.map(alias, bytes, section, 0, PAGE_READWRITE);
        NtClose(section);
        if (first < 0 || second < 0) wani::host::exit_worker(5);
    } else if (vm.reserve(address, bytes, PAGE_READWRITE, true) < 0) wani::host::exit_worker(5);
    *reinterpret_cast<volatile unsigned char*>(address) = 37;
    ULONG old = 0;
    if (vm.protect(address, bytes, run.protection, old) < 0) wani::host::exit_worker(6);
    if (run.protection == PAGE_NOACCESS) {
        unsigned char unchanged = 93;
        if (wani::host::read_guest_bytes(&unchanged, reinterpret_cast<const void*>(address), 1) !=
            static_cast<NTSTATUS>(0xc0000005) || unchanged != 93) wani::host::exit_worker(9);
    }
    Notify notify{vm, address};
    HANDLE thread = nullptr;
    if (run.wake && NtCreateThreadEx(&thread, SYNCHRONIZE, nullptr, reinterpret_cast<HANDLE>(-1),
        reinterpret_cast<void*>(notify_waiter), &notify, 0, 0, 0, 0, nullptr) < 0) wani::host::exit_worker(7);
    result.success = wani_aot_run(artifact, run.artifact_bytes, run.fuel, run.memory_bytes,
        run.address_bits, &vm, nullptr, &result.exit_code, result.diagnostic, sizeof(result.diagnostic));
    if (thread) {
        InterlockedExchange(&notify.stop, 1);
        if (NtWaitForSingleObject(thread, FALSE, nullptr) < 0) wani::host::exit_worker(8);
        NtClose(thread);
    }
}
}

extern "C" WANI_NOINLINE void worker_main()
{
    wani::host::Channel channel;
    Run run{};
    if (!wani::host::initialize_worker(channel) || !wani::host::initialize_aot_platform() ||
        !channel.receive(&run, sizeof(run)) || !run.artifact_bytes || run.artifact_bytes > wani::max_artifact_bytes ||
        (run.address_bits != 32 && run.address_bits != 64))
        wani::host::exit_worker(1);
    auto* artifact = static_cast<unsigned char*>(calloc(run.artifact_bytes, 1));
    if (!artifact || !channel.receive(artifact, run.artifact_bytes)) wani::host::exit_worker(2);
    Result result{};
    run_guest(run, artifact, result);
    free(artifact);
    const bool sent = channel.send(&result, sizeof(result));
    wani::host::destroy_worker();
    wani::host::exit_worker(sent ? 0 : 3);
}
#else
#include "host/process.hpp"
#include "host/windows/handle.hpp"
#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>
#include <thread>

static int check_console_events()
{
    using wani::host::ConsoleEvents;
    const auto require = [](bool condition) { if (!condition) throw std::runtime_error("Console event grant check failed"); };
    require(!ConsoleEvents::broadcast(CTRL_C_EVENT));
    auto first = std::make_unique<ConsoleEvents>();
    ConsoleEvents second;
    require(ConsoleEvents::broadcast(CTRL_C_EVENT));
    std::uint64_t first_grants[2], second_grants[2];
    first->transfer(GetCurrentProcess(), first_grants);
    second.transfer(GetCurrentProcess(), second_grants);
    wani::UniqueHandle first_c(reinterpret_cast<HANDLE>(first_grants[0])), first_break(reinterpret_cast<HANDLE>(first_grants[1]));
    wani::UniqueHandle second_c(reinterpret_cast<HANDLE>(second_grants[0])), second_break(reinterpret_cast<HANDLE>(second_grants[1]));
    /* Startup latches retain an event until the receiving worker begins waiting. */
    require(WaitForSingleObject(first_c.get(), 0) == WAIT_OBJECT_0);
    require(WaitForSingleObject(second_c.get(), 0) == WAIT_OBJECT_0);
    require(!SetEvent(first_c.get()) && GetLastError() == ERROR_ACCESS_DENIED);
    for (unsigned i = 0; i < 3; ++i) require(ConsoleEvents::broadcast(CTRL_C_EVENT));
    require(WaitForSingleObject(first_c.get(), 0) == WAIT_OBJECT_0 && WaitForSingleObject(first_c.get(), 0) == WAIT_TIMEOUT);
    require(WaitForSingleObject(second_c.get(), 0) == WAIT_OBJECT_0 && WaitForSingleObject(second_c.get(), 0) == WAIT_TIMEOUT);
    first.reset();
    require(ConsoleEvents::broadcast(CTRL_BREAK_EVENT));
    require(WaitForSingleObject(first_break.get(), 0) == WAIT_TIMEOUT);
    require(WaitForSingleObject(second_break.get(), 0) == WAIT_OBJECT_0);
    require(!ConsoleEvents::broadcast(CTRL_CLOSE_EVENT));
    /* Subscription shutdown and source delivery use the same lifetime lock. */
    std::atomic<bool> stop{false};
    std::thread source([&] { while (!stop.load()) ConsoleEvents::broadcast(CTRL_C_EVENT); });
    for (unsigned i = 0; i < 100; ++i) { ConsoleEvents temporary; }
    stop.store(true);
    source.join();
    return 0;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wstring_view(argv[1]) == L"--console-events") {
        try { return check_console_events(); }
        catch (const std::exception& failure) { std::cerr << failure.what() << '\n'; return 1; }
    }
    if (argc != 4) return 1;
    const std::wstring_view expected(argv[2]);
    const std::wstring_view target(argv[3]);
    try {
        std::ifstream wasm(std::filesystem::path(argv[1]), std::ios::binary | std::ios::ate);
        const auto length = wasm.tellg();
        if (length <= 0 || length > wani::max_module_bytes) throw std::runtime_error("Invalid module length");
        std::vector<unsigned char> module(static_cast<std::size_t>(length));
        wasm.seekg(0);
        if (!wasm.read(reinterpret_cast<char*>(module.data()), length)) throw std::runtime_error("Cannot read module");
        wani::host::CompiledGuest guest;
        try {
            guest = wani::host::compile_aot(module, 10000);
        } catch (const std::runtime_error& error) {
            if (expected == L"invalid-module" && std::string_view(error.what()) == "AOT compilation failed") return 0;
            throw;
        }
        const DWORD protection = expected == L"access-violation" ? PAGE_NOACCESS :
            expected == L"guard-page" ? PAGE_READWRITE | PAGE_GUARD : PAGE_READWRITE;
        const auto address_bits = target == L"wasm32" ? 32u : 64u;
        if (guest.address_bits != (expected == L"wrong-width" ? 64u : address_bits)) {
            std::cerr << "Unexpected compiler address width " << guest.address_bits << '\n';
            return 1;
        }
        const Run run{static_cast<std::uint32_t>(guest.artifact.size()), 4 * 1024 * 1024, 5000000,
            address_bits, protection, expected == L"atomic-wake", expected == L"section-alias"};
        Result result{};
        wani::host::Worker worker(5000);
        const bool received = worker.send(&run, sizeof(run)) && worker.send(guest.artifact.data(), run.artifact_bytes) &&
            worker.receive(&result, sizeof(result));
        const auto exit_code = worker.wait();
        if (!received || exit_code) {
            std::cerr << "AOT worker exit status 0x" << std::hex << exit_code << '\n';
            return 1;
        }
        const std::string_view diagnostic_bytes(reinterpret_cast<const char*>(result.diagnostic), sizeof(result.diagnostic));
        const auto diagnostic = diagnostic_bytes.substr(0, diagnostic_bytes.find('\0'));
        const auto address = "0x0000000300000000";
        if (!result.success && diagnostic.find("out of bounds memory access") != std::string_view::npos) {
            if ((expected == L"access-violation" || expected == L"guard-page") &&
                diagnostic.find(address) != std::string_view::npos &&
                diagnostic.find("VEH: code=") != std::string_view::npos &&
                diagnostic.find("operation=read") != std::string_view::npos &&
                diagnostic.find("address=0x300000000") != std::string_view::npos &&
                diagnostic.find(expected == L"guard-page" ? "code=0x80000001" : "code=0xc0000005") != std::string_view::npos)
                return 0;
            if (expected == L"wasm64-offset-overflow" && diagnostic.find("guest memory access at") == std::string_view::npos)
                return 0;
            if (expected == L"bulk-fault" &&
                diagnostic.find("VEH:") == std::string_view::npos) return 0;
            if (expected == L"atomic-bounds" &&
                diagnostic.find("operation=instruction") != std::string_view::npos) return 0;
        }
        if (expected == L"atomic-misaligned" && !result.success &&
            diagnostic.find("unaligned atomic") != std::string_view::npos) return 0;
        if (expected == L"atomic-unshared" && !result.success &&
            diagnostic.find("atomic wait on non-shared memory") != std::string_view::npos) return 0;
        if (expected == L"out-of-fuel" && !result.success &&
            diagnostic.find("all fuel consumed") != std::string_view::npos) return 0;
        if (expected == L"wrong-width" && !result.success &&
            diagnostic.find("unexpected guest execution mode") != std::string_view::npos) return 0;
        if ((expected == L"37" || expected == L"atomic-wake" || expected == L"section-alias") &&
            result.success && result.exit_code == 37) return 0;
        std::cerr << "Unexpected AOT result " << result.exit_code << ' ' << diagnostic << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
#endif
