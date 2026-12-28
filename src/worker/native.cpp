// SPDX-License-Identifier: Apache-2.0
#include "pal.hpp"
#include "native-abi.h"
#include "host/windows/vm.hpp"
#include "host/windows/native_context.hpp"
#include "host/windows/native_pe.hpp"
#include <intrin.h>
#include <string.h>

extern "C" void worker_main();
extern "C" [[noreturn]] void wani_control_failure(const unsigned char*, std::size_t);
using Application = int (*)(int, char**);
extern "C" bool wani_native_init_threads();
extern "C" const char* wani_native_sdk_identity();
extern "C" std::uint32_t wani_native_main(Application);
extern "C" __declspec(dllexport) void wani_run(Application);

namespace {
Application application;
wani::host::GuestVm* memory;

template<class... Args>
std::uint32_t invoke(wani::worker::pal::Handler& service, Args... values)
{
    const wani::host::native::HostScope host;
    if (&service == &wani::worker::pal::process_exit) wani::host::native::pe_process_exit();
    // Preserve the full pointer width when passing arguments to the common PAL.
    const std::uint64_t arguments[]{(std::uint64_t)values..., 0};
    std::uint32_t status = 0;
    if (const auto error = service(*memory, arguments, status))
        wani_control_failure(reinterpret_cast<const unsigned char*>(error), strlen(error));
    return status;
}
}

#include "native-bindings.inc"

bool initialize_heap() { return true; }
void destroy_heap() {}

namespace wani::worker {
bool initialize_engine() { return application && !strcmp(wani_native_sdk_identity(), WANI_NATIVE_SDK_ID) && wani_native_init_threads(); }

bool valid_program(const Startup& startup)
{
    return startup.address_bits == 64 && startup.sdk_abi == 0 &&
        (wani::host::native::pe_target() ? startup.artifact_bytes != 0 : startup.artifact_bytes == 0);
}

std::uint32_t run_program(const Startup& startup, const unsigned char* bytes, std::uint32_t&)
{
    host::GuestVm vm(host::GuestAddressWidth::native64, startup.memory_bytes);
    if (vm.initialize() < 0) return 11;
    memory = &vm;
    wani::host::native::pe_input(vm, bytes, startup.artifact_bytes);
    // Keep the address space alive until the process exits, including for detached threads.
    wani_process_exit(wani_native_main(application));
}

}

extern "C" __declspec(dllexport) void wani_run(Application entry)
{
    application = entry;
    worker_main();
    __fastfail(7);
}

extern "C" __declspec(dllexport) void wani_run_pe()
{
    wani::host::native::select_pe_target();
    wani_run(wani::host::native::pe_main);
}
