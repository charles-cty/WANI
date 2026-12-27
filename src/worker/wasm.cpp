// SPDX-License-Identifier: Apache-2.0
#include "pal.hpp"
#include "transport.hpp"
#include "host/windows/aot_platform.hpp"
#include "host/windows/vm.hpp"
#include <string_view>
#include <stdlib.h>
#include <string.h>

namespace wani::worker {
const WaniImport* find_import(const unsigned char* name, std::size_t bytes)
{
    struct Entry {
        std::string_view name;
        WaniImport import;
    };
    static constexpr Entry imports[]{
#define WANI_PAL(name, signature, implementation) {#name, {signature, pal::name}},
#include "services.inc"
#undef WANI_PAL
    };
    const std::string_view requested(reinterpret_cast<const char*>(name), bytes);
    for (const auto& entry : imports)
        if (entry.name == requested) return &entry.import;
    return nullptr;
}

bool initialize_engine() { return host::initialize_aot_platform(); }

bool valid_program(const Startup& startup)
{
    return startup.artifact_bytes && startup.artifact_bytes <= max_artifact_bytes &&
        startup.gas && startup.gas <= INT64_MAX && (startup.address_bits == 32 || startup.address_bits == 64);
}

std::uint32_t run_program(const Startup& startup, const unsigned char* bytes, std::uint32_t& application_exit)
{
    const auto width = startup.address_bits == 32 ?
        wani::host::GuestAddressWidth::wasm32 : wani::host::GuestAddressWidth::wasm64;
    host::GuestVm vm(width, startup.memory_bytes);
    if (vm.initialize() < 0) {
        constexpr char message[] = "Cannot initialize the guest address space";
        memcpy(diagnostic, message, sizeof(message));
        return 11;
    }
    return wani_aot_run(bytes, startup.artifact_bytes, startup.gas, startup.memory_bytes,
        startup.address_bits, &vm, find_import, &application_exit, diagnostic, sizeof(diagnostic)) ? 0u : 12u;
}

}

using namespace wani::worker;

extern "C" unsigned char* wani_translation_compile(const unsigned char* request, std::size_t bytes,
    std::uint32_t address_bits, std::size_t* output_bytes)
{
    const BrokerCall locked;
    *output_bytes = 0;
    if (!bytes || bytes > 32768) return nullptr;
    memcpy(channel.payload, request, bytes);
    wani::Request message{};
    message.operation = wani::Operation::translation_compile;
    message.length = static_cast<std::uint32_t>(bytes);
    message.flags = address_bits;
    wani::Response response{};
    if (!exchange(message, response) || response.status || !response.value || response.value > wani::max_artifact_bytes)
        return nullptr;
    const auto length = response.value;
    auto result = static_cast<unsigned char*>(calloc(length, 1));
    if (!result) return nullptr;
    std::uint32_t offset = 0;
    while (offset < length) {
        const auto count = length - offset < WANI_MAX_TRANSFER_BYTES ? length - offset : WANI_MAX_TRANSFER_BYTES;
        message = {};
        message.operation = wani::Operation::translation_read;
        message.offset = offset;
        message.length = count;
        if (!exchange(message, response) || response.status || response.payload_bytes != count) {
            free(result);
            return nullptr;
        }
        memcpy(result + offset, channel.payload, count);
        offset += count;
    }
    *output_bytes = length;
    return result;
}

extern "C" void wani_translation_free(unsigned char* allocation) { free(allocation); }

extern "C" bool wani_report_fuel(std::uint64_t unused)
{
    const BrokerCall locked;
    wani::Request request{};
    request.operation = wani::Operation::process_fuel;
    request.offset = unused;
    wani::Response response{};
    return exchange(request, response) && !response.status;
}
