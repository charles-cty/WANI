// SPDX-License-Identifier: Apache-2.0
#include "pal.hpp"
#include "transport.hpp"
#include <stdlib.h>
#include <string.h>

namespace wani::worker {
Session session;
static std::uint32_t application_exit;

std::uint32_t execute()
{
    auto& startup = session.startup;
    if (!channel.connection.receive(&startup, sizeof(startup)) || startup.magic != protocol_magic ||
        startup.version != transport_version || !valid_program(startup) ||
        startup.memory_bytes < WANI_PAGE_BYTES || startup.memory_bytes > WANI_MAX_MEMORY_BYTES ||
        !startup.argument_count || startup.argument_count > WANI_MAX_ARGUMENTS ||
        !startup.argument_bytes || startup.argument_bytes > WANI_MAX_ARGUMENT_BYTES ||
        startup.environment_bytes == 1 || startup.environment_bytes > WANI_MAX_ENVIRONMENT_BYTES ||
        startup.namespace_bytes > sizeof(session.namespace_data) || startup.inherited_bytes > sizeof(session.inherited_data) ||
        !startup.process_id || (startup.console_access & ~(WANI_CONSOLE_READ | WANI_CONSOLE_WRITE))) return 10;
    auto bytes = startup.artifact_bytes ? static_cast<unsigned char*>(calloc(startup.artifact_bytes, 1)) : nullptr;
    if (startup.artifact_bytes && !bytes) return 11;
    if ((bytes && !channel.connection.receive(bytes, startup.artifact_bytes)) ||
        !channel.connection.receive(session.argument_data, startup.argument_bytes) ||
        !channel.connection.receive(session.environment_data, startup.environment_bytes) ||
        !channel.connection.receive(session.namespace_data, startup.namespace_bytes) ||
        !channel.connection.receive(session.inherited_data, startup.inherited_bytes) ||
        host::initialize_console_events(startup.console_events)) {
        free(bytes);
        return 10;
    }
    std::uint32_t count = 0;
    for (std::uint32_t index = 0; index < startup.argument_bytes; ++index)
        if (!session.argument_data[index]) ++count;
    const auto size = startup.environment_bytes;
    if (session.argument_data[startup.argument_bytes - 1] || count != startup.argument_count ||
        (size && (session.environment_data[size - 2] || session.environment_data[size - 1]))) {
        free(bytes);
        return 10;
    }
    const auto status = run_program(startup, bytes, application_exit);
    free(bytes);
    return status;
}
}

using namespace wani::worker;

extern "C" [[noreturn]] void wani_control_failure(const unsigned char* message, std::size_t bytes)
{
    const BrokerCall locked;
    const auto count = bytes < sizeof(diagnostic) - 1 ? bytes : sizeof(diagnostic) - 1;
    memcpy(diagnostic, message, count);
    diagnostic[count] = 0;
    wani::host::exit_worker(finish(12, 1));
}

extern "C" WANI_NOINLINE void worker_main()
{
    std::uint32_t status = 14;
    if (wani::host::initialize_worker(channel.connection) && initialize_engine()) {
        status = execute();
        const BrokerCall locked;
        status = finish(status, application_exit);
        wani::host::destroy_worker();
    }
    wani::host::exit_worker(status);
}
