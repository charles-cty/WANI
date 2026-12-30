// SPDX-License-Identifier: Apache-2.0
#include "transport.hpp"
#include <string.h>
#include <windows.h>

extern "C" __declspec(dllimport) void NTAPI RtlAcquireSRWLockExclusive(PSRWLOCK);
extern "C" __declspec(dllimport) void NTAPI RtlReleaseSRWLockExclusive(PSRWLOCK);

namespace wani::worker {
Channel channel;
SRWLOCK broker_lock = SRWLOCK_INIT;
unsigned char diagnostic[1024];

BrokerCall::BrokerCall() { RtlAcquireSRWLockExclusive(&broker_lock); }
BrokerCall::~BrokerCall() { RtlReleaseSRWLockExclusive(&broker_lock); }

bool exchange(wani::Request request, wani::Response& response)
{
    if (channel.sequence == UINT32_MAX) return false;
    request.magic = wani::protocol_magic;
    request.version = wani::transport_version;
    request.sequence = ++channel.sequence;
    if (!channel.connection.send(&request, sizeof(request))) return false;
    if (wani::request_has_payload(request.operation) &&
        !channel.connection.send(channel.payload, request.length)) return false;
    if (!channel.connection.receive(&response, sizeof(response))) return false;
    if (response.magic != wani::protocol_magic || response.version != wani::transport_version ||
        response.sequence != request.sequence || response.payload_bytes > WANI_MAX_TRANSFER_BYTES) return false;
    if (request.operation == wani::Operation::translation_read || request.operation == wani::Operation::read || request.operation == wani::Operation::terminal_read) {
        if (response.value > request.length || response.payload_bytes != response.value ||
            (response.status != 0 && response.value != 0)) return false;
        if (request.operation == wani::Operation::terminal_read &&
            response.value % wani::stream_read_unit(request.flags)) return false;
    } else if (request.operation == wani::Operation::async_collect || request.operation == wani::Operation::async_cancel) {
        if (response.value > WANI_MAX_TRANSFER_BYTES || response.payload_bytes > request.length ||
            (response.payload_bytes && response.payload_bytes != response.value)) return false;
    } else if (request.operation == wani::Operation::directory_query) {
        if (response.value > request.offset || response.payload_bytes != response.value ||
            (response.status && response.value)) return false;
    } else if (request.operation == wani::Operation::file_allocated_ranges) {
        if (response.value > request.flags || response.payload_bytes != response.value ||
            response.value % sizeof(wani_file_range) ||
            (response.status && response.status != WANI_STATUS_BUFFER_OVERFLOW && response.value) ||
            (response.status == WANI_STATUS_BUFFER_OVERFLOW && !response.value)) return false;
    } else if (request.operation == wani::Operation::file_name) {
        if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
            const bool fits = response.value <= request.length;
            if (response.value < 2 || response.value > WANI_MAX_FILE_NAME_BYTES || (response.value & 1) ||
                fits != (response.status == WANI_STATUS_SUCCESS) ||
                response.payload_bytes != (fits ? response.value : request.length)) return false;
        } else if (response.value || response.payload_bytes) return false;
    } else if (request.operation == wani::Operation::process_spawn ||
        request.operation == wani::Operation::process_query || request.operation == wani::Operation::process_resume) {
        const auto bytes = request.operation == wani::Operation::process_spawn ? sizeof(wani::ChildGrant) :
            request.operation == wani::Operation::process_query ? sizeof(wani_process_state) : sizeof(std::uint32_t);
        if (response.value || response.payload_bytes != (response.status ? 0 : bytes)) return false;
    } else if (request.operation == wani::Operation::file_section) {
        if (response.value || response.payload_bytes != (response.status ? 0 : sizeof(wani::FileSectionGrant)))
            return false;
    } else if (request.operation == wani::Operation::machine_query) {
        if (response.payload_bytes > request.length ||
            response.payload_bytes != ((response.status & 0x80000000u) ? 0 : response.value)) return false;
    } else if (request.operation == wani::Operation::clock_zone) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_time_zone))) return false;
    } else if (request.operation == wani::Operation::clock_calendar) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_calendar_time))) return false;
    } else if (request.operation == wani::Operation::clock_zone_lookup) {
        if (response.payload_bytes != (response.status ? 0 : wani::zone_lookup_result_bytes(request.flags))) return false;
    } else if (request.operation == wani::Operation::random_bytes) {
        if (response.value || response.payload_bytes != (response.status ? 0 : request.length)) return false;
    } else if (request.operation == wani::Operation::text_code_page) {
        if (response.status && response.value) return false;
        if (request.offset && response.value > request.offset) return false;
        if (response.payload_bytes != (request.offset ? response.value : 0)) return false;
    } else if (request.operation == wani::Operation::console_title_set) {
        if (response.value || response.payload_bytes) return false;
    } else if (request.operation == wani::Operation::console_title_read) {
        if (response.payload_bytes > request.length || (response.status && (response.value || response.payload_bytes)) ||
            response.value > WANI_CONSOLE_TITLE_MAX_BYTES ||
            (!(request.flags & WANI_CONSOLE_TITLE_ANSI) && (response.payload_bytes & 1))) return false;
    } else if (request.operation == wani::Operation::terminal_query) {
        const auto size = wani::terminal_query_size(request.handle, request.flags);
        if (response.payload_bytes != (response.status || size == sizeof(std::uint32_t) ? 0 : size)) return false;
    } else if (request.operation == wani::Operation::text_service) {
        if (response.status || response.payload_bytes < sizeof(wani_text_result) ||
            response.payload_bytes > sizeof(wani_text_result) + request.offset) return false;
    } else if (request.operation == wani::Operation::registry_service) {
        if (response.value || response.payload_bytes < sizeof(wani_registry_result) ||
            response.payload_bytes > sizeof(wani_registry_result) + request.offset) return false;
    } else if (request.operation == wani::Operation::pipe_service) {
        if (response.payload_bytes < sizeof(wani_pipe_result) ||
            response.payload_bytes > sizeof(wani_pipe_result) + request.offset) return false;
    } else if (request.operation == wani::Operation::object_service) {
        std::uint32_t operation;
        memcpy(&operation, channel.payload, sizeof(operation));
        const auto bytes = operation == WANI_SECTION_NAMED ? sizeof(wani::NamedSectionGrant) :
            wani::grants_wait_handle(operation) ? sizeof(wani::WaitGrant) :
            operation == WANI_PORT_REMOVE ? sizeof(wani_completion) : sizeof(wani_object_state);
        if (response.payload_bytes != (response.status ? 0u : bytes)) return false;
    } else if (request.operation == wani::Operation::path_info || request.operation == wani::Operation::io_query) {
        if (response.payload_bytes != (response.status ? 0 : wani::metadata_size(request.operation, request.flags, static_cast<std::uint32_t>(request.offset))))
            return false;
    } else if (response.payload_bytes != 0) return false;
    if ((request.operation == wani::Operation::write || request.operation == wani::Operation::terminal_write) &&
        response.value > request.length) return false;
    return channel.connection.receive(channel.payload, response.payload_bytes);
}

std::uint32_t finish(std::uint32_t status, std::uint32_t code)
{
    if (!wani::host::worker_modules_valid()) status = 14;
    wani::Request request{};
    request.operation = wani::Operation::finish;
    request.handle = status;
    request.offset = code;
    while (request.length < sizeof(diagnostic) && diagnostic[request.length]) ++request.length;
    memcpy(channel.payload, diagnostic, request.length);
    wani::Response response{};
    return exchange(request, response) ? status : 10;
}

}
