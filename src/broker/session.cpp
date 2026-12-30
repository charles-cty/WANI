// SPDX-License-Identifier: Apache-2.0
#include "session.hpp"
#include "host/registry.hpp"
#include "files.hpp"
#include "children.hpp"
#include "host/process.hpp"
#include "host/channel.hpp"
#include "common/protocol.hpp"
#include "host/text.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <string>
#include <stdexcept>
#include <cstring>
#include <chrono>
#include <optional>

namespace wani {
namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
}
host::CompiledGuest prepare_module(const std::filesystem::path& module, const host::AotOptions& options,
    host::RunMetrics& metrics, std::uint32_t timeout_ms)
{
    const auto start = std::chrono::steady_clock::now();
    std::ifstream file(module, std::ios::binary | std::ios::ate);
    check(static_cast<bool>(file), "Cannot open WASM module");
    const auto length = file.tellg();
    check(length > 0 && length <= wani::max_module_bytes, "Module size is outside the supported range");
    std::vector<unsigned char> bytes(static_cast<std::size_t>(length));
    file.seekg(0);
    check(static_cast<bool>(file.read(reinterpret_cast<char*>(bytes.data()), length)), "Cannot read WASM module");
    metrics.module_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    return host::prepare_aot(bytes, options, metrics, timeout_ms);
}
int run(const std::filesystem::path& module,
    const Limits& config, const Arguments& arguments, const std::vector<char>& environment, bool native, bool native_pe)
{
    host::RunMetrics metrics;
    native_pe = native_pe || native;
    auto compiled = native_pe ? host::CompiledGuest{64, {}, true, host::ExecutionBackend::native_pe} :
        prepare_module(module, config.aot, metrics, config.timeout_ms);
    if (native_pe) {
        std::ifstream file(module, std::ios::binary | std::ios::ate);
        check(static_cast<bool>(file), "Cannot open native PE image");
        const auto length = file.tellg();
        check(length > 0 && length <= max_module_bytes, "Native PE size is outside the supported range");
        compiled.artifact.resize(static_cast<std::size_t>(length));
        file.seekg(0);
        check(static_cast<bool>(file.read(reinterpret_cast<char*>(compiled.artifact.data()), length)), "Cannot read native PE image");
    }
    Limits family = config;
    family.machine = std::make_shared<host::Machine>(host::resolve_machine(config.machine_profile));
    family.backend = compiled.backend;
    if (compiled.backend != host::ExecutionBackend::wasm) family.gas = 0;
    family.registry = std::make_shared<host::RegistryHive>(config.registry_path, config.write_bytes, family.machine->identities);
    family.processes = std::make_shared<Processes>(ProcessResources{config.memory_bytes, config.handles,
        config.write_bytes, family.gas}, config.workers, compiled.creates_processes, config.host_memory_bytes);
    family.process = family.processes->root();
    family.memory_bytes = family.process->resources.memory;
    family.handles = family.process->resources.handles;
    auto worker = std::make_shared<host::Worker>(config.timeout_ms, compiled.address_bits, family.process->cancellation,
        family.processes->host_group(), native_pe ? std::filesystem::path{L"wani-worker-pe.exe"} : std::filesystem::path{});
    family.processes->attach(family.process, worker);
    try {
        const auto code = run_prepared(compiled, family, arguments, environment, *worker, &metrics);
        family.processes->complete(family.process, static_cast<std::uint32_t>(code), 0);
        family.processes->write_report(config.process_report);
        return code;
    } catch (...) {
        family.processes->stop(family.process->id, 0xc0000120u);
        family.processes->join_descendants(family.process->id);
        family.processes->complete(family.process, 0xc0000120u, 0);
        family.processes->write_report(config.process_report);
        check(!worker->expired(), "Session deadline exceeded");
        throw;
    }
}

int run_prepared(const host::CompiledGuest& compiled, const Limits& config,
    const Arguments& arguments, const std::vector<char>& environment, host::Worker& worker,
    const host::RunMetrics* initial_metrics, std::uint64_t* unused_write, std::unique_ptr<Files> inherited_files,
    const std::vector<unsigned char>& inherited_handles, std::unique_ptr<ObjectSession> inherited_objects)
{
    worker.bind_service_thread();
    host::RunMetrics metrics = initial_metrics ? *initial_metrics : host::RunMetrics{};
    metrics.address_bits = compiled.address_bits;
    metrics.artifact_bytes = compiled.artifact.size();
    const auto worker_start = std::chrono::steady_clock::now();
    if (!inherited_files) inherited_files = std::make_unique<Files>(config.mounts,
        (std::max)(1u, config.handles), config.write_bytes - config.processes->unused_write(config.process->id),
        config.streams, config.process->cancellation, config.machine->identities);
    auto& files = *inherited_files;
    if (!inherited_objects) inherited_objects = std::make_unique<ObjectSession>(config.processes->objects(), config.process->id, config.handles);
    auto& objects = *inherited_objects;
    objects.bind_worker(worker.process_id());
    host::RegistrySession registry(*config.registry);
    Children children(config, compiled.creates_processes, files, objects);
    const auto cwd = guest_path(config.current_directory);
    std::string namespace_data = cwd;
    namespace_data += '\0';
    for (const auto& mount : config.mounts) { namespace_data += guest_path(mount.path); namespace_data += '\0'; }
    check(namespace_data.size() <= WANI_MAX_TRANSFER_BYTES, "Mount table exceeds startup limit");
    const auto execution_fuel = config.gas - (compiled.creates_processes ? config.gas / 2 : 0);
    wani::Startup startup{wani::protocol_magic, wani::transport_version,
        static_cast<std::uint32_t>(compiled.artifact.size()), config.memory_bytes, execution_fuel,
        arguments.count, static_cast<std::uint32_t>(arguments.bytes.size()),
        static_cast<std::uint32_t>(environment.size()), compiled.address_bits, config.sdk_abi, static_cast<std::uint32_t>(namespace_data.size()),
        static_cast<std::uint32_t>(inherited_handles.size()), files.standard_handles()};
    worker.console_events(startup.console_events);
    const auto& completion_event = worker.async_event(startup.async_event);
    startup.process_id = config.process->id;
    startup.console_access = files.console_access();
    startup.machine = config.machine->guest;
    std::uint64_t ntapi_trace_handle = 0;
    if (compiled.backend == host::ExecutionBackend::native_pe && !config.ntapi_trace.empty())
        worker.grant_trace(config.ntapi_trace, ntapi_trace_handle);
    if (!(worker.send(&startup, sizeof(startup)) &&
        (!startup.artifact_bytes || worker.send(compiled.artifact.data(), startup.artifact_bytes)) &&
        worker.send(arguments.bytes.data(), startup.argument_bytes) &&
        worker.send(environment.data(), startup.environment_bytes) &&
        worker.send(namespace_data.data(), startup.namespace_bytes) &&
        worker.send(inherited_handles.data(), startup.inherited_bytes) &&
        (compiled.backend != host::ExecutionBackend::native_pe ||
            worker.send(&ntapi_trace_handle, sizeof(ntapi_trace_handle)))))
        throw std::runtime_error("Worker disconnected during startup (exit " +
            std::to_string(worker.wait()) + ")");
    std::vector<unsigned char> payload(WANI_MAX_TRANSFER_BYTES);
    std::uint32_t sequence = 0;
    std::vector<unsigned char> translated;
    std::optional<host::TranslationCompiler> translator;
    // A compromised worker can retain granted mappings until process exit.
    auto remaining_section_bytes = config.memory_bytes;
    auto remaining_sections = config.handles;
    for (;;) {
        wani::Request request{};
        const bool received = worker.receive(&request, sizeof(request));
        check(!worker.expired(), "Session deadline exceeded");
        if (!received) {
            const auto exit = worker.wait();
            if (!startup.artifact_bytes && (exit == 0xc0000022u || exit == 0xc0000135u))
                throw std::runtime_error("Native loader failed. Check the SDK DLL and its LPAC read and execute grant.");
            throw std::runtime_error("Worker disconnected before completion (exit " + std::to_string(exit) + ")");
        }
        check(sequence != UINT32_MAX && wani::valid_request(request, ++sequence), "Invalid worker request");
        if (wani::request_has_payload(request.operation))
            check(worker.receive(payload.data(), request.length), "Worker disconnected during request");
        files.grant_write_budget(config.processes->claim_write(config.process->id));
        wani::FileResult result{};
        std::uint32_t payload_size = 0;
        const auto registry_limit = config.handles - static_cast<std::uint32_t>(files.size() + objects.size());
        files.handle_limit(config.handles - registry.size() - static_cast<std::uint32_t>(objects.size()));
        objects.handle_limit(config.handles - registry.size() - static_cast<std::uint32_t>(files.size()));
        switch (request.operation) {
        case wani::Operation::async_read:
        case wani::Operation::async_write:
            result = files.submit(request.handle, request.operation == Operation::async_write, request.flags != 0,
                request.offset, payload.data(), request.length, completion_event);
            break;
        case wani::Operation::async_collect:
        case wani::Operation::async_cancel:
            result = files.collect(request.handle, request.operation == Operation::async_cancel,
                payload.data(), request.length, payload_size);
            break;
        case wani::Operation::registry_service: {
            alignas(std::uint64_t) unsigned char output[WANI_MAX_TRANSFER_BYTES]{};
            result = registry.request(payload.data(), request.length, output,
                static_cast<std::uint32_t>(request.offset), registry_limit, payload_size);
            memcpy(payload.data(), output, payload_size);
            break;
        }
        case wani::Operation::pipe_service: {
            unsigned char output[WANI_MAX_TRANSFER_BYTES]{};
            wani_pipe_result state;
            result = objects.pipe_request(payload.data(), request.length, output + sizeof(state),
                static_cast<std::uint32_t>(request.offset), state);
            const auto operation = reinterpret_cast<const wani_pipe_request*>(payload.data())->operation;
            const auto transferred = operation == WANI_PIPE_READ || operation == WANI_PIPE_PEEK ||
                operation == WANI_PIPE_QUERY || operation == WANI_ALPC_RECEIVE ? state.bytes : 0u;
            memcpy(payload.data(), &state, sizeof(state));
            if (transferred) memcpy(payload.data() + sizeof(state), output + sizeof(state), transferred);
            payload_size = sizeof(state) + transferred;
            break;
        }
        case wani::Operation::process_fuel:
            result = config.processes->report_fuel(config.process->id, request.offset);
            break;
        case wani::Operation::object_service: {
            wani_object_state state{};
            wani_completion completion{};
            wani_object_request operation;
            std::memcpy(&operation, payload.data(), sizeof(operation));
            if (operation.operation == WANI_SECTION_NAMED) {
                if (!remaining_sections) { result.status = WANI_STATUS_QUOTA_EXCEEDED; break; }
                std::shared_ptr<host::Object> backing;
                result = objects.named_section(payload.data(), request.length, remaining_section_bytes, state, backing);
                if (result.status) break;
                NamedSectionGrant grant{0, state.count, state.object, state.flags, state.abandoned};
                result.status = worker.grant_section(*backing, (grant.access & 2) != 0, grant.worker_handle);
                if (result.status) {
                    wani_object_request close{WANI_OBJECT_CLOSE, grant.object, operation.thread, 0, 0};
                    objects.request(&close, sizeof(close), state);
                    break;
                }
                remaining_section_bytes -= grant.bytes;
                --remaining_sections;
                payload_size = sizeof(grant);
                std::memcpy(payload.data(), &grant, sizeof(grant));
                break;
            }
            if (operation.operation == WANI_CANCEL_INPUT && request.length == sizeof(operation) &&
                !operation.flags && !operation.object && operation.thread && !operation.name_bytes)
                result = files.cancel_input();
            else result = objects.request(payload.data(), request.length, state, &completion);
            if (!result.status && grants_wait_handle(operation.operation)) {
                WaitGrant grant{state, 0, 0, 0};
                const auto object = objects.wait_object(state.object, grant.kind);
                if (!object) { result.status = WANI_STATUS_INVALID_HANDLE; break; }
                if (objects.first_reference(state.object) || operation.operation == WANI_OBJECT_IMPORT)
                    result.status = worker.grant_wait(*object, grant.kind, grant.handle);
                if (result.status) {
                    const wani_object_request close{WANI_OBJECT_CLOSE, state.object, operation.thread, 0, 0};
                    objects.request(&close, sizeof(close), state);
                    break;
                }
                payload_size = sizeof(grant);
                std::memcpy(payload.data(), &grant, sizeof(grant));
            } else if (!result.status && operation.operation == WANI_PORT_REMOVE) {
                payload_size = sizeof(completion);
                std::memcpy(payload.data(), &completion, sizeof(completion));
            } else if (!result.status) {
                payload_size = sizeof(state);
                std::memcpy(payload.data(), &state, sizeof(state));
            }
            break;
        }
        case wani::Operation::process_spawn: {
            ChildGrant created{};
            result = children.create(payload.data(), request.length, request.offset, created, worker);
            if (!result.status) { payload_size = sizeof(created); memcpy(payload.data(), &created, sizeof(created)); }
            break;
        }
        case wani::Operation::process_query:
        case wani::Operation::process_resume:
        case wani::Operation::process_terminate:
        case wani::Operation::process_close:
            result = children.control(request.operation, request.handle, request.flags, payload.data());
            if (!result.status) payload_size = request.operation == wani::Operation::process_query ? sizeof(wani_process_state) :
                request.operation == wani::Operation::process_resume ? sizeof(std::uint32_t) : 0;
            break;
        case wani::Operation::translation_compile: {
            auto compilation = config.processes->compilation(config.process->cancellation);
            check(!config.translator.empty() && !config.translation_model.empty() && !config.translation_cache.empty(),
                "Module requested host translation; set --translator, --translation-model and --translation-cache");
            check(request.flags == compiled.address_bits, "Translation request has the wrong memory width");
            if (!translator) translator.emplace(config.translator, config.translation_model, config.translation_cache,
                compiled.address_bits, config.process->cancellation, config.processes->host_group());
            const auto code_module = translator->compile(payload.data(), request.length, config.timeout_ms);
            const auto code = host::compile_aot(code_module, config.timeout_ms, true,
                config.process->cancellation, config.processes->host_group());
            check(code.address_bits == compiled.address_bits, "Translated code has the wrong memory width");
            const std::uint64_t source_bytes = code_module.size();
            translated.resize(sizeof(source_bytes) + code_module.size() + code.artifact.size());
            memcpy(translated.data(), &source_bytes, sizeof(source_bytes));
            memcpy(translated.data() + sizeof(source_bytes), code_module.data(), code_module.size());
            memcpy(translated.data() + sizeof(source_bytes) + code_module.size(), code.artifact.data(), code.artifact.size());
            check(translated.size() <= wani::max_artifact_bytes, "Translated code exceeds the artifact limit");
            result.value = static_cast<std::uint32_t>(translated.size());
            break;
        }
        case wani::Operation::translation_read:
            check(request.offset <= translated.size() && request.length <= translated.size() - request.offset,
                "Invalid translated-code transfer range");
            memcpy(payload.data(), translated.data() + request.offset, request.length);
            result.value = payload_size = request.length;
            break;
        case wani::Operation::open:
            result = files.open(request.handle,
                std::string_view(reinterpret_cast<char*>(payload.data()), request.length), request.flags);
            break;
        case wani::Operation::read:
            result = files.io_read(request.handle, request.flags, request.offset, payload.data(), request.length);
            payload_size = result.value;
            break;
        case wani::Operation::write:
            result = files.io_write(request.handle, request.flags, request.offset, payload.data(), request.length);
            break;
        case wani::Operation::file_copy_range: {
            FileCopyRange range;
            memcpy(&range, payload.data(), sizeof(range));
            result = files.copy_range(request.handle, request.flags, request.offset, range);
            break;
        }
        case wani::Operation::close: result = files.close(request.handle); break;
        case wani::Operation::io_duplicate: result = files.duplicate(request.handle); break;
        case wani::Operation::file_reopen: result = files.reopen(request.handle, request.flags); break;
        case wani::Operation::file_section: {
            if (!remaining_sections) {
                result.status = WANI_STATUS_QUOTA_EXCEEDED;
                break;
            }
            host::Object section;
            const bool writable = (request.flags & file_section_write) != 0;
            const auto prepared = files.section(request.handle, request.offset, remaining_section_bytes, writable, section);
            result.status = prepared.status;
            if (result.status) break;
            FileSectionGrant grant{prepared.value, 0};
            result.status = worker.grant_section(section, writable, grant.worker_handle);
            if (result.status) break;
            constexpr auto mask = WANI_VM_PAGE_BYTES - 1;
            remaining_section_bytes -= (prepared.value + mask) & ~mask;
            --remaining_sections;
            payload_size = sizeof(grant);
            memcpy(payload.data(), &grant, payload_size);
            break;
        }
        case wani::Operation::directory_query: {
            // The output shares the transport buffer, so retain the mask first.
            unsigned char mask[WANI_DIRECTORY_MAX_NAME_BYTES];
            memcpy(mask, payload.data(), request.length);
            result = files.query_directory(request.handle, request.flags, mask, request.length,
                payload.data(), static_cast<std::uint32_t>(request.offset));
            payload_size = result.value;
            break;
        }
        case wani::Operation::path_info: {
            const std::string_view path(reinterpret_cast<char*>(payload.data()), request.length);
            result = files.path_information(request.handle, path, request.flags, payload.data());
            if (!result.status) payload_size = wani::metadata_size(request.operation, request.flags);
            break;
        }
        case wani::Operation::io_query:
            result = files.query(request.handle, static_cast<std::uint32_t>(request.offset), request.flags, payload.data());
            if (!result.status) payload_size = wani::metadata_size(request.operation, request.flags, static_cast<std::uint32_t>(request.offset));
            break;
        case wani::Operation::file_name:
            result = files.normalized_name(request.handle, payload.data(), request.length);
            if (!result.status || result.status == WANI_STATUS_BUFFER_OVERFLOW)
                payload_size = (std::min)(result.value, request.length);
            break;
        case wani::Operation::resize: result = files.resize(request.handle, request.offset); break;
        case wani::Operation::io_seek: result = files.seek(request.handle, request.offset); break;
        case wani::Operation::file_allocate: result = files.allocate(request.handle, request.offset); break;
        case wani::Operation::file_set_sparse: result = files.set_sparse(request.handle, request.flags != 0); break;
        case wani::Operation::file_zero_range: {
            std::uint64_t end;
            memcpy(&end, payload.data(), sizeof(end));
            result = files.zero_range(request.handle, request.offset, end);
            break;
        }
        case wani::Operation::file_allocated_ranges: {
            std::uint64_t range_length;
            memcpy(&range_length, payload.data(), sizeof(range_length));
            result = files.allocated_ranges(request.handle, request.offset, range_length, payload.data(), request.flags);
            payload_size = result.value;
            break;
        }
        case wani::Operation::flush: result = files.flush(request.handle, request.flags); break;
        case wani::Operation::file_lock: {
            std::uint64_t range_length;
            memcpy(&range_length, payload.data(), sizeof(range_length));
            result = files.lock_range(request.handle, request.offset, range_length, request.flags);
            break;
        }
        case wani::Operation::file_delete_pending:
            result = files.set_delete_pending(request.handle, request.flags);
            break;
        case wani::Operation::file_rename:
            result = files.rename(request.handle,
                std::string_view(reinterpret_cast<const char*>(payload.data()), request.length), request.flags != 0);
            break;
        case wani::Operation::file_set_basic: {
            wani_file_basic_update update{};
            memcpy(&update, payload.data(), sizeof(update));
            result = files.set_basic(request.handle, update);
            break;
        }
        case wani::Operation::terminal_write:
            result = files.terminal_write(request.handle, request.flags, payload.data(), request.length);
            break;
        case wani::Operation::terminal_set_attributes:
            result = files.terminal_set_attributes(request.handle, static_cast<std::uint16_t>(request.flags));
            break;
        case wani::Operation::terminal_set_mode:
            result = files.terminal_set_mode(request.handle, request.flags);
            break;
        case wani::Operation::terminal_read:
            result = files.terminal_read(request.handle, request.flags, payload.data(), request.length);
            payload_size = result.value;
            break;
        case wani::Operation::console_title_read:
        case wani::Operation::console_title_set: {
            const auto mode = request.operation == Operation::console_title_set ? WANI_CONSOLE_TITLE_SET :
                request.flags & 1u ? WANI_CONSOLE_TITLE_ORIGINAL : WANI_CONSOLE_TITLE_CURRENT;
            result = files.console_title(mode | (request.flags & WANI_CONSOLE_TITLE_ANSI),
                payload.data(), request.length, payload_size);
            break;
        }
        case wani::Operation::terminal_query: {
            const auto size = terminal_query_size(request.handle, request.flags);
            result = files.terminal_query(request.handle, request.flags, payload.data());
            if (!result.status && size > sizeof(std::uint32_t)) payload_size = size;
            break;
        }
        case wani::Operation::clock_zone: {
            wani_time_zone zone{};
            result.status = host::machine_time_zone(*config.machine, (request.flags & WANI_CLOCK_ZONE_DYNAMIC) != 0, zone);
            if (!result.status) {
                payload_size = sizeof(zone);
                memcpy(payload.data(), &zone, payload_size);
            }
            break;
        }
        case wani::Operation::machine_query:
            result.status = host::query_machine(*config.machine, request.handle, request.flags,
                payload.data(), request.length, result.value);
            if (!(result.status & 0x80000000u)) payload_size = result.value;
            break;
        case wani::Operation::clock_calendar: {
            wani_calendar_time calendar, converted{};
            wani_time_zone zone{};
            memcpy(&calendar, payload.data(), sizeof(calendar));
            memcpy(&zone, payload.data() + sizeof(calendar), calendar_zone_bytes(request.flags));
            auto flags = request.flags;
            if (!(flags & WANI_CALENDAR_EXPLICIT_ZONE) && config.machine->profile.time_zone != "host") {
                result.status = host::machine_time_zone(*config.machine, (flags & WANI_CALENDAR_DYNAMIC) != 0, zone);
                if (result.status) break;
                flags |= WANI_CALENDAR_EXPLICIT_ZONE;
            }
            result.status = host::convert_calendar(flags, calendar, zone, converted);
            if (!result.status) {
                payload_size = sizeof(converted);
                memcpy(payload.data(), &converted, payload_size);
            }
            break;
        }
        case wani::Operation::clock_zone_lookup: {
            wani_time_zone zone{};
            memcpy(&zone, payload.data(), request.length);
            auto kind = request.flags;
            if (kind == WANI_ZONE_CURRENT_YEAR_RULES && config.machine->profile.time_zone != "host") {
                result.status = host::machine_time_zone(*config.machine, true, zone);
                if (result.status) break;
                kind = WANI_ZONE_NAMED_YEAR_RULES;
            }
            result.status = host::lookup_time_zone(kind, request.handle, zone, payload.data());
            if (!result.status) payload_size = zone_lookup_result_bytes(request.flags);
            break;
        }
        case wani::Operation::random_bytes:
            result.status = host::random_bytes(payload.data(), request.length);
            if (!result.status) payload_size = request.length;
            break;
        case wani::Operation::text_code_page: {
            alignas(std::uint16_t) unsigned char converted[WANI_MAX_TRANSFER_BYTES];
            const auto capacity = static_cast<std::uint32_t>(request.offset);
            const auto page = request.flags == WANI_OEM_TO_UTF16 || request.flags == WANI_UTF16_TO_OEM ?
                config.machine->guest.oem_code_page : config.machine->guest.ansi_code_page;
            result.status = host::profile_text(request.flags, page, payload.data(), request.length,
                converted, capacity, result.value);
            if (!result.status && capacity) {
                payload_size = result.value;
                memcpy(payload.data(), converted, payload_size);
            }
            break;
        }
        case wani::Operation::text_service: {
            alignas(std::uint64_t) unsigned char converted[WANI_MAX_TRANSFER_BYTES]{};
            const auto nls = host::text_service(payload.data(), request.length, converted,
                static_cast<std::uint32_t>(request.offset), &config.machine->guest);
            memcpy(payload.data(), &nls, sizeof(nls));
            memcpy(payload.data() + sizeof(nls), converted, nls.bytes);
            payload_size = sizeof(nls) + nls.bytes;
            break;
        }
        case wani::Operation::finish: files.drain(); break;
        }
        check(!worker.expired(), "Session deadline exceeded");
        wani::Response response{wani::protocol_magic, wani::transport_version, sequence, result.status, result.value, payload_size};
        check(worker.send(&response, sizeof(response)) &&
            worker.send(payload.data(), payload_size), "Worker disconnected during response");
        if (request.operation == wani::Operation::finish) {
            config.processes->stop_descendants(config.process->id, 0xc0000120u);
            config.processes->join_descendants(config.process->id);
            if (unused_write) *unused_write = files.remaining_write_budget() + children.unused_write_budget();
            const auto exit_code = worker.wait();
            metrics.worker_ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - worker_start).count();
            host::write_metrics(config.aot.metrics, metrics);
            if (exit_code != request.handle)
                throw std::runtime_error("Worker completion status mismatch: expected " +
                    std::to_string(request.handle) + ", received " + std::to_string(exit_code));
            if (exit_code) {
                std::cerr << "wani: worker failed (code " << exit_code << ")";
                if (request.length) std::cerr << ": " << std::string_view(reinterpret_cast<char*>(payload.data()), request.length);
                std::cerr << '\n';
            }
            return exit_code ? 1 : static_cast<int>(static_cast<std::uint32_t>(request.offset));
        }
    }
}
}
