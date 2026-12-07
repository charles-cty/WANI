// SPDX-License-Identifier: Apache-2.0
#include "session.hpp"
#include "files.hpp"
#include "host/process.hpp"
#include "host/channel.hpp"
#include "common/protocol.hpp"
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
    host::RunMetrics& metrics)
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
    return host::prepare_aot(bytes, options, metrics);
}
int run(const std::filesystem::path& module, const std::filesystem::path& input, const std::filesystem::path& output,
    const Limits& config, const Arguments& arguments, const std::vector<char>& environment)
{
    host::RunMetrics metrics;
    const auto compiled = prepare_module(module, config.aot, metrics);
    const auto worker_start = std::chrono::steady_clock::now();
    wani::Files files(input, output, config.handles, config.write_bytes);
    host::Worker worker(config.timeout_ms, compiled.address_bits);
    wani::Startup startup{wani::protocol_magic, wani::transport_version,
        static_cast<std::uint32_t>(compiled.artifact.size()), config.memory_bytes, config.gas,
        arguments.count, static_cast<std::uint32_t>(arguments.bytes.size()),
        static_cast<std::uint32_t>(environment.size()), compiled.address_bits, config.sdk_abi};
    if (!(worker.send(&startup, sizeof(startup)) &&
        worker.send(compiled.artifact.data(), startup.artifact_bytes) &&
        worker.send(arguments.bytes.data(), startup.argument_bytes) &&
        worker.send(environment.data(), startup.environment_bytes)))
        throw std::runtime_error("Worker disconnected during startup (exit " +
            std::to_string(worker.wait()) + ")");
    std::vector<unsigned char> payload(WANI_MAX_TRANSFER_BYTES);
    std::uint32_t sequence = 0;
    std::uint64_t stream_budget = config.write_bytes;
    std::vector<unsigned char> translated;
    std::optional<host::TranslationCompiler> translator;
    // A compromised worker can retain granted mappings until process exit.
    auto remaining_section_bytes = config.memory_bytes;
    auto remaining_sections = config.handles;
    for (;;) {
        wani::Request request{};
        const bool received = worker.receive(&request, sizeof(request));
        check(!worker.expired(), "Session deadline exceeded");
        if (!received)
            throw std::runtime_error("Worker disconnected before completion (exit " + std::to_string(worker.wait()) + ")");
        check(sequence != UINT32_MAX && wani::valid_request(request, ++sequence), "Invalid worker request");
        if (wani::request_has_payload(request.operation))
            check(worker.receive(payload.data(), request.length), "Worker disconnected during request");
        wani::FileResult result{};
        std::uint32_t payload_size = 0;
        switch (request.operation) {
        case wani::Operation::translation_compile: {
            check(!config.translator.empty() && !config.translation_model.empty() && !config.translation_cache.empty(),
                "Module requested host translation; set --translator, --translation-model and --translation-cache");
            check(request.flags == compiled.address_bits, "Translation request has the wrong memory width");
            if (!translator) translator.emplace(config.translator, config.translation_model, config.translation_cache, compiled.address_bits);
            const auto code_module = translator->compile(payload.data(), request.length, config.timeout_ms);
            const auto code = host::compile_aot(code_module, config.timeout_ms, true);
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
            result = request.handle == WANI_DISK_STDIN
                ? host::read_stdin_at(config.stdin_enabled, request.offset, payload.data(), request.length)
                : files.read(request.handle, request.offset, payload.data(), request.length);
            payload_size = result.value;
            break;
        case wani::Operation::write:
            result = files.write(request.handle, request.offset, payload.data(), request.length);
            break;
        case wani::Operation::file_copy_range: {
            FileCopyRange range;
            memcpy(&range, payload.data(), sizeof(range));
            result = files.copy_range(request.handle, request.flags, request.offset, range);
            break;
        }
        case wani::Operation::close: result = files.close(request.handle); break;
        case wani::Operation::file_duplicate: result = files.duplicate(request.handle); break;
        case wani::Operation::file_reopen: result = files.reopen(request.handle, request.flags); break;
        case wani::Operation::file_section: {
            if (!remaining_sections) {
                result.status = WANI_STATUS_QUOTA_EXCEEDED;
                break;
            }
            host::Object section;
            const auto prepared = request.handle == WANI_DISK_STDIN
                ? host::stdin_read_only_section(config.stdin_enabled, request.offset, remaining_section_bytes, section)
                : files.read_only_section(request.handle, request.offset, remaining_section_bytes, section);
            result.status = prepared.status;
            if (result.status) break;
            FileSectionGrant grant{prepared.value, 0};
            result.status = worker.grant_read_only_section(section, grant.worker_handle);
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
        case wani::Operation::file_query:
        case wani::Operation::volume_query:
            if (request.operation == wani::Operation::volume_query)
                result = files.query_volume(request.handle, request.flags, payload.data());
            else if (!request.handle && request.flags == WANI_FILE_STANDARD)
                result = host::stdin_file_standard(config.stdin_enabled, payload.data());
            else if (!request.handle && request.flags == WANI_FILE_POSITION)
                result = host::stdin_file_position(config.stdin_enabled, payload.data());
            else
                result = files.query_file(request.handle, request.flags, payload.data());
            if (!result.status) payload_size = wani::metadata_size(request.operation, request.flags);
            break;
        case wani::Operation::file_name:
            result = files.normalized_name(request.handle, payload.data(), request.length);
            if (!result.status || result.status == WANI_STATUS_BUFFER_OVERFLOW)
                payload_size = (std::min)(result.value, request.length);
            break;
        case wani::Operation::resize: result = files.resize(request.handle, request.offset); break;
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
        case wani::Operation::stream_write: {
            if (request.length > stream_budget) { result.status = WANI_STATUS_QUOTA_EXCEEDED; break; }
            result = host::write_stream(request.handle, payload.data(), request.length, request.flags);
            stream_budget -= result.value;
            break;
        }
        case wani::Operation::stream_read:
            result = host::read_stdin(payload.data(), request.length, request.flags, config.stdin_enabled,
                config.console_input_enabled);
            payload_size = result.value;
            break;
        case wani::Operation::stream_kind:
            result = request.handle ? host::stream_kind(request.handle) :
                host::stdin_kind(config.stdin_enabled, config.console_input_enabled);
            break;
        case wani::Operation::terminal_query: {
            const auto size = terminal_query_size(request.handle, request.flags);
            result = request.handle || config.console_input_enabled ?
                host::query_terminal(request.handle, request.flags, payload.data()) : FileResult{WANI_STATUS_INVALID_HANDLE};
            if (!result.status && size > sizeof(std::uint32_t)) payload_size = size;
            break;
        }
        case wani::Operation::clock_zone: {
            wani_time_zone zone{};
            result.status = host::display_time_zone((request.flags & WANI_CLOCK_ZONE_DYNAMIC) != 0, zone);
            if (!result.status) {
                payload_size = sizeof(zone);
                memcpy(payload.data(), &zone, payload_size);
            }
            break;
        }
        case wani::Operation::clock_calendar: {
            wani_calendar_time calendar, converted{};
            wani_time_zone zone{};
            memcpy(&calendar, payload.data(), sizeof(calendar));
            memcpy(&zone, payload.data() + sizeof(calendar), calendar_zone_bytes(request.flags));
            result.status = host::convert_calendar(request.flags, calendar, zone, converted);
            if (!result.status) {
                payload_size = sizeof(converted);
                memcpy(payload.data(), &converted, payload_size);
            }
            break;
        }
        case wani::Operation::clock_zone_lookup: {
            wani_time_zone zone{};
            memcpy(&zone, payload.data(), request.length);
            result.status = host::lookup_time_zone(request.flags, request.handle, zone, payload.data());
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
            result.status = host::convert_code_page(request.flags, payload.data(), request.length,
                converted, capacity, result.value);
            if (!result.status && capacity) {
                payload_size = result.value;
                memcpy(payload.data(), converted, payload_size);
            }
            break;
        }
        case wani::Operation::finish: break;
        }
        check(!worker.expired(), "Session deadline exceeded");
        wani::Response response{wani::protocol_magic, wani::transport_version, sequence, result.status, result.value, payload_size};
        check(worker.send(&response, sizeof(response)) &&
            worker.send(payload.data(), payload_size), "Worker disconnected during response");
        if (request.operation == wani::Operation::finish) {
            const auto exit_code = worker.wait();
            metrics.worker_ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - worker_start).count();
            host::write_metrics(config.aot.metrics, metrics);
            check(exit_code == request.handle, "Worker completion status mismatch");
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
