// SPDX-License-Identifier: Apache-2.0
#include "session.hpp"
#include "files.hpp"
#include "host/process.hpp"
#include "host/channel.hpp"
#include "common/protocol.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <cstring>

namespace wani {
namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
}
int run(const std::filesystem::path& module, const std::filesystem::path& input, const std::filesystem::path& output,
    const Limits& config, const Arguments& arguments)
{
    std::ifstream file(module, std::ios::binary | std::ios::ate);
    check(static_cast<bool>(file), "Cannot open WASM module");
    const auto length = file.tellg();
    check(length > 0 && length <= wani::max_module_bytes, "Module size is outside the supported range");
    std::vector<unsigned char> bytes(static_cast<std::size_t>(length));
    file.seekg(0);
    check(static_cast<bool>(file.read(reinterpret_cast<char*>(bytes.data()), length)), "Cannot read WASM module");
    wani::Files files(input, output, config.handles, config.write_bytes);
    host::Worker worker(config.timeout_ms);
    wani::Startup startup{wani::protocol_magic, wani::transport_version,
        static_cast<std::uint32_t>(bytes.size()), config.memory_bytes, config.gas,
        arguments.count, static_cast<std::uint32_t>(arguments.bytes.size())};
    check(worker.send(&startup, sizeof(startup)) &&
        worker.send(bytes.data(), startup.module_bytes) &&
        worker.send(arguments.bytes.data(), startup.argument_bytes), "Worker disconnected during startup");
    std::vector<unsigned char> payload(WANI_MAX_TRANSFER_BYTES);
    std::uint32_t sequence = 0;
    std::uint64_t stream_budget = config.write_bytes;
    for (;;) {
        wani::Request request{};
        const bool received = worker.receive(&request, sizeof(request));
        check(!worker.expired(), "Session deadline exceeded");
        check(received, "Worker disconnected before completion");
        check(sequence != UINT32_MAX && wani::valid_request(request, ++sequence), "Invalid worker request");
        if (wani::request_has_payload(request.operation))
            check(worker.receive(payload.data(), request.length), "Worker disconnected during request");
        wani::FileResult result{};
        std::uint32_t payload_size = 0;
        switch (request.operation) {
        case wani::Operation::open:
            result = files.open(request.handle,
                std::string_view(reinterpret_cast<char*>(payload.data()), request.length), request.flags);
            break;
        case wani::Operation::read:
            result = files.read(request.handle, request.offset, payload.data(), request.length);
            payload_size = result.value;
            break;
        case wani::Operation::write:
            result = files.write(request.handle, request.offset, payload.data(), request.length);
            break;
        case wani::Operation::close: result = files.close(request.handle); break;
        case wani::Operation::file_duplicate: result = files.duplicate(request.handle); break;
        case wani::Operation::file_reopen: result = files.reopen(request.handle, request.flags); break;
        case wani::Operation::directory_query: {
            // The output shares the transport buffer, so retain the mask first.
            const std::vector<unsigned char> mask(payload.begin(), payload.begin() + request.length);
            result = files.query_directory(request.handle, request.flags, mask.data(), request.length,
                payload.data(), static_cast<std::uint32_t>(request.offset));
            payload_size = result.value;
            break;
        }
        case wani::Operation::file_info:
        case wani::Operation::path_info: {
            wani_file_info info{};
            if (request.operation == wani::Operation::file_info) {
                result = files.information(request.handle, info);
            } else {
                const std::string_view path(reinterpret_cast<char*>(payload.data()), request.length);
                result = files.path_information(request.handle, path, info);
            }
            if (!result.status) {
                payload_size = sizeof(info);
                memcpy(payload.data(), &info, payload_size);
            }
            break;
        }
        case wani::Operation::file_name:
            result = files.normalized_name(request.handle, payload.data(), request.length);
            if (!result.status || result.status == WANI_STATUS_BUFFER_OVERFLOW)
                payload_size = (std::min)(result.value, request.length);
            break;
        case wani::Operation::file_identity: {
            wani_file_identity identity{};
            result = files.identity(request.handle, identity);
            if (!result.status) {
                payload_size = sizeof(identity);
                memcpy(payload.data(), &identity, payload_size);
            }
            break;
        }
        case wani::Operation::resize: result = files.resize(request.handle, request.offset); break;
        case wani::Operation::file_index: {
            std::uint64_t index{};
            result = files.index(request.handle, index);
            if (!result.status) {
                payload_size = sizeof(index);
                memcpy(payload.data(), &index, payload_size);
            }
            break;
        }
        case wani::Operation::volume_info: {
            wani_volume_info info{};
            result = files.volume(request.handle, info);
            if (!result.status) {
                payload_size = sizeof(info);
                memcpy(payload.data(), &info, payload_size);
            }
            break;
        }
        case wani::Operation::filesystem_info: {
            wani_filesystem_info info{};
            result = files.filesystem(request.handle, info);
            if (!result.status) {
                payload_size = sizeof(info);
                memcpy(payload.data(), &info, payload_size);
            }
            break;
        }
        case wani::Operation::volume_space: {
            wani_volume_space info{};
            result = files.volume_space(request.handle, info);
            if (!result.status) {
                payload_size = sizeof(info);
                memcpy(payload.data(), &info, payload_size);
            }
            break;
        }
        case wani::Operation::volume_usage: {
            wani_volume_usage usage{};
            result = files.volume_usage(request.handle, usage);
            if (!result.status) {
                payload_size = sizeof(usage);
                memcpy(payload.data(), &usage, payload_size);
            }
            break;
        }
        case wani::Operation::volume_device: {
            wani_volume_device device{};
            result = files.volume_device(request.handle, device);
            if (!result.status) {
                payload_size = sizeof(device);
                memcpy(payload.data(), &device, payload_size);
            }
            break;
        }
        case wani::Operation::volume_sectors: {
            wani_volume_sectors sectors{};
            result = files.volume_sectors(request.handle, sectors);
            if (!result.status) {
                payload_size = sizeof(sectors);
                memcpy(payload.data(), &sectors, payload_size);
            }
            break;
        }
        case wani::Operation::file_storage: {
            wani_file_storage storage{};
            result = files.storage(request.handle, request.flags, storage);
            if (!result.status) {
                payload_size = sizeof(storage);
                memcpy(payload.data(), &storage, payload_size);
            }
            break;
        }
        case wani::Operation::flush: result = files.flush(request.handle); break;
        case wani::Operation::file_delete_pending:
            result = files.set_delete_pending(request.handle, request.flags != 0);
            break;
        case wani::Operation::file_rename:
            result = files.rename(request.handle,
                std::string_view(reinterpret_cast<const char*>(payload.data()), request.length));
            break;
        case wani::Operation::file_set_times:
        case wani::Operation::file_set_basic: {
            wani_file_basic_update update{};
            memcpy(&update, payload.data(), request.length);
            result = files.set_basic(request.handle, update);
            break;
        }
        case wani::Operation::stream_write: {
            if (request.length > stream_budget) { result.status = WANI_STATUS_QUOTA_EXCEEDED; break; }
            result = host::write_stream(request.handle, payload.data(), request.length);
            stream_budget -= result.value;
            break;
        }
        case wani::Operation::stream_read:
            result = config.stdin_enabled ? host::read_stdin(payload.data(), request.length) :
                FileResult{WANI_STATUS_INVALID_HANDLE};
            payload_size = result.value;
            break;
        case wani::Operation::stream_kind:
            if (request.handle || config.stdin_enabled)
                result = host::stream_kind(request.handle);
            else
                result = {WANI_STATUS_INVALID_HANDLE};
            if (request.handle == 0 && result.value == WANI_STREAM_CHARACTER)
                result = {WANI_STATUS_INVALID_HANDLE};
            break;
        case wani::Operation::finish: break;
        }
        check(!worker.expired(), "Session deadline exceeded");
        wani::Response response{wani::protocol_magic, WANI_ABI_VERSION, sequence, result.status, result.value, payload_size};
        check(worker.send(&response, sizeof(response)) &&
            worker.send(payload.data(), payload_size), "Worker disconnected during response");
        if (request.operation == wani::Operation::finish) {
            const auto exit_code = worker.wait();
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
