// SPDX-License-Identifier: Apache-2.0
#include "children.hpp"
#include "files.hpp"
#include "host/process.hpp"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#include <stdexcept>

namespace wani {
namespace {
bool text(const unsigned char*& cursor, std::uint32_t bytes, std::u16string& result)
{
    if (bytes & 1) return false;
    result.resize(bytes / sizeof(char16_t));
    if (bytes) std::memcpy(result.data(), cursor, bytes);
    cursor += bytes;
    return result.find(u'\0') == std::u16string::npos;
}

bool inherited_ids(const unsigned char* data, std::uint32_t bytes, std::vector<std::uint32_t>& files,
    std::vector<std::uint32_t>& objects, std::vector<std::uint32_t>& pipes)
{
    if (!bytes) return true;
    if (bytes < sizeof(wani_inherited_handles)) return false;
    wani_inherited_handles header;
    std::memcpy(&header, data, sizeof(header));
    if (header.size != bytes || (header.flags & ~WANI_INHERITED_STANDARD_HANDLES) || header.count > 4096)
        return false;
    std::size_t cursor = sizeof(header);
    std::vector<std::uint32_t> ids;
    for (std::uint32_t index = 0; index < header.count; ++index) {
        if (bytes - cursor < sizeof(wani_inherited_record)) return false;
        wani_inherited_record record;
        std::memcpy(&record, data + cursor, sizeof(record));
        cursor += sizeof(record);
        const auto name_bytes = (std::uint64_t{record.name_bytes} + 3) & ~std::uint64_t{3};
        if (!record.id || record.id >= WANI_SECTION_HANDLE_BASE || record.type > WANI_INHERITED_DEVICE ||
            record.flags & ~(3u | WANI_INHERITED_STANDARD) || (record.name_bytes & 1) || record.name_bytes > WANI_MAX_FILE_NAME_BYTES ||
            name_bytes > bytes - cursor || std::find(ids.begin(), ids.end(), record.id) != ids.end()) return false;
        ids.push_back(record.id);
        if (record.type == WANI_INHERITED_DEVICE) {
            // Local device identities carry no broker grant.
            if (record.id < WANI_LOCAL_HANDLE_BASE || record.object < WANI_LOCAL_HANDLE_BASE ||
                record.object >= WANI_SECTION_HANDLE_BASE || record.name_bytes ||
                (record.mode & ~(WANI_DEVICE_ASYNC | UINT16_MAX))) return false;
        } else if (record.type == WANI_INHERITED_SEMAPHORE || record.type == WANI_INHERITED_MUTANT || record.type == WANI_INHERITED_EVENT || record.type == WANI_INHERITED_PIPE) {
            if (record.id < WANI_LOCAL_HANDLE_BASE || !record.object || record.name_bytes) return false;
            if (record.type == WANI_INHERITED_PIPE) pipes.push_back(record.object);
            else objects.push_back(record.object);
        } else {
            if (record.id >= WANI_LOCAL_HANDLE_BASE) return false;
            files.push_back(record.id);
        }
        cursor += static_cast<std::size_t>(name_bytes);
    }
    return cursor == bytes;
}
}

Children::Children(const Limits& config, bool enabled, Files& files, ObjectSession& objects)
    : config_(config), files_(files), objects_(objects), enabled_(enabled) {}

Children::~Children()
{
    config_.processes->stop_descendants(config_.process->id, 0xc0000120u);
    config_.processes->join_descendants(config_.process->id);
}

std::uint64_t Children::unused_write_budget() const
{
    return config_.processes->unused_write(config_.process->id);
}

namespace {
struct Creation {
    std::shared_ptr<Processes> processes;
    std::shared_ptr<GuestProcess> process;
    bool published = false;
    ~Creation() { if (process && !published) processes->rollback(process); }
};

struct ChildStartup {
    host::CompiledGuest compiled;
    Limits limits;
    Arguments arguments;
    std::vector<char> environment;
    std::unique_ptr<Files> files;
    std::unique_ptr<ObjectSession> objects;
    std::vector<unsigned char> handles;
};
}

FileResult Children::create(const void* data, std::uint32_t bytes, std::uint64_t fuel, ChildGrant& result, host::Worker& parent)
{
    if (!enabled_) return {0xc0000022u};
    if (bytes < sizeof(wani_process_start) || (config_.backend == host::ExecutionBackend::wasm && !fuel)) return {WANI_STATUS_INVALID_PARAMETER};
    wani_process_start request;
    std::memcpy(&request, data, sizeof(request));
    const std::uint64_t expected = sizeof(request) + std::uint64_t{request.image_bytes} + request.command_bytes +
        request.directory_bytes + request.environment_bytes + request.handle_bytes;
    if (request.size != sizeof(request) || (request.flags & ~(1u | WANI_PROCESS_DETACHED)) || expected != bytes ||
        !request.image_bytes || request.environment_bytes < 4 || (request.environment_bytes & 1))
        return {WANI_STATUS_INVALID_PARAMETER};
    const auto* cursor = static_cast<const unsigned char*>(data) + sizeof(request);
    std::u16string image, command, directory, environment;
    if (!text(cursor, request.image_bytes, image) || !text(cursor, request.command_bytes, command) ||
        !text(cursor, request.directory_bytes, directory)) return {WANI_STATUS_INVALID_PARAMETER};
    environment.resize(request.environment_bytes / 2);
    std::memcpy(environment.data(), cursor, request.environment_bytes);
    if (environment[environment.size() - 1] || environment[environment.size() - 2]) return {WANI_STATUS_INVALID_PARAMETER};
    cursor += request.environment_bytes;
    std::vector<std::uint32_t> handles;
    std::vector<std::uint32_t> object_ids;
    std::vector<std::uint32_t> pipe_ids;
    if (!inherited_ids(cursor, request.handle_bytes, handles, object_ids, pipe_ids)) return {WANI_STATUS_INVALID_PARAMETER};
    std::vector<unsigned char> inherited_handles(cursor, cursor + request.handle_bytes);
    // Move only unspent local credit to the process registry before a child reservation.
    const auto child_credit = files_.remaining_write_budget() / 2;
    if (!files_.reserve_write_budget(child_credit)) return {WANI_STATUS_QUOTA_EXCEEDED};
    config_.processes->return_write(config_.process->id, child_credit);
    Creation creation{config_.processes, nullptr};
    if (const auto reserved = config_.processes->reserve(config_.process->id, fuel, creation.process); reserved.status)
        return reserved;
    const auto process = creation.process;
    try {
        auto compilation = config_.processes->compilation(process->cancellation);
        const auto path = guest_path(host::utf8(image));
        const auto opened = files_.open(0, path, WANI_OPEN_READ | WANI_OPEN_SHARING | WANI_OPEN_SHARE_READ);
        if (opened.status) return opened;
        const auto file = opened.value;
        std::vector<unsigned char> module;
        try {
            wani_file_info info;
            const auto queried = files_.query_file(file, WANI_FILE_BASIC, &info);
            if (queried.status) { files_.close(file); return queried; }
            if (!info.size || info.size > max_module_bytes) { files_.close(file); return {0xc000007bu}; }
            module.resize(static_cast<std::size_t>(info.size));
            std::uint32_t done = 0;
            while (done < module.size()) {
                const auto count = static_cast<std::uint32_t>((std::min)(module.size() - done, std::size_t{WANI_MAX_TRANSFER_BYTES}));
                const auto read = files_.read(file, done, module.data() + done, count);
                if (read.status || read.value != count) { files_.close(file); return {read.status ? read.status : 0xc0000011u}; }
                done += count;
            }
            files_.close(file);
        } catch (...) { files_.close(file); throw; }
        if (module.size() < 8) return {0xc000007bu};
        host::CompiledGuest compiled;
        if (config_.backend != host::ExecutionBackend::wasm) {
            if (module[0] != 'M' || module[1] != 'Z') return {0xc000007bu};
            compiled = {64, std::move(module), true, host::ExecutionBackend::native_pe};
        } else {
            if (module[0] == 'M' && module[1] == 'Z') {
                if (config_.translator.empty() || config_.translation_model.empty() || config_.translation_cache.empty())
                    return {0xc00000bbu};
                host::TranslationCompiler compiler(config_.translator, config_.translation_model, config_.translation_cache, 64,
                    process->cancellation, config_.processes->host_group());
                const auto basename = path.substr(path.find_last_of("/\\") + 1);
                module = compiler.compile_image(module, basename, config_.timeout_ms);
            }
            if (module.size() < 8 || std::memcmp(module.data(), "\0asm\1\0\0\0", 8)) return {0xc000007bu};
            host::RunMetrics metrics;
            compiled = host::prepare_aot(module, config_.aot, metrics, config_.timeout_ms,
                process->cancellation, config_.processes->host_group());
        }
        compilation.reset();
        Limits limits = config_;
        limits.process = process;
        limits.backend = compiled.backend;
        limits.memory_bytes = process->resources.memory;
        limits.handles = process->resources.handles;
        limits.write_bytes = process->resources.write;
        config_.processes->configure(process, compiled.creates_processes);
        limits.gas = process->resources.fuel;
        limits.sdk_abi = 0;
        limits.current_directory = directory.empty() ? config_.current_directory : guest_path(host::utf8(directory));
        limits.aot.metrics.clear();
        limits.ntapi_trace.clear();
        auto inherited_files = std::make_unique<Files>(limits.mounts, (std::max)(1u, limits.handles),
            limits.write_bytes - config_.processes->unused_write(process->id), limits.streams,
            process->cancellation, limits.machine->identities);
        if (const auto inherited = inherited_files->inherit_from(files_, handles); inherited.status) return inherited;
        if (request.flags & WANI_PROCESS_DETACHED) inherited_files->detach_console();
        Arguments arguments;
        if (!host::split_command_line(command.empty() ? image : command, arguments.bytes, arguments.count))
            return {WANI_STATUS_INVALID_PARAMETER};
        if (arguments.count > WANI_MAX_ARGUMENTS || arguments.bytes.size() > WANI_MAX_ARGUMENT_BYTES)
            return {WANI_STATUS_INVALID_PARAMETER};
        const auto encoded = host::utf8(environment);
        if (encoded.size() > WANI_MAX_ENVIRONMENT_BYTES) return {WANI_STATUS_INVALID_PARAMETER};
        std::vector<char> variables(encoded.begin(), encoded.end());
        auto worker = std::make_shared<host::Worker>(limits.timeout_ms, compiled.address_bits, process->cancellation,
            config_.processes->host_group(), compiled.backend == host::ExecutionBackend::native_pe ?
                std::filesystem::path{L"wani-worker-pe.exe"} : std::filesystem::path{});
        config_.processes->attach(process, worker);
        auto inherited_objects = std::make_unique<ObjectSession>(limits.processes->objects(), process->id, limits.handles);
        if (const auto inherited = inherited_objects->inherit_from(objects_, object_ids); inherited.status) return inherited;
        if (const auto inherited = inherited_objects->inherit_pipes_from(objects_, pipe_ids); inherited.status) return inherited;
        if (inherited_files->size() + inherited_objects->size() > limits.handles) return {WANI_STATUS_QUOTA_EXCEEDED};
        auto startup = std::make_shared<ChildStartup>(ChildStartup{std::move(compiled), std::move(limits),
            std::move(arguments), std::move(variables), std::move(inherited_files), std::move(inherited_objects),
            std::move(inherited_handles)});
        if (const auto error = parent.grant_wait(process->completion, 0, result.handle)) return {error};
        config_.processes->start(process, (request.flags & 1) != 0, [startup, worker] {
            std::uint64_t unused = 0;
            const auto code = run_prepared(startup->compiled, startup->limits, startup->arguments, startup->environment,
                *worker, nullptr, &unused, std::move(startup->files), startup->handles, std::move(startup->objects));
            return ProcessResult{static_cast<std::uint32_t>(code), unused};
        });
        result.created = {process->id, process->id, 1};
        creation.published = true;
        return {};
    } catch (const std::invalid_argument&) { return {WANI_STATUS_INVALID_PARAMETER}; }
      catch (const std::bad_alloc&) { return {0xc0000017u}; }
      catch (const std::exception&) { return {0xc000007bu}; }
}

FileResult Children::control(Operation operation, std::uint32_t handle, std::uint32_t argument, void* output)
{
    return config_.processes->control(config_.process->id, handle, static_cast<std::uint32_t>(operation), argument, output);
}
}
