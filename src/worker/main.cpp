// SPDX-License-Identifier: Apache-2.0
#include "common/protocol.hpp"
#include "common/nt_io.hpp"
#include <intrin.h>
#include <stdlib.h>
#include <string.h>
#include "wasm3.h"

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
extern "C" IMAGE_DOS_HEADER __ImageBase;
bool initialize_heap();
void destroy_heap();

namespace {
struct Channel {
    HANDLE input = nullptr;
    HANDLE output = nullptr;
    std::uint32_t sequence = 0;
    unsigned char payload[WANI_MAX_TRANSFER_BYTES];
};
Channel channel;
char diagnostic[1024];
char argument_data[WANI_MAX_ARGUMENT_BYTES];
std::uint32_t argument_count, argument_bytes;
std::uint32_t application_exit;
constexpr auto invalid_memory = "WANI: invalid guest memory";
constexpr auto failed_channel = "WANI: broker connection failed";

bool exchange(wani::Request request, wani::Response& response)
{
    if (channel.sequence == UINT32_MAX) return false;
    request.magic = wani::protocol_magic;
    request.version = WANI_ABI_VERSION;
    request.sequence = ++channel.sequence;
    if (!wani::send(channel.output, &request, sizeof(request))) return false;
    if ((request.operation == wani::Operation::open || request.operation == wani::Operation::directory_query || request.operation == wani::Operation::write ||
        request.operation == wani::Operation::stream_write ||
        request.operation == wani::Operation::finish) &&
        !wani::send(channel.output, channel.payload, request.length)) return false;
    if (!wani::receive(channel.input, &response, sizeof(response))) return false;
    if (response.magic != wani::protocol_magic || response.version != WANI_ABI_VERSION ||
        response.sequence != request.sequence || response.payload_bytes > WANI_MAX_TRANSFER_BYTES) return false;
    if (request.operation == wani::Operation::read) {
        if (response.value > request.length || response.payload_bytes != response.value ||
            (response.status != 0 && response.value != 0)) return false;
    } else if (request.operation == wani::Operation::directory_query) {
        if (response.value > request.offset || response.payload_bytes != response.value ||
            (response.status != 0 && response.status != 0x80000005 && response.value)) return false;
    } else if (request.operation == wani::Operation::file_info) {
        if (response.payload_bytes != (response.status ? 0 : sizeof(wani_file_info))) return false;
    } else if (response.payload_bytes != 0) return false;
    if ((request.operation == wani::Operation::write || request.operation == wani::Operation::stream_write) &&
        response.value > request.length) return false;
    return wani::receive(channel.input, channel.payload, response.payload_bytes);
}

bool range(void* memory, std::uint32_t offset, std::uint32_t length)
{
    return wani::valid_range(m3_GetMemorySizeAt(memory), offset, length);
}
void result_word(void* memory, std::uint32_t offset, std::uint32_t value)
{
    memcpy(static_cast<unsigned char*>(memory) + offset, &value, sizeof(value));
}

m3ApiRawFunction(arguments_size)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, count);
    m3ApiGetArg(std::uint32_t, bytes);
    if (!range(_mem, count, 4) || !range(_mem, bytes, 4)) return invalid_memory;
    result_word(_mem, count, argument_count);
    result_word(_mem, bytes, argument_bytes);
    m3ApiReturn(WANI_STATUS_SUCCESS);
}
m3ApiRawFunction(arguments_get)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    if (!range(_mem, buffer, capacity)) return invalid_memory;
    if (capacity < argument_bytes) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(static_cast<unsigned char*>(_mem) + buffer, argument_data, argument_bytes);
    m3ApiReturn(WANI_STATUS_SUCCESS);
}

m3ApiRawFunction(stream_write)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, stream);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, buffer, length) || !range(_mem, result, 4)) return invalid_memory;
    if ((stream != 1 && stream != 2) || length > WANI_MAX_TRANSFER_BYTES) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + buffer, length);
    wani::Request request{};
    request.operation = wani::Operation::stream_write;
    request.handle = stream;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

m3ApiRawFunction(open_file)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, directory);
    m3ApiGetArg(std::uint32_t, path);
    m3ApiGetArg(std::uint32_t, length);
    m3ApiGetArg(std::uint32_t, mode);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, path, length) || !range(_mem, result, 4)) return invalid_memory;
    if ((!length && mode != WANI_OPEN_DIRECTORY) || length > WANI_MAX_PATH_BYTES ||
        (mode != WANI_OPEN_READ && mode != WANI_CREATE_NEW && mode != WANI_OPEN_DIRECTORY))
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + path, length);
    wani::Request request{};
    request.operation = wani::Operation::open;
    request.handle = directory;
    request.flags = mode;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0) result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}

const void* file_io(std::uint64_t* stack, void* memory, bool writing)
{
    const auto handle = static_cast<std::uint32_t>(stack[1]);
    const auto offset = stack[2];
    const auto buffer = static_cast<std::uint32_t>(stack[3]);
    const auto length = static_cast<std::uint32_t>(stack[4]);
    const auto result = static_cast<std::uint32_t>(stack[5]);
    if (!range(memory, buffer, length) || !range(memory, result, 4)) return invalid_memory;
    if (length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset) {
        stack[0] = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (writing) memcpy(channel.payload, static_cast<unsigned char*>(memory) + buffer, length);
    wani::Request request{};
    request.operation = writing ? wani::Operation::write : wani::Operation::read;
    request.handle = handle;
    request.offset = offset;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0 || (!writing && response.status == WANI_STATUS_END_OF_FILE)) {
        if (!writing) memcpy(static_cast<unsigned char*>(memory) + buffer, channel.payload, response.value);
        result_word(memory, result, response.value);
    }
    stack[0] = response.status;
    return nullptr;
}
m3ApiRawFunction(read_file)
{
    (void)runtime; (void)_ctx;
    return file_io(_sp, _mem, false);
}
m3ApiRawFunction(write_file)
{
    (void)runtime; (void)_ctx;
    return file_io(_sp, _mem, true);
}
m3ApiRawFunction(directory_query)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, options);
    m3ApiGetArg(std::uint32_t, mask);
    m3ApiGetArg(std::uint32_t, mask_bytes);
    m3ApiGetArg(std::uint32_t, buffer);
    m3ApiGetArg(std::uint32_t, capacity);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, mask, mask_bytes) || !range(_mem, buffer, capacity) || !range(_mem, result, 4))
        return invalid_memory;
    if (mask_bytes > 510 || (mask_bytes & 1) || capacity > WANI_MAX_TRANSFER_BYTES ||
        (options & ~0xff07u) || (!(options & WANI_DIRECTORY_MASK) && mask_bytes))
        m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, static_cast<unsigned char*>(_mem) + mask, mask_bytes);
    wani::Request request{};
    request.operation = wani::Operation::directory_query;
    request.handle = handle;
    request.flags = options;
    request.length = mask_bytes;
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    memcpy(static_cast<unsigned char*>(_mem) + buffer, channel.payload, response.value);
    result_word(_mem, result, response.value);
    m3ApiReturn(response.status);
}
m3ApiRawFunction(file_info)
{
    (void)runtime; (void)_ctx;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint32_t, result);
    if (!range(_mem, result, sizeof(wani_file_info))) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::file_info;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) memcpy(static_cast<unsigned char*>(_mem) + result, channel.payload, sizeof(wani_file_info));
    m3ApiReturn(response.status);
}
m3ApiRawFunction(resize_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    m3ApiGetArg(std::uint64_t, size);
    if (size > INT64_MAX) m3ApiReturn(WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::resize;
    request.handle = handle;
    request.offset = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(flush_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    wani::Request request{};
    request.operation = wani::Operation::flush;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}
m3ApiRawFunction(close_file)
{
    (void)runtime; (void)_ctx; (void)_mem;
    m3ApiReturnType(std::uint32_t);
    m3ApiGetArg(std::uint32_t, handle);
    wani::Request request{};
    request.operation = wani::Operation::close;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    m3ApiReturn(response.status);
}

bool native_modules_only(PEB* peb)
{
    unsigned images = 0, libraries = 0;
    const auto head = &peb->Ldr->InMemoryOrderModuleList;
    for (auto entry = head->Flink; entry != head; entry = entry->Flink) {
        const auto module = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (module->DllBase == &__ImageBase) { ++images; continue; }
        const auto& name = module->FullDllName;
        const auto length = name.Length / sizeof(wchar_t);
        if (length < 9) return false;
        for (unsigned index = 0; index < 9; ++index) {
            wchar_t character = name.Buffer[length - 9 + index];
            if (character >= L'A' && character <= L'Z') character += L'a' - L'A';
            if (character != L"ntdll.dll"[index]) return false;
        }
        ++libraries;
    }
    return images == 1 && libraries == 1;
}

bool parse_handles(const UNICODE_STRING& command)
{
    const auto count = command.Length / sizeof(wchar_t);
    unsigned index = 0;
    HANDLE* destinations[] = {&channel.input, &channel.output};
    for (auto destination : destinations) {
        std::uintptr_t value = 0;
        const auto begin = index;
        while (index < count && command.Buffer[index] >= L'0' && command.Buffer[index] <= L'9') {
            const auto digit = static_cast<unsigned>(command.Buffer[index++] - L'0');
            if (value > (UINTPTR_MAX - digit) / 10) return false;
            value = value * 10 + digit;
        }
        if (begin == index || !value) return false;
        *destination = reinterpret_cast<HANDLE>(value);
        if (destination == &channel.input) {
            if (index >= count || command.Buffer[index++] != L' ') return false;
        }
    }
    // The bootstrap has already validated the final 20-digit security cookie.
    return index == 41 && count == 62 && command.Buffer[index] == L' ';
}

std::uint32_t execute()
{
    wani::Startup startup{};
    if (!wani::receive(channel.input, &startup, sizeof(startup)) || startup.magic != wani::protocol_magic ||
        startup.version != wani::transport_version || !startup.module_bytes || startup.module_bytes > wani::max_module_bytes ||
        startup.memory_bytes < 65536 || startup.memory_bytes > 256 * 1024 * 1024 ||
        !startup.gas || startup.gas > INT64_MAX || !startup.argument_count || startup.argument_count > WANI_MAX_ARGUMENTS ||
        !startup.argument_bytes || startup.argument_bytes > WANI_MAX_ARGUMENT_BYTES) return 10;
    auto bytes = static_cast<unsigned char*>(calloc(startup.module_bytes, 1));
    if (!bytes) return 11;
    if (!wani::receive(channel.input, bytes, startup.module_bytes)) { free(bytes); return 10; }
    if (!wani::receive(channel.input, argument_data, startup.argument_bytes)) { free(bytes); return 10; }
    argument_count = 0;
    argument_bytes = startup.argument_bytes;
    for (std::uint32_t index = 0; index < argument_bytes; ++index)
        if (!argument_data[index]) ++argument_count;
    if (argument_data[argument_bytes - 1] || argument_count != startup.argument_count) { free(bytes); return 10; }
    const auto environment = m3_NewEnvironment();
    if (!environment) { free(bytes); return 11; }
    const auto runtime = m3_NewRuntime(environment, 1024 * 1024, nullptr);
    if (!runtime) { m3_FreeEnvironment(environment); free(bytes); return 11; }
    auto error = m3_SetResourceLimit(runtime, c_m3Limit_MemoryBytes, startup.memory_bytes);
    if (!error) error = m3_SetResourceLimit(runtime, c_m3Limit_GasUnits, startup.gas);
    if (!error) error = m3_SetResourceLimit(runtime, c_m3Limit_TableElements, 65536);
    IM3Module module = nullptr;
    if (!error) error = m3_ParseModule(environment, &module, bytes, startup.module_bytes);
    if (!error) error = m3_LoadModule(runtime, module);
    struct Import { const char* name; const char* signature; M3RawCall function; };
    const Import imports[] = {{"open", "i(iiiii)", open_file}, {"read", "i(iIiii)", read_file},
        {"write", "i(iIiii)", write_file}, {"close", "i(i)", close_file},
        {"arguments_size", "i(ii)", arguments_size}, {"arguments_get", "i(ii)", arguments_get},
        {"stream_write", "i(iiii)", stream_write}, {"file_info", "i(ii)", file_info},
        {"resize", "i(iI)", resize_file}, {"flush", "i(i)", flush_file},
        {"directory_query", "i(iiiiiii)", directory_query}};
    for (const auto& import : imports) {
        if (error) break;
        error = m3_LinkRawFunction(module, "wani_v1", import.name, import.signature, import.function);
        if (error == m3Err_functionLookupFailed) error = nullptr;
    }
    IM3Function entry = nullptr;
    if (!error) error = m3_FindFunction(&entry, runtime, "wani_main");
    if (!error && (m3_GetArgCount(entry) != 0 || m3_GetRetCount(entry) != 1 ||
        m3_GetRetType(entry, 0) != c_m3Type_i32)) error = "Invalid entry signature";
    if (!error) error = m3_CallV(entry);
    std::uint32_t result = 0;
    if (!error) error = m3_GetResultsV(entry, &result);
    const std::uint32_t status = error == m3Err_trapOutOfGas ? 16 : error ? 12 : 0;
    if (!error) application_exit = result;
    if (error) {
        unsigned index = 0;
        while (error[index] && index + 1 < sizeof(diagnostic)) {
            diagnostic[index] = error[index];
            ++index;
        }
        diagnostic[index] = 0;
    }
    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(environment);
    free(bytes);
    return status;
}
}

extern "C" __declspec(noinline) void worker_main()
{
    const auto peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    std::uint32_t status = 14;
    if (native_modules_only(peb) && parse_handles(peb->ProcessParameters->CommandLine) && initialize_heap()) {
        status = execute();
        if (!native_modules_only(peb)) status = 14;
        wani::Request request{};
        request.operation = wani::Operation::finish;
        request.handle = status;
        request.offset = application_exit;
        while (diagnostic[request.length]) ++request.length;
        memcpy(channel.payload, diagnostic, request.length);
        wani::Response response{};
        if (!exchange(request, response)) status = 10;
        destroy_heap();
    }
    NtTerminateProcess(reinterpret_cast<HANDLE>(-1), static_cast<NTSTATUS>(status));
}
