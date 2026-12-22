// SPDX-License-Identifier: Apache-2.0
#include "common/protocol.hpp"
#include "host/worker.hpp"
#include <stdlib.h>
#include <string.h>
#define WIN32_NO_STATUS
#include "host/windows/aot_platform.hpp"
#include "host/windows/vm.hpp"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <string_view>

extern "C" __declspec(dllimport) void NTAPI RtlAcquireSRWLockExclusive(PSRWLOCK);
extern "C" __declspec(dllimport) void NTAPI RtlReleaseSRWLockExclusive(PSRWLOCK);

namespace {
struct Channel {
    wani::host::Channel connection;
    std::uint32_t sequence = 0;
    unsigned char payload[WANI_MAX_TRANSFER_BYTES];
};
Channel channel;
SRWLOCK broker_lock = SRWLOCK_INIT;
unsigned char diagnostic[1024];
char argument_data[WANI_MAX_ARGUMENT_BYTES];
char environment_data[WANI_MAX_ENVIRONMENT_BYTES];
char namespace_data[WANI_MAX_TRANSFER_BYTES];
std::uint32_t namespace_bytes;
char inherited_data[WANI_MAX_TRANSFER_BYTES];
std::uint32_t inherited_bytes;
alignas(std::uint16_t) unsigned char text_source[WANI_MAX_TRANSFER_BYTES];
alignas(std::uint16_t) unsigned char text_destination[WANI_MAX_TRANSFER_BYTES];
std::uint32_t argument_count, argument_bytes;
std::uint32_t environment_bytes;
std::uint32_t application_exit;
std::uint64_t package_sdk_abi;
std::uint32_t guest_process_id;
wani_standard_handles standard_handles;
constexpr auto invalid_memory = "WANI: invalid guest memory";
constexpr auto failed_channel = "WANI: broker connection failed";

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
        const auto bytes = request.operation == wani::Operation::process_spawn ? sizeof(wani_process_created) :
            request.operation == wani::Operation::process_query ? sizeof(wani_process_state) : sizeof(std::uint32_t);
        if (response.value || response.payload_bytes != (response.status ? 0 : bytes)) return false;
    } else if (request.operation == wani::Operation::file_section) {
        if (response.value || response.payload_bytes != (response.status ? 0 : sizeof(wani::FileSectionGrant)))
            return false;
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

using wani::host::GuestVm;

class BrokerCall {
public:
    BrokerCall() { RtlAcquireSRWLockExclusive(&broker_lock); }
    ~BrokerCall() { RtlReleaseSRWLockExclusive(&broker_lock); }
    BrokerCall(const BrokerCall&) = delete;
    BrokerCall& operator=(const BrokerCall&) = delete;
};

// Keep the shared payload and text buffers owned until the result is copied out.
template<auto call>
const char* broker_import(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result)
{
    const BrokerCall locked;
    return call(vm, arguments, result);
}

const char* complete(std::uint32_t& result, std::uint32_t status)
{
    result = status;
    return nullptr;
}

bool write_word(GuestVm& vm, std::uintptr_t address, std::uint32_t value)
{
    return vm.write(address, &value, sizeof(value)) >= 0;
}

const char* startup_read(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto kind = static_cast<std::uint32_t>(arguments[0]);
    if (kind != WANI_STARTUP_ARGUMENTS && kind != WANI_STARTUP_ENVIRONMENT && kind != WANI_STARTUP_NAMESPACE &&
        kind != WANI_STARTUP_IO && kind != WANI_STARTUP_HANDLES)
        return complete(status, WANI_STATUS_INVALID_PARAMETER);
    const auto buffer = arguments[1];
    const auto capacity = static_cast<std::uint32_t>(arguments[2]);
    const auto result = arguments[3];
    const bool argv = kind == WANI_STARTUP_ARGUMENTS;
    const wani_startup_block info{argv ? argument_count : 0, argv ? argument_bytes :
        kind == WANI_STARTUP_NAMESPACE ? namespace_bytes : kind == WANI_STARTUP_IO ? sizeof(standard_handles) :
        kind == WANI_STARTUP_HANDLES ? inherited_bytes : environment_bytes};
    if (!vm.can_access(result, sizeof(info), true) ||
        (capacity && !vm.can_access(buffer, capacity, true))) return invalid_memory;
    if (capacity) {
        if (capacity < info.bytes) return complete(status, WANI_STATUS_BUFFER_TOO_SMALL);
        const char* source = argv ? argument_data : kind == WANI_STARTUP_NAMESPACE ? namespace_data :
            kind == WANI_STARTUP_IO ? reinterpret_cast<const char*>(&standard_handles) :
            kind == WANI_STARTUP_HANDLES ? inherited_data : environment_data;
        if (vm.write(buffer, source, info.bytes) < 0) return invalid_memory;
    }
    if (vm.write(result, &info, sizeof(info)) < 0) return invalid_memory;
    return complete(status, WANI_STATUS_SUCCESS);
}

const char* process_id(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto result = arguments[0];
    if (!vm.can_access(result, sizeof(std::uint32_t), true)) return invalid_memory;
    if (!write_word(vm, result, guest_process_id)) return invalid_memory;
    return complete(result_status, 0);
}

std::uint32_t finish(std::uint32_t status, std::uint32_t code)
{
    if (!wani::host::worker_modules_valid()) status = 14;
    wani::Request request{};
    request.operation = wani::Operation::finish;
    request.handle = status;
    request.offset = code;
    while (diagnostic[request.length]) ++request.length;
    memcpy(channel.payload, diagnostic, request.length);
    wani::Response response{};
    return exchange(request, response) ? status : 10;
}

const char* process_exit(GuestVm&, const std::uint64_t* arguments, std::uint32_t&)
{
    // Exit the worker with the calling thread's process exit code. Hold the
    // channel through termination so no concurrent request follows finish.
    const BrokerCall locked;
    wani::host::exit_worker(finish(0, static_cast<std::uint32_t>(arguments[0])));
}

const char* process_times(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto result = arguments[0];
    wani_process_times times;
    static_assert(sizeof(times) == 24 && offsetof(wani_process_times, user) == 16);
    if (!vm.can_access(result, sizeof(times), true)) return invalid_memory;
    const auto status = wani::host::current_process_times(times);
    if (!status && vm.write(result, &times, sizeof(times)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* process_cycles(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto result = arguments[0];
    wani_process_cycles cycles;
    static_assert(sizeof(cycles) == 16 && offsetof(wani_process_cycles, sample) == 8);
    if (!vm.can_access(result, sizeof(cycles), true)) return invalid_memory;
    const auto status = wani::host::current_process_cycles(cycles);
    if (!status && vm.write(result, &cycles, sizeof(cycles)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* memory_usage(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto result = arguments[0];
    static_assert(sizeof(wani_memory_usage) == 16);
    const auto usage = vm.usage();
    if (vm.write(result, &usage, sizeof(usage)) < 0) return invalid_memory;
    return complete(result_status, WANI_STATUS_SUCCESS);
}

bool round_range(wani_vm_range& range, std::size_t alignment)
{
    const auto address = range.address & ~(alignment - 1);
    const auto prefix = range.address - address;
    constexpr auto mask = wani::host::host_page_bytes - 1;
    if (!range.bytes || range.bytes > UINT64_MAX - prefix - mask) return false;
    range.address = address;
    range.bytes = (range.bytes + prefix + mask) & ~mask;
    return range.bytes <= UINT64_MAX - address;
}

bool vm_protection(std::uint32_t protect)
{
    switch (protect & ~PAGE_GUARD) {
    case PAGE_NOACCESS:
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
        return true;
    default:
        return false;
    }
}

const char* vm_allocate(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto record = arguments[0];
    const auto raw_type = static_cast<std::uint32_t>(arguments[1]);
    const auto type = raw_type & ~WANI_VM_ADDRESS32;
    const auto address32 = (raw_type & WANI_VM_ADDRESS32) != 0;
    const auto protect = static_cast<std::uint32_t>(arguments[2]);
    wani_vm_range range;
    if (!vm.can_access(record, sizeof(range), true) || vm.read(record, &range, sizeof(range)) < 0)
        return invalid_memory;
    if (type != MEM_RESERVE && type != MEM_COMMIT && type != (MEM_RESERVE | MEM_COMMIT))
        return complete(status, STATUS_NOT_SUPPORTED);
    if (vm.standard() && type != (MEM_RESERVE | MEM_COMMIT))
        return complete(status, STATUS_NOT_SUPPORTED);
    if (vm.standard() && range.address && range.address < wani::host::host_allocation_granularity)
        return complete(status, STATUS_CONFLICTING_ADDRESSES);
    if (!vm_protection(protect)) return complete(status, STATUS_INVALID_PAGE_PROTECTION);
    const bool reserve = (type & MEM_RESERVE) != 0 || !range.address;
    if (!round_range(range, reserve ? wani::host::host_allocation_granularity : wani::host::host_page_bytes))
        return complete(status, STATUS_INVALID_PARAMETER);
    std::uintptr_t address = range.address;
    if (address32 && (range.address > UINT32_MAX || range.bytes - 1 > UINT32_MAX - range.address))
        return complete(status, STATUS_INVALID_PARAMETER);
    const auto result = reserve ? vm.reserve(address, range.bytes, protect, (type & MEM_COMMIT) != 0, false, address32 ? UINT32_MAX : UINTPTR_MAX) :
        vm.commit(address, range.bytes, protect);
    if (result < 0) return complete(status, result == STATUS_QUOTA_EXCEEDED ? STATUS_NO_MEMORY : result);
    range.address = address;
    if (vm.standard()) {
        wani::host::VmRegion info;
        if (vm.query(address, info) < 0) return invalid_memory;
        range.bytes = info.allocation_bytes;
    }
    if (vm.write(record, &range, sizeof(range)) < 0) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* vm_free(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto record = arguments[0];
    const auto type = static_cast<std::uint32_t>(arguments[1]);
    wani_vm_range range;
    if (!vm.can_access(record, sizeof(range), true) || vm.read(record, &range, sizeof(range)) < 0)
        return invalid_memory;
    if (!range.address || (type == MEM_RELEASE && range.bytes)) return complete(status, STATUS_INVALID_PARAMETER);
    if (type != MEM_RELEASE && type != MEM_DECOMMIT) return complete(status, STATUS_NOT_SUPPORTED);
    if (!range.bytes) {
        wani::host::VmRegion info;
        const auto result = vm.query(range.address, info);
        if (result < 0 || info.pages.State == MEM_FREE) return complete(status, STATUS_MEMORY_NOT_ALLOCATED);
        if (range.address != reinterpret_cast<std::uintptr_t>(info.pages.AllocationBase))
            return complete(status, STATUS_FREE_VM_NOT_AT_BASE);
        range.bytes = info.allocation_bytes;
    }
    if (!round_range(range, wani::host::host_page_bytes)) return complete(status, STATUS_INVALID_PARAMETER);
    const auto result = type == MEM_RELEASE ? vm.release(range.address) : vm.decommit(range.address, range.bytes);
    if (result < 0) return complete(status, result == STATUS_CONFLICTING_ADDRESSES ? STATUS_UNABLE_TO_FREE_VM : result);
    if (type == MEM_RELEASE) range.bytes = 0;
    if (vm.write(record, &range, sizeof(range)) < 0) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* vm_protect(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto record = arguments[0];
    const auto protect = static_cast<std::uint32_t>(arguments[1]);
    const auto previous = arguments[2];
    wani_vm_range range;
    if (!vm.can_access(record, sizeof(range), true) || vm.read(record, &range, sizeof(range)) < 0 ||
        !vm.can_access(previous, sizeof(std::uint32_t), true)) return invalid_memory;
    if (!vm_protection(protect)) return complete(status, STATUS_INVALID_PAGE_PROTECTION);
    if (!round_range(range, wani::host::host_page_bytes)) return complete(status, STATUS_INVALID_PARAMETER);
    ULONG old_protect;
    const auto result = vm.protect(range.address, range.bytes, protect, old_protect);
    if (result < 0) return complete(status, result);
    if (vm.write(record, &range, sizeof(range)) < 0 || !write_word(vm, previous, old_protect))
        return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* vm_pin(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto record = arguments[0];
    const auto lock = arguments[1];
    wani_vm_range range;
    if (!vm.can_access(record, sizeof(range), true) || vm.read(record, &range, sizeof(range)) < 0)
        return invalid_memory;
    if (lock > 1 || !round_range(range, wani::host::host_page_bytes))
        return complete(status, STATUS_INVALID_PARAMETER);
    const auto result = vm.pin(range.address, range.bytes, lock != 0);
    if (result >= 0 && vm.write(record, &range, sizeof(range)) < 0) return invalid_memory;
    return complete(status, result);
}

const char* vm_reset(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    wani_vm_range range;
    if (vm.read(arguments[0], &range, sizeof(range)) < 0) return invalid_memory;
    const bool discard = arguments[1] != 0;
    if (!discard && !round_range(range, wani::host::host_page_bytes))
        return complete(status, STATUS_INVALID_PARAMETER);
    return complete(status, vm.reset(range.address, range.bytes, discard));
}

const char* sdk_abi(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    if (vm.write(arguments[0], &package_sdk_abi, sizeof(package_sdk_abi)) < 0) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* vm_query(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    static_assert(sizeof(wani_vm_region) == 56 && offsetof(wani_vm_region, allocation_protect) == 40);
    wani::host::VmRegion info;
    const auto result = vm.query(arguments[0], info);
    if (result < 0) return complete(status, result);
    const auto& pages = info.pages;
    const wani_vm_region region{reinterpret_cast<std::uintptr_t>(pages.BaseAddress),
        reinterpret_cast<std::uintptr_t>(pages.AllocationBase), pages.RegionSize,
        info.allocation_bytes, info.charged_bytes, pages.AllocationProtect, pages.State, pages.Protect, pages.Type};
    if (vm.write(arguments[1], &region, sizeof(region)) < 0) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* vm_readable(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    return complete(status, vm.can_access(arguments[0], arguments[1], false) ?
        STATUS_SUCCESS : STATUS_ACCESS_VIOLATION);
}

const char* vm_offer(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    return complete(status, vm.offer(arguments[0], arguments[1]));
}

const char* vm_transfer(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto output = arguments[3];
    if (!vm.can_access(output, sizeof(std::uint64_t), true)) return invalid_memory;
    std::size_t copied;
    const auto result = vm.transfer(arguments[0], arguments[1], arguments[2], copied);
    const std::uint64_t count = copied;
    if (vm.write(output, &count, sizeof(count)) < 0) return invalid_memory;
    return complete(status, result);
}

const char* file_section(GuestVm& vm, std::uint32_t file, std::uint64_t bytes, ULONG protect,
    ACCESS_MASK access, std::uint32_t& id, NTSTATUS& status)
{
    const bool writable = protect == PAGE_READWRITE;
    const auto allowed_access = STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ |
        (writable ? SECTION_MAP_WRITE : 0);
    if ((protect != PAGE_READONLY && protect != PAGE_WRITECOPY && !writable) ||
        !(access & (SECTION_MAP_READ | SECTION_MAP_WRITE)) || (access & ~allowed_access)) {
        status = STATUS_NOT_SUPPORTED;
        return nullptr;
    }
    if (bytes > WANI_MAX_MEMORY_BYTES) {
        status = STATUS_QUOTA_EXCEEDED;
        return nullptr;
    }
    wani::Request request{};
    request.operation = wani::Operation::file_section;
    request.handle = file;
    request.offset = bytes;
    request.flags = writable ? wani::file_section_write : 0;
    wani::FileSectionGrant grant{};
    {
        const BrokerCall locked;
        wani::Response response{};
        if (!exchange(request, response)) return failed_channel;
        if (response.status) {
            status = static_cast<NTSTATUS>(response.status);
            return nullptr;
        }
        memcpy(&grant, channel.payload, sizeof(grant));
    }
    if (!grant.worker_handle || !grant.bytes || grant.bytes > WANI_MAX_MEMORY_BYTES ||
        (bytes && grant.bytes != bytes)) return failed_channel;
    const auto handle = reinterpret_cast<HANDLE>(grant.worker_handle);
    status = vm.adopt_section(handle, grant.bytes, access, id, true);
    if (status < 0 && NtClose(handle) < 0) return failed_channel;
    return nullptr;
}

const char* section_create(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto bytes = arguments[0];
    const auto protect = static_cast<ULONG>(arguments[1]);
    const auto access = static_cast<ACCESS_MASK>(arguments[2]);
    const auto file = static_cast<std::uint32_t>(arguments[3]);
    const auto output = arguments[4];
    if (!vm.can_access(output, sizeof(std::uint32_t), true)) return invalid_memory;
    std::uint32_t id;
    NTSTATUS result;
    if (file) {
        if (const auto error = file_section(vm, file, bytes, protect, access, id, result)) return error;
    } else {
        result = vm.create_section(bytes, protect, access, id);
    }
    if (result < 0) return complete(status, result);
    if (!write_word(vm, output, id)) {
        vm.close_section(id);
        return invalid_memory;
    }
    return complete(status, STATUS_SUCCESS);
}

const char* section_map(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto record = arguments[1];
    wani_vm_range range;
    if (!vm.can_access(record, sizeof(range), true) || vm.read(record, &range, sizeof(range)) < 0)
        return invalid_memory;
    std::uintptr_t address = range.address;
    std::size_t bytes = range.bytes;
    const auto flags = static_cast<ULONG>(arguments[3]);
    const auto result = vm.map_section(static_cast<std::uint32_t>(arguments[0]), address, bytes,
        arguments[2], flags & ~WANI_VM_ADDRESS32, (flags & WANI_VM_ADDRESS32) ? UINT32_MAX : UINTPTR_MAX);
    if (result < 0) return complete(status, result);
    range = {address, bytes};
    if (vm.write(record, &range, sizeof(range)) < 0) {
        vm.unmap(address);
        return invalid_memory;
    }
    return complete(status, STATUS_SUCCESS);
}

const char* section_unmap(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    return complete(status, vm.unmap(arguments[0]));
}

const char* section_close(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    return complete(status, vm.close_section(static_cast<std::uint32_t>(arguments[0])));
}

const char* section_query(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    static_assert(sizeof(wani_section_info) == 16);
    const auto output = arguments[1];
    wani_section_info info;
    if (!vm.can_access(output, sizeof(info), true)) return invalid_memory;
    const auto result = vm.query_section(static_cast<std::uint32_t>(arguments[0]), info);
    if (!result && vm.write(output, &info, sizeof(info)) < 0) return invalid_memory;
    return complete(status, result);
}

const char* view_flush(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    return complete(status, vm.flush_view(arguments[0], arguments[1]));
}

const char* address_wait(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto output = arguments[4];
    if (!vm.can_access(output, sizeof(std::uint32_t), true)) return invalid_memory;
    std::uint32_t outcome;
    const auto result = vm.wait(arguments[0], arguments[1], static_cast<std::uint32_t>(arguments[2]),
        static_cast<std::int64_t>(arguments[3]), outcome);
    if (result) return complete(status, result);
    if (!write_word(vm, output, outcome)) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* address_wake(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto output = arguments[2];
    if (!vm.can_access(output, sizeof(std::uint32_t), true)) return invalid_memory;
    const auto woken = vm.wake(arguments[0], static_cast<std::uint32_t>(arguments[1]));
    if (!write_word(vm, output, woken)) return invalid_memory;
    return complete(status, STATUS_SUCCESS);
}

const char* random_bytes(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto buffer = arguments[0];
    const auto length = static_cast<std::uint32_t>(arguments[1]);
    if (length > WANI_MAX_TRANSFER_BYTES) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(buffer, length, true)) return invalid_memory;
    if (!length) return complete(result_status, WANI_STATUS_SUCCESS);
    wani::Request request{};
    request.operation = wani::Operation::random_bytes;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && vm.write(buffer, channel.payload, length) < 0) return invalid_memory;
    return complete(result_status, response.status);
}

const char* clock_read(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto clock = static_cast<std::uint32_t>(arguments[0]);
    const auto result = arguments[1];
    wani_clock_reading reading;
    static_assert(sizeof(reading) == 16 && offsetof(wani_clock_reading, ticks_per_second) == 8);
    if (!vm.can_access(result, sizeof(reading), true)) return invalid_memory;
    const auto status = wani::host::read_clock(clock, reading);
    if (!status && vm.write(result, &reading, sizeof(reading)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* clock_wait(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto mode = static_cast<std::uint32_t>(arguments[0]);
    const auto ticks = arguments[1];
    return complete(result_status, wani::host::wait_clock(mode, ticks));
}

const char* thread_yield(GuestVm&, const std::uint64_t*, std::uint32_t& result_status)
{
    return complete(result_status, wani::host::yield_thread());
}

const char* clock_adjustment(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto precision = static_cast<std::uint32_t>(arguments[0]);
    const auto result = arguments[1];
    wani_clock_adjustment adjustment;
    static_assert(sizeof(adjustment) == 24 && offsetof(wani_clock_adjustment, disabled) == 16);
    if (!vm.can_access(result, sizeof(adjustment), true)) return invalid_memory;
    const auto status = wani::host::read_clock_adjustment(precision, adjustment);
    if (!status && vm.write(result, &adjustment, sizeof(adjustment)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* clock_convert(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto direction = static_cast<std::uint32_t>(arguments[0]);
    const auto ticks = static_cast<std::int64_t>(arguments[1]);
    const auto result = arguments[2];
    std::int64_t converted;
    if (!vm.can_access(result, sizeof(converted), true)) return invalid_memory;
    const auto status = wani::host::convert_clock(direction, ticks, converted);
    if (!status && vm.write(result, &converted, sizeof(converted)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* clock_zone(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto mode = static_cast<std::uint32_t>(arguments[0]);
    const auto result = arguments[1];
    if (!vm.can_access(result, sizeof(wani_time_zone), true)) return invalid_memory;
    if (mode & ~(WANI_CLOCK_ZONE_DYNAMIC | WANI_CLOCK_ZONE_DISPLAY)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (mode & WANI_CLOCK_ZONE_DISPLAY) {
        wani::Request request{};
        request.operation = wani::Operation::clock_zone;
        request.flags = mode;
        wani::Response response{};
        if (!exchange(request, response)) return failed_channel;
        if (!response.status && vm.write(result, channel.payload, sizeof(wani_time_zone)) < 0) return invalid_memory;
        return complete(result_status, response.status);
    }
    wani_time_zone zone{};
    const auto status = wani::host::read_system_time_zone((mode & WANI_CLOCK_ZONE_DYNAMIC) != 0, zone);
    if (!status && vm.write(result, &zone, sizeof(zone)) < 0) return invalid_memory;
    return complete(result_status, status);
}

const char* clock_zone_lookup(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto kind = static_cast<std::uint32_t>(arguments[0]);
    const auto index_or_year = static_cast<std::uint32_t>(arguments[1]);
    const auto zone = arguments[2];
    const auto result = arguments[3];
    if (!wani::valid_zone_lookup(kind, index_or_year)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    const auto input_size = wani::zone_lookup_input_bytes(kind);
    const auto output_size = wani::zone_lookup_result_bytes(kind);
    if ((input_size && !vm.can_access(zone, input_size, false)) || !vm.can_access(result, output_size, true)) return invalid_memory;
    if (input_size && vm.read(zone, channel.payload, input_size) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::clock_zone_lookup;
    request.flags = kind;
    request.handle = index_or_year;
    request.length = input_size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && vm.write(result, channel.payload, output_size) < 0) return invalid_memory;
    return complete(result_status, response.status);
}

const char* clock_calendar(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto mode = static_cast<std::uint32_t>(arguments[0]);
    const auto input = arguments[1];
    const auto zone = arguments[2];
    const auto result = arguments[3];
    if (!wani::valid_calendar_mode(mode)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    constexpr auto size = sizeof(wani_calendar_time);
    const auto zone_size = wani::calendar_zone_bytes(mode);
    if (!vm.can_access(input, size, false) || (zone_size && !vm.can_access(zone, zone_size, false)) ||
        !vm.can_access(result, size, true)) return invalid_memory;
    if (vm.read(input, channel.payload, size) < 0) return invalid_memory;
    if (zone_size && vm.read(zone, channel.payload + size, zone_size) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::clock_calendar;
    request.flags = mode;
    request.length = size + zone_size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && vm.write(result, channel.payload, size) < 0) return invalid_memory;
    return complete(result_status, response.status);
}

const char* text_service(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto input = arguments[0];
    const auto bytes = static_cast<std::uint32_t>(arguments[1]);
    const auto output = arguments[2];
    const auto capacity = static_cast<std::uint32_t>(arguments[3]);
    const auto result = arguments[4];
    if (!vm.can_access(input, bytes, false) || !vm.can_access(output, capacity, true) ||
        !vm.can_access(result, sizeof(wani_text_result), true)) return invalid_memory;
    if (bytes < sizeof(wani_text_request) || bytes > WANI_MAX_TRANSFER_BYTES ||
        capacity > WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result))
        return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(input, channel.payload, bytes) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::text_service;
    request.length = bytes;
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status) return complete(result_status, response.status);
    if (response.payload_bytes < sizeof(wani_text_result)) return failed_channel;
    wani_text_result nls;
    memcpy(&nls, channel.payload, sizeof(nls));
    if (nls.bytes > capacity || response.payload_bytes != sizeof(nls) + nls.bytes) return failed_channel;
    if (vm.write(output, channel.payload + sizeof(nls), nls.bytes) < 0 ||
        vm.write(result, &nls, sizeof(nls)) < 0) return invalid_memory;
    return complete(result_status, 0);
}

const char* text_convert(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto direction = static_cast<std::uint32_t>(arguments[0]);
    const auto source = arguments[1];
    const auto length = static_cast<std::uint32_t>(arguments[2]);
    const auto destination = arguments[3];
    const auto capacity = static_cast<std::uint32_t>(arguments[4]);
    const auto result = arguments[5];
    if (!vm.can_access(source, length, false) || !vm.can_access(destination, capacity, true) ||
        !vm.can_access(result, sizeof(std::uint32_t), true)) return invalid_memory;
    const auto encoding = direction & ~WANI_TEXT_STRICT;
    const bool to_wide = encoding == WANI_ANSI_TO_UTF16 || encoding == WANI_OEM_TO_UTF16 ||
        encoding == WANI_UTF8_TO_UTF16;
    if (length > UINT16_MAX || capacity > UINT16_MAX || (to_wide ? capacity & 1 : length & 1))
        return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (encoding >= WANI_ANSI_TO_UTF16 && encoding <= WANI_UTF16_TO_OEM) {
        if (vm.read(source, channel.payload, length) < 0) return invalid_memory;
        wani::Request request{};
        request.operation = wani::Operation::text_code_page;
        request.flags = encoding;
        request.length = length;
        request.offset = capacity;
        wani::Response response{};
        if (!exchange(request, response)) return failed_channel;
        if (!response.status) {
            if (capacity && vm.write(destination, channel.payload, response.payload_bytes) < 0) return invalid_memory;
            if (!write_word(vm, result, response.value)) return invalid_memory;
        }
        return complete(result_status, response.status);
    }
    if (vm.read(source, text_source, length) < 0) return invalid_memory;
    std::uint32_t count = 0;
    const auto status = wani::host::convert_utf8(direction, text_source, length, text_destination, capacity, count);
    if (!status) {
        if (capacity && count > capacity) return complete(result_status, 0xc0000023u); // STATUS_BUFFER_TOO_SMALL
        if (capacity && vm.write(destination, text_destination, count) < 0) return invalid_memory;
        if (!write_word(vm, result, count)) return invalid_memory;
    }
    return complete(result_status, status);
}

const char* text_compare(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto ignore_case = static_cast<std::uint32_t>(arguments[0]);
    const auto left = arguments[1];
    const auto left_units = static_cast<std::uint32_t>(arguments[2]);
    const auto right = arguments[3];
    const auto right_units = static_cast<std::uint32_t>(arguments[4]);
    const auto result = arguments[5];
    if (left_units > WANI_MAX_TRANSFER_BYTES / 2 || right_units > WANI_MAX_TRANSFER_BYTES / 2 || ignore_case > 1)
        return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    const auto left_bytes = left_units * 2, right_bytes = right_units * 2;
    if (!vm.can_access(left, left_bytes, false) || !vm.can_access(right, right_bytes, false) ||
        !vm.can_access(result, sizeof(std::int32_t), true)) return invalid_memory;
    if (vm.read(left, text_source, left_bytes) < 0) return invalid_memory;
    if (vm.read(right, text_destination, right_bytes) < 0) return invalid_memory;
    const auto order = wani::host::compare_text(ignore_case != 0, text_source, left_units, text_destination, right_units);
    if (vm.write(result, &order, sizeof(order)) < 0) return invalid_memory;
    return complete(result_status, WANI_STATUS_SUCCESS);
}

const char* write_stream(GuestVm& vm, std::uint32_t stream, std::uint32_t encoding, std::uintptr_t buffer,
    std::uint32_t length, std::uintptr_t result, std::uint32_t& status)
{
    if (!vm.can_access(buffer, length, false) || !vm.can_access(result, 4, true)) return invalid_memory;
    if (!encoding || !wani::valid_stream_transfer(encoding, length)) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (vm.read(buffer, channel.payload, length) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::terminal_write;
    request.handle = stream;
    request.flags = encoding;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response) || (encoding == WANI_TERMINAL_UTF16 && (response.value & 1))) return failed_channel;
    if (!response.status && !write_word(vm, result, response.value)) return invalid_memory;
    status = response.status;
    return nullptr;
}

const char* terminal_write(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto stream = static_cast<std::uint32_t>(arguments[0]);
    const auto encoding = static_cast<std::uint32_t>(arguments[1]);
    const auto buffer = arguments[2];
    const auto length = static_cast<std::uint32_t>(arguments[3]);
    const auto result = arguments[4];
    std::uint32_t status;
    if (const auto error = write_stream(vm, stream, encoding, buffer, length, result, status)) return error;
    return complete(result_status, status);
}

const char* terminal_query(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto stream = static_cast<std::uint32_t>(arguments[0]);
    const auto kind = static_cast<std::uint32_t>(arguments[1]);
    const auto result = arguments[2];
    const auto size = wani::terminal_query_size(stream, kind);
    if (!size) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(result, size, true)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::terminal_query;
    request.handle = stream;
    request.flags = kind;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) {
        if (size == sizeof(std::uint32_t)) {
            if (!write_word(vm, result, response.value)) return invalid_memory;
        } else if (vm.write(result, channel.payload, size) < 0) return invalid_memory;
    }
    return complete(result_status, response.status);
}

const char* read_stream(GuestVm& vm, std::uint32_t handle, std::uint32_t mode, std::uintptr_t buffer, std::uint32_t capacity,
    std::uintptr_t result, std::uint32_t& status)
{
    if (!vm.can_access(buffer, capacity, true) || !vm.can_access(result, sizeof(std::uint32_t), true)) return invalid_memory;
    const auto unit = wani::stream_read_unit(mode);
    if (!mode || !unit || capacity > WANI_MAX_TRANSFER_BYTES || capacity % unit) {
        status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    wani::Request request{};
    request.operation = wani::Operation::terminal_read;
    request.handle = handle;
    request.flags = mode;
    request.length = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == WANI_STATUS_SUCCESS || response.status == WANI_STATUS_END_OF_FILE) {
        if (vm.write(buffer, channel.payload, response.value) < 0) return invalid_memory;
        if (!write_word(vm, result, response.value)) return invalid_memory;
    }
    status = response.status;
    return nullptr;
}

const char* terminal_read(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    for (;;) {
        {
            const BrokerCall locked;
            const auto error = read_stream(vm, static_cast<std::uint32_t>(arguments[0]), static_cast<std::uint32_t>(arguments[1]) & ~WANI_READ_POLL,
                arguments[2], static_cast<std::uint32_t>(arguments[3]), arguments[4], status);
            if (error || status != STATUS_PENDING || (arguments[1] & WANI_READ_POLL)) return error;
        }
        wani::host::wait_clock(WANI_CLOCK_WAIT_RELATIVE, 100000);
    }
}

const char* open_file(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto directory = static_cast<std::uint32_t>(arguments[0]);
    const auto path = arguments[1];
    const auto length = static_cast<std::uint32_t>(arguments[2]);
    wani_open_options options;
    if (vm.read(arguments[3], &options, sizeof(options)) < 0) return invalid_memory;
    const auto mode = wani_mode_from_options(&options);
    const auto result = arguments[4];
    if (!vm.can_access(path, length, false) || !vm.can_access(result, 4, true)) return invalid_memory;
    if (!wani::valid_open(mode, length)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(path, channel.payload, length) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::open;
    request.handle = directory;
    request.flags = mode;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0 && !write_word(vm, result, response.value)) return invalid_memory;
    return complete(result_status, response.status);
}

const char* io_duplicate(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto result = arguments[1];
    if (!vm.can_access(result, 4, true)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::io_duplicate;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && !write_word(vm, result, response.value)) return invalid_memory;
    return complete(result_status, response.status);
}

const char* file_reopen(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    wani_open_options options;
    if (vm.read(arguments[1], &options, sizeof(options)) < 0) return invalid_memory;
    const auto mode = wani_mode_from_options(&options);
    const auto result = arguments[2];
    if (!vm.can_access(result, 4, true)) return invalid_memory;
    if (!wani::valid_reopen_mode(mode)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_reopen;
    request.handle = handle;
    request.flags = mode;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && !write_word(vm, result, response.value)) return invalid_memory;
    return complete(result_status, response.status);
}

const char* path_info(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto directory = static_cast<std::uint32_t>(arguments[0]);
    const auto kind = static_cast<std::uint32_t>(arguments[1]);
    const auto path = arguments[2];
    const auto length = static_cast<std::uint32_t>(arguments[3]);
    const auto result = arguments[4];
    const auto size = wani::metadata_size(wani::Operation::path_info, kind);
    if (!size) return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(path, length, false) || !vm.can_access(result, size, true)) return invalid_memory;
    if (length > WANI_MAX_PATH_BYTES) return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(path, channel.payload, length) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::path_info;
    request.handle = directory;
    request.flags = kind;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && vm.write(result, channel.payload, size) < 0) return invalid_memory;
    return complete(status, response.status);
}

const char* file_io(const std::uint64_t* arguments, GuestVm& vm, std::uint32_t& result_status, bool writing)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto mode = static_cast<std::uint32_t>(arguments[1]) & (writing ? UINT32_MAX : ~WANI_READ_POLL);
    const auto offset = arguments[2];
    const auto buffer = arguments[3];
    const auto length = static_cast<std::uint32_t>(arguments[4]);
    const auto result = arguments[5];
    if (!vm.can_access(buffer, length, !writing) || !vm.can_access(result, 4, true)) return invalid_memory;
    if (mode > WANI_IO_AT_UPDATE || (!writing && mode == WANI_IO_APPEND) ||
        ((mode == WANI_IO_SEQUENTIAL || mode == WANI_IO_APPEND) && offset) ||
        length > WANI_MAX_TRANSFER_BYTES || offset > INT64_MAX || length > INT64_MAX - offset) {
        result_status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    if (writing && vm.read(buffer, channel.payload, length) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = writing ? wani::Operation::write : wani::Operation::read;
    request.handle = handle;
    request.flags = mode;
    request.offset = offset;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (response.status == 0 || (!writing && response.status == WANI_STATUS_END_OF_FILE)) {
        if (!writing && vm.write(buffer, channel.payload, response.value) < 0) return invalid_memory;
        if (!write_word(vm, result, response.value)) return invalid_memory;
    }
    result_status = response.status;
    return nullptr;
}
const char* read_file(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    for (;;) {
        {
            const BrokerCall locked;
            const auto error = file_io(arguments, vm, result_status, false);
            if (error || result_status != STATUS_PENDING || (arguments[1] & WANI_READ_POLL)) return error;
        }
        wani::host::wait_clock(WANI_CLOCK_WAIT_RELATIVE, 100000);
    }
}
const char* write_file(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    return file_io(arguments, vm, result_status, true);
}
const char* file_copy_range(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto source = static_cast<std::uint32_t>(arguments[0]);
    const auto destination = static_cast<std::uint32_t>(arguments[1]);
    const auto source_offset = arguments[2];
    const wani::FileCopyRange range{arguments[3], static_cast<std::uint32_t>(arguments[4]), 0};
    const auto transferred = arguments[5];
    if (!vm.can_access(transferred, sizeof(std::uint32_t), true)) return invalid_memory;
    if (!wani::valid_file_copy_range(source_offset, range)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &range, sizeof(range));
    wani::Request request{};
    request.operation = wani::Operation::file_copy_range;
    request.handle = source;
    request.flags = destination;
    request.offset = source_offset;
    request.length = sizeof(range);
    wani::Response response{};
    if (!exchange(request, response) || response.value > range.length) return failed_channel;
    if (!response.status && !write_word(vm, transferred, response.value)) return invalid_memory;
    return complete(result_status, response.status);
}
const char* directory_query(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto options = static_cast<std::uint32_t>(arguments[1]);
    const auto mask = arguments[2];
    const auto mask_bytes = static_cast<std::uint32_t>(arguments[3]);
    const auto buffer = arguments[4];
    const auto capacity = static_cast<std::uint32_t>(arguments[5]);
    const auto result = arguments[6];
    if (!vm.can_access(mask, mask_bytes, false) || !vm.can_access(buffer, capacity, true) || !vm.can_access(result, 4, true))
        return invalid_memory;
    if (!wani::valid_directory_query(options, mask_bytes, capacity))
        return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(mask, channel.payload, mask_bytes) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::directory_query;
    request.handle = handle;
    request.flags = options;
    request.length = mask_bytes;
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (vm.write(buffer, channel.payload, response.value) < 0) return invalid_memory;
    if (!write_word(vm, result, response.value)) return invalid_memory;
    return complete(result_status, response.status);
}
const char* file_name(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto buffer = arguments[1];
    const auto capacity = static_cast<std::uint32_t>(arguments[2]);
    const auto result = arguments[3];
    if (!vm.can_access(buffer, capacity, true) || !vm.can_access(result, sizeof(std::uint32_t), true)) return invalid_memory;
    if (capacity > WANI_MAX_FILE_NAME_BYTES || (capacity & 1)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_name;
    request.handle = handle;
    request.length = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
        if (vm.write(buffer, channel.payload, response.payload_bytes) < 0) return invalid_memory;
        if (!write_word(vm, result, response.value)) return invalid_memory;
    }
    return complete(result_status, response.status);
}
const char* io_query(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto domain = static_cast<std::uint32_t>(arguments[1]);
    const auto kind = static_cast<std::uint32_t>(arguments[2]);
    const auto result = arguments[3];
    const auto size = wani::metadata_size(wani::Operation::io_query, kind, domain);
    if (!size) return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(result, size, true)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::io_query;
    request.handle = handle;
    request.offset = domain;
    request.flags = kind;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && vm.write(result, channel.payload, size) < 0) return invalid_memory;
    return complete(status, response.status);
}
const char* set_file_size(const std::uint64_t* arguments, std::uint32_t& result_status, wani::Operation operation)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto size = arguments[1];
    if (size > INT64_MAX) {
        result_status = WANI_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    wani::Request request{};
    request.operation = operation;
    request.handle = handle;
    request.offset = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    result_status = response.status;
    return nullptr;
}
const char* resize_file(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    return set_file_size(arguments, result_status, wani::Operation::resize);
}
const char* file_allocate(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    return set_file_size(arguments, result_status, wani::Operation::file_allocate);
}
const char* io_seek(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    return set_file_size(arguments, result_status, wani::Operation::io_seek);
}
const char* file_set_sparse(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto enabled = static_cast<std::uint32_t>(arguments[1]);
    if (enabled > 1) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_set_sparse;
    request.handle = static_cast<std::uint32_t>(arguments[0]);
    request.flags = enabled;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    result_status = response.status;
    return nullptr;
}

const char* file_zero_range(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto begin = arguments[1];
    const auto end = arguments[2];
    if (!wani::valid_zero_range(begin, end)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &end, sizeof(end));
    wani::Request request{};
    request.operation = wani::Operation::file_zero_range;
    request.handle = handle;
    request.offset = begin;
    request.length = sizeof(end);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* file_allocated_ranges(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto offset = arguments[1];
    const auto length = arguments[2];
    const auto buffer = arguments[3];
    const auto capacity = static_cast<std::uint32_t>(arguments[4]);
    const auto result = arguments[5];
    if (!vm.can_access(buffer, capacity, true) || !vm.can_access(result, sizeof(std::uint32_t), true)) return invalid_memory;
    if (!wani::valid_allocation_query(offset, length, capacity)) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &length, sizeof(length));
    wani::Request request{};
    request.operation = wani::Operation::file_allocated_ranges;
    request.handle = handle;
    request.offset = offset;
    request.flags = capacity;
    request.length = sizeof(length);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status || response.status == WANI_STATUS_BUFFER_OVERFLOW) {
        if (vm.write(buffer, channel.payload, response.value) < 0) return invalid_memory;
        if (!write_word(vm, result, response.value)) return invalid_memory;
    }
    return complete(result_status, response.status);
}
const char* file_lock(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto offset = arguments[1];
    const auto length = arguments[2];
    const auto mode = static_cast<std::uint32_t>(arguments[3]);
    if (!wani::valid_lock_mode(mode) || !wani::valid_lock_range(offset, length))
        return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    memcpy(channel.payload, &length, sizeof(length));
    wani::Request request{};
    request.operation = wani::Operation::file_lock;
    request.handle = handle;
    request.flags = mode;
    request.offset = offset;
    request.length = sizeof(length);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* file_set_basic(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto update = arguments[1];
    constexpr auto size = sizeof(wani_file_basic_update);
    if (!vm.can_access(update, size, false)) return invalid_memory;
    if (vm.read(update, channel.payload, size) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::file_set_basic;
    request.handle = handle;
    request.length = size;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* file_delete_pending(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto mode = static_cast<std::uint32_t>(arguments[1]);
    if (mode > WANI_DELETE_ON_OPEN_RELEASE) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::file_delete_pending;
    request.handle = handle;
    request.flags = mode;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* file_rename(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto path = arguments[1];
    const auto length_and_flags = static_cast<std::uint32_t>(arguments[2]);
    const auto length = length_and_flags & ~WANI_RENAME_REPLACE;
    if (!vm.can_access(path, length, false)) return invalid_memory;
    if (!length || length > WANI_MAX_PATH_BYTES) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(path, channel.payload, length) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::file_rename;
    request.handle = handle;
    request.flags = (length_and_flags & WANI_RENAME_REPLACE) != 0;
    request.length = length;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* file_flush(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    const auto mode = static_cast<std::uint32_t>(arguments[1]);
    if (mode > WANI_FLUSH_DATA_TO_STORAGE) return complete(result_status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::flush;
    request.handle = handle;
    request.flags = mode;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}
const char* close_file(GuestVm&, const std::uint64_t* arguments, std::uint32_t& result_status)
{
    const auto handle = static_cast<std::uint32_t>(arguments[0]);
    wani::Request request{};
    request.operation = wani::Operation::close;
    request.handle = handle;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(result_status, response.status);
}

const char* event_wait(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    if (!vm.can_access(arguments[0], sizeof(std::uint32_t), true)) return invalid_memory;
    std::uint32_t event;
    const auto result = wani::host::wait_console_event(event);
    if (!result && !write_word(vm, arguments[0], event)) return invalid_memory;
    return complete(status, result);
}

const char* terminal_set_attributes(GuestVm&, const std::uint64_t* arguments, std::uint32_t& status)
{
    if (arguments[1] > UINT16_MAX) return complete(status, WANI_STATUS_INVALID_PARAMETER);
    wani::Request request{};
    request.operation = wani::Operation::terminal_set_attributes;
    request.handle = static_cast<std::uint32_t>(arguments[0]);
    request.flags = static_cast<std::uint32_t>(arguments[1]);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(status, response.status);
}
const char* terminal_set_mode(GuestVm&, const std::uint64_t* arguments, std::uint32_t& status)
{
    wani::Request request{};
    request.operation = wani::Operation::terminal_set_mode;
    request.handle = static_cast<std::uint32_t>(arguments[0]);
    request.flags = static_cast<std::uint32_t>(arguments[1]);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    return complete(status, response.status);
}
const char* event_stop(GuestVm&, const std::uint64_t*, std::uint32_t& status)
{
    return complete(status, wani::host::stop_console_events());
}

const char* process_spawn(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto bytes = arguments[1];
    if (bytes < sizeof(wani_process_start) || bytes > WANI_MAX_TRANSFER_BYTES)
        return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(arguments[2], sizeof(wani_process_created), true) ||
        vm.read(arguments[0], channel.payload, static_cast<std::size_t>(bytes)) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::process_spawn;
    request.offset = arguments[3];
    request.length = static_cast<std::uint32_t>(bytes);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status) {
        if (response.payload_bytes != sizeof(wani_process_created)) return failed_channel;
        if (vm.write(arguments[2], channel.payload, sizeof(wani_process_created)) < 0) return invalid_memory;
    }
    return complete(status, response.status);
}

const char* object_service(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto bytes = arguments[1];
    if (bytes < sizeof(wani_object_request) || bytes > sizeof(wani_object_request) + WANI_MAX_PATH_BYTES)
        return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (vm.read(arguments[0], channel.payload, bytes) < 0) return invalid_memory;
    std::uint32_t operation;
    memcpy(&operation, channel.payload, sizeof(operation));
    const auto size = operation == WANI_PORT_REMOVE ? sizeof(wani_completion) : sizeof(wani_object_state);
    if (!vm.can_access(arguments[2], size, true)) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::object_service;
    request.length = static_cast<std::uint32_t>(bytes);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if (!response.status && operation == WANI_SECTION_NAMED) {
        wani::NamedSectionGrant grant;
        memcpy(&grant, channel.payload, sizeof(grant));
        const auto handle = reinterpret_cast<HANDLE>(grant.worker_handle);
        wani_object_state state{0, grant.existed, grant.object, 0};
        const auto adopted = vm.adopt_section(handle, grant.bytes, grant.access, state.object, false);
        if (adopted < 0) {
            NtClose(handle);
            const wani_object_request close{WANI_MUTANT_CLOSE, grant.object, 1, 0, 0};
            memcpy(channel.payload, &close, sizeof(close));
            request.length = sizeof(close);
            if (!exchange(request, response) || response.status) return failed_channel;
            return complete(status, adopted);
        }
        memcpy(channel.payload, &state, sizeof(state));
    }
    if (!response.status && vm.write(arguments[2], channel.payload, size) < 0) return invalid_memory;
    return complete(status, response.status);
}

const char* registry_service(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto bytes = arguments[1], capacity = arguments[3];
    if (bytes < sizeof(wani_registry_request) || bytes > WANI_MAX_TRANSFER_BYTES ||
        capacity > WANI_MAX_TRANSFER_BYTES - sizeof(wani_registry_result))
        return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(arguments[4], sizeof(wani_registry_result), true) ||
        (capacity && !vm.can_access(arguments[2], capacity, true)) ||
        vm.read(arguments[0], channel.payload, bytes) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::registry_service;
    request.length = static_cast<std::uint32_t>(bytes);
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    const auto transferred = response.payload_bytes - sizeof(wani_registry_result);
    if (vm.write(arguments[4], channel.payload, sizeof(wani_registry_result)) < 0 ||
        (transferred && vm.write(arguments[2], channel.payload + sizeof(wani_registry_result), transferred) < 0))
        return invalid_memory;
    return complete(status, response.status);
}

static std::uint64_t async_event;

const char* async_notify(GuestVm&, const std::uint64_t* args, std::uint32_t& status)
{
    return complete(status, wani::host::async_notify(async_event, static_cast<std::uint32_t>(args[0])));
}

const char* async_io(GuestVm& vm, const std::uint64_t* args, std::uint32_t& status)
{
    using wani::Operation;
    wani::Request request{};
    switch (args[0]) {
    case WANI_ASYNC_READ: request.operation = Operation::async_read; break;
    case WANI_ASYNC_APPEND: request.flags = 1; [[fallthrough]];
    case WANI_ASYNC_WRITE: request.operation = Operation::async_write; break;
    case WANI_ASYNC_COLLECT: request.operation = Operation::async_collect; break;
    case WANI_ASYNC_CANCEL: request.operation = Operation::async_cancel; break;
    default: return complete(status, WANI_STATUS_INVALID_PARAMETER);
    }
    request.handle = static_cast<std::uint32_t>(args[1]);
    request.offset = args[2];
    request.length = static_cast<std::uint32_t>(args[4]);
    if (request.length > WANI_MAX_TRANSFER_BYTES ||
        (args[0] <= WANI_ASYNC_APPEND ? (!request.length || request.offset > static_cast<std::uint64_t>(INT64_MAX) - request.length ||
            (request.flags && request.offset)) : request.offset != 0))
        return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(args[5], sizeof(std::uint32_t), true) ||
        (request.operation == Operation::async_write && vm.read(args[3], channel.payload, request.length) < 0) ||
        (args[0] >= WANI_ASYNC_COLLECT && request.length && !vm.can_access(args[3], request.length, true)))
        return invalid_memory;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if ((response.payload_bytes && vm.write(args[3], channel.payload, response.payload_bytes) < 0) ||
        vm.write(args[5], &response.value, sizeof(response.value)) < 0) return invalid_memory;
    return complete(status, response.status);
}

const char* pipe_service(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    const auto bytes = arguments[1], capacity = arguments[3];
    if (bytes < sizeof(wani_pipe_request) || bytes > WANI_MAX_TRANSFER_BYTES ||
        capacity > WANI_MAX_TRANSFER_BYTES - sizeof(wani_pipe_result)) return complete(status, WANI_STATUS_INVALID_PARAMETER);
    if (!vm.can_access(arguments[4], sizeof(wani_pipe_result), true) ||
        !vm.can_access(arguments[2], static_cast<std::size_t>(capacity), true) ||
        vm.read(arguments[0], channel.payload, static_cast<std::size_t>(bytes)) < 0) return invalid_memory;
    wani::Request request{};
    request.operation = wani::Operation::pipe_service;
    request.length = static_cast<std::uint32_t>(bytes);
    request.offset = capacity;
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    wani_pipe_result result;
    memcpy(&result, channel.payload, sizeof(result));
    const auto transferred = response.payload_bytes - sizeof(result);
    if (transferred > capacity || transferred > result.bytes ||
        vm.write(arguments[4], &result, sizeof(result)) < 0 ||
        (transferred && vm.write(arguments[2], channel.payload + sizeof(result), transferred) < 0)) return invalid_memory;
    return complete(status, response.status);
}

template<wani::Operation operation>
const char* process_control(GuestVm& vm, const std::uint64_t* arguments, std::uint32_t& status)
{
    constexpr std::size_t bytes = operation == wani::Operation::process_query ? sizeof(wani_process_state) :
        operation == wani::Operation::process_resume ? sizeof(std::uint32_t) : 0;
    if constexpr (bytes) if (!vm.can_access(arguments[1], bytes, true)) return invalid_memory;
    wani::Request request{};
    request.operation = operation;
    request.handle = static_cast<std::uint32_t>(arguments[0]);
    if constexpr (operation == wani::Operation::process_terminate) request.flags = static_cast<std::uint32_t>(arguments[1]);
    wani::Response response{};
    if (!exchange(request, response)) return failed_channel;
    if constexpr (bytes) {
        if (!response.status) {
            if (response.payload_bytes != bytes) return failed_channel;
            if (vm.write(arguments[1], channel.payload, bytes) < 0) return invalid_memory;
        }
    }
    return complete(status, response.status);
}

const WaniImport* find_import(const unsigned char* name, std::size_t bytes)
{
    struct Entry {
        std::string_view name;
        WaniImport import;
    };
    static constexpr Entry imports[]{
        {"open", {"iipipp", broker_import<open_file>}},
        {"async_io", {"iiiIpip", broker_import<async_io>}},
        {"async_notify", {"ii", async_notify}},
        {"io_read", {"iiiIpip", read_file}},
        {"io_write", {"iiiIpip", broker_import<write_file>}},
        {"file_copy_range", {"iiiIIip", broker_import<file_copy_range>}},
        {"close", {"ii", broker_import<close_file>}},
        {"io_duplicate", {"iip", broker_import<io_duplicate>}},
        {"file_reopen", {"iipp", broker_import<file_reopen>}},
        {"startup_read", {"iipip", startup_read}},
        {"process_id", {"ip", process_id}},
        {"process_exit", {"xi", process_exit}},
        {"process_times", {"ip", process_times}},
        {"process_cycles", {"ip", process_cycles}},
        {"thread_yield", {"i", thread_yield}},
        {"event_wait", {"ip", event_wait}},
        {"event_stop", {"i", event_stop}},
        {"process_spawn", {"ipip", broker_import<process_spawn>}},
        {"registry_service", {"ipipip", broker_import<registry_service>}},
        {"pipe_service", {"ipipip", broker_import<pipe_service>}},
        {"process_query", {"iip", broker_import<process_control<wani::Operation::process_query>>}},
        {"process_resume", {"iip", broker_import<process_control<wani::Operation::process_resume>>}},
        {"process_terminate", {"iii", broker_import<process_control<wani::Operation::process_terminate>>}},
        {"process_close", {"ii", broker_import<process_control<wani::Operation::process_close>>}},
        {"terminal_set_attributes", {"iii", broker_import<terminal_set_attributes>}},
        {"terminal_set_mode", {"iii", broker_import<terminal_set_mode>}},
        {"memory_usage", {"ip", memory_usage}},
        {"vm_allocate", {"ipii", vm_allocate}},
        {"vm_free", {"ipi", vm_free}},
        {"vm_offer", {"ipp", vm_offer}},
        {"vm_protect", {"ipip", vm_protect}},
        {"vm_pin", {"ipi", vm_pin}},
        {"vm_reset", {"ipi", vm_reset}},
        {"vm_query", {"ipp", vm_query}},
        {"sdk_abi", {"ip", sdk_abi}},
        {"vm_readable", {"ipp", vm_readable}},
        {"vm_transfer", {"ipppp", vm_transfer}},
        {"section_create", {"iIiiip", section_create}},
        {"section_map", {"iipIi", section_map}},
        {"section_unmap", {"ip", section_unmap}},
        {"section_close", {"ii", section_close}},
        {"section_query", {"iip", section_query}},
        {"view_flush", {"ipp", view_flush}},
        {"address_wait", {"ipIiIp", address_wait}},
        {"address_wake", {"ipip", address_wake}},
        {"random_bytes", {"ipi", broker_import<random_bytes>}},
        {"terminal_write", {"iiipip", broker_import<terminal_write>}},
        {"path_info", {"iiipip", broker_import<path_info>}},
        {"file_name", {"iipip", broker_import<file_name>}},
        {"resize", {"iiI", broker_import<resize_file>}},
        {"io_seek", {"iiI", broker_import<io_seek>}},
        {"object_service", {"ipip", broker_import<object_service>}},
        {"file_flush", {"iii", broker_import<file_flush>}},
        {"file_allocate", {"iiI", broker_import<file_allocate>}},
        {"file_set_sparse", {"iii", broker_import<file_set_sparse>}},
        {"file_zero_range", {"iiII", broker_import<file_zero_range>}},
        {"file_allocated_ranges", {"iiIIpip", broker_import<file_allocated_ranges>}},
        {"file_lock", {"iiIIi", broker_import<file_lock>}},
        {"directory_query", {"iiipipip", broker_import<directory_query>}},
        {"io_query", {"iiiip", broker_import<io_query>}},
        {"clock_read", {"iip", clock_read}},
        {"clock_wait", {"iiI", clock_wait}},
        {"clock_adjustment", {"iip", clock_adjustment}},
        {"clock_convert", {"iiIp", clock_convert}},
        {"clock_zone", {"iip", broker_import<clock_zone>}},
        {"clock_zone_lookup", {"iiipp", broker_import<clock_zone_lookup>}},
        {"clock_calendar", {"iippp", broker_import<clock_calendar>}},
        {"text_convert", {"iipipip", broker_import<text_convert>}},
        {"text_service", {"ipipip", broker_import<text_service>}},
        {"text_compare", {"iipipip", broker_import<text_compare>}},
        {"file_set_basic", {"iip", broker_import<file_set_basic>}},
        {"file_delete_pending", {"iii", broker_import<file_delete_pending>}},
        {"file_rename", {"iipi", broker_import<file_rename>}},
        {"terminal_read", {"iiipip", terminal_read}},
        {"terminal_query", {"iiip", broker_import<terminal_query>}},
    };
    const std::string_view requested(reinterpret_cast<const char*>(name), bytes);
    for (const auto& entry : imports)
        if (entry.name == requested) return &entry.import;
    return nullptr;
}

std::uint32_t execute()
{
    wani::Startup startup{};
    if (!channel.connection.receive(&startup, sizeof(startup)) || startup.magic != wani::protocol_magic ||
        startup.version != wani::transport_version || !startup.artifact_bytes || startup.artifact_bytes > wani::max_artifact_bytes ||
        startup.memory_bytes < WANI_PAGE_BYTES || startup.memory_bytes > WANI_MAX_MEMORY_BYTES ||
        !startup.gas || startup.gas > INT64_MAX || !startup.argument_count || startup.argument_count > WANI_MAX_ARGUMENTS ||
        !startup.argument_bytes || startup.argument_bytes > WANI_MAX_ARGUMENT_BYTES ||
        startup.environment_bytes == 1 || startup.environment_bytes > WANI_MAX_ENVIRONMENT_BYTES ||
        !startup.process_id || (startup.address_bits != 32 && startup.address_bits != 64)) return 10;
    auto bytes = static_cast<unsigned char*>(calloc(startup.artifact_bytes, 1));
    if (!bytes) return 11;
    if (!channel.connection.receive(bytes, startup.artifact_bytes) ||
        !channel.connection.receive(argument_data, startup.argument_bytes) ||
        !channel.connection.receive(environment_data, startup.environment_bytes) ||
        startup.namespace_bytes > sizeof(namespace_data) || startup.inherited_bytes > sizeof(inherited_data) ||
        !channel.connection.receive(namespace_data, startup.namespace_bytes) ||
        !channel.connection.receive(inherited_data, startup.inherited_bytes)) { free(bytes); return 10; }
    argument_count = 0;
    package_sdk_abi = startup.sdk_abi;
    guest_process_id = startup.process_id;
    namespace_bytes = startup.namespace_bytes;
    inherited_bytes = startup.inherited_bytes;
    standard_handles = startup.standard;
    async_event = startup.async_event;
    if (wani::host::initialize_console_events(startup.console_events)) { free(bytes); return 10; }
    argument_bytes = startup.argument_bytes;
    for (std::uint32_t index = 0; index < argument_bytes; ++index)
        if (!argument_data[index]) ++argument_count;
    if (argument_data[argument_bytes - 1] || argument_count != startup.argument_count) { free(bytes); return 10; }
    environment_bytes = startup.environment_bytes;
    if (environment_bytes && (environment_data[environment_bytes - 2] || environment_data[environment_bytes - 1])) {
        free(bytes);
        return 10;
    }
    const auto width = startup.address_bits == 32 ?
        wani::host::GuestAddressWidth::wasm32 : wani::host::GuestAddressWidth::wasm64;
    GuestVm vm(width, startup.memory_bytes);
    if (vm.initialize() < 0) {
        constexpr char message[] = "Cannot initialize the guest address space";
        memcpy(diagnostic, message, sizeof(message));
        free(bytes);
        return 11;
    }
    const auto status = wani_aot_run(bytes, startup.artifact_bytes, startup.gas, startup.memory_bytes,
        startup.address_bits, &vm, find_import, &application_exit, diagnostic, sizeof(diagnostic)) ? 0u : 12u;
    free(bytes);
    return status;
}
}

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
    if (wani::host::initialize_worker(channel.connection) && wani::host::initialize_aot_platform()) {
        status = execute();
        const BrokerCall locked;
        status = finish(status, application_exit);
        wani::host::destroy_worker();
    }
    wani::host::exit_worker(status);
}
