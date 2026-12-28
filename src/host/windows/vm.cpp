// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include "vm.hpp"
#include "memory_access.hpp"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <intrin.h>
#include <new>
#include <stdlib.h>
#include <string.h>
#include <algorithm>

extern "C" {
bool wani_standard_memory_grow(unsigned char*, std::size_t, std::size_t);
__declspec(dllimport) NTSTATUS NTAPI NtAllocateVirtualMemoryEx(HANDLE, PVOID*, PSIZE_T,
    ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    PLARGE_INTEGER, ULONG, ULONG, HANDLE);
__declspec(dllimport) NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtLockVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtUnlockVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtMapViewOfSectionEx(HANDLE, HANDLE, PVOID*, PLARGE_INTEGER, PSIZE_T,
    ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtUnmapViewOfSectionEx(HANDLE, PVOID, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtFlushVirtualMemory(HANDLE, PVOID*, PSIZE_T, PIO_STATUS_BLOCK);
__declspec(dllimport) NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, LPCVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
__declspec(dllimport) NTSTATUS NTAPI NtReadVirtualMemory(HANDLE, LPCVOID, PVOID, SIZE_T, PSIZE_T);
__declspec(dllimport) void NTAPI RtlAcquireSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) void NTAPI RtlReleaseSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) NTSTATUS NTAPI RtlSleepConditionVariableSRW(PCONDITION_VARIABLE, PSRWLOCK, const LARGE_INTEGER*, ULONG);
__declspec(dllimport) void NTAPI RtlWakeConditionVariable(PCONDITION_VARIABLE);
__declspec(dllimport) BOOLEAN NTAPI RtlQueryUnbiasedInterruptTime(PULONGLONG);
}

namespace wani::host {
namespace {
HANDLE current_process() { return reinterpret_cast<HANDLE>(-1); }

class VmLock {
public:
    explicit VmLock(SRWLOCK& lock) : lock_(lock) { RtlAcquireSRWLockExclusive(&lock_); }
    ~VmLock() { RtlReleaseSRWLockExclusive(&lock_); }
    VmLock(const VmLock&) = delete;
    VmLock& operator=(const VmLock&) = delete;

private:
    SRWLOCK& lock_;
};

ULONG physical_protection(ULONG protection)
{
    switch (protection & 0xff) {
    case PAGE_EXECUTE: case PAGE_EXECUTE_READ: return (protection & ~0xffu) | PAGE_READONLY;
    case PAGE_EXECUTE_READWRITE: return (protection & ~0xffu) | PAGE_READWRITE;
    default: return protection;
    }
}

ULONG logical_protection(ULONG protection, ULONG physical)
{
    // Windows clears PAGE_GUARD when an access consumes its one-shot fault.
    return (protection & ~PAGE_GUARD) | (physical & PAGE_GUARD);
}

bool page_range(std::uintptr_t address, std::size_t bytes)
{
    return bytes && !(address % host_page_bytes) && !(bytes % host_page_bytes) && bytes <= UINTPTR_MAX - address;
}

void set_page_bits(unsigned char* bitmap, std::size_t first, std::size_t count, bool value)
{
    const auto end = first + count;
    const auto set_one = [&](std::size_t page) {
        const auto mask = static_cast<unsigned char>(1u << (page % 8));
        if (value) bitmap[page / 8] |= mask;
        else bitmap[page / 8] &= static_cast<unsigned char>(~mask);
    };
    while (first < end && first % 8) set_one(first++);
    const auto whole_bytes = (end - first) / 8;
    memset(bitmap + first / 8, value ? 0xff : 0, whole_bytes);
    first += whole_bytes * 8;
    while (first < end) set_one(first++);
}

NTSTATUS free_range(std::uintptr_t base, std::size_t bytes, ULONG type)
{
    auto* pointer = reinterpret_cast<void*>(base);
    return NtFreeVirtualMemory(current_process(), &pointer, &bytes, type);
}

NTSTATUS read_pages(std::uintptr_t address, MEMORY_BASIC_INFORMATION& pages)
{
    return NtQueryVirtualMemory(current_process(), reinterpret_cast<const void*>(address),
        0 /* MemoryBasicInformation */, &pages, sizeof(pages), nullptr);
}

std::size_t committed_bytes(std::uintptr_t address, std::size_t bytes)
{
    // The caller holds the VM lock and has checked that the range is private.
    const auto end = address + bytes;
    std::size_t committed = 0;
    while (address < end) {
        MEMORY_BASIC_INFORMATION pages{};
        if (read_pages(address, pages) < 0 || (pages.State != MEM_COMMIT && pages.State != MEM_RESERVE))
            __fastfail(7);
        const auto page_end = reinterpret_cast<std::uintptr_t>(pages.BaseAddress) + pages.RegionSize;
        const auto next = page_end < end ? page_end : end;
        if (pages.State == MEM_COMMIT) committed += next - address;
        address = next;
    }
    return committed;
}
}

struct GuestVm::Region {
    enum Kind { placeholder, private_memory, linear_memory, section_view };
    Region* next;
    std::uintptr_t base;
    std::size_t bytes;
    std::size_t charge;
    Kind kind;
    Section* section = nullptr;
    unsigned char* offered = nullptr;
    ULONG* guest_protection = nullptr;
    ULONG allocation_protection = 0;

    void record_protection(std::uintptr_t address, std::size_t size, ULONG protection)
    {
        if (!guest_protection) return;
        const auto first = (address - base) / host_page_bytes;
        for (std::size_t page = 0; page < size / host_page_bytes; ++page)
            guest_protection[first + page] = protection;
    }
    std::size_t linear_read_write_prefix = 0;
    bool linear_protection_changed = false;

    bool contains(std::uintptr_t address) const { return address >= base && address - base < bytes; }
    bool covers(std::uintptr_t address, std::size_t size) const
    {
        return contains(address) && size <= bytes - (address - base);
    }

    void record_linear_commit(std::uintptr_t address, std::size_t size, ULONG protection)
    {
        if (kind != linear_memory || linear_protection_changed) return;
        if (protection != PAGE_READWRITE) {
            linear_protection_changed = true;
            linear_read_write_prefix = 0;
            return;
        }
        const auto offset = address - base;
        if (offset <= linear_read_write_prefix && offset + size > linear_read_write_prefix)
            linear_read_write_prefix = offset + size;
    }
};

struct GuestVm::Section {
    Section* next;
    HANDLE handle;
    std::size_t bytes;
    std::size_t charge;
    std::uint32_t id;
    std::uint32_t views;
    ACCESS_MASK access;
    bool file_backed;
};

struct GuestVm::Waiter {
    const std::uintptr_t address;
    CONDITION_VARIABLE ready = CONDITION_VARIABLE_INIT;
    Waiter* previous = nullptr;
    Waiter* next = nullptr;
    bool woken = false;
};

void GuestVm::WaitQueue::push(Waiter& waiter)
{
    waiter.previous = last;
    if (last) last->next = &waiter;
    else first = &waiter;
    last = &waiter;
}

void GuestVm::WaitQueue::remove(Waiter& waiter)
{
    if (waiter.previous) waiter.previous->next = waiter.next;
    else first = waiter.next;
    if (waiter.next) waiter.next->previous = waiter.previous;
    else last = waiter.previous;
}

GuestVm::WaitQueue& GuestVm::wait_queue(std::uintptr_t address)
{
    constexpr auto buckets = sizeof(wait_queues_) / sizeof(wait_queues_[0]);
    return wait_queues_[(address ^ (address >> 6) ^ (address >> 12)) % buckets];
}

GuestVm::GuestVm(GuestAddressWidth width, std::size_t budget) noexcept : width_(width), budget_(budget) {}

GuestVm::~GuestVm()
{
    while (regions_) {
        auto* region = regions_;
        regions_ = region->next;
        const auto status = standard() ? STATUS_SUCCESS : region->kind == Region::section_view
            ? NtUnmapViewOfSectionEx(current_process(), reinterpret_cast<void*>(region->base), 0)
            : free_range(region->base, 0, MEM_RELEASE);
        if (status < 0) __fastfail(7);
        free(region->offered);
        free(region->guest_protection);
        free(region);
    }
    while (sections_) {
        auto* section = sections_;
        sections_ = section->next;
        if (section->handle && NtClose(section->handle) < 0) __fastfail(7);
        free(section);
    }
    if (linear_release_) linear_release_(linear_context_);
}

NTSTATUS GuestVm::initialize()
{
    VmLock locked(lock_);
    if (initialized_) return STATUS_INVALID_PARAMETER;
    initialized_ = true;
    return STATUS_SUCCESS;
}

void GuestVm::attach_linear(void* context, LinearAccess access, LinearRelease release)
{
    VmLock locked(lock_);
    if (!standard() || linear_release_) __fastfail(7);
    linear_context_ = context;
    linear_access_ = access;
    linear_release_ = release;
    if (access && !refresh_linear()) __fastfail(7);
}

bool GuestVm::refresh_linear(std::size_t additional, std::size_t* previous)
{
    if (!linear_access_ || additional > budget_) return false;
    std::size_t ignored = 0;
    const auto success = linear_access_(linear_context_, additional, &linear_data_, &linear_size_, previous ? previous : &ignored);
    if (linear_size_ > budget_) __fastfail(7);
    charge_ = linear_size_;
    if (charge_ > peak_charge_) peak_charge_ = charge_;
    return success;
}

std::uintptr_t GuestVm::host_address(std::uintptr_t address) const
{
    return standard() ? reinterpret_cast<std::uintptr_t>(linear_data_) + address : address;
}

bool GuestVm::readonly_section_fault(std::uintptr_t address)
{
    VmLock locked(lock_);
    const auto base = reinterpret_cast<std::uintptr_t>(linear_data_);
    if (!standard() || address < base || address - base >= linear_size_) return false;
    const auto offset = address - base;
    const auto* region = containing(offset);
    return region && region->kind == Region::section_view && offset - region->base < region->charge &&
        region->allocation_protection == PAGE_READONLY;
}

NTSTATUS GuestVm::reserve_standard(std::uintptr_t& address, std::size_t bytes, ULONG protection)
{
    if (protection != PAGE_READWRITE) return STATUS_NOT_SUPPORTED;
    if (!page_range(0, bytes) || !refresh_linear()) return STATUS_INVALID_PARAMETER;
    if (address % host_allocation_granularity) return STATUS_INVALID_PARAMETER;
    bytes = (bytes + host_allocation_granularity - 1) & ~(host_allocation_granularity - 1);
    for (auto* region = regions_; region; region = region->next) {
        const auto start = address ? address : region->base;
        if (region->kind == Region::placeholder && start >= region->base &&
            start <= region->base + region->bytes && bytes <= region->base + region->bytes - start) {
            if (start != region->base || bytes != region->bytes) {
                // Standard backing is already split into allocation-granularity pages.
                auto* left = start != region->base ? static_cast<Region*>(calloc(1, sizeof(Region))) : nullptr;
                auto* right = start + bytes != region->base + region->bytes ?
                    static_cast<Region*>(calloc(1, sizeof(Region))) : nullptr;
                if ((start != region->base && !left) ||
                    (start + bytes != region->base + region->bytes && !right)) {
                    free(left); free(right); return STATUS_NO_MEMORY;
                }
                const auto old_base = region->base, old_bytes = region->bytes;
                if (left) {
                    *left = *region;
                    left->bytes = start - old_base;
                    auto** link = &regions_;
                    while (*link != region) link = &(*link)->next;
                    *link = left;
                    left->next = region;
                }
                if (right) {
                    *right = *region;
                    right->base = start + bytes;
                    right->bytes = old_base + old_bytes - right->base;
                    region->next = right;
                }
                region->base = start;
                region->bytes = bytes;
            }
            region->kind = Region::private_memory;
            memset(reinterpret_cast<void*>(host_address(region->base)), 0, region->bytes);
            address = region->base;
            return STATUS_SUCCESS;
        }
    }
    if (address) return STATUS_CONFLICTING_ADDRESSES;
    if (bytes > budget_ - linear_size_) return STATUS_QUOTA_EXCEEDED;
    auto* storage = calloc(1, sizeof(Region));
    if (!storage) return STATUS_NO_MEMORY;
    // memory.grow returns the previous length atomically. Use that return
    // value so a concurrent guest growth cannot claim the same range.
    std::size_t start = 0;
    if (!refresh_linear(bytes, &start)) {
        free(storage);
        return STATUS_QUOTA_EXCEEDED;
    }
    auto** link = &regions_;
    while (*link) link = &(*link)->next;
    *link = ::new (storage) Region{nullptr, start, bytes, bytes, Region::private_memory};
    address = start;
    return STATUS_SUCCESS;
}

GuestVm::Region* GuestVm::containing(std::uintptr_t address) const
{
    for (auto* region = regions_; region && region->base <= address; region = region->next) {
        if (region->contains(address)) return region;
    }
    return nullptr;
}

NTSTATUS GuestVm::split(Region* region, std::uintptr_t boundary)
{
    const auto left_bytes = boundary - region->base;
    auto* storage = calloc(1, sizeof(Region));
    if (!storage) return STATUS_NO_MEMORY;
    const auto status = free_range(region->base, left_bytes, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    if (status < 0) {
        free(storage);
        return status;
    }
    auto* right = ::new (storage) Region{region->next, boundary, region->bytes - left_bytes, 0, Region::placeholder};
    region->next = right;
    region->bytes = left_bytes;
    return STATUS_SUCCESS;
}

void GuestVm::coalesce()
{
    for (auto* left = regions_; left && left->next;) {
        auto* right = left->next;
        if (left->kind != Region::placeholder || right->kind != Region::placeholder ||
            left->base + left->bytes != right->base) {
            left = right;
            continue;
        }
        const auto size = left->bytes + right->bytes;
        if (free_range(left->base, size, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) < 0) {
            left = right;
            continue;
        }
        left->bytes = size;
        left->next = right->next;
        free(right);
    }
}

NTSTATUS GuestVm::place(std::uintptr_t address, std::size_t bytes, Region*& region, std::uintptr_t highest_address)
{
    if (!initialized_ || !page_range(address, bytes) || address % host_allocation_granularity)
        return STATUS_INVALID_PARAMETER;
    if (address && address < host_allocation_granularity) return STATUS_CONFLICTING_ADDRESSES;
    if (highest_address != UINTPTR_MAX && (address > highest_address || bytes - 1 > highest_address - address))
        return STATUS_INVALID_PARAMETER;

    for (auto* candidate = regions_; candidate; candidate = candidate->next) {
        const auto start = address ? address : (candidate->base + host_allocation_granularity - 1) &
            ~(host_allocation_granularity - 1);
        if (!candidate->contains(start)) continue;
        if (highest_address != UINTPTR_MAX && (start > highest_address || bytes - 1 > highest_address - start)) continue;
        if (candidate->kind != Region::placeholder || !candidate->covers(start, bytes)) {
            if (address) return STATUS_CONFLICTING_ADDRESSES;
            continue;
        }
        if (start != candidate->base) {
            const auto status = split(candidate, start);
            if (status < 0) return status;
            candidate = candidate->next;
        }
        if (bytes != candidate->bytes) {
            const auto status = split(candidate, start + bytes);
            if (status < 0) {
                coalesce();
                return status;
            }
        }
        region = candidate;
        ++pool_reuses_;
        return STATUS_SUCCESS;
    }

    auto* storage = calloc(1, sizeof(Region));
    if (!storage) return STATUS_NO_MEMORY;
    auto* base = reinterpret_cast<void*>(address);
    constexpr std::size_t batch_bytes = 2 * 1024 * 1024;
    const auto requested = bytes;
    if (!address && bytes < batch_bytes) bytes = batch_bytes;
    MEM_ADDRESS_REQUIREMENTS requirement{};
    requirement.LowestStartingAddress = reinterpret_cast<void*>(host_allocation_granularity);
    requirement.HighestEndingAddress = reinterpret_cast<void*>(highest_address);
    requirement.Alignment = host_allocation_granularity;
    MEM_EXTENDED_PARAMETER parameter{};
    parameter.Type = MemExtendedParameterAddressRequirements;
    parameter.Pointer = &requirement;
    const auto constrained = !address && highest_address != UINTPTR_MAX;
    const auto status = NtAllocateVirtualMemoryEx(current_process(), &base, &bytes,
        MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, constrained ? &parameter : nullptr, constrained ? 1 : 0);
    if (status < 0) {
        free(storage);
        return status;
    }
    address = reinterpret_cast<std::uintptr_t>(base);
    ++system_reservations_;
    auto** link = &regions_;
    while (*link && (*link)->base < address) link = &(*link)->next;
    auto* created = ::new (storage) Region{*link, address, bytes, 0, Region::placeholder};
    *link = created;
    if (bytes != requested) {
        const auto split_status = split(created, address + requested);
        if (split_status < 0) {
            trim_placeholders();
            return split_status;
        }
    }
    region = created;
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::reserve(std::uintptr_t& address, std::size_t bytes, ULONG protection, bool committed, bool linear, std::uintptr_t highest_address)
{
    VmLock locked(lock_);
    if (standard()) return committed && !linear ? reserve_standard(address, bytes, protection) : STATUS_NOT_SUPPORTED;
    const auto cost = committed ? bytes : 0;
    reclaim_offers(cost);
    if (cost > budget_ - charge_) return STATUS_QUOTA_EXCEEDED;
    Region* region = nullptr;
    auto status = place(address, bytes, region, highest_address);
    if (status < 0) return status;
    if (!linear) {
        region->guest_protection = static_cast<ULONG*>(calloc(region->bytes / host_page_bytes, sizeof(ULONG)));
        if (!region->guest_protection) { coalesce(); trim_placeholders(); return STATUS_NO_MEMORY; }
    }
    auto* base = reinterpret_cast<void*>(region->base);
    status = NtAllocateVirtualMemoryEx(current_process(), &base, &bytes,
        MEM_RESERVE | MEM_REPLACE_PLACEHOLDER | (committed ? MEM_COMMIT : 0),
        width_ == GuestAddressWidth::native64 ? protection : physical_protection(protection), nullptr, 0);
    if (status < 0) {
        free(region->guest_protection);
        region->guest_protection = nullptr;
        coalesce();
        trim_placeholders();
        return status;
    }
    region->allocation_protection = protection;
    region->record_protection(region->base, region->bytes, protection);
    region->kind = linear ? Region::linear_memory : Region::private_memory;
    region->linear_protection_changed = protection != PAGE_READWRITE;
    region->linear_read_write_prefix = linear && committed && !region->linear_protection_changed ? bytes : 0;
    region->charge = cost;
    charge(cost);
    address = region->base;
    trim_placeholders();
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::map(std::uintptr_t& address, std::size_t bytes, HANDLE section, std::uint64_t offset, ULONG protection)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    return map_locked(address, bytes, section, offset, protection, nullptr);
}

NTSTATUS GuestVm::map_locked(std::uintptr_t& address, std::size_t bytes, HANDLE section, std::uint64_t offset,
    ULONG protection, Section* owner, std::uintptr_t highest_address)
{
    if (offset % host_allocation_granularity || offset > INT64_MAX) return STATUS_INVALID_PARAMETER;
    constexpr auto mask = host_page_bytes - 1;
    if (bytes > SIZE_MAX - mask) return STATUS_INVALID_PARAMETER;
    if (standard()) return map_standard(address, bytes, section, offset, protection, owner);
    const auto view_bytes = (bytes + mask) & ~mask;
    reclaim_offers(view_bytes);
    if (view_bytes > budget_ - charge_) return STATUS_QUOTA_EXCEEDED;
    Region* region = nullptr;
    auto status = place(address, view_bytes, region, highest_address);
    if (status < 0) return status;
    auto* base = reinterpret_cast<void*>(region->base);
    LARGE_INTEGER section_offset{};
    section_offset.QuadPart = static_cast<LONGLONG>(offset);
    status = NtMapViewOfSectionEx(section, current_process(), &base, &section_offset, &bytes,
        MEM_REPLACE_PLACEHOLDER, protection, nullptr, 0);
    if (status < 0) {
        coalesce();
        trim_placeholders();
        return status;
    }
    if (bytes != view_bytes) __fastfail(7);
    region->kind = Region::section_view;
    region->section = owner;
    region->charge = bytes;
    charge(bytes);
    address = region->base;
    trim_placeholders();
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::map_standard(std::uintptr_t& address, std::size_t bytes, HANDLE section,
    std::uint64_t offset, ULONG protection, Section* owner)
{
    if (protection != PAGE_READWRITE && protection != PAGE_READONLY && protection != PAGE_WRITECOPY)
        return STATUS_INVALID_PAGE_PROTECTION;
    constexpr auto mask = host_page_bytes - 1;
    const auto view_bytes = (bytes + mask) & ~mask;
    auto status = reserve_standard(address, view_bytes, PAGE_READWRITE);
    if (status < 0) return status;
    auto* region = containing(address);
    const auto base_address = host_address(address);
    for (std::size_t cursor = 0; cursor < region->bytes; cursor += host_allocation_granularity) {
        status = free_range(base_address + cursor, host_allocation_granularity,
            MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
        if (status < 0) __fastfail(7);
    }
    if (region->bytes > host_allocation_granularity &&
        free_range(base_address, region->bytes, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) < 0) __fastfail(7);
    if (view_bytes < region->bytes &&
        free_range(base_address, view_bytes, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) __fastfail(7);
    auto* base = reinterpret_cast<void*>(base_address);
    LARGE_INTEGER position{};
    position.QuadPart = offset;
    auto mapped_bytes = bytes;
    status = NtMapViewOfSectionEx(section, current_process(), &base, &position, &mapped_bytes,
        MEM_REPLACE_PLACEHOLDER, protection, nullptr, 0);
    if (status < 0) {
        auto restore_bytes = view_bytes;
        if (NtAllocateVirtualMemoryEx(current_process(), &base, &restore_bytes,
            MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0) < 0) __fastfail(7);
    }
    if (view_bytes < region->bytes) {
        auto* tail = reinterpret_cast<void*>(base_address + view_bytes);
        auto tail_bytes = region->bytes - view_bytes;
        if (NtAllocateVirtualMemoryEx(current_process(), &tail, &tail_bytes,
            MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0) < 0) __fastfail(7);
    }
    if (status < 0) {
        region->kind = Region::placeholder;
        return status;
    }
    region->kind = Region::section_view;
    region->section = owner;
    region->charge = view_bytes;
    region->allocation_protection = protection;
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::create_section(std::uint64_t bytes, ULONG protect, ACCESS_MASK access, std::uint32_t& id)
{
    constexpr auto mask = host_page_bytes - 1;
    constexpr auto allowed_access = STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE;
    if (!bytes || bytes > INT64_MAX - mask) return STATUS_INVALID_PARAMETER;
    if (protect != PAGE_READONLY && protect != PAGE_READWRITE) return STATUS_INVALID_PAGE_PROTECTION;
    if (access & ~allowed_access) return STATUS_NOT_SUPPORTED;
    bytes = (bytes + mask) & ~mask;
    VmLock locked(lock_);
    if (!can_add_section(bytes)) return STATUS_QUOTA_EXCEEDED;
    auto* storage = static_cast<Section*>(calloc(1, sizeof(Section)));
    if (!storage) return STATUS_NO_MEMORY;
    LARGE_INTEGER size{};
    size.QuadPart = bytes;
    HANDLE handle = nullptr;
    const auto status = NtCreateSection(&handle, access, nullptr, &size, protect, SEC_COMMIT, nullptr);
    if (status < 0) {
        free(storage);
        return status;
    }
    add_section(storage, handle, bytes, access, false, id);
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::adopt_section(HANDLE handle, std::uint64_t bytes, ACCESS_MASK access, std::uint32_t& id, bool file_backed)
{
    if (!bytes || bytes > WANI_MAX_MEMORY_BYTES) return STATUS_INVALID_PARAMETER;
    constexpr auto mask = host_page_bytes - 1;
    const auto charge = (bytes + mask) & ~mask;
    VmLock locked(lock_);
    if (!can_add_section(charge)) return STATUS_QUOTA_EXCEEDED;
    auto* storage = static_cast<Section*>(calloc(1, sizeof(Section)));
    if (!storage) return STATUS_NO_MEMORY;
    add_section(storage, handle, bytes, access, file_backed, id);
    return STATUS_SUCCESS;
}

bool GuestVm::can_add_section(std::uint64_t bytes) const
{
    return bytes <= budget_ - section_bytes_ && next_section_id_ < WANI_THREAD_HANDLE_BASE - WANI_SECTION_HANDLE_BASE;
}

void GuestVm::add_section(Section* storage, HANDLE handle, std::uint64_t bytes, ACCESS_MASK access,
    bool file_backed, std::uint32_t& id)
{
    constexpr auto mask = host_page_bytes - 1;
    const auto charge = (bytes + mask) & ~mask;
    id = WANI_SECTION_HANDLE_BASE + next_section_id_++;
    sections_ = ::new (storage) Section{sections_, handle, static_cast<std::size_t>(bytes),
        static_cast<std::size_t>(charge), id, 0, access, file_backed};
    section_bytes_ += charge;
}

GuestVm::Section* GuestVm::find_section(std::uint32_t id) const
{
    for (auto* section = sections_; section; section = section->next)
        if (section->id == id && section->handle) return section;
    return nullptr;
}

void GuestVm::release_section(Section* section)
{
    if (!section || section->handle || section->views) return;
    auto** link = &sections_;
    while (*link != section) link = &(*link)->next;
    *link = section->next;
    section_bytes_ -= section->charge;
    free(section);
}

NTSTATUS GuestVm::map_section(std::uint32_t id, std::uintptr_t& address, std::size_t& bytes,
    std::uint64_t offset, ULONG protect, std::uintptr_t highest_address)
{
    VmLock locked(lock_);
    auto* section = find_section(id);
    if (!section) return STATUS_INVALID_HANDLE;
    if (protect != PAGE_READONLY && protect != PAGE_READWRITE && !(section->file_backed && protect == PAGE_WRITECOPY))
        return STATUS_INVALID_PAGE_PROTECTION;
    const auto access = protect == PAGE_READWRITE ? SECTION_MAP_WRITE : SECTION_MAP_READ;
    if (!(section->access & access)) return STATUS_ACCESS_DENIED;
    if (offset % host_allocation_granularity || address % host_allocation_granularity) return STATUS_MAPPED_ALIGNMENT;
    if (offset >= section->bytes || bytes > section->bytes - offset) return STATUS_INVALID_VIEW_SIZE;
    const auto view_bytes = bytes ? bytes : section->bytes - offset;
    const auto status = map_locked(address, view_bytes, section->handle, offset, protect, section, highest_address);
    if (status >= 0) {
        constexpr auto mask = host_page_bytes - 1;
        bytes = (view_bytes + mask) & ~mask;
        ++section->views;
    }
    return status;
}

NTSTATUS GuestVm::close_section(std::uint32_t id)
{
    VmLock locked(lock_);
    auto* section = find_section(id);
    if (!section) return STATUS_INVALID_HANDLE;
    const auto status = NtClose(section->handle);
    if (status < 0) return status;
    section->handle = nullptr;
    release_section(section);
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::query_section(std::uint32_t id, wani_section_info& info)
{
    VmLock locked(lock_);
    const auto* section = find_section(id);
    if (!section) return STATUS_INVALID_HANDLE;
    if (!(section->access & SECTION_QUERY)) return STATUS_ACCESS_DENIED;
    info = {section->bytes, section->file_backed, 0};
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::flush_view(std::uintptr_t address, std::size_t bytes)
{
    if (bytes > UINTPTR_MAX - address) return STATUS_INVALID_PARAMETER;
    VmLock locked(lock_);
    const auto* region = containing(address);
    if (!region || region->kind != Region::section_view || !region->section || !region->covers(address, bytes))
        return STATUS_NOT_MAPPED_VIEW;
    if (!region->section->file_backed) return STATUS_NOT_MAPPED_DATA;
    auto* base = reinterpret_cast<void*>(host_address(address));
    IO_STATUS_BLOCK io{};
    return NtFlushVirtualMemory(current_process(), &base, &bytes, &io);
}

NTSTATUS GuestVm::commit(std::uintptr_t address, std::size_t bytes, ULONG protection, bool linear)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    if (!region || region->kind != (linear ? Region::linear_memory : Region::private_memory) ||
        !region->covers(address, bytes))
        return STATUS_CONFLICTING_ADDRESSES;
    const auto cost = region->charge == region->bytes ? 0 : bytes - committed_bytes(address, bytes);
    // Keep the target intact during recovery. Cancel its offer only after a
    // successful claim, so failed optional growth leaves it reclaimable.
    reclaim_offers(cost, address, bytes);
    if (cost > budget_ - charge_) return STATUS_QUOTA_EXCEEDED;
    if (!cost && protection == PAGE_READWRITE && !region->guest_protection) {
        region->record_linear_commit(address, bytes, protection);
        cancel_offers(region, address, bytes);
        return STATUS_SUCCESS;
    }
    auto* base = reinterpret_cast<void*>(address);
    const auto status = NtAllocateVirtualMemoryEx(current_process(), &base, &bytes, MEM_COMMIT,
        width_ == GuestAddressWidth::native64 ? protection : physical_protection(protection), nullptr, 0);
    if (status < 0) return status;
    region->record_protection(address, bytes, protection);
    region->record_linear_commit(address, bytes, protection);
    cancel_offers(region, address, bytes);
    region->charge += cost;
    charge(cost);
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::decommit(std::uintptr_t address, std::size_t bytes)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    if (!region || region->kind != Region::private_memory || !region->covers(address, bytes))
        return STATUS_CONFLICTING_ADDRESSES;
    const auto cost = committed_bytes(address, bytes);
    const auto status = free_range(address, bytes, MEM_DECOMMIT);
    if (status < 0) return status;
    cancel_offers(region, address, bytes);
    region->charge -= cost;
    charge_ -= cost;
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::protect(std::uintptr_t address, std::size_t bytes, ULONG protection, ULONG& previous)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    if (!region || region->kind == Region::placeholder || !region->covers(address, bytes))
        return STATUS_CONFLICTING_ADDRESSES;
    auto* base = reinterpret_cast<void*>(address);
    const auto logical_previous = region->guest_protection ? region->guest_protection[(address - region->base) / host_page_bytes] : 0;
    const auto status = NtProtectVirtualMemory(current_process(), &base, &bytes,
        width_ == GuestAddressWidth::native64 ? protection : physical_protection(protection), &previous);
    if (status >= 0) {
        if (region->guest_protection) previous = logical_protection(logical_previous, previous);
        region->record_protection(address, bytes, protection);
    }
    if (status >= 0 && region->kind == Region::linear_memory) {
        region->linear_protection_changed = true;
        region->linear_read_write_prefix = 0;
    }
    return status;
}

NTSTATUS GuestVm::pin(std::uintptr_t address, std::size_t bytes, bool lock)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    VmLock locked(lock_);
    bool section = false;
    if (!accessible(address, bytes, false, section)) return STATUS_ACCESS_VIOLATION;
    auto* base = reinterpret_cast<void*>(address);
    constexpr ULONG process_working_set = 1;
    return lock ? NtLockVirtualMemory(current_process(), &base, &bytes, process_working_set)
                : NtUnlockVirtualMemory(current_process(), &base, &bytes, process_working_set);
}

NTSTATUS GuestVm::release(std::uintptr_t address, bool linear)
{
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!region || region->kind != (linear ? Region::linear_memory : Region::private_memory))
        return STATUS_MEMORY_NOT_ALLOCATED;
    if (region->base != address) return STATUS_FREE_VM_NOT_AT_BASE;
    if (standard()) {
        region->kind = Region::placeholder;
        return STATUS_SUCCESS;
    }
    return restore(region);
}

NTSTATUS GuestVm::reset(std::uintptr_t address, std::size_t bytes, bool discard)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    const auto* region = containing(address);
    if (!region || region->kind != Region::private_memory || !region->covers(address, bytes))
        return STATUS_CONFLICTING_ADDRESSES;
    if (discard) {
        auto next = address;
        while (next < address + bytes) {
            MEMORY_BASIC_INFORMATION pages{};
            if (read_pages(next, pages) < 0 || pages.State != MEM_COMMIT || pages.Protect != PAGE_READWRITE)
                return STATUS_INVALID_PARAMETER;
            next = reinterpret_cast<std::uintptr_t>(pages.BaseAddress) + pages.RegionSize;
        }
    }
    auto* base = reinterpret_cast<void*>(address);
    return NtAllocateVirtualMemoryEx(current_process(), &base, &bytes, MEM_RESET, PAGE_READWRITE, nullptr, 0);
}

NTSTATUS GuestVm::unmap(std::uintptr_t address)
{
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!region || region->kind != Region::section_view) return STATUS_NOT_MAPPED_VIEW;
    return restore(region);
}

NTSTATUS GuestVm::restore(Region* region)
{
    if (standard()) {
        if (region->kind != Region::section_view) return STATUS_NOT_MAPPED_VIEW;
        const auto base = host_address(region->base);
        const auto status = NtUnmapViewOfSectionEx(current_process(), reinterpret_cast<void*>(base), MEM_PRESERVE_PLACEHOLDER);
        if (status < 0) return status;
        if (region->charge < region->bytes) {
            auto cursor = base + region->charge;
            const auto end = base + region->bytes;
            while (cursor < end) {
                MEMORY_BASIC_INFORMATION info{};
                if (read_pages(cursor, info) < 0) __fastfail(7);
                const auto size = info.RegionSize;
                if (free_range(cursor, size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) __fastfail(7);
                cursor += size;
            }
            if (free_range(base, region->bytes, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) < 0) __fastfail(7);
        }
        if (!wani_standard_memory_grow(reinterpret_cast<unsigned char*>(base), 0, region->bytes)) __fastfail(7);
        --region->section->views;
        release_section(region->section);
        region->section = nullptr;
        region->kind = Region::placeholder;
        return STATUS_SUCCESS;
    }
    const auto status = region->kind == Region::section_view
        ? NtUnmapViewOfSectionEx(current_process(), reinterpret_cast<void*>(region->base), MEM_PRESERVE_PLACEHOLDER)
        : free_range(region->base, region->bytes, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    if (status < 0) return status;
    if (auto* section = region->section) {
        --section->views;
        release_section(section);
        region->section = nullptr;
    }
    charge_ -= region->charge;
    region->charge = 0;
    region->kind = Region::placeholder;
    free(region->offered);
    region->offered = nullptr;
    free(region->guest_protection);
    region->guest_protection = nullptr;
    coalesce();
    trim_placeholders();
    return STATUS_SUCCESS;
}

NTSTATUS GuestVm::query(std::uintptr_t address, VmRegion& result)
{
    VmLock locked(lock_);
    if (standard()) {
        if (!refresh_linear() || address >= linear_size_) return STATUS_MEMORY_NOT_ALLOCATED;
        const auto* region = containing(address);
        VmRegion info{};
        std::uintptr_t base = region ? region->base : 0;
        auto end = region ? region->base + region->bytes : linear_size_;
        if (!region) {
            for (const auto* allocation = regions_; allocation; allocation = allocation->next) {
                if (allocation->base > address) { end = allocation->base; break; }
                base = allocation->base + allocation->bytes;
            }
        }
        const bool mapped = region && region->kind == Region::section_view &&
            address < region->base + region->charge;
        if (region && region->kind == Region::section_view) {
            if (mapped) end = region->base + region->charge;
            else base = region->base + region->charge;
        }
        info.pages.BaseAddress = info.pages.AllocationBase = reinterpret_cast<void*>(base);
        info.pages.RegionSize = end - base;
        info.pages.State = MEM_COMMIT;
        info.pages.Protect = info.pages.AllocationProtect = mapped ? region->allocation_protection : PAGE_READWRITE;
        info.pages.Type = mapped ? MEM_MAPPED : MEM_PRIVATE;
        info.allocation_bytes = info.charged_bytes = info.pages.RegionSize;
        result = info;
        return STATUS_SUCCESS;
    }
    const auto* region = containing(address);
    if (!region) {
        VmRegion info{};
        if (read_pages(address, info.pages) < 0) return STATUS_MEMORY_NOT_ALLOCATED;
        if (info.pages.State != MEM_FREE) {
            if (width_ != GuestAddressWidth::native64) return STATUS_MEMORY_NOT_ALLOCATED;
            // Stack and image pages belong to the loader. They have no PAL reservation.
            auto cursor = reinterpret_cast<std::uintptr_t>(info.pages.AllocationBase);
            MEMORY_BASIC_INFORMATION span{};
            while (read_pages(cursor, span) >= 0 && span.AllocationBase == info.pages.AllocationBase) {
                info.allocation_bytes += span.RegionSize;
                if (span.State == MEM_COMMIT) info.charged_bytes += span.RegionSize;
                cursor += span.RegionSize;
            }
        }
        result = info;
        return STATUS_SUCCESS;
    }
    VmRegion info{};
    if (region->kind == Region::placeholder) {
        info.pages.BaseAddress = reinterpret_cast<void*>(region->base);
        info.pages.RegionSize = region->bytes;
        info.pages.State = MEM_FREE;
    } else {
        const auto status = read_pages(address, info.pages);
        if (status < 0) return status;
        if (region->guest_protection && info.pages.State == MEM_COMMIT) {
            const auto page = (address - region->base) / host_page_bytes;
            const auto logical = region->guest_protection[page];
            auto first = page;
            auto last = page + 1;
            while (first && region->guest_protection[first - 1] == logical && region->base + (first - 1) * host_page_bytes >= reinterpret_cast<std::uintptr_t>(info.pages.BaseAddress)) --first;
            const auto physical_end = reinterpret_cast<std::uintptr_t>(info.pages.BaseAddress) + info.pages.RegionSize;
            while (last < region->bytes / host_page_bytes && region->base + last * host_page_bytes < physical_end && region->guest_protection[last] == logical) ++last;
            info.pages.BaseAddress = reinterpret_cast<void*>(region->base + first * host_page_bytes);
            info.pages.RegionSize = (last - first) * host_page_bytes;
            info.pages.AllocationProtect = region->allocation_protection;
            if (info.pages.State == MEM_COMMIT) info.pages.Protect = logical_protection(logical, info.pages.Protect);
        }
        info.allocation_bytes = region->bytes;
        info.charged_bytes = region->charge;
    }
    result = info;
    return STATUS_SUCCESS;
}

bool GuestVm::accessible(std::uintptr_t address, std::size_t bytes, bool write, bool& section) const
{
    if (standard()) return address <= linear_size_ && bytes <= linear_size_ - address &&
        accessible_prefix(address, bytes, write, section) == bytes;
    if (bytes > UINTPTR_MAX - address) return false;
    if (!bytes) {
        if (width_ == GuestAddressWidth::native64 || address <= host_allocation_granularity) return true;
        for (const auto* region = regions_; region; region = region->next) {
            if (region->kind == Region::linear_memory) {
                if (address <= region->base + region->charge) return true;
                continue;
            }
            if (region->kind != Region::placeholder && address >= region->base &&
                address - region->base <= region->bytes) return true;
        }
        return false;
    }
    return accessible_prefix(address, bytes, write, section) == bytes;
}

std::size_t GuestVm::accessible_prefix(std::uintptr_t address, std::size_t bytes, bool write, bool& section) const
{
    if (standard()) {
        if (address >= linear_size_) return 0;
        const auto available = linear_size_ - address;
        const auto length = (std::min)(bytes, available);
        const auto end = address + length;
        for (const auto* region = regions_; region && region->base < end; region = region->next) {
            if (region->kind != Region::section_view || region->base + region->charge <= address) continue;
            section = true;
            if (write && region->allocation_protection == PAGE_READONLY)
                return region->base > address ? region->base - address : 0;
        }
        return length;
    }
    if (bytes > UINTPTR_MAX - address) return 0;
    const auto start = address;
    const auto end = address + bytes;
    auto* region = containing(address);
    while (address < end) {
        // Linear growth commits a contiguous read/write prefix. The VM lock
        // keeps its recorded permissions stable through the final access.
        if (region && region->kind == Region::linear_memory && region->contains(address) &&
            address - region->base < region->linear_read_write_prefix) {
            const auto prefix_end = region->base + region->linear_read_write_prefix;
            address = prefix_end < end ? prefix_end : end;
            if (address == region->base + region->bytes) region = region->next;
            continue;
        }
        MEMORY_BASIC_INFORMATION pages{};
        // Native arguments also live in the executable, DLL, TLS and thread stacks.
        const bool managed = region && region->contains(address) && region->kind != Region::placeholder;
        if ((!managed && width_ != GuestAddressWidth::native64) ||
            read_pages(address, pages) < 0 || pages.State != MEM_COMMIT || (pages.Protect & PAGE_GUARD))
            break;
        switch (pages.Protect & 0xff) {
        case PAGE_READONLY:
        case PAGE_EXECUTE_READ:
            if (write) return address - start;
            break;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            break;
        default:
            return address - start;
        }
        section |= managed && region->kind == Region::section_view;
        const auto page_end = reinterpret_cast<std::uintptr_t>(pages.BaseAddress) + pages.RegionSize;
        const auto region_end = managed ? region->base + region->bytes : page_end;
        const auto next = page_end < region_end ? page_end : region_end;
        address = next < end ? next : end;
        if (address == region_end) region = managed ? region->next : containing(address);
    }
    return address - start;
}

NTSTATUS GuestVm::read(std::uintptr_t address, void* output, std::size_t bytes)
{
    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return STATUS_ACCESS_VIOLATION;
    bool section = false;
    if (!accessible(address, bytes, false, section)) return STATUS_ACCESS_VIOLATION;
    if (!bytes) return STATUS_SUCCESS;
    return read_guest_bytes(output, reinterpret_cast<const void*>(host_address(address)), bytes);
}

bool GuestVm::can_access(std::uintptr_t address, std::size_t bytes, bool write)
{
    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return false;
    bool section = false;
    return accessible(address, bytes, write, section);
}

wani_memory_usage GuestVm::usage()
{
    VmLock locked(lock_);
    if (standard()) refresh_linear();
    const auto native = WANI_MEMORY_NATIVE_ADDRESS | WANI_MEMORY_PAGE_PROTECTION | WANI_MEMORY_SECTION_VIEWS;
    return {static_cast<std::uint32_t>(budget_), static_cast<std::uint32_t>(charge_),
        static_cast<std::uint32_t>(peak_charge_), WANI_MEMORY_COUNTED_TRANSFER | (standard() ? 0u : native)};
}

VmPoolUsage GuestVm::pool_usage()
{
    VmLock locked(lock_);
    VmPoolUsage usage{0, 0, 0, 0, system_reservations_, pool_reuses_};
    for (auto* region = regions_; region; region = region->next) {
        ++usage.regions;
        usage.reserved_bytes += region->bytes;
        if (region->kind == Region::placeholder) {
            ++usage.placeholders;
            usage.placeholder_bytes += region->bytes;
        }
    }
    return usage;
}

void GuestVm::trim_placeholders()
{
    constexpr std::size_t limit_bytes = 32 * 1024 * 1024;
    constexpr unsigned limit_count = 64;
    std::size_t retained = 0;
    unsigned count = 0;
    auto** link = &regions_;
    while (*link) {
        auto* region = *link;
        if (region->kind == Region::placeholder) {
            if (count == limit_count || region->bytes > limit_bytes - retained) {
                if (free_range(region->base, 0, MEM_RELEASE) < 0) __fastfail(7);
                *link = region->next;
                free(region);
                continue;
            }
            retained += region->bytes;
            ++count;
        }
        link = &region->next;
    }
}

NTSTATUS GuestVm::offer(std::uintptr_t address, std::size_t bytes)
{
    if (standard()) return STATUS_NOT_SUPPORTED;
    VmLock locked(lock_);
    auto* region = containing(address);
    if (!page_range(address, bytes)) return STATUS_INVALID_PARAMETER;
    if (!region || region->kind != Region::private_memory || !region->covers(address, bytes))
        return STATUS_CONFLICTING_ADDRESSES;
    if (!region->offered) {
        region->offered = static_cast<unsigned char*>(calloc((region->bytes / host_page_bytes + 7) / 8, 1));
        if (!region->offered) return STATUS_NO_MEMORY;
    }
    set_page_bits(region->offered, (address - region->base) / host_page_bytes, bytes / host_page_bytes, true);
    return STATUS_SUCCESS;
}

void GuestVm::cancel_offers(Region* region, std::uintptr_t address, std::size_t bytes)
{
    if (!region->offered) return;
    set_page_bits(region->offered, (address - region->base) / host_page_bytes, bytes / host_page_bytes, false);
}

void GuestVm::reclaim_offers(std::size_t needed, std::uintptr_t excluded, std::size_t excluded_bytes)
{
    if (needed <= budget_ - charge_) return;
    for (auto* region = regions_; region; region = region->next) {
        if (!region->offered) continue;
        const auto pages = region->bytes / host_page_bytes;
        const auto eligible = [&](std::size_t page) {
            const auto address = region->base + page * host_page_bytes;
            return (region->offered[page / 8] & (1u << (page % 8))) &&
                !(address >= excluded && address - excluded < excluded_bytes);
        };
        std::size_t page = 0;
        while (page < pages && needed > budget_ - charge_) {
            if (!eligible(page)) { ++page; continue; }
            const auto first = page;
            do { ++page; } while (page < pages && eligible(page));
            const auto address = region->base + first * host_page_bytes;
            const auto bytes = (page - first) * host_page_bytes;
            const auto cost = committed_bytes(address, bytes);
            if (free_range(address, bytes, MEM_DECOMMIT) < 0) __fastfail(7);
            cancel_offers(region, address, bytes);
            region->charge -= cost;
            charge_ -= cost;
        }
        if (needed <= budget_ - charge_) break;
    }
}

void GuestVm::charge(std::size_t bytes)
{
    charge_ += bytes;
    if (charge_ > peak_charge_) peak_charge_ = charge_;
}

NTSTATUS GuestVm::write(std::uintptr_t address, const void* input, std::size_t bytes)
{
    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return STATUS_ACCESS_VIOLATION;
    bool section = false;
    if (!accessible(address, bytes, true, section)) return STATUS_ACCESS_VIOLATION;
    if (!bytes) return STATUS_SUCCESS;
    return write_guest_bytes(reinterpret_cast<void*>(host_address(address)), input, bytes);
}

bool GuestVm::distinct_section_views(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes) const
{
    const auto* view = containing(source);
    return !view || !view->covers(source, bytes) || !view->covers(destination, bytes);
}

NTSTATUS GuestVm::copy(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes)
{
    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return STATUS_ACCESS_VIOLATION;
    bool source_section = false, destination_section = false;
    if (!accessible(source, bytes, false, source_section) || !accessible(destination, bytes, true, destination_section))
        return STATUS_ACCESS_VIOLATION;
    if (!bytes) return STATUS_SUCCESS;
    auto* output = reinterpret_cast<void*>(host_address(destination));
    auto* input = reinterpret_cast<const void*>(host_address(source));
    if (source_section && destination_section && distinct_section_views(destination, source, bytes)) {
        // Distinct virtual views can overlap in the section's backing store.
        // Snapshot before any write, since address order cannot resolve that overlap.
        auto* snapshot = realloc(nullptr, bytes);
        if (!snapshot) return STATUS_NO_MEMORY;
        auto status = read_guest_bytes(snapshot, input, bytes);
        if (status >= 0) status = write_guest_bytes(output, snapshot, bytes);
        free(snapshot);
        return status;
    }
    return copy_guest_bytes(output, input, bytes);
}

NTSTATUS GuestVm::transfer(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes, std::size_t& copied)
{
    VmLock locked(lock_);
    copied = 0;
    if (standard() && !refresh_linear()) return STATUS_PARTIAL_COPY;
    bool source_section = false, destination_section = false;
    if (!accessible(source, bytes, false, source_section)) return STATUS_PARTIAL_COPY;
    if (!bytes)
        return accessible(destination, 0, true, destination_section) ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;

    const auto prefix = accessible_prefix(destination, bytes, true, destination_section);
    if (!prefix) return STATUS_PARTIAL_COPY;
    auto* output = reinterpret_cast<void*>(host_address(destination));
    auto* input = reinterpret_cast<const void*>(host_address(source));
    if (destination == source) {
        copied = prefix;
        return prefix == bytes ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
    }

    const auto distance = destination > source ? destination - source : source - destination;
    const bool aliased = source_section && destination_section && distinct_section_views(destination, source, prefix);
    void* snapshot = nullptr;
    if (distance < prefix || aliased) {
        snapshot = realloc(nullptr, prefix);
        if (!snapshot) return STATUS_NO_MEMORY;
        const auto status = read_guest_bytes(snapshot, input, prefix);
        if (status < 0) {
            free(snapshot);
            return STATUS_PARTIAL_COPY;
        }
        input = snapshot;
    }

    const auto status = NtReadVirtualMemory(current_process(), input, output, prefix, &copied);
    free(snapshot);
    if (status == STATUS_ACCESS_VIOLATION || (!status && copied != bytes)) return STATUS_PARTIAL_COPY;
    return status;
}

NTSTATUS GuestVm::fill(std::uintptr_t destination, unsigned char value, std::size_t bytes)
{
    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return STATUS_ACCESS_VIOLATION;
    bool section = false;
    if (!accessible(destination, bytes, true, section)) return STATUS_ACCESS_VIOLATION;
    if (!bytes) return STATUS_SUCCESS;
    return fill_guest_bytes(reinterpret_cast<void*>(host_address(destination)), value, bytes);
}

NTSTATUS GuestVm::wait(std::uintptr_t address, std::uint64_t expected, std::uint32_t bytes,
    std::int64_t timeout_ns, std::uint32_t& outcome)
{
    if ((bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8) || address % bytes)
        return STATUS_INVALID_PARAMETER;

    VmLock locked(lock_);
    if (standard() && !refresh_linear()) return STATUS_ACCESS_VIOLATION;
    bool section = false;
    if (!accessible(address, bytes, false, section)) return STATUS_ACCESS_VIOLATION;
    bool matches = false;
    const auto compared = compare_guest_word(host_address(address), expected, bytes, matches);
    if (compared < 0) return compared;
    if (!matches) {
        outcome = WANI_WAIT_MISMATCH;
        return STATUS_SUCCESS;
    }
    if (!timeout_ns) {
        outcome = WANI_WAIT_TIMED_OUT;
        return STATUS_SUCCESS;
    }

    Waiter waiter{address};
    auto& queue = wait_queue(address);
    queue.push(waiter);
    NTSTATUS status;
    LARGE_INTEGER interval{};
    ULONGLONG deadline = 0;
    if (timeout_ns > 0) {
        RtlQueryUnbiasedInterruptTime(&deadline);
        deadline += (static_cast<ULONGLONG>(timeout_ns) + 99) / 100;
    }
    do {
        if (deadline) {
            ULONGLONG now = 0;
            RtlQueryUnbiasedInterruptTime(&now);
            if (now >= deadline) {
                status = STATUS_TIMEOUT;
                break;
            }
            interval.QuadPart = -static_cast<LONGLONG>(deadline - now);
        }
        // The NT wait atomically releases the lock and reacquires it before
        // returning. Wake can select this waiter as soon as the lock is free.
        status = RtlSleepConditionVariableSRW(&waiter.ready, &lock_, deadline ? &interval : nullptr, 0);
    } while (status == STATUS_SUCCESS && !waiter.woken);

    if (waiter.woken) {
        outcome = WANI_WAIT_WOKEN;
        return STATUS_SUCCESS;
    }
    queue.remove(waiter);
    if (status != STATUS_TIMEOUT) return status;
    outcome = WANI_WAIT_TIMED_OUT;
    return STATUS_SUCCESS;
}

std::uint32_t GuestVm::wake(std::uintptr_t address, std::uint32_t count)
{
    if (!count) return 0;
    VmLock locked(lock_);
    return wake_locked(address, count);
}

NTSTATUS GuestVm::notify(std::uintptr_t address, std::uint32_t count, std::uint32_t& woken)
{
    constexpr auto bytes = sizeof(std::uint32_t);
    if (address % bytes) return STATUS_INVALID_PARAMETER;
    VmLock locked(lock_);
    bool section = false;
    if (!accessible(address, bytes, false, section)) return STATUS_ACCESS_VIOLATION;
    woken = wake_locked(address, count);
    return STATUS_SUCCESS;
}

std::uint32_t GuestVm::wake_locked(std::uintptr_t address, std::uint32_t count)
{
    auto& queue = wait_queue(address);
    std::uint32_t woken = 0;
    for (auto* waiter = queue.first; waiter && woken < count;) {
        auto* next = waiter->next;
        if (waiter->address == address) {
            queue.remove(*waiter);
            waiter->woken = true;
            RtlWakeConditionVariable(&waiter->ready);
            ++woken;
        }
        waiter = next;
    }
    return woken;
}
}

extern "C" unsigned char* wani_standard_memory_reserve(std::size_t capacity)
{
    if (!capacity || capacity % wani::host::host_allocation_granularity) return nullptr;
    void* base = nullptr;
    auto bytes = capacity;
    if (NtAllocateVirtualMemoryEx(reinterpret_cast<HANDLE>(-1), &base, &bytes,
        MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0) < 0) return nullptr;
    return static_cast<unsigned char*>(base);
}

extern "C" bool wani_standard_memory_grow(unsigned char* base, std::size_t old, std::size_t size)
{
    constexpr auto granularity = wani::host::host_allocation_granularity;
    if (old % granularity || size % granularity || size < old) return false;
    auto offset = old;
    for (; offset < size; offset += granularity) {
        void* address = base + offset;
        auto bytes = granularity;
        // Split the next allocation from the unused placeholder suffix.
        MEMORY_BASIC_INFORMATION info{};
        if (NtQueryVirtualMemory(reinterpret_cast<HANDLE>(-1), address, 0, &info, sizeof(info), nullptr) < 0)
            break;
        if (info.RegionSize > granularity && NtFreeVirtualMemory(reinterpret_cast<HANDLE>(-1),
            &address, &bytes, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) break;
        bytes = granularity;
        if (NtAllocateVirtualMemoryEx(reinterpret_cast<HANDLE>(-1), &address, &bytes,
            MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, nullptr, 0) < 0) break;
    }
    if (offset == size) return true;
    // A failed memory.grow must preserve its original backing and permit a retry.
    for (auto cursor = old; cursor < offset; cursor += granularity) {
        void* address = base + cursor;
        auto bytes = granularity;
        if (NtFreeVirtualMemory(reinterpret_cast<HANDLE>(-1), &address, &bytes,
            MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0) __fastfail(7);
    }
    return false;
}

extern "C" void wani_standard_memory_release(unsigned char* base, std::size_t capacity)
{
    auto* cursor = base;
    while (cursor < base + capacity) {
        MEMORY_BASIC_INFORMATION info{};
        if (NtQueryVirtualMemory(reinterpret_cast<HANDLE>(-1), cursor, 0, &info, sizeof(info), nullptr) < 0)
            __fastfail(7);
        auto* next = static_cast<unsigned char*>(info.BaseAddress) + info.RegionSize;
        if (info.State != MEM_FREE) {
            if (info.Type == MEM_MAPPED) {
                if (NtUnmapViewOfSectionEx(reinterpret_cast<HANDLE>(-1), info.AllocationBase, 0) < 0) __fastfail(7);
            } else {
                void* allocation = info.AllocationBase;
                std::size_t bytes = 0;
                if (NtFreeVirtualMemory(reinterpret_cast<HANDLE>(-1), &allocation, &bytes, MEM_RELEASE) < 0)
                    __fastfail(7);
            }
        }
        cursor = next;
    }
}
