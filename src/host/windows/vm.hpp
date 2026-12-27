// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstdint>
#include "common/guest_abi.h"

namespace wani::host {
constexpr std::size_t host_page_bytes = WANI_VM_PAGE_BYTES;
constexpr std::size_t host_allocation_granularity = WANI_VM_ALLOCATION_GRANULARITY;

enum class GuestAddressWidth { wasm32, wasm64, native64 };

struct VmRegion {
    MEMORY_BASIC_INFORMATION pages;
    std::size_t allocation_bytes;
    std::size_t charged_bytes;
};

struct VmPoolUsage {
    std::size_t reserved_bytes, placeholder_bytes, regions, placeholders;
    std::size_t system_reservations, pool_reuses;
};

class GuestVm {
public:
    GuestVm(GuestAddressWidth width, std::size_t budget) noexcept;
    ~GuestVm();
    GuestVm(const GuestVm&) = delete;
    GuestVm& operator=(const GuestVm&) = delete;

    // Establish the address contract before exposing any mappings to the guest.
    NTSTATUS initialize();
    bool standard() const { return width_ == GuestAddressWidth::wasm32; }
    using LinearAccess = bool (*)(void*, std::size_t, unsigned char**, std::size_t*, std::size_t*);
    using LinearRelease = void (*)(void*);
    void attach_linear(void* context, LinearAccess access, LinearRelease release);
    // A zero address requests placement. Otherwise, use the exact address.
    // Sizes use host pages. Reservation bases and section offsets use the allocation granularity.
    NTSTATUS reserve(std::uintptr_t& address, std::size_t bytes, ULONG protection, bool committed,
        bool linear = false, std::uintptr_t highest_address = UINTPTR_MAX);
    NTSTATUS map(std::uintptr_t& address, std::size_t bytes, HANDLE section, std::uint64_t offset, ULONG protection);
    NTSTATUS create_section(std::uint64_t bytes, ULONG protect, ACCESS_MASK access, std::uint32_t& id);
    // On success the VM owns the incoming section handle.
    NTSTATUS adopt_section(HANDLE handle, std::uint64_t bytes, ACCESS_MASK access, std::uint32_t& id, bool file_backed);
    NTSTATUS map_section(std::uint32_t id, std::uintptr_t& address, std::size_t& bytes, std::uint64_t offset,
        ULONG protect, std::uintptr_t highest_address = UINTPTR_MAX);
    NTSTATUS close_section(std::uint32_t id);
    NTSTATUS query_section(std::uint32_t id, wani_section_info& info);
    NTSTATUS flush_view(std::uintptr_t address, std::size_t bytes);
    NTSTATUS commit(std::uintptr_t address, std::size_t bytes, ULONG protection, bool linear = false);
    NTSTATUS decommit(std::uintptr_t address, std::size_t bytes);
    NTSTATUS protect(std::uintptr_t address, std::size_t bytes, ULONG protection, ULONG& previous);
    NTSTATUS pin(std::uintptr_t address, std::size_t bytes, bool lock);
    NTSTATUS release(std::uintptr_t address, bool linear = false);
    NTSTATUS reset(std::uintptr_t address, std::size_t bytes, bool discard);
    // The caller must commit an offered range before it accesses that range again.
    NTSTATUS offer(std::uintptr_t address, std::size_t bytes);
    VmPoolUsage pool_usage();
    NTSTATUS unmap(std::uintptr_t address);
    NTSTATUS query(std::uintptr_t address, VmRegion& result);
    bool can_access(std::uintptr_t address, std::size_t bytes, bool write);
    bool readonly_section_fault(std::uintptr_t host_address);
    wani_memory_usage usage();
    // Host buffers must be outside the guest mappings. These operations hold
    // the VM lock from validation through the final access.
    NTSTATUS read(std::uintptr_t address, void* output, std::size_t bytes);
    NTSTATUS write(std::uintptr_t address, const void* input, std::size_t bytes);
    NTSTATUS copy(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes);
    NTSTATUS transfer(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes, std::size_t& copied);
    NTSTATUS fill(std::uintptr_t destination, unsigned char value, std::size_t bytes);

    NTSTATUS wait(std::uintptr_t address, std::uint64_t expected, std::uint32_t bytes,
        std::int64_t timeout_ns, std::uint32_t& outcome);
    std::uint32_t wake(std::uintptr_t address, std::uint32_t count);
    NTSTATUS notify(std::uintptr_t address, std::uint32_t count, std::uint32_t& woken);

private:
    struct Region;
    struct Section;
    struct Waiter;
    struct WaitQueue {
        Waiter* first = nullptr;
        Waiter* last = nullptr;
        void push(Waiter& waiter);
        void remove(Waiter& waiter);
    };
    WaitQueue& wait_queue(std::uintptr_t address);
    std::uint32_t wake_locked(std::uintptr_t address, std::uint32_t count);
    Region* containing(std::uintptr_t address) const;
    NTSTATUS place(std::uintptr_t address, std::size_t bytes, Region*& region, std::uintptr_t highest_address = UINTPTR_MAX);
    NTSTATUS map_locked(std::uintptr_t& address, std::size_t bytes, HANDLE section, std::uint64_t offset,
        ULONG protection, Section* owner, std::uintptr_t highest_address = UINTPTR_MAX);
    Section* find_section(std::uint32_t id) const;
    bool can_add_section(std::uint64_t bytes) const;
    void add_section(Section* storage, HANDLE handle, std::uint64_t bytes, ACCESS_MASK access,
        bool file_backed, std::uint32_t& id);
    void release_section(Section* section);
    NTSTATUS split(Region* region, std::uintptr_t boundary);
    NTSTATUS restore(Region* region);
    bool accessible(std::uintptr_t address, std::size_t bytes, bool write, bool& section) const;
    std::size_t accessible_prefix(std::uintptr_t address, std::size_t bytes, bool write, bool& section) const;
    bool distinct_section_views(std::uintptr_t destination, std::uintptr_t source, std::size_t bytes) const;
    void coalesce();
    void trim_placeholders();
    void cancel_offers(Region* region, std::uintptr_t address, std::size_t bytes);
    void reclaim_offers(std::size_t needed, std::uintptr_t excluded = 0, std::size_t excluded_bytes = 0);
    void charge(std::size_t bytes);
    bool refresh_linear(std::size_t additional = 0, std::size_t* previous = nullptr);
    std::uintptr_t host_address(std::uintptr_t address) const;
    NTSTATUS reserve_standard(std::uintptr_t& address, std::size_t bytes, ULONG protection);
    NTSTATUS map_standard(std::uintptr_t& address, std::size_t bytes, HANDLE section,
        std::uint64_t offset, ULONG protection, Section* owner);

    SRWLOCK lock_ = SRWLOCK_INIT;
    Region* regions_ = nullptr;
    Section* sections_ = nullptr;
    WaitQueue wait_queues_[64];
    const GuestAddressWidth width_;
    const std::size_t budget_;
    std::size_t charge_ = 0;
    std::size_t peak_charge_ = 0;
    std::size_t section_bytes_ = 0;
    std::size_t system_reservations_ = 0;
    std::size_t pool_reuses_ = 0;
    std::uint32_t next_section_id_ = 1;
    bool initialized_ = false;
    unsigned char* linear_data_ = nullptr;
    std::size_t linear_size_ = 0;
    void* linear_context_ = nullptr;
    LinearAccess linear_access_ = nullptr;
    LinearRelease linear_release_ = nullptr;
};
}
