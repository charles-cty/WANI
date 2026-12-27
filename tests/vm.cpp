// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include "host/windows/vm.hpp"
#include "host/windows/handle.hpp"
#include "host/windows/memory_access.hpp"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <atomic>
#include <array>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
using wani::host::GuestAddressWidth;
using wani::host::GuestVm;
using wani::host::VmRegion;
constexpr auto page = wani::host::host_page_bytes;
constexpr auto granularity = wani::host::host_allocation_granularity;
constexpr std::uintptr_t limit = 0x100000000ull;

void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void expect(NTSTATUS status, NTSTATUS expected, const char* operation)
{
    if (status == expected) return;
    std::cerr << operation << ": status 0x" << std::hex << static_cast<ULONG>(status)
        << ", expected 0x" << static_cast<ULONG>(expected) << '\n';
    throw std::runtime_error("Unexpected virtual memory status");
}

DWORD access(std::uintptr_t address, bool write)
{
    auto* byte = reinterpret_cast<volatile unsigned char*>(address);
    __try {
        if (write) *byte = 0x57;
        else (void)*byte;
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}

void require_retained(std::uintptr_t base, std::size_t bytes)
{
    auto* stolen = VirtualAlloc(reinterpret_cast<void*>(base), bytes, MEM_RESERVE, PAGE_NOACCESS);
    if (stolen) VirtualFree(stolen, 0, MEM_RELEASE);
    require(!stolen, "A host allocation took a guest placeholder");
}

DWORD invalid_host_output(void* output, const void* guest)
{
    __try {
        wani::host::read_guest_bytes(output, guest, 1);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}

void execution_memory()
{
    GuestVm native(GuestAddressWidth::native64, page);
    GuestVm wasm(GuestAddressWidth::wasm64, page);
    expect(native.initialize(), 0, "Initialize native VM");
    expect(wasm.initialize(), 0, "Initialize Wasm VM");
    unsigned char byte = 17, value = 0;
    const auto address = reinterpret_cast<std::uintptr_t>(&byte);
    expect(native.read(address, &value, 1), 0, "Read native stack");
    require(value == byte, "Native stack read lost data");
    VmRegion info{};
    expect(native.query(address, info), 0, "Query native stack");
    require(info.pages.State == MEM_COMMIT && info.allocation_bytes >= info.charged_bytes &&
        info.charged_bytes >= page, "Invalid native stack extent");
    expect(wasm.query(address, info), STATUS_MEMORY_NOT_ALLOCATED, "Hide native stack from Wasm");
    expect(wasm.read(address, &value, 1), STATUS_ACCESS_VIOLATION, "Reject stack outside wasm64 VM");
    require(!native.can_access(0, 1, false) && !native.can_access(UINTPTR_MAX, 2, true),
        "Native access accepted a null or wrapping range");

    auto buffer = VirtualAlloc(nullptr, 2 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    require(buffer != nullptr, "Cannot allocate native test pages");
    const auto base = reinterpret_cast<std::uintptr_t>(buffer);
    DWORD previous;
    require(VirtualProtect(reinterpret_cast<void*>(base + page), page, PAGE_READONLY, &previous) != 0,
        "Cannot change native protection");
    require(native.can_access(base + page - 1, 2, false) && !native.can_access(base + page - 1, 2, true),
        "Native access did not check the second page");
    require(!wasm.can_access(base, 1, false), "Wasm VM accepted an unmanaged allocation");
    VirtualFree(buffer, 0, MEM_RELEASE);
}

void guarded_access()
{
    using namespace wani::host;
    GuestVm vm(GuestAddressWidth::wasm64, 2 * page);
    expect(vm.initialize(), 0, "Initialize guarded access VM");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 2 * page, PAGE_READWRITE, true), 0, "Allocate guarded access bytes");
    auto* first = reinterpret_cast<unsigned char*>(base);
    auto* second = first + page;
    first[0] = 71;
    unsigned char value = 0;
    expect(read_guest_bytes(&value, first, 1), 0, "Read through fault boundary");
    require(value == 71, "Guarded read lost the byte");
    ULONG old = 0;
    expect(vm.protect(base + page, page, PAGE_NOACCESS, old), 0, "Protect helper operand");
    value = 93;
    expect(read_guest_bytes(&value, second, 1), STATUS_ACCESS_VIOLATION, "Catch late read fault");
    require(value == 93, "Failed one-byte read changed output");
    expect(write_guest_bytes(second, &value, 1), STATUS_ACCESS_VIOLATION, "Catch late write fault");
    expect(copy_guest_bytes(first, second, 1), STATUS_ACCESS_VIOLATION, "Catch copy source fault");
    expect(copy_guest_bytes(second, first, 1), STATUS_ACCESS_VIOLATION, "Catch copy destination fault");
    expect(fill_guest_bytes(second, 37, 1), STATUS_ACCESS_VIOLATION, "Catch fill fault");
    bool matches = true;
    expect(compare_guest_word(base + page, 0, 4, matches), STATUS_ACCESS_VIOLATION, "Catch wait read fault");
    require(matches && first[0] == 71, "Fault changed host output or source");
    require(invalid_host_output(second, first) == STATUS_ACCESS_VIOLATION,
        "Guest fault boundary swallowed a host output fault");
    expect(vm.protect(base + page, page, PAGE_READWRITE | PAGE_GUARD, old), 0, "Set helper guard");
    expect(read_guest_bytes(&value, second, 1), STATUS_ACCESS_VIOLATION, "Catch guard fault without retry");
    expect(read_guest_bytes(&value, second, 1), 0, "Windows clears a consumed guard");
}

void translated_code_permissions()
{
    GuestVm vm(GuestAddressWidth::wasm64, 4 * page);
    expect(vm.initialize(), 0, "Initialize translated-code VM");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 2 * page, PAGE_READWRITE, true), 0, "Allocate translated code");
    ULONG previous = 0;
    expect(vm.protect(base, page, PAGE_EXECUTE_READ, previous), 0, "Set logical execute permission");
    require(previous == PAGE_READWRITE, "First logical protection differs");
    VmRegion logical{};
    expect(vm.query(base, logical), 0, "Query translated code");
    require(logical.pages.Protect == PAGE_EXECUTE_READ && logical.pages.RegionSize == page,
        "Logical query merged pages with different execute permissions");
    MEMORY_BASIC_INFORMATION physical{};
    require(VirtualQuery(reinterpret_cast<void*>(base), &physical, sizeof(physical)) &&
        physical.Protect == PAGE_READONLY, "Guest x86 bytes acquired host execute permission");
    expect(vm.protect(base, page, PAGE_EXECUTE_READ | PAGE_GUARD, previous), 0, "Guard translated code");
    expect(vm.query(base, logical), 0, "Query guarded translated code");
    require(logical.pages.Protect == (PAGE_EXECUTE_READ | PAGE_GUARD), "Query lost the active guard");
    require(access(base, false) == STATUS_GUARD_PAGE_VIOLATION && access(base, false) == 0,
        "Translated code guard did not fault once");
    expect(vm.query(base, logical), 0, "Query consumed translated-code guard");
    require(logical.pages.Protect == PAGE_EXECUTE_READ, "Query retained a consumed guard");
    expect(vm.protect(base, page, PAGE_READWRITE, previous), 0, "Restore writable code");
    require(previous == PAGE_EXECUTE_READ, "Previous guest execute permission was lost");
    expect(vm.decommit(base, page), 0, "Decommit translated code");
    expect(vm.query(base, logical), 0, "Query decommitted translated code");
    require(logical.pages.State == MEM_RESERVE && logical.pages.Protect == 0, "Decommit retained access");
    expect(vm.commit(base, page, PAGE_EXECUTE_READWRITE), 0, "Recommit translated code");
    expect(vm.query(base, logical), 0, "Query recommitted code");
    require(logical.pages.Protect == PAGE_EXECUTE_READWRITE, "Recommit lost logical permission");
    expect(vm.release(base), 0, "Release translated code");
    base = 0;
    expect(vm.reserve(base, page, PAGE_READWRITE, true, false, UINT32_MAX), 0, "Allocate PE32 guest memory");
    require(base >= granularity && base + page <= UINT64_C(0x100000000), "PE32 allocation exceeds its address width");
    expect(vm.release(base), 0, "Release PE32 guest memory");
    base = UINT64_C(0x100000000);
    expect(vm.reserve(base, page, PAGE_READWRITE, true, false, UINT32_MAX), STATUS_INVALID_PARAMETER,
        "Reject PE32 allocation above the address limit");
    base = UINT32_MAX & ~(granularity - 1);
    expect(vm.reserve(base, 2 * granularity, PAGE_READWRITE, false, false, UINT32_MAX), STATUS_INVALID_PARAMETER,
        "Reject PE32 allocation crossing the address limit");
}

void linear_bulk_access()
{
    GuestVm vm(GuestAddressWidth::wasm64, 4 * page);
    expect(vm.initialize(), 0, "Initialize linear bulk VM");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, granularity, PAGE_READWRITE, false, true), 0, "Reserve linear bytes");
    const auto verify_permissions = [&] {
        std::array<bool, granularity / page> readable{}, writable{};
        for (std::size_t index = 0; index < readable.size(); ++index) {
            MEMORY_BASIC_INFORMATION actual{};
            require(VirtualQuery(reinterpret_cast<void*>(base + index * page), &actual, sizeof(actual)) != 0,
                "Query the independent Windows page state");
            writable[index] = actual.State == MEM_COMMIT && actual.Protect == PAGE_READWRITE;
            readable[index] = writable[index] || (actual.State == MEM_COMMIT && actual.Protect == PAGE_READONLY);
            require(vm.can_access(base + index * page, page, false) == readable[index], "Linear read differs from Windows");
            require(vm.can_access(base + index * page, page, true) == writable[index], "Linear write differs from Windows");
        }
        for (std::size_t index = 1; index < readable.size(); ++index) {
            require(vm.can_access(base + index * page - 1, 2, false) == (readable[index - 1] && readable[index]),
                "Cross-page linear read differs from Windows");
            require(vm.can_access(base + index * page - 1, 2, true) == (writable[index - 1] && writable[index]),
                "Cross-page linear write differs from Windows");
        }
    };
    expect(vm.commit(base, 2 * page, PAGE_READWRITE, true), 0, "Commit a linear prefix");
    verify_permissions();
    expect(vm.fill(base, 0x31, 2 * page), 0, "Fill the committed linear prefix");
    expect(vm.copy(base + 1, base, 2 * page - 1), 0, "Copy overlapping linear bytes");
    require(vm.can_access(base + 2 * page - 1, 1, true), "Last committed linear byte is inaccessible");
    require(!vm.can_access(base + 2 * page, 1, false), "Reserved linear byte became readable");
    expect(vm.fill(base + page, 0x72, page + 1), STATUS_ACCESS_VIOLATION, "Reject a fill crossing into reservation");
    auto* data = reinterpret_cast<volatile unsigned char*>(base);
    require(data[page] == 0x31 && data[2 * page - 1] == 0x31, "Rejected linear fill changed its valid prefix");
    expect(vm.copy(base, base + 2 * page - 1, 2), STATUS_ACCESS_VIOLATION, "Reject an uncommitted copy source");
    require(data[0] == 0x31, "Rejected linear copy changed its destination");

    ULONG previous = 0;
    expect(vm.protect(base + page, page, PAGE_READONLY, previous), 0, "Make a linear page read only");
    verify_permissions();
    require(previous == PAGE_READWRITE, "Unexpected linear prefix protection");
    expect(vm.copy(base, base + page, 1), 0, "Read a protected linear source");
    expect(vm.fill(base + page, 0x93, 1), STATUS_ACCESS_VIOLATION, "Respect changed linear write permission");
    expect(vm.commit(base + 2 * page, page, PAGE_READWRITE, true), 0, "Grow after a protection change");
    expect(vm.fill(base + 2 * page, 0xa7, page), 0, "Access the new linear tail");
    expect(vm.commit(base, 3 * page, PAGE_READWRITE, true), 0, "Recommit without changing existing protection");
    verify_permissions();
    require(!vm.can_access(base + page, 1, true), "A later commit forgot a protected page");
    expect(vm.fill(base + page, 0xb9, 1), STATUS_ACCESS_VIOLATION, "Keep changed permissions after growth");

    expect(vm.release(base, true), 0, "Release the linear reservation");
    expect(vm.reserve(base, granularity, PAGE_READWRITE, false, true), 0, "Reuse a linear reservation");
    expect(vm.commit(base + 2 * page, page, PAGE_READWRITE, true), 0, "Commit beyond a linear hole");
    verify_permissions();
    expect(vm.fill(base + 2 * page, 0xc3, 1), 0, "Access the committed page beyond a hole");
    require(!vm.can_access(base + page, 1, false), "A hole in linear commitment became accessible");
    expect(vm.commit(base, page, PAGE_READWRITE, true), 0, "Commit before the linear hole");
    verify_permissions();
    expect(vm.fill(base, 0xd5, 1), 0, "Access the new linear head");
    expect(vm.fill(base + page - 1, 0xe6, 2), STATUS_ACCESS_VIOLATION, "Keep the remaining linear hole");
    expect(vm.commit(base + page, page, PAGE_READWRITE, true), 0, "Close the linear hole");
    verify_permissions();
    expect(vm.fill(base, 0xf8, 3 * page), 0, "Access all committed linear pages");
    require(data[0] == 0xf8 && data[3 * page - 1] == 0xf8, "Linear commitment lost its boundary bytes");
}

void bulk_boundaries()
{
    GuestVm vm(GuestAddressWidth::wasm64, 3 * page);
    expect(vm.initialize(), 0, "Initialize bulk VM");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 3 * page, PAGE_READWRITE, true), 0, "Allocate bulk range");
    const auto end = base + 3 * page;
    expect(vm.copy(end, base, 0), 0, "Accept one-past destination");
    expect(vm.copy(base, end, 0), 0, "Accept one-past source");
    expect(vm.fill(end, 17, 0), 0, "Accept empty fill at end");
    expect(vm.write(end, nullptr, 0), 0, "Accept empty initialization at end");
    expect(vm.copy(end + 1, base, 0), STATUS_ACCESS_VIOLATION, "Reject empty destination beyond end");
    expect(vm.copy(base, end + 1, 0), STATUS_ACCESS_VIOLATION, "Reject empty source beyond end");
    expect(vm.fill(UINTPTR_MAX, 0, 0), STATUS_ACCESS_VIOLATION, "Reject arbitrary empty fill");
    expect(vm.fill(UINTPTR_MAX - 1, 0, 4), STATUS_ACCESS_VIOLATION, "Reject wrapped fill");
    expect(vm.copy(0, 0, 0), 0, "Accept empty null operation");
    expect(vm.fill(0, 17, 1), STATUS_ACCESS_VIOLATION, "Reject nonempty null operation");
    auto* bytes = reinterpret_cast<unsigned char*>(base);
    bytes[page - 1] = 71;
    bytes[2 * page] = 93;
    ULONG old = 0;
    expect(vm.protect(base + page, page, PAGE_NOACCESS, old), 0, "Protect middle page");
    expect(vm.fill(base + page - 1, 17, 2), STATUS_ACCESS_VIOLATION, "Preflight fill across page boundary");
    expect(vm.copy(base + page - 1, base + 2 * page, 2), STATUS_ACCESS_VIOLATION, "Preflight copy destination");
    expect(vm.copy(base + 2 * page, base + page - 1, 2), STATUS_ACCESS_VIOLATION, "Preflight copy source");
    require(bytes[page - 1] == 71 && bytes[2 * page] == 93, "Rejected bulk access changed bytes");
    expect(vm.release(base), 0, "Release bulk allocation");
    expect(vm.fill(base, 0, 0), STATUS_ACCESS_VIOLATION, "Reject released empty endpoint");
}

void private_ranges()
{
    GuestVm vm(GuestAddressWidth::wasm64, 2 * page);
    expect(vm.initialize(), 0, "Initialize native address space");

    std::uintptr_t base = 0;
    expect(vm.reserve(base, 3 * granularity, PAGE_READWRITE, false), 0, "Reserve low range");
    require(base && !(base % granularity), "Invalid low placement");
    VmRegion info{};
    expect(vm.query(base + page, info), 0, "Query private reservation");
    require(info.pages.State == MEM_RESERVE && info.allocation_bytes == 3 * granularity && !info.charged_bytes,
        "Reservation accounting is incorrect");
    require(access(base + page, false) == EXCEPTION_ACCESS_VIOLATION, "Uncommitted storage is accessible");

    expect(vm.commit(base + page, 2 * page, PAGE_READWRITE), 0, "Commit two interior pages");
    expect(vm.commit(base + 2 * page, page, PAGE_READWRITE), 0, "Commit a page again within quota");
    expect(vm.commit(base + page, page, PAGE_NOACCESS | PAGE_GUARD), STATUS_INVALID_PAGE_PROTECTION,
        "Validate protection even when the page is already committed");
    expect(vm.commit(base, page, PAGE_READWRITE), STATUS_QUOTA_EXCEEDED, "Charge only newly committed pages");
    expect(vm.query(base + page, info), 0, "Query committed region");
    require(info.pages.State == MEM_COMMIT && info.charged_bytes == 2 * page, "Commit accounting is incorrect");
    require(access(base + page, true) == 0, "Committed page is unwritable");

    ULONG previous = 0;
    expect(vm.protect(base + page, page, PAGE_READONLY, previous), 0, "Protect a committed page");
    require(previous == PAGE_READWRITE && access(base + page, false) == 0 &&
        access(base + page, true) == EXCEPTION_ACCESS_VIOLATION && access(base + 2 * page, true) == 0,
        "Protection affected the wrong range");
    expect(vm.protect(base + 2 * page, page, PAGE_READWRITE | PAGE_GUARD, previous), 0, "Set a guard page");
    require(access(base + 2 * page, false) == STATUS_GUARD_PAGE_VIOLATION && access(base + 2 * page, false) == 0,
        "Guard protection did not fault once");

    expect(vm.decommit(base + page, page), 0, "Decommit protected page");
    expect(vm.decommit(base + page, page), 0, "Decommit the same page again");
    require(access(base + page, false) == EXCEPTION_ACCESS_VIOLATION, "Decommitted page is accessible");
    expect(vm.commit(base, 2 * page, PAGE_READWRITE), STATUS_QUOTA_EXCEEDED, "Check commitment after decommit");
    require(access(base, false) == EXCEPTION_ACCESS_VIOLATION, "Failed commit changed backing");
    expect(vm.commit(base + page, page, PAGE_READWRITE), 0, "Recommit at the same address");
    require(*reinterpret_cast<volatile unsigned char*>(base + page) == 0, "Recommitted page retained old data");

    auto conflict = base;
    expect(vm.reserve(conflict, page, PAGE_READWRITE, false), STATUS_CONFLICTING_ADDRESSES, "Reject overlapping reserve");
    expect(vm.release(base + page), STATUS_FREE_VM_NOT_AT_BASE, "Reject release at an interior address");
    expect(vm.release(base), 0, "Restore the private range placeholder");
    require_retained(base, 3 * granularity);
    require(access(base + 2 * page, false) == EXCEPTION_ACCESS_VIOLATION, "Released backing remains accessible");

    auto interior = base + granularity;
    expect(vm.reserve(interior, page, PAGE_READWRITE, true), 0, "Replace a page in the middle of a placeholder");
    require(interior == base + granularity && access(interior, true) == 0, "Incorrect interior placement");
    expect(vm.query(interior + page, info), 0, "Query suffix placeholder");
    require(info.pages.State == MEM_FREE && info.pages.RegionSize >= 2 * granularity - page,
        "Unexpected suffix after placeholder split");
    require_retained(base, page);
    expect(vm.release(interior), 0, "Coalesce released page with both neighbors");
    expect(vm.query(interior, info), 0, "Query coalesced placeholder");
    require(info.pages.State == MEM_FREE && info.pages.BaseAddress == reinterpret_cast<void*>(base) &&
        info.pages.RegionSize >= 3 * granularity, "Placeholders did not coalesce");
    expect(vm.reserve(base, 3 * granularity, PAGE_READWRITE, false), 0, "Reuse the full coalesced reservation");

}

void high_section_views()
{
    GuestVm vm(GuestAddressWidth::wasm64, 2 * page);
    expect(vm.initialize(), 0, "Initialize wasm64 address space");
    constexpr std::uintptr_t above = 3 * limit;
    auto first = above;
    expect(vm.reserve(first, 2 * granularity, PAGE_NOACCESS, false), 0, "Reserve above 4 GiB");
    expect(vm.release(first), 0, "Restore high placeholder");

    wani::UniqueHandle section(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 2 * granularity, nullptr));
    require(static_cast<bool>(section), "Cannot create a test section");
    require(vm.map(first, page, section.get(), 2 * granularity, PAGE_READWRITE) < 0,
        "A view mapped outside the section");
    VmRegion info{};
    expect(vm.query(first, info), 0, "Query the placeholder after failed map");
    require(info.pages.State == MEM_FREE && info.pages.RegionSize == 2 * granularity,
        "Failed map changed reservation coverage");

    auto second = above + granularity;
    expect(vm.map(first, page, section.get(), granularity, PAGE_READWRITE), 0, "Map a writable section view above 4 GiB");
    expect(vm.map(second, page, section.get(), granularity, PAGE_READONLY), 0, "Map a read-only alias");
    require(first == above && second == above + granularity, "Wrong high mapping addresses");
    require(access(first + 17, true) == 0 && *reinterpret_cast<volatile const unsigned char*>(second + 17) == 0x57 &&
        access(second, true) == EXCEPTION_ACCESS_VIOLATION, "Section views did not share backing and preserve protection");
    expect(vm.query(second, info), 0, "Query mapped region");
    require(info.pages.Type == MEM_MAPPED && info.charged_bytes == page, "Section view accounting is incorrect");
    const unsigned char input[]{11, 23, 46, 91};
    expect(vm.write(first, input, sizeof(input)), 0, "Seed overlapping section aliases");
    expect(vm.copy(first + 1, second, sizeof(input)), 0, "Copy a source through an overlapping alias");
    unsigned char output[5]{};
    expect(vm.read(second, output, sizeof(output)), 0, "Read result through section alias");
    require(output[0] == 11 && output[1] == 11 && output[2] == 23 && output[3] == 46 && output[4] == 91,
        "Copy failed to preserve the original aliased source");
    // Compare both paths with an independent source snapshot. The offsets
    // exercise both overlap directions, identity, and disjoint subranges.
    for (const auto source : {0u, 1u, 17u, 63u}) {
        for (const auto destination : {0u, 3u, 31u, 95u}) {
            for (const auto length : {0u, 1u, 7u, 33u}) {
                std::array<unsigned char, 128> seed{}, expected{}, actual{};
                for (unsigned i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i * 29 + 7);
                expected = seed;
                for (unsigned i = 0; i < length; ++i) expected[destination + i] = seed[source + i];
                for (const auto source_view : {first, second}) {
                    expect(vm.write(first, seed.data(), seed.size()), 0, "Seed copy matrix");
                    expect(vm.copy(first + destination, source_view + source, length), 0, "Copy matrix range");
                    expect(vm.read(second, actual.data(), actual.size()), 0, "Read copy matrix");
                    require(actual == expected, "Copy differs from independent snapshot model");
                }
            }
        }
    }
    // Preserve the fixture used by the unmap check below.
    *reinterpret_cast<unsigned char*>(first + 17) = 0x57;
    expect(vm.fill(second, 0x5a, sizeof(output)), STATUS_ACCESS_VIOLATION, "Reject fill of read-only alias");
    expect(vm.fill(first + page - 1, 0x5a, 2), STATUS_ACCESS_VIOLATION, "Reject fill crossing into a placeholder");
    require(*reinterpret_cast<volatile const unsigned char*>(first + page - 1) == 0,
        "Failed fill modified the writable prefix");
    expect(vm.decommit(first, page), STATUS_CONFLICTING_ADDRESSES, "Reject decommit of section storage");
    expect(vm.release(first), STATUS_MEMORY_NOT_ALLOCATED, "Reject private release of a section view");
    auto overflow = above + 2 * granularity;
    expect(vm.map(overflow, page, section.get(), 0, PAGE_READONLY), STATUS_QUOTA_EXCEEDED, "Enforce section view quota");
    expect(vm.unmap(first + 17), 0, "Unmap a view by interior address");
    require_retained(first, page);
    require(access(first, false) == EXCEPTION_ACCESS_VIOLATION &&
        *reinterpret_cast<volatile const unsigned char*>(second + 17) == 0x57, "Unmapping damaged the remaining view");
    expect(vm.unmap(second), 0, "Restore the second view placeholder");
    expect(vm.reserve(first, 2 * granularity, PAGE_READWRITE, false), 0, "Reserve across the restored section views");
}

void concurrent_quota()
{
    GuestVm vm(GuestAddressWidth::wasm64, page);
    expect(vm.initialize(), 0, "Initialize concurrent address space");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 2 * page, PAGE_READWRITE, false), 0, "Reserve pages for competing threads");
    std::atomic<bool> start{false};
    NTSTATUS second;
    std::thread other([&] {
        while (!start.load()) std::this_thread::yield();
        second = vm.commit(base + page, page, PAGE_READWRITE);
    });
    start.store(true);
    const auto first = vm.commit(base, page, PAGE_READWRITE);
    other.join();
    require((first == 0 && second == STATUS_QUOTA_EXCEEDED) || (second == 0 && first == STATUS_QUOTA_EXCEEDED),
        "Two competing commits did not serialize against the quota");
}

void section_handle_quota()
{
    GuestVm vm(GuestAddressWidth::wasm64, 2 * page);
    expect(vm.initialize(), 0, "Initialize section handle test");
    std::uint32_t section = 0, excess = 0;
    expect(vm.create_section(2 * page, PAGE_READWRITE, SECTION_MAP_READ | SECTION_MAP_WRITE, section), 0,
        "Create a section at the backing limit");
    expect(vm.create_section(1, PAGE_READONLY, SECTION_MAP_READ, excess), STATUS_QUOTA_EXCEEDED,
        "Enforce the backing limit without views");
    std::uintptr_t base = 0;
    std::size_t bytes = 0;
    base = 0xffff0000;
    expect(vm.map_section(section, base, bytes, 0, PAGE_READWRITE, base + page - 1),
        STATUS_INVALID_PARAMETER, "Reject a view that crosses the address limit");
    base = 0;
    expect(vm.map_section(section, base, bytes, 0, PAGE_READWRITE, UINT32_MAX), 0, "Map a PE32 section");
    require(base && base + bytes - 1 <= UINT32_MAX, "PE32 section exceeds the address range");
    require(bytes == 2 * page, "Wrong size for a complete section view");
    expect(vm.close_section(section), 0, "Close section handle before unmapping");
    expect(vm.close_section(section), STATUS_INVALID_HANDLE, "Reject duplicate section close");
    expect(vm.create_section(page, PAGE_READONLY, SECTION_MAP_READ, excess), STATUS_QUOTA_EXCEEDED,
        "Retain backing quota while a closed section has a live view");
    expect(vm.unmap(base), 0, "Unmap closed section's last view");
    expect(vm.create_section(page, PAGE_READONLY, SECTION_MAP_READ, excess), 0, "Reuse released backing quota");
    require(excess != section, "Section handle ID was reused");
    expect(vm.map_section(excess, base, bytes, 0, PAGE_READWRITE), STATUS_ACCESS_DENIED, "Reject writable view");
    expect(vm.close_section(excess), 0, "Close read-only section");
}

void address_waits()
{
    using namespace std::chrono_literals;
    GuestVm vm(GuestAddressWidth::wasm64, page);
    expect(vm.initialize(), 0, "Initialize address waits");
    std::uintptr_t base = 0x300000000ull;
    expect(vm.reserve(base, page, PAGE_READWRITE, true), 0, "Map a high address");
    constexpr std::uint64_t value = 0x9000000070000000ull;
    expect(vm.write(base, &value, sizeof(value)), 0, "Set the wait word");
    std::uint32_t outcome = UINT32_MAX;
    expect(vm.wait(base, 0x70000000, 8, 0, outcome), 0, "Compare a 64-bit word");
    require(outcome == WANI_WAIT_MISMATCH, "The comparison ignored the high bits");
    expect(vm.wait(base, value, 8, 0, outcome), 0, "Poll a matching word");
    require(outcome == WANI_WAIT_TIMED_OUT, "Polling a matching word must time out");
    expect(vm.wait(base + 1, 0, 4, 0, outcome), STATUS_INVALID_PARAMETER, "Reject an unaligned word");
    expect(vm.wait(base, 0, 3, 0, outcome), STATUS_INVALID_PARAMETER, "Reject an invalid word size");

    constexpr auto other_address = 8;
    NTSTATUS statuses[4]{};
    std::uint32_t outcomes[4]{};
    std::thread waiters[4];
    for (unsigned index = 0; index < 4; ++index) {
        waiters[index] = std::thread([&, index] {
            const bool other = index == 3;
            statuses[index] = vm.wait(other ? base + other_address : base, other ? 0 : value,
                8, 3'000'000'000, outcomes[index]);
        });
    }
    auto wake_until = [&](std::uintptr_t address, std::uint32_t count) {
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        std::uint32_t woken = 0;
        while (woken < count && std::chrono::steady_clock::now() < deadline) {
            woken += vm.wake(address, count - woken);
            if (woken < count) std::this_thread::sleep_for(1ms);
        }
        return woken;
    };
    const auto zero = vm.wake(base, 0);
    const auto first = wake_until(base, 2);
    const auto second = wake_until(base, 1);
    const auto other = wake_until(base + other_address, 1);
    for (auto& thread : waiters) thread.join();
    require(zero == 0 && first == 2 && second == 1 && other == 1, "Incorrect counted wake or address selection");
    for (unsigned index = 0; index < 4; ++index) {
        expect(statuses[index], 0, "Wait for notification");
        require(outcomes[index] == WANI_WAIT_WOKEN, "A selected waiter did not receive its notification");
    }
    require(vm.wake(base, UINT32_MAX) == 0, "The wait queue retained completed waiters");
    expect(vm.wait(base, value, 8, 1'000'000, outcome), 0, "Wait without a notification");
    require(outcome == WANI_WAIT_TIMED_OUT && vm.wake(base, 1) == 0, "A timed-out waiter remained queued");
    expect(vm.decommit(base, page), 0, "Decommit the wait word");
    expect(vm.wait(base, value, 8, 0, outcome), STATUS_ACCESS_VIOLATION, "Reject an inaccessible wait word");
}

void offered_backing()
{
    GuestVm vm(GuestAddressWidth::wasm64, 4 * page);
    expect(vm.initialize(), 0, "Initialize offered pages");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 6 * page, PAGE_READWRITE, false), 0, "Reserve offer fixture");
    expect(vm.commit(base, 4 * page, PAGE_READWRITE), 0, "Commit offer fixture");
    auto* data = reinterpret_cast<unsigned char*>(base);
    data[0] = 71;
    data[page] = 93;
    expect(vm.offer(base + page, 3 * page), 0, "Offer free payload pages");
    expect(vm.commit(base + page, page, PAGE_READWRITE), 0, "Claim a cached page without clearing it");
    require(data[page] == 93, "Claim cleared cached bytes");
    expect(vm.commit(base + 2 * page, 4 * page, PAGE_READWRITE), STATUS_QUOTA_EXCEEDED,
        "Failed extension preserves the target offer");
    std::uintptr_t other = 0;
    expect(vm.reserve(other, 2 * page, PAGE_READWRITE, true), 0, "Recover offered backing for another allocation");
    require(data[0] == 71 && data[page] == 93, "Pressure reclaimed live pages");
    require(access(base + 2 * page, false) == STATUS_ACCESS_VIOLATION, "Offered page was not reclaimed");
    expect(vm.commit(base + 2 * page, 2 * page, PAGE_READWRITE), STATUS_QUOTA_EXCEEDED, "Claim fails at quota");
    expect(vm.release(other), 0, "Release pressure allocation");
    expect(vm.commit(base + 2 * page, 2 * page, PAGE_READWRITE), 0, "Claim reclaimed pages");
    require(data[2 * page] == 0 && data[3 * page] == 0, "Reclaimed pages were not zeroed");
    expect(vm.offer(base + 2 * page, 2 * page), 0, "Offer pages for a section view");
    std::uint32_t section;
    expect(vm.create_section(2 * page, PAGE_READWRITE, SECTION_MAP_READ | SECTION_MAP_WRITE, section), 0, "Create pressure section");
    std::size_t bytes = 2 * page;
    other = 0;
    expect(vm.map_section(section, other, bytes, 0, PAGE_READWRITE), 0, "Section view recovers heap backing");
    require(data[0] == 71 && data[page] == 93, "Section pressure changed live bytes");
    expect(vm.unmap(other), 0, "Unmap pressure section");
    expect(vm.close_section(section), 0, "Close pressure section");
}

void discard_protection()
{
    GuestVm vm(GuestAddressWidth::wasm64, 3 * page);
    expect(vm.initialize(), 0, "Initialize discard fixture");
    std::uintptr_t base = 0;
    expect(vm.reserve(base, 3 * page, PAGE_READWRITE, true), 0, "Allocate discard fixture");
    auto* data = reinterpret_cast<unsigned char*>(base);
    data[0] = 71;
    ULONG previous;
    for (const auto protection : {PAGE_READONLY, PAGE_NOACCESS, PAGE_READWRITE | PAGE_GUARD}) {
        expect(vm.protect(base + page, page, protection, previous), 0, "Set discard protection");
        expect(vm.reset(base, 2 * page, true), STATUS_INVALID_PARAMETER, "Reject mixed discard range before reset");
        require(data[0] == 71, "Rejected discard changed the writable prefix");
    }
    expect(vm.protect(base + page, page, PAGE_READWRITE, previous), 0, "Restore discard protection");
    expect(vm.reset(base + 1, page, true), STATUS_INVALID_PARAMETER, "Reject unaligned discard");
    expect(vm.reset(base, 3 * page, true), 0, "Discard writable pages");
    expect(vm.decommit(base + page, page), 0, "Decommit discard interior");
    expect(vm.reset(base, 3 * page, true), STATUS_INVALID_PARAMETER, "Reject uncommitted discard interior");
}

void offer_boundaries()
{
    // Compare VM page states with an independent interval model across bitmap
    // byte boundaries. The inner claim must leave both outer offers intact.
    for (unsigned first = 0; first < 9; ++first) {
        for (unsigned count = 3; count <= 17 - first; ++count) {
            GuestVm vm(GuestAddressWidth::wasm64, 17 * page);
            expect(vm.initialize(), 0, "Initialize offer boundary fixture");
            std::uintptr_t base = 0;
            expect(vm.reserve(base, 17 * page, PAGE_READWRITE, true), 0, "Allocate boundary pages");
            for (unsigned i = 0; i < 17; ++i)
                *reinterpret_cast<unsigned char*>(base + i * page) = static_cast<unsigned char>(i + 11);
            expect(vm.offer(base + first * page, count * page), 0, "Offer boundary interval");
            expect(vm.commit(base + (first + 1) * page, (count - 2) * page, PAGE_READWRITE), 0, "Claim interior interval");
            std::uintptr_t other = 0;
            expect(vm.reserve(other, 2 * page, PAGE_READWRITE, true), 0, "Reclaim both endpoints");
            for (unsigned i = 0; i < 17; ++i) {
                VmRegion info{};
                expect(vm.query(base + i * page, info), 0, "Query boundary page");
                const bool reclaimed = i == first || i == first + count - 1;
                const DWORD expected_state = reclaimed ? MEM_RESERVE : MEM_COMMIT;
                require(info.pages.State == expected_state, "Offer bitmap differs from interval model");
                if (!reclaimed) require(*reinterpret_cast<unsigned char*>(base + i * page) == i + 11,
                    "Pressure changed a claimed or unoffered page");
            }
        }
    }
}

void concurrent_claim()
{
    for (unsigned cycle = 0; cycle < 32; ++cycle) {
        GuestVm vm(GuestAddressWidth::wasm64, page);
        expect(vm.initialize(), 0, "Initialize concurrent claim fixture");
        std::uintptr_t base = 0, other = 0;
        expect(vm.reserve(base, page, PAGE_READWRITE, true), 0, "Allocate concurrent claim page");
        *reinterpret_cast<unsigned char*>(base) = 71;
        expect(vm.offer(base, page), 0, "Offer concurrent claim page");
        std::atomic<bool> start{false};
        NTSTATUS allocated;
        std::thread competitor([&] {
            while (!start.load()) std::this_thread::yield();
            allocated = vm.reserve(other, page, PAGE_READWRITE, true);
        });
        start.store(true);
        const auto claimed = vm.commit(base, page, PAGE_READWRITE);
        competitor.join();
        require((claimed == 0 && allocated == STATUS_QUOTA_EXCEEDED) ||
            (allocated == 0 && claimed == STATUS_QUOTA_EXCEEDED), "Claim and reclamation did not serialize");
        if (claimed == 0) require(*reinterpret_cast<unsigned char*>(base) == 71, "A successful claim lost its backing");
    }
}

void placeholder_pool()
{
    GuestVm vm(GuestAddressWidth::wasm64, 64 * granularity);
    expect(vm.initialize(), 0, "Initialize placeholder pool");
    std::uintptr_t allocations[64]{};
    for (auto& address : allocations)
        expect(vm.reserve(address, granularity, PAGE_READWRITE, true), 0, "Allocate from batch");
    const auto allocated = vm.pool_usage();
    require(allocated.system_reservations <= 2 && allocated.pool_reuses >= 62, "Small allocations did not use address batches");
    for (auto address : allocations) expect(vm.release(address), 0, "Return pooled allocation");
    for (auto& address : allocations) {
        address = 0;
        expect(vm.reserve(address, granularity, PAGE_READWRITE, true), 0, "Reuse pooled allocation");
    }
    require(vm.pool_usage().system_reservations == allocated.system_reservations, "Warm reuse reserved new addresses");
    for (auto address : allocations) expect(vm.release(address), 0, "Return reused allocation");
    for (unsigned index = 0; index < 96; ++index) {
        auto address = std::uintptr_t{0x2000000000} + index * 2 * granularity;
        expect(vm.reserve(address, granularity, PAGE_READWRITE, false), 0, "Reserve a disjoint fixed range");
        expect(vm.release(address), 0, "Return a disjoint fixed range");
    }
    const auto usage = vm.pool_usage();
    require(usage.placeholders <= 64 && usage.placeholder_bytes <= 32 * 1024 * 1024,
        "Placeholder retention exceeded its bounds");
    auto large = std::uintptr_t{0x3000000000};
    expect(vm.reserve(large, 64 * 1024 * 1024, PAGE_READWRITE, false), 0, "Reserve an oversized range");
    expect(vm.release(large), 0, "Evict an oversized placeholder");
    MEMORY_BASIC_INFORMATION pages{};
    require(VirtualQuery(reinterpret_cast<void*>(large), &pages, sizeof(pages)) && pages.State == MEM_FREE,
        "Oversized placeholder remained reserved");
}
}

int main()
{
    try {
        SYSTEM_INFO host{};
        GetSystemInfo(&host);
        require(host.dwPageSize == page && host.dwAllocationGranularity == granularity,
            "Unexpected Windows memory granularity");
        private_ranges();
        high_section_views();
        section_handle_quota();
        concurrent_quota();
        address_waits();
        bulk_boundaries();
        linear_bulk_access();
        translated_code_permissions();
        execution_memory();
        guarded_access();
        offered_backing();
        offer_boundaries();
        concurrent_claim();
        discard_protection();
        placeholder_pool();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
