// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <intrin.h>
#include "aot_platform.hpp"
#include "vm.hpp"
#include "host/worker.hpp"

extern "C" void wani_control_stop()
{
    wani::host::stop_console_events();
}

extern "C" [[noreturn]] void wani_control_failure(const unsigned char*, std::size_t);

extern "C" bool wani_standard_section_fault(wani::host::GuestVm* vm, std::uintptr_t code_start,
    std::uintptr_t code_end, EXCEPTION_POINTERS* exception)
{
    const auto& record = *exception->ExceptionRecord;
    const auto pc = exception->ContextRecord->Rip;
    if (pc < code_start || pc >= code_end || record.ExceptionCode != STATUS_ACCESS_VIOLATION ||
        record.NumberParameters < 2 || record.ExceptionInformation[0] != 1 ||
        !vm->readonly_section_fault(record.ExceptionInformation[1])) return false;
    // A section can reject a store inside the Wasm linear boundary. Report
    // this WANI protection trap before upstream's ordinary bounds-fault path.
    static const unsigned char message[] = "Guest execution failed: wasm trap: write to read-only section view";
    wani_control_failure(message, sizeof(message) - 1);
}

struct TrapContinuation {
    std::uintptr_t pc, sp, fp;
};
using TrapHandler = bool (*)(std::uintptr_t, std::uintptr_t, bool, std::uintptr_t, TrapContinuation*);

extern "C" {
__declspec(dllimport) NTSTATUS NTAPI NtResumeThread(HANDLE, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
__declspec(dllimport) NTSTATUS NTAPI NtSetEvent(HANDLE, PLONG);
#ifndef WANI_STANDARD_RUNTIME
int _fltused = 0x9875;
#endif
[[noreturn]] void wani_engine_abort();

// Prebuilt Rust core and alloc carry MSVC unwind records. The worker uses
// panic=abort, and a native exception reaching these frames is fatal.
#ifndef WANI_STANDARD_RUNTIME
EXCEPTION_DISPOSITION __cdecl __CxxFrameHandler3(EXCEPTION_RECORD*, void*, CONTEXT*, DISPATCHER_CONTEXT*)
{
    wani_engine_abort();
}
#endif

__declspec(dllimport) NTSTATUS NTAPI NtAllocateVirtualMemoryEx(HANDLE, PVOID*, PSIZE_T,
    ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtFlushInstructionCache(HANDLE, LPCVOID, SIZE_T);
__declspec(dllimport) NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, LPCVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
__declspec(dllimport) PVOID NTAPI RtlAddVectoredExceptionHandler(ULONG, PVECTORED_EXCEPTION_HANDLER);
__declspec(dllimport) NTSTATUS NTAPI RtlFlsAlloc(PFLS_CALLBACK_FUNCTION, PULONG);
__declspec(dllimport) NTSTATUS NTAPI RtlFlsGetValue(ULONG, PVOID*);
__declspec(dllimport) NTSTATUS NTAPI RtlFlsSetValue(ULONG, PVOID);
__declspec(dllimport) void NTAPI RtlAcquireSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) void NTAPI RtlReleaseSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) void NTAPI RtlAcquireSRWLockShared(PSRWLOCK);
__declspec(dllimport) void NTAPI RtlReleaseSRWLockShared(PSRWLOCK);
__declspec(dllimport) NTSTATUS NTAPI NtCreateThreadEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
    PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
__declspec(dllimport) NTSTATUS NTAPI NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
}

namespace {
constexpr unsigned read = 1, write = 2, execute = 4;
ULONG tls_slot = FLS_OUT_OF_INDEXES;
TrapHandler trap_handler;
// One native worker runs one session. Publish only the first recognized fault.
// The handler uses fixed storage and never acquires the VM or heap lock.
volatile LONG fault_state = 0;
std::uint64_t fault_record[8];

HANDLE current_process() { return reinterpret_cast<HANDLE>(-1); }

ULONG page_protection(unsigned flags)
{
    switch (flags) {
    case 0: return PAGE_NOACCESS;
    case read: return PAGE_READONLY;
    case read | write: return PAGE_READWRITE;
    case read | execute: return PAGE_EXECUTE_READ;
    default: wani_engine_abort();
    }
}

LONG NTAPI handle_exception(EXCEPTION_POINTERS* exception)
{
    const auto& record = *exception->ExceptionRecord;
    auto& context = *exception->ContextRecord;
    bool memory_fault = false;
    std::uintptr_t address = 0;
    switch (record.ExceptionCode) {
    case STATUS_ACCESS_VIOLATION:
    case STATUS_GUARD_PAGE_VIOLATION:
    case STATUS_IN_PAGE_ERROR:
        // A fault executing instructions is outside the guest data access path.
        if (record.NumberParameters < 2 || record.ExceptionInformation[0] > 1) return EXCEPTION_CONTINUE_SEARCH;
        memory_fault = true;
        address = record.ExceptionInformation[1];
        break;
    case STATUS_ILLEGAL_INSTRUCTION:
    case STATUS_INTEGER_DIVIDE_BY_ZERO:
    case STATUS_INTEGER_OVERFLOW:
        break;
    default:
        return EXCEPTION_CONTINUE_SEARCH;
    }
    TrapContinuation continuation{};
    if (!trap_handler(context.Rip, context.Rbp, memory_fault, address, &continuation))
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedCompareExchange(&fault_state, 1, 0) == 0) {
        MEMORY_BASIC_INFORMATION pages{};
        if (memory_fault)
            NtQueryVirtualMemory(current_process(), reinterpret_cast<void*>(address), 0,
                &pages, sizeof(pages), nullptr);
        fault_record[0] = record.ExceptionCode;
        fault_record[1] = context.Rip;
        fault_record[2] = __readgsqword(0x48); // Windows x64 TEB ClientId.UniqueThread.
        fault_record[3] = memory_fault ? record.ExceptionInformation[0] : UINT64_MAX;
        fault_record[4] = address;
        fault_record[5] = pages.State;
        fault_record[6] = pages.Protect;
        fault_record[7] = record.ExceptionCode == STATUS_IN_PAGE_ERROR && record.NumberParameters >= 3
            ? record.ExceptionInformation[2] : 0;
        InterlockedExchange(&fault_state, 2);
    }
    context.Rip = continuation.pc;
    context.Rsp = continuation.sp;
    context.Rbp = continuation.fp;
    context.Rax = 0;
    context.Rdx = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}
}

extern "C" void wani_fault_clear()
{
    InterlockedExchange(&fault_state, 0);
}

extern "C" bool wani_fault_read(std::uint64_t* output)
{
    if (InterlockedCompareExchange(&fault_state, 2, 2) != 2) return false;
    for (unsigned i = 0; i < 8; ++i) output[i] = fault_record[i];
    return true;
}

bool wani::host::initialize_aot_platform()
{
#ifdef WANI_STANDARD_RUNTIME
    return true;
#else
    return RtlFlsAlloc(nullptr, &tls_slot) >= 0;
#endif
}

extern "C" void wani_linear_attach(wani::host::GuestVm* vm, void* context,
    wani::host::GuestVm::LinearAccess access, wani::host::GuestVm::LinearRelease release)
{
    vm->attach_linear(context, access, release);
}

extern "C" NTSTATUS wani_vm_reserve_linear(wani::host::GuestVm* vm, std::uintptr_t address, std::size_t bytes)
{
    return vm->reserve(address, bytes, PAGE_READWRITE, false, true);
}

extern "C" NTSTATUS wani_vm_commit(wani::host::GuestVm* vm, std::uintptr_t address, std::size_t bytes)
{
    return vm->commit(address, bytes, PAGE_READWRITE, true);
}

extern "C" NTSTATUS wani_thread_stack(wani::host::GuestVm* vm, std::size_t bytes,
    std::uintptr_t* base, std::uintptr_t* limit, std::uintptr_t* top)
{
    const auto guard = vm->standard() ? 0 : wani::host::host_page_bytes;
    constexpr auto page = wani::host::host_page_bytes;
    const auto committed_bytes = (bytes + page - 1) & ~(page - 1);
    std::uintptr_t address = 0;
    const auto reserved = vm->reserve(address, committed_bytes + guard, PAGE_READWRITE, vm->standard());
    if (reserved < 0) return reserved;
    const auto committed = vm->standard() ? STATUS_SUCCESS : vm->commit(address + guard, committed_bytes, PAGE_READWRITE);
    if (committed < 0) {
        if (vm->release(address) < 0) wani_engine_abort();
        return committed;
    }
    *base = address;
    *limit = address + guard;
    *top = address + guard + bytes;
    return STATUS_SUCCESS;
}

extern "C" void wani_thread_stack_release(wani::host::GuestVm* vm, std::uintptr_t address)
{
    if (vm->release(address) < 0) wani_engine_abort();
}

extern "C" NTSTATUS wani_thread_create(DWORD (WINAPI *entry)(void*), void* context, bool suspended, std::uintptr_t* result)
{
    HANDLE thread = nullptr;
    const auto status = NtCreateThreadEx(&thread, SYNCHRONIZE | THREAD_SUSPEND_RESUME |
        THREAD_QUERY_INFORMATION | THREAD_SET_INFORMATION, nullptr, current_process(),
        reinterpret_cast<void*>(entry), context, suspended ? 1 : 0, 0, 0, 0, nullptr);
    if (status >= 0) *result = reinterpret_cast<std::uintptr_t>(thread);
    return status;
}

// The primary Store can finish its guest thread before its host thread returns.
extern "C" NTSTATUS wani_primary_event(std::uintptr_t* result)
{
    HANDLE event = nullptr;
    const auto status = NtCreateEvent(&event, SYNCHRONIZE | EVENT_MODIFY_STATE, nullptr, 0, FALSE);
    if (status >= 0) *result = reinterpret_cast<std::uintptr_t>(event);
    return status;
}

extern "C" void wani_primary_complete(std::uintptr_t event)
{
    if (NtSetEvent(reinterpret_cast<HANDLE>(event), nullptr) < 0) wani_engine_abort();
}

extern "C" NTSTATUS wani_primary_thread(std::uintptr_t* result)
{
    HANDLE thread = nullptr;
    const auto status = NtDuplicateObject(current_process(), reinterpret_cast<HANDLE>(static_cast<std::intptr_t>(-2)),
        current_process(), &thread, THREAD_QUERY_INFORMATION | THREAD_SET_INFORMATION, 0, 0);
    if (status >= 0) *result = reinterpret_cast<std::uintptr_t>(thread);
    return status;
}

extern "C" NTSTATUS wani_native_thread_wait(std::uintptr_t handle, bool timed, std::int64_t ticks)
{
    LARGE_INTEGER timeout{};
    timeout.QuadPart = ticks;
    return NtWaitForSingleObject(reinterpret_cast<HANDLE>(handle), FALSE, timed ? &timeout : nullptr);
}

extern "C" NTSTATUS wani_native_thread_resume(std::uintptr_t handle, std::uint32_t* previous)
{
    return NtResumeThread(reinterpret_cast<HANDLE>(handle), reinterpret_cast<PULONG>(previous));
}

extern "C" void wani_native_thread_close(std::uintptr_t handle)
{
    if (NtClose(reinterpret_cast<HANDLE>(handle)) < 0) wani_engine_abort();
}

extern "C" NTSTATUS wani_native_thread_priority(std::uintptr_t handle, bool set, std::int32_t* priority)
{
    const auto thread = reinterpret_cast<HANDLE>(handle);
    if (set) return NtSetInformationThread(thread, static_cast<THREADINFOCLASS>(3), priority, sizeof(*priority));
    struct NativeThreadInfo {
        NTSTATUS exit_status;
        void* teb;
        CLIENT_ID client;
        ULONG_PTR affinity;
        LONG priority, base_priority;
    } info{};
    const auto status = NtQueryInformationThread(thread, static_cast<THREADINFOCLASS>(0), &info, sizeof(info), nullptr);
    if (status >= 0) *priority = info.base_priority;
    return status;
}

extern "C" void wani_vm_release(wani::host::GuestVm* vm, std::uintptr_t address)
{
    if (vm->release(address, true) < 0) wani_engine_abort();
}

extern "C" NTSTATUS wani_vm_read(wani::host::GuestVm* vm, std::uintptr_t address, void* output, std::size_t bytes)
{
    return vm->read(address, output, bytes);
}

extern "C" NTSTATUS wani_vm_write(wani::host::GuestVm* vm, std::uintptr_t address, const void* input, std::size_t bytes)
{
    return vm->write(address, input, bytes);
}

extern "C" NTSTATUS wani_vm_copy(wani::host::GuestVm* vm, std::uintptr_t destination, std::uintptr_t source, std::size_t bytes)
{
    return vm->copy(destination, source, bytes);
}

extern "C" NTSTATUS wani_vm_fill(wani::host::GuestVm* vm, std::uintptr_t destination, unsigned char value, std::size_t bytes)
{
    return vm->fill(destination, value, bytes);
}

extern "C" bool wani_vm_can_read(wani::host::GuestVm* vm, std::uintptr_t address, std::size_t bytes)
{
    return vm->can_access(address, bytes, false);
}

extern "C" bool wani_vm_can_write(wani::host::GuestVm* vm, std::uintptr_t address, std::size_t bytes)
{
    return vm->can_access(address, bytes, true);
}

extern "C" NTSTATUS wani_vm_wait(wani::host::GuestVm* vm, std::uintptr_t address, std::uint64_t expected,
    std::uint32_t bytes, std::int64_t timeout_ns, std::uint32_t* outcome)
{
    return vm->wait(address, expected, bytes, timeout_ns, *outcome);
}

extern "C" NTSTATUS wani_vm_notify(wani::host::GuestVm* vm, std::uintptr_t address, std::uint32_t count,
    std::uint32_t* woken)
{
    return vm->notify(address, count, *woken);
}

#ifndef WANI_STANDARD_RUNTIME
extern "C" std::int32_t wasmtime_mmap_new(std::size_t size, unsigned flags, void** result)
{
    void* base = nullptr;
    const auto status = NtAllocateVirtualMemoryEx(current_process(), &base, &size,
        MEM_RESERVE | (flags ? MEM_COMMIT : 0), page_protection(flags), nullptr, 0);
    if (status >= 0) *result = base;
    return status;
}

extern "C" std::int32_t wasmtime_munmap(void* base, std::size_t)
{
    std::size_t size = 0;
    return NtFreeVirtualMemory(current_process(), &base, &size, MEM_RELEASE);
}

extern "C" std::int32_t wasmtime_mmap_remap(void* base, std::size_t size, unsigned flags)
{
    const auto status = NtFreeVirtualMemory(current_process(), &base, &size, MEM_DECOMMIT);
    if (status < 0 || !flags) return status;
    return NtAllocateVirtualMemoryEx(current_process(), &base, &size, MEM_COMMIT,
        page_protection(flags), nullptr, 0);
}

extern "C" std::int32_t wasmtime_mprotect(void* base, std::size_t size, unsigned flags)
{
    if (!size) return 0;
    const auto protection = page_protection(flags);
    ULONG previous = 0;
    auto status = NtProtectVirtualMemory(current_process(), &base, &size, protection, &previous);
    if (status == STATUS_NOT_COMMITTED && flags)
        status = NtAllocateVirtualMemoryEx(current_process(), &base, &size, MEM_COMMIT, protection, nullptr, 0);
    if (status >= 0 && flags & execute) status = NtFlushInstructionCache(current_process(), base, size);
    return status;
}

extern "C" std::size_t wasmtime_page_size() { return wani::host::host_page_bytes; }

extern "C" std::int32_t wasmtime_register_unwind(const unsigned char* text, RUNTIME_FUNCTION* table, std::size_t bytes)
{
    if (bytes % sizeof(*table) || bytes / sizeof(*table) > UINT32_MAX) return STATUS_INVALID_PARAMETER;
    return RtlAddFunctionTable(table, static_cast<DWORD>(bytes / sizeof(*table)),
        reinterpret_cast<DWORD64>(text)) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

extern "C" void wasmtime_unregister_unwind(RUNTIME_FUNCTION* table)
{
    if (!RtlDeleteFunctionTable(table)) wani_engine_abort();
}

extern "C" std::int32_t wasmtime_init_traps(TrapHandler handler)
{
    if (trap_handler) return 0;
    trap_handler = handler;
    if (!RtlAddVectoredExceptionHandler(1, handle_exception)) __fastfail(7);
    return 0;
}

extern "C" std::int32_t wasmtime_memory_image_new(const void*, std::size_t, void** image)
{
    *image = nullptr;
    return 0;
}

extern "C" std::int32_t wasmtime_memory_image_map_at(void*, void*, std::size_t) { wani_engine_abort(); }
extern "C" void wasmtime_memory_image_free(void*) { wani_engine_abort(); }

extern "C" void* wasmtime_tls_get(std::size_t)
{
    void* value = nullptr;
    RtlFlsGetValue(tls_slot, &value);
    return value;
}

extern "C" void wasmtime_tls_set(std::size_t, void* value)
{
    if (RtlFlsSetValue(tls_slot, value) < 0) __fastfail(7);
}
#endif

extern "C" void wasmtime_sync_lock_free(SRWLOCK*) {}
extern "C" void wasmtime_sync_lock_acquire(SRWLOCK* lock) { RtlAcquireSRWLockExclusive(lock); }
extern "C" void wasmtime_sync_lock_release(SRWLOCK* lock) { RtlReleaseSRWLockExclusive(lock); }
extern "C" void wasmtime_sync_rwlock_read(SRWLOCK* lock) { RtlAcquireSRWLockShared(lock); }
extern "C" void wasmtime_sync_rwlock_read_release(SRWLOCK* lock) { RtlReleaseSRWLockShared(lock); }
extern "C" void wasmtime_sync_rwlock_write(SRWLOCK* lock) { RtlAcquireSRWLockExclusive(lock); }
extern "C" void wasmtime_sync_rwlock_write_release(SRWLOCK* lock) { RtlReleaseSRWLockExclusive(lock); }
extern "C" void wasmtime_sync_rwlock_free(SRWLOCK*) {}
