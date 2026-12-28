// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include "host/worker.hpp"
#include "native_context.hpp"
#include "native_pe.hpp"



extern "C" void* wani_native_tls_base()
{
    return wani::host::native::pe_tls_base();
}

namespace {
struct Thread {
    HANDLE handle;
    uint32_t id;
    wani_thread_entry function;
    uintptr_t argument;
    bool closed;
    void* environment = nullptr;
};

SRWLOCK lock = SRWLOCK_INIT;
Thread primary;
Thread threads[33]; // 32 application threads and one console dispatcher.
thread_local uint32_t current_id = 1;
uint32_t next_id = 2;

struct Guard {
    Guard() { AcquireSRWLockExclusive(&lock); }
    ~Guard() { ReleaseSRWLockExclusive(&lock); }
};

Thread* find(uint32_t id)
{
    if (id == 1) return &primary;
    for (auto& thread : threads)
        if (thread.handle && !thread.closed && thread.id == id) return &thread;
    return nullptr;
}

DWORD WINAPI start(void* context)
{
    // The guest can release the last reference as soon as the routine completes.
    Thread startup;
    { Guard guard; startup = *static_cast<Thread*>(context); }
    current_id = startup.id;
    const auto function = startup.function;
    const auto argument = startup.argument;
    wani::host::native::pe_thread_enter();
    uint32_t result;
    {
        const wani::host::native::GuestScope guest;
        result = wani::host::native::pe_start_thread(function, argument);
    }
    wani::host::native::pe_thread_leave();
    return result;
}

uint32_t spawn(wani_thread_entry function, uintptr_t argument, uint32_t* id, bool suspended, bool control)
{
    Guard guard;
    if (!function || next_id >= 0x3ffffff0) return STATUS_INVALID_PARAMETER;
    for (unsigned i = control ? 32 : 0; i < (control ? 33u : 32u); ++i) {
        auto& thread = threads[i];
        if (thread.handle && thread.closed && WaitForSingleObject(thread.handle, 0) == WAIT_OBJECT_0) {
            CloseHandle(thread.handle);
            thread = {};
        }
        if (thread.handle) continue;
        thread = {nullptr, next_id++, function, argument, false};
        thread.handle = CreateThread(nullptr, 0, start, &thread, CREATE_SUSPENDED, nullptr);
        if (!thread.handle) return STATUS_NO_MEMORY;
        HANDLE wait_handle = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), thread.handle, GetCurrentProcess(), &wait_handle,
            SYNCHRONIZE, FALSE, 0)) {
            TerminateThread(thread.handle, STATUS_NO_MEMORY);
            CloseHandle(thread.handle);
            thread = {};
            return STATUS_NO_MEMORY;
        }
        if (wani::host::adopt_wait({WANI_TARGET_THREAD, thread.id}, 0, reinterpret_cast<uintptr_t>(wait_handle)))
            __fastfail(7);
        *id = thread.id;
        if (!suspended && ResumeThread(thread.handle) == UINT32_MAX) __fastfail(7);
        return 0;
    }
    return STATUS_QUOTA_EXCEEDED;
}
}

extern "C" bool wani_native_init_threads()
{
    const wani::host::native::HostScope host;
    const auto process = GetCurrentProcess();
    if (!DuplicateHandle(process, GetCurrentThread(), process, &primary.handle,
        SYNCHRONIZE | THREAD_QUERY_INFORMATION | THREAD_SET_INFORMATION, FALSE, 0)) return false;
    primary.id = 1;
    return !wani::host::adopt_wait({WANI_TARGET_THREAD, primary.id}, 0, reinterpret_cast<uintptr_t>(primary.handle));
}

extern "C" uint32_t wani_thread_spawn(wani_thread_entry fn, uintptr_t arg, uint32_t* id)
{
    const wani::host::native::HostScope host;
    return spawn(fn, arg, id, false, false);
}

extern "C" uint32_t wani_thread_spawn_suspended(wani_thread_entry fn, uintptr_t arg, uint32_t* id)
{
    const wani::host::native::HostScope host;
    return spawn(fn, arg, id, true, false);
}

extern "C" uint32_t wani_event_start(wani_thread_entry fn, uint32_t* id)
{
    const wani::host::native::HostScope host;
    return spawn(fn, 0, id, false, true);
}

extern "C" uint32_t wani_thread_id(uint32_t* id)
{
    const wani::host::native::HostScope host;
    *id = current_id;
    return 0;
}

extern "C" void wani_thread_stack_bounds(wani_stack_bounds* bounds)
{
    const wani::host::native::HostScope host;
    const auto tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
    MEMORY_BASIC_INFORMATION pages{};
    VirtualQuery(tib->StackLimit, &pages, sizeof(pages));
    *bounds = {reinterpret_cast<uintptr_t>(pages.AllocationBase), reinterpret_cast<uintptr_t>(tib->StackLimit),
        reinterpret_cast<uintptr_t>(tib->StackBase)};
}

extern "C" uint32_t wani_thread_resume(uint32_t id, uint32_t* previous)
{
    const wani::host::native::HostScope host;
    Guard guard;
    auto* thread = find(id);
    if (!thread) return STATUS_INVALID_HANDLE;
    *previous = ResumeThread(thread->handle);
    return *previous == UINT32_MAX ? STATUS_UNSUCCESSFUL : 0;
}

extern "C" uint32_t wani_thread_close(uint32_t id)
{
    const wani::host::native::HostScope host;
    if (id == 1) return 0;
    Guard guard;
    auto* thread = find(id);
    if (!thread) return STATUS_INVALID_HANDLE;
    wani::host::close_wait({WANI_TARGET_THREAD, id});
    thread->closed = true;
    return 0;
}

extern "C" uint32_t wani_thread_wait(uint32_t id, uint32_t timed, int64_t ticks)
{
    const wani::host::native::HostScope host;
    const wani_wait_target target{WANI_TARGET_THREAD, id};
    return wani::host::objects_wait(nullptr, &target, 1, timed ? 0 : WANI_WAIT_INFINITE, ticks, current_id);
}

extern "C" uint32_t wani_thread_exit_code(uint32_t id, uint32_t* code)
{
    const wani::host::native::HostScope host;
    Guard guard;
    auto* thread = find(id);
    DWORD result;
    if (!thread || !GetExitCodeThread(thread->handle, &result)) return STATUS_INVALID_HANDLE;
    *code = result;
    return 0;
}

extern "C" uint32_t wani_thread_join(uint32_t id, uint32_t* code)
{
    const wani::host::native::HostScope host;
    if (const auto status = wani_thread_wait(id, 0, 0)) return status;
    if (const auto status = wani_thread_exit_code(id, code)) return status;
    return wani_thread_close(id);
}

extern "C" uint32_t wani_thread_priority(uint32_t id, uint32_t set, int32_t* priority)
{
    const wani::host::native::HostScope host;
    Guard guard;
    auto* thread = find(id);
    HANDLE handle = thread ? thread->handle : id == current_id ? GetCurrentThread() : nullptr;
    if (!handle) return STATUS_INVALID_HANDLE;
    if (set) return SetThreadPriority(handle, *priority) ? 0 : STATUS_INVALID_PARAMETER;
    *priority = GetThreadPriority(handle);
    return *priority == THREAD_PRIORITY_ERROR_RETURN ? STATUS_UNSUCCESSFUL : 0;
}

extern "C" void wani_thread_exit(uint32_t code)
{
    const wani::host::native::HostScope host;
    wani::host::native::pe_thread_leave();
    ExitThread(code);
}
extern "C" uint32_t wani_process_exit_prepare() { return STATUS_NOT_SUPPORTED; }

extern "C" void* wani_native_thread_environment(uint32_t id)
{
    const wani::host::native::HostScope host;
    Guard guard;
    if (!id) id = current_id;
    if (id == 1) return primary.environment;
    for (const auto& thread : threads)
        if (thread.handle && thread.id == id) return thread.environment;
    return nullptr;
}
extern "C" void wani_native_set_thread_environment(uint32_t id, void* environment)
{
    const wani::host::native::HostScope host;
    Guard guard;
    auto* thread = find(id);
    if (!thread) __fastfail(7);
    thread->environment = environment;
}
