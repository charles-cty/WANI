// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include "common/guest_abi.h"

extern "C" uint32_t wani_thread_start(wani_thread_entry function, uintptr_t argument);

extern "C" unsigned long _tls_index;
extern "C" void* wani_native_tls_base()
{
    auto modules = reinterpret_cast<void**>(__readgsqword(0x58));
    return modules[_tls_index];
}

namespace {
struct Thread {
    HANDLE handle;
    uint32_t id;
    wani_thread_entry function;
    uintptr_t argument;
};

SRWLOCK lock = SRWLOCK_INIT;
Thread threads[33]; // 32 application threads and one console dispatcher.
thread_local uint32_t current_id = 1;
uint32_t next_id = 2;

struct Guard {
    Guard() { AcquireSRWLockExclusive(&lock); }
    ~Guard() { ReleaseSRWLockExclusive(&lock); }
};

Thread* find(uint32_t id)
{
    for (auto& thread : threads)
        if (thread.handle && thread.id == id) return &thread;
    return nullptr;
}

DWORD WINAPI start(void* context)
{
    // The guest can release the last reference as soon as the routine completes.
    const auto* thread = static_cast<Thread*>(context);
    current_id = thread->id;
    return wani_thread_start(thread->function, thread->argument);
}

uint32_t spawn(wani_thread_entry function, uintptr_t argument, uint32_t* id, bool suspended, bool control)
{
    Guard guard;
    if (!function || next_id >= 0x3ffffff0) return STATUS_INVALID_PARAMETER;
    for (unsigned i = control ? 32 : 0; i < (control ? 33u : 32u); ++i) {
        auto& thread = threads[i];
        if (thread.handle) continue;
        thread = {nullptr, next_id++, function, argument};
        thread.handle = CreateThread(nullptr, 0, start, &thread, suspended ? CREATE_SUSPENDED : 0, nullptr);
        if (!thread.handle) return STATUS_NO_MEMORY;
        *id = thread.id;
        return 0;
    }
    return STATUS_QUOTA_EXCEEDED;
}
}

extern "C" uint32_t wani_thread_spawn(wani_thread_entry fn, uintptr_t arg, uint32_t* id)
{
    return spawn(fn, arg, id, false, false);
}

extern "C" uint32_t wani_thread_spawn_suspended(wani_thread_entry fn, uintptr_t arg, uint32_t* id)
{
    return spawn(fn, arg, id, true, false);
}

extern "C" uint32_t wani_event_start(wani_thread_entry fn, uint32_t* id)
{
    return spawn(fn, 0, id, false, true);
}

extern "C" uint32_t wani_thread_id(uint32_t* id)
{
    *id = current_id;
    return 0;
}

extern "C" void wani_thread_stack_bounds(wani_stack_bounds* bounds)
{
    const auto tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
    MEMORY_BASIC_INFORMATION pages{};
    VirtualQuery(tib->StackLimit, &pages, sizeof(pages));
    *bounds = {reinterpret_cast<uintptr_t>(pages.AllocationBase), reinterpret_cast<uintptr_t>(tib->StackLimit),
        reinterpret_cast<uintptr_t>(tib->StackBase)};
}

extern "C" uint32_t wani_thread_resume(uint32_t id, uint32_t* previous)
{
    Guard guard;
    auto* thread = find(id);
    if (!thread) return STATUS_INVALID_HANDLE;
    *previous = ResumeThread(thread->handle);
    return *previous == UINT32_MAX ? STATUS_UNSUCCESSFUL : 0;
}

extern "C" uint32_t wani_thread_close(uint32_t id)
{
    Guard guard;
    auto* thread = find(id);
    if (!thread) return STATUS_INVALID_HANDLE;
    CloseHandle(thread->handle);
    *thread = {};
    return 0;
}

extern "C" uint32_t wani_thread_wait(uint32_t id, uint32_t timed, int64_t ticks)
{
    HANDLE handle;
    {
        Guard guard;
        auto* thread = find(id);
        if (!thread || !DuplicateHandle(GetCurrentProcess(), thread->handle, GetCurrentProcess(), &handle,
                SYNCHRONIZE, FALSE, 0)) return STATUS_INVALID_HANDLE;
    }
    LARGE_INTEGER timeout{};
    timeout.QuadPart = ticks;
    const auto status = NtWaitForSingleObject(handle, FALSE, timed ? &timeout : nullptr);
    CloseHandle(handle);
    return status;
}

extern "C" uint32_t wani_thread_exit_code(uint32_t id, uint32_t* code)
{
    Guard guard;
    auto* thread = find(id);
    DWORD result;
    if (!thread || !GetExitCodeThread(thread->handle, &result)) return STATUS_INVALID_HANDLE;
    *code = result;
    return 0;
}

extern "C" uint32_t wani_thread_join(uint32_t id, uint32_t* code)
{
    if (const auto status = wani_thread_wait(id, 0, 0)) return status;
    if (const auto status = wani_thread_exit_code(id, code)) return status;
    return wani_thread_close(id);
}

extern "C" uint32_t wani_thread_priority(uint32_t id, uint32_t set, int32_t* priority)
{
    Guard guard;
    auto* thread = find(id);
    HANDLE handle = thread ? thread->handle : id == current_id ? GetCurrentThread() : nullptr;
    if (!handle) return STATUS_INVALID_HANDLE;
    if (set) return SetThreadPriority(handle, *priority) ? 0 : STATUS_INVALID_PARAMETER;
    *priority = GetThreadPriority(handle);
    return *priority == THREAD_PRIORITY_ERROR_RETURN ? STATUS_UNSUCCESSFUL : 0;
}

extern "C" void wani_thread_exit(uint32_t code) { ExitThread(code); }
extern "C" uint32_t wani_process_exit_prepare() { return STATUS_NOT_SUPPORTED; }
