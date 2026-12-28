// SPDX-License-Identifier: Apache-2.0
#include "host/worker.hpp"
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <stdlib.h>
#include <string.h>

extern "C" {
__declspec(dllimport) void NTAPI RtlAcquireSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) void NTAPI RtlReleaseSRWLockExclusive(PSRWLOCK);
__declspec(dllimport) NTSTATUS NTAPI NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
__declspec(dllimport) NTSTATUS NTAPI NtAlertThread(HANDLE);
__declspec(dllimport) NTSTATUS NTAPI NtTestAlert();
__declspec(dllimport) NTSTATUS NTAPI NtDelayExecution(BOOLEAN, const LARGE_INTEGER*);
__declspec(dllimport) NTSTATUS NTAPI NtWaitForMultipleObjects(ULONG, HANDLE*, ULONG, BOOLEAN, const LARGE_INTEGER*);
__declspec(dllimport) NTSTATUS NTAPI NtSignalAndWaitForSingleObject(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER*);
__declspec(dllimport) NTSTATUS NTAPI NtCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
__declspec(dllimport) NTSTATUS NTAPI NtSetEvent(HANDLE, PLONG);
__declspec(dllimport) NTSTATUS NTAPI NtResetEvent(HANDLE, PLONG);
__declspec(dllimport) NTSTATUS NTAPI NtQueryEvent(HANDLE, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtQuerySemaphore(HANDLE, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtReleaseSemaphore(HANDLE, LONG, PLONG);
__declspec(dllimport) NTSTATUS NTAPI NtQueryMutant(HANDLE, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) NTSTATUS NTAPI NtReleaseMutant(HANDLE, PLONG);
__declspec(dllimport) NTSTATUS NTAPI NtSetTimer(HANDLE, PLARGE_INTEGER, PVOID, PVOID, BOOLEAN, LONG, PBOOLEAN);
__declspec(dllimport) NTSTATUS NTAPI NtCancelTimer(HANDLE, PBOOLEAN);
}

namespace wani::host {
namespace {
SRWLOCK lock = SRWLOCK_INIT;
struct Guard {
    Guard() { RtlAcquireSRWLockExclusive(&lock); }
    ~Guard() { RtlReleaseSRWLockExclusive(&lock); }
};
struct Entry {
    Entry* next;
    wani_wait_target target;
    HANDLE handle;
    unsigned kind, grants, pins;
};
Entry* table[256];
unsigned io_count;
// A distinct permanently signaled handle per position also permits WaitAll
// on several synchronous files. Populate the cache only for mixed waits.
HANDLE ready_files[WANI_WAIT_MAX];

Entry** find(wani_wait_target target)
{
    auto link = &table[(target.id ^ (target.id >> 8)) % 256];
    while (*link && ((*link)->target.id != target.id || (*link)->target.type != target.type))
        link = &(*link)->next;
    return link;
}

void release(Entry* entry)
{
    if (!entry->grants && !entry->pins) {
        NtClose(entry->handle);
        free(entry);
    }
}

void erase(Entry** link)
{
    Entry* entry = *link;
    *link = entry->next;
    entry->grants = 0;
    release(entry);
}

// Pin under the table lock, then release it before entering the dispatcher.
// A retired entry can outlive its slot while another thread reopens the name.
struct Pins {
    Entry* items[WANI_WAIT_MAX + 1];
    unsigned used = 0;
    Entry* pin(wani_wait_target target)
    {
        auto entry = *find(target);
        if (entry) {
            ++entry->pins;
            items[used++] = entry;
        }
        return entry;
    }
    ~Pins()
    {
        Guard guard;
        while (used) {
            auto entry = items[--used];
            --entry->pins;
            release(entry);
        }
    }
};

// Guest callbacks run only after the NT wait returns. Publish the pending
// bit and register the waiter under the same lock to close the enqueue race.
struct Alert {
    unsigned id;
    bool pending;
    HANDLE waiter;
};
Alert alerts[256 + 34]; // guest APC capacity plus live threads
Alert* alert_for(unsigned id)
{
    Alert* empty = nullptr;
    for (auto& item : alerts) {
        if (item.id == id) return &item;
        if (!item.id) empty = &item;
    }
    return empty;
}
struct Registration {
    Alert* slot = nullptr;
    ~Registration()
    {
        if (!slot) return;
        {
            Guard guard;
            NtClose(slot->waiter);
            slot->waiter = nullptr;
            if (!slot->pending) slot->id = 0;
        }
        // An alert can race a successful acquisition before deregistration.
        // Clear that native alert. The guest pending bit survives until drain.
        NtTestAlert();
    }
};
}

std::uint32_t adopt_wait(wani_wait_target target, std::uint32_t kind, std::uint64_t value)
{
    Guard guard;
    auto link = find(target);
    HANDLE handle = reinterpret_cast<HANDLE>(value);
    if (*link) {
        if (handle) NtClose(handle);
        if ((*link)->kind != kind || target.type != WANI_TARGET_OBJECT) return WANI_STATUS_INVALID_PARAMETER;
        ++(*link)->grants;
        return 0;
    }
    if (!handle) return WANI_STATUS_INVALID_HANDLE;
    auto entry = static_cast<Entry*>(calloc(1, sizeof(Entry)));
    if (!entry) { NtClose(handle); return static_cast<std::uint32_t>(STATUS_NO_MEMORY); }
    *entry = {nullptr, target, handle, kind, 1, 0};
    *link = entry;
    return 0;
}

void close_wait(wani_wait_target target)
{
    Guard guard;
    auto link = find(target);
    if (*link && !--(*link)->grants) erase(link);
}

std::uint32_t wait_io(std::uint32_t id, std::uint32_t action)
{
    if (!id || action < WANI_IO_BUSY || action > WANI_IO_DESTROY) return WANI_STATUS_INVALID_PARAMETER;
    const wani_wait_target target{WANI_TARGET_IO, id};
    Guard guard;
    auto link = find(target);
    if (action == WANI_IO_DESTROY) {
        if (!*link) return WANI_STATUS_INVALID_HANDLE;
        --io_count;
        erase(link);
        return 0;
    }
    if (*link) return action == WANI_IO_BUSY ? NtResetEvent((*link)->handle, nullptr) :
        NtSetEvent((*link)->handle, nullptr);
    if (io_count >= 4096) return WANI_STATUS_QUOTA_EXCEEDED;
    HANDLE handle;
    auto status = NtCreateEvent(&handle, SYNCHRONIZE | EVENT_MODIFY_STATE, nullptr, 0, action == WANI_IO_READY);
    if (status < 0) return status;
    auto entry = static_cast<Entry*>(calloc(1, sizeof(Entry)));
    if (!entry) { NtClose(handle); return static_cast<std::uint32_t>(STATUS_NO_MEMORY); }
    ++io_count;
    *entry = {nullptr, target, handle, 0, 1, 0};
    *link = entry;
    return 0;
}

std::uint32_t wait_alert(std::uint32_t thread, std::uint32_t pending)
{
    if (!thread || pending > 1) return WANI_STATUS_INVALID_PARAMETER;
    Guard guard;
    auto slot = alert_for(thread);
    if (!slot) return WANI_STATUS_QUOTA_EXCEEDED;
    slot->pending = pending != 0;
    slot->id = pending || slot->waiter ? thread : 0;
    if (pending && slot->waiter) {
        const auto status = NtAlertThread(slot->waiter);
        if (status < 0) return status;
    }
    return 0;
}

std::uint32_t objects_wait(const wani_wait_target* signal, const wani_wait_target* targets,
    std::uint32_t count, std::uint32_t flags, std::int64_t ticks, std::uint32_t thread)
{
    const BOOLEAN alertable = (flags & WANI_WAIT_ALERTABLE) != 0;
    if (count > WANI_WAIT_MAX || (!count && !alertable) || !thread ||
        (flags & ~(WANI_WAIT_ALL | WANI_WAIT_ALERTABLE | WANI_WAIT_INFINITE)) ||
        (signal && (signal->type != WANI_TARGET_OBJECT || count != 1 || flags & WANI_WAIT_ALL)))
        return WANI_STATUS_INVALID_PARAMETER;
    Pins pins;
    Registration registration;
    HANDLE handles[WANI_WAIT_MAX];
    HANDLE source = nullptr;
    {
        Guard guard;
        if (signal) {
            const auto entry = pins.pin(*signal);
            if (!entry) return WANI_STATUS_INVALID_HANDLE;
            if (entry->kind == WANI_TIMER_CREATE) return static_cast<std::uint32_t>(STATUS_OBJECT_TYPE_MISMATCH);
            source = entry->handle;
        }
        for (unsigned i = 0; i < count; ++i) {
            for (unsigned j = 0; j < i; ++j)
                if (targets[j].type == targets[i].type && targets[j].id == targets[i].id)
                    return WANI_STATUS_INVALID_PARAMETER;
            if (targets[i].type == WANI_TARGET_READY) {
                if (!ready_files[i]) {
                    const auto status = NtCreateEvent(&ready_files[i], SYNCHRONIZE, nullptr, 0, TRUE);
                    if (status < 0) return status;
                }
                handles[i] = ready_files[i];
            } else {
                auto entry = pins.pin(targets[i]);
                if (!entry) return WANI_STATUS_INVALID_HANDLE;
                handles[i] = entry->handle;
            }
        }
        if (alertable) {
            auto slot = alert_for(thread);
            if (!slot || slot->waiter) return WANI_STATUS_QUOTA_EXCEEDED;
            if (slot->pending && !source) return STATUS_USER_APC;
            constexpr ACCESS_MASK thread_alert = 0x0004;
            const auto process = reinterpret_cast<HANDLE>(-1);
            const auto status = NtDuplicateObject(process, reinterpret_cast<HANDLE>(-2),
                process, &slot->waiter, thread_alert, 0, 0);
            if (status < 0) return status;
            slot->id = thread;
            registration.slot = slot;
            if (slot->pending) {
                const auto alerted = NtAlertThread(slot->waiter);
                if (alerted < 0) return alerted;
            }
        }
    }
    LARGE_INTEGER interval{};
    interval.QuadPart = ticks;
    const auto timeout = flags & WANI_WAIT_INFINITE ? nullptr : &interval;
    NTSTATUS status;
    if (source) status = NtSignalAndWaitForSingleObject(source, handles[0], alertable, timeout);
    else if (!count) {
        interval.QuadPart = timeout ? ticks : -INT64_MAX;
        status = NtDelayExecution(TRUE, &interval);
    } else if (count == 1) status = NtWaitForSingleObject(handles[0], alertable, timeout);
    else status = NtWaitForMultipleObjects(count, handles, flags & WANI_WAIT_ALL ? 0 : 1, alertable, timeout);
    return status == STATUS_ALERTED ? STATUS_USER_APC : status;
}

std::uint32_t sync_operation(const wani_object_request& request, const void* payload, wani_object_state& state)
{
    const auto op = request.operation;
    if (!request.thread || (request.flags && op != WANI_SEMAPHORE_RELEASE) ||
        request.name_bytes != (op == WANI_TIMER_SET ? sizeof(wani_timer_setting) : 0))
        return WANI_STATUS_INVALID_PARAMETER;
    Pins pins;
    Entry* entry;
    {
        Guard guard;
        entry = pins.pin({WANI_TARGET_OBJECT, request.object});
    }
    if (!entry) return WANI_STATUS_INVALID_HANDLE;
    const auto kind = op >= WANI_TIMER_SET ? WANI_TIMER_CREATE : op >= WANI_SEMAPHORE_QUERY ?
        WANI_SEMAPHORE_CREATE : op >= WANI_EVENT_QUERY ? WANI_EVENT_CREATE : WANI_MUTANT_CREATE;
    if (entry->kind != kind) return static_cast<std::uint32_t>(STATUS_OBJECT_TYPE_MISMATCH);
    HANDLE handle = entry->handle;
    LONG previous = 0;
    BOOLEAN active = FALSE;
    NTSTATUS status;
    state = {request.object, 0, 0, 0};
    switch (op) {
    case WANI_EVENT_QUERY: {
        struct { LONG type, state; } info{};
        status = NtQueryEvent(handle, 0, &info, sizeof(info), nullptr);
        state.flags = info.type == 0;
        previous = info.state;
        break;
    }
    case WANI_SEMAPHORE_QUERY: {
        struct { LONG count, maximum; } info{};
        status = NtQuerySemaphore(handle, 0, &info, sizeof(info), nullptr);
        state.flags = info.maximum;
        previous = info.count;
        break;
    }
    case WANI_MUTANT_QUERY: {
        struct { LONG count; BOOLEAN owned, abandoned; } info{};
        status = NtQueryMutant(handle, 0, &info, sizeof(info), nullptr);
        state.flags = info.owned;
        state.abandoned = info.abandoned;
        previous = info.count;
        break;
    }
    case WANI_EVENT_SET: status = NtSetEvent(handle, &previous); break;
    case WANI_EVENT_RESET: status = NtResetEvent(handle, &previous); break;
    case WANI_SEMAPHORE_RELEASE: status = NtReleaseSemaphore(handle, request.flags, &previous); break;
    case WANI_MUTANT_RELEASE: status = NtReleaseMutant(handle, &previous); break;
    case WANI_TIMER_SET: {
        wani_timer_setting setting;
        memcpy(&setting, payload, sizeof(setting));
        if (setting.period < 0 || setting.period > INT64_C(10000) * INT32_MAX) return WANI_STATUS_INVALID_PARAMETER;
        LARGE_INTEGER due{};
        due.QuadPart = setting.due;
        status = NtSetTimer(handle, &due, nullptr, nullptr, FALSE,
            static_cast<LONG>((setting.period + 9999) / 10000), &active);
        state.flags = active;
        break;
    }
    case WANI_TIMER_CANCEL:
        status = NtCancelTimer(handle, &active);
        state.flags = active;
        break;
    default: return WANI_STATUS_INVALID_PARAMETER;
    }
    state.count = previous;
    return status;
}
}
