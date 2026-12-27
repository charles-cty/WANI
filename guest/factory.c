/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"
#include "pe.h"

enum { release_worker = 1, wait_worker = 2, set_information = 4, worker_ready = 16, max_workers = 8 };

enum {
    factory_idle_timeout = 2, factory_binding_count, factory_minimum, factory_maximum, factory_paused,
    factory_flags = 13, factory_soft_maximum
};

typedef struct {
    ULONG id, references, active, maximum, minimum, soft_maximum;
    ULONG bindings, flags;
    BOOL closing;
    LONGLONG idle;
    HANDLE port;
    PRTL_THREAD_START_ROUTINE start;
    void* argument;
    uint64_t address;
    wani_pe_control_executor executor;
} Factory;

static WaniMutex mutex;
static Factory factories[8];
static ULONG serial;
static _Thread_local Factory* current;
static _Thread_local BOOL ready;

/* Handle operations can acquire this mutex. Release it before calling any handle API. */
static void drop(Factory* factory)
{
    HANDLE port = NULL;
    wani_mutex_lock(&mutex);
    if (!--factory->references) {
        port = factory->port;
        factory->id = 0;
    }
    wani_mutex_unlock(&mutex);
    if (port) NtClose(port);
}

static NTSTATUS acquire(HANDLE handle, ACCESS_MASK right, Factory** out)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_FACTORY, right, &id);
    if (status) return status;
    wani_mutex_lock(&mutex);
    for (Factory* f = factories; f != factories + ARRAYSIZE(factories); ++f) {
        if (f->id != id || f->closing) continue;
        ++f->references;
        *out = f;
        wani_mutex_unlock(&mutex);
        return STATUS_SUCCESS;
    }
    wani_mutex_unlock(&mutex);
    return STATUS_INVALID_HANDLE;
}

void wani_factory_close(uint32_t id)
{
    wani_mutex_lock(&mutex);
    for (Factory* f = factories; f != factories + ARRAYSIZE(factories); ++f) {
        if (f->id != id) continue;
        f->closing = TRUE;
        wani_mutex_unlock(&mutex);
        drop(f);
        return;
    }
    __builtin_trap();
}

static NTSTATUS allocate_factory(const void* context, uint32_t* id)
{
    wani_mutex_lock(&mutex);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* guard = &mutex;
    if (serial == UINT32_MAX) return STATUS_QUOTA_EXCEEDED;
    for (Factory* f = factories; f != factories + ARRAYSIZE(factories); ++f) {
        if (f->id) continue;
        *f = *(const Factory*)context;
        *id = f->id = ++serial;
        return STATUS_SUCCESS;
    }
    return STATUS_QUOTA_EXCEEDED;
}

NTSTATUS wani_create_factory(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    HANDLE port, HANDLE process, PRTL_THREAD_START_ROUTINE start, void* argument, ULONG maximum,
    SIZE_T reserve, SIZE_T commit, uint64_t address, const wani_pe_control_executor* executor)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (!start && (!address || !executor || !executor->worker)) return STATUS_INVALID_PARAMETER;
    if (attributes || reserve > 65536 || commit > 65536 || (reserve && commit > reserve))
        return STATUS_NOT_SUPPORTED;
    NTSTATUS status = wani_check_process_access(process, PROCESS_CREATE_THREAD);
    uint32_t id;
    if (!status) status = wani_object_id(port, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &id);
    if (status) return status;
    Factory options = {.references = 1, .start = start, .address = address, .argument = argument,
        .maximum = maximum ? min(maximum, max_workers) : max_workers};
    if (executor) options.executor = *executor;
    status = NtDuplicateObject(GetCurrentProcess(), port, GetCurrentProcess(), &options.port, 0, 0, DUPLICATE_SAME_ACCESS);
    if (status) return status;
    status = wani_create_object(WANI_OBJECT_FACTORY, 0, access, 0, allocate_factory, &options, NULL, result);
    if (status) NtClose(options.port);
    return status;
}

NTSTATUS WINAPI NtCreateWorkerFactory(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    HANDLE port, HANDLE process, PRTL_THREAD_START_ROUTINE start, void* argument, ULONG maximum,
    SIZE_T reserve, SIZE_T commit)
{
    return wani_create_factory(result, access, attributes, port, process, start, argument, maximum, reserve, commit, 0, NULL);
}

static void finish(Factory* f)
{
    wani_mutex_lock(&mutex);
    --f->active;
    wani_mutex_unlock(&mutex);
    drop(f);
}

static DWORD WINAPI run_worker(void* context)
{
    Factory* f = current = context;
    if (f->start) f->start(f->argument);
    else f->executor.worker(f->executor.context, f->address, (uintptr_t)f->argument);
    return 0;
}

static NTSTATUS launch(Factory* f, BOOL explicit_release)
{
    wani_mutex_lock(&mutex);
    ULONG remaining = explicit_release ? 1 : f->minimum > f->active ? f->minimum - f->active : 0;
    wani_mutex_unlock(&mutex);
    while (remaining--) {
        wani_mutex_lock(&mutex);
        ULONG limit = f->maximum;
        if (f->soft_maximum) limit = min(limit, max(f->minimum, f->soft_maximum));
        if (f->closing || f->active >= (explicit_release ? limit : f->minimum)) {
            NTSTATUS status = f->closing ? STATUS_INVALID_HANDLE :
                !explicit_release ? STATUS_SUCCESS : STATUS_QUOTA_EXCEEDED;
            wani_mutex_unlock(&mutex);
            return status;
        }
        ++f->active;
        ++f->references;
        wani_mutex_unlock(&mutex);
        HANDLE worker = CreateThread(NULL, 0, run_worker, f, 0, NULL);
        if (!worker) { finish(f); return STATUS_INSUFFICIENT_RESOURCES; }
        NtClose(worker);
    }
    return STATUS_SUCCESS;
}

/* Normal returns and ExitThread both pass through thread teardown. */
void wani_factory_detach(void)
{
    Factory* f = current;
    if (!f) return;
    current = NULL;
    wani_mutex_lock(&mutex);
    --f->active;
    BOOL replace = !f->closing && f->active < f->minimum;
    wani_mutex_unlock(&mutex);
    if (replace) launch(f, FALSE);
    drop(f);
}

NTSTATUS WINAPI NtReleaseWorkerFactoryWorker(HANDLE handle)
{
    Factory* f;
    NTSTATUS status = acquire(handle, release_worker, &f);
    if (status) return status;
    status = launch(f, TRUE);
    drop(f);
    return status;
}

NTSTATUS WINAPI NtSetInformationWorkerFactory(HANDLE handle, ULONG kind, void* data, ULONG size)
{
    if (kind == factory_paused) return STATUS_NOT_IMPLEMENTED;
    if ((kind < factory_idle_timeout || kind > factory_maximum) && kind != factory_flags &&
        kind != factory_soft_maximum) return STATUS_INVALID_INFO_CLASS;
    if (size != (kind == factory_idle_timeout ? sizeof(LONGLONG) : sizeof(ULONG)))
        return STATUS_INFO_LENGTH_MISMATCH;
    if (!data) return STATUS_ACCESS_VIOLATION;
    LONGLONG value = 0;
    memcpy(&value, data, size);
    Factory* f;
    NTSTATUS status = acquire(handle, set_information, &f);
    if (status) return status;
    wani_mutex_lock(&mutex);
    switch (kind) {
    case factory_idle_timeout:
        if (value > 0) status = STATUS_INVALID_PARAMETER;
        else f->idle = value;
        break;
    case factory_binding_count:
        if (value) ++f->bindings;
        else if (f->bindings) --f->bindings;
        break;
    case factory_minimum:
        if (value > f->maximum) status = STATUS_INVALID_PARAMETER;
        else f->minimum = value;
        break;
    case factory_maximum:
        if (value < f->minimum) status = STATUS_INVALID_PARAMETER;
        else f->maximum = min(value, max_workers);
        break;
    case factory_flags:
        /* Retain the scheduling hints. Guest workers use the SDK scheduler. */
        f->flags = value;
        break;
    case factory_soft_maximum:
        f->soft_maximum = value;
        break;
    }
    wani_mutex_unlock(&mutex);
    if (!status && kind == factory_minimum) status = launch(f, FALSE);
    drop(f);
    return status;
}

NTSTATUS WINAPI NtWorkerFactoryWorkerReady(HANDLE handle)
{
    Factory* f;
    NTSTATUS status = acquire(handle, worker_ready, &f);
    if (status) return status;
    if (current != f || ready) status = STATUS_INVALID_PARAMETER;
    else ready = TRUE;
    drop(f);
    return status;
}

NTSTATUS WINAPI NtWaitForWorkViaWorkerFactory(HANDLE handle, FILE_IO_COMPLETION_INFORMATION* entries,
    ULONG capacity, ULONG* count, void* deferred)
{
    if (!entries || !count) return STATUS_ACCESS_VIOLATION;
    if (!capacity) return STATUS_INVALID_PARAMETER;
    Factory* f;
    NTSTATUS status = acquire(handle, wait_worker, &f);
    if (status) return status;
    if (current != f || !ready) { drop(f); return STATUS_INVALID_PARAMETER; }
    /* The worker holds a reference until detach, even if an APC calls ExitThread. */
    drop(f);
    *count = 0;
    if (deferred) {
        WANI_WORKER_FACTORY_DEFERRED_WORK work;
        memcpy(&work, deferred, sizeof(work));
        if (work.Flags) status = STATUS_NOT_SUPPORTED;
        else if (work.AlpcSendMessage)
            status = NtAlpcSendWaitReceivePort(work.AlpcSendMessagePort, work.AlpcSendMessageFlags,
                work.AlpcSendMessage, NULL, NULL, NULL, NULL, NULL);
        if (status) return status;
    }
    const uint64_t started = GetTickCount64();
    LARGE_INTEGER slice = {.QuadPart = -10000};
    for (;;) {
        wani_mutex_lock(&mutex);
        BOOL closing = f->closing;
        uint64_t timeout = f->active > f->minimum ? 0 - (uint64_t)f->idle : 0;
        wani_mutex_unlock(&mutex);
        if (closing) { status = STATUS_CANCELLED; break; }
        status = NtRemoveIoCompletionEx(f->port, entries, capacity, count, &slice, TRUE);
        if (status != STATUS_TIMEOUT || (timeout && (GetTickCount64() - started) * 10000 >= timeout)) break;
    }
    ready = FALSE;
    return status;
}
