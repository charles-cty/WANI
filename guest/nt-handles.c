/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

GuestHandle wani_nt_handles[4096];
/* The engine reserves ID 1 for the primary thread. Each running thread
 * retains a reference even after the last handle closes. */
static GuestObject primary_thread = {.id = 1, .type = WANI_OBJECT_THREAD, .references = 1};
static GuestObject* live_threads = &primary_thread;
/* Reserve the Win32 predefined HKEY values. */
uint32_t wani_nt_next_local_handle = WANI_LOCAL_HANDLE_BASE + 0x100;
RTL_CRITICAL_SECTION wani_nt_handles_lock = {.LockCount = -1};

RTL_CRITICAL_SECTION* wani_nt_lock_handles(void)
{
    RtlEnterCriticalSection(&wani_nt_handles_lock);
    return &wani_nt_handles_lock;
}

unsigned wani_nt_free_handle_slot(void)
{
    unsigned slot = 0;
    while (slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].id) ++slot;
    return slot;
}

unsigned wani_nt_find_handle(HANDLE handle)
{
    uint32_t id = (uint32_t)(uintptr_t)handle;
    for (unsigned slot = 0; slot < ARRAYSIZE(wani_nt_handles); ++slot)
        if (id && wani_nt_handles[slot].id == id) return slot;
    return ARRAYSIZE(wani_nt_handles);
}

unsigned wani_nt_find_file_handle(HANDLE handle)
{
    const unsigned slot = wani_nt_find_handle(handle);
    return slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].file ? slot : ARRAYSIZE(wani_nt_handles);
}

NTSTATUS wani_nt_open_local_handle(unsigned slot, USHORT kind, OBJECT_HANDLE_FLAG_INFORMATION flags,
    ACCESS_MASK access, HANDLE* result)
{
    if (slot == ARRAYSIZE(wani_nt_handles) || wani_nt_next_local_handle == WANI_SECTION_HANDLE_BASE)
        return STATUS_TOO_MANY_OPENED_FILES;
    /* OVERLAPPED.hEvent reserves bit zero to suppress completion packets. */
    const uint32_t id = wani_nt_next_local_handle;
    wani_nt_next_local_handle += 4;
    wani_nt_handles[slot] = (GuestHandle){id, NULL, flags, kind, access};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

NTSTATUS wani_create_object(WaniObjectType type, uint32_t subtype, ACCESS_MASK access, ULONG attributes,
    WaniObjectCreate create, const void* context, uint32_t* id, HANDLE* result)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_free_handle_slot();
    if (slot == ARRAYSIZE(wani_nt_handles) || wani_nt_next_local_handle == WANI_SECTION_HANDLE_BASE)
        return STATUS_TOO_MANY_OPENED_FILES;
    GuestObject* object = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*object));
    if (!object) return STATUS_NO_MEMORY;

    const NTSTATUS status = create(context, &object->id);
    if (status) {
        RtlFreeHeap(GetProcessHeap(), 0, object);
        return status;
    }
    object->type = type;
    object->subtype = subtype;
    object->references = 1;
    object->state = NULL;
    if (type == WANI_OBJECT_THREAD) {
        ++object->references;
        object->next_thread = live_threads;
        live_threads = object;
    }
    object->handle_count = 1;
    object->async = (WaniAsync){0};
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes & OBJ_INHERIT) != 0, FALSE};
    if (wani_nt_open_local_handle(slot, local_object, flags, access, result)) __builtin_trap();
    wani_nt_handles[slot].object = object;
    if (id) *id = object->id;
    return STATUS_SUCCESS;
}

static NTSTATUS named_section_id(const void* data, uint32_t* id)
{
    *id = *(const uint32_t*)data;
    return STATUS_SUCCESS;
}

NTSTATUS wani_open_named_section(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr,
    ULONG bytes, BOOL writable, BOOL create)
{
    if (!result || !attr || !attr->ObjectName) return STATUS_ACCESS_VIOLATION;
    if (attr->Length != sizeof(*attr) || !attr->ObjectName->Length || (attr->ObjectName->Length & 1))
        return STATUS_INVALID_PARAMETER;
    NTSTATUS root_status = wani_named_root(attr, create);
    if (root_status) return root_status;
    if (attr->SecurityDescriptor || attr->SecurityQualityOfService ||
        (attr->Attributes & ~(OBJ_OPENIF | OBJ_CASE_INSENSITIVE))) return STATUS_NOT_SUPPORTED;
    if (!attr->ObjectName->Buffer) return STATUS_ACCESS_VIOLATION;
    if (access == SECTION_ALL_ACCESS) access = STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE;
    struct { wani_object_request header; wani_named_section options; WCHAR name[WANI_MAX_PATH_BYTES / 2]; } request;
    const ULONG length = attr->ObjectName->Length;
    if (length > WANI_MAX_PATH_BYTES - sizeof(request.options)) return STATUS_NAME_TOO_LONG;
    ULONG flags = (create ? WANI_SECTION_NEW : 0) | (writable ? WANI_SECTION_WRITABLE : 0) |
        (create && (attr->Attributes & OBJ_OPENIF) ? WANI_SECTION_OPENIF : 0) |
        (attr->Attributes & OBJ_CASE_INSENSITIVE ? WANI_SECTION_INSENSITIVE : 0);
    request.header = (wani_object_request){WANI_SECTION_NAMED, 0, GetCurrentThreadId(), flags, sizeof(request.options) + length};
    request.options = (wani_named_section){bytes, access};
    memcpy(request.name, attr->ObjectName->Buffer, length);
    wani_object_state state;
    NTSTATUS status = (NTSTATUS)wani_object_service(&request, sizeof(request.header) + request.header.name_bytes, &state);
    if (status) return status;
    status = wani_create_object(WANI_OBJECT_SECTION, state.count, access, 0, named_section_id, &state.object, NULL, result);
    if (status) {
        wani_section_close(state.object);
        const wani_object_request close = {WANI_OBJECT_CLOSE, state.count, GetCurrentThreadId(), 0, 0};
        wani_object_service(&close, sizeof(close), &state);
    }
    return !status && create && state.flags ? STATUS_OBJECT_NAME_EXISTS : status;
}

NTSTATUS WINAPI NtOpenSection(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr)
{
    return wani_open_named_section(result, access, attr, 0, FALSE, FALSE);
}

NTSTATUS wani_object_id(HANDLE handle, WaniObjectType type, ACCESS_MASK required, uint32_t* id)
{
    return wani_object_info(handle, type, required, id, NULL, NULL);
}

NTSTATUS wani_object_info(HANDLE handle, WaniObjectType type, ACCESS_MASK required, uint32_t* id,
    ACCESS_MASK* access, uint32_t* subtype)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (!entry->object || entry->object->type != type) return STATUS_OBJECT_TYPE_MISMATCH;
    if ((entry->access & required) != required) return STATUS_ACCESS_DENIED;
    *id = entry->object->id;
    if (access) *access = entry->access;
    if (subtype) *subtype = entry->object->subtype;
    return STATUS_SUCCESS;
}

NTSTATUS wani_reference(HANDLE handle, WaniObjectType type, ACCESS_MASK access, WaniReference* ref)
{
    NTSTATUS status = wani_object_id(handle, type, access, &ref->id);
    if (!status) {
        ref->object = wani_nt_handles[wani_nt_find_handle(handle)].object;
        ++ref->object->references;
    }
    return status;
}

void wani_dereference(WaniReference ref)
{
    if (ref.object) wani_nt_release_object(ref.object);
}

WaniAsync* wani_nt_async_state(const GuestHandle* entry)
{
    if (entry->file && !entry->file->directory && !(entry->file->mode & FILE_SYNCHRONOUS_IO_NONALERT))
        return &entry->file->async;
    if (entry->object && entry->object->type == WANI_OBJECT_DEVICE && (entry->object->subtype & DevAsync))
        return &entry->object->async;
    if (entry->object && entry->object->type == WANI_OBJECT_PIPE && entry->object->subtype)
        return &entry->object->async;
    return NULL;
}

NTSTATUS wani_registry_handle(HANDLE handle, uint32_t* id, ACCESS_MASK* access)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (!entry->object || entry->object->type != WANI_OBJECT_REGISTRY) return STATUS_OBJECT_TYPE_MISMATCH;
    *id = entry->object->id;
    *access = entry->access;
    return STATUS_SUCCESS;
}

static OBJECT_HANDLE_FLAG_INFORMATION* find_handle_flags(HANDLE handle)
{
    GuestStream* stream = wani_nt_find_stream(handle);
    if (stream) return &stream->flags;
    const unsigned slot = wani_nt_find_handle(handle);
    return slot < ARRAYSIZE(wani_nt_handles) ? &wani_nt_handles[slot].flags : NULL;
}

NTSTATUS WINAPI NtQueryObject(HANDLE handle, OBJECT_INFORMATION_CLASS kind, void* result,
    ULONG length, ULONG* required)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (kind == ObjectNameInformation) {
        const unsigned slot = wani_nt_find_file_handle(handle);
        if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
        return wani_nt_query_file_object_name(slot, result, length, required, FALSE);
    }
    if (kind != ObjectHandleFlagInformation) return STATUS_INVALID_INFO_CLASS;
    const ULONG size = sizeof(OBJECT_HANDLE_FLAG_INFORMATION);
    if (length < size) {
        if (required) *required = size;
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    const OBJECT_HANDLE_FLAG_INFORMATION process_flags = {0};
    const OBJECT_HANDLE_FLAG_INFORMATION* flags =
        handle == NtCurrentProcess() ? &process_flags : find_handle_flags(handle);
    if (!flags) return STATUS_INVALID_HANDLE;
    if (!result) return STATUS_ACCESS_VIOLATION;
    memcpy(result, flags, size);
    if (required) *required = size;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationObject(HANDLE handle, OBJECT_INFORMATION_CLASS kind, void* data, ULONG length)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (kind != ObjectHandleFlagInformation) return STATUS_INVALID_INFO_CLASS;
    if (length != sizeof(OBJECT_HANDLE_FLAG_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (handle == NtCurrentProcess()) return STATUS_ACCESS_DENIED;
    OBJECT_HANDLE_FLAG_INFORMATION* flags = find_handle_flags(handle);
    if (!flags) return STATUS_INVALID_HANDLE;
    if (!data) return STATUS_ACCESS_VIOLATION;
    OBJECT_HANDLE_FLAG_INFORMATION value;
    memcpy(&value, data, sizeof(value));
    const unsigned slot = wani_nt_find_handle(handle);
    if (value.Inherit && slot < ARRAYSIZE(wani_nt_handles) && wani_nt_handles[slot].object &&
        wani_nt_handles[slot].object->type == WANI_OBJECT_REGISTRY) return STATUS_NOT_SUPPORTED;
    flags->Inherit = value.Inherit != 0;
    flags->ProtectFromClose = value.ProtectFromClose != 0;
    return STATUS_SUCCESS;
}

static const void* handle_object(HANDLE handle)
{
    if (handle == NtCurrentProcess()) return &wani_nt_process_environment;
    const unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles) || wani_nt_handles[slot].stream) {
        return wani_nt_standard_by_slot(wani_nt_stream_slot(handle));
    }
    const GuestHandle* entry = &wani_nt_handles[slot];
    if (entry->file) return entry->file;
    if (entry->object) return entry->object;
    if (entry->local_kind == local_process) return &wani_nt_process_environment;
    return wani_nt_namespace_object(entry->local_kind);
}

NTSTATUS WINAPI NtCompareObjects(HANDLE first, HANDLE second)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const void* first_object = handle_object(first);
    const void* second_object = handle_object(second);
    if (!first_object || !second_object) return STATUS_INVALID_HANDLE;
    if (first_object == second_object) return STATUS_SUCCESS;
    const unsigned first_slot = wani_nt_find_handle(first), second_slot = wani_nt_find_handle(second);
    if (first_slot < ARRAYSIZE(wani_nt_handles) && second_slot < ARRAYSIZE(wani_nt_handles)) {
        const GuestObject* left = wani_nt_handles[first_slot].object;
        const GuestObject* right = wani_nt_handles[second_slot].object;
        if (left && right && left->type == WANI_OBJECT_SECTION && right->type == WANI_OBJECT_SECTION &&
            left->subtype && left->subtype == right->subtype) return STATUS_SUCCESS;
        if (left && right && left->type == right->type && left->id == right->id) return STATUS_SUCCESS;
    }
    return STATUS_NOT_SAME_OBJECT;
}

static NTSTATUS duplicate_handle(const GuestHandle* source, HANDLE* result, ACCESS_MASK access,
    ULONG attributes, ULONG options)
{
    if (source->stream && !(options & DUPLICATE_SAME_ACCESS)) return STATUS_NOT_SUPPORTED;
    if (options & DUPLICATE_SAME_ACCESS) access = source->access;
    else {
        if (source->local_kind != local_process && source->local_kind != local_named_directory &&
            !source->object && !source->stream) return STATUS_NOT_SUPPORTED;
        if (source->local_kind == local_process && (access & PROCESS_QUERY_INFORMATION)) access |= PROCESS_QUERY_LIMITED_INFORMATION;
        if (source->object && source->object->type == WANI_OBJECT_THREAD && (access & THREAD_QUERY_INFORMATION))
            access |= THREAD_QUERY_LIMITED_INFORMATION;
        if (access & ~source->access) return STATUS_ACCESS_DENIED;
    }
    const unsigned target_slot = wani_nt_free_handle_slot();
    if (target_slot == ARRAYSIZE(wani_nt_handles)) return STATUS_TOO_MANY_OPENED_FILES;

    OBJECT_HANDLE_FLAG_INFORMATION flags = {
        (attributes & OBJ_INHERIT) != 0, (attributes & OBJ_PROTECT_CLOSE) != 0};
    if (options & DUPLICATE_SAME_ATTRIBUTES) flags = source->flags;
    if (flags.Inherit && source->object && source->object->type == WANI_OBJECT_REGISTRY)
        return STATUS_NOT_SUPPORTED;
    if (source->stream) {
        uint32_t id;
        const NTSTATUS status = (NTSTATUS)wani_io_duplicate(source->id, &id);
        if (status) return status;
        GuestStream* stream = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*stream));
        if (!stream) { wani_close(id); return STATUS_NO_MEMORY; }
        *stream = (GuestStream){.flags = flags, .slot = source->stream->slot};
        wani_nt_handles[target_slot] = (GuestHandle){.id = id, .flags = flags, .access = access, .stream = stream};
        *result = (HANDLE)(uintptr_t)id;
        return STATUS_SUCCESS;
    }
    GuestOpenFile* file = source->file;
    if (!file) {
        const NTSTATUS status = wani_nt_open_local_handle(target_slot, source->local_kind, flags, access, result);
        if (!status && source->object) {
            wani_nt_handles[target_slot].object = source->object;
            ++source->object->references;
            ++source->object->handle_count;
        }
        return status;
    }

    uint32_t id;
    const NTSTATUS status = (NTSTATUS)wani_io_duplicate(source->id, &id);
    if (status) return status;
    ++file->references;
    wani_nt_handles[target_slot] = (GuestHandle){id, file, flags};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

static GuestObject* live_thread(HANDLE id)
{
    for (GuestObject* item = live_threads; item; item = item->next_thread)
        if (ULongToHandle(item->id) == id) return item;
    return NULL;
}

/* The caller holds the handle lock through APC insertion. */
NTSTATUS wani_apc_target(HANDLE handle, uint32_t* id)
{
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_THREAD, THREAD_SET_CONTEXT, id);
    if (status) return status;
    return live_thread(ULongToHandle(*id)) ? STATUS_SUCCESS : STATUS_THREAD_IS_TERMINATING;
}

void wani_thread_detach(void)
{
    DWORD id = GetCurrentThreadId();
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        GuestObject** link = &live_threads;
        while (*link && (*link)->id != id) link = &(*link)->next_thread;
        if (*link) {
            GuestObject* thread = *link;
            *link = thread->next_thread;
            wani_nt_release_object(thread);
        }
    }
    /* No new APC can pass the target check after removal. */
    wani_apc_detach();
    wani_completion_detach();
    wani_factory_detach();
    /* Complete any partial pipe message owned by this thread. */
    const wani_object_request request = {WANI_THREAD_DETACH, 0, id, 0, 0};
    wani_object_state state;
    if (wani_object_service(&request, sizeof(request), &state)) __builtin_trap();
}

static NTSTATUS duplicate_thread(GuestObject* object, HANDLE* result, ACCESS_MASK access, ULONG attributes)
{
    const GuestHandle source = {.local_kind = local_object, .access = THREAD_ALL_ACCESS, .object = object};
    return duplicate_handle(&source, result, access, attributes, 0);
}

NTSTATUS WINAPI NtOpenThread(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    const CLIENT_ID* client)
{
    if (!result || !client) return STATUS_ACCESS_VIOLATION;
    if (attributes && (attributes->Length != sizeof(*attributes) || attributes->ObjectName))
        return STATUS_INVALID_PARAMETER;
    if (attributes && (attributes->RootDirectory || attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService || (attributes->Attributes & ~OBJ_INHERIT))) return STATUS_NOT_SUPPORTED;
    if (client->UniqueProcess && client->UniqueProcess != NtCurrentTeb()->ClientId.UniqueProcess)
        return STATUS_INVALID_CID;
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | THREAD_ALL_ACCESS;
    if (access & ~THREAD_ALL_ACCESS) return STATUS_ACCESS_DENIED;
    if (access & THREAD_QUERY_INFORMATION) access |= THREAD_QUERY_LIMITED_INFORMATION;
    const ULONG flags = attributes ? attributes->Attributes : 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    GuestObject* thread = live_thread(client->UniqueThread);
    if (thread) return duplicate_thread(thread, result, access, flags);
    /* A retained handle keeps a terminated thread visible by ID. */
    for (unsigned i = 0; i < ARRAYSIZE(wani_nt_handles); ++i) {
        thread = wani_nt_handles[i].object;
        if (thread && thread->type == WANI_OBJECT_THREAD && ULongToHandle(thread->id) == client->UniqueThread)
            return duplicate_thread(thread, result, access, flags);
    }
    if (client->UniqueThread != ULongToHandle(GetCurrentThreadId())) return STATUS_INVALID_CID;
    return NtDuplicateObject(NtCurrentProcess(), NtCurrentThread(), NtCurrentProcess(), result, access, flags, 0);
}

HANDLE WINAPI OpenThread(DWORD access, BOOL inherit, DWORD id)
{
    const CLIENT_ID client = {0, ULongToHandle(id)};
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, NULL, inherit ? OBJ_INHERIT : 0, NULL, NULL);
    HANDLE handle;
    return set_ntstatus(NtOpenThread(&handle, access, &attributes, &client)) ? handle : NULL;
}

static NTSTATUS current_thread_object(const void* context, uint32_t* id)
{
    *id = *(const uint32_t*)context;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtDuplicateObject(HANDLE source_process, HANDLE source, HANDLE target_process,
    HANDLE* result, ACCESS_MASK access, ULONG attributes, ULONG options)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const BOOL close_source = (options & DUPLICATE_CLOSE_SOURCE) != 0;
    if ((attributes & ~(OBJ_INHERIT | OBJ_PROTECT_CLOSE)) ||
        (options & ~(DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES | DUPLICATE_CLOSE_SOURCE)))
        return STATUS_NOT_SUPPORTED;
    if (!result && (target_process || !close_source)) return STATUS_ACCESS_VIOLATION;
    NTSTATUS status = wani_check_process_access(source_process, PROCESS_DUP_HANDLE);
    if (status) return status;
    if (source == NtCurrentThread()) {
        status = wani_check_process_access(target_process, PROCESS_DUP_HANDLE);
        if (status) return status;
        if (options & DUPLICATE_SAME_ACCESS) access = THREAD_ALL_ACCESS;
        if (access & ~THREAD_ALL_ACCESS) return STATUS_ACCESS_DENIED;
        if (access & THREAD_QUERY_INFORMATION) access |= THREAD_QUERY_LIMITED_INFORMATION;
        const uint32_t id = GetCurrentThreadId();
        GuestObject* thread = live_thread(ULongToHandle(id));
        if (thread) return duplicate_thread(thread, result, access, attributes);
        return wani_create_object(WANI_OBJECT_THREAD, 0, access, attributes,
            current_thread_object, &id, NULL, result);
    }

    const GuestHandle current = {.local_kind = local_process, .access = wani_nt_guest_process_rights};
    GuestHandle inherited = {0};
    const GuestHandle* entry = &current;
    if (source != NtCurrentProcess()) {
        GuestStream* stream = wani_nt_find_stream(source);
        if (stream) {
            inherited = (GuestHandle){.id = wani_nt_stream_id(source), .flags = stream->flags,
                .access = stream->slot ? FILE_GENERIC_WRITE : FILE_GENERIC_READ, .stream = stream};
            entry = &inherited;
        } else {
            const unsigned slot = wani_nt_find_handle(source);
            if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
            entry = &wani_nt_handles[slot];
        }
    }

    if (!target_process && close_source) {
        if (result) *result = NULL;
    } else {
        status = wani_check_process_access(target_process, PROCESS_DUP_HANDLE);
        if (!status) status = duplicate_handle(entry, result, access, attributes, options);
    }
    /* Windows leaves a protected source open, even when duplication succeeds. */
    if (close_source && entry->id && !entry->flags.ProtectFromClose) {
        const NTSTATUS closed = NtClose(source);
        if (!target_process) return closed;
    }
    return status;
}

void wani_nt_release_object(GuestObject* object)
{
    if (--object->references) return;
    if (object == &primary_thread) return;
    uint32_t status;
    switch (object->type) {
    case WANI_OBJECT_SECTION:
        if (object->state) RtlFreeHeap(GetProcessHeap(), 0, object->state);
        status = wani_section_close(object->id);
        if (!status && object->subtype) {
            const wani_object_request request = {WANI_OBJECT_CLOSE, object->subtype, GetCurrentThreadId(), 0, 0};
            wani_object_state state;
            status = wani_object_service(&request, sizeof(request), &state);
        }
        break;
    case WANI_OBJECT_THREAD: status = wani_thread_close(object->id); break;
    case WANI_OBJECT_REGISTRY: status = wani_registry_close(object->id); break;
    case WANI_OBJECT_ALPC: status = wani_alpc_close(object->id); break;
    case WANI_OBJECT_PIPE: status = wani_pipe_close(object->id); break;
    case WANI_OBJECT_DEBUG: status = wani_debug_close(object->id); break;
    case WANI_OBJECT_CHILD_PROCESS:
    case WANI_OBJECT_CHILD_THREAD: status = wani_child_close(object->id); break;
    case WANI_OBJECT_FACTORY: wani_factory_close(object->id); status = STATUS_SUCCESS; break;
    case WANI_OBJECT_DEVICE:
    case WANI_OBJECT_TOKEN: status = STATUS_SUCCESS; break;
    case WANI_OBJECT_PORT:
    case WANI_OBJECT_TIMER:
    case WANI_OBJECT_PACKET:
    case WANI_OBJECT_SEMAPHORE:
    case WANI_OBJECT_EVENT:
    case WANI_OBJECT_MUTANT: {
        const wani_object_request request = {WANI_OBJECT_CLOSE, object->id, GetCurrentThreadId(), 0, 0};
        wani_object_state state;
        status = wani_object_service(&request, sizeof(request), &state);
        break;
    }
    default: __builtin_trap();
    }
    if (status) __builtin_trap();
    RtlFreeHeap(GetProcessHeap(), 0, object);
}

NTSTATUS WINAPI NtClose(HANDLE handle)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    GuestStream* stream = wani_nt_find_stream(handle);
    if (stream) {
        if (stream->flags.ProtectFromClose) return STATUS_HANDLE_NOT_CLOSABLE;
        const NTSTATUS status = (NTSTATUS)wani_close(wani_nt_stream_id(handle));
        if (status) return status;
        __atomic_store_n(&stream->closed, TRUE, __ATOMIC_RELEASE);
        const unsigned slot = wani_nt_find_handle(handle);
        if (slot < ARRAYSIZE(wani_nt_handles)) {
            RtlFreeHeap(GetProcessHeap(), 0, wani_nt_handles[slot].stream);
            wani_nt_handles[slot] = (GuestHandle){0};
        }
        return STATUS_SUCCESS;
    }
    unsigned slot = wani_nt_find_handle(handle);
    if (slot == ARRAYSIZE(wani_nt_handles)) return STATUS_INVALID_HANDLE;
    if (wani_nt_handles[slot].flags.ProtectFromClose) return STATUS_HANDLE_NOT_CLOSABLE;
    GuestOpenFile* file = wani_nt_handles[slot].file;
    if (!file) {
        if (wani_nt_handles[slot].object) {
            GuestObject* object = wani_nt_handles[slot].object;
            if (!--object->handle_count && (object->type == WANI_OBJECT_PIPE || object->type == WANI_OBJECT_DEVICE)) {
                wani_async_close(&object->async);
                if (object->type == WANI_OBJECT_PIPE) wani_pipe_cancel(object->id);
            }
            wani_nt_release_object(object);
        }
        wani_nt_handles[slot] = (GuestHandle){0};
        return STATUS_SUCCESS;
    }
    NTSTATUS status = (NTSTATUS)wani_close(wani_nt_handles[slot].id);
    if (!status) {
        if (file->references > 1 && file->async.pending) {
            for (unsigned i = 0; i < ARRAYSIZE(wani_nt_handles); ++i) {
                if (i != slot && wani_nt_handles[i].file == file) {
                    wani_redirect(&file->async, wani_nt_handles[slot].id, wani_nt_handles[i].id);
                    break;
                }
            }
        }
        if (!--file->references) {
            wani_async_close(&file->async);
            if (file->listing.data) RtlFreeHeap(GetProcessHeap(), 0, file->listing.data);
            if (file->name != file->initial_name) RtlFreeHeap(GetProcessHeap(), 0, file->name);
            RtlFreeHeap(GetProcessHeap(), 0, file);
        }
        wani_nt_handles[slot] = (GuestHandle){0};
    }
    return status;
}
BOOL WINAPI CloseHandle(HANDLE handle) { return set_ntstatus(NtClose(handle)); }
