/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winioctl.h"

typedef struct PipeMessage {
    struct PipeMessage* next;
    ULONG remaining;
    BOOL complete;
} PipeMessage;
typedef struct PipeBuffer {
    unsigned char* data;
    ULONG capacity, head, count;
    PipeMessage* first;
    PipeMessage* last;
    ULONG messages;
    BOOL writing;
} PipeBuffer;
typedef struct PipeInstance {
    struct PipeInstance* next;
    UNICODE_STRING name;
    PipeBuffer inbound, outbound;
    ULONG sharing, maximum, generation, references;
    BOOL server, connected, listening, client_closed, message_type;
} PipeInstance;
typedef struct PipeEndpoint {
    uint32_t id;
    struct PipeEndpoint* next;
    PipeInstance* pipe;
    ULONG generation;
    BOOL server, nonblocking, closed, message_mode;
    ACCESS_MASK access;
} PipeEndpoint;

static RTL_CRITICAL_SECTION pipe_lock = {.LockCount = -1};
static PipeInstance* instances;
static PipeEndpoint* endpoints;
static uint32_t next_pipe_id = 1;
static LONG pipe_generation;

static RTL_CRITICAL_SECTION* lock_pipes(void)
{
    RtlEnterCriticalSection(&pipe_lock);
    return &pipe_lock;
}
static void changed(void)
{
    __atomic_add_fetch(&pipe_generation, 1, __ATOMIC_RELEASE);
    RtlWakeAddressAll(&pipe_generation);
}
static NTSTATUS wait_change(void)
{
    const LONG expected = __atomic_load_n(&pipe_generation, __ATOMIC_ACQUIRE);
    RtlLeaveCriticalSection(&pipe_lock);
    const NTSTATUS status = RtlWaitOnAddress(&pipe_generation, &expected, sizeof(expected), NULL);
    RtlEnterCriticalSection(&pipe_lock);
    return status;
}

BOOL wani_pipe_name(const UNICODE_STRING* name)
{
    static const WCHAR prefix[] = L"\\??\\pipe\\";
    return name && name->Buffer && name->Length >= sizeof(prefix) &&
        !wcsnicmp(name->Buffer, prefix, ARRAYSIZE(prefix) - 1);
}

static NTSTATUS pipe_attributes(OBJECT_ATTRIBUTES* attributes, ULONG options)
{
    if (!attributes || attributes->Length != sizeof(*attributes) || !attributes->ObjectName)
        return STATUS_INVALID_PARAMETER;
    if (!wani_pipe_name(attributes->ObjectName) || (attributes->ObjectName->Length & 1) ||
        attributes->ObjectName->Length > WANI_MAX_PATH_BYTES) return STATUS_OBJECT_NAME_INVALID;
    if (attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT)) ||
        (options & ~(FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE))) return STATUS_NOT_SUPPORTED;
    if (!(options & FILE_SYNCHRONOUS_IO_NONALERT)) return STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

static ACCESS_MASK pipe_access(ACCESS_MASK access)
{
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | FILE_GENERIC_READ;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | FILE_GENERIC_WRITE;
    return access;
}

typedef struct PipeCreate {
    OBJECT_ATTRIBUTES* attributes;
    ACCESS_MASK access;
    ULONG sharing, maximum, inbound, outbound;
    BOOL server, nonblocking, message_type, message_mode;
} PipeCreate;

static NTSTATUS create_pipe_endpoint(const void* context, uint32_t* id)
{
    const PipeCreate* request = context;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    if (next_pipe_id == UINT32_MAX) return STATUS_TOO_MANY_OPENED_FILES;
    PipeEndpoint* endpoint = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*endpoint));
    if (!endpoint) return STATUS_NO_MEMORY;
    const UNICODE_STRING* name = request->attributes->ObjectName;
    PipeInstance* available = NULL;
    ULONG existing = 0;
    const BOOLEAN insensitive = !!(request->attributes->Attributes & OBJ_CASE_INSENSITIVE);
    for (PipeInstance* p = instances; p; p = p->next) {
        if (!p->server || RtlCompareUnicodeString(&p->name, name, insensitive)) continue;
        ++existing;
        if (request->server && (p->sharing != request->sharing || p->maximum != request->maximum ||
            p->message_type != request->message_type)) {
            RtlFreeHeap(GetProcessHeap(), 0, endpoint);
            return STATUS_ACCESS_DENIED;
        }
        if (p->listening && !p->connected && !p->client_closed && !available) available = p;
    }
    PipeInstance* pipe;
    if (request->server) {
        if (existing >= request->maximum) { RtlFreeHeap(GetProcessHeap(), 0, endpoint); return STATUS_INSTANCE_NOT_AVAILABLE; }
        pipe = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY,
            sizeof(*pipe) + name->Length + request->inbound + request->outbound);
        if (!pipe) { RtlFreeHeap(GetProcessHeap(), 0, endpoint); return STATUS_NO_MEMORY; }
        pipe->name = (UNICODE_STRING){name->Length, name->Length, (WCHAR*)(pipe + 1)};
        memcpy(pipe->name.Buffer, name->Buffer, name->Length);
        pipe->inbound = (PipeBuffer){(unsigned char*)(pipe + 1) + name->Length, request->inbound};
        pipe->outbound = (PipeBuffer){pipe->inbound.data + request->inbound, request->outbound};
        pipe->server = TRUE;
        pipe->listening = TRUE;
        pipe->sharing = request->sharing;
        pipe->maximum = request->maximum;
        pipe->message_type = request->message_type;
        pipe->next = instances;
        instances = pipe;
    } else {
        if (!available) {
            RtlFreeHeap(GetProcessHeap(), 0, endpoint);
            return existing ? STATUS_PIPE_NOT_AVAILABLE : STATUS_OBJECT_NAME_NOT_FOUND;
        }
        pipe = available;
        if (((request->access & FILE_READ_DATA) && !(pipe->sharing & FILE_SHARE_READ)) ||
            ((request->access & FILE_WRITE_DATA) && !(pipe->sharing & FILE_SHARE_WRITE))) {
            RtlFreeHeap(GetProcessHeap(), 0, endpoint);
            return STATUS_ACCESS_DENIED;
        }
        pipe->connected = TRUE;
        pipe->listening = FALSE;
    }
    endpoint->id = next_pipe_id++;
    endpoint->pipe = pipe;
    endpoint->generation = pipe->generation;
    endpoint->server = request->server;
    endpoint->nonblocking = request->nonblocking;
    endpoint->message_mode = request->message_mode;
    endpoint->access = request->access;
    endpoint->next = endpoints;
    endpoints = endpoint;
    ++pipe->references;
    *id = endpoint->id;
    changed();
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtCreateNamedPipeFile(HANDLE* result, ULONG access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG disposition, ULONG options, ULONG type, ULONG read_mode,
    ULONG completion_mode, ULONG maximum, ULONG inbound, ULONG outbound, LARGE_INTEGER* timeout)
{
    if (!result || !io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    NTSTATUS status = pipe_attributes(attributes, options);
    if (status) return io->Status = status;
    if (type > FILE_PIPE_TYPE_MESSAGE || read_mode > FILE_PIPE_MESSAGE_MODE ||
        (read_mode && !type) || completion_mode > 1 || (disposition != FILE_CREATE && disposition != FILE_OPEN_IF) ||
        !maximum || !sharing || (sharing & ~(FILE_SHARE_READ | FILE_SHARE_WRITE)) ||
        (timeout && timeout->QuadPart > 0)) return io->Status = STATUS_NOT_SUPPORTED;
    access = pipe_access(access);
    if ((access & ~(FILE_GENERIC_READ | FILE_GENERIC_WRITE)) || !(access & (FILE_READ_DATA | FILE_WRITE_DATA)))
        return io->Status = STATUS_ACCESS_DENIED;
    if (inbound > WANI_MAX_TRANSFER_BYTES || outbound > WANI_MAX_TRANSFER_BYTES) return io->Status = STATUS_QUOTA_EXCEEDED;
    const PipeCreate request = {attributes, access, sharing, maximum,
        inbound ? inbound : 4096, outbound ? outbound : 4096, TRUE, completion_mode == 1,
        type == FILE_PIPE_TYPE_MESSAGE, read_mode == FILE_PIPE_MESSAGE_MODE};
    status = wani_create_object(WANI_OBJECT_PIPE, 0, access, attributes->Attributes,
        create_pipe_endpoint, &request, NULL, result);
    if (!status) io->Information = FILE_CREATED;
    return io->Status = status;
}

NTSTATUS wani_pipe_open(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG disposition, ULONG options)
{
    (void)sharing;
    io->Information = 0;
    NTSTATUS status = pipe_attributes(attributes, options);
    if (status) return io->Status = status;
    if (disposition != FILE_OPEN) return io->Status = STATUS_NOT_SUPPORTED;
    access = pipe_access(access);
    if ((access & ~(FILE_GENERIC_READ | FILE_GENERIC_WRITE)) || !(access & (FILE_READ_DATA | FILE_WRITE_DATA)))
        return io->Status = STATUS_ACCESS_DENIED;
    const PipeCreate request = {.attributes = attributes, .access = access};
    status = wani_create_object(WANI_OBJECT_PIPE, 0, access, attributes->Attributes,
        create_pipe_endpoint, &request, NULL, result);
    if (!status) io->Information = FILE_OPENED;
    return io->Status = status;
}

static PipeEndpoint* find_endpoint(uint32_t id)
{
    for (PipeEndpoint* p = endpoints; p; p = p->next) if (p->id == id) return p;
    return NULL;
}

static void clear_buffer(PipeBuffer* buffer)
{
    while (buffer->first) {
        PipeMessage* message = buffer->first;
        buffer->first = message->next;
        RtlFreeHeap(GetProcessHeap(), 0, message);
    }
    buffer->last = NULL;
    buffer->messages = buffer->head = buffer->count = 0;
}

static void remove_message(PipeBuffer* buffer)
{
    PipeMessage* message = buffer->first;
    buffer->first = message->next;
    if (!buffer->first) buffer->last = NULL;
    --buffer->messages;
    RtlFreeHeap(GetProcessHeap(), 0, message);
}

void wani_pipe_cancel(uint32_t id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint* endpoint = find_endpoint(id);
    if (!endpoint) __builtin_trap();
    endpoint->closed = TRUE;
    if (endpoint->server) endpoint->pipe->server = FALSE;
    else if (endpoint->generation == endpoint->pipe->generation) {
        endpoint->pipe->connected = FALSE;
        endpoint->pipe->client_closed = TRUE;
    }
    changed();
}

NTSTATUS wani_pipe_close(uint32_t id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint** link = &endpoints;
    while (*link && (*link)->id != id) link = &(*link)->next;
    if (!*link) return STATUS_INVALID_HANDLE;
    PipeEndpoint* endpoint = *link;
    *link = endpoint->next;
    PipeInstance* pipe = endpoint->pipe;
    if (endpoint->server) pipe->server = FALSE;
    else if (endpoint->generation == pipe->generation) { pipe->connected = FALSE; pipe->client_closed = TRUE; }
    RtlFreeHeap(GetProcessHeap(), 0, endpoint);
    if (!--pipe->references) {
        PipeInstance** instance = &instances;
        while (*instance != pipe) instance = &(*instance)->next;
        *instance = pipe->next;
        clear_buffer(&pipe->inbound);
        clear_buffer(&pipe->outbound);
        RtlFreeHeap(GetProcessHeap(), 0, pipe);
    }
    changed();
    return STATUS_SUCCESS;
}

static NTSTATUS endpoint_status(const PipeEndpoint* endpoint)
{
    if (endpoint->closed) return STATUS_CANCELLED;
    if (endpoint->generation != endpoint->pipe->generation || !endpoint->pipe->server)
        return STATUS_PIPE_BROKEN;
    return STATUS_SUCCESS;
}

static void copy_queue(PipeBuffer* queue, BOOL writing, void* buffer, ULONG count)
{
    const ULONG position = writing ? (queue->head + queue->count) % queue->capacity : queue->head;
    const ULONG first = min(count, queue->capacity - position);
    if (writing) {
        memcpy(queue->data + position, buffer, first);
        memcpy(queue->data, (unsigned char*)buffer + first, count - first);
        queue->count += count;
    } else {
        memcpy(buffer, queue->data + position, first);
        memcpy((unsigned char*)buffer + first, queue->data, count - first);
        queue->head = (queue->head + count) % queue->capacity;
        queue->count -= count;
    }
}

static NTSTATUS message_write(PipeEndpoint* endpoint, PipeBuffer* queue,
    void* buffer, ULONG bytes, ULONG_PTR* actual)
{
    NTSTATUS status;
    const ULONG generation = endpoint->pipe->generation;
    while (queue->writing || queue->messages > queue->capacity) {
        if ((status = endpoint_status(endpoint))) return status;
        if (!endpoint->pipe->connected || endpoint->pipe->generation != generation) return STATUS_PIPE_BROKEN;
        if (endpoint->nonblocking) return STATUS_SUCCESS;
        if ((status = wait_change())) return status;
    }
    if ((status = endpoint_status(endpoint))) return status;
    if (!endpoint->pipe->connected || endpoint->pipe->generation != generation) return STATUS_PIPE_BROKEN;
    if (endpoint->nonblocking && bytes > queue->capacity - queue->count) return STATUS_SUCCESS;
    PipeMessage* message = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*message));
    if (!message) return STATUS_NO_MEMORY;
    if (queue->last) queue->last->next = message;
    else queue->first = message;
    queue->last = message;
    ++queue->messages;
    queue->writing = TRUE;
    status = STATUS_SUCCESS;
    while (*actual < bytes) {
        if ((status = endpoint_status(endpoint)) || !endpoint->pipe->connected ||
            endpoint->pipe->generation != generation) {
            if (!status) status = STATUS_PIPE_BROKEN;
            break;
        }
        const ULONG count = min(bytes - *actual, queue->capacity - queue->count);
        if (count) {
            copy_queue(queue, TRUE, (unsigned char*)buffer + *actual, count);
            message->remaining += count;
            *actual += count;
            changed();
        } else if ((status = wait_change())) break;
    }
    /* Disconnect clears queued descriptors and changes the endpoint generation. */
    if (generation == endpoint->pipe->generation) message->complete = TRUE;
    queue->writing = FALSE;
    changed();
    return status;
}

static NTSTATUS message_read(PipeEndpoint* endpoint, PipeBuffer* queue,
    void* buffer, ULONG bytes, ULONG_PTR* actual)
{
    const ULONG generation = endpoint->pipe->generation;
    for (;;) {
        NTSTATUS status = endpoint_status(endpoint);
        if (status) return status;
        if (endpoint->pipe->generation != generation) return STATUS_PIPE_BROKEN;
        PipeMessage* message = queue->first;
        if (!message) {
            if (!endpoint->pipe->connected) return STATUS_PIPE_BROKEN;
            if (*actual) return STATUS_SUCCESS;
            if (endpoint->nonblocking) return STATUS_PIPE_EMPTY;
            if ((status = wait_change())) return status;
            continue;
        }
        const ULONG count = min(bytes - *actual, message->remaining);
        copy_queue(queue, FALSE, (unsigned char*)buffer + *actual, count);
        message->remaining -= count;
        *actual += count;
        const BOOL finished = !message->remaining && message->complete;
        if (finished) remove_message(queue);
        changed();
        if (endpoint->message_mode) {
            if (finished) return STATUS_SUCCESS;
            if (*actual == bytes) return STATUS_BUFFER_OVERFLOW;
        } else if (*actual == bytes || (*actual && !queue->count)) return STATUS_SUCCESS;
        if (!finished && !queue->count) {
            if (!endpoint->pipe->connected) return *actual ? STATUS_SUCCESS : STATUS_PIPE_BROKEN;
            if (endpoint->nonblocking) return *actual ? STATUS_SUCCESS : STATUS_PIPE_EMPTY;
            if ((status = wait_change())) return status;
        }
    }
}

NTSTATUS wani_pipe_transfer(uint32_t id, BOOL writing, void* buffer, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint* endpoint = find_endpoint(id);
    if (!endpoint) return STATUS_INVALID_HANDLE;
    PipeInstance* pipe = endpoint->pipe;
    if (!(endpoint->access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return STATUS_ACCESS_DENIED;
    PipeBuffer* queue = (endpoint->server == writing) ? &pipe->outbound : &pipe->inbound;
    if (pipe->message_type) {
        if (!writing && !bytes) return STATUS_SUCCESS;
        return writing ? message_write(endpoint, queue, buffer, bytes, actual) :
            message_read(endpoint, queue, buffer, bytes, actual);
    }
    if (!bytes) return STATUS_SUCCESS;
    const ULONG generation = pipe->generation;
    for (;;) {
        if (endpoint->closed) return STATUS_CANCELLED;
        if (endpoint->generation != pipe->generation || generation != pipe->generation || !pipe->server)
            return STATUS_PIPE_BROKEN;
        if (!pipe->connected && !queue->count) return STATUS_PIPE_BROKEN;
        if (writing && !pipe->connected) return STATUS_PIPE_BROKEN;
        const ULONG available = writing ? queue->capacity - queue->count : queue->count;
        if (writing && endpoint->nonblocking && bytes > available) return STATUS_SUCCESS;
        if (available) {
            const ULONG count = min(bytes - *actual, available);
            const ULONG position = writing ? (queue->head + queue->count) % queue->capacity : queue->head;
            const ULONG first = min(count, queue->capacity - position);
            if (writing) {
                memcpy(queue->data + position, (const unsigned char*)buffer + *actual, first);
                memcpy(queue->data, (const unsigned char*)buffer + *actual + first, count - first);
                queue->count += count;
            } else {
                memcpy(buffer, queue->data + position, first);
                memcpy((unsigned char*)buffer + first, queue->data, count - first);
                queue->head = (queue->head + count) % queue->capacity;
                queue->count -= count;
            }
            *actual += count;
            changed();
            if (!writing || endpoint->nonblocking || *actual == bytes) return STATUS_SUCCESS;
            continue;
        }
        if (endpoint->nonblocking) return writing ? STATUS_SUCCESS : STATUS_PIPE_EMPTY;
        const NTSTATUS status = wait_change();
        if (status) return status;
    }
}

NTSTATUS wani_pipe_control(uint32_t id, ULONG code, void* output, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint* endpoint = find_endpoint(id);
    if (!endpoint) return STATUS_INVALID_HANDLE;
    PipeInstance* pipe = endpoint->pipe;
    if (endpoint->closed) return STATUS_CANCELLED;
    if (endpoint->generation != pipe->generation) return STATUS_PIPE_DISCONNECTED;
    if (code == FSCTL_PIPE_LISTEN) {
        if (!endpoint->server) return STATUS_ILLEGAL_FUNCTION;
        if (pipe->connected) return STATUS_PIPE_CONNECTED;
        if (pipe->client_closed) return STATUS_PIPE_CLOSING;
        pipe->listening = TRUE;
        const ULONG generation = pipe->generation;
        while (!pipe->connected) {
            if (endpoint->closed) return STATUS_CANCELLED;
            if (generation != pipe->generation) return STATUS_PIPE_DISCONNECTED;
            if (endpoint->nonblocking) return STATUS_PIPE_LISTENING;
            const NTSTATUS status = wait_change();
            if (status) return status;
        }
        if (generation != pipe->generation) return STATUS_PIPE_DISCONNECTED;
        return STATUS_SUCCESS;
    }
    if (code == FSCTL_PIPE_DISCONNECT) {
        if (!endpoint->server) return STATUS_ILLEGAL_FUNCTION;
        pipe->connected = pipe->listening = pipe->client_closed = FALSE;
        ++pipe->generation;
        endpoint->generation = pipe->generation;
        clear_buffer(&pipe->inbound);
        clear_buffer(&pipe->outbound);
        changed();
        return STATUS_SUCCESS;
    }
    if (code != FSCTL_PIPE_PEEK) return STATUS_INVALID_DEVICE_REQUEST;
    if (!pipe->server || (!pipe->connected && !pipe->inbound.count && !pipe->outbound.count))
        return STATUS_PIPE_BROKEN;
    if (!(endpoint->access & FILE_READ_DATA)) return STATUS_ACCESS_DENIED;
    if (bytes < offsetof(FILE_PIPE_PEEK_BUFFER, Data)) return STATUS_BUFFER_TOO_SMALL;
    if (!output) return STATUS_ACCESS_VIOLATION;
    PipeBuffer* queue = endpoint->server ? &pipe->inbound : &pipe->outbound;
    FILE_PIPE_PEEK_BUFFER* peek = output;
    peek->NamedPipeState = pipe->connected ? FILE_PIPE_CONNECTED_STATE : FILE_PIPE_DISCONNECTED_STATE;
    peek->ReadDataAvailable = queue->count;
    peek->NumberOfMessages = pipe->message_type ? queue->messages : 0;
    peek->MessageLength = queue->first ? queue->first->remaining : 0;
    const ULONG available = pipe->message_type ? peek->MessageLength : queue->count;
    const ULONG count = min(available, bytes - offsetof(FILE_PIPE_PEEK_BUFFER, Data));
    const ULONG first = min(count, queue->capacity - queue->head);
    memcpy(peek->Data, queue->data + queue->head, first);
    memcpy(peek->Data + first, queue->data, count - first);
    *actual = offsetof(FILE_PIPE_PEEK_BUFFER, Data) + count;
    return count < available ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

NTSTATUS wani_pipe_query(uint32_t id, FILE_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint* endpoint = find_endpoint(id);
    if (!endpoint) return STATUS_INVALID_HANDLE;
    PipeInstance* pipe = endpoint->pipe;
    const ULONG size = kind == FilePipeInformation ? sizeof(FILE_PIPE_INFORMATION) :
        kind == FilePipeLocalInformation ? sizeof(FILE_PIPE_LOCAL_INFORMATION) : 0;
    if (!size) return STATUS_INVALID_INFO_CLASS;
    if (bytes < size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    if (kind == FilePipeInformation) {
        const FILE_PIPE_INFORMATION info = {endpoint->message_mode, endpoint->nonblocking};
        memcpy(output, &info, size);
    } else {
        const PipeBuffer* receive = endpoint->server ? &pipe->inbound : &pipe->outbound;
        const PipeBuffer* send = endpoint->server ? &pipe->outbound : &pipe->inbound;
        ULONG count = 0;
        for (PipeInstance* p = instances; p; p = p->next)
            if (p->server && !RtlCompareUnicodeString(&p->name, &pipe->name, TRUE)) ++count;
        const ULONG configuration = pipe->sharing == FILE_SHARE_WRITE ? FILE_PIPE_INBOUND :
            pipe->sharing == FILE_SHARE_READ ? FILE_PIPE_OUTBOUND : FILE_PIPE_FULL_DUPLEX;
        const FILE_PIPE_LOCAL_INFORMATION info = {pipe->message_type, configuration, pipe->maximum, count,
            receive->capacity, receive->count, send->capacity, send->capacity - send->count,
            pipe->connected ? FILE_PIPE_CONNECTED_STATE : pipe->listening ? FILE_PIPE_LISTENING_STATE : FILE_PIPE_DISCONNECTED_STATE,
            endpoint->server ? FILE_PIPE_SERVER_END : FILE_PIPE_CLIENT_END};
        memcpy(output, &info, size);
    }
    *actual = size;
    return STATUS_SUCCESS;
}

NTSTATUS wani_pipe_set(uint32_t id, FILE_INFORMATION_CLASS kind, const void* input, ULONG bytes)
{
    if (kind != FilePipeInformation) return STATUS_INVALID_INFO_CLASS;
    if (bytes < sizeof(FILE_PIPE_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!input) return STATUS_ACCESS_VIOLATION;
    FILE_PIPE_INFORMATION info;
    memcpy(&info, input, sizeof(info));
    if (info.ReadMode > FILE_PIPE_MESSAGE_MODE || info.CompletionMode > 1) return STATUS_INVALID_PARAMETER;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_pipes();
    PipeEndpoint* endpoint = find_endpoint(id);
    if (!endpoint) return STATUS_INVALID_HANDLE;
    if (info.ReadMode && !endpoint->pipe->message_type) return STATUS_INVALID_PARAMETER;
    endpoint->message_mode = info.ReadMode;
    endpoint->nonblocking = info.CompletionMode;
    return STATUS_SUCCESS;
}
