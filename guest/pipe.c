/* SPDX-License-Identifier: Apache-2.0 */
#include "async.h"
#include "winioctl.h"

BOOL wani_pipe_name(const UNICODE_STRING* name)
{
    static const WCHAR prefix[] = L"\\??\\pipe\\";
    return name && name->Buffer && name->Length >= sizeof(prefix) &&
        !wcsnicmp(name->Buffer, prefix, ARRAYSIZE(prefix) - 1);
}

typedef struct PipeCreate { OBJECT_ATTRIBUTES* attributes; wani_pipe_request request; } PipeCreate;

static NTSTATUS create_endpoint(const void* context, uint32_t* id)
{
    const PipeCreate* options = context;
    const UNICODE_STRING* name = options->attributes->ObjectName;
    const ULONG bytes = sizeof(wani_pipe_request) + name->Length;
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
    if (!data) return STATUS_NO_MEMORY;
    memcpy(data, &options->request, sizeof(options->request));
    memcpy(data + sizeof(options->request), name->Buffer, name->Length);
    wani_pipe_result result;
    const NTSTATUS status = (NTSTATUS)wani_pipe_service(data, bytes, NULL, 0, &result);
    RtlFreeHeap(GetProcessHeap(), 0, data);
    if (!status) *id = result.object;
    return status;
}

static NTSTATUS validate_pipe(OBJECT_ATTRIBUTES* attributes, ULONG options)
{
    if (!attributes || attributes->Length != sizeof(*attributes) || !attributes->ObjectName) return STATUS_INVALID_PARAMETER;
    if (!wani_pipe_name(attributes->ObjectName) || attributes->ObjectName->Length % 2 ||
        attributes->ObjectName->Length > WANI_MAX_PATH_BYTES) return STATUS_OBJECT_NAME_INVALID;
    if (attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT) ||
        options & ~(FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE)) return STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

static ACCESS_MASK normalize_access(ACCESS_MASK access)
{
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | FILE_GENERIC_READ;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | FILE_GENERIC_WRITE;
    return access;
}

NTSTATUS WINAPI NtCreateNamedPipeFile(HANDLE* result, ULONG access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG disposition, ULONG options, ULONG type, ULONG read_mode,
    ULONG completion, ULONG maximum, ULONG inbound, ULONG outbound, LARGE_INTEGER* timeout)
{
    if (!result || !io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    NTSTATUS status = validate_pipe(attributes, options);
    if (status) return io->Status = status;
    if (type > 1 || read_mode > 1 || (read_mode && !type) || completion > 1 ||
        (disposition != FILE_CREATE && disposition != FILE_OPEN_IF) || !maximum || !sharing ||
        (sharing & ~3u) || (timeout && timeout->QuadPart > 0)) return io->Status = STATUS_NOT_SUPPORTED;
    if (inbound > WANI_MAX_TRANSFER_BYTES || outbound > WANI_MAX_TRANSFER_BYTES) return io->Status = STATUS_QUOTA_EXCEEDED;
    access = normalize_access(access);
    const PipeCreate create = {attributes, {WANI_PIPE_CREATE, 0, GetCurrentThreadId(),
        (type ? WANI_PIPE_MESSAGE : 0) | (read_mode ? WANI_PIPE_READ_MESSAGE : 0) |
        (completion ? WANI_PIPE_NOWAIT : 0), access, sharing, maximum, inbound, outbound, 0, 0}};
    status = wani_create_object(WANI_OBJECT_PIPE, !(options & FILE_SYNCHRONOUS_IO_NONALERT), access, attributes->Attributes, create_endpoint, &create, NULL, result);
    if (!status) io->Information = FILE_CREATED;
    return io->Status = status;
}

NTSTATUS wani_pipe_open(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG disposition, ULONG options)
{
    (void)sharing;
    io->Information = 0;
    NTSTATUS status = validate_pipe(attributes, options);
    if (status) return io->Status = status;
    if (disposition != FILE_OPEN) return io->Status = STATUS_NOT_SUPPORTED;
    access = normalize_access(access);
    const PipeCreate create = {attributes, {WANI_PIPE_OPEN, 0, GetCurrentThreadId(), 0, access, 0, 0, 0, 0, 0, 0}};
    status = wani_create_object(WANI_OBJECT_PIPE, !(options & FILE_SYNCHRONOUS_IO_NONALERT), access, attributes->Attributes, create_endpoint, &create, NULL, result);
    if (!status) io->Information = FILE_OPENED;
    return io->Status = status;
}

static NTSTATUS pipe_operation(uint32_t id, ULONG operation, ULONG flags, void* output, ULONG bytes, wani_pipe_result* result)
{
    const wani_pipe_request request = {.operation = operation, .object = id, .thread = GetCurrentThreadId(), .flags = flags};
    return (NTSTATUS)wani_pipe_service(&request, sizeof(request), output, bytes, result);
}

void wani_pipe_cancel(uint32_t id)
{
    wani_pipe_result result;
    if (pipe_operation(id, WANI_PIPE_CANCEL, 0, NULL, 0, &result)) __builtin_trap();
}

NTSTATUS wani_pipe_close(uint32_t id)
{
    wani_pipe_result result;
    return pipe_operation(id, WANI_PIPE_CLOSE, 0, NULL, 0, &result);
}

NTSTATUS wani_pipe_listen(uint32_t id)
{
    wani_pipe_result result;
    return pipe_operation(id, WANI_PIPE_LISTEN, 0, NULL, 0, &result);
}

void wani_pipe_abort(uint32_t id, DWORD thread)
{
    const wani_pipe_request request = {.operation = WANI_PIPE_ABORT_WRITE, .object = id, .thread = thread};
    wani_pipe_result result;
    wani_pipe_service(&request, sizeof(request), NULL, 0, &result);
}

/* A single poll lets a blocked writer share the worker with its reader. */
NTSTATUS wani_pipe_step(uint32_t id, BOOL writing, void* buffer, ULONG bytes, ULONG_PTR* actual, DWORD thread)
{
    const ULONG limit = WANI_MAX_TRANSFER_BYTES - sizeof(wani_pipe_request);
    const ULONG count = min(bytes - *actual, limit);
    const wani_pipe_request request = {.operation = writing ? WANI_PIPE_WRITE : WANI_PIPE_READ,
        .object = id, .thread = thread, .flags = writing && bytes - *actual > count ? 8u : 0u,
        .length = count, .cursor = *actual};
    const ULONG size = sizeof(request) + (writing ? count : 0);
    BYTE* data = RtlAllocateHeap(GetProcessHeap(), 0, size);
    if (!data) return STATUS_NO_MEMORY;
    memcpy(data, &request, sizeof(request));
    if (writing && count) memcpy(data + sizeof(request), (BYTE*)buffer + *actual, count);
    wani_pipe_result result = {0};
    NTSTATUS status = (NTSTATUS)wani_pipe_service(data, size,
        writing ? NULL : (BYTE*)buffer + *actual, writing ? 0 : count, &result);
    RtlFreeHeap(GetProcessHeap(), 0, data);
    *actual += result.bytes;
    if (!writing && status == STATUS_PENDING && *actual == bytes) return STATUS_SUCCESS;
    if (writing && !status && result.bytes && *actual < bytes) return STATUS_PENDING;
    return status;
}

NTSTATUS wani_pipe_transfer(uint32_t id, BOOL writing, void* buffer, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    const DWORD thread = GetCurrentThreadId();
    for (;;) {
        NTSTATUS status = wani_pipe_step(id, writing, buffer, bytes, actual, thread);
        if (status != STATUS_PENDING) return status;
        const LARGE_INTEGER delay = {.QuadPart = -10000};
        status = wani_io_cancelled() ? STATUS_CANCELLED : NtDelayExecution(FALSE, &delay);
        if (status) {
            if (writing) wani_pipe_abort(id, thread);
            return status;
        }
    }
}

NTSTATUS wani_pipe_control(uint32_t id, ULONG code, void* output, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    const ULONG operation = code == FSCTL_PIPE_LISTEN ? WANI_PIPE_LISTEN :
        code == FSCTL_PIPE_DISCONNECT ? WANI_PIPE_DISCONNECT : code == FSCTL_PIPE_PEEK ? WANI_PIPE_PEEK : 0;
    if (!operation) return STATUS_INVALID_DEVICE_REQUEST;
    if (bytes > WANI_MAX_TRANSFER_BYTES - sizeof(wani_pipe_result)) return STATUS_INVALID_PARAMETER;
    wani_pipe_result result;
    NTSTATUS status;
    do {
        status = pipe_operation(id, operation, 0, output, bytes, &result);
        if (status == STATUS_PENDING) {
            if (wani_io_cancelled()) return STATUS_CANCELLED;
            const LARGE_INTEGER delay = {.QuadPart = -10000};
            const NTSTATUS waited = NtDelayExecution(FALSE, &delay);
            if (waited) return waited;
        }
    } while (status == STATUS_PENDING);
    *actual = result.bytes;
    return status;
}

NTSTATUS wani_pipe_query(uint32_t id, FILE_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG_PTR* actual)
{
    *actual = 0;
    if (kind != FilePipeInformation && kind != FilePipeLocalInformation) return STATUS_INVALID_INFO_CLASS;
    const ULONG size = kind == FilePipeInformation ? sizeof(FILE_PIPE_INFORMATION) : sizeof(FILE_PIPE_LOCAL_INFORMATION);
    if (bytes < size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    wani_pipe_result result;
    const NTSTATUS status = pipe_operation(id, WANI_PIPE_QUERY, kind == FilePipeLocalInformation, output, size, &result);
    *actual = result.bytes;
    return status;
}

NTSTATUS wani_pipe_set(uint32_t id, FILE_INFORMATION_CLASS kind, const void* input, ULONG bytes)
{
    if (kind != FilePipeInformation) return STATUS_INVALID_INFO_CLASS;
    if (bytes < sizeof(FILE_PIPE_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!input) return STATUS_ACCESS_VIOLATION;
    FILE_PIPE_INFORMATION info;
    memcpy(&info, input, sizeof(info));
    if (info.ReadMode > 1 || info.CompletionMode > 1) return STATUS_INVALID_PARAMETER;
    wani_pipe_result result;
    return pipe_operation(id, WANI_PIPE_SET, (info.ReadMode ? WANI_PIPE_READ_MESSAGE : 0) |
        (info.CompletionMode ? WANI_PIPE_NOWAIT : 0), NULL, 0, &result);
}
