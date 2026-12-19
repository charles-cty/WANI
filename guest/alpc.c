/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

typedef struct {
    wani_alpc_request header;
    BYTE payload[WANI_MAX_PATH_BYTES + WANI_ALPC_MAX_DATA];
    ULONG used;
} PortCall;

static NTSTATUS call_port(const PortCall* call, uint32_t* id)
{
    wani_pipe_result state;
    NTSTATUS status = (NTSTATUS)wani_pipe_service(call, sizeof(call->header) + call->used, NULL, 0, &state);
    if (!status && id) *id = call->header.operation == WANI_ALPC_SEND ? state.flags : state.object;
    return status;
}

static NTSTATUS allocate_port(const void* data, uint32_t* id)
{
    return call_port(data, id);
}

static NTSTATUS create_port(HANDLE* result, PortCall* call, const ALPC_PORT_ATTRIBUTES* options)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (options) {
        if (options->Flags || options->DupObjectTypes || options->MaxViewSize ||
            options->MaxSectionSize || options->MaxTotalSectionSize || options->MemoryBandwidth ||
            options->MaxPoolUsage) return STATUS_NOT_SUPPORTED;
        if (options->MaxMessageLength) {
            if (options->MaxMessageLength <= sizeof(ALPC_PORT_MESSAGE) ||
                options->MaxMessageLength > sizeof(ALPC_PORT_MESSAGE) + WANI_ALPC_MAX_DATA)
                return STATUS_INVALID_PARAMETER;
            call->header.maximum = options->MaxMessageLength - sizeof(ALPC_PORT_MESSAGE);
        }
    }
    return wani_create_object(WANI_OBJECT_ALPC, 0, 1, 0, allocate_port, call, NULL, result);
}

static NTSTATUS set_name(PortCall* call, const UNICODE_STRING* name)
{
    if (!name || !name->Buffer) return STATUS_ACCESS_VIOLATION;
    if (!name->Length || (name->Length & 1) || name->Length > name->MaximumLength) return STATUS_INVALID_PARAMETER;
    if (name->Length > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    if (name->Buffer[0] != '\\') return STATUS_OBJECT_PATH_SYNTAX_BAD;
    UNICODE_STRING suffix;
    RtlInitUnicodeString(&suffix, L"\\Windows\\ApiPort");
    if (name->Length >= suffix.Length) {
        UNICODE_STRING tail = {suffix.Length, suffix.Length, name->Buffer + (name->Length - suffix.Length) / 2};
        if (RtlEqualUnicodeString(&tail, &suffix, TRUE)) return STATUS_NOT_SUPPORTED;
    }
    memcpy(call->payload, name->Buffer, name->Length);
    call->used = call->header.name_bytes = name->Length;
    return STATUS_SUCCESS;
}

static NTSTATUS set_message(PortCall* call, const ALPC_PORT_MESSAGE* message)
{
    if (message->DataInfoOffset || message->TotalLength != sizeof(*message) + message->DataLength)
        return STATUS_INVALID_PARAMETER;
    if (message->DataLength > WANI_ALPC_MAX_DATA) return STATUS_PORT_MESSAGE_TOO_LONG;
    memcpy(call->payload + call->used, message + 1, message->DataLength);
    call->used += message->DataLength;
    return STATUS_SUCCESS;
}

static NTSTATUS receive_message(uint32_t id, ULONG filter, ALPC_PORT_MESSAGE* message, SIZE_T* length,
    const LARGE_INTEGER* timeout)
{
    const LARGE_INTEGER deadline = wani_deadline(timeout);
    const wani_alpc_request request = {.operation = WANI_ALPC_RECEIVE, .object = id,
        .thread = GetCurrentThreadId(), .message_id = filter};
    struct { wani_alpc_message header; BYTE data[WANI_ALPC_MAX_DATA]; } incoming;
    const ULONG capacity = *length < sizeof(*message) ? 0 :
        sizeof(incoming.header) + min(*length - sizeof(*message), WANI_ALPC_MAX_DATA);
    wani_pipe_result result;
    for (;;) {
        NTSTATUS status = (NTSTATUS)wani_pipe_service(&request, sizeof(request), &incoming, capacity, &result);
        if (status == STATUS_PENDING) {
            status = wani_wait_slice(deadline);
            if (status) return status;
            continue;
        }
        if (status == STATUS_BUFFER_TOO_SMALL) *length = sizeof(*message) + result.flags - sizeof(incoming.header);
        if (status) return status;
        ULONG size = result.bytes - sizeof(incoming.header);
        *length = sizeof(*message) + size;
        *message = (ALPC_PORT_MESSAGE){.DataLength = size, .TotalLength = *length,
            .Type = incoming.header.type, .MessageId = incoming.header.id,
            .ClientId = {ULongToHandle(incoming.header.process), ULongToHandle(incoming.header.thread)}};
        memcpy(message + 1, incoming.data, size);
        return STATUS_SUCCESS;
    }
}

NTSTATUS WINAPI NtAlpcCreatePort(HANDLE* result, OBJECT_ATTRIBUTES* attributes, ALPC_PORT_ATTRIBUTES* options)
{
    if (!attributes || attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->RootDirectory || attributes->Attributes || attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService) return STATUS_NOT_SUPPORTED;
    PortCall call = {.header = {WANI_ALPC_CREATE, 0, GetCurrentThreadId()}};
    NTSTATUS status = set_name(&call, attributes->ObjectName);
    return status ? status : create_port(result, &call, options);
}

NTSTATUS WINAPI NtAlpcConnectPort(HANDLE* result, UNICODE_STRING* name, OBJECT_ATTRIBUTES* attr,
    ALPC_PORT_ATTRIBUTES* options, DWORD flags, PSID sid, ALPC_PORT_MESSAGE* message, SIZE_T* length,
    ALPC_MESSAGE_ATTRIBUTES* send, ALPC_MESSAGE_ATTRIBUTES* receive, LARGE_INTEGER* timeout)
{
    if (!result || (message && !length)) return STATUS_ACCESS_VIOLATION;
    if (flags & ~ALPC_MSGFLG_SYNC_REQUEST || attr || sid || send || receive) return STATUS_NOT_SUPPORTED;
    PortCall call = {.header = {WANI_ALPC_CONNECT, 0, GetCurrentThreadId()}};
    NTSTATUS status = set_name(&call, name);
    if (status) return status;
    if (message) {
        if (*length < sizeof(*message) || message->TotalLength > *length) return STATUS_INVALID_PARAMETER;
        status = set_message(&call, message);
        if (status) return status;
    }
    HANDLE port;
    status = create_port(&port, &call, options);
    if (status) return status;
    ALPC_PORT_MESSAGE empty;
    SIZE_T size = sizeof(empty);
    uint32_t id;
    status = wani_object_id(port, WANI_OBJECT_ALPC, 1, &id);
    if (!status) status = receive_message(id, 0, message ? message : &empty, message ? length : &size, timeout);
    if (status) NtClose(port);
    else *result = port;
    return status;
}

NTSTATUS WINAPI NtAlpcAcceptConnectPort(HANDLE* result, HANDLE listener, DWORD flags, OBJECT_ATTRIBUTES* attr,
    ALPC_PORT_ATTRIBUTES* options, void* context, ALPC_PORT_MESSAGE* request, ALPC_MESSAGE_ATTRIBUTES* attributes,
    BOOLEAN accept)
{
    if (!request) return STATUS_ACCESS_VIOLATION;
    if (flags || attr || context || attributes) return STATUS_NOT_SUPPORTED;
    if (request->Type != WANI_ALPC_CONNECTION) return STATUS_INVALID_PARAMETER;
    PortCall call = {.header = {.operation = accept ? WANI_ALPC_ACCEPT : WANI_ALPC_REJECT,
        .thread = GetCurrentThreadId(), .message_id = request->MessageId}};
    NTSTATUS status = wani_object_id(listener, WANI_OBJECT_ALPC, 1, &call.header.object);
    if (status) return status;
    if (!accept) return call_port(&call, NULL);
    status = set_message(&call, request);
    return status ? status : create_port(result, &call, options);
}

NTSTATUS WINAPI NtAlpcSendWaitReceivePort(HANDLE port, DWORD flags, ALPC_PORT_MESSAGE* message,
    ALPC_MESSAGE_ATTRIBUTES* send, ALPC_PORT_MESSAGE* reply, SIZE_T* length,
    ALPC_MESSAGE_ATTRIBUTES* receive, LARGE_INTEGER* timeout)
{
    uint32_t id, filter = 0;
    NTSTATUS status = wani_object_id(port, WANI_OBJECT_ALPC, 1, &id);
    if (status) return status;
    if (send || receive || (flags && flags != ALPC_MSGFLG_SYNC_REQUEST && flags != ALPC_MSGFLG_REPLY_MESSAGE))
        return STATUS_NOT_SUPPORTED;
    if ((!message && !reply) || (flags && !message) || (reply && !length) ||
        (flags == ALPC_MSGFLG_SYNC_REQUEST && !reply)) return STATUS_INVALID_PARAMETER;
    if (message) {
        PortCall call = {.header = {WANI_ALPC_SEND, id, GetCurrentThreadId()}};
        status = set_message(&call, message);
        if (status) return status;
        call.header.type = flags == ALPC_MSGFLG_REPLY_MESSAGE ? WANI_ALPC_REPLY :
            flags == ALPC_MSGFLG_SYNC_REQUEST ? WANI_ALPC_REQUEST : WANI_ALPC_DATAGRAM;
        call.header.message_id = message->MessageId;
        status = call_port(&call, &filter);
        if (status) return status;
        message->MessageId = filter;
    }
    if (!reply) return STATUS_SUCCESS;
    return receive_message(id, flags == ALPC_MSGFLG_SYNC_REQUEST ? filter : 0, reply, length, timeout);
}

NTSTATUS WINAPI NtAlpcDisconnectPort(HANDLE port, ULONG flags)
{
    if (flags) return STATUS_NOT_SUPPORTED;
    PortCall call = {.header = {WANI_ALPC_DISCONNECT, 0, GetCurrentThreadId()}};
    NTSTATUS status = wani_object_id(port, WANI_OBJECT_ALPC, 1, &call.header.object);
    return status ? status : call_port(&call, NULL);
}

NTSTATUS wani_alpc_close(uint32_t id)
{
    const wani_alpc_request request = {WANI_ALPC_CLOSE, id, GetCurrentThreadId()};
    wani_pipe_result result;
    return (NTSTATUS)wani_pipe_service(&request, sizeof(request), NULL, 0, &result);
}

NTSTATUS WINAPI NtConnectPort(HANDLE* port, UNICODE_STRING* name, SECURITY_QUALITY_OF_SERVICE* qos,
    LPC_SECTION_WRITE* write, LPC_SECTION_READ* read, ULONG* maximum, void* data, ULONG* length)
{
    if (!port || !qos) return STATUS_ACCESS_VIOLATION;
    if (qos->Length != sizeof(*qos) || (data && !length)) return STATUS_INVALID_PARAMETER;
    if (write || read) return STATUS_NOT_SUPPORTED;
    struct { ALPC_PORT_MESSAGE header; BYTE data[WANI_ALPC_MAX_DATA]; } message;
    ULONG bytes = data ? *length : 0;
    if (bytes > WANI_ALPC_MAX_DATA) return STATUS_PORT_MESSAGE_TOO_LONG;
    SIZE_T size = sizeof(message.header) + bytes;
    message.header = (ALPC_PORT_MESSAGE){.TotalLength = size, .DataLength = bytes};
    if (bytes) memcpy(message.data, data, bytes);
    NTSTATUS status = NtAlpcConnectPort(port, name, NULL, NULL, 0, NULL, &message.header, &size,
        NULL, NULL, NULL);
    if (!status) {
        if (maximum) *maximum = WANI_ALPC_MAX_DATA;
        if (length) *length = message.header.DataLength;
        if (message.header.DataLength) memcpy(data, message.data, message.header.DataLength);
    }
    return status;
}
