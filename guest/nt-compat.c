/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"

NTSTATUS WINAPI NtApphelpCacheControl(ULONG operation, void* context)
{
    enum { lookup_cdb = 6, refresh_cdb = 7, service_limit = 12 };
    if (operation == lookup_cdb || operation == refresh_cdb) return STATUS_SUCCESS;
    return operation < service_limit ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
}

NTSTATUS WINAPI NtManageHotPatch(ULONG operation, void* data, ULONG size, ULONG* returned)
{
    enum { query_single_patch = 8, check_enabled = 9, operation_limit = 11 };
    typedef struct {
        ULONG version;
        HANDLE process;
        void* image;
        ULONG flags;
        UNICODE_STRING path;
    } SinglePatch;

    if (returned) *returned = 0;
    if (operation == check_enabled) {
        if (size != 2 * sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data) return STATUS_ACCESS_VIOLATION;
        ULONG* info = data;
        if (info[0] != 1) return STATUS_INVALID_PARAMETER;
        info[1] = 0;
        return STATUS_SUCCESS;
    }
    if (operation == query_single_patch) {
        if (size != sizeof(SinglePatch)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data) return STATUS_ACCESS_VIOLATION;
        SinglePatch* info = data;
        if (info->version != 1) return STATUS_INVALID_PARAMETER;
        info->flags = 0;
        info->path.Length = 0;
        if (returned) *returned = sizeof(*info);
        return STATUS_SUCCESS;
    }
    return operation < operation_limit ? STATUS_NOT_SUPPORTED : STATUS_INVALID_INFO_CLASS;
}

NTSTATUS WINAPI NtManagePartition(HANDLE target, HANDLE source, ULONG operation, void* data, ULONG size)
{
    typedef struct {
        ULONG flags, node, channel, nodes;
        SIZE_T resident_available, committed, commit_limit, peak, total;
        SIZE_T available, zero, free, standby, standby_by_priority[8], repurposed_by_priority[8];
        SIZE_T maximum_commit, reserved;
        ULONG partition_id;
    } PartitionInformation;

    if (operation) return STATUS_INVALID_INFO_CLASS;
    if (target != NtCurrentProcess() || source) return STATUS_INVALID_HANDLE;
    if (size != sizeof(PartitionInformation)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!data) return STATUS_ACCESS_VIOLATION;
    wani_memory_usage usage;
    const NTSTATUS status = (NTSTATUS)wani_get_memory_usage(&usage);
    if (status) return status;
    const SIZE_T limit = usage.limit_bytes / WANI_VM_PAGE_BYTES;
    const SIZE_T committed = usage.committed_bytes / WANI_VM_PAGE_BYTES;
    const SIZE_T available = limit - committed;
    const PartitionInformation info = {.nodes = 1, .resident_available = available,
        .committed = committed, .commit_limit = limit, .peak = usage.peak_bytes / WANI_VM_PAGE_BYTES,
        .total = limit, .available = available, .free = available, .maximum_commit = limit};
    memcpy(data, &info, sizeof(info));
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtTraceControl(ULONG operation, void* input, ULONG input_size,
    void* output, ULONG output_size, ULONG* returned)
{
    enum { register_guid = 15, set_provider_traits = 27, enumerate_providers = 30 };
    operation &= 0x7fffffffu;
    if (returned) *returned = 0;
    switch (operation) {
    case register_guid:
        if (!input_size) return STATUS_INVALID_PARAMETER;
        if (returned) *returned = input_size;
        if (output_size < input_size) return STATUS_BUFFER_TOO_SMALL;
        if (!input || !output) return STATUS_ACCESS_VIOLATION;
        memmove(output, input, input_size);
        return STATUS_SUCCESS;
    case set_provider_traits:
        return STATUS_SUCCESS;
    case enumerate_providers:
        if (output_size && !output) return STATUS_ACCESS_VIOLATION;
        if (output_size) memset(output, 0, output_size);
        return STATUS_SUCCESS;
    default:
        return STATUS_NOT_SUPPORTED;
    }
}
