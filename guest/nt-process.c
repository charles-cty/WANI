/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"

/* An NT value of one is a Win32 error mode of zero. */
static ULONG process_error_mode = SEM_FAILCRITICALERRORS;
static ULONG process_priority_class = PROCESS_PRIOCLASS_NORMAL;
static ULONG process_disable_boost;
static ULONG process_page_priority = MEMORY_PRIORITY_NORMAL;
IO_COUNTERS wani_nt_process_io;
const ACCESS_MASK wani_nt_guest_process_rights = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
    PROCESS_SET_INFORMATION | PROCESS_TERMINATE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
    PROCESS_DUP_HANDLE | PROCESS_CREATE_THREAD | SYNCHRONIZE;

NTSTATUS WINAPI NtOpenProcess(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    const CLIENT_ID* client)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    if (!result || !attributes || !client) return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->ObjectName || attributes->RootDirectory || attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService || (attributes->Attributes & ~OBJ_INHERIT))
        return STATUS_NOT_SUPPORTED;
    if (client->UniqueThread || client->UniqueProcess != NtCurrentTeb()->ClientId.UniqueProcess)
        return STATUS_INVALID_CID;
    if (!access) return STATUS_INVALID_PARAMETER;
    if (access & ~wani_nt_guest_process_rights) return STATUS_NOT_SUPPORTED;
    if (access & PROCESS_QUERY_INFORMATION) access |= PROCESS_QUERY_LIMITED_INFORMATION;
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    return wani_nt_open_local_handle(wani_nt_free_handle_slot(), local_process, flags, access, result);
}

NTSTATUS wani_check_process_access(HANDLE process, ACCESS_MASK required)
{
    if (process == NtCurrentProcess()) return STATUS_SUCCESS;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
    const unsigned slot = wani_nt_find_handle(process);
    if (slot < ARRAYSIZE(wani_nt_handles)) {
        if (wani_nt_handles[slot].local_kind != local_process) return STATUS_OBJECT_TYPE_MISMATCH;
        return (wani_nt_handles[slot].access & required) == required ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }
    if (wani_nt_find_stream(process)) return STATUS_OBJECT_TYPE_MISMATCH;
    return STATUS_INVALID_HANDLE;
}

NTSTATUS WINAPI NtTerminateProcess(HANDLE process, LONG status)
{
    if (wani_is_child(process, FALSE)) return wani_child_terminate(process, status);
    const NTSTATUS access = wani_check_process_access(process, PROCESS_TERMINATE);
    if (access) return access;
    wani_process_exit((uint32_t)status);
}

NTSTATUS WINAPI NtIsProcessInJob(HANDLE process, HANDLE job)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (access) return access;
    return job ? STATUS_INVALID_HANDLE : STATUS_PROCESS_NOT_IN_JOB;
}

static NTSTATUS query_process_string(HANDLE process, PROCESSINFOCLASS kind, void* result,
    ULONG length, ULONG* returned_length)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (access) return access;

    const WCHAR* text = kind == ProcessImageFileName ? wani_process_image_name() : wani_command_line();
    if (!text) return STATUS_NO_MEMORY;
    const size_t max_units = UINT16_MAX / sizeof(WCHAR) - 1;
    size_t units = 0;
    while (units < max_units && text[units]) ++units;
    if (text[units]) return STATUS_NAME_TOO_LONG;

    const USHORT bytes = (USHORT)(units * sizeof(WCHAR));
    const USHORT capacity = bytes + sizeof(WCHAR);
    const ULONG required = sizeof(UNICODE_STRING) + capacity;
    if (kind == ProcessImageFileName && length >= required && !result) return STATUS_ACCESS_VIOLATION;
    if (returned_length) *returned_length = required;
    if (length < required) return STATUS_INFO_LENGTH_MISMATCH;
    if (!result) return STATUS_ACCESS_VIOLATION;

    const UNICODE_STRING info = {bytes, capacity, (WCHAR*)((unsigned char*)result + sizeof(UNICODE_STRING))};
    memcpy(info.Buffer, text, capacity);
    memcpy(result, &info, sizeof(info));
    return STATUS_SUCCESS;
}

static ULONG* process_setting(PROCESSINFOCLASS kind, ULONG* size)
{
    *size = sizeof(ULONG);
    switch (kind) {
    case ProcessDefaultHardErrorMode: return &process_error_mode;
    case ProcessPriorityBoost: return &process_disable_boost;
    case ProcessPagePriority: return &process_page_priority;
    case ProcessPriorityClass:
        *size = sizeof(PROCESS_PRIORITY_CLASS);
        return &process_priority_class;
    default: return NULL;
    }
}

LONG wani_process_base_priority(void)
{
    static const LONG base_priorities[] = {
        [0] = 8,
        [PROCESS_PRIOCLASS_IDLE] = 4,
        [PROCESS_PRIOCLASS_NORMAL] = 8,
        [PROCESS_PRIOCLASS_HIGH] = 13,
        [PROCESS_PRIOCLASS_BELOW_NORMAL] = 6,
        [PROCESS_PRIOCLASS_ABOVE_NORMAL] = 10
    };
    return base_priorities[__atomic_load_n(&process_priority_class, __ATOMIC_RELAXED)];
}

NTSTATUS WINAPI NtQueryInformationProcess(HANDLE process, PROCESSINFOCLASS kind, void* result,
    ULONG length, ULONG* returned_length)
{
    if (wani_is_child(process, FALSE)) {
        if (kind != ProcessBasicInformation) return STATUS_INVALID_INFO_CLASS;
        if (returned_length) *returned_length = sizeof(PROCESS_BASIC_INFORMATION);
        if (length != sizeof(PROCESS_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!result) return STATUS_ACCESS_VIOLATION;
        wani_process_state state;
        const NTSTATUS status = wani_child_query(process, FALSE, PROCESS_QUERY_LIMITED_INFORMATION, &state);
        if (status) return status;
        const PROCESS_BASIC_INFORMATION info = {.ExitStatus = state.complete ? (NTSTATUS)state.exit_code : STATUS_PENDING,
            .AffinityMask = wani_guest_processor_mask(), .BasePriority = 8, .UniqueProcessId = state.process_id,
            .InheritedFromUniqueProcessId = (ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess};
        memcpy(result, &info, sizeof(info));
        return STATUS_SUCCESS;
    }
    ULONG required;
    const ULONG* setting = process_setting(kind, &required);
    switch (kind) {
    case ProcessBasicInformation: required = sizeof(PROCESS_BASIC_INFORMATION); break;
    case ProcessIoCounters: required = sizeof(wani_nt_process_io); break;
    case ProcessAffinityMask: required = sizeof(ULONG_PTR); break;
    case ProcessTimes: required = sizeof(KERNEL_USER_TIMES); break;
    case ProcessCycleTime: required = sizeof(PROCESS_CYCLE_TIME_INFORMATION); break;
    case ProcessHandleCount: required = sizeof(ULONG); break;
    case ProcessWow64Information: required = sizeof(ULONG_PTR); break;
    case ProcessDebugPort: required = sizeof(ULONG_PTR); break;
    case ProcessSessionInformation: required = sizeof(ULONG); break;
    case ProcessImageFileName:
    case ProcessCommandLineInformation: return query_process_string(process, kind, result, length, returned_length);
    case ProcessVmCounters:
        required = length == sizeof(VM_COUNTERS) ? sizeof(VM_COUNTERS) : sizeof(VM_COUNTERS_EX);
        break;
    default: if (!setting) return STATUS_INVALID_INFO_CLASS;
    }
    if (length != required) return STATUS_INFO_LENGTH_MISMATCH;
    const NTSTATUS access = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (access) return access;
    if (!result) return STATUS_ACCESS_VIOLATION;

    if (setting) {
        const ULONG value = __atomic_load_n(setting, __ATOMIC_RELAXED);
        if (kind == ProcessPriorityClass) {
            const PROCESS_PRIORITY_CLASS priority = {.PriorityClass = (UCHAR)value};
            memcpy(result, &priority, sizeof(priority));
        } else memcpy(result, &value, required);
    } else if (kind == ProcessBasicInformation) {
        TEB* teb = NtCurrentTeb();
        const PROCESS_BASIC_INFORMATION info = {
            .ExitStatus = STATUS_PENDING,
            .PebBaseAddress = teb->Peb,
            .AffinityMask = wani_guest_processor_mask(),
            .BasePriority = wani_process_base_priority(),
            .UniqueProcessId = HandleToULong(teb->ClientId.UniqueProcess)
        };
        memcpy(result, &info, sizeof(info));
    } else if (kind == ProcessIoCounters) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        memcpy(result, &wani_nt_process_io, sizeof(wani_nt_process_io));
    } else if (kind == ProcessAffinityMask) {
        const ULONG_PTR mask = wani_guest_processor_mask();
        memcpy(result, &mask, sizeof(mask));
    } else if (kind == ProcessTimes) {
        wani_process_times times;
        const NTSTATUS status = (NTSTATUS)wani_get_process_times(&times);
        if (status) return status;
        KERNEL_USER_TIMES info = {0};
        info.CreateTime.QuadPart = times.creation;
        info.KernelTime.QuadPart = times.kernel;
        info.UserTime.QuadPart = times.user;
        memcpy(result, &info, sizeof(info));
    } else if (kind == ProcessCycleTime) {
        wani_process_cycles cycles;
        const NTSTATUS status = (NTSTATUS)wani_get_process_cycles(&cycles);
        if (status) return status;
        const PROCESS_CYCLE_TIME_INFORMATION info = {cycles.total, cycles.sample};
        memcpy(result, &info, sizeof(info));
    } else if (kind == ProcessVmCounters) {
        wani_memory_usage usage;
        const NTSTATUS status = (NTSTATUS)wani_get_memory_usage(&usage);
        if (status) return status;
        const VM_COUNTERS_EX info = {
            .PeakVirtualSize = usage.committed_bytes,
            .VirtualSize = usage.committed_bytes,
            .PeakWorkingSetSize = usage.peak_bytes,
            .WorkingSetSize = usage.committed_bytes,
            .PrivateUsage = usage.committed_bytes
        };
        memcpy(result, &info, required);
    } else if (kind == ProcessWow64Information || kind == ProcessDebugPort) {
        const ULONG_PTR value = 0;
        memcpy(result, &value, sizeof(value));
    } else if (kind == ProcessSessionInformation) {
        const ULONG session = NtCurrentTeb()->Peb->SessionId;
        memcpy(result, &session, sizeof(session));
    } else {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_nt_lock_handles();
        ULONG count = !!wani_nt_find_stream(WANI_STDIN_HANDLE) + !!wani_nt_find_stream(WANI_STDOUT_HANDLE) + !!wani_nt_find_stream(WANI_STDERR_HANDLE);
        for (unsigned slot = 0; slot < ARRAYSIZE(wani_nt_handles); ++slot)
            if (wani_nt_handles[slot].id) ++count;
        memcpy(result, &count, sizeof(count));
    }
    if (returned_length) *returned_length = required;
    return STATUS_SUCCESS;
}

BOOL WINAPI GetProcessIoCounters(HANDLE process, IO_COUNTERS* counters)
{
    return set_ntstatus(NtQueryInformationProcess(process, ProcessIoCounters, counters, sizeof(*counters), NULL));
}

BOOL WINAPI GetProcessAffinityMask(HANDLE process, DWORD_PTR* process_mask, DWORD_PTR* system_mask)
{
    if (!process_mask || !system_mask) return set_ntstatus(STATUS_INVALID_PARAMETER);
    const NTSTATUS status = NtQueryInformationProcess(process, ProcessAffinityMask, process_mask,
        sizeof(*process_mask), NULL);
    if (status) return set_ntstatus(status);
    *system_mask = wani_guest_processor_mask();
    return TRUE;
}

NTSTATUS WINAPI RtlWow64GetProcessMachines(HANDLE process, USHORT* machine, USHORT* native_machine)
{
    const NTSTATUS access = wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    if (access) return access;
    if (machine) *machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (native_machine) *native_machine = IMAGE_FILE_MACHINE_AMD64;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationProcess(HANDLE process, PROCESSINFOCLASS kind, void* value, ULONG length)
{
    ULONG required;
    ULONG* setting = process_setting(kind, &required);
    if (!setting) return STATUS_INVALID_INFO_CLASS;
    if (length != required) return STATUS_INFO_LENGTH_MISMATCH;
    const NTSTATUS access = wani_check_process_access(process, PROCESS_SET_INFORMATION);
    if (access) return access;
    if (!value) return STATUS_ACCESS_VIOLATION;
    ULONG updated;
    if (kind == ProcessPriorityClass) {
        PROCESS_PRIORITY_CLASS priority;
        memcpy(&priority, value, sizeof(priority));
        updated = priority.PriorityClass;
        if (updated > PROCESS_PRIOCLASS_ABOVE_NORMAL) return STATUS_INVALID_PARAMETER;
        if (updated == PROCESS_PRIOCLASS_REALTIME) return STATUS_PRIVILEGE_NOT_HELD;
    } else {
        memcpy(&updated, value, sizeof(updated));
        if (kind == ProcessPriorityBoost) updated = !!updated;
        if (kind == ProcessPagePriority &&
            (updated < MEMORY_PRIORITY_VERY_LOW || updated > MEMORY_PRIORITY_NORMAL)) return STATUS_INVALID_PARAMETER;
    }
    __atomic_store_n(setting, updated, __ATOMIC_RELAXED);
    return STATUS_SUCCESS;
}

UINT WINAPI GetErrorMode(void)
{
    return __atomic_load_n(&process_error_mode, __ATOMIC_RELAXED) ^ SEM_FAILCRITICALERRORS;
}

UINT WINAPI SetErrorMode(UINT mode)
{
    ULONG previous = __atomic_load_n(&process_error_mode, __ATOMIC_RELAXED);
    ULONG updated;
    do {
        updated = (mode | (previous & SEM_NOALIGNMENTFAULTEXCEPT)) ^ SEM_FAILCRITICALERRORS;
    } while (!__atomic_compare_exchange_n(&process_error_mode, &previous, updated, FALSE,
        __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return previous ^ SEM_FAILCRITICALERRORS;
}

void wani_count_io(BOOL writing, ULONG_PTR bytes)
{
    if (writing) {
        ++wani_nt_process_io.WriteOperationCount;
        wani_nt_process_io.WriteTransferCount += bytes;
    } else {
        ++wani_nt_process_io.ReadOperationCount;
        wani_nt_process_io.ReadTransferCount += bytes;
    }
}
