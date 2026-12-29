/* SPDX-License-Identifier: Apache-2.0 */
#include "nt-internal.h"
#include "nls-profile.h"
#include "common/native_bridge.h"

#include "wani-nt-error-table.h"

NTSTATUS WINAPI NtQuerySystemTime(LARGE_INTEGER* time)
{
    wani_clock_reading reading;
    NTSTATUS status = (NTSTATUS)wani_clock_read(WANI_CLOCK_REALTIME, &reading);
    if (!status) memcpy(time, &reading.ticks, sizeof(reading.ticks));
    return status;
}

void WINAPI QueryInterruptTime(ULONGLONG* time)
{
    wani_clock_reading reading;
    if (!wani_clock_read(WANI_CLOCK_UPTIME, &reading)) *time = reading.ticks;
}

void WINAPI QueryInterruptTimePrecise(ULONGLONG* time)
{
    QueryInterruptTime(time);
}

BOOL WINAPI RtlQueryUnbiasedInterruptTime(ULONGLONG* time)
{
    if (!time) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wani_clock_reading reading;
    if (!set_ntstatus((NTSTATUS)wani_clock_read(WANI_CLOCK_ACTIVE_UPTIME, &reading))) return FALSE;
    *time = (ULONGLONG)reading.ticks;
    return TRUE;
}

BOOL WINAPI QueryUnbiasedInterruptTime(ULONGLONG* time) { return RtlQueryUnbiasedInterruptTime(time); }

void WINAPI QueryUnbiasedInterruptTimePrecise(ULONGLONG* time)
{
    wani_clock_reading reading;
    if (!wani_clock_read(WANI_CLOCK_ACTIVE_UPTIME_PRECISE, &reading)) *time = reading.ticks;
}

ULONGLONG WINAPI GetTickCount64(void)
{
    ULONGLONG time = 0;
    QueryInterruptTime(&time);
    return time / 10000;
}

ULONG WINAPI NtGetTickCount(void) { return (ULONG)GetTickCount64(); }
DWORD WINAPI GetTickCount(void) { return NtGetTickCount(); }

NTSTATUS WINAPI NtDelayExecution(BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    if (alertable) {
        NTSTATUS status;
        {
            __attribute__((cleanup(wani_completion_resume))) BOOL paused = wani_completion_pause();
            status = (NTSTATUS)wani_objects_wait(NULL, 0, WANI_WAIT_ALERTABLE |
                (timeout ? 0 : WANI_WAIT_INFINITE), timeout ? timeout->QuadPart : 0, GetCurrentThreadId());
        }
        if (status == STATUS_USER_APC) wani_dispatch_apcs();
        return status;
    }
    LONGLONG ticks = INT64_MIN;
    if (timeout) memcpy(&ticks, timeout, sizeof(ticks));
    __attribute__((cleanup(wani_completion_resume))) BOOL paused = ticks && wani_completion_pause();
    // NULL and the largest relative interval both outlast the session deadline.
    if (ticks == INT64_MIN) return (NTSTATUS)wani_clock_wait(WANI_CLOCK_WAIT_RELATIVE, INT64_MAX);
    if (ticks < 0) return (NTSTATUS)wani_clock_wait(WANI_CLOCK_WAIT_RELATIVE, -ticks);
    return (NTSTATUS)wani_clock_wait(WANI_CLOCK_WAIT_UNTIL_UTC, ticks);
}

typedef struct PreciseTimeAdjustment {
    ULONG64 adjustment, interval;
    BOOLEAN disabled;
} PreciseTimeAdjustment;

static NTSTATUS query_time_adjustment(void* buffer, ULONG length, ULONG* required)
{
    const BOOL precise = length == sizeof(PreciseTimeAdjustment);
    const ULONG size = precise ? sizeof(PreciseTimeAdjustment) : sizeof(SYSTEM_TIME_ADJUSTMENT_QUERY);
    if (length != size) {
        if (required) *required = size;
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (!buffer) return STATUS_ACCESS_VIOLATION;

    wani_clock_adjustment adjustment;
    const NTSTATUS status = (NTSTATUS)wani_get_clock_adjustment(
        precise ? WANI_CLOCK_ADJUSTMENT_PRECISE : WANI_CLOCK_ADJUSTMENT_STANDARD, &adjustment);
    if (status) return status;
    if (precise) {
        const PreciseTimeAdjustment result = {adjustment.adjustment_100ns, adjustment.interval_100ns, adjustment.disabled != 0};
        memcpy(buffer, &result, offsetof(PreciseTimeAdjustment, disabled) + sizeof(result.disabled));
    } else {
        const SYSTEM_TIME_ADJUSTMENT_QUERY result = {
            (ULONG)adjustment.adjustment_100ns, (ULONG)adjustment.interval_100ns, adjustment.disabled != 0};
        memcpy(buffer, &result, offsetof(SYSTEM_TIME_ADJUSTMENT_QUERY, TimeAdjustmentDisabled) +
            sizeof(result.TimeAdjustmentDisabled));
    }
    if (required) *required = size;
    return STATUS_SUCCESS;
}

_Static_assert(sizeof(TIME_ZONE_INFORMATION) == offsetof(wani_time_zone, key_name) &&
    sizeof(RTL_TIME_ZONE_INFORMATION) == sizeof(TIME_ZONE_INFORMATION), "Standard time zone layout");
_Static_assert(sizeof(DYNAMIC_TIME_ZONE_INFORMATION) == offsetof(wani_time_zone, active_rule) &&
    sizeof(RTL_DYNAMIC_TIME_ZONE_INFORMATION) == sizeof(DYNAMIC_TIME_ZONE_INFORMATION) &&
    offsetof(DYNAMIC_TIME_ZONE_INFORMATION, DynamicDaylightTimeDisabled) ==
        offsetof(wani_time_zone, dynamic_daylight_disabled), "Dynamic time zone layout");

static ULONG time_zone_size(uint32_t mode)
{
    return mode & WANI_CLOCK_ZONE_DYNAMIC ? sizeof(RTL_DYNAMIC_TIME_ZONE_INFORMATION) : sizeof(RTL_TIME_ZONE_INFORMATION);
}

static NTSTATUS read_time_zone(uint32_t mode, void* output, DWORD* active_rule)
{
    if (!output) return STATUS_ACCESS_VIOLATION;
    wani_time_zone zone;
    const NTSTATUS status = (NTSTATUS)wani_clock_zone(mode, &zone);
    if (status) return status;
    memcpy(output, &zone, time_zone_size(mode));
    if (active_rule) *active_rule = zone.active_rule;
    return STATUS_SUCCESS;
}

static NTSTATUS query_time_zone(uint32_t mode, void* buffer, ULONG length, ULONG* required)
{
    const ULONG size = time_zone_size(mode);
    if (required) *required = size;
    if (length < size) return STATUS_INFO_LENGTH_MISMATCH;
    return read_time_zone(mode, buffer, NULL);
}

NTSTATUS WINAPI RtlQueryTimeZoneInformation(RTL_TIME_ZONE_INFORMATION* info)
{
    return NtQuerySystemInformation(SystemCurrentTimeZoneInformation, info, sizeof(*info), NULL);
}

NTSTATUS WINAPI RtlQueryDynamicTimeZoneInformation(RTL_DYNAMIC_TIME_ZONE_INFORMATION* info)
{
    return NtQuerySystemInformation(SystemDynamicTimeZoneInformation, info, sizeof(*info), NULL);
}

DWORD WINAPI GetTimeZoneInformation(TIME_ZONE_INFORMATION* info)
{
    DWORD rule;
    return set_ntstatus(read_time_zone(WANI_CLOCK_ZONE_DISPLAY, info, &rule)) ? rule : TIME_ZONE_ID_INVALID;
}

DWORD WINAPI GetDynamicTimeZoneInformation(DYNAMIC_TIME_ZONE_INFORMATION* info)
{
    DWORD rule;
    return set_ntstatus(read_time_zone(WANI_CLOCK_ZONE_DISPLAY | WANI_CLOCK_ZONE_DYNAMIC, info, &rule))
        ? rule : TIME_ZONE_ID_INVALID;
}

DWORD WINAPI EnumDynamicTimeZoneInformation(DWORD index, DYNAMIC_TIME_ZONE_INFORMATION* info)
{
    if (!info) return ERROR_INVALID_PARAMETER;
    wani_time_zone entry;
    const NTSTATUS status = (NTSTATUS)wani_clock_zone_lookup(WANI_ZONE_ENUMERATE, index, NULL, &entry);
    if (status) return RtlNtStatusToDosError(status);
    memcpy(info, &entry, sizeof(*info));
    return ERROR_SUCCESS;
}

BOOL WINAPI GetTimeZoneInformationForYear(USHORT year, DYNAMIC_TIME_ZONE_INFORMATION* zone, TIME_ZONE_INFORMATION* rules)
{
    if (!rules) return set_ntstatus(STATUS_INVALID_PARAMETER);
    const uint32_t kind = zone ? WANI_ZONE_NAMED_YEAR_RULES : WANI_ZONE_CURRENT_YEAR_RULES;
    return set_ntstatus((NTSTATUS)wani_clock_zone_lookup(kind, year, (const void*)zone, rules));
}

DWORD WINAPI GetDynamicTimeZoneInformationEffectiveYears(const DYNAMIC_TIME_ZONE_INFORMATION* zone,
    DWORD* first, DWORD* last)
{
    if (!zone || !first || !last) return ERROR_INVALID_PARAMETER;
    wani_zone_years years;
    const NTSTATUS status = (NTSTATUS)wani_clock_zone_lookup(WANI_ZONE_EFFECTIVE_YEARS, 0, (const void*)zone, &years);
    if (status) return RtlNtStatusToDosError(status);
    *first = years.first;
    *last = years.last;
    return ERROR_SUCCESS;
}

static BOOL convert_calendar(uint32_t mode, const void* zone, const SYSTEMTIME* input, SYSTEMTIME* output)
{
    _Static_assert(sizeof(SYSTEMTIME) == sizeof(wani_calendar_time) &&
        offsetof(SYSTEMTIME, wDay) == offsetof(wani_calendar_time, day), "Calendar record layout");
    if (!input || !output) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (zone) mode |= WANI_CALENDAR_EXPLICIT_ZONE;
    return set_ntstatus((NTSTATUS)wani_clock_calendar(mode, (const wani_calendar_time*)input,
        zone, (wani_calendar_time*)output));
}

BOOL WINAPI SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* zone, const SYSTEMTIME* utc,
    SYSTEMTIME* local)
{
    return convert_calendar(0, zone, utc, local);
}

BOOL WINAPI TzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION* zone, const SYSTEMTIME* local,
    SYSTEMTIME* utc)
{
    return convert_calendar(WANI_CALENDAR_TO_UTC, zone, local, utc);
}

BOOL WINAPI SystemTimeToTzSpecificLocalTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* zone, const SYSTEMTIME* utc,
    SYSTEMTIME* local)
{
    return convert_calendar(WANI_CALENDAR_DYNAMIC, zone, utc, local);
}

BOOL WINAPI TzSpecificLocalTimeToSystemTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION* zone, const SYSTEMTIME* local,
    SYSTEMTIME* utc)
{
    return convert_calendar(WANI_CALENDAR_DYNAMIC | WANI_CALENDAR_TO_UTC, zone, local, utc);
}

static NTSTATUS copy_system_information(void* buffer, ULONG length, ULONG* required, const void* record, ULONG size)
{
    if (required) *required = size;
    if (length < size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    memcpy(buffer, record, size);
    return STATUS_SUCCESS;
}

ULONG WINAPI NtGetCurrentProcessorNumber(void) { return 0; }

ULONG WINAPI NtGetCurrentProcessorNumberEx(PROCESSOR_NUMBER* processor)
{
    if (processor) *processor = (PROCESSOR_NUMBER){0};
    return NtGetCurrentProcessorNumber();
}

ULONG WINAPI RtlGetCurrentProcessorNumber(void) { return NtGetCurrentProcessorNumber(); }
void WINAPI RtlGetCurrentProcessorNumberEx(PROCESSOR_NUMBER* processor) { NtGetCurrentProcessorNumberEx(processor); }
DWORD WINAPI GetCurrentProcessorNumber(void) { return NtGetCurrentProcessorNumber(); }
void WINAPI GetCurrentProcessorNumberEx(PROCESSOR_NUMBER* processor) { RtlGetCurrentProcessorNumberEx(processor); }

ULONG_PTR wani_guest_processor_mask(void)
{
    uint32_t count = wani_machine_profile()->processors;
    const uint32_t bits = (uint32_t)(sizeof(ULONG_PTR) * 8u);
    if (!count) count = 1;
    if (count >= bits) return ~(ULONG_PTR)0;
    return ((ULONG_PTR)1 << count) - 1;
}

static NTSTATUS forward_system_info(uint32_t kind, uint32_t query, void* buffer, ULONG length, ULONG* required)
{
    if (length && !buffer) return STATUS_ACCESS_VIOLATION;
    uint32_t needed = 0;
    const NTSTATUS status = (NTSTATUS)wani_system_info(kind, query, buffer, length, &needed);
    if (required) *required = needed;
    return status;
}

static NTSTATUS query_legacy_topology(void* buffer, ULONG length, ULONG* required)
{
#if defined(_WIN64) || defined(__wasm64__)
    return forward_system_info(SystemLogicalProcessorInformation, 0, buffer, length, required);
#else
    const ULONG_PTR mask = wani_guest_processor_mask();
    const SYSTEM_LOGICAL_PROCESSOR_INFORMATION records[] = {
        {.ProcessorMask = mask, .Relationship = RelationProcessorCore},
        {.ProcessorMask = mask, .Relationship = RelationNumaNode},
        {.ProcessorMask = mask, .Relationship = RelationProcessorPackage}
    };
    return copy_system_information(buffer, length, required, records, sizeof(records));
#endif
}

static NTSTATUS query_numa_map(void* buffer, ULONG length, ULONG* required)
{
#if defined(_WIN64) || defined(__wasm64__)
    return forward_system_info(SystemNumaProcessorMap, 0, buffer, length, required);
#else
    const SYSTEM_NUMA_INFORMATION map = {.ActiveProcessorsGroupAffinity = {{.Mask = wani_guest_processor_mask()}}};
    const ULONG full_size = offsetof(SYSTEM_NUMA_INFORMATION, ActiveProcessorsGroupAffinity) + sizeof(GROUP_AFFINITY);
    return copy_system_information(buffer, length, required, &map, length >= full_size ? full_size : sizeof(ULONG));
#endif
}

static NTSTATUS query_topology(LOGICAL_PROCESSOR_RELATIONSHIP kind, void* buffer, ULONG length, ULONG* required)
{
#if defined(_WIN64) || defined(__wasm64__)
    return forward_system_info(SystemLogicalProcessorInformationEx, (uint32_t)kind, buffer, length, required);
#else
    const ULONG_PTR mask = wani_guest_processor_mask();
    uint32_t count = wani_machine_profile()->processors;
    if (!count) count = 1;
    if (count > 32) count = 32;
    const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records[] = {
        {
            .Relationship = RelationProcessorCore,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor) + sizeof(PROCESSOR_RELATIONSHIP),
            .Processor = {.GroupCount = 1, .GroupMask = {{.Mask = mask}}}
        },
        {
            .Relationship = RelationNumaNode,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, NumaNode) + sizeof(NUMA_NODE_RELATIONSHIP),
            .NumaNode = {.GroupCount = 1, .GroupMask = {.Mask = mask}}
        },
        {
            .Relationship = RelationProcessorPackage,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor) + sizeof(PROCESSOR_RELATIONSHIP),
            .Processor = {.GroupCount = 1, .GroupMask = {{.Mask = mask}}}
        },
        {
            .Relationship = RelationGroup,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group) + sizeof(GROUP_RELATIONSHIP),
            .Group = {.MaximumGroupCount = 1, .ActiveGroupCount = 1,
                .GroupInfo = {{.MaximumProcessorCount = (BYTE)count, .ActiveProcessorCount = (BYTE)count,
                    .ActiveProcessorMask = mask}}}
        }
    };

    ULONG size = 0;
    for (size_t i = 0; i < ARRAYSIZE(records); ++i)
        if (kind == RelationAll || kind == records[i].Relationship) size += records[i].Size;
    if (required) *required = size;
    if (!size) return STATUS_UNSUCCESSFUL;
    if (length < size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    unsigned char* cursor = buffer;
    for (size_t i = 0; i < ARRAYSIZE(records); ++i) {
        if (kind != RelationAll && kind != records[i].Relationship) continue;
        memcpy(cursor, &records[i], records[i].Size);
        cursor += records[i].Size;
    }
    return STATUS_SUCCESS;
#endif
}

static NTSTATUS query_processor_times(void* buffer, ULONG length, ULONG* required)
{
    const ULONG size = sizeof(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION);
    if (required) *required = size;
    if (length != size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_process_times times;
    const NTSTATUS status = (NTSTATUS)wani_get_process_times(&times);
    if (status) return status;
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info = {
        .KernelTime.QuadPart = times.kernel, .UserTime.QuadPart = times.user
    };
    memcpy(buffer, &info, sizeof(info));
    return STATUS_SUCCESS;
}

static NTSTATUS query_idle_cycles(void* buffer, ULONG length, ULONG* required)
{
    const ULONGLONG cycles = 0;
    if (required) *required = sizeof(cycles);
    if (length < sizeof(cycles)) return STATUS_BUFFER_TOO_SMALL;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    memcpy(buffer, &cycles, sizeof(cycles));
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQuerySystemInformationEx(SYSTEM_INFORMATION_CLASS kind, void* query, ULONG query_length,
    void* buffer, ULONG length, ULONG* required)
{
    if (kind == SystemLogicalProcessorInformationEx) {
        LOGICAL_PROCESSOR_RELATIONSHIP relationship;
        if (!query || query_length < sizeof(relationship)) return STATUS_INVALID_PARAMETER;
        memcpy(&relationship, query, sizeof(relationship));
        return query_topology(relationship, buffer, length, required);
    }
    if (kind == SystemCpuSetInformation) {
        HANDLE process;
        if (!query || query_length < sizeof(process)) return STATUS_INVALID_PARAMETER;
        memcpy(&process, query, sizeof(process));
        if (process && process != NtCurrentProcess()) return STATUS_INVALID_HANDLE;
        return forward_system_info(SystemCpuSetInformation, 0, buffer, length, required);
    }
    if (kind == SystemProcessorIdleCycleTimeInformation) {
        USHORT group;
        if (!query || query_length < sizeof(group)) return STATUS_INVALID_PARAMETER;
        memcpy(&group, query, sizeof(group));
        if (group) return STATUS_INVALID_PARAMETER;
        return query_idle_cycles(buffer, length, required);
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS WINAPI NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS kind, void* buffer, ULONG length, ULONG* required)
{
    ULONG size;
    switch (kind) {
    case SystemBasicInformation: size = sizeof(SYSTEM_BASIC_INFORMATION); break;
    case SystemCpuInformation: size = sizeof(SYSTEM_CPU_INFORMATION); break;
    case SystemPerformanceInformation: size = sizeof(SYSTEM_PERFORMANCE_INFORMATION); break;
    case SystemProcessorPerformanceInformation: return query_processor_times(buffer, length, required);
    case SystemProcessorIdleCycleTimeInformation: return query_idle_cycles(buffer, length, required);
    case SystemLogicalProcessorInformation: return query_legacy_topology(buffer, length, required);
    case SystemNumaProcessorMap: return query_numa_map(buffer, length, required);
    case SystemTimeAdjustmentInformation: return query_time_adjustment(buffer, length, required);
    case SystemCurrentTimeZoneInformation: return query_time_zone(0, buffer, length, required);
    case SystemDynamicTimeZoneInformation: return query_time_zone(WANI_CLOCK_ZONE_DYNAMIC, buffer, length, required);
    case 3:   /* SystemTimeOfDayInformation */
    case 35:  /* SystemKernelDebuggerInformation */
    case 76:  /* SystemFirmwareTableInformation */
    case 90:  /* SystemBootEnvironmentInformation */
    case 103: /* SystemCodeIntegrityInformation */
    case 145: /* SystemSecureBootInformation */
    case 165:
    case 196:
    case 201:
        return forward_system_info((uint32_t)kind, 0, buffer, length, required);
    default: return STATUS_INVALID_INFO_CLASS;
    }
    if (required) *required = size;
    if (length != size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;

    if (kind == SystemCpuInformation) {
        const wani_machine* machine = wani_machine_profile();
        const SYSTEM_CPU_INFORMATION info = {
            .ProcessorArchitecture = (WORD)machine->processor_architecture,
            .ProcessorLevel = (WORD)machine->processor_level,
            .ProcessorRevision = (WORD)machine->processor_revision,
            .MaximumProcessors = machine->processors ? (WORD)machine->processors : 1
        };
        memcpy(buffer, &info, sizeof(info));
        return STATUS_SUCCESS;
    }

    wani_memory_usage usage;
    const NTSTATUS status = (NTSTATUS)wani_get_memory_usage(&usage);
    if (status) return status;
    const ULONG quota_pages = usage.limit_bytes / WANI_VM_PAGE_BYTES;
    const ULONG physical_pages = wani_machine_profile()->physical_pages ? wani_machine_profile()->physical_pages : quota_pages;
    if (kind == SystemBasicInformation) {
        const SYSTEM_BASIC_INFORMATION info = {
            .PageSize = WANI_VM_PAGE_BYTES,
            .MmNumberOfPhysicalPages = physical_pages,
            .MmHighestPhysicalPage = physical_pages - 1,
            .AllocationGranularity = WANI_VM_ALLOCATION_GRANULARITY,
            .LowestUserAddress = (void*)(uintptr_t)WANI_VM_ALLOCATION_GRANULARITY,
            .HighestUserAddress = (void*)(uintptr_t)(sizeof(void*) == 8 ? UINT64_C(0x7ffffffeffff) : UINT32_MAX),
            .ActiveProcessorsAffinityMask = wani_guest_processor_mask(),
            .NumberOfProcessors = wani_machine_profile()->processors ? wani_machine_profile()->processors : 1
        };
        memcpy(buffer, &info, sizeof(info));
    } else {
        const ULONG committed_pages = usage.committed_bytes / WANI_VM_PAGE_BYTES;
        const SYSTEM_PERFORMANCE_INFORMATION info = {
            .AvailablePages = physical_pages > committed_pages ? physical_pages - committed_pages : 0,
            .TotalCommittedPages = committed_pages,
            .TotalCommitLimit = physical_pages,
            .PeakCommitment = usage.peak_bytes / WANI_VM_PAGE_BYTES
        };
        memcpy(buffer, &info, sizeof(info));
    }
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtPowerInformation(POWER_INFORMATION_LEVEL level, PVOID input, ULONG input_length,
    PVOID output, ULONG output_length)
{
    (void)input;
    if (input_length) return STATUS_INVALID_PARAMETER;
    if (output_length && !output) return STATUS_ACCESS_VIOLATION;
    uint32_t kind = 0;
    if (level == SystemPowerCapabilities) kind = WANI_SYSINFO_POWER_CAPABILITIES;
    else if (level == SystemBatteryState) kind = WANI_SYSINFO_BATTERY_STATE;
    else return STATUS_NOT_IMPLEMENTED;
    uint32_t needed = 0;
    return (NTSTATUS)wani_system_info(kind, 0, output, output_length, &needed);
}

BOOL WINAPI GetSystemTimeAdjustmentPrecise(DWORD64* adjustment, DWORD64* interval, BOOL* disabled)
{
    PreciseTimeAdjustment info;
    const NTSTATUS status = NtQuerySystemInformation(SystemTimeAdjustmentInformation, &info, sizeof(info), NULL);
    if (!set_ntstatus(status)) return FALSE;
    *adjustment = info.adjustment;
    *interval = info.interval;
    *disabled = info.disabled;
    return TRUE;
}

static NTSTATUS convert_clock(uint32_t direction, const LARGE_INTEGER* time, LARGE_INTEGER* result)
{
    int64_t ticks, converted;
    memcpy(&ticks, time, sizeof(ticks));
    const NTSTATUS status = (NTSTATUS)wani_clock_convert(direction, ticks, &converted);
    if (!status) memcpy(result, &converted, sizeof(converted));
    return status;
}

NTSTATUS WINAPI RtlSystemTimeToLocalTime(const LARGE_INTEGER* utc, LARGE_INTEGER* local)
{
    return convert_clock(WANI_TIME_UTC_TO_LOCAL, utc, local);
}

NTSTATUS WINAPI RtlLocalTimeToSystemTime(const LARGE_INTEGER* local, LARGE_INTEGER* utc)
{
    return convert_clock(WANI_TIME_LOCAL_TO_UTC, local, utc);
}

LONGLONG WINAPI RtlGetSystemTimePrecise(void)
{
    wani_clock_reading reading;
    if (wani_clock_read(WANI_CLOCK_REALTIME_PRECISE, &reading)) __builtin_trap();
    return reading.ticks;
}

NTSTATUS WINAPI NtQueryPerformanceCounter(LARGE_INTEGER* counter, LARGE_INTEGER* frequency)
{
    wani_clock_reading reading;
    NTSTATUS status = (NTSTATUS)wani_clock_read(WANI_CLOCK_MONOTONIC, &reading);
    if (!status) {
        counter->QuadPart = reading.ticks;
        if (frequency) frequency->QuadPart = reading.ticks_per_second;
    }
    return status;
}

BOOL WINAPI RtlQueryPerformanceCounter(LARGE_INTEGER* counter)
{
    return NtQueryPerformanceCounter(counter, NULL) == STATUS_SUCCESS;
}

BOOL WINAPI RtlQueryPerformanceFrequency(LARGE_INTEGER* frequency)
{
    LARGE_INTEGER counter;
    return NtQueryPerformanceCounter(&counter, frequency) == STATUS_SUCCESS;
}

/* These kernelbase exports forward to NTDLL in WINE's spec. */
BOOL WINAPI QueryPerformanceCounter(LARGE_INTEGER* counter)
{
    return RtlQueryPerformanceCounter(counter);
}

BOOL WINAPI QueryPerformanceFrequency(LARGE_INTEGER* frequency)
{
    return RtlQueryPerformanceFrequency(frequency);
}

static const uint8_t month_days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
#define TICKS_PER_MILLISECOND INT64_C(10000)
#define TICKS_PER_DAY (INT64_C(86400000) * TICKS_PER_MILLISECOND)

static BOOL leap_year(int year)
{
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

static int days_in_month(int year, int month)
{
    return month_days[month - 1] + (month == 2 && leap_year(year));
}

static int days_before_year(int year)
{
    const int prior = year - 1;
    return prior * 365 + prior / 4 - prior / 100 + prior / 400;
}

void WINAPI RtlTimeToTimeFields(const LARGE_INTEGER* time, TIME_FIELDS* fields)
{
    const int days_per_cycle = 146097;
    LONGLONG ticks;
    memcpy(&ticks, time, sizeof(ticks));
    int days = (int)(ticks / TICKS_PER_DAY);
    LONGLONG within_day = ticks % TICKS_PER_DAY;
    if (within_day < 0) {
        within_day += TICKS_PER_DAY;
        --days;
    }
    const int milliseconds = (int)(within_day / TICKS_PER_MILLISECOND);
    const int weekday = ((days + 1) % 7 + 7) % 7; /* 1601-01-01 was Monday. */

    int day_of_cycle = days % days_per_cycle;
    if (day_of_cycle < 0) day_of_cycle += days_per_cycle;
    int year = 1601 + 400 * ((days - day_of_cycle) / days_per_cycle);
    int year_length = 365 + leap_year(year);
    while (day_of_cycle >= year_length) {
        day_of_cycle -= year_length;
        year_length = 365 + leap_year(++year);
    }
    int month = 1;
    int month_length = days_in_month(year, month);
    while (day_of_cycle >= month_length) {
        day_of_cycle -= month_length;
        month_length = days_in_month(year, ++month);
    }
    *fields = (TIME_FIELDS){(CSHORT)year, (CSHORT)month, (CSHORT)(day_of_cycle + 1),
        (CSHORT)(milliseconds / 3600000), (CSHORT)(milliseconds / 60000 % 60),
        (CSHORT)(milliseconds / 1000 % 60), (CSHORT)(milliseconds % 1000), (CSHORT)weekday};
}

BOOLEAN WINAPI RtlTimeFieldsToTime(TIME_FIELDS* fields, LARGE_INTEGER* time)
{
    const int year = fields->Year;
    const int month = fields->Month;
    if (year < 1601 || month < 1 || month > 12 ||
        fields->Day < 1 || fields->Day > days_in_month(year, month) ||
        fields->Hour < 0 || fields->Hour > 23 || fields->Minute < 0 || fields->Minute > 59 ||
        fields->Second < 0 || fields->Second > 59 || fields->Milliseconds < 0 || fields->Milliseconds > 999)
        return FALSE;

    int days = days_before_year(year) - days_before_year(1601) + fields->Day - 1;
    for (int preceding = 1; preceding < month; ++preceding)
        days += days_in_month(year, preceding);

    const int seconds = (fields->Hour * 60 + fields->Minute) * 60 + fields->Second;
    const LONGLONG within_day = (seconds * 1000 + fields->Milliseconds) * TICKS_PER_MILLISECOND;
    if (days > (INT64_MAX - within_day) / TICKS_PER_DAY) return FALSE;

    const LONGLONG ticks = days * TICKS_PER_DAY + within_day;
    memcpy(time, &ticks, sizeof(ticks));
    return TRUE;
}

ULONG WINAPI RtlNtStatusToDosErrorNoTeb(NTSTATUS status)
{
    const ULONG value = (ULONG)status;
    if (!value || (value & 0x20000000u)) return value;
    if ((value & 0xf0000000u) == 0xd0000000u) status = (NTSTATUS)(value & ~0x10000000u);
    const ULONG facility = (ULONG)status >> 16;
    if (facility == 0xc001 || facility == 0x8007 || facility == 0xc007) return (ULONG)status & UINT16_MAX;
    return map_status((ULONG)status);
}

ULONG WINAPI RtlNtStatusToDosError(NTSTATUS status)
{
    NtCurrentTeb()->LastStatusValue = status;
    return RtlNtStatusToDosErrorNoTeb(status);
}
