/* SPDX-License-Identifier: Apache-2.0 */
#include "async.h"
#include "device.h"
#include "consoleapi.h"
#include "realtimeapiset.h"
#include "wincon.h"
#include "winioctl.h"
#include <stdint.h>
#include "common/guest_abi.h"
#include "common/file_modes.h"
#include "wani-nt-error-table.h"

/* IDs remain monotonic across slot reuse. */
#define WANI_STDOUT_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 0))
#define WANI_STDERR_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 1))
#define WANI_STDIN_HANDLE ((HANDLE)(uintptr_t)(WANI_PSEUDOHANDLE_BASE + 2))

static _Thread_local TEB thread_environment;
static _Thread_local ACTIVATION_CONTEXT_STACK activation_stack;
static _Thread_local void* tls_modules[1];
extern char __stack_low[], __stack_high[];
typedef struct DirectoryBatch {
    unsigned char* data;
    uint32_t capacity, used, cursor;
} DirectoryBatch;
typedef struct GuestOpenFile {
    uint32_t identity;
    PRIORITY_HINT io_priority;
    BOOL directory;
    BOOL delete_pending;
    ACCESS_MASK access;
    ULONG mode;
    WCHAR drive;
    ULONG name_bytes;
    unsigned references;
    WCHAR* name;
    DirectoryBatch listing;
    WaniAsync async;
    WCHAR initial_name[];
} GuestOpenFile;
typedef struct GuestObject {
    uint32_t id;
    WaniObjectType type;
    uint32_t subtype;
    unsigned references;
    union {
        void* state;
        struct GuestObject* next_thread;
    };
    unsigned handle_count;
    WaniAsync async;
} GuestObject;
static void release_object(GuestObject*);
typedef struct GuestStream GuestStream;
typedef struct GuestHandle {
    uint32_t id;
    GuestOpenFile* file;
    OBJECT_HANDLE_FLAG_INFORMATION flags;
    /* Local kinds are the DOS directory, its numbered drive links, and the guest process. */
    USHORT local_kind;
    ACCESS_MASK access;
    GuestObject* object;
    GuestStream* stream;
} GuestHandle;
enum { local_dos_directory = 0, local_named_directory = UINT16_MAX - 2, local_object = UINT16_MAX - 1, local_process = UINT16_MAX };
struct GuestStream {
    BOOL closed;
    OBJECT_HANDLE_FLAG_INFORMATION flags;
    uint32_t slot;
};
static GuestHandle handles[4096];
/* The engine reserves ID 1 for the primary thread. Each running thread
 * retains a reference even after the last handle closes. */
static GuestObject primary_thread = {.id = 1, .type = WANI_OBJECT_THREAD, .references = 1};
static GuestObject* live_threads = &primary_thread;
/* Reserve the Win32 predefined HKEY values. */
static uint32_t next_local_handle = WANI_LOCAL_HANDLE_BASE + 0x100;
static RTL_CRITICAL_SECTION handles_lock = {.LockCount = -1};
static RTL_CRITICAL_SECTION directory_lock = {.LockCount = -1};
static WaniMutex standard_input_lock;
static WaniMutex standard_read_lock;
typedef struct SyncIo {
    struct SyncIo* next;
    IO_STATUS_BLOCK* io;
    DWORD thread;
    LONG cancelled;
} SyncIo;

static WaniMutex sync_io_lock;
static SyncIo* pending_io;
static _Thread_local SyncIo* active_io;

static void begin_io(SyncIo* item, IO_STATUS_BLOCK* io)
{
    const DWORD id = GetCurrentThreadId();
    wani_mutex_lock(&sync_io_lock);
    *item = (SyncIo){pending_io, io, id, FALSE};
    pending_io = active_io = item;
    wani_mutex_unlock(&sync_io_lock);
}

static void end_io(SyncIo* item)
{
    wani_mutex_lock(&sync_io_lock);
    SyncIo** link = &pending_io;
    while (*link != item) link = &(*link)->next;
    *link = item->next;
    active_io = NULL;
    wani_mutex_unlock(&sync_io_lock);
}

BOOL wani_io_cancelled(void)
{
    return active_io && __atomic_load_n(&active_io->cancelled, __ATOMIC_ACQUIRE);
}

NTSTATUS WINAPI NtCancelSynchronousIoFile(HANDLE thread, IO_STATUS_BLOCK* target, IO_STATUS_BLOCK* result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    if (thread == NtCurrentThread()) id = GetCurrentThreadId();
    else {
        NTSTATUS status = wani_object_id(thread, WANI_OBJECT_THREAD, THREAD_TERMINATE, &id);
        if (status) return status;
    }
    NTSTATUS status = STATUS_NOT_FOUND;
    wani_mutex_lock(&sync_io_lock);
    for (SyncIo* item = pending_io; item; item = item->next) {
        if (item->thread == id && (!target || item->io == target)) {
            __atomic_store_n(&item->cancelled, TRUE, __ATOMIC_RELEASE);
            status = STATUS_SUCCESS;
        }
    }
    wani_mutex_unlock(&sync_io_lock);
    result->Information = 0;
    return result->Status = status;
}

static NTSTATUS read_input(uint32_t id, uint32_t encoding, void* buffer, uint32_t capacity,
    uint32_t* count, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(end_io))) SyncIo item;
    begin_io(&item, io);
    for (;;) {
        NTSTATUS status = encoding ?
            (NTSTATUS)wani_terminal_read(id, encoding | WANI_READ_POLL, buffer, capacity, count) :
            (NTSTATUS)wani_io_read(id, WANI_IO_SEQUENTIAL | WANI_READ_POLL, 0, buffer, capacity, count);
        if (status != STATUS_PENDING) return status;
        const LARGE_INTEGER delay = {.QuadPart = -100000};
        status = NtDelayExecution(FALSE, &delay);
        if (status || wani_io_cancelled()) {
            const wani_object_request cancel = {WANI_CANCEL_INPUT, 0, item.thread, 0, 0};
            wani_object_state ignored;
            NTSTATUS cancelled = (NTSTATUS)wani_object_service(&cancel, sizeof(cancel), &ignored);
            return cancelled ? cancelled : status ? status : STATUS_CANCELLED;
        }
    }
}
static GuestStream standard_input, standard_output = {.slot = 1}, standard_error = {.slot = 2};
static unsigned find_handle(HANDLE handle);
static uint32_t standard_input_kind;
static void initialize_inherited_handles(void);
static WCHAR empty_environment[2];
static RTL_USER_PROCESS_PARAMETERS process_parameters = {
    .hStdOutput = WANI_STDOUT_HANDLE, .hStdError = WANI_STDERR_HANDLE,
    .dwFlags = STARTF_USESTDHANDLES, .Environment = empty_environment
};
static PEB process_environment = {
    .ProcessHeap = (HANDLE)(uintptr_t)1, .ProcessParameters = &process_parameters, .NumberOfProcessors = 1
};
/* An NT value of one is a Win32 error mode of zero. */
static ULONG process_error_mode = SEM_FAILCRITICALERRORS;
static ULONG process_priority_class = PROCESS_PRIOCLASS_NORMAL;
static ULONG process_disable_boost;
static ULONG process_page_priority = MEMORY_PRIORITY_NORMAL;
static IO_COUNTERS process_io;
const ULONG_PTR wani_guest_affinity = 1;
#define DOS_PATH_CAPACITY 4096u
static const ULONG guest_disk_type = FILE_DEVICE_DISK;
static const WCHAR nt_dos_prefix[] = { '\\', '?', '?', '\\' };
static const UNICODE_STRING dos_devices = RTL_CONSTANT_STRING(L"\\DosDevices");
static const UNICODE_STRING dos_alias = RTL_CONSTANT_STRING(L"\\??");
static struct {
    WCHAR name[3];
    UNICODE_STRING device;
} guest_drives[26];
static WCHAR drive_devices[26][32];
static unsigned guest_drive_count;
static WCHAR current_directory[DOS_PATH_CAPACITY];
static size_t current_directory_length;

static void initialize_namespace(void)
{
    static BOOL initialized;
    RtlEnterCriticalSection(&directory_lock);
    if (!initialized) {
        wani_startup_block block;
        if (wani_startup_read(WANI_STARTUP_NAMESPACE, NULL, 0, &block) || !block.bytes ||
            block.bytes > WANI_MAX_TRANSFER_BYTES) __builtin_trap();
        char* data = RtlAllocateHeap(GetProcessHeap(), 0, block.bytes);
        if (!data || wani_startup_read(WANI_STARTUP_NAMESPACE, data, block.bytes, &block) ||
            data[block.bytes - 1]) __builtin_trap();
        uint32_t offset = 0;
        while (offset < block.bytes) {
            uint32_t size = 0;
            while (offset + size < block.bytes && data[offset + size]) ++size;
            if (!offset) {
                uint32_t bytes;
                if (wani_text_convert(WANI_UTF8_TO_UTF16, data, size, current_directory,
                    sizeof(current_directory) - sizeof(WCHAR), &bytes)) __builtin_trap();
                current_directory_length = bytes / sizeof(WCHAR);
                current_directory[current_directory_length] = 0;
                for (size_t i = 0; i < current_directory_length; ++i)
                    if (current_directory[i] == '/') current_directory[i] = '\\';
            } else {
                const WCHAR letter = (WCHAR)data[offset];
                unsigned index = 0;
                while (index < guest_drive_count && guest_drives[index].name[0] != letter) ++index;
                if (index == guest_drive_count) {
                    if (index == 26) __builtin_trap();
                    guest_drives[index].name[0] = letter;
                    guest_drives[index].name[1] = ':';
                    static const WCHAR prefix[] = L"\\Device\\WaniVolume";
                    memcpy(drive_devices[index], prefix, sizeof(prefix));
                    drive_devices[index][ARRAYSIZE(prefix) - 1] = letter;
                    drive_devices[index][ARRAYSIZE(prefix)] = 0;
                    guest_drives[index].device = (UNICODE_STRING){sizeof(prefix), sizeof(prefix) + sizeof(WCHAR), drive_devices[index]};
                    ++guest_drive_count;
                }
            }
            offset += size + 1;
        }
        RtlFreeHeap(GetProcessHeap(), 0, data);
        initialized = TRUE;
    }
    RtlLeaveCriticalSection(&directory_lock);
}

static RTL_CRITICAL_SECTION* lock_handles(void)
{
    RtlEnterCriticalSection(&handles_lock);
    return &handles_lock;
}

static RTL_CRITICAL_SECTION* lock_directory(void)
{
    RtlEnterCriticalSection(&directory_lock);
    return &directory_lock;
}

static void initialize_standard_input(void)
{
    wani_mutex_lock(&standard_input_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* lock = &standard_input_lock;
    static BOOL initialized;
    if (initialized) return;
    const BOOL closed = wani_io_query(wani_inherited_handle(0), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &standard_input_kind) != 0;
    __atomic_store_n(&standard_input.closed, closed, __ATOMIC_RELEASE);
    initialized = TRUE;
}

static HANDLE* standard_handle_slot(DWORD kind)
{
    switch (kind) {
    case STD_INPUT_HANDLE:
        initialize_standard_input();
        return &process_parameters.hStdInput;
    case STD_OUTPUT_HANDLE: return &process_parameters.hStdOutput;
    case STD_ERROR_HANDLE: return &process_parameters.hStdError;
    default: return NULL;
    }
}

static GuestStream* standard_stream(HANDLE handle)
{
    if (handle == WANI_STDIN_HANDLE) {
        initialize_standard_input();
        return &standard_input;
    }
    if (handle == WANI_STDOUT_HANDLE) return &standard_output;
    if (handle == WANI_STDERR_HANDLE) return &standard_error;
    return NULL;
}

static GuestStream* find_stream(HANDLE handle)
{
    GuestStream* stream = standard_stream(handle);
    if (!stream) { const unsigned slot = find_handle(handle); if (slot < ARRAYSIZE(handles)) stream = handles[slot].stream; }
    return stream && !__atomic_load_n(&stream->closed, __ATOMIC_ACQUIRE) ? stream : NULL;
}

static uint32_t stream_id(HANDLE handle);
static uint32_t stream_id(HANDLE handle)
{
    const unsigned slot = find_handle(handle);
    if (slot < ARRAYSIZE(handles) && handles[slot].stream) return handles[slot].id;
    const GuestStream* stream = find_stream(handle);
    return stream ? wani_inherited_handle(stream->slot) : 0;
}
static int stream_slot(HANDLE handle)
{
    const GuestStream* stream = find_stream(handle);
    return stream ? (int)stream->slot : -1;
}
static uint32_t output_stream(HANDLE handle)
{
    return stream_slot(handle) > 0 ? stream_id(handle) : 0;
}

BOOL WINAPI GetConsoleMode(HANDLE handle, DWORD* mode)
{
    const uint32_t stream = output_stream(handle);
    if (!stream && (stream_slot(handle) != 0))
        return set_ntstatus(STATUS_INVALID_HANDLE);
    if (!mode) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    uint32_t result;
    if (!set_ntstatus((NTSTATUS)wani_terminal_query(stream ? stream : stream_id(handle), WANI_TERMINAL_MODE, &result))) return FALSE;
    *mode = result;
    return TRUE;
}

BOOL WINAPI SetConsoleMode(HANDLE handle, DWORD mode)
{
    if (stream_slot(handle) < 0) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus((NTSTATUS)wani_terminal_set_mode(stream_id(handle), mode));
}

UINT WINAPI GetConsoleCP(void)
{
    if (!find_stream(WANI_STDIN_HANDLE)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    uint32_t code_page;
    return set_ntstatus((NTSTATUS)wani_terminal_query(wani_inherited_handle(0), WANI_TERMINAL_CODE_PAGE, &code_page)) ? code_page : 0;
}

UINT WINAPI GetConsoleOutputCP(void)
{
    uint32_t code_page;
    NTSTATUS status = STATUS_INVALID_HANDLE;
    if (find_stream(WANI_STDOUT_HANDLE)) status = (NTSTATUS)wani_terminal_query(wani_inherited_handle(1), WANI_TERMINAL_CODE_PAGE, &code_page);
    if (status && find_stream(WANI_STDERR_HANDLE)) status = (NTSTATUS)wani_terminal_query(wani_inherited_handle(2), WANI_TERMINAL_CODE_PAGE, &code_page);
    return set_ntstatus(status) ? code_page : 0;
}

static BOOL query_console_output(HANDLE handle, uint32_t kind, void* result)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus((NTSTATUS)wani_terminal_query(stream ? stream : stream_id(handle), kind, result));
}

BOOL WINAPI GetConsoleScreenBufferInfo(HANDLE handle, CONSOLE_SCREEN_BUFFER_INFO* info)
{
    if (!info) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    wani_terminal_screen screen;
    if (!query_console_output(handle, WANI_TERMINAL_SCREEN, &screen)) return FALSE;
    *info = (CONSOLE_SCREEN_BUFFER_INFO){
        {screen.buffer.columns, screen.buffer.rows}, {screen.cursor.columns, screen.cursor.rows},
        screen.attributes, {screen.left, screen.top, screen.right, screen.bottom},
        {screen.max_window.columns, screen.max_window.rows}
    };
    return TRUE;
}

BOOL WINAPI SetConsoleTextAttribute(HANDLE handle, WORD attributes)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    return set_ntstatus(wani_terminal_set_attributes(stream, attributes));
}

static BOOL write_console(HANDLE handle, const void* buffer, DWORD length, DWORD* written,
    const void* reserved, uint32_t encoding, uint32_t unit_bytes)
{
    const uint32_t stream = output_stream(handle);
    if (!stream) return set_ntstatus(STATUS_INVALID_HANDLE);
    if (reserved || length > WANI_MAX_TRANSFER_BYTES / unit_bytes) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (!buffer && length) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    uint32_t transferred;
    if (!set_ntstatus((NTSTATUS)wani_terminal_write(stream, encoding, buffer, length * unit_bytes, &transferred)))
        return FALSE;
    if (written) *written = transferred / unit_bytes;
    return TRUE;
}

BOOL WINAPI WriteConsoleA(HANDLE handle, const void* buffer, DWORD length, DWORD* written, void* reserved)
{
    return write_console(handle, buffer, length, written, reserved, WANI_TERMINAL_ANSI, 1);
}

BOOL WINAPI WriteConsoleW(HANDLE handle, const void* buffer, DWORD length, DWORD* written, void* reserved)
{
    return write_console(handle, buffer, length, written, reserved, WANI_TERMINAL_UTF16, sizeof(WCHAR));
}

static BOOL read_console(HANDLE handle, void* buffer, DWORD capacity, DWORD* read,
    const void* control, uint32_t encoding, uint32_t unit_bytes)
{
    if (stream_slot(handle) != 0) return set_ntstatus(STATUS_INVALID_HANDLE);
    if (control || capacity > WANI_MAX_TRANSFER_BYTES / unit_bytes) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if ((!buffer && capacity) || !read) return set_ntstatus(STATUS_ACCESS_VIOLATION);
    wani_mutex_lock(&standard_read_lock);
    __attribute__((cleanup(wani_mutex_release))) WaniMutex* input_lock = &standard_read_lock;
    uint32_t transferred;
    if (!set_ntstatus(read_input(stream_id(handle), encoding, buffer, capacity * unit_bytes, &transferred, NULL)))
        return FALSE;
    *read = transferred / unit_bytes;
    return TRUE;
}

BOOL WINAPI ReadConsoleA(HANDLE handle, void* buffer, DWORD capacity, DWORD* read, void* control)
{
    return read_console(handle, buffer, capacity, read, control, WANI_TERMINAL_ANSI, 1);
}

BOOL WINAPI ReadConsoleW(HANDLE handle, void* buffer, DWORD capacity, DWORD* read, void* control)
{
    return read_console(handle, buffer, capacity, read, control, WANI_TERMINAL_UTF16, sizeof(WCHAR));
}

_Static_assert(sizeof(INPUT_RECORD) == WANI_TERMINAL_RECORD_BYTES, "Console record ABI");

BOOL WINAPI ReadConsoleInputA(HANDLE handle, INPUT_RECORD* buffer, DWORD capacity, DWORD* read)
{
    return read_console(handle, buffer, capacity, read, NULL, WANI_TERMINAL_RECORDS_ANSI, sizeof(*buffer));
}

BOOL WINAPI ReadConsoleInputW(HANDLE handle, INPUT_RECORD* buffer, DWORD capacity, DWORD* read)
{
    return read_console(handle, buffer, capacity, read, NULL, WANI_TERMINAL_RECORDS_UTF16, sizeof(*buffer));
}

HANDLE WINAPI GetStdHandle(DWORD kind)
{
    const HANDLE* slot = standard_handle_slot(kind);
    if (!slot) {
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    const HANDLE handle = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    const GuestStream* stream = standard_stream(handle);
    return stream && !find_stream(handle) ? NULL : handle;
}

BOOL WINAPI SetStdHandleEx(DWORD kind, HANDLE handle, HANDLE* previous)
{
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    HANDLE* slot = standard_handle_slot(kind);
    if (!slot) {
        if (previous) *previous = NULL;
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const HANDLE old = __atomic_exchange_n(slot, handle, __ATOMIC_ACQ_REL);
    if (previous) *previous = old;
    return TRUE;
}

BOOL WINAPI SetStdHandle(DWORD kind, HANDLE handle) { return SetStdHandleEx(kind, handle, NULL); }

TEB* WINAPI NtCurrentTeb(void)
{
    if (!thread_environment.ClientId.UniqueProcess) {
        uint32_t id;
        if (wani_process_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueProcess = (HANDLE)(uintptr_t)id;
        if (wani_thread_id(&id)) __builtin_trap();
        thread_environment.ClientId.UniqueThread = (HANDLE)(uintptr_t)id;
        thread_environment.Peb = &process_environment;
        thread_environment.Tib.Self = &thread_environment.Tib;
        wani_stack_bounds stack;
        wani_thread_stack_bounds(&stack);
        thread_environment.Tib.StackBase = stack.top ? (void*)(uintptr_t)stack.top : __stack_high;
        thread_environment.Tib.StackLimit = stack.limit ? (void*)(uintptr_t)stack.limit : __stack_low;
        thread_environment.DeallocationStack = stack.reservation ? (void*)(uintptr_t)stack.reservation : __stack_low;
        tls_modules[0] = __builtin_thread_pointer();
        thread_environment.ThreadLocalStoragePointer = tls_modules;
        thread_environment.ActivationContextStackPointer = &activation_stack;
        thread_environment.StaticUnicodeString.Buffer = thread_environment.StaticUnicodeBuffer;
        thread_environment.StaticUnicodeString.MaximumLength = sizeof(thread_environment.StaticUnicodeBuffer);
    }
    return &thread_environment;
}
_Static_assert(sizeof(WCHAR) == 2 && sizeof(LONG) == 4 && sizeof(SIZE_T) == sizeof(void*), "Guest Windows data model");
_Static_assert(offsetof(TEB, ClientId) == 8 * sizeof(void*), "WINE process identifier layout");
_Static_assert(offsetof(TEB, LastErrorValue) == 13 * sizeof(void*), "WINE last-error layout");

PEB* WINAPI RtlGetCurrentPeb(void)
{
    return NtCurrentTeb()->Peb;
}

void wani_initialize_process(void)
{
    initialize_standard_input();
    if (!__atomic_load_n(&standard_input.closed, __ATOMIC_ACQUIRE))
        process_parameters.hStdInput = WANI_STDIN_HANDLE;
    initialize_inherited_handles();
}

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
        LARGE_INTEGER deadline = wani_deadline(timeout);
        for (;;) {
            if (wani_dispatch_apcs()) return STATUS_USER_APC;
            NTSTATUS status = wani_wait_slice(deadline);
            if (status) return status == STATUS_TIMEOUT ? STATUS_SUCCESS : status;
        }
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

static NTSTATUS query_legacy_topology(void* buffer, ULONG length, ULONG* required)
{
    static const SYSTEM_LOGICAL_PROCESSOR_INFORMATION records[] = {
        {.ProcessorMask = 1, .Relationship = RelationProcessorCore},
        {.ProcessorMask = 1, .Relationship = RelationNumaNode},
        {.ProcessorMask = 1, .Relationship = RelationProcessorPackage}
    };
    return copy_system_information(buffer, length, required, records, sizeof(records));
}

static NTSTATUS query_numa_map(void* buffer, ULONG length, ULONG* required)
{
    static const SYSTEM_NUMA_INFORMATION map = {.ActiveProcessorsGroupAffinity = {{.Mask = 1}}};
    const ULONG full_size = offsetof(SYSTEM_NUMA_INFORMATION, ActiveProcessorsGroupAffinity) + sizeof(GROUP_AFFINITY);
    return copy_system_information(buffer, length, required, &map, length >= full_size ? full_size : sizeof(ULONG));
}

static NTSTATUS query_topology(LOGICAL_PROCESSOR_RELATIONSHIP kind, void* buffer, ULONG length, ULONG* required)
{
    static const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records[] = {
        {
            .Relationship = RelationProcessorCore,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor) + sizeof(PROCESSOR_RELATIONSHIP),
            .Processor = {.GroupCount = 1, .GroupMask = {{.Mask = 1}}}
        },
        {
            .Relationship = RelationNumaNode,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, NumaNode) + sizeof(NUMA_NODE_RELATIONSHIP),
            .NumaNode = {.GroupCount = 1, .GroupMask = {.Mask = 1}}
        },
        {
            .Relationship = RelationProcessorPackage,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor) + sizeof(PROCESSOR_RELATIONSHIP),
            .Processor = {.GroupCount = 1, .GroupMask = {{.Mask = 1}}}
        },
        {
            .Relationship = RelationGroup,
            .Size = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group) + sizeof(GROUP_RELATIONSHIP),
            .Group = {.MaximumGroupCount = 1, .ActiveGroupCount = 1,
                .GroupInfo = {{.MaximumProcessorCount = 1, .ActiveProcessorCount = 1, .ActiveProcessorMask = 1}}}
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
        const SYSTEM_CPU_SET_INFORMATION cpu = {.Size = sizeof(cpu), .Type = CpuSetInformation,
            .CpuSet = {.Id = 0x100}};
        const NTSTATUS status = copy_system_information(buffer, length, required, &cpu, sizeof(cpu));
        return status == STATUS_INFO_LENGTH_MISMATCH ? STATUS_BUFFER_TOO_SMALL : status;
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
    default: return STATUS_INVALID_INFO_CLASS;
    }
    if (required) *required = size;
    if (length != size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;

    if (kind == SystemCpuInformation) {
        const SYSTEM_CPU_INFORMATION info = {
            .ProcessorArchitecture = PROCESSOR_ARCHITECTURE_UNKNOWN,
            .MaximumProcessors = 1
        };
        memcpy(buffer, &info, sizeof(info));
        return STATUS_SUCCESS;
    }

    wani_memory_usage usage;
    const NTSTATUS status = (NTSTATUS)wani_get_memory_usage(&usage);
    if (status) return status;
    const ULONG limit_pages = usage.limit_bytes / WANI_VM_PAGE_BYTES;
    if (kind == SystemBasicInformation) {
        const SYSTEM_BASIC_INFORMATION info = {
            .PageSize = WANI_VM_PAGE_BYTES,
            .MmNumberOfPhysicalPages = limit_pages,
            .MmHighestPhysicalPage = limit_pages - 1,
            .AllocationGranularity = WANI_VM_ALLOCATION_GRANULARITY,
            .LowestUserAddress = (void*)(uintptr_t)WANI_VM_ALLOCATION_GRANULARITY,
            .HighestUserAddress = (void*)(uintptr_t)(sizeof(void*) == 8 ? UINT64_C(0x7ffffffeffff) : UINT32_MAX),
            .ActiveProcessorsAffinityMask = wani_guest_affinity,
            .NumberOfProcessors = 1
        };
        memcpy(buffer, &info, sizeof(info));
    } else {
        const ULONG committed_pages = usage.committed_bytes / WANI_VM_PAGE_BYTES;
        const SYSTEM_PERFORMANCE_INFORMATION info = {
            .AvailablePages = limit_pages - committed_pages,
            .TotalCommittedPages = committed_pages,
            .TotalCommitLimit = limit_pages,
            .PeakCommitment = usage.peak_bytes / WANI_VM_PAGE_BYTES
        };
        memcpy(buffer, &info, sizeof(info));
    }
    return STATUS_SUCCESS;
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

static BOOL path_separator(WCHAR value)
{
    return value == '/' || value == '\\';
}

static unsigned find_drive(WCHAR letter)
{
    initialize_namespace();
    if (letter >= 'a' && letter <= 'z') letter -= 'a' - 'A';
    for (unsigned index = 0; index < guest_drive_count; ++index)
        if (letter == guest_drives[index].name[0]) return index;
    return guest_drive_count;
}

ULONG wani_drive_mask(void)
{
    initialize_namespace();
    ULONG mask = 0;
    for (unsigned i = 0; i < guest_drive_count; ++i) mask |= 1u << (guest_drives[i].name[0] - 'A');
    return mask;
}

static BOOL drive_exists(WCHAR letter)
{
    const unsigned drive = find_drive(letter);
    return drive < guest_drive_count;
}

static size_t resolve_dos_path(const WCHAR* source, size_t length, WCHAR* path)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    if (!length || length >= DOS_PATH_CAPACITY) return 0;
    for (size_t index = 0; index < length; ++index)
        if (!source[index]) return 0;

    size_t consumed = 0, written = 0;
    if (!written && length >= 2 && source[1] == ':') {
        if (length < 3 || !path_separator(source[2])) return 0;
    } else if (!written && path_separator(source[0])) {
        if (length >= 2 && path_separator(source[1])) return 0;
        path[0] = current_directory[0];
        path[1] = ':';
        written = 2;
    } else if (!written) {
        if (source[0] == '.' && (length == 1 || path_separator(source[1])))
            consumed = length == 1 ? 1 : 2;
        written = current_directory_length;
        memcpy(path, current_directory, written * sizeof(WCHAR));
        if (consumed < length && path[written - 1] != '\\') path[written++] = '\\';
    }
    if (written + length - consumed >= DOS_PATH_CAPACITY) return 0;
    while (consumed < length) {
        WCHAR character = source[consumed++];
        path[written++] = path_separator(character) ? '\\' : character;
    }
    path[written] = 0;
    return written;
}

ULONG WINAPI RtlGetFullPathName_U(const WCHAR* source, ULONG capacity, WCHAR* buffer, WCHAR** part)
{
    if (!source || !*source) return 0;
    if (part) *part = NULL;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR path[DOS_PATH_CAPACITY];
    const size_t length = resolve_dos_path(source, source_length, path);
    if (!length || !drive_exists(path[0])) return 0;

    /* Normalize the displayed DOS path without performing any filesystem operation. */
    size_t write = 3;
    for (size_t read = 3; read < length;) {
        if (path[read] == '\\') {
            ++read;
            continue;
        }
        const size_t start = read;
        while (read < length && path[read] != '\\') ++read;
        const size_t count = read - start;
        if (count == 1 && path[start] == '.') continue;
        if (count == 2 && path[start] == '.' && path[start + 1] == '.') {
            while (write > 3 && path[write - 1] != '\\') --write;
            if (write > 3) --write;
            continue;
        }
        if (write > 3) path[write++] = '\\';
        for (size_t index = 0; index < count; ++index) path[write++] = path[start + index];
    }
    if (write > 3 && path_separator(source[source_length - 1])) {
        if (write == DOS_PATH_CAPACITY - 1) return 0;
        path[write++] = '\\';
    }
    path[write] = 0;

    const ULONG bytes = write * sizeof(WCHAR);
    const ULONG required = bytes + sizeof(WCHAR);
    if (capacity < required) return required;
    memcpy(buffer, path, required);
    if (part && path[write - 1] != '\\') {
        while (path[write - 1] != '\\') --write;
        *part = buffer + write;
    }
    return bytes;
}

NTSTATUS WINAPI RtlDosPathNameToNtPathName_U_WithStatus(const WCHAR* source, UNICODE_STRING* result,
    WCHAR** part, CURDIR* relative)
{
    (void)relative;
    if (!source || !result) return STATUS_OBJECT_NAME_INVALID;
    const WCHAR* alias = source;
    if (!wcsnicmp(source, L"\\\\.\\", 4) || !wcsnicmp(source, L"\\\\?\\", 4)) alias += 4;
    WCHAR translated[DOS_PATH_CAPACITY];
    if (alias != source && !wcsnicmp(alias, L"Volume{", 7)) {
        SIZE_T units = wcslen(source);
        WCHAR letter = wani_volume_letter(source, units);
        if (!letter || (units > 48 && !path_separator(source[48]))) return STATUS_OBJECT_PATH_NOT_FOUND;
        if (units >= DOS_PATH_CAPACITY) return STATUS_NAME_TOO_LONG;
        translated[0] = letter;
        translated[1] = ':';
        memcpy(translated + 2, source + 48, (units - 47) * 2);
        if (units == 48) alias = translated;
        else alias = source = translated;
    }
    if (!wcsicmp(alias, L"NUL") || !wcsicmp(alias, L"CONIN$") || !wcsicmp(alias, L"CONOUT$") ||
        (alias != source && (!wcsicmp(alias, L"MountPointManager") || !wcsicmp(alias, L"KsecDD") ||
         !wcsicmp(alias, L"ConDrv") || (alias[0] && alias[1] == ':' && !alias[2])))) {
        WCHAR path[40] = L"\\??\\";
        wcscpy(path + 4, alias);
        if (part) *part = NULL;
        return RtlCreateUnicodeString(result, path) ? STATUS_SUCCESS : STATUS_NO_MEMORY;
    }
    if (!wcsnicmp(source, L"\\\\.\\pipe\\", 9) || !wcsnicmp(source, L"\\\\?\\pipe\\", 9)) {
        const SIZE_T units = wcslen(source);
        if (units >= DOS_PATH_CAPACITY || units * sizeof(WCHAR) > UINT16_MAX - sizeof(WCHAR))
            return STATUS_NAME_TOO_LONG;
        WCHAR* name = RtlAllocateHeap(GetProcessHeap(), 0, (units + 1) * sizeof(WCHAR));
        if (!name) return STATUS_NO_MEMORY;
        memcpy(name, source, (units + 1) * sizeof(WCHAR));
        memcpy(name, nt_dos_prefix, sizeof(nt_dos_prefix));
        *result = (UNICODE_STRING){units * sizeof(WCHAR), (units + 1) * sizeof(WCHAR), name};
        if (part) *part = name + 9;
        return STATUS_SUCCESS;
    }
    /* Accept the extended DOS spelling returned by GetFinalPathNameByHandle. */
    if (source[0] == '\\' && source[1] == '\\' && source[2] == '?' && source[3] == '\\' &&
        source[4] && source[5] == ':' && source[6] == '\\') source += 4;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR path_storage[DOS_PATH_CAPACITY];
    size_t length = resolve_dos_path(source, source_length, path_storage);
    if (!length) return STATUS_OBJECT_NAME_INVALID;
    const size_t prefix_units = sizeof(nt_dos_prefix) / sizeof(WCHAR);
    const size_t total = prefix_units + length;
    result->Buffer = RtlAllocateHeap(GetProcessHeap(), 0, (total + 1) * sizeof(WCHAR));
    if (!result->Buffer) return STATUS_NO_MEMORY;
    memcpy(result->Buffer, nt_dos_prefix, sizeof(nt_dos_prefix));
    memcpy(result->Buffer + prefix_units, path_storage, (length + 1) * sizeof(WCHAR));
    result->Length = (USHORT)(total * sizeof(WCHAR));
    result->MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
    if (part) {
        *part = NULL;
        if (path_storage[length - 1] != '\\') {
            while (path_storage[length - 1] != '\\') --length;
            *part = result->Buffer + prefix_units + length;
        }
    }
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI RtlDosPathNameToNtPathName_U(const WCHAR* source, UNICODE_STRING* result,
    WCHAR** part, CURDIR* relative)
{
    return RtlDosPathNameToNtPathName_U_WithStatus(source, result, part, relative) == STATUS_SUCCESS;
}

ULONG WINAPI RtlGetCurrentDirectory_U(ULONG capacity, WCHAR* buffer)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    const ULONG required = (current_directory_length + 1) * sizeof(WCHAR);
    if (capacity < required) return required;
    memcpy(buffer, current_directory, required);
    return required - sizeof(WCHAR);
}

NTSTATUS WINAPI RtlSetCurrentDirectory_U(const UNICODE_STRING* directory)
{
    WCHAR path[DOS_PATH_CAPACITY];
    if (directory->Length & 1) return STATUS_OBJECT_PATH_NOT_FOUND;
    size_t length = resolve_dos_path(directory->Buffer, directory->Length / sizeof(WCHAR), path);
    if (!length) return STATUS_OBJECT_PATH_NOT_FOUND;
    if (length > 3 && path[length - 1] == '\\') path[--length] = 0;

    const USHORT bytes = length * sizeof(WCHAR);
    UNICODE_STRING name = {bytes, bytes + sizeof(WCHAR), path};
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE handle;
    IO_STATUS_BLOCK io;
    NTSTATUS status = NtOpenFile(&handle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes, &io,
        FILE_SHARE_READ, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (status) return status;
    status = NtClose(handle);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_directory();
    memcpy(current_directory, path, (length + 1) * sizeof(WCHAR));
    current_directory_length = length;
    return STATUS_SUCCESS;
}
void WINAPI RtlFreeUnicodeString(UNICODE_STRING* string)
{
    RtlFreeHeap(GetProcessHeap(), 0, string->Buffer);
    string->Buffer = NULL;
    string->Length = string->MaximumLength = 0;
}

static NTSTATUS utf8_path(const UNICODE_STRING* source, char* output, uint32_t* size)
{
    if (source->Length % sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
    uint32_t used = 0;
    for (unsigned index = 0; index < source->Length / sizeof(WCHAR); ++index) {
        uint32_t point = source->Buffer[index];
        if (point >= 0xd800 && point <= 0xdbff) {
            if (++index >= source->Length / 2) return STATUS_INVALID_PARAMETER;
            uint32_t low = source->Buffer[index];
            if (low < 0xdc00 || low > 0xdfff) return STATUS_INVALID_PARAMETER;
            point = 0x10000 + ((point - 0xd800) << 10) + low - 0xdc00;
        } else if (point >= 0xdc00 && point <= 0xdfff) return STATUS_INVALID_PARAMETER;
        unsigned count = point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
        if (used + count > WANI_MAX_PATH_BYTES) return STATUS_INVALID_PARAMETER;
        if (count == 1) output[used++] = (char)point;
        else {
            output[used++] = (char)((count == 2 ? 0xc0 : count == 3 ? 0xe0 : 0xf0) | (point >> (6 * (count - 1))));
            for (unsigned remaining = count - 1; remaining; --remaining)
                output[used++] = (char)(0x80 | ((point >> (6 * (remaining - 1))) & 0x3f));
        }
    }
    *size = used;
    return STATUS_SUCCESS;
}

static UNICODE_STRING skip_name(const UNICODE_STRING* name, USHORT bytes)
{
    const USHORT remaining = name->Length - bytes;
    return (UNICODE_STRING){remaining, remaining, name->Buffer + bytes / sizeof(WCHAR)};
}

static BOOL name_starts_with(const UNICODE_STRING* name, const UNICODE_STRING* prefix, BOOLEAN insensitive)
{
    if (name->Length < prefix->Length) return FALSE;
    const UNICODE_STRING head = {prefix->Length, prefix->Length, name->Buffer};
    return !RtlCompareUnicodeString(&head, prefix, insensitive);
}

typedef struct GuestPath {
    WCHAR drive;
    UNICODE_STRING relative;
} GuestPath;

static NTSTATUS split_guest_path(UNICODE_STRING name, GuestPath* path)
{
    initialize_namespace();
    if (name.Length & 1) return STATUS_OBJECT_PATH_NOT_FOUND;
    if (name.Length >= sizeof(nt_dos_prefix) && name.Buffer[0] == '\\' &&
        name.Buffer[1] == '?' && name.Buffer[2] == '?' && name.Buffer[3] == '\\')
        name = skip_name(&name, sizeof(nt_dos_prefix));
    if (name.Length >= 3 * sizeof(WCHAR) && name.Buffer[1] == ':' && path_separator(name.Buffer[2])) {
        const BOOL available = drive_exists(name.Buffer[0]);
        if (!available) return STATUS_ACCESS_DENIED;
        *path = (GuestPath){name.Buffer[0], skip_name(&name, 2 * sizeof(WCHAR))};
        return STATUS_SUCCESS;
    }
    if (name.Length && name.Buffer[0] == '\\') {
        for (unsigned i = 0; i < guest_drive_count; ++i) {
            const UNICODE_STRING* device = &guest_drives[i].device;
            if (!name_starts_with(&name, device, TRUE)) continue;
            UNICODE_STRING remainder = skip_name(&name, device->Length);
            if (!remainder.Length) {
                static WCHAR root[] = L"\\";
                remainder = (UNICODE_STRING)RTL_CONSTANT_STRING(root);
            }
            if (!path_separator(remainder.Buffer[0])) continue;
            *path = (GuestPath){guest_drives[i].name[0], remainder};
            return STATUS_SUCCESS;
        }
    }
    return STATUS_OBJECT_PATH_NOT_FOUND;
}

static unsigned free_handle_slot(void)
{
    unsigned slot = 0;
    while (slot < ARRAYSIZE(handles) && handles[slot].id) ++slot;
    return slot;
}

static uint32_t read_sharing(ULONG sharing)
{
    uint32_t flags = WANI_OPEN_SHARING;
    if (sharing & FILE_SHARE_READ) flags |= WANI_OPEN_SHARE_READ;
    if (sharing & FILE_SHARE_WRITE) flags |= WANI_OPEN_SHARE_WRITE;
    if (sharing & FILE_SHARE_DELETE) flags |= WANI_OPEN_SHARE_DELETE;
    return flags;
}

static unsigned find_file_handle(HANDLE handle);

NTSTATUS wani_section_file_id(HANDLE file, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (stream_slot(file) == 0) {
        if (!find_stream(file)) return STATUS_INVALID_HANDLE;
        if (standard_input_kind != WANI_STREAM_DISK) return STATUS_NOT_SUPPORTED;
        *id = stream_id(file);
        return STATUS_SUCCESS;
    }
    const unsigned slot = find_file_handle(file);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    *id = handles[slot].id;
    return STATUS_SUCCESS;
}

static uint32_t open_io_flags(ULONG options)
{
    uint32_t flags = 0;
    if (options & FILE_WRITE_THROUGH) flags |= WANI_OPEN_WRITE_THROUGH;
    if (options & FILE_SEQUENTIAL_ONLY) flags |= WANI_OPEN_SEQUENTIAL;
    if (options & FILE_RANDOM_ACCESS) flags |= WANI_OPEN_RANDOM;
    return flags;
}

static NTSTATUS reopen_file(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes, ULONG sharing,
    ULONG file_mode, uint32_t io_flags)
{
    const unsigned source = find_file_handle(attributes->RootDirectory);
    if (source == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    const GuestOpenFile* existing = handles[source].file;
    if (existing->directory) return STATUS_FILE_IS_A_DIRECTORY;

    const ACCESS_MASK metadata = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    const BOOL read = access == (GENERIC_READ | metadata) || access == FILE_GENERIC_READ;
    if (!read && access != metadata) return STATUS_NOT_SUPPORTED;
    const unsigned slot = free_handle_slot();
    if (slot == ARRAYSIZE(handles)) return STATUS_TOO_MANY_OPENED_FILES;
    GuestOpenFile* opened = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*opened) + existing->name_bytes);
    if (!opened) return STATUS_NO_MEMORY;

    uint32_t id;
    const uint32_t mode = (read ? WANI_OPEN_READ : WANI_OPEN_METADATA) | read_sharing(sharing) | io_flags |
        (read && !(file_mode & FILE_SYNCHRONOUS_IO_NONALERT) ? WANI_OPEN_ASYNC : 0);
    const NTSTATUS status = (NTSTATUS)wani_reopen_mode(handles[source].id, mode, &id);
    if (status) {
        RtlFreeHeap(GetProcessHeap(), 0, opened);
        return status;
    }
    *opened = (GuestOpenFile){.identity = id, .access = read ? FILE_GENERIC_READ : metadata, .mode = file_mode, .drive = existing->drive,
        .name_bytes = existing->name_bytes, .references = 1, .name = opened->initial_name,
        .io_priority = IoPriorityHintNormal};
    memcpy(opened->name, existing->name, existing->name_bytes);
    handles[slot] = (GuestHandle){id, opened, {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE}};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

/* Section names are immutable snapshots. The caller holds the handle lock. */
NTSTATUS wani_section_remember_path(HANDLE section, HANDLE file)
{
    const unsigned source = find_file_handle(file), slot = find_handle(section);
    if (source == ARRAYSIZE(handles)) return STATUS_SUCCESS;
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    GuestOpenFile* opened = handles[source].file;
    const unsigned drive = find_drive(opened->drive);
    if (drive == guest_drive_count) return STATUS_INVALID_HANDLE;
    const UNICODE_STRING* prefix = &guest_drives[drive].device;
    ULONG bytes = prefix->Length + opened->name_bytes;
    if (bytes > UINT16_MAX - 2) return STATUS_NAME_TOO_LONG;
    WCHAR* path = RtlAllocateHeap(GetProcessHeap(), 0, bytes + 2);
    if (!path) return STATUS_NO_MEMORY;
    memcpy(path, prefix->Buffer, prefix->Length);
    memcpy(path + prefix->Length / 2, opened->name, opened->name_bytes);
    path[bytes / 2] = 0;
    handles[slot].object->state = path;
    return STATUS_SUCCESS;
}

const WCHAR* wani_section_path(HANDLE section)
{
    const unsigned slot = find_handle(section);
    if (slot == ARRAYSIZE(handles) || !handles[slot].object ||
        handles[slot].object->type != WANI_OBJECT_SECTION) return NULL;
    return handles[slot].object->state;
}

static NTSTATUS device_identity(const void* unused, uint32_t* id)
{
    (void)unused;
    *id = next_local_handle;
    return STATUS_SUCCESS;
}

static NTSTATUS open_device(ULONG device, HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attr,
    ULONG disposition, ULONG options)
{
    if (attr->Length != sizeof(*attr) || attr->SecurityDescriptor || attr->SecurityQualityOfService ||
        attr->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT) ||
        options & ~(FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT))
        return STATUS_NOT_SUPPORTED;
    if (disposition != FILE_OPEN && disposition != FILE_OPEN_IF &&
        !(device == DevNull && disposition == FILE_OVERWRITE_IF)) return STATUS_INVALID_PARAMETER;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | FILE_GENERIC_READ;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | FILE_GENERIC_WRITE;
    if (device >= 'A' && (device > 'Z' || !drive_exists(device))) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (device == DevInput || device == DevOutput) {
        HANDLE stream = device == DevInput ? WANI_STDIN_HANDLE : WANI_STDOUT_HANDLE;
        DWORD mode;
        if (!GetConsoleMode(stream, &mode)) return STATUS_INVALID_HANDLE;
        if (access & (device == DevInput ? FILE_WRITE_DATA : FILE_READ_DATA)) return STATUS_ACCESS_DENIED;
        return NtDuplicateObject(NtCurrentProcess(), stream, NtCurrentProcess(), result, 0,
            attr->Attributes & OBJ_INHERIT, DUPLICATE_SAME_ACCESS);
    }
    if (!(options & FILE_SYNCHRONOUS_IO_NONALERT)) device |= DevAsync;
    return wani_create_object(WANI_OBJECT_DEVICE, device, access, attr->Attributes, device_identity, NULL, NULL, result);
}

NTSTATUS WINAPI NtCreateFile(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, LARGE_INTEGER* allocation, ULONG flags, ULONG sharing, ULONG disposition,
    ULONG options, void* ea, ULONG ea_length)
{
    if (!result || !attributes || !io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    const ULONG device = attributes->RootDirectory ? 0 : wani_device_name(attributes->ObjectName);
    /* The NT volume name also identifies the root for directory opens. */
    if (device && !(device >= 'A' && (options & FILE_DIRECTORY_FILE))) {
        if (allocation || ea || ea_length) return io->Status = STATUS_NOT_SUPPORTED;
        io->Status = open_device(device, result, access, attributes, disposition, options);
        if (!io->Status) io->Information = FILE_OPENED;
        return io->Status;
    }
    if (wani_pipe_name(attributes->ObjectName)) {
        if (allocation || ea || ea_length) return io->Status = STATUS_NOT_SUPPORTED;
        return wani_pipe_open(result, access, attributes, io, sharing, disposition, options);
    }
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    (void)ea;
    io->Information = 0;
    const ULONG allowed_options = FILE_NON_DIRECTORY_FILE | (options & FILE_SYNCHRONOUS_IO_NONALERT);
    const uint32_t io_flags = open_io_flags(options);
    const ULONG file_mode = options & (FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY);
    options &= ~(FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY | FILE_RANDOM_ACCESS | FILE_OPEN_REPARSE_POINT);
    if (attributes->RootDirectory && (options & ~FILE_OPEN_FOR_BACKUP_INTENT) == allowed_options)
        options = allowed_options;
    const BOOL delete_on_close = (options & FILE_DELETE_ON_CLOSE) != 0;
    options &= ~FILE_DELETE_ON_CLOSE;
    const BOOL backup_open = options == (FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT);
    BOOL directory = backup_open || (options & FILE_DIRECTORY_FILE) != 0;
    const ULONG directory_options = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
    const BOOL create_directory = directory && disposition == FILE_CREATE;
    const BOOL create_file = !directory &&
        (disposition == FILE_CREATE || disposition == FILE_OPEN_IF || disposition == FILE_OVERWRITE_IF);
    const BOOL overwrite = disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF;
    const BOOL open_file = !directory && disposition == FILE_OPEN;
    const ULONG all_sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const ULONG allowed_attributes = create_file || overwrite || open_file ? WANI_FILE_ATTRIBUTES : FILE_ATTRIBUTE_NORMAL;
    const ACCESS_MASK base = SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    const BOOL delete_open = disposition == FILE_OPEN && access == (DELETE | SYNCHRONIZE);
    const BOOL metadata_write = disposition == FILE_OPEN &&
        (access == (FILE_WRITE_ATTRIBUTES | SYNCHRONIZE) || access == (FILE_WRITE_ATTRIBUTES | base));
    const BOOL directory_metadata = directory && disposition == FILE_OPEN &&
        (access == SYNCHRONIZE || access == base || metadata_write);
    const BOOL supported_options = (delete_open && (options == FILE_SYNCHRONOUS_IO_NONALERT ||
        (delete_on_close && options == FILE_NON_DIRECTORY_FILE))) || backup_open || (create_directory ?
        options == directory_options :
        (directory ? (options & ~FILE_OPEN_FOR_BACKUP_INTENT) == directory_options : options == allowed_options));
    const BOOL supported_sharing = open_file || directory_metadata || create_file || overwrite || delete_open ?
        !(sharing & ~all_sharing) :
        sharing == FILE_SHARE_READ || (directory && sharing == all_sharing);
    if (ea_length || (allocation && allocation->QuadPart) ||
        (flags & ~allowed_attributes) || (delete_on_close && !create_file && !open_file) ||
        !supported_sharing || !supported_options || (directory && io_flags) ||
        attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~OBJ_INHERIT) != OBJ_CASE_INSENSITIVE)
        return io->Status = STATUS_NOT_SUPPORTED;
    if (delete_on_close && !(access & DELETE)) return io->Status = STATUS_INVALID_PARAMETER;
    if (!attributes->ObjectName) return io->Status = STATUS_ACCESS_VIOLATION;
    uint32_t root_id;
    WCHAR drive;
    UNICODE_STRING relative;
    const GuestOpenFile* root = NULL;
    if (attributes->RootDirectory) {
        if (!attributes->ObjectName->Length) {
            if (!open_file || options != allowed_options) return io->Status = STATUS_NOT_SUPPORTED;
            const NTSTATUS status = reopen_file(result, access, attributes, sharing, file_mode, io_flags);
            if (!status) io->Information = FILE_OPENED;
            return io->Status = status;
        }
        const unsigned source = find_file_handle(attributes->RootDirectory);
        if (source == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
        root = handles[source].file;
        if (!root->directory) return io->Status = STATUS_NOT_A_DIRECTORY;
        root_id = handles[source].id;
        drive = root->drive;
        relative = *attributes->ObjectName;
        if (!relative.Buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    } else {
        GuestPath resolved;
        const NTSTATUS status = split_guest_path(*attributes->ObjectName, &resolved);
        if (status) return io->Status = status;
        root_id = WANI_NAMESPACE_ROOT;
        drive = resolved.drive;
        relative = skip_name(&resolved.relative, sizeof(WCHAR));
    }
    const unsigned slot = free_handle_slot();
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_TOO_MANY_OPENED_FILES;
    uint32_t mode;
    const ACCESS_MASK data_access = access & ~DELETE;
    const ACCESS_MASK append = FILE_APPEND_DATA | SYNCHRONIZE;
    const BOOL append_file = data_access == append || data_access == (append | FILE_READ_ATTRIBUTES);
    const BOOL read_append_file = data_access == (GENERIC_READ | FILE_APPEND_DATA | base) ||
        data_access == (FILE_GENERIC_READ | FILE_APPEND_DATA);
    const BOOL write_file = data_access == (GENERIC_WRITE | base) || data_access == FILE_GENERIC_WRITE;
    const BOOL read_write_file = data_access == (GENERIC_READ | GENERIC_WRITE | base) ||
        data_access == (FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    const BOOL read_file = access == (GENERIC_READ | base) || access == FILE_GENERIC_READ;
    if (delete_open) {
        mode = directory ? WANI_OPEN_DELETE_DIRECTORY :
            options & FILE_NON_DIRECTORY_FILE ? WANI_OPEN_DELETE_FILE : WANI_OPEN_DELETE_PATH;
        if (delete_on_close) mode |= WANI_CREATE_DELETE_ON_CLOSE;
    } else if (metadata_write)
        mode = (directory ? WANI_OPEN_DIRECTORY_WRITE_METADATA : WANI_OPEN_WRITE_METADATA) | read_sharing(sharing);
    else if (directory_metadata)
        mode = WANI_OPEN_DIRECTORY_METADATA | read_sharing(sharing);
    else if (create_directory && !backup_open && sharing == FILE_SHARE_READ &&
        (access == (GENERIC_READ | SYNCHRONIZE) || read_file))
        mode = WANI_CREATE_DIRECTORY;
    else if (directory && disposition == FILE_OPEN &&
        (access == (FILE_LIST_DIRECTORY | SYNCHRONIZE) || access == FILE_GENERIC_READ ||
         (backup_open && (read_file || access == (FILE_LIST_DIRECTORY | base)))))
        mode = WANI_OPEN_DIRECTORY;
    else if (open_file && read_file)
        mode = WANI_OPEN_READ | read_sharing(sharing);
    else if (!directory && disposition == FILE_OPEN_IF && read_file && !(flags & ~FILE_ATTRIBUTE_NORMAL))
        mode = WANI_OPEN_READ | read_sharing(sharing) | WANI_OPEN_OR_CREATE;
    else if (open_file && access == base)
        mode = WANI_OPEN_METADATA | read_sharing(sharing);
    else if (create_file || (!directory && (open_file || overwrite) &&
        (write_file || read_write_file || append_file || read_append_file))) {
        if (append_file)
            mode = WANI_CREATE_NEW | WANI_CREATE_APPEND_ONLY;
        else if (read_append_file)
            mode = WANI_CREATE_READ_WRITE | WANI_CREATE_APPEND_ONLY;
        else if (write_file)
            mode = WANI_CREATE_NEW;
        else if (read_write_file)
            mode = WANI_CREATE_READ_WRITE;
        else return io->Status = STATUS_NOT_SUPPORTED;
        if (overwrite && (mode & WANI_CREATE_APPEND_ONLY)) return io->Status = STATUS_ACCESS_DENIED;
        if (disposition == FILE_OVERWRITE) mode |= WANI_TRUNCATE_EXISTING;
        if (disposition == FILE_OPEN) mode |= WANI_OPEN_EXISTING;
        if (disposition == FILE_OPEN_IF) mode |= WANI_OPEN_OR_CREATE;
        if (disposition == FILE_OVERWRITE_IF) mode |= WANI_OVERWRITE_EXISTING;
        if (delete_on_close) mode |= WANI_CREATE_DELETE_ON_CLOSE;
        if (access & DELETE) mode |= WANI_CREATE_DELETE_ACCESS;
        mode |= read_sharing(sharing);
        if (disposition != FILE_OPEN) {
            if (flags & FILE_ATTRIBUTE_TEMPORARY) mode |= WANI_CREATE_TEMPORARY;
            mode |= (flags & WANI_CREATE_ATTRIBUTES) << WANI_CREATE_ATTR_SHIFT;
        }
    } else return io->Status = STATUS_NOT_SUPPORTED;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t length = 0, id = 0;
    NTSTATUS status = utf8_path(&relative, path, &length);
    if (status) return io->Status = status;
    if (!root) {
        if (length + 3 > sizeof(path)) return io->Status = STATUS_NAME_TOO_LONG;
        memmove(path + 3, path, length);
        path[0] = (char)drive; path[1] = ':'; path[2] = '/';
        length += 3;
    }
    if (root && (path[0] == '/' || path[0] == '\\')) return io->Status = STATUS_OBJECT_NAME_INVALID;
    const BOOL trailing_separator = length > (root ? 0u : 3u) &&
        (path[length - 1] == '/' || path[length - 1] == '\\');
    if (directory && trailing_separator) --length;
    const ULONG prefix_bytes = root ? root->name_bytes : 0;
    const ULONG separator_bytes = prefix_bytes == sizeof(WCHAR) ? 0 : sizeof(WCHAR);
    const ULONG name_bytes = prefix_bytes + separator_bytes + relative.Length -
        (directory && trailing_separator ? sizeof(WCHAR) : 0);
    GuestOpenFile* opened = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*opened) + name_bytes);
    if (!opened) return io->Status = STATUS_NO_MEMORY;
    opened->name = opened->initial_name;
    ULONG index = prefix_bytes / sizeof(WCHAR);
    if (root) memcpy(opened->name, root->name, prefix_bytes);
    if (separator_bytes) opened->name[index++] = '\\';
    for (ULONG unit_index = 0; index < name_bytes / sizeof(WCHAR); ++index, ++unit_index) {
        const WCHAR unit = relative.Buffer[unit_index];
        opened->name[index] = path_separator(unit) ? '\\' : unit;
    }

    if (!(file_mode & FILE_SYNCHRONOUS_IO_NONALERT) && (read_file || write_file || read_write_file ||
        append_file || read_append_file) && !directory && !delete_open) mode |= WANI_OPEN_ASYNC;
    status = (NTSTATUS)wani_open_mode(root_id, path, length, mode | io_flags, &id);
    if (status == STATUS_NOT_A_DIRECTORY && backup_open && !trailing_separator && (read_file || directory_metadata)) {
        const uint32_t fallback = metadata_write ? WANI_OPEN_WRITE_METADATA :
            directory_metadata ? WANI_OPEN_METADATA : WANI_OPEN_READ;
        status = (NTSTATUS)wani_open_mode(root_id, path, length, fallback | read_sharing(sharing), &id);
        directory = FALSE;
    }
    if (!status) {
        const BOOL created = (id & WANI_OPEN_CREATED) != 0;
        id &= ~WANI_OPEN_CREATED;
        handles[slot] = (GuestHandle){id, opened, {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE}};
        opened->identity = id;
        opened->io_priority = IoPriorityHintNormal;
        opened->directory = directory;
        opened->listing = (DirectoryBatch){0};
        opened->delete_pending = FALSE;
        opened->drive = drive;
        opened->mode = file_mode;
        opened->async = (WaniAsync){0};
        opened->access = access & ~(GENERIC_READ | GENERIC_WRITE);
        if (access & GENERIC_READ) opened->access |= FILE_GENERIC_READ;
        if (access & GENERIC_WRITE) opened->access |= FILE_GENERIC_WRITE;
        opened->name_bytes = name_bytes;
        opened->references = 1;
        *result = (HANDLE)(uintptr_t)id;
        io->Information = created || disposition == FILE_CREATE ? FILE_CREATED :
            overwrite ? FILE_OVERWRITTEN : FILE_OPENED;
    } else RtlFreeHeap(GetProcessHeap(), 0, opened);
    return io->Status = status;
}
static unsigned find_handle(HANDLE handle)
{
    uint32_t id = (uint32_t)(uintptr_t)handle;
    for (unsigned slot = 0; slot < ARRAYSIZE(handles); ++slot)
        if (id && handles[slot].id == id) return slot;
    return ARRAYSIZE(handles);
}

static unsigned find_file_handle(HANDLE handle)
{
    const unsigned slot = find_handle(handle);
    return slot < ARRAYSIZE(handles) && handles[slot].file ? slot : ARRAYSIZE(handles);
}

static NTSTATUS open_local_handle(unsigned slot, USHORT kind, OBJECT_HANDLE_FLAG_INFORMATION flags,
    ACCESS_MASK access, HANDLE* result)
{
    if (slot == ARRAYSIZE(handles) || next_local_handle == WANI_SECTION_HANDLE_BASE)
        return STATUS_TOO_MANY_OPENED_FILES;
    /* OVERLAPPED.hEvent reserves bit zero to suppress completion packets. */
    const uint32_t id = next_local_handle;
    next_local_handle += 4;
    handles[slot] = (GuestHandle){id, NULL, flags, kind, access};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

NTSTATUS wani_create_object(WaniObjectType type, uint32_t subtype, ACCESS_MASK access, ULONG attributes,
    WaniObjectCreate create, const void* context, uint32_t* id, HANDLE* result)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = free_handle_slot();
    if (slot == ARRAYSIZE(handles) || next_local_handle == WANI_SECTION_HANDLE_BASE)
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
    if (open_local_handle(slot, local_object, flags, access, result)) __builtin_trap();
    handles[slot].object = object;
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
        const wani_object_request close = {WANI_MUTANT_CLOSE, state.count, GetCurrentThreadId(), 0, 0};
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &handles[slot];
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
        ref->object = handles[find_handle(handle)].object;
        ++ref->object->references;
    }
    return status;
}

void wani_dereference(WaniReference ref)
{
    if (ref.object) release_object(ref.object);
}

static WaniAsync* async_state(const GuestHandle* entry)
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &handles[slot];
    if (!entry->object || entry->object->type != WANI_OBJECT_REGISTRY) return STATUS_OBJECT_TYPE_MISMATCH;
    *id = entry->object->id;
    *access = entry->access;
    return STATUS_SUCCESS;
}

/* The guest PEB uses session zero. Both aliases refer to the family namespace. */
static const UNICODE_STRING named_directory = RTL_CONSTANT_STRING(L"\\BaseNamedObjects");
static const UNICODE_STRING session_directory = RTL_CONSTANT_STRING(L"\\Sessions\\0\\BaseNamedObjects");
enum { directory_query = 1, directory_traverse = 2, directory_create_object = 4 };

NTSTATUS wani_named_root(const OBJECT_ATTRIBUTES* attr, BOOL create)
{
    if (!attr->RootDirectory) return STATUS_SUCCESS;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(attr->RootDirectory);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    if (handles[slot].local_kind != local_named_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    const ACCESS_MASK required = directory_traverse | (create ? directory_create_object : 0);
    if ((handles[slot].access & required) != required) return STATUS_ACCESS_DENIED;
    const UNICODE_STRING* name = attr->ObjectName;
    if (!name || !name->Length || !name->Buffer || name->Buffer[0] == '\\')
        return STATUS_OBJECT_NAME_INVALID;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtOpenDirectoryObject(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!result || !attributes || !attributes->ObjectName) return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->RootDirectory || attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT))) return STATUS_NOT_SUPPORTED;

    const UNICODE_STRING* name = attributes->ObjectName;
    if (!name->Buffer) return STATUS_ACCESS_VIOLATION;
    const BOOLEAN insensitive = (attributes->Attributes & OBJ_CASE_INSENSITIVE) != 0;
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    if (RtlEqualUnicodeString(name, &named_directory, insensitive) ||
        RtlEqualUnicodeString(name, &session_directory, insensitive)) {
        if (access & ~(STANDARD_RIGHTS_REQUIRED | 0xfu)) return STATUS_ACCESS_DENIED;
        return open_local_handle(free_handle_slot(), local_named_directory, flags, access, result);
    }
    if (access != directory_query) return STATUS_NOT_SUPPORTED;
    if (!(name->Length == dos_devices.Length && !RtlCompareUnicodeString(name, &dos_devices, insensitive)) &&
        !(name->Length == dos_alias.Length && !RtlCompareUnicodeString(name, &dos_alias, insensitive)))
        return STATUS_OBJECT_NAME_NOT_FOUND;

    return open_local_handle(free_handle_slot(), local_dos_directory, flags, 0, result);
}

NTSTATUS WINAPI BaseGetNamedObjectDirectory(HANDLE* directory)
{
    *directory = NULL;
    /* Relative synchronization names belong to this process family. */
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtOpenSymbolicLinkObject(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    initialize_namespace();
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!result || !attributes || !attributes->ObjectName || !attributes->ObjectName->Buffer)
        return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT))) return STATUS_NOT_SUPPORTED;
    if (access != 1 /* SYMBOLIC_LINK_QUERY */) return STATUS_NOT_SUPPORTED;

    const BOOLEAN insensitive = (attributes->Attributes & OBJ_CASE_INSENSITIVE) != 0;
    UNICODE_STRING name = *attributes->ObjectName;
    if (name.Length & 1) return STATUS_OBJECT_NAME_INVALID;
    if (attributes->RootDirectory) {
        const unsigned root = find_handle(attributes->RootDirectory);
        if (root == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
        if (handles[root].file || handles[root].local_kind != local_dos_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    } else {
        const UNICODE_STRING* directory = &dos_alias;
        if (!name_starts_with(&name, directory, insensitive)) {
            directory = &dos_devices;
            if (!name_starts_with(&name, directory, insensitive)) return STATUS_OBJECT_PATH_NOT_FOUND;
        }
        if (name.Length <= directory->Length || name.Buffer[directory->Length / sizeof(WCHAR)] != '\\')
            return STATUS_OBJECT_PATH_NOT_FOUND;
        name = skip_name(&name, directory->Length + sizeof(WCHAR));
    }
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    for (unsigned i = 0; i < guest_drive_count; ++i) {
        const UNICODE_STRING link = RTL_CONSTANT_STRING(guest_drives[i].name);
        if (name.Length == link.Length && name_starts_with(&name, &link, insensitive))
            return open_local_handle(free_handle_slot(), (USHORT)(i + 1), flags, 0, result);
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS WINAPI NtQuerySymbolicLinkObject(HANDLE handle, UNICODE_STRING* target, ULONG* returned)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) {
        if (find_stream(handle) || handle == NtCurrentProcess()) return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    const USHORT kind = handles[slot].local_kind;
    if (!kind || kind > guest_drive_count) return STATUS_OBJECT_TYPE_MISMATCH;
    if (!target) return STATUS_ACCESS_VIOLATION;
    const UNICODE_STRING* device = &guest_drives[kind - 1].device;
    if (returned) *returned = device->MaximumLength;
    if (target->MaximumLength < device->MaximumLength) return STATUS_BUFFER_TOO_SMALL;
    if (!target->Buffer) return STATUS_ACCESS_VIOLATION;
    memcpy(target->Buffer, device->Buffer, device->MaximumLength);
    target->Length = device->Length;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryDirectoryObject(HANDLE handle, DIRECTORY_BASIC_INFORMATION* buffer, ULONG length,
    BOOLEAN single, BOOLEAN restart, ULONG* context, ULONG* returned)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) {
        if (find_stream(handle) || handle == NtCurrentProcess()) return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    if (handles[slot].file || handles[slot].local_kind != local_dos_directory) return STATUS_OBJECT_TYPE_MISMATCH;
    if (!context || (!buffer && length)) return STATUS_ACCESS_VIOLATION;

    static const WCHAR type[] = L"SymbolicLink";
    const ULONG record_bytes = sizeof(*buffer) + sizeof(guest_drives[0].name) + sizeof(type);
    const ULONG start = restart ? 0 : *context;
    const ULONG available = start < guest_drive_count ? guest_drive_count - start : 0;
    ULONG count = length >= sizeof(*buffer) ? (length - sizeof(*buffer)) / record_bytes : 0;
    if (count > available) count = available;
    if (single && count > 1) count = 1;

    if (single && available && !count) {
        if (returned) *returned = sizeof(*buffer) + record_bytes;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (length >= sizeof(*buffer)) {
        unsigned char* strings = (unsigned char*)buffer + (count + 1) * sizeof(*buffer);
        for (ULONG index = 0; index < count; ++index) {
            const WCHAR* name = guest_drives[start + index].name;
            const USHORT name_bytes = sizeof(guest_drives[0].name);
            const USHORT type_bytes = sizeof(type);
            const DIRECTORY_BASIC_INFORMATION entry = {
                {name_bytes - sizeof(WCHAR), name_bytes, (WCHAR*)strings},
                {type_bytes - sizeof(WCHAR), type_bytes, (WCHAR*)(strings + name_bytes)}
            };
            memcpy((unsigned char*)buffer + index * sizeof(*buffer), &entry, sizeof(entry));
            memcpy(strings, name, name_bytes);
            memcpy(strings + name_bytes, type, type_bytes);
            strings += name_bytes + type_bytes;
        }
        memset((unsigned char*)buffer + count * sizeof(*buffer), 0, sizeof(*buffer));
    }
    if (returned) *returned = sizeof(*buffer) + count * record_bytes;
    if (!available) return STATUS_NO_MORE_ENTRIES;
    *context = start + count;
    return single || count == available ? STATUS_SUCCESS : STATUS_MORE_ENTRIES;
}

UINT WINAPI GetLogicalDriveStringsA(UINT capacity, char* buffer)
{
    WCHAR drives[26 * 4 + 1];
    const UINT length = GetLogicalDriveStringsW(ARRAYSIZE(drives), drives);
    if (length >= capacity) return length + 1;
    for (UINT index = 0; index <= length; ++index) buffer[index] = (char)drives[index];
    return length;
}

static const ACCESS_MASK guest_process_rights = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
    PROCESS_SET_INFORMATION | PROCESS_TERMINATE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
    PROCESS_DUP_HANDLE | PROCESS_CREATE_THREAD | SYNCHRONIZE;

NTSTATUS WINAPI NtOpenProcess(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    const CLIENT_ID* client)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!result || !attributes || !client) return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->ObjectName || attributes->RootDirectory || attributes->SecurityDescriptor ||
        attributes->SecurityQualityOfService || (attributes->Attributes & ~OBJ_INHERIT))
        return STATUS_NOT_SUPPORTED;
    if (client->UniqueThread || client->UniqueProcess != NtCurrentTeb()->ClientId.UniqueProcess)
        return STATUS_INVALID_CID;
    if (!access) return STATUS_INVALID_PARAMETER;
    if (access & ~guest_process_rights) return STATUS_NOT_SUPPORTED;
    if (access & PROCESS_QUERY_INFORMATION) access |= PROCESS_QUERY_LIMITED_INFORMATION;
    const OBJECT_HANDLE_FLAG_INFORMATION flags = {(attributes->Attributes & OBJ_INHERIT) != 0, FALSE};
    return open_local_handle(free_handle_slot(), local_process, flags, access, result);
}

NTSTATUS wani_check_process_access(HANDLE process, ACCESS_MASK required)
{
    if (process == NtCurrentProcess()) return STATUS_SUCCESS;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(process);
    if (slot < ARRAYSIZE(handles)) {
        if (handles[slot].local_kind != local_process) return STATUS_OBJECT_TYPE_MISMATCH;
        return (handles[slot].access & required) == required ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }
    if (find_stream(process)) return STATUS_OBJECT_TYPE_MISMATCH;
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
            .AffinityMask = 1, .BasePriority = 8, .UniqueProcessId = state.process_id,
            .InheritedFromUniqueProcessId = (ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess};
        memcpy(result, &info, sizeof(info));
        return STATUS_SUCCESS;
    }
    ULONG required;
    const ULONG* setting = process_setting(kind, &required);
    switch (kind) {
    case ProcessBasicInformation: required = sizeof(PROCESS_BASIC_INFORMATION); break;
    case ProcessIoCounters: required = sizeof(process_io); break;
    case ProcessAffinityMask: required = sizeof(wani_guest_affinity); break;
    case ProcessTimes: required = sizeof(KERNEL_USER_TIMES); break;
    case ProcessCycleTime: required = sizeof(PROCESS_CYCLE_TIME_INFORMATION); break;
    case ProcessHandleCount: required = sizeof(ULONG); break;
    case ProcessWow64Information: required = sizeof(ULONG_PTR); break;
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
            .AffinityMask = wani_guest_affinity,
            .BasePriority = wani_process_base_priority(),
            .UniqueProcessId = HandleToULong(teb->ClientId.UniqueProcess)
        };
        memcpy(result, &info, sizeof(info));
    } else if (kind == ProcessIoCounters) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        memcpy(result, &process_io, sizeof(process_io));
    } else if (kind == ProcessAffinityMask) {
        memcpy(result, &wani_guest_affinity, sizeof(wani_guest_affinity));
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
    } else if (kind == ProcessWow64Information) {
        const ULONG_PTR wow64 = 0;
        memcpy(result, &wow64, sizeof(wow64));
    } else if (kind == ProcessSessionInformation) {
        const ULONG session = NtCurrentTeb()->Peb->SessionId;
        memcpy(result, &session, sizeof(session));
    } else {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        ULONG count = !!find_stream(WANI_STDIN_HANDLE) + !!find_stream(WANI_STDOUT_HANDLE) + !!find_stream(WANI_STDERR_HANDLE);
        for (unsigned slot = 0; slot < ARRAYSIZE(handles); ++slot)
            if (handles[slot].id) ++count;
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
    *system_mask = wani_guest_affinity;
    return TRUE;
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

static OBJECT_HANDLE_FLAG_INFORMATION* find_handle_flags(HANDLE handle)
{
    GuestStream* stream = find_stream(handle);
    if (stream) return &stream->flags;
    const unsigned slot = find_handle(handle);
    return slot < ARRAYSIZE(handles) ? &handles[slot].flags : NULL;
}

static NTSTATUS query_file_object_name(unsigned slot, void* result, ULONG length, ULONG* required, BOOL normalized)
{
    if (!result && length) return STATUS_ACCESS_VIOLATION;

    const GuestOpenFile* file = handles[slot].file;
    const ULONG prefix_bytes = sizeof(nt_dos_prefix) + 2 * sizeof(WCHAR);
    const ULONG fixed_bytes = sizeof(OBJECT_NAME_INFORMATION) + prefix_bytes + sizeof(WCHAR);
    unsigned char* output = result;
    WCHAR* name = length >= fixed_bytes ? (WCHAR*)(output + sizeof(OBJECT_NAME_INFORMATION)) : NULL;
    uint32_t path_bytes = file->name_bytes;
    if (normalized) {
        void* path = name ? (unsigned char*)name + prefix_bytes : NULL;
        const ULONG capacity = name ? (length - fixed_bytes) & ~1u : 0;
        const NTSTATUS status = (NTSTATUS)wani_get_file_name(handles[slot].id, path,
            min(capacity, WANI_MAX_FILE_NAME_BYTES), &path_bytes);
        if (status && status != STATUS_BUFFER_OVERFLOW) return status;
    }
    const ULONG size = fixed_bytes + path_bytes;
    if (path_bytes + prefix_bytes + sizeof(WCHAR) > UINT16_MAX) return STATUS_NAME_TOO_LONG;
    if (required) *required = size;
    if (length < sizeof(OBJECT_NAME_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (length < size) return STATUS_BUFFER_OVERFLOW;

    memcpy(name, nt_dos_prefix, sizeof(nt_dos_prefix));
    name[ARRAYSIZE(nt_dos_prefix)] = file->drive;
    name[ARRAYSIZE(nt_dos_prefix) + 1] = ':';
    if (!normalized) memcpy((unsigned char*)name + prefix_bytes, file->name, path_bytes);
    const USHORT bytes = prefix_bytes + path_bytes;
    name[bytes / sizeof(WCHAR)] = 0;
    const OBJECT_NAME_INFORMATION info = {{bytes, bytes + sizeof(WCHAR), name}};
    memcpy(result, &info, sizeof(info));
    return STATUS_SUCCESS;
}

DWORD WINAPI GetFinalPathNameByHandleW(HANDLE handle, WCHAR* output, DWORD capacity, DWORD flags)
{
    if (flags & ~(FILE_NAME_OPENED | VOLUME_NAME_GUID | VOLUME_NAME_NONE | VOLUME_NAME_NT)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if ((flags & VOLUME_NAME_GUID) && (flags & (VOLUME_NAME_NT | VOLUME_NAME_NONE))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const BOOL normalized = !(flags & FILE_NAME_OPENED);
    flags &= ~FILE_NAME_OPENED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    struct {
        OBJECT_NAME_INFORMATION info;
        WCHAR name[MAX_PATH];
    } local;
    OBJECT_NAME_INFORMATION* info = &local.info;
    ULONG bytes;
    NTSTATUS status = query_file_object_name(slot, &local, sizeof(local), &bytes, normalized);
    if (status == STATUS_BUFFER_OVERFLOW) {
        info = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
        if (!info) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        status = query_file_object_name(slot, info, bytes, NULL, normalized);
    }

    DWORD result = 0;
    if (set_ntstatus(status)) {
        if (flags == (VOLUME_NAME_NONE | VOLUME_NAME_NT)) {
            SetLastError(ERROR_INVALID_PARAMETER);
            goto done;
        }
        const WCHAR* name = info->Name.Buffer + ARRAYSIZE(nt_dos_prefix);
        DWORD units = info->Name.Length / sizeof(WCHAR) - ARRAYSIZE(nt_dos_prefix);
        const WCHAR* prefix = L"\\\\?\\";
        WCHAR guid[49];
        DWORD prefix_units = 4;
        if (flags != VOLUME_NAME_DOS) {
            const unsigned drive = find_drive(name[0]);
            if (drive == guest_drive_count) __builtin_trap();
            name += 2;
            units -= 2;
            prefix = guest_drives[drive].device.Buffer;
            prefix_units = flags == VOLUME_NAME_NT ? guest_drives[drive].device.Length / sizeof(WCHAR) : 0;
            if (flags == VOLUME_NAME_GUID) {
                wani_volume_link(guest_drives[drive].name[0], guid);
                guid[1] = '\\';
                prefix = guid;
                prefix_units = 48;
            }
        }
        result = prefix_units + units;
        if (result < capacity) {
            memcpy(output, prefix, prefix_units * sizeof(WCHAR));
            memcpy(output + prefix_units, name, (units + 1) * sizeof(WCHAR));
        } else {
            if (flags != VOLUME_NAME_NONE) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            ++result;
        }
    }
done:
    if (info != &local.info) RtlFreeHeap(GetProcessHeap(), 0, info);
    return result;
}

NTSTATUS WINAPI NtQueryObject(HANDLE handle, OBJECT_INFORMATION_CLASS kind, void* result,
    ULONG length, ULONG* required)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (kind == ObjectNameInformation) {
        const unsigned slot = find_file_handle(handle);
        if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
        return query_file_object_name(slot, result, length, required, FALSE);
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (kind != ObjectHandleFlagInformation) return STATUS_INVALID_INFO_CLASS;
    if (length != sizeof(OBJECT_HANDLE_FLAG_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (handle == NtCurrentProcess()) return STATUS_ACCESS_DENIED;
    OBJECT_HANDLE_FLAG_INFORMATION* flags = find_handle_flags(handle);
    if (!flags) return STATUS_INVALID_HANDLE;
    if (!data) return STATUS_ACCESS_VIOLATION;
    OBJECT_HANDLE_FLAG_INFORMATION value;
    memcpy(&value, data, sizeof(value));
    const unsigned slot = find_handle(handle);
    if (value.Inherit && slot < ARRAYSIZE(handles) && handles[slot].object &&
        handles[slot].object->type == WANI_OBJECT_REGISTRY) return STATUS_NOT_SUPPORTED;
    flags->Inherit = value.Inherit != 0;
    flags->ProtectFromClose = value.ProtectFromClose != 0;
    return STATUS_SUCCESS;
}

static const void* handle_object(HANDLE handle)
{
    if (handle == NtCurrentProcess()) return &process_environment;
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles) || handles[slot].stream) {
        const int stream = stream_slot(handle);
        return stream < 0 ? NULL : stream == 0 ? &standard_input : stream == 1 ? &standard_output : &standard_error;
    }
    const GuestHandle* entry = &handles[slot];
    if (entry->file) return entry->file;
    if (entry->object) return entry->object;
    if (entry->local_kind == local_process) return &process_environment;
    if (entry->local_kind == local_named_directory) return &named_directory;
    if (entry->local_kind == local_dos_directory) return &dos_devices;
    return &guest_drives[entry->local_kind - 1];
}

NTSTATUS WINAPI NtCompareObjects(HANDLE first, HANDLE second)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const void* first_object = handle_object(first);
    const void* second_object = handle_object(second);
    if (!first_object || !second_object) return STATUS_INVALID_HANDLE;
    if (first_object == second_object) return STATUS_SUCCESS;
    const unsigned first_slot = find_handle(first), second_slot = find_handle(second);
    if (first_slot < ARRAYSIZE(handles) && second_slot < ARRAYSIZE(handles)) {
        const GuestObject* left = handles[first_slot].object;
        const GuestObject* right = handles[second_slot].object;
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
    const unsigned target_slot = free_handle_slot();
    if (target_slot == ARRAYSIZE(handles)) return STATUS_TOO_MANY_OPENED_FILES;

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
        handles[target_slot] = (GuestHandle){.id = id, .flags = flags, .access = access, .stream = stream};
        *result = (HANDLE)(uintptr_t)id;
        return STATUS_SUCCESS;
    }
    GuestOpenFile* file = source->file;
    if (!file) {
        const NTSTATUS status = open_local_handle(target_slot, source->local_kind, flags, access, result);
        if (!status && source->object) {
            handles[target_slot].object = source->object;
            ++source->object->references;
            ++source->object->handle_count;
        }
        return status;
    }

    uint32_t id;
    const NTSTATUS status = (NTSTATUS)wani_io_duplicate(source->id, &id);
    if (status) return status;
    ++file->references;
    handles[target_slot] = (GuestHandle){id, file, flags};
    *result = (HANDLE)(uintptr_t)id;
    return STATUS_SUCCESS;
}

RTL_CRITICAL_SECTION* wani_inheritance_lock(void) { return lock_handles(); }

static NTSTATUS pack_handle(const GuestHandle* handle, BOOL standard, unsigned char* output, ULONG* bytes)
{
    if (handle->object && (handle->object->type == WANI_OBJECT_DEVICE || handle->object->type == WANI_OBJECT_MUTANT ||
        handle->object->type == WANI_OBJECT_SEMAPHORE || handle->object->type == WANI_OBJECT_EVENT ||
        handle->object->type == WANI_OBJECT_PIPE)) {
        if (*bytes > WANI_MAX_TRANSFER_BYTES - sizeof(wani_inherited_record)) return STATUS_NAME_TOO_LONG;
        if (output) {
            const wani_inherited_record record = {.id = handle->id, .object = handle->object->id,
                .mode = handle->object->type == WANI_OBJECT_PIPE || handle->object->type == WANI_OBJECT_DEVICE ? handle->object->subtype : 0,
                .access = handle->access, .flags = OBJ_INHERIT | (handle->flags.ProtectFromClose ? OBJ_PROTECT_CLOSE : 0),
                .type = handle->object->type == WANI_OBJECT_DEVICE ? WANI_INHERITED_DEVICE :
                    handle->object->type == WANI_OBJECT_SEMAPHORE ? WANI_INHERITED_SEMAPHORE :
                    handle->object->type == WANI_OBJECT_EVENT ? WANI_INHERITED_EVENT :
                    handle->object->type == WANI_OBJECT_PIPE ? WANI_INHERITED_PIPE : WANI_INHERITED_MUTANT};
            memcpy(output + *bytes, &record, sizeof(record));
        }
        *bytes += sizeof(wani_inherited_record);
        return STATUS_SUCCESS;
    }
    if (!handle->file && !handle->stream) return STATUS_NOT_SUPPORTED;
    const GuestOpenFile* file = handle->file;
    const ULONG name_bytes = file ? file->name_bytes : 0;
    const ULONG record_bytes = sizeof(wani_inherited_record) + ((name_bytes + 3) & ~3u);
    if (record_bytes > WANI_MAX_TRANSFER_BYTES || *bytes > WANI_MAX_TRANSFER_BYTES - record_bytes)
        return STATUS_NAME_TOO_LONG;
    if (output) {
        const wani_inherited_record record = {
            .id = handle->id, .object = file ? file->identity : handle->id,
            .access = file ? file->access : handle->access, .mode = file ? file->mode : 0,
            .flags = (handle->flags.Inherit ? OBJ_INHERIT : 0) | (handle->flags.ProtectFromClose ? OBJ_PROTECT_CLOSE : 0) |
                (standard ? WANI_INHERITED_STANDARD : 0),
            .type = file ? (file->directory ? WANI_INHERITED_DIRECTORY : WANI_INHERITED_FILE) :
                WANI_INHERITED_STREAM + handle->stream->slot,
            .name_bytes = name_bytes, .drive = file ? file->drive : 0, .priority = file ? file->io_priority : 0};
        memcpy(output + *bytes, &record, sizeof(record));
        if (name_bytes) memcpy(output + *bytes + sizeof(record), file->name, name_bytes);
    }
    *bytes += record_bytes;
    return STATUS_SUCCESS;
}

NTSTATUS wani_inheritance_pack(BOOL all, const HANDLE* selected, SIZE_T count,
    const RTL_USER_PROCESS_PARAMETERS* parameters, unsigned char** data, ULONG* bytes)
{
    GuestHandle standards[3] = {0};
    const HANDLE names[] = {WANI_STDIN_HANDLE, WANI_STDOUT_HANDLE, WANI_STDERR_HANDLE};
    for (unsigned i = 0; i < ARRAYSIZE(standards); ++i) {
        GuestStream* stream = find_stream(names[i]);
        if (stream) standards[i] = (GuestHandle){.id = stream_id(names[i]), .flags = stream->flags,
            .access = i ? FILE_GENERIC_WRITE : FILE_GENERIC_READ, .stream = stream};
    }
    const GuestHandle* entries[4096];
    SIZE_T used = 0;
    if (all) {
        for (unsigned i = 0; i < ARRAYSIZE(standards); ++i)
            if (standards[i].id && standards[i].flags.Inherit) entries[used++] = &standards[i];
        for (unsigned i = 0; i < ARRAYSIZE(handles); ++i) {
            if (!handles[i].id || !handles[i].flags.Inherit) continue;
            if (used == ARRAYSIZE(entries)) return STATUS_TOO_MANY_OPENED_FILES;
            entries[used++] = &handles[i];
        }
    } else for (SIZE_T i = 0; i < count; ++i) {
        const GuestHandle* entry = NULL;
        for (unsigned j = 0; j < ARRAYSIZE(names); ++j) if (selected[i] == names[j]) entry = &standards[j];
        if (!entry) {
            const unsigned slot = find_handle(selected[i]);
            if (slot < ARRAYSIZE(handles)) entry = &handles[slot];
        }
        if (!entry || !entry->id) return STATUS_INVALID_HANDLE;
        if (!entry->flags.Inherit) return STATUS_INVALID_PARAMETER;
        for (SIZE_T j = 0; j < used; ++j) if (entries[j]->id == entry->id) return STATUS_INVALID_PARAMETER;
        if (used == ARRAYSIZE(entries)) return STATUS_TOO_MANY_OPENED_FILES;
        entries[used++] = entry;
    }
    ULONG length = sizeof(wani_inherited_handles);
    for (SIZE_T i = 0; i < used; ++i) {
        const NTSTATUS status = pack_handle(entries[i], FALSE, NULL, &length);
        if (status) return status;
    }
    if ((uintptr_t)parameters->hStdInput > UINT32_MAX || (uintptr_t)parameters->hStdOutput > UINT32_MAX ||
        (uintptr_t)parameters->hStdError > UINT32_MAX) return STATUS_INVALID_HANDLE;
    unsigned char* output = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, length);
    if (!output) return STATUS_NO_MEMORY;
    const wani_inherited_handles header = {length,
        parameters->dwFlags & STARTF_USESTDHANDLES ? WANI_INHERITED_STANDARD_HANDLES : 0,
        HandleToULong(parameters->hStdInput), HandleToULong(parameters->hStdOutput), HandleToULong(parameters->hStdError), used};
    memcpy(output, &header, sizeof(header));
    ULONG cursor = sizeof(header);
    for (SIZE_T i = 0; i < used; ++i) {
        BOOL standard = FALSE;
        for (unsigned j = 0; j < ARRAYSIZE(standards); ++j) if (entries[i] == &standards[j]) standard = TRUE;
        if (pack_handle(entries[i], standard, output, &cursor)) __builtin_trap();
    }
    *data = output;
    *bytes = length;
    return STATUS_SUCCESS;
}

static void initialize_inherited_handles(void)
{
    wani_startup_block block;
    if (wani_startup_read(WANI_STARTUP_HANDLES, NULL, 0, &block)) __builtin_trap();
    if (!block.bytes) return;
    if (block.bytes < sizeof(wani_inherited_handles) || block.bytes > WANI_MAX_TRANSFER_BYTES) __builtin_trap();
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, block.bytes);
    if (!data || wani_startup_read(WANI_STARTUP_HANDLES, (char*)data, block.bytes, &block)) __builtin_trap();
    wani_inherited_handles header;
    memcpy(&header, data, sizeof(header));
    if (header.size != block.bytes || header.count > ARRAYSIZE(handles)) __builtin_trap();
    ULONG cursor = sizeof(header);
    for (unsigned i = 0; i < header.count; ++i) {
        if (block.bytes - cursor < sizeof(wani_inherited_record)) __builtin_trap();
        wani_inherited_record record;
        memcpy(&record, data + cursor, sizeof(record));
        cursor += sizeof(record);
        const ULONG name_bytes = (record.name_bytes + 3) & ~3u;
        if (name_bytes > block.bytes - cursor) __builtin_trap();
        GuestHandle* handle = &handles[i];
        *handle = (GuestHandle){.id = record.id, .flags = {
            !!(record.flags & OBJ_INHERIT), !!(record.flags & OBJ_PROTECT_CLOSE)}};
        if (record.type == WANI_INHERITED_DEVICE || record.type == WANI_INHERITED_SEMAPHORE || record.type == WANI_INHERITED_MUTANT || record.type == WANI_INHERITED_EVENT || record.type == WANI_INHERITED_PIPE) {
            const WaniObjectType type = record.type == WANI_INHERITED_DEVICE ? WANI_OBJECT_DEVICE :
                record.type == WANI_INHERITED_SEMAPHORE ? WANI_OBJECT_SEMAPHORE :
                record.type == WANI_INHERITED_EVENT ? WANI_OBJECT_EVENT :
                record.type == WANI_INHERITED_PIPE ? WANI_OBJECT_PIPE : WANI_OBJECT_MUTANT;
            GuestObject* object = NULL;
            for (unsigned j = 0; j < i; ++j)
                if (handles[j].object && handles[j].object->type == type &&
                    handles[j].object->id == record.object) object = handles[j].object;
            if (!object) {
                object = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
                if (!object) __builtin_trap();
                object->id = record.object;
                if (type == WANI_OBJECT_PIPE || type == WANI_OBJECT_DEVICE) object->subtype = record.mode;
                object->type = type;
            }
            ++object->references;
            ++object->handle_count;
            handle->object = object;
            handle->access = record.access;
            handle->local_kind = local_object;
            if (next_local_handle <= record.id) next_local_handle = (record.id | 3u) + 1;
        } else if (record.type >= WANI_INHERITED_STREAM) {
            GuestStream* stream = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*stream));
            if (!stream) __builtin_trap();
            *stream = (GuestStream){.flags = handle->flags, .slot = record.type - WANI_INHERITED_STREAM};
            handle->access = record.access;
            handle->stream = stream;
            if (record.flags & WANI_INHERITED_STANDARD) {
                GuestStream* standard = stream->slot == 0 ? &standard_input : stream->slot == 1 ? &standard_output : &standard_error;
                standard->flags = handle->flags;
            }
        } else {
            GuestOpenFile* file = NULL;
            for (unsigned j = 0; j < i; ++j)
                if (handles[j].file && handles[j].file->identity == record.object) file = handles[j].file;
            if (file) ++file->references;
            else {
                file = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*file) + record.name_bytes);
                if (!file) __builtin_trap();
                *file = (GuestOpenFile){.identity = record.object, .access = record.access, .mode = record.mode,
                    .directory = record.type == WANI_INHERITED_DIRECTORY, .drive = record.drive,
                    .io_priority = record.priority, .references = 1, .name_bytes = record.name_bytes,
                    .name = file->initial_name};
                memcpy(file->name, data + cursor, record.name_bytes);
            }
            handle->file = file;
        }
        cursor += name_bytes;
    }
    if (cursor != block.bytes) __builtin_trap();
    if (header.flags & WANI_INHERITED_STANDARD_HANDLES) {
        process_parameters.hStdInput = ULongToHandle(header.input);
        process_parameters.hStdOutput = ULongToHandle(header.output);
        process_parameters.hStdError = ULongToHandle(header.error);
    }
    RtlFreeHeap(GetProcessHeap(), 0, data);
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
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        GuestObject** link = &live_threads;
        while (*link && (*link)->id != id) link = &(*link)->next_thread;
        if (*link) {
            GuestObject* thread = *link;
            *link = thread->next_thread;
            release_object(thread);
        }
    }
    /* No new APC can pass the target check after removal. */
    wani_apc_detach();
    wani_completion_detach();
    wani_factory_detach();
    wani_abandon_thread_objects(id);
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    GuestObject* thread = live_thread(client->UniqueThread);
    if (thread) return duplicate_thread(thread, result, access, flags);
    /* A retained handle keeps a terminated thread visible by ID. */
    for (unsigned i = 0; i < ARRAYSIZE(handles); ++i) {
        thread = handles[i].object;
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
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

    const GuestHandle current = {.local_kind = local_process, .access = guest_process_rights};
    GuestHandle inherited = {0};
    const GuestHandle* entry = &current;
    if (source != NtCurrentProcess()) {
        GuestStream* stream = find_stream(source);
        if (stream) {
            inherited = (GuestHandle){.id = stream_id(source), .flags = stream->flags,
                .access = stream->slot ? FILE_GENERIC_WRITE : FILE_GENERIC_READ, .stream = stream};
            entry = &inherited;
        } else {
            const unsigned slot = find_handle(source);
            if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
            entry = &handles[slot];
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

static void release_object(GuestObject* object)
{
    if (--object->references) return;
    if (object == &primary_thread) return;
    uint32_t status;
    switch (object->type) {
    case WANI_OBJECT_SECTION:
        if (object->state) RtlFreeHeap(GetProcessHeap(), 0, object->state);
        status = wani_section_close(object->id);
        if (!status && object->subtype) {
            const wani_object_request request = {WANI_MUTANT_CLOSE, object->subtype, GetCurrentThreadId(), 0, 0};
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
        const wani_object_request request = {WANI_MUTANT_CLOSE, object->id, GetCurrentThreadId(), 0, 0};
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
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    GuestStream* stream = find_stream(handle);
    if (stream) {
        if (stream->flags.ProtectFromClose) return STATUS_HANDLE_NOT_CLOSABLE;
        const NTSTATUS status = (NTSTATUS)wani_close(stream_id(handle));
        if (status) return status;
        __atomic_store_n(&stream->closed, TRUE, __ATOMIC_RELEASE);
        const unsigned slot = find_handle(handle);
        if (slot < ARRAYSIZE(handles)) {
            RtlFreeHeap(GetProcessHeap(), 0, handles[slot].stream);
            handles[slot] = (GuestHandle){0};
        }
        return STATUS_SUCCESS;
    }
    unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    if (handles[slot].flags.ProtectFromClose) return STATUS_HANDLE_NOT_CLOSABLE;
    GuestOpenFile* file = handles[slot].file;
    if (!file) {
        if (handles[slot].object) {
            GuestObject* object = handles[slot].object;
            if (!--object->handle_count && (object->type == WANI_OBJECT_PIPE || object->type == WANI_OBJECT_DEVICE)) {
                wani_async_close(&object->async);
                if (object->type == WANI_OBJECT_PIPE) wani_pipe_cancel(object->id);
            }
            release_object(object);
        }
        handles[slot] = (GuestHandle){0};
        return STATUS_SUCCESS;
    }
    NTSTATUS status = (NTSTATUS)wani_close(handles[slot].id);
    if (!status) {
        if (file->references > 1 && file->async.pending) {
            for (unsigned i = 0; i < ARRAYSIZE(handles); ++i) {
                if (i != slot && handles[i].file == file) {
                    wani_redirect(&file->async, handles[slot].id, handles[i].id);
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
        handles[slot] = (GuestHandle){0};
    }
    return status;
}
BOOL WINAPI CloseHandle(HANDLE handle) { return set_ntstatus(NtClose(handle)); }

static NTSTATUS mutant_name(const OBJECT_ATTRIBUTES* attributes, UNICODE_STRING* name)
{
    *name = (UNICODE_STRING){0};
    if (!attributes) return STATUS_SUCCESS;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT | OBJ_OPENIF))) return STATUS_NOT_SUPPORTED;
    if (!attributes->ObjectName) return STATUS_SUCCESS;
    *name = *attributes->ObjectName;
    if ((name->Length & 1) || (name->Length && !name->Buffer)) return STATUS_INVALID_PARAMETER;
    if (name->Length > WANI_MAX_PATH_BYTES) return STATUS_NAME_TOO_LONG;
    return STATUS_SUCCESS;
}

static NTSTATUS open_mutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    BOOLEAN initial_owner, BOOL create)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING name;
    NTSTATUS status = mutant_name(attributes, &name);
    if (!status && attributes) status = wani_named_root(attributes, create);
    if (status) return status;
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | MUTANT_ALL_ACCESS;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | STANDARD_RIGHTS_READ | MUTANT_QUERY_STATE;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | STANDARD_RIGHTS_WRITE;
    if (access & GENERIC_EXECUTE) access = (access & ~GENERIC_EXECUTE) | STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE;
    if (access & ~MUTANT_ALL_ACCESS) return STATUS_ACCESS_DENIED;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = free_handle_slot();
    if (slot == ARRAYSIZE(handles) || next_local_handle == WANI_SECTION_HANDLE_BASE) return STATUS_TOO_MANY_OPENED_FILES;
    GuestObject* object = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
    unsigned char* data = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(wani_object_request) + name.Length);
    if (!object || !data) {
        RtlFreeHeap(GetProcessHeap(), 0, object);
        RtlFreeHeap(GetProcessHeap(), 0, data);
        return STATUS_NO_MEMORY;
    }
    const ULONG flags = attributes ? attributes->Attributes : 0;
    const wani_object_request request = {create ? WANI_MUTANT_CREATE : WANI_MUTANT_OPEN, 0, GetCurrentThreadId(),
        !!(flags & OBJ_CASE_INSENSITIVE) | (create && (flags & OBJ_OPENIF) ? 2u : 0u) |
        (create && initial_owner ? 4u : 0u), name.Length};
    memcpy(data, &request, sizeof(request));
    if (name.Length) memcpy(data + sizeof(request), name.Buffer, name.Length);
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(data, sizeof(request) + name.Length, &state);
    RtlFreeHeap(GetProcessHeap(), 0, data);
    if (status) { RtlFreeHeap(GetProcessHeap(), 0, object); return status; }
    for (unsigned i = 0; i < ARRAYSIZE(handles); ++i) {
        if (handles[i].object && handles[i].object->type == WANI_OBJECT_MUTANT && handles[i].object->id == state.object) {
            const wani_object_request close = {WANI_MUTANT_CLOSE, state.object, GetCurrentThreadId(), 0, 0};
            wani_object_state ignored;
            if (wani_object_service(&close, sizeof(close), &ignored)) __builtin_trap();
            RtlFreeHeap(GetProcessHeap(), 0, object);
            object = handles[i].object;
            break;
        }
    }
    object->id = state.object;
    object->type = WANI_OBJECT_MUTANT;
    const OBJECT_HANDLE_FLAG_INFORMATION handle_flags = {!!(flags & OBJ_INHERIT), FALSE};
    if (open_local_handle(slot, local_object, handle_flags, access, result)) __builtin_trap();
    handles[slot].object = object;
    ++object->references;
    ++object->handle_count;
    return state.flags && create ? STATUS_OBJECT_NAME_EXISTS : STATUS_SUCCESS;
}

NTSTATUS WINAPI NtCreateMutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes, BOOLEAN owner)
{
    return open_mutant(result, access, attributes, owner, TRUE);
}
NTSTATUS WINAPI NtOpenMutant(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    return open_mutant(result, access, attributes, FALSE, FALSE);
}

NTSTATUS WINAPI NtReleaseMutant(HANDLE handle, LONG* previous)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_MUTANT, 0, &id);
    if (status) return status;
    const wani_object_request request = {WANI_MUTANT_RELEASE, id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) wani_notify_waiters();
    if (!status && previous) *previous = (LONG)state.count;
    return status;
}

NTSTATUS WINAPI NtQueryMutant(HANDLE handle, MUTANT_INFORMATION_CLASS kind, void* output, ULONG bytes, ULONG* required)
{
    if (kind != MutantBasicInformation) return STATUS_INVALID_INFO_CLASS;
    if (required) *required = sizeof(MUTANT_BASIC_INFORMATION);
    if (bytes < sizeof(MUTANT_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!output) return STATUS_ACCESS_VIOLATION;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_MUTANT, MUTANT_QUERY_STATE, &id);
    if (status) return status;
    const wani_object_request request = {WANI_MUTANT_QUERY, id, GetCurrentThreadId(), 0, 0};
    wani_object_state state;
    status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
    if (!status) {
        const MUTANT_BASIC_INFORMATION info = {(LONG)state.count, state.flags != 0, state.abandoned != 0};
        memcpy(output, &info, sizeof(info));
    }
    return status;
}

void wani_abandon_thread_objects(uint32_t thread)
{
    const wani_object_request request = {WANI_MUTANT_ABANDON, 0, thread, 0, 0};
    wani_object_state state;
    if (wani_object_service(&request, sizeof(request), &state)) __builtin_trap();
}

static NTSTATUS wait_mutant(HANDLE handle, const LARGE_INTEGER* timeout)
{
    LARGE_INTEGER deadline;
    if (timeout && timeout->QuadPart < 0) {
        NtQuerySystemTime(&deadline);
        deadline.QuadPart = timeout->QuadPart == INT64_MIN || deadline.QuadPart > INT64_MAX + timeout->QuadPart ?
            INT64_MAX : deadline.QuadPart - timeout->QuadPart;
    } else if (timeout) deadline = *timeout;
    RtlEnterCriticalSection(&handles_lock);
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) { RtlLeaveCriticalSection(&handles_lock); return STATUS_INVALID_HANDLE; }
    GuestObject* object = handles[slot].object;
    if (!object || object->type != WANI_OBJECT_MUTANT || !(handles[slot].access & SYNCHRONIZE)) {
        RtlLeaveCriticalSection(&handles_lock);
        return STATUS_ACCESS_DENIED;
    }
    ++object->references;
    RtlLeaveCriticalSection(&handles_lock);
    NTSTATUS status;
    const wani_object_request request = {WANI_MUTANT_ACQUIRE, object->id, GetCurrentThreadId(), 0, 0};
    for (;;) {
        wani_object_state state;
        status = (NTSTATUS)wani_object_service(&request, sizeof(request), &state);
        if (!status) { status = state.flags ? STATUS_ABANDONED : STATUS_SUCCESS; break; }
        if (status != STATUS_TIMEOUT) break;
        LARGE_INTEGER delay = {.QuadPart = -10000};
        if (timeout) {
            LARGE_INTEGER now;
            NtQuerySystemTime(&now);
            if (now.QuadPart >= deadline.QuadPart) break;
            if (deadline.QuadPart - now.QuadPart < -delay.QuadPart) delay.QuadPart = now.QuadPart - deadline.QuadPart;
        }
        status = NtDelayExecution(FALSE, &delay);
        if (status) break;
    }
    RtlEnterCriticalSection(&handles_lock);
    release_object(object);
    RtlLeaveCriticalSection(&handles_lock);
    return status;
}

NTSTATUS WINAPI NtOpenFile(HANDLE* result, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* io, ULONG sharing, ULONG options)
{
    return NtCreateFile(result, access, attributes, io, NULL, FILE_ATTRIBUTE_NORMAL,
        sharing, FILE_OPEN, options, NULL, 0);
}

static NTSTATUS query_path_metadata(const OBJECT_ATTRIBUTES* attributes, uint32_t kind, void* info)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!attributes || !attributes->ObjectName || !attributes->ObjectName->Buffer) return STATUS_ACCESS_VIOLATION;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        attributes->Attributes != OBJ_CASE_INSENSITIVE) return STATUS_NOT_SUPPORTED;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t length;
    if (attributes->RootDirectory) {
        const unsigned slot = find_file_handle(attributes->RootDirectory);
        if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
        NTSTATUS status = utf8_path(attributes->ObjectName, path, &length);
        if (status) return status;
        return (NTSTATUS)wani_get_path_info(handles[slot].id, kind, path, length, info);
    }
    GuestPath resolved;
    NTSTATUS status = split_guest_path(*attributes->ObjectName, &resolved);
    if (status) return status;
    const UNICODE_STRING relative = skip_name(&resolved.relative, sizeof(WCHAR));
    status = utf8_path(&relative, path, &length);
    if (status) return status;
    if (length + 3 > sizeof(path)) return STATUS_NAME_TOO_LONG;
    memmove(path + 3, path, length);
    path[0] = (char)resolved.drive; path[1] = ':'; path[2] = '/';
    return (NTSTATUS)wani_get_path_info(WANI_NAMESPACE_ROOT, kind, path, length + 3, info);
}

DWORD WINAPI GetCompressedFileSizeW(const WCHAR* path, DWORD* high)
{
    UNICODE_STRING name;
    NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(path, &name, NULL, NULL);
    if (!set_ntstatus(status)) return INVALID_FILE_SIZE;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    wani_file_storage storage;
    status = query_path_metadata(&attributes, WANI_FILE_COMPRESSION, &storage);
    RtlFreeUnicodeString(&name);
    if (!set_ntstatus(status)) return INVALID_FILE_SIZE;
    if (high) *high = (DWORD)((uint64_t)storage.stored_size >> 32);
    const DWORD low = (DWORD)storage.stored_size;
    if (low == INVALID_FILE_SIZE) SetLastError(ERROR_SUCCESS);
    return low;
}

static FILE_BASIC_INFORMATION basic_information(const wani_file_info* info)
{
    FILE_BASIC_INFORMATION basic = {0};
    basic.CreationTime.QuadPart = info->creation_time;
    basic.LastAccessTime.QuadPart = info->access_time;
    basic.LastWriteTime.QuadPart = info->write_time;
    basic.ChangeTime.QuadPart = info->change_time;
    basic.FileAttributes = info->attributes;
    return basic;
}

NTSTATUS WINAPI NtQueryAttributesFile(const OBJECT_ATTRIBUTES* attributes, FILE_BASIC_INFORMATION* basic)
{
    wani_file_info info;
    NTSTATUS status = query_path_metadata(attributes, WANI_FILE_BASIC, &info);
    if (status) return status;
    *basic = basic_information(&info);
    return STATUS_SUCCESS;
}

BOOL WINAPI GetVolumePathNameW(const WCHAR* source, WCHAR* result, DWORD capacity)
{
    if (!source || !*source || !result || !capacity) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (source[0] == '\\' && source[1] == '?' && source[2] == '?' && source[3] == '\\')
        return set_ntstatus(STATUS_OBJECT_NAME_INVALID);

    WCHAR qualifier = 0;
    if (source[0] == '\\' && source[1] == '\\' && (source[2] == '?' || source[2] == '.') && source[3] == '\\') {
        qualifier = source[2];
        source += 4;
        if (!source[0] || source[1] != ':' || !path_separator(source[2]))
            return set_ntstatus(STATUS_OBJECT_NAME_INVALID);
    }

    const WCHAR bare_root[] = {source[0], ':', '\\', 0};
    if (source[1] == ':' && !source[2]) source = bare_root;
    size_t source_length = 0;
    while (source_length < DOS_PATH_CAPACITY && source[source_length]) ++source_length;
    WCHAR resolved[DOS_PATH_CAPACITY];
    if (!resolve_dos_path(source, source_length, resolved)) return set_ntstatus(STATUS_OBJECT_NAME_INVALID);
    const WCHAR drive = resolved[0];
    if (!drive_exists(drive)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    const DWORD prefix_units = qualifier ? 4 : 0;
    if (capacity < prefix_units + 3) {
        result[0] = 0;
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }

    if (qualifier) {
        const WCHAR prefix[] = {'\\', '\\', qualifier, '\\'};
        memcpy(result, prefix, sizeof(prefix));
    }
    result[prefix_units] = drive;
    result[prefix_units + 1] = ':';
    if (capacity == prefix_units + 3) result[prefix_units + 2] = 0;
    else {
        result[prefix_units + 2] = '\\';
        result[prefix_units + 3] = 0;
    }
    return TRUE;
}

UINT WINAPI GetDriveTypeW(const WCHAR* root)
{
    if (!root) root = L"\\";
    const WCHAR drive_root[] = {root[0], ':', '\\', 0};
    if (root[0] && root[1] == ':' && !root[2]) root = drive_root;
    UNICODE_STRING path;
    if (!RtlDosPathNameToNtPathName_U(root, &path, NULL, NULL)) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return DRIVE_NO_ROOT_DIR;
    }
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE handle;
    const NTSTATUS opened = NtOpenFile(&handle, SYNCHRONIZE, &attributes, &io, 0,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    RtlFreeUnicodeString(&path);
    if (!set_ntstatus(opened)) return DRIVE_NO_ROOT_DIR;
    NtClose(handle);
    return DRIVE_FIXED;
}

BOOL WINAPI GetVolumePathNameA(const char* source, char* result, DWORD capacity)
{
    if (!source || !*source || !result || !capacity) return set_ntstatus(STATUS_INVALID_PARAMETER);
    const WCHAR* wide_path = file_name_AtoW(source, FALSE);
    WCHAR root[8] = {0};
    if (!wide_path) return FALSE;
    if (!GetVolumePathNameW(wide_path, root, min(capacity, ARRAYSIZE(root)))) {
        if (GetLastError() == ERROR_FILENAME_EXCED_RANGE) result[0] = 0;
        return FALSE;
    }
    for (DWORD index = 0; index < ARRAYSIZE(root); ++index) {
        result[index] = (char)root[index];
        if (!root[index]) break;
    }
    return TRUE;
}

static FILE_NETWORK_OPEN_INFORMATION network_open_information(const wani_file_info* info)
{
    FILE_NETWORK_OPEN_INFORMATION full = {0};
    full.CreationTime.QuadPart = info->creation_time;
    full.LastAccessTime.QuadPart = info->access_time;
    full.LastWriteTime.QuadPart = info->write_time;
    full.ChangeTime.QuadPart = info->change_time;
    full.AllocationSize.QuadPart = info->allocation_size;
    full.EndOfFile.QuadPart = info->size;
    full.FileAttributes = info->attributes;
    return full;
}

NTSTATUS WINAPI NtQueryFullAttributesFile(const OBJECT_ATTRIBUTES* attributes, FILE_NETWORK_OPEN_INFORMATION* full)
{
    wani_file_info info;
    const NTSTATUS status = query_path_metadata(attributes, WANI_FILE_BASIC, &info);
    if (!status) {
        const FILE_NETWORK_OPEN_INFORMATION result = network_open_information(&info);
        memcpy(full, &result, sizeof(result));
    }
    return status;
}

typedef union ExtendedFileInformation {
    wani_file_stat stat;
    ULONG case_flags;
} ExtendedFileInformation;

static ULONG extended_file_information(FILE_INFORMATION_CLASS kind, uint32_t* query)
{
    switch (kind) {
    case FileStatInformation:
        *query = WANI_FILE_STAT;
        return sizeof(FILE_STAT_INFORMATION);
    case FileStatBasicInformation:
        *query = WANI_FILE_STAT;
        return sizeof(FILE_STAT_BASIC_INFORMATION);
    case FileCaseSensitiveInformation:
        *query = WANI_FILE_CASE_SENSITIVITY;
        return sizeof(ULONG);
    default: return 0;
    }
}

static void copy_extended_file_information(FILE_INFORMATION_CLASS kind, void* result,
    const ExtendedFileInformation* metadata, ULONG access)
{
    if (kind == FileCaseSensitiveInformation) {
        const ULONG flags = (metadata->case_flags & WANI_FILE_CASE_SENSITIVE_DIRECTORY) ? FILE_CS_FLAG_CASE_SENSITIVE_DIR : 0;
        memcpy(result, &flags, sizeof(flags));
        return;
    }
    const wani_file_stat* stat = &metadata->stat;
    const wani_file_info* file = &stat->info;
    FILE_STAT_BASIC_INFORMATION basic = {
        .FileId.QuadPart = (LONGLONG)stat->index,
        .CreationTime.QuadPart = file->creation_time,
        .LastAccessTime.QuadPart = file->access_time,
        .LastWriteTime.QuadPart = file->write_time,
        .ChangeTime.QuadPart = file->change_time,
        .AllocationSize.QuadPart = (LONGLONG)file->allocation_size,
        .EndOfFile.QuadPart = (LONGLONG)file->size,
        .FileAttributes = file->attributes,
        .NumberOfLinks = file->links,
        .DeviceType = guest_disk_type,
        .VolumeSerialNumber.QuadPart = (LONGLONG)stat->identity.volume
    };
    memcpy(basic.FileId128.Identifier, stat->identity.file, sizeof(stat->identity.file));
    if (kind == FileStatBasicInformation) memcpy(result, &basic, sizeof(basic));
    else {
        _Static_assert(offsetof(FILE_STAT_INFORMATION, EffectiveAccess) ==
            offsetof(FILE_STAT_BASIC_INFORMATION, DeviceType), "Common file stat fields");
        FILE_STAT_INFORMATION info;
        memcpy(&info, &basic, offsetof(FILE_STAT_INFORMATION, EffectiveAccess));
        info.EffectiveAccess = access;
        memcpy(result, &info, sizeof(info));
    }
}

NTSTATUS WINAPI NtQueryInformationByName(OBJECT_ATTRIBUTES* attributes, IO_STATUS_BLOCK* io, void* result,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    uint32_t query;
    const ULONG size = extended_file_information(kind, &query);
    if (!size) return io->Status = STATUS_INVALID_INFO_CLASS;
    if (length < size) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (!result) return io->Status = STATUS_ACCESS_VIOLATION;
    ExtendedFileInformation metadata;
    const NTSTATUS status = query_path_metadata(attributes, query, &metadata);
    if (!status) {
        copy_extended_file_information(kind, result, &metadata, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        io->Information = size;
    }
    return io->Status = status;
}

BOOL WINAPI GetFileInformationByName(const WCHAR* path, FILE_INFO_BY_NAME_CLASS kind, void* result, DWORD length)
{
    FILE_INFORMATION_CLASS information;
    switch (kind) {
    case FileStatByNameInfo: information = FileStatInformation; break;
    case FileStatBasicByNameInfo: information = FileStatBasicInformation; break;
    case FileCaseSensitiveByNameInfo: information = FileCaseSensitiveInformation; break;
    default: return set_ntstatus(STATUS_INVALID_PARAMETER);
    }
    UNICODE_STRING name;
    NTSTATUS status = RtlDosPathNameToNtPathName_U_WithStatus(path, &name, NULL, NULL);
    if (status) return set_ntstatus(status);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    status = NtQueryInformationByName(&attributes, &io, result, length, information);
    RtlFreeUnicodeString(&name);
    return set_ntstatus(status);
}

static FILE_STANDARD_INFORMATION standard_information(const wani_file_info* info, const GuestOpenFile* file)
{
    FILE_STANDARD_INFORMATION standard = {0};
    standard.AllocationSize.QuadPart = info->allocation_size;
    standard.EndOfFile.QuadPart = info->size;
    standard.NumberOfLinks = info->links;
    standard.DeletePending = file->delete_pending;
    standard.Directory = file->directory;
    return standard;
}

static NTSTATUS append_file_name(unsigned slot, IO_STATUS_BLOCK* io, unsigned char* output,
    ULONG remaining, ULONG header_bytes)
{
    const ULONG size = handles[slot].file->name_bytes;
    const ULONG copied = size < remaining ? size : remaining & ~1u;
    memcpy(output, handles[slot].file->name, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == size ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS query_file_stream(unsigned slot, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    static const WCHAR name[] = L"::$DATA";
    const ULONG header_bytes = offsetof(FILE_STREAM_INFORMATION, StreamName);
    const ULONG name_bytes = sizeof(name) - sizeof(WCHAR);
    if (handles[slot].file->directory) return io->Status = STATUS_SUCCESS;
    if (length < header_bytes + name_bytes) return io->Status = STATUS_BUFFER_OVERFLOW;
    wani_file_info info;
    const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
    if (status) return io->Status = status;
    FILE_STREAM_INFORMATION stream = {0};
    stream.StreamNameLength = name_bytes;
    stream.StreamSize.QuadPart = info.size;
    stream.StreamAllocationSize.QuadPart = info.allocation_size;
    memcpy(buffer, &stream, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, name, name_bytes);
    io->Information = header_bytes + name_bytes;
    return io->Status = STATUS_SUCCESS;
}

static NTSTATUS query_file_all(unsigned slot, IO_STATUS_BLOCK* io, void* buffer, ULONG length, ULONG* serial)
{
    const GuestOpenFile* file = handles[slot].file;
    wani_file_summary summary;
    const uint32_t query = serial ? WANI_FILE_SUMMARY_WITH_VOLUME : WANI_FILE_SUMMARY;
    const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, query, &summary);
    if (status) return io->Status = status;
    FILE_ALL_INFORMATION all = {0};
    all.BasicInformation = basic_information(&summary.info);
    all.StandardInformation = standard_information(&summary.info, file);
    memcpy(&all.InternalInformation.IndexNumber.QuadPart, &summary.index, sizeof(summary.index));
    all.AccessInformation.AccessFlags = file->access;
    NTSTATUS position_status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_POSITION,
        &all.PositionInformation.CurrentByteOffset.QuadPart);
    if (position_status) return io->Status = position_status;
    all.ModeInformation.Mode = file->mode;
    all.AlignmentInformation.AlignmentRequirement = (ULONG)(summary.alignment_bytes - 1);
    all.NameInformation.FileNameLength = file->name_bytes;
    if (serial) *serial = summary.serial;
    const ULONG header_bytes = offsetof(FILE_ALL_INFORMATION, NameInformation.FileName);
    memcpy(buffer, &all, header_bytes);
    return append_file_name(slot, io, (unsigned char*)buffer + header_bytes,
        length - header_bytes, header_bytes);
}

NTSTATUS wani_query_file_all(HANDLE handle, IO_STATUS_BLOCK* io, FILE_ALL_INFORMATION* buffer, ULONG* serial)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    const unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    return query_file_all(slot, io, buffer, sizeof(*buffer), serial);
}

static NTSTATUS query_stdin_information(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer, ULONG length, FILE_INFORMATION_CLASS kind)
{
    if (standard_input_kind != WANI_STREAM_DISK) return STATUS_NOT_SUPPORTED;
    if (kind == FilePositionInformation) {
        if (length < sizeof(FILE_POSITION_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return STATUS_ACCESS_VIOLATION;
        FILE_POSITION_INFORMATION position;
        const NTSTATUS status = (NTSTATUS)wani_io_query(stream_id(handle), WANI_QUERY_FILE, WANI_FILE_POSITION,
            &position.CurrentByteOffset.QuadPart);
        if (status) return status;
        memcpy(buffer, &position, sizeof(position));
        io->Information = sizeof(position);
        return STATUS_SUCCESS;
    }
    if (kind != FileStandardInformation) return STATUS_NOT_SUPPORTED;
    if (length < sizeof(FILE_STANDARD_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return STATUS_ACCESS_VIOLATION;
    wani_file_standard info;
    const NTSTATUS status = (NTSTATUS)wani_io_query(stream_id(handle), WANI_QUERY_FILE, WANI_FILE_STANDARD, &info);
    if (status) return status;
    FILE_STANDARD_INFORMATION standard = {0};
    standard.AllocationSize.QuadPart = info.allocation_size;
    standard.EndOfFile.QuadPart = info.size;
    standard.NumberOfLinks = info.links;
    standard.DeletePending = info.delete_pending;
    standard.Directory = info.directory;
    memcpy(buffer, &standard, sizeof(standard));
    io->Information = sizeof(standard);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    const unsigned pipe_slot = find_handle(handle);
    if (pipe_slot < ARRAYSIZE(handles) && handles[pipe_slot].object && handles[pipe_slot].object->type == WANI_OBJECT_PIPE)
        return io->Status = wani_pipe_query(handles[pipe_slot].object->id, kind, buffer, length, &io->Information);
    if (stream_slot(handle) == 0)
        return io->Status = query_stdin_information(handle, io, buffer, length, kind);
    unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    uint32_t query;
    const ULONG extended = extended_file_information(kind, &query);
    if (extended) {
        if (length < extended) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        ExtendedFileInformation metadata;
        const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, query, &metadata);
        if (!status) {
            copy_extended_file_information(kind, buffer, &metadata, handles[slot].file->access);
            io->Information = extended;
        }
        return io->Status = status;
    }
    ULONG required;
    switch (kind) {
    case FilePositionInformation: required = sizeof(FILE_POSITION_INFORMATION); break;
    case FileAccessInformation: required = sizeof(FILE_ACCESS_INFORMATION); break;
    case FileModeInformation: required = sizeof(FILE_MODE_INFORMATION); break;
    case FileNetworkOpenInformation: required = sizeof(FILE_NETWORK_OPEN_INFORMATION); break;
    case FileBasicInformation: required = sizeof(FILE_BASIC_INFORMATION); break;
    case FileStandardInformation: required = sizeof(FILE_STANDARD_INFORMATION); break;
    case FileAttributeTagInformation: required = sizeof(FILE_ATTRIBUTE_TAG_INFORMATION); break;
    case FileIdInformation: required = sizeof(FILE_ID_INFORMATION); break;
    case FileInternalInformation: required = sizeof(FILE_INTERNAL_INFORMATION); break;
    case FileNameInformation:
    case FileNormalizedNameInformation: required = sizeof(FILE_NAME_INFORMATION); break;
    case FileAllInformation: required = sizeof(FILE_ALL_INFORMATION); break;
    case FileAlignmentInformation: required = sizeof(FILE_ALIGNMENT_INFORMATION); break;
    case FileCompressionInformation: required = sizeof(FILE_COMPRESSION_INFO); break;
    case FileIoPriorityHintInformation: required = sizeof(FILE_IO_PRIORITY_HINT_INFO); break;
    case FileIsRemoteDeviceInformation: required = sizeof(BOOLEAN); break;
    case FileStandardLinkInformation: required = sizeof(wani_file_links); break;
    case FileEaInformation: required = sizeof(FILE_EA_INFORMATION); break;
    case FileRemoteProtocolInformation: required = sizeof(FILE_REMOTE_PROTOCOL_INFO); break;
    case FileStreamInformation: required = sizeof(FILE_STREAM_INFORMATION); break;
    default: return io->Status = STATUS_INVALID_INFO_CLASS;
    }
    if (length < required) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (kind == FileStreamInformation) return query_file_stream(slot, io, buffer, length);
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    if (kind == FileRemoteProtocolInformation) return io->Status = STATUS_INVALID_PARAMETER;
    if (kind == FileIoPriorityHintInformation) {
        const GuestOpenFile* file = handles[slot].file;
        if (!(file->access & FILE_READ_DATA)) return io->Status = STATUS_ACCESS_DENIED;
        const FILE_IO_PRIORITY_HINT_INFO hint = {file->io_priority};
        memcpy(buffer, &hint, sizeof(hint));
        io->Information = sizeof(hint);
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileIsRemoteDeviceInformation) {
        const BOOLEAN remote = FALSE;
        memcpy(buffer, &remote, sizeof(remote));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileEaInformation) {
        const FILE_EA_INFORMATION ea = {0};
        memcpy(buffer, &ea, sizeof(ea));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileStandardLinkInformation) {
        const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_LINKS, buffer);
        if (!status) io->Information = required;
        return io->Status = status;
    }
    if (kind == FileAccessInformation || kind == FileModeInformation) {
        const ULONG value = kind == FileAccessInformation ? handles[slot].file->access : handles[slot].file->mode;
        memcpy(buffer, &value, required);
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileNameInformation) {
        const ULONG header_bytes = offsetof(FILE_NAME_INFORMATION, FileName);
        memcpy(buffer, &handles[slot].file->name_bytes, header_bytes);
        return append_file_name(slot, io, (unsigned char*)buffer + header_bytes,
            length - header_bytes, header_bytes);
    }
    if (kind == FileNormalizedNameInformation) {
        const ULONG header_bytes = offsetof(FILE_NAME_INFORMATION, FileName);
        const ULONG capacity = min((length - header_bytes) & ~1u, WANI_MAX_FILE_NAME_BYTES);
        uint32_t name_bytes;
        const NTSTATUS status = (NTSTATUS)wani_get_file_name(handles[slot].id,
            (unsigned char*)buffer + header_bytes, capacity, &name_bytes);
        if (status && status != STATUS_BUFFER_OVERFLOW) return io->Status = status;
        memcpy(buffer, &name_bytes, sizeof(name_bytes));
        io->Information = header_bytes + min(capacity, name_bytes);
        return io->Status = status;
    }
    if (kind == FileAllInformation) return query_file_all(slot, io, buffer, length, NULL);
    if (kind == FileInternalInformation) {
        uint64_t index;
        const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_INDEX, &index);
        if (status) return io->Status = status;
        FILE_INTERNAL_INFORMATION internal;
        memcpy(&internal.IndexNumber.QuadPart, &index, sizeof(index));
        memcpy(buffer, &internal, sizeof(internal));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileAlignmentInformation || kind == FileCompressionInformation) {
        wani_file_storage storage;
        const uint32_t query = kind == FileAlignmentInformation ? WANI_FILE_ALIGNMENT : WANI_FILE_COMPRESSION;
        NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, query, &storage);
        if (status) return io->Status = status;
        if (kind == FileAlignmentInformation) {
            FILE_ALIGNMENT_INFORMATION output = {(ULONG)(storage.alignment_bytes - 1)};
            memcpy(buffer, &output, sizeof(output));
        } else {
            FILE_COMPRESSION_INFO output = {0};
            output.CompressedFileSize.QuadPart = storage.stored_size;
            output.CompressionFormat = storage.compression_format;
            output.CompressionUnitShift = storage.unit_shift;
            output.ChunkShift = storage.chunk_shift;
            output.ClusterShift = storage.cluster_shift;
            memcpy(buffer, &output, sizeof(output));
        }
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileIdInformation) {
        wani_file_identity identity;
        NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_IDENTITY, &identity);
        if (status) return io->Status = status;
        FILE_ID_INFORMATION* output = buffer;
        output->VolumeSerialNumber = identity.volume;
        memcpy(output->FileId.Identifier, identity.file, sizeof(identity.file));
        io->Information = required;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FilePositionInformation) {
        const NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_POSITION, buffer);
        if (!status) io->Information = required;
        return io->Status = status;
    }
    wani_file_info info;
    {
        NTSTATUS status = (NTSTATUS)wani_io_query(handles[slot].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
        if (status) return io->Status = status;
    }
    memset(buffer, 0, required);
    switch (kind) {
    case FileBasicInformation: {
        const FILE_BASIC_INFORMATION basic = basic_information(&info);
        memcpy(buffer, &basic, sizeof(basic));
        break;
    }
    case FileStandardInformation: {
        const FILE_STANDARD_INFORMATION standard = standard_information(&info, handles[slot].file);
        memcpy(buffer, &standard, sizeof(standard));
        break;
    }
    case FileNetworkOpenInformation: {
        const FILE_NETWORK_OPEN_INFORMATION output = network_open_information(&info);
        memcpy(buffer, &output, sizeof(output));
        break;
    }
    case FileAttributeTagInformation:
        ((FILE_ATTRIBUTE_TAG_INFORMATION*)buffer)->FileAttributes = info.attributes;
        break;
    default: __builtin_trap();
    }
    io->Information = required;
    return io->Status = STATUS_SUCCESS;
}

static NTSTATUS rename_file(GuestHandle* handle, const void* buffer, ULONG length, BOOL extended)
{
    const ULONG header_bytes = offsetof(FILE_RENAME_INFORMATION, FileName);
    FILE_RENAME_INFORMATION rename = {0};
    if (length < header_bytes) return STATUS_INFO_LENGTH_MISMATCH;
    memcpy(&rename, buffer, header_bytes);
    if (rename.RootDirectory || (extended && (rename.Flags & ~FILE_RENAME_REPLACE_IF_EXISTS)))
        return STATUS_NOT_SUPPORTED;
    const BOOL replace = extended ? (rename.Flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0 : rename.ReplaceIfExists;
    if (!(handle->file->access & DELETE)) return STATUS_ACCESS_DENIED;
    if (!rename.FileNameLength || (rename.FileNameLength & 1) || rename.FileNameLength > UINT16_MAX ||
        rename.FileNameLength > length - header_bytes) return STATUS_INVALID_PARAMETER;
    const USHORT bytes = (USHORT)rename.FileNameLength;
    const UNICODE_STRING target = {bytes, bytes, (WCHAR*)((const unsigned char*)buffer + header_bytes)};
    GuestPath resolved;
    NTSTATUS status = split_guest_path(target, &resolved);
    if (status) return status;
    char path[WANI_MAX_PATH_BYTES];
    uint32_t size;
    const UNICODE_STRING relative = skip_name(&resolved.relative, sizeof(WCHAR));
    status = utf8_path(&relative, path, &size);
    if (status) return status;
    const ULONG name_bytes = resolved.relative.Length;
    WCHAR* name = RtlAllocateHeap(GetProcessHeap(), 0, name_bytes);
    if (!name) return STATUS_NO_MEMORY;
    for (ULONG i = 0; i < name_bytes / sizeof(WCHAR); ++i) {
        const WCHAR unit = resolved.relative.Buffer[i];
        name[i] = path_separator(unit) ? '\\' : unit;
    }
    if (size + 3 > sizeof(path)) { RtlFreeHeap(GetProcessHeap(), 0, name); return STATUS_NAME_TOO_LONG; }
    memmove(path + 3, path, size);
    path[0] = (char)resolved.drive; path[1] = ':'; path[2] = '/';
    size += 3;
    status = (NTSTATUS)wani_rename_file(handle->id, path, size | (replace ? WANI_RENAME_REPLACE : 0));
    if (status) {
        RtlFreeHeap(GetProcessHeap(), 0, name);
        return status;
    }
    GuestOpenFile* file = handle->file;
    if (file->name != file->initial_name) RtlFreeHeap(GetProcessHeap(), 0, file->name);
    file->name = name;
    file->drive = resolved.drive;
    file->name_bytes = name_bytes;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtSetInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FILE_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    const unsigned pipe_slot = find_handle(handle);
    if (kind == FileCompletionInformation) {
        if (pipe_slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
        if (length < sizeof(FILE_COMPLETION_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        WaniAsync* state = async_state(&handles[pipe_slot]);
        if (!state || state->port.object || state->pending) return io->Status = STATUS_INVALID_PARAMETER;
        FILE_COMPLETION_INFORMATION info;
        memcpy(&info, buffer, sizeof(info));
        NTSTATUS status = wani_reference(info.CompletionPort, WANI_OBJECT_PORT, IO_COMPLETION_MODIFY_STATE, &state->port);
        if (!status) state->key = info.CompletionKey;
        return io->Status = status;
    }
    if (pipe_slot < ARRAYSIZE(handles) && handles[pipe_slot].object && handles[pipe_slot].object->type == WANI_OBJECT_PIPE)
        return io->Status = wani_pipe_set(handles[pipe_slot].object->id, kind, buffer, length);
    if (stream_slot(handle) == 0) {
        if (kind != FilePositionInformation || standard_input_kind != WANI_STREAM_DISK)
            return io->Status = STATUS_NOT_SUPPORTED;
        if (length < sizeof(FILE_POSITION_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        FILE_POSITION_INFORMATION position;
        memcpy(&position, buffer, sizeof(position));
        if (position.CurrentByteOffset.QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
        return io->Status = (NTSTATUS)wani_io_seek(stream_id(handle), position.CurrentByteOffset.QuadPart);
    }
    unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    if (kind == FileIoPriorityHintInformation) {
        FILE_IO_PRIORITY_HINT_INFO hint;
        if (length < sizeof(hint)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        memcpy(&hint, buffer, sizeof(hint));
        if ((ULONG)hint.PriorityHint >= MaximumIoPriorityHintType) return io->Status = STATUS_INVALID_PARAMETER;
        handles[slot].file->io_priority = hint.PriorityHint;
        return io->Status = STATUS_SUCCESS;
    }
    if (kind == FileRenameInformation || kind == FileRenameInformationEx)
        return io->Status = rename_file(&handles[slot], buffer, length, kind == FileRenameInformationEx);
    if (kind == FileDispositionInformation || kind == FileDispositionInformationEx) {
        const ULONG size = kind == FileDispositionInformationEx ?
            sizeof(FILE_DISPOSITION_INFORMATION_EX) : sizeof(FILE_DISPOSITION_INFORMATION);
        if (length < size) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!(handles[slot].file->access & DELETE)) return io->Status = STATUS_ACCESS_DENIED;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        uint32_t mode;
        if (kind == FileDispositionInformationEx) {
            FILE_DISPOSITION_INFORMATION_EX disposition;
            memcpy(&disposition, buffer, sizeof(disposition));
            switch (disposition.Flags) {
            case 0: mode = WANI_DELETE_CLEAR; break;
            case FILE_DISPOSITION_DELETE: mode = WANI_DELETE_WHEN_UNUSED; break;
            case FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS:
                mode = WANI_DELETE_ON_OPEN_RELEASE;
                break;
            default: return io->Status = STATUS_NOT_SUPPORTED;
            }
        } else {
            FILE_DISPOSITION_INFORMATION disposition;
            memcpy(&disposition, buffer, sizeof(disposition));
            mode = disposition.DoDeleteFile ? WANI_DELETE_WHEN_UNUSED : WANI_DELETE_CLEAR;
        }
        const NTSTATUS status = (NTSTATUS)wani_set_file_delete_pending(handles[slot].id, mode);
        if (!status) handles[slot].file->delete_pending = mode != WANI_DELETE_CLEAR;
        return io->Status = status;
    }
    if (kind == FileBasicInformation) {
        FILE_BASIC_INFORMATION basic;
        if (length < sizeof(basic)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        memcpy(&basic, buffer, sizeof(basic));
        if (basic.FileAttributes & ~WANI_FILE_ATTRIBUTES)
            return io->Status = STATUS_NOT_SUPPORTED;
        const wani_file_basic_update update = {
            basic.CreationTime.QuadPart, basic.LastAccessTime.QuadPart, basic.LastWriteTime.QuadPart,
            basic.ChangeTime.QuadPart, basic.FileAttributes, 0};
        return io->Status = (NTSTATUS)wani_set_file_basic(handles[slot].id, &update);
    }
    if (handles[slot].file->directory) return io->Status = STATUS_FILE_IS_A_DIRECTORY;
    if (kind != FilePositionInformation && kind != FileEndOfFileInformation && kind != FileAllocationInformation)
        return io->Status = STATUS_NOT_SUPPORTED;
    if (length < sizeof(LARGE_INTEGER)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    LARGE_INTEGER value;
    memcpy(&value, buffer, sizeof(value));
    if (value.QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
    if (kind == FileEndOfFileInformation)
        return io->Status = (NTSTATUS)wani_resize(handles[slot].id, value.QuadPart);
    if (kind == FileAllocationInformation)
        return io->Status = (NTSTATUS)wani_file_allocate(handles[slot].id, value.QuadPart);
    return io->Status = (NTSTATUS)wani_io_seek(handles[slot].id, value.QuadPart);
}

static NTSTATUS cancel_file_io(HANDLE handle, IO_STATUS_BLOCK* result, IO_STATUS_BLOCK* request, BOOL current)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!result) return STATUS_ACCESS_VIOLATION;
    const unsigned slot = find_handle(handle);
    WaniAsync* state = slot < ARRAYSIZE(handles) ? async_state(&handles[slot]) : NULL;
    if (!state && find_file_handle(handle) == ARRAYSIZE(handles) && !find_stream(handle)) {
        if (handle == NtCurrentProcess() || find_handle(handle) < ARRAYSIZE(handles))
            return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_INVALID_HANDLE;
    }
    BOOL matched = state && wani_cancel(state, request, current ? GetCurrentThreadId() : 0);
    result->Information = 0;
    return result->Status = current || matched ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS WINAPI NtCancelIoFile(HANDLE handle, IO_STATUS_BLOCK* result)
{
    return cancel_file_io(handle, result, NULL, TRUE);
}

NTSTATUS WINAPI NtCancelIoFileEx(HANDLE handle, IO_STATUS_BLOCK* request, IO_STATUS_BLOCK* result)
{
    return cancel_file_io(handle, result, request, FALSE);
}

NTSTATUS WINAPI NtFlushBuffersFile(HANDLE handle, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    return io->Status = (NTSTATUS)wani_file_flush(handles[slot].id, WANI_FLUSH_FULL);
}

NTSTATUS WINAPI NtFlushBuffersFileEx(HANDLE handle, ULONG flags, void* parameters,
    ULONG parameter_length, IO_STATUS_BLOCK* io)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    if (parameters || parameter_length) return io->Status = STATUS_NOT_SUPPORTED;
    uint32_t mode;
    switch (flags) {
    case 0: return NtFlushBuffersFile(handle, io);
    case 1: mode = WANI_FLUSH_DATA_IN_MEMORY; break; /* FLUSH_FLAGS_FILE_DATA_ONLY */
    case 2: mode = WANI_FLUSH_DATA_AND_METADATA_IN_MEMORY; break; /* FLUSH_FLAGS_NO_SYNC */
    case 4: mode = WANI_FLUSH_DATA_TO_STORAGE; break; /* FLUSH_FLAGS_FILE_DATA_SYNC_ONLY */
    default: return io->Status = STATUS_NOT_SUPPORTED;
    }
    const unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    return io->Status = (NTSTATUS)wani_file_flush(handles[slot].id, mode);
}

NTSTATUS WINAPI NtFsControlFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, ULONG code, void* input, ULONG input_length, void* output, ULONG output_length)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    const unsigned pipe_slot = find_handle(handle);
    GuestObject* target = pipe_slot < ARRAYSIZE(handles) ? handles[pipe_slot].object : NULL;
    if (target && target->type == WANI_OBJECT_DEVICE && (target->subtype & ~DevAsync) == DevPipe &&
        code == FSCTL_PIPE_WAIT) {
        if (event || apc || context) return io->Status = STATUS_NOT_SUPPORTED;
        RtlLeaveCriticalSection(lock);
        lock = NULL;
        SyncIo wait;
        begin_io(&wait, io);
        NTSTATUS status = wani_pipe_wait_name(input, input_length);
        end_io(&wait);
        return io->Status = status;
    }
    if (code == FSCTL_PIPE_LISTEN && target && target->type == WANI_OBJECT_PIPE &&
        async_state(&handles[pipe_slot]) && !input_length) {
        GuestObject* pipe = handles[pipe_slot].object;
        return wani_submit(&pipe->async, pipe->id, TRUE, AsyncListen, event, apc, context, io, NULL, 0, 0, FALSE, NULL);
    }
    if ((event || apc) && (code != FSCTL_PIPE_TRANSCEIVE || !target || target->type != WANI_OBJECT_PIPE ||
        !async_state(&handles[pipe_slot]))) return io->Status = STATUS_NOT_SUPPORTED;
    if (pipe_slot < ARRAYSIZE(handles) && handles[pipe_slot].object && handles[pipe_slot].object->type == WANI_OBJECT_PIPE) {
        GuestObject* object = handles[pipe_slot].object;
        if (code == FSCTL_PIPE_TRANSCEIVE) {
            if ((handles[pipe_slot].access & 3) != 3) return io->Status = STATUS_ACCESS_DENIED;
            if (!input_length || !output_length) return io->Status = STATUS_INVALID_PARAMETER;
            if (!input || !output) return io->Status = STATUS_ACCESS_VIOLATION;
            FILE_PIPE_INFORMATION mode;
            NTSTATUS status = wani_pipe_query(object->id, FilePipeInformation, &mode, sizeof(mode), &io->Information);
            io->Information = 0;
            if (status || !mode.ReadMode || mode.CompletionMode)
                return io->Status = status ? status : STATUS_INVALID_PIPE_STATE;
            if (async_state(&handles[pipe_slot])) {
                const DeviceControl request = {DevPipe, code, input, input_length};
                return wani_submit(&object->async, object->id, TRUE, AsyncTransact, event, apc, context,
                    io, output, output_length, 0, FALSE, &request);
            }
            ++object->references;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            SyncIo operation;
            begin_io(&operation, io);
            ULONG_PTR sent;
            status = wani_pipe_transfer(object->id, TRUE, input, input_length, &sent);
            if (!status) status = wani_pipe_transfer(object->id, FALSE, output, output_length, &io->Information);
            end_io(&operation);
            lock = lock_handles();
            release_object(object);
            return io->Status = status;
        }
        if (input_length) return io->Status = wani_pipe_attribute(object->id, code, input,
            input_length, output, output_length, &io->Information);
        if (code == FSCTL_PIPE_DISCONNECT && object->async.pending) wani_cancel(&object->async, NULL, 0);
        ++object->references;
        RtlLeaveCriticalSection(lock);
        lock = NULL;
        SyncIo item;
        begin_io(&item, io);
        const NTSTATUS status = wani_pipe_control(object->id, code, output, output_length, &io->Information);
        end_io(&item);
        RtlEnterCriticalSection(&handles_lock);
        release_object(object);
        RtlLeaveCriticalSection(&handles_lock);
        return io->Status = status;
    }
    if (code == FSCTL_IS_VOLUME_MOUNTED && target && target->type == WANI_OBJECT_DEVICE) {
        const ULONG drive = target->subtype & ~DevAsync;
        if (drive < 'A' || drive > 'Z') return io->Status = STATUS_INVALID_DEVICE_REQUEST;
        return io->Status = drive_exists(drive) ? STATUS_SUCCESS : STATUS_VOLUME_DISMOUNTED;
    }
    if (code != FSCTL_SET_SPARSE && code != FSCTL_SET_ZERO_DATA && code != FSCTL_GET_COMPRESSION &&
        code != FSCTL_GET_OBJECT_ID && code != FSCTL_GET_REPARSE_POINT && code != FSCTL_QUERY_ALLOCATED_RANGES)
        return io->Status = STATUS_INVALID_DEVICE_REQUEST;
    const unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    const uint32_t id = handles[slot].id;
    if (code == FSCTL_GET_REPARSE_POINT) {
        /* The broker rejects reparse points when it opens a mounted path. */
        return io->Status = output_length ? STATUS_NOT_A_REPARSE_POINT : STATUS_INVALID_USER_BUFFER;
    }
    if (code == FSCTL_GET_OBJECT_ID) {
        if (input_length) return io->Status = STATUS_INVALID_PARAMETER;
        if (output_length < sizeof(FILE_OBJECTID_BUFFER)) return io->Status = STATUS_BUFFER_TOO_SMALL;
        if (!output) return io->Status = STATUS_ACCESS_VIOLATION;
        wani_file_identity identity;
        const NTSTATUS status = (NTSTATUS)wani_io_query(id, WANI_QUERY_FILE, WANI_FILE_IDENTITY, &identity);
        if (status) return io->Status = status;
        /* Wine compares ObjectId across volumes. Fold the volume into the high half. */
        FILE_OBJECTID_BUFFER result = {0};
        memcpy(result.ObjectId, identity.file, sizeof(result.ObjectId));
        for (unsigned i = 0; i < sizeof(identity.volume); ++i)
            result.ObjectId[8 + i] ^= (BYTE)(identity.volume >> (8 * i));
        memcpy(output, &result, sizeof(result));
        io->Information = sizeof(result);
        return io->Status = STATUS_SUCCESS;
    }
    if (code == FSCTL_GET_COMPRESSION) {
        if (input_length) return io->Status = STATUS_INVALID_PARAMETER;
        if (output_length < sizeof(USHORT)) return io->Status = STATUS_BUFFER_TOO_SMALL;
        if (!output) return io->Status = STATUS_ACCESS_VIOLATION;
        wani_file_storage storage;
        const NTSTATUS status = (NTSTATUS)wani_io_query(id, WANI_QUERY_FILE, WANI_FILE_COMPRESSION, &storage);
        if (!status) {
            memcpy(output, &storage.compression_format, sizeof(USHORT));
            io->Information = sizeof(USHORT);
        }
        return io->Status = status;
    }
    if (code == FSCTL_QUERY_ALLOCATED_RANGES) {
        _Static_assert(sizeof(FILE_ALLOCATED_RANGE_BUFFER) == sizeof(wani_file_range) &&
            offsetof(FILE_ALLOCATED_RANGE_BUFFER, Length) == offsetof(wani_file_range, length),
            "Allocation range record layout");
        FILE_ALLOCATED_RANGE_BUFFER query;
        if (!input || input_length < sizeof(query)) return io->Status = STATUS_INVALID_PARAMETER;
        if (!output && output_length) return io->Status = STATUS_ACCESS_VIOLATION;
        memcpy(&query, input, sizeof(query));
        if (query.FileOffset.QuadPart < 0 || query.Length.QuadPart < 0 ||
            query.Length.QuadPart > INT64_MAX - query.FileOffset.QuadPart)
            return io->Status = STATUS_INVALID_PARAMETER;
        uint32_t bytes;
        const uint32_t capacity = min(output_length, WANI_MAX_TRANSFER_BYTES);
        const NTSTATUS status = (NTSTATUS)wani_file_allocated_ranges(id, query.FileOffset.QuadPart,
            query.Length.QuadPart, output, capacity, &bytes);
        if (!status || status == STATUS_BUFFER_OVERFLOW) io->Information = bytes;
        return io->Status = status;
    }
    if (output_length) return io->Status = STATUS_INVALID_PARAMETER;
    if (code == FSCTL_SET_SPARSE) {
        if (input_length) {
            if (!input || input_length != sizeof(FILE_SET_SPARSE_BUFFER))
                return io->Status = STATUS_INVALID_PARAMETER;
            if (!((const FILE_SET_SPARSE_BUFFER*)input)->SetSparse)
                return io->Status = (NTSTATUS)wani_file_set_sparse(id, FALSE);
        }
        return io->Status = (NTSTATUS)wani_file_set_sparse(id, TRUE);
    }

    FILE_ZERO_DATA_INFORMATION range;
    if (!input || input_length != sizeof(range)) return io->Status = STATUS_INVALID_PARAMETER;
    memcpy(&range, input, sizeof(range));
    if (range.FileOffset.QuadPart < 0 || range.BeyondFinalZero.QuadPart < range.FileOffset.QuadPart)
        return io->Status = STATUS_INVALID_PARAMETER;
    return io->Status = (NTSTATUS)wani_file_zero_range(id, range.FileOffset.QuadPart, range.BeyondFinalZero.QuadPart);
}

NTSTATUS WINAPI NtDeviceIoControlFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, ULONG code, void* input, ULONG input_length, void* output, ULONG output_length)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles))
        return io->Status = find_stream(handle) ? STATUS_INVALID_DEVICE_REQUEST : STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &handles[slot];
    if (!entry->file && (!entry->object || entry->object->type != WANI_OBJECT_DEVICE))
        return io->Status = STATUS_INVALID_DEVICE_REQUEST;
    const ULONG access = entry->file ? entry->file->access : entry->access;
    const ULONG required = (code >> 14) & 3;
    if ((required & access) != required) return io->Status = STATUS_ACCESS_DENIED;
    const DeviceControl request = {entry->file ? wani_drive_letter(entry->file->drive) :
        entry->object->subtype & ~DevAsync, code, input, input_length};
    WaniAsync* state = async_state(entry);
    if (input_length && !input) return io->Status = STATUS_ACCESS_VIOLATION;
    if (state) return wani_submit(state, entry->file ? entry->id : 0, FALSE, AsyncControl,
        event, apc, context, io, output, output_length, 0, FALSE, &request);
    if (event || apc) return io->Status = STATUS_NOT_SUPPORTED;
    return io->Status = wani_device_control(&request, entry->file ? entry->id : 0,
        output, output_length, &io->Information);
}

static const WCHAR volume_name[] = L"WANI";

static NTSTATUS format_volume_info(uint32_t serial, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    const ULONG header_bytes = offsetof(FILE_FS_VOLUME_INFORMATION, VolumeLabel);
    const FILE_FS_VOLUME_INFORMATION header = {
        .VolumeSerialNumber = serial, .VolumeLabelLength = sizeof(volume_name) - sizeof(WCHAR)
    };
    const ULONG copied = min(length - header_bytes, header.VolumeLabelLength);
    memcpy(buffer, &header, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, volume_name, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == header.VolumeLabelLength ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS format_filesystem_info(const wani_filesystem_info* info, IO_STATUS_BLOCK* io, void* buffer, ULONG length)
{
    const ULONG header_bytes = offsetof(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    const ULONG name_bytes = sizeof(volume_name) - sizeof(WCHAR);
    const ULONG copied = min(length - header_bytes, name_bytes);
    ULONG flags = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
    if (info->features & WANI_FILESYSTEM_SPARSE) flags |= FILE_SUPPORTS_SPARSE_FILES;
    if (info->features & WANI_FILESYSTEM_READ_ONLY) flags |= FILE_READ_ONLY_VOLUME;
    const FILE_FS_ATTRIBUTE_INFORMATION header = {flags, (LONG)info->max_component_units, copied, {0}};
    memcpy(buffer, &header, header_bytes);
    memcpy((unsigned char*)buffer + header_bytes, volume_name, copied);
    io->Information = header_bytes + copied;
    return io->Status = copied == name_bytes ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static ULONG volume_drive(const GuestObject* object)
{
    if (!object || object->type != WANI_OBJECT_DEVICE) return 0;
    const ULONG drive = object->subtype & ~DevAsync;
    return drive >= 'A' && drive <= 'Z' ? drive : 0;
}

/* The handle lock keeps the selected file or local volume alive. */
static NTSTATUS query_volume_record(HANDLE handle, ULONG kind, void* data)
{
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &handles[slot];
    if (entry->file) return (NTSTATUS)wani_io_query(entry->id, WANI_QUERY_VOLUME, kind, data);
    uint32_t root;
    NTSTATUS status = wani_open_drive_root(volume_drive(entry->object), &root);
    if (status) return status;
    status = (NTSTATUS)wani_io_query(root, WANI_QUERY_VOLUME, kind, data);
    wani_close(root);
    return status;
}

static NTSTATUS query_volume_capacity(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FS_INFORMATION_CLASS kind)
{
    union {
        FILE_FS_SIZE_INFORMATION size;
        FILE_FS_FULL_SIZE_INFORMATION full;
        FILE_FS_FULL_SIZE_INFORMATION_EX extended;
    } result;
    const ULONG required = kind == FileFsSizeInformation ? sizeof(result.size) :
        kind == FileFsFullSizeInformation ? sizeof(result.full) : sizeof(result.extended);
    if (length < required) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;

    wani_volume_space space;
    const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SPACE, &space);
    if (status) return io->Status = status;
    switch (kind) {
    case FileFsSizeInformation:
        result.size = (FILE_FS_SIZE_INFORMATION){
            .TotalAllocationUnits.QuadPart = (LONGLONG)space.caller_total_units,
            .AvailableAllocationUnits.QuadPart = (LONGLONG)space.caller_available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    case FileFsFullSizeInformation:
        result.full = (FILE_FS_FULL_SIZE_INFORMATION){
            .TotalAllocationUnits.QuadPart = (LONGLONG)space.caller_total_units,
            .CallerAvailableAllocationUnits.QuadPart = (LONGLONG)space.caller_available_units,
            .ActualAvailableAllocationUnits.QuadPart = (LONGLONG)space.available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    default:
        result.extended = (FILE_FS_FULL_SIZE_INFORMATION_EX){
            .ActualTotalAllocationUnits = space.total_units,
            .ActualAvailableAllocationUnits = space.available_units,
            .CallerTotalAllocationUnits = space.caller_total_units,
            .CallerAvailableAllocationUnits = space.caller_available_units,
            .UsedAllocationUnits = space.total_units - space.available_units,
            .AvailableCommittedAllocationUnits = space.available_units,
            .SectorsPerAllocationUnit = space.sectors_per_unit,
            .BytesPerSector = space.bytes_per_sector
        };
        break;
    }
    memcpy(buffer, &result, required);
    io->Information = required;
    return io->Status = STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryVolumeInformationFile(HANDLE handle, IO_STATUS_BLOCK* io, void* buffer,
    ULONG length, FS_INFORMATION_CLASS kind)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    const unsigned slot = find_handle(handle);
    const GuestObject* object = slot < ARRAYSIZE(handles) ? handles[slot].object : NULL;
    const ULONG drive = volume_drive(object);
    if (object && !drive && (object->type == WANI_OBJECT_PIPE || object->type == WANI_OBJECT_DEVICE)) {
        if (kind != FileFsDeviceInformation) return io->Status = STATUS_INVALID_INFO_CLASS;
        if (length < sizeof(FILE_FS_DEVICE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
        const ULONG type = object->type == WANI_OBJECT_PIPE ? DevPipe : object->subtype & ~DevAsync;
        const FILE_FS_DEVICE_INFORMATION device = {type == DevPipe ? FILE_DEVICE_NAMED_PIPE :
            type == DevNull ? FILE_DEVICE_NULL : type == DevConsole ? FILE_DEVICE_CONSOLE : FILE_DEVICE_UNKNOWN, 0};
        memcpy(buffer, &device, sizeof(device));
        io->Information = sizeof(device);
        return io->Status = STATUS_SUCCESS;
    }
    int stream = stream_slot(handle);
    if (stream < 0 && !drive && find_file_handle(handle) == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    if (length && !buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    if (kind == FileFsSectorSizeInformation && stream < 0) {
        wani_volume_sectors sectors;
        _Static_assert(sizeof(sectors) == sizeof(FILE_STORAGE_INFO) &&
            offsetof(wani_volume_sectors, partition_offset) == offsetof(FILE_STORAGE_INFO, ByteOffsetForPartitionAlignment),
            "NT sector size layout");
        if (length < sizeof(sectors)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SECTORS, &sectors);
        if (status) return io->Status = status;
        memcpy(buffer, &sectors, sizeof(sectors));
        io->Information = sizeof(sectors);
        return io->Status = STATUS_SUCCESS;
    }
    if (stream < 0 && (kind == FileFsSizeInformation || kind == FileFsFullSizeInformation ||
        kind == FileFsFullSizeInformationEx))
        return query_volume_capacity(handle, io, buffer, length, kind);
    if (kind == FileFsVolumeInformation && stream < 0) {
        if (length < sizeof(FILE_FS_VOLUME_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        uint32_t serial;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_SERIAL, &serial);
        if (status) return io->Status = status;
        return format_volume_info(serial, io, buffer, length);
    }
    if (kind == FileFsAttributeInformation && stream < 0) {
        if (length < sizeof(FILE_FS_ATTRIBUTE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
        wani_filesystem_info info;
        const NTSTATUS status = query_volume_record(handle, WANI_VOLUME_FILESYSTEM, &info);
        if (status) return io->Status = status;
        return format_filesystem_info(&info, io, buffer, length);
    }
    if (kind != FileFsDeviceInformation) return io->Status = STATUS_INVALID_INFO_CLASS;
    if (length < sizeof(FILE_FS_DEVICE_INFORMATION)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    FILE_FS_DEVICE_INFORMATION device = {guest_disk_type, 0};
    if (stream >= 0) {
        uint32_t stream_kind;
        const NTSTATUS status = (NTSTATUS)wani_io_query(stream_id(handle), WANI_QUERY_OBJECT, WANI_OBJECT_KIND, &stream_kind);
        if (status) return io->Status = status;
        if (stream_kind == WANI_STREAM_CHARACTER) device.DeviceType = FILE_DEVICE_UNKNOWN;
        if (stream_kind == WANI_STREAM_PIPE) device.DeviceType = FILE_DEVICE_NAMED_PIPE;
    }
    memcpy(buffer, &device, sizeof(device));
    io->Information = sizeof(device);
    return io->Status = STATUS_SUCCESS;
}

NTSTATUS wani_query_volume_attributes(HANDLE handle, void* volume, ULONG volume_length,
    void* filesystem, ULONG filesystem_length, NTSTATUS* filesystem_status)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    IO_STATUS_BLOCK io;
    if (volume_length < sizeof(FILE_FS_VOLUME_INFORMATION) ||
        filesystem_length < sizeof(FILE_FS_ATTRIBUTE_INFORMATION))
        return STATUS_INFO_LENGTH_MISMATCH;
    const unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles) || (!handles[slot].file && !volume_drive(handles[slot].object)))
        return NtQueryVolumeInformationFile(handle, &io, volume, volume_length, FileFsVolumeInformation);

    wani_volume_attributes attributes;
    NTSTATUS status = query_volume_record(handle, WANI_VOLUME_ATTRIBUTES, &attributes);
    if (status) return status;
    status = format_volume_info(attributes.serial, &io, volume, volume_length);
    if (status) return status;
    *filesystem_status = (NTSTATUS)attributes.filesystem_status;
    if (!*filesystem_status)
        *filesystem_status = format_filesystem_info(&attributes.filesystem, &io, filesystem, filesystem_length);
    return STATUS_SUCCESS;
}

static NTSTATUS transfer(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key, BOOL writing)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    io->Information = 0;
    GuestObject* pipe = NULL;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        const unsigned slot = find_handle(handle);
        WaniAsync* state = slot < ARRAYSIZE(handles) ? async_state(&handles[slot]) : NULL;
        if (slot < ARRAYSIZE(handles) && handles[slot].object && handles[slot].object->type == WANI_OBJECT_DEVICE) {
            const GuestHandle* entry = &handles[slot];
            if ((entry->object->subtype & ~DevAsync) != DevNull) return io->Status = STATUS_INVALID_DEVICE_REQUEST;
            if (!(entry->access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return io->Status = STATUS_ACCESS_DENIED;
            if (state && !key) return wani_submit(state, 0, FALSE, writing ? AsyncNullWrite : AsyncNullRead,
                event, apc, context, io, buffer, length, 0, FALSE, NULL);
            if (key || event || apc) return io->Status = STATUS_NOT_SUPPORTED;
            io->Information = writing ? length : 0;
            return io->Status = writing || !length ? STATUS_SUCCESS : STATUS_END_OF_FILE;
        }
        if (state) {
            const GuestHandle* entry = &handles[slot];
            const ACCESS_MASK access = entry->file ? entry->file->access : entry->access;
            if (!(access & (writing ? FILE_WRITE_DATA | FILE_APPEND_DATA : FILE_READ_DATA))) return STATUS_ACCESS_DENIED;
            if (key) return STATUS_NOT_SUPPORTED;
            const BOOL append = entry->file && writing && (!(access & FILE_WRITE_DATA) ||
                (offset && offset->QuadPart == -1));
            uint64_t at = 0;
            if (entry->file && !append) {
                if (!offset || offset->QuadPart < 0 || offset->QuadPart > INT64_MAX - length)
                    return STATUS_INVALID_PARAMETER;
                at = offset->QuadPart;
            }
            return wani_submit(state, entry->file ? entry->id : entry->object->id, !entry->file,
                writing ? AsyncWrite : AsyncRead, event, apc, context, io, buffer, length, at, append, NULL);
        }
        if (slot < ARRAYSIZE(handles) && handles[slot].object && handles[slot].object->type == WANI_OBJECT_PIPE) {
            if (event || apc || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
            if (!(handles[slot].access & (writing ? FILE_WRITE_DATA : FILE_READ_DATA))) return io->Status = STATUS_ACCESS_DENIED;
            pipe = handles[slot].object;
            ++pipe->references;
        }
    }
    if (pipe) {
        SyncIo item;
        begin_io(&item, io);
        const NTSTATUS status = wani_pipe_transfer(pipe->id, writing, buffer, length, &io->Information);
        end_io(&item);
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        release_object(pipe);
        return io->Status = status;
    }
    if (stream_slot(handle) == 0) {
        if (!find_stream(handle)) return io->Status = STATUS_INVALID_HANDLE;
        if (writing) return io->Status = STATUS_ACCESS_DENIED;
        if (standard_input_kind != WANI_STREAM_DISK) {
            if (event || apc || context || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
            wani_mutex_lock(&standard_read_lock);
            __attribute__((cleanup(wani_mutex_release))) WaniMutex* input_lock = &standard_read_lock;
            uint32_t count = 0;
            const uint32_t capacity = min(length, WANI_MAX_TRANSFER_BYTES);
            const NTSTATUS status = read_input(stream_id(handle), 0, buffer, capacity, &count, io);
            io->Information = count;
            return io->Status = status;
        }
    }
    if (stream_slot(handle) > 0) {
        if (!find_stream(handle))
            return io->Status = STATUS_INVALID_HANDLE;
        if (!writing) return io->Status = STATUS_ACCESS_DENIED;
        if (event || apc || context || offset || key) return io->Status = STATUS_NOT_SUPPORTED;
        NTSTATUS status;
        do {
            uint32_t chunk = length - io->Information, count = 0;
            if (chunk > WANI_MAX_TRANSFER_BYTES) chunk = WANI_MAX_TRANSFER_BYTES;
            status = (NTSTATUS)wani_io_write(stream_id(handle), WANI_IO_SEQUENTIAL, 0, (const unsigned char*)buffer + io->Information, chunk, &count);
            if (status) break;
            io->Information += count;
            if (count < chunk || !chunk) break;
        } while (io->Information < length);
        return io->Status = status;
    }
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const BOOL disk_input = stream_slot(handle) == 0;
    const unsigned slot = find_file_handle(handle);
    if (disk_input ? !find_stream(handle) : slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    /* Wine passes an OVERLAPPED context even for synchronous files without an event. */
    if (event || apc || key) return io->Status = STATUS_NOT_SUPPORTED;
    const uint32_t id = disk_input ? stream_id(handle) : handles[slot].id;
    GuestOpenFile* file = disk_input ? NULL : handles[slot].file;
    const ACCESS_MASK write_rights = writing ? file->access & (FILE_APPEND_DATA | FILE_WRITE_DATA) : 0;
    uint64_t position = 0;
    uint32_t mode = WANI_IO_SEQUENTIAL;
    if (writing && (write_rights == FILE_APPEND_DATA || (offset && offset->QuadPart == -1))) {
        mode = WANI_IO_APPEND;
    } else if (offset && offset->QuadPart != -2) {
        if (offset->QuadPart < 0) return io->Status = STATUS_INVALID_PARAMETER;
        position = offset->QuadPart;
        mode = WANI_IO_AT_UPDATE;
    }
    if (position > INT64_MAX || length > INT64_MAX - position)
        return io->Status = STATUS_INVALID_PARAMETER;
    NTSTATUS status = 0;
    do {
        uint32_t count = 0;
        uint32_t chunk = length - io->Information;
        if (chunk > WANI_MAX_TRANSFER_BYTES) chunk = WANI_MAX_TRANSFER_BYTES;
        void* current = (unsigned char*)buffer + io->Information;
        const uint64_t at = mode == WANI_IO_SEQUENTIAL || mode == WANI_IO_APPEND ? 0 : position;
        status = writing ? (NTSTATUS)wani_io_write(id, mode, at, current, chunk, &count)
                         : (NTSTATUS)wani_io_read(id, mode, at, current, chunk, &count);
        if (status) {
            if (status == STATUS_END_OF_FILE && io->Information) status = 0;
            break;
        }
        position += count;
        io->Information += count;
        if (count < chunk || !chunk) break;
    } while (io->Information < length);
    return io->Status = status;
}
void wani_count_io(BOOL writing, ULONG_PTR bytes)
{
    if (writing) {
        ++process_io.WriteOperationCount;
        process_io.WriteTransferCount += bytes;
    } else {
        ++process_io.ReadOperationCount;
        process_io.ReadTransferCount += bytes;
    }
}

NTSTATUS WINAPI NtReadFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key)
{
    const NTSTATUS status = transfer(handle, event, apc, context, io, buffer, length, offset, key, FALSE);
    if (length && status != STATUS_PENDING && (!status || status == STATUS_END_OF_FILE || (io && io->Information))) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        wani_count_io(FALSE, io->Information);
    }
    return status;
}
NTSTATUS WINAPI NtWriteFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, const void* buffer, ULONG length, LARGE_INTEGER* offset, ULONG* key)
{
    const NTSTATUS status = transfer(handle, event, apc, context, io, (void*)buffer, length, offset, key, TRUE);
    if (length && status != STATUS_PENDING && (!status || (io && io->Information))) {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        wani_count_io(TRUE, io->Information);
    }
    return status;
}

NTSTATUS WINAPI NtCopyFileChunk(HANDLE source, HANDLE destination, HANDLE event, IO_STATUS_BLOCK* io,
    ULONG length, LARGE_INTEGER* source_offset, LARGE_INTEGER* destination_offset,
    ULONG* source_key, ULONG* destination_key, ULONG flags)
{
    if (!io || !source_offset || !destination_offset) return STATUS_ACCESS_VIOLATION;
    if (event || source_key || destination_key || flags) return STATUS_NOT_SUPPORTED;
    const LONGLONG from = source_offset->QuadPart;
    const LONGLONG requested = destination_offset->QuadPart;
    if (from < 0 || from > INT64_MAX - (LONGLONG)length || requested < -1 ||
        requested > INT64_MAX - (LONGLONG)length) return STATUS_INVALID_PARAMETER;

    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    const unsigned input = find_file_handle(source), output = find_file_handle(destination);
    if (input == ARRAYSIZE(handles) || output == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    GuestOpenFile* source_file = handles[input].file;
    GuestOpenFile* destination_file = handles[output].file;
    if (source_file->directory || destination_file->directory) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(source_file->access & FILE_READ_DATA) || !(destination_file->access & FILE_WRITE_DATA))
        return STATUS_ACCESS_DENIED;

    uint64_t to = requested == -1 ? 0 : (uint64_t)requested;
    if (requested == -1 && length) {
        wani_file_info info;
        const NTSTATUS status = (NTSTATUS)wani_io_query(handles[output].id, WANI_QUERY_FILE, WANI_FILE_BASIC, &info);
        if (status) return status;
        to = info.size;
    }
    uint32_t transferred = 0;
    const NTSTATUS status = (NTSTATUS)wani_file_copy_range(handles[input].id, handles[output].id,
        (uint64_t)from, to, length, &transferred);
    if (transferred) {
        ++process_io.WriteOperationCount;
        process_io.WriteTransferCount += transferred;
    }
    if (length && (!status || status == STATUS_END_OF_FILE)) {
        ++process_io.ReadOperationCount;
        process_io.ReadTransferCount += transferred;
    }
    io->Information = transferred;
    return io->Status = status;
}

static NTSTATUS file_lock(HANDLE handle, IO_STATUS_BLOCK* io, const LARGE_INTEGER* offset,
    const LARGE_INTEGER* length, const ULONG* key, uint32_t mode)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (mode && !key) {
        const unsigned slot = find_file_handle(handle);
        if (slot == ARRAYSIZE(handles)) status = STATUS_INVALID_HANDLE;
        else if (!offset || !length) status = STATUS_INVALID_PARAMETER;
        else status = (NTSTATUS)wani_file_lock(handles[slot].id, offset->QuadPart, length->QuadPart, mode);
    }
    if (io) {
        io->Information = 0;
        io->Status = status;
    }
    return status;
}

NTSTATUS WINAPI NtLockFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, LARGE_INTEGER* offset, LARGE_INTEGER* length, ULONG* key,
    BOOLEAN immediately, BOOLEAN exclusive)
{
    /* Wine passes OVERLAPPED as context even without an event or completion port. */
    (void)context;
    const uint32_t mode = immediately && !event && !apc ? (exclusive ? WANI_LOCK_EXCLUSIVE : WANI_LOCK_SHARED) : 0;
    return file_lock(handle, io, offset, length, key, mode);
}

NTSTATUS WINAPI NtUnlockFile(HANDLE handle, IO_STATUS_BLOCK* io, LARGE_INTEGER* offset, LARGE_INTEGER* length, ULONG* key)
{
    return file_lock(handle, io, offset, length, key, WANI_UNLOCK);
}

NTSTATUS wani_wait_target(HANDLE handle, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    unsigned slot = find_handle(handle);
    if (slot == ARRAYSIZE(handles)) return STATUS_INVALID_HANDLE;
    const GuestHandle* entry = &handles[slot];
    if (!((entry->file ? entry->file->access : entry->access) & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
    *id = 0;
    if (entry->file || async_state(entry) || (entry->object && entry->object->type == WANI_OBJECT_DEVICE)) return STATUS_SUCCESS;
    if (!entry->object) return STATUS_OBJECT_TYPE_MISMATCH;
    switch (entry->object->type) {
    case WANI_OBJECT_EVENT: case WANI_OBJECT_MUTANT: case WANI_OBJECT_TIMER: case WANI_OBJECT_SEMAPHORE:
        *id = entry->object->id;
        return STATUS_SUCCESS;
    case WANI_OBJECT_THREAD: case WANI_OBJECT_CHILD_THREAD: case WANI_OBJECT_CHILD_PROCESS:
        return STATUS_SUCCESS;
    default: return STATUS_OBJECT_TYPE_MISMATCH;
    }
}

NTSTATUS WINAPI NtWaitForSingleObject(HANDLE handle, BOOLEAN alertable, const LARGE_INTEGER* timeout)
{
    /* Wine can pass the completion suppression bit to the wait. */
    if ((uintptr_t)handle >= WANI_LOCAL_HANDLE_BASE && (uintptr_t)handle < WANI_SECTION_HANDLE_BASE)
        handle = (HANDLE)((uintptr_t)handle & ~(uintptr_t)1);
    if (alertable) return NtWaitForMultipleObjects(1, &handle, WaitAny, TRUE, timeout);
    if (wani_is_child(handle, FALSE) || wani_is_child(handle, TRUE)) {
        return wani_child_wait(handle, wani_is_child(handle, TRUE), timeout);
    }
    uint32_t thread;
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
        const unsigned slot = find_handle(handle);
        if (slot == ARRAYSIZE(handles)) {
            if (handle == NtCurrentProcess() || handle == NtCurrentThread() || find_stream(handle))
                return STATUS_NOT_SUPPORTED;
            return STATUS_INVALID_HANDLE;
        }
        const GuestHandle* entry = &handles[slot];
        if (entry->object && entry->object->type == WANI_OBJECT_THREAD) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            thread = entry->object->id;
        } else if (entry->object && entry->object->type == WANI_OBJECT_MUTANT) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            return wait_mutant(handle, timeout);
        } else if (entry->object && (entry->object->type == WANI_OBJECT_EVENT ||
                   entry->object->type == WANI_OBJECT_SEMAPHORE || entry->object->type == WANI_OBJECT_TIMER)) {
            if (!(entry->access & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            RtlLeaveCriticalSection(lock);
            lock = NULL;
            return wani_event_wait_handle(handle, timeout);
        } else {
            const GuestOpenFile* file = entry->file;
            WaniAsync* state = async_state(entry);
            if (!file && !state && !(entry->object && entry->object->type == WANI_OBJECT_DEVICE)) return STATUS_NOT_SUPPORTED;
            if (!((file ? file->access : entry->access) & SYNCHRONIZE)) return STATUS_ACCESS_DENIED;
            if (state && state->pending) {
                LARGE_INTEGER deadline = wani_deadline(timeout);
                do {
                    LONG epoch = wani_wait_epoch();
                    RtlLeaveCriticalSection(lock);
                    lock = NULL;
                    LARGE_INTEGER now;
                    NtQuerySystemTime(&now);
                    if (now.QuadPart >= deadline.QuadPart) return STATUS_TIMEOUT;
                    NTSTATUS status = wani_wait_change(epoch, timeout ? &deadline : NULL);
                    if (status) return status;
                    lock = lock_handles();
                    if (slot != find_handle(handle)) return STATUS_INVALID_HANDLE;
                } while (state->pending);
            }
            return STATUS_SUCCESS;
        }
    }
    __attribute__((cleanup(wani_completion_resume))) BOOL paused =
        (!timeout || timeout->QuadPart) && wani_completion_pause();
    return (NTSTATUS)wani_thread_wait(thread, timeout != NULL, timeout ? timeout->QuadPart : 0);
}

typedef struct DirectoryLayout {
    uint8_t name, short_name, id64, id128;
    BOOL extended;
} DirectoryLayout;

static const DirectoryLayout directory_layouts[] = {
    [FileDirectoryInformation] = {64},
    [FileFullDirectoryInformation] = {68},
    [FileBothDirectoryInformation] = {94, 68},
    [FileNamesInformation] = {12},
    [FileIdBothDirectoryInformation] = {104, 68, 96},
    [FileIdFullDirectoryInformation] = {80, 0, 72},
    [FileIdExtdDirectoryInformation] = {88, 0, 0, 72, TRUE},
    [FileIdExtdBothDirectoryInformation] = {114, 88, 0, 72, TRUE},
    [FileId64ExtdDirectoryInformation] = {80, 0, 72, 0, TRUE},
    [FileId64ExtdBothDirectoryInformation] = {106, 80, 72, 0, TRUE},
    [FileIdAllExtdDirectoryInformation] = {96, 0, 72, 80, TRUE},
    [FileIdAllExtdBothDirectoryInformation] = {122, 96, 72, 80, TRUE},
};

static void pack_directory_entry(unsigned char* output, uint32_t length, DirectoryLayout layout,
    const wani_directory_entry* entry, const unsigned char* name)
{
    memset(output, 0, layout.name);
    const uint32_t name_bytes = entry->name_bytes;
    if (layout.name == 12) memcpy(output + 8, &name_bytes, sizeof(name_bytes));
    else {
        const uint64_t sizes[] = {entry->size, entry->allocation_size};
        memcpy(output + 8, &entry->creation_time, 4 * sizeof(int64_t));
        memcpy(output + 40, sizes, sizeof(sizes));
        memcpy(output + 56, &entry->attributes, sizeof(entry->attributes));
        memcpy(output + 60, &name_bytes, sizeof(name_bytes));
        if (layout.extended || layout.name > 64) {
            const unsigned tag_offset = layout.extended ? 68 : 64;
            memcpy(output + tag_offset, &entry->reparse_tag, sizeof(entry->reparse_tag));
        }
        if (layout.id64) memcpy(output + layout.id64, &entry->index, sizeof(entry->index));
        if (layout.id128) memcpy(output + layout.id128, entry->id, sizeof(entry->id));
        if (layout.short_name) {
            output[layout.short_name] = entry->short_name_bytes;
            memcpy(output + layout.short_name + 2, entry->short_name, entry->short_name_bytes);
        }
    }
    memcpy(output + layout.name, name, length - layout.name);
}

static BOOL valid_directory_mask(const UNICODE_STRING* mask)
{
    if (!mask) return TRUE;
    if ((mask->Length & 1) || mask->Length > WANI_DIRECTORY_MAX_NAME_BYTES ||
        (mask->Length && !mask->Buffer)) return FALSE;
    for (unsigned i = 0; i < mask->Length / sizeof(WCHAR); ++i) {
        WCHAR code = mask->Buffer[i];
        if (code < 32 || code == '/' || code == '\\' || code == ':') return FALSE;
    }
    return TRUE;
}

static NTSTATUS read_directory_batch(DirectoryBatch* batch, uint32_t id, uint32_t options,
    const UNICODE_STRING* mask, uint32_t capacity)
{
    if (batch->capacity < capacity) {
        HANDLE heap = GetProcessHeap();
        unsigned char* data = batch->data ? RtlReAllocateHeap(heap, 0, batch->data, capacity) :
            RtlAllocateHeap(heap, 0, capacity);
        if (!data) return STATUS_NO_MEMORY;
        batch->data = data;
        batch->capacity = capacity;
    }
    uint32_t used = 0;
    const NTSTATUS status = (NTSTATUS)wani_directory_query(id, options,
        mask ? mask->Buffer : NULL, mask ? mask->Length : 0, batch->data, capacity, &used);
    batch->cursor = 0;
    batch->used = used;
    return status;
}

static NTSTATUS pack_directory(DirectoryBatch* batch, uint32_t id, uint32_t options,
    BOOL single, const UNICODE_STRING* mask, DirectoryLayout layout, unsigned char* output, ULONG length,
    ULONG_PTR* transferred)
{
    const uint32_t continuation = (options & WANI_DIRECTORY_PEEK) ? WANI_DIRECTORY_PEEK_NEXT : 0;
    /* A short record still needs room for the largest complete PAL entry. */
    const uint32_t desired = single ? 0 : length + length / 2;
    const uint32_t capacity = max(WANI_DIRECTORY_MIN_BATCH_BYTES, min(WANI_MAX_TRANSFER_BYTES, desired));
    unsigned char* previous = NULL;
    uint32_t end = 0;
    while (end < length) {
        const uint32_t start = (end + 7) & ~7u;
        if (start + layout.name + sizeof(WCHAR) > length && previous) break;
        if ((options & WANI_DIRECTORY_RESTART) || batch->cursor == batch->used) {
            const NTSTATUS status = read_directory_batch(batch, id, options, mask, capacity);
            if (status || !batch->used) return end ? STATUS_SUCCESS : status;
            options = continuation;
            mask = NULL;
        }
        if (batch->used - batch->cursor < sizeof(wani_directory_entry)) __builtin_trap();
        const unsigned char* fact = batch->data + batch->cursor;
        wani_directory_entry entry;
        memcpy(&entry, fact, sizeof(entry));
        const uint32_t fact_bytes = wani_directory_entry_bytes(entry.name_bytes);
        if (!entry.name_bytes || entry.name_bytes > WANI_DIRECTORY_MAX_NAME_BYTES ||
            entry.short_name_bytes > sizeof(entry.short_name) || fact_bytes > batch->used - batch->cursor)
            __builtin_trap();
        const uint32_t bytes = layout.name + entry.name_bytes;
        if (bytes > length - start) {
            if (previous) break;
            pack_directory_entry(output, length, layout, &entry, fact + sizeof(entry));
            *transferred = length;
            return STATUS_BUFFER_OVERFLOW;
        }
        if (previous) {
            const uint32_t next = output + start - previous;
            memcpy(previous, &next, sizeof(next));
            memset(output + end, 0, start - end);
        }
        previous = output + start;
        pack_directory_entry(previous, bytes, layout, &entry, fact + sizeof(entry));
        end = start + bytes;
        *transferred = end;
        batch->cursor += fact_bytes;
        if (single) break;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS query_directory(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, ULONG options, BOOL single, UNICODE_STRING* mask)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_handles();
    io->Information = 0;
    unsigned slot = find_file_handle(handle);
    if (slot == ARRAYSIZE(handles)) return io->Status = STATUS_INVALID_HANDLE;
    GuestOpenFile* file = handles[slot].file;
    if (!file->directory) return io->Status = STATUS_NOT_A_DIRECTORY;
    if (event || apc || context) return io->Status = STATUS_NOT_SUPPORTED;
    if ((unsigned)kind >= ARRAYSIZE(directory_layouts) || !directory_layouts[kind].name)
        return io->Status = STATUS_INVALID_INFO_CLASS;
    if (!(file->access & FILE_LIST_DIRECTORY)) return io->Status = STATUS_ACCESS_DENIED;
    const DirectoryLayout layout = directory_layouts[kind];
    if (length < ((layout.name + 9u) & ~7u)) return io->Status = STATUS_INFO_LENGTH_MISMATCH;
    if (length > WANI_MAX_TRANSFER_BYTES || !valid_directory_mask(mask)) return io->Status = STATUS_INVALID_PARAMETER;
    if (!buffer) return io->Status = STATUS_ACCESS_VIOLATION;
    DirectoryBatch peek = {0};
    DirectoryBatch* batch = options & WANI_DIRECTORY_PEEK ? &peek : &file->listing;
    ULONG_PTR transferred = 0;
    NTSTATUS status = pack_directory(batch, handles[slot].id, options, single, mask, layout, buffer, length, &transferred);
    if (peek.data) RtlFreeHeap(GetProcessHeap(), 0, peek.data);
    io->Information = transferred;
    return io->Status = status;
}

NTSTATUS WINAPI NtQueryDirectoryFile(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, BOOLEAN single, UNICODE_STRING* mask, BOOLEAN restart)
{
    const ULONG options = restart ? WANI_DIRECTORY_RESTART : 0;
    return query_directory(handle, event, apc, context, io, buffer, length, kind, options, single, mask);
}

NTSTATUS WINAPI NtQueryDirectoryFileEx(HANDLE handle, HANDLE event, PIO_APC_ROUTINE apc,
    void* context, IO_STATUS_BLOCK* io, void* buffer, ULONG length,
    FILE_INFORMATION_CLASS kind, ULONG flags, UNICODE_STRING* mask)
{
    const ULONG restart_scan = 0x01, return_single_entry = 0x02, no_cursor_update = 0x10;
    if (flags & ~(restart_scan | return_single_entry | no_cursor_update)) {
        io->Information = 0;
        return io->Status = STATUS_NOT_SUPPORTED;
    }
    ULONG options = 0;
    if (flags & restart_scan) options |= WANI_DIRECTORY_RESTART;
    if (flags & no_cursor_update) options |= WANI_DIRECTORY_PEEK;
    return query_directory(handle, event, apc, context, io, buffer, length, kind, options, flags & return_single_entry, mask);
}

_Static_assert(sizeof(wani_directory_entry) == 112, "PAL directory entry layout");
