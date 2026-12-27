/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"
#include "pe.h"
#include "consoleapi.h"
#include "wincon.h"
#include "winnls.h"
#include <io.h>
#include <stdlib.h>
#include <corecrt_startup.h>
#include <corecrt_stdio_config.h>
#include "crt-hooks.h"

_Thread_local unsigned wani_pe_address_bits;
static _Thread_local wani_pe_context* active_pe_context;
static _Thread_local uint32_t active_crt_domain = WANI_CRT_APPLICATION;
static _Thread_local void* crt_thread_data[WANI_CRT_DOMAIN_COUNT];

_Static_assert(sizeof(CPINFO) == 20 && offsetof(CPINFO, DefaultChar) == 4 &&
    offsetof(CPINFO, LeadByte) == 6, "PE code-page information layout");

typedef struct {
    DWORD cb, reserved, desktop, title;
    DWORD x, y, width, height, columns, rows, fill, flags;
    WORD show, reserved_bytes;
    DWORD reserved_data, input, output, error;
} PeStartup32;
_Static_assert(sizeof(PeStartup32) == 68 && offsetof(PeStartup32, input) == 56, "PE32 startup layout");

static RTL_CRITICAL_SECTION startup_lock = {.LockCount = -1};
/* Probe one guest character at a time. Do not touch memory after the first NUL. */
static BOOL pe_bad_string(wani_pe_context* c, uint64_t address, uint64_t count, unsigned unit)
{
    const uint64_t limit = c->address_bits == 32 ? UINT32_MAX : UINT64_MAX;
    if (!address) return TRUE;
    if (!count) return FALSE;
    if (!c->read_memory) { c->callback_status = 2; return TRUE; }
    while (count--) {
        uint16_t value = 0;
        if (address > limit - (unit - 1) || c->read_memory(c->context, address, &value, unit))
            return TRUE;
        if (!value) return FALSE;
        if (count && address > limit - unit) return TRUE;
        address += unit;
    }
    return FALSE;
}

static uint64_t pe_vsnprintf(wani_pe_context* c, const uint64_t* a)
{
    const uint64_t values[] = {_CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION,
        a[0], a[1], a[2], 0, a[3]};
    return wani_pe_vsprintf(c, values, FALSE, FALSE);
}

/* The CRT owns the native vectors. A narrower PE needs persistent pointer
 * cells, a terminated table and writable strings in its own address range. */
static uint64_t pe_startup_vector(wani_pe_context* c, BOOL wide, BOOL environment)
{
    static uint32_t vectors[2][2];
    static BOOL ready[2][2];
    void* cell = wide ? (void*)__p___wargv() : (void*)__p___argv();
    void* source = environment
        ? (wide ? (void*)_get_initial_wide_environment() : (void*)_get_initial_narrow_environment())
        : (wide ? (void*)*__p___wargv() : (void*)*__p___argv());
    if (c->address_bits == sizeof(void*) * 8) return (uintptr_t)(environment ? source : cell);
    if (c->address_bits != 32) { c->callback_status = 2; return 0; }
    RtlEnterCriticalSection(&startup_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &startup_lock;
    uint32_t* slot = &vectors[environment][wide];
    if (!ready[environment][wide] && source) {
        WCHAR** strings_w = source;
        char** strings_a = source;
        SIZE_T count = 0, bytes = sizeof(uint32_t);
        while (wide ? strings_w[count] != NULL : strings_a[count] != NULL) {
            bytes += sizeof(uint32_t) + (wide ? (wcslen(strings_w[count]) + 1) * sizeof(WCHAR)
                                             : strlen(strings_a[count]) + 1);
            ++count;
        }
        uint32_t* table = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
        if (!table) { c->callback_status = 8; return 0; }
        char* out = (char*)(table + count + 1);
        for (SIZE_T i = 0; i < count; ++i) {
            const SIZE_T size = wide ? (wcslen(strings_w[i]) + 1) * sizeof(WCHAR) : strlen(strings_a[i]) + 1;
            table[i] = (uint32_t)(uintptr_t)out;
            memcpy(out, wide ? (void*)strings_w[i] : (void*)strings_a[i], size);
            out += size;
        }
        table[count] = 0;
        *slot = (uint32_t)(uintptr_t)table;
        ready[environment][wide] = TRUE;
    }
    return environment ? *slot : (uintptr_t)slot;
}

static struct { void* data; SIZE_T capacity; } startup_copies[2][4];
static uint32_t pe_startup_pointer(const void* source, SIZE_T bytes, unsigned variant, unsigned field)
{
    if (!source) return 0;
    if ((uintptr_t)source <= UINT32_MAX && bytes <= UINT32_MAX - (uintptr_t)source + UINT64_C(1))
        return (uint32_t)(uintptr_t)source;
    if (startup_copies[variant][field].capacity < bytes) {
        void* copy = startup_copies[variant][field].data
            ? RtlReAllocateHeap(GetProcessHeap(), 0, startup_copies[variant][field].data, bytes)
            : RtlAllocateHeap(GetProcessHeap(), 0, bytes);
        if (!copy || (uintptr_t)copy > UINT32_MAX) return 0;
        startup_copies[variant][field].data = copy;
        startup_copies[variant][field].capacity = bytes;
    }
    memcpy(startup_copies[variant][field].data, source, bytes);
    return (uint32_t)(uintptr_t)startup_copies[variant][field].data;
}

static uint64_t pe_startup(wani_pe_context* context, uint64_t address, BOOL wide)
{
    if (context->address_bits == sizeof(void*) * 8) {
        if (wide) GetStartupInfoW((void*)(uintptr_t)address);
        else GetStartupInfoA((void*)(uintptr_t)address);
        return 0;
    }
    STARTUPINFOW native = {0};
    if (wide) GetStartupInfoW(&native);
    else GetStartupInfoA((STARTUPINFOA*)&native);
    PeStartup32* output = (void*)(uintptr_t)address;
    RtlEnterCriticalSection(&startup_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &startup_lock;
    const void* strings[] = {native.lpReserved, native.lpDesktop, native.lpTitle};
    uint32_t pointers[4] = {0};
    for (unsigned index = 0; index < ARRAYSIZE(strings); ++index) {
        if (!strings[index]) continue;
        const SIZE_T bytes = wide ? (wcslen(strings[index]) + 1) * sizeof(WCHAR) : strlen(strings[index]) + 1;
        pointers[index] = pe_startup_pointer(strings[index], bytes, wide, index);
        if (!pointers[index]) { context->callback_status = 8; return 0; }
    }
    if (native.cbReserved2 && native.lpReserved2) {
        pointers[3] = pe_startup_pointer(native.lpReserved2, native.cbReserved2, wide, 3);
        if (!pointers[3]) { context->callback_status = 8; return 0; }
    }
    uint64_t handles[3] = {0};
    if (native.dwFlags & STARTF_USESTDHANDLES) {
        const HANDLE input[] = {native.hStdInput, native.hStdOutput, native.hStdError};
        for (unsigned index = 0; index < ARRAYSIZE(input); ++index) {
            const uint32_t status = wani_pe_encode_handle(32, (uintptr_t)input[index], &handles[index]);
            if (status) { context->callback_status = status; return 0; }
        }
    }
    output->cb = sizeof(*output);
    output->reserved = pointers[0]; output->desktop = pointers[1]; output->title = pointers[2];
    output->x = native.dwX; output->y = native.dwY;
    output->width = native.dwXSize; output->height = native.dwYSize;
    output->columns = native.dwXCountChars; output->rows = native.dwYCountChars;
    output->fill = native.dwFillAttribute; output->flags = native.dwFlags;
    output->show = native.wShowWindow; output->reserved_bytes = native.cbReserved2;
    output->reserved_data = pointers[3];
    if (native.dwFlags & STARTF_USESTDHANDLES) {
        output->input = handles[0]; output->output = handles[1]; output->error = handles[2];
    }
    return 0;
}

typedef struct {
    uint32_t debug;
    LONG lock, recursion;
    uint32_t owner, semaphore, spin;
} PeCritical32;
typedef struct {
    WORD type, backtrace;
    uint32_t section, next, previous, entries, contentions, flags;
    WORD backtrace_high, spare;
} PeCriticalDebug32;
_Static_assert(sizeof(PeCritical32) == 24 && offsetof(PeCritical32, spin) == 20, "PE32 critical section layout");
_Static_assert(sizeof(PeCriticalDebug32) == 32 && offsetof(PeCriticalDebug32, section) == 4, "PE32 critical debug layout");

static uint64_t pe_critical_initialize(wani_pe_context* context, uint64_t address,
    DWORD spin, DWORD flags, BOOL win32)
{
    NTSTATUS status = STATUS_SUCCESS;
    if (context->address_bits == sizeof(void*) * 8) {
        status = RtlInitializeCriticalSectionEx((void*)(uintptr_t)address, spin, flags);
    } else {
        flags &= RTL_CRITICAL_SECTION_ALL_FLAG_BITS;
        if ((flags & ~(RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO | RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO)) ||
            (flags & RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO && flags & RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            PeCritical32* section = (void*)(uintptr_t)address;
            *section = (PeCritical32){.debug = UINT32_MAX, .lock = -1,
                .spin = (spin & 0x00ffffff) | (flags & RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO)};
            if (flags & RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO) {
                wani_vm_range range = {0, sizeof(PeCriticalDebug32)};
                status = (NTSTATUS)wani_vm_allocate(&range, MEM_RESERVE | MEM_COMMIT | WANI_VM_ADDRESS32, PAGE_READWRITE);
                if (!status) {
                    section->debug = (uint32_t)range.address;
                    PeCriticalDebug32* debug = (void*)(uintptr_t)range.address;
                    *debug = (PeCriticalDebug32){.section = (uint32_t)address,
                        .next = (uint32_t)range.address + 8, .previous = (uint32_t)range.address + 8};
                }
            }
        }
    }
    if (!win32) return (uint32_t)status;
    if (status) SetLastError(RtlNtStatusToDosError(status));
    return !status;
}

static BOOL pe_critical_try32(PeCritical32* section)
{
    const DWORD self = GetCurrentThreadId();
    if (__atomic_load_n(&section->owner, __ATOMIC_RELAXED) != self) {
        LONG unlocked = -1;
        if (!__atomic_compare_exchange_n(&section->lock, &unlocked, 0, FALSE,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return FALSE;
        __atomic_store_n(&section->owner, self, __ATOMIC_RELAXED);
    }
    ++section->recursion;
    return TRUE;
}

enum PeCriticalOperation { PE_CRITICAL_TRY, PE_CRITICAL_ENTER, PE_CRITICAL_LEAVE, PE_CRITICAL_DELETE, PE_CRITICAL_SPIN };
static uint64_t pe_critical(wani_pe_context* context, uint64_t address, enum PeCriticalOperation operation, DWORD spin)
{
    if (context->address_bits == sizeof(void*) * 8) {
        RTL_CRITICAL_SECTION* section = (void*)(uintptr_t)address;
        switch (operation) {
        case PE_CRITICAL_TRY: return RtlTryEnterCriticalSection(section);
        case PE_CRITICAL_ENTER: return (uint32_t)RtlEnterCriticalSection(section);
        case PE_CRITICAL_LEAVE: return (uint32_t)RtlLeaveCriticalSection(section);
        case PE_CRITICAL_DELETE: return (uint32_t)RtlDeleteCriticalSection(section);
        case PE_CRITICAL_SPIN: return RtlSetCriticalSectionSpinCount(section, spin);
        }
    }
    PeCritical32* section = (void*)(uintptr_t)address;
    switch (operation) {
    case PE_CRITICAL_TRY: return pe_critical_try32(section);
    case PE_CRITICAL_ENTER:
        if (!pe_critical_try32(section)) {
            const LONG contended = 1;
            while (__atomic_exchange_n(&section->lock, contended, __ATOMIC_ACQUIRE) != -1)
                if (RtlWaitOnAddress(&section->lock, &contended, sizeof(contended), NULL)) __builtin_trap();
            __atomic_store_n(&section->owner, GetCurrentThreadId(), __ATOMIC_RELAXED);
            section->recursion = 1;
        }
        return STATUS_SUCCESS;
    case PE_CRITICAL_LEAVE:
        if (__atomic_load_n(&section->owner, __ATOMIC_RELAXED) != GetCurrentThreadId()) __builtin_trap();
        if (!--section->recursion) {
            __atomic_store_n(&section->owner, 0, __ATOMIC_RELAXED);
            if (__atomic_exchange_n(&section->lock, -1, __ATOMIC_RELEASE) == 1) RtlWakeAddressSingle(&section->lock);
        }
        return STATUS_SUCCESS;
    case PE_CRITICAL_DELETE:
        if (__atomic_load_n(&section->lock, __ATOMIC_RELAXED) != -1) __builtin_trap();
        if (section->debug && section->debug != UINT32_MAX) {
            wani_vm_range range = {section->debug, 0};
            if (wani_vm_free(&range, MEM_RELEASE)) __builtin_trap();
        }
        section->debug = 0;
        return STATUS_SUCCESS;
    case PE_CRITICAL_SPIN: {
        const DWORD previous = section->spin & 0x00ffffff;
        section->spin = (section->spin & RTL_CRITICAL_SECTION_ALL_FLAG_BITS) | (spin & 0x00ffffff);
        return previous;
    }
    }
    __builtin_trap();
}

static uint64_t pe_initialize_slist(wani_pe_context* context, uint64_t address)
{
    unsigned char* list = (void*)(uintptr_t)address;
    memset(list, 0, context->address_bits == 64 ? 16 : 8);
    if (context->address_bits == 64) {
        const uint64_t header_type = 1;
        memcpy(list + 8, &header_type, sizeof(header_type));
    }
    return 0;
}

uint32_t wani_crt_current_domain(void) { return active_crt_domain; }
uint32_t wani_crt_select_domain(uint32_t domain)
{
    if (domain >= WANI_CRT_DOMAIN_COUNT) __builtin_trap();
    const uint32_t previous = active_crt_domain;
    if (domain != WANI_CRT_SHARED) active_crt_domain = domain;
    return previous;
}
void* wani_crt_thread_data_get(void) { return crt_thread_data[active_crt_domain]; }
int wani_crt_thread_data_set(void* value)
{
    crt_thread_data[active_crt_domain] = value;
    return TRUE;
}

wani_pe_context* wani_pe_select_context(wani_pe_context* context)
{
    wani_pe_context* previous = active_pe_context;
    active_pe_context = context;
    return previous;
}

BOOL wani_crt_invalid_parameter(const WCHAR* expression, const WCHAR* function, const WCHAR* file,
    unsigned line, uintptr_t reserved)
{
    wani_pe_context* context = active_pe_context;
    if (!context || !context->invalid_parameter) return FALSE;
    const uint64_t arguments[] = {(uintptr_t)expression, (uintptr_t)function, (uintptr_t)file, line, reserved};
    if (!context->callback_status)
        context->callback_status = context->invalid_parameter(context->context, arguments);
    return TRUE;
}

BOOL wani_crt_math_error(struct _exception* error, int* handled)
{
    wani_pe_context* context = active_pe_context;
    if (!context || !context->math_error) return FALSE;
    *handled = 0;
    if (!context->callback_status)
        context->callback_status = context->math_error(context->context, error, handled);
    /* Preserve callback failures through the return to the guest executor. */
    if (context->callback_status) *handled = 1;
    return TRUE;
}

typedef struct PeControlHandler {
    uint64_t address;
    struct PeControlHandler* next;
} PeControlHandler;
static RTL_CRITICAL_SECTION pe_control_lock = {.LockCount = -1};
static wani_pe_control_executor control_executor;
static PeControlHandler* control_handlers;
static BOOL control_bridge_registered;
static LONG application_threads = 1;

uint32_t wani_pe_complete_thread(void)
{
    const LONG remaining = InterlockedDecrement(&application_threads);
    if (remaining < 0) __builtin_trap();
    return remaining;
}

typedef struct PeThreadStart {
    wani_pe_control_executor executor;
    uint64_t entry, argument;
} PeThreadStart;

static DWORD WINAPI pe_thread_start(void* context)
{
    const PeThreadStart start = *(PeThreadStart*)context;
    RtlFreeHeap(GetProcessHeap(), 0, context);
    return start.executor.worker(start.executor.context, start.entry, start.argument);
}

extern PTP_TIMER wani_create_timer(PTP_TIMER_CALLBACK, void*, uint64_t, const wani_pe_control_executor*);

static uint64_t pe_create_timer(wani_pe_context* context, const uint64_t* arguments)
{
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (arguments[2] || !executor.invoke || executor.address_bits != context->address_bits) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return 0;
    }
    return (uintptr_t)wani_create_timer(NULL, (void*)(uintptr_t)arguments[1], arguments[0], &executor);
}

static uint64_t pe_create_thread(wani_pe_context* context, const uint64_t* arguments)
{
    if (arguments[0]) { SetLastError(ERROR_NOT_SUPPORTED); return 0; }
    if (!arguments[2]) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (!executor.worker || executor.address_bits != context->address_bits) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return 0;
    }
    PeThreadStart* start = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*start));
    if (!start) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    *start = (PeThreadStart){executor, arguments[2], arguments[3]};
    InterlockedIncrement(&application_threads);
    HANDLE thread = CreateThread(NULL, (SIZE_T)arguments[1], pe_thread_start, start,
        (DWORD)arguments[4], (DWORD*)(uintptr_t)arguments[5]);
    if (!thread) {
        const DWORD error = GetLastError();
        wani_pe_complete_thread();
        RtlFreeHeap(GetProcessHeap(), 0, start);
        SetLastError(error);
        return 0;
    }
    return (uintptr_t)thread;
}

BOOL wani_pe_dispatch_signal(int number, BOOL* handled)
{
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (!executor.signal) return FALSE;
    void* thread = NULL;
    uint32_t status = executor.thread_enter(executor.context, &thread);
    uint32_t result = 0;
    if (!status) {
        status = executor.signal(thread, number, &result);
        executor.thread_leave(thread);
    }
    if (status) ExitProcess(status);
    *handled = !!result;
    return TRUE;
}

typedef struct PeHandle {
    uint64_t value;
    uint32_t index;
    struct PeHandle* next;
} PeHandle;
static RTL_CRITICAL_SECTION handle_lock = {.LockCount = -1};
static PeHandle* handle_buckets[256];
static PeHandle** handle_slots;
static uint32_t handle_count, handle_capacity;
/* Tokens stay below the native profile's reserved linear-memory range. */
#define PE_HANDLE_BASE UINT64_C(0x10000)
#define PE_HANDLE_LIMIT 0x03ffc000u

uint64_t wani_pe_decode_handle(uint32_t bits, uint64_t value)
{
    if (bits != 32) return value;
    value = (uint32_t)value;
    if (value >= UINT32_MAX - 5 || (value >= 0x80000000 && value <= 0x800000ff))
        return (uint64_t)(int64_t)(int32_t)value;
    RtlEnterCriticalSection(&handle_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &handle_lock;
    if (value >= PE_HANDLE_BASE && !(value & 3)) {
        const uint64_t index = (value - PE_HANDLE_BASE) / 4;
        if (index < handle_count) return handle_slots[index]->value;
    }
    return value;
}

uint32_t wani_pe_encode_handle(uint32_t bits, uint64_t value, uint64_t* result)
{
    *result = value;
    if (bits != 32 || !value) return 0;
    const uint32_t low = (uint32_t)value;
    if ((low >= 0x80000000 && low <= 0x800000ff &&
        (value == low || value == (uint64_t)(int64_t)(int32_t)low)) ||
        value >= UINT64_MAX - 5 || (sizeof(uintptr_t) == 4 && value >= UINT32_MAX - 5 && value <= UINT32_MAX)) {
        *result = (uint32_t)value;
        return 0;
    }
    const unsigned bucket = (unsigned)((value >> 4) ^ (value >> 32)) % ARRAYSIZE(handle_buckets);
    RtlEnterCriticalSection(&handle_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &handle_lock;
    for (PeHandle* item = handle_buckets[bucket]; item; item = item->next) {
        if (item->value == value) { *result = PE_HANDLE_BASE + (uint64_t)item->index * 4; return 0; }
    }
    if (handle_count == PE_HANDLE_LIMIT) return 3;
    if (handle_count == handle_capacity) {
        const uint32_t capacity = handle_capacity ? handle_capacity * 2 : 64;
        PeHandle** slots = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)capacity * sizeof(*slots));
        if (!slots) return 8;
        if (handle_count) memcpy(slots, handle_slots, (SIZE_T)handle_count * sizeof(*slots));
        RtlFreeHeap(GetProcessHeap(), 0, handle_slots);
        handle_slots = slots;
        handle_capacity = capacity;
    }
    PeHandle* item = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*item));
    if (!item) return 8;
    *item = (PeHandle){value, handle_count, handle_buckets[bucket]};
    handle_slots[handle_count++] = item;
    handle_buckets[bucket] = item;
    *result = PE_HANDLE_BASE + (uint64_t)item->index * 4;
    return 0;
}

void wani_pe_shutdown_controls(void)
{
    wani_console_shutdown();
    RtlEnterCriticalSection(&pe_control_lock);
    while (control_handlers) {
        PeControlHandler* handler = control_handlers;
        control_handlers = handler->next;
        RtlFreeHeap(GetProcessHeap(), 0, handler);
    }
    control_executor = (wani_pe_control_executor){0};
    RtlLeaveCriticalSection(&pe_control_lock);
}

uint32_t wani_pe_register_control_executor(const wani_pe_control_executor* executor)
{
    if (!executor || (executor->address_bits != 32 && executor->address_bits != 64) ||
        !executor->thread_enter || !executor->invoke || !executor->thread_leave) return ERROR_INVALID_PARAMETER;
    RtlEnterCriticalSection(&pe_control_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &pe_control_lock;
    if (control_executor.invoke) return ERROR_ALREADY_INITIALIZED;
    application_threads = 1;
    control_executor = *executor;
    return ERROR_SUCCESS;
}

static BOOL WINAPI pe_control_dispatch(DWORD event)
{
    RtlEnterCriticalSection(&pe_control_lock);
    SIZE_T count = 0;
    for (PeControlHandler* h = control_handlers; h; h = h->next) ++count;
    uint64_t* addresses = count ? RtlAllocateHeap(GetProcessHeap(), 0, count * sizeof(uint64_t)) : NULL;
    if (count && !addresses) { RtlLeaveCriticalSection(&pe_control_lock); ExitProcess(ERROR_NOT_ENOUGH_MEMORY); }
    SIZE_T i = 0;
    for (PeControlHandler* h = control_handlers; h; h = h->next) addresses[i++] = h->address;
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (!count) return FALSE;
    void* thread_context = NULL;
    uint32_t status = executor.thread_enter(executor.context, &thread_context);
    BOOL handled = FALSE;
    if (!status) {
        const uint64_t arguments[] = {event};
        const uint8_t widths[] = {4};
        for (i = 0; i < count && !handled; ++i) {
            uint64_t result = 0;
            status = executor.invoke(thread_context, addresses[i], arguments, widths, 1, &result);
            if (status) break;
            handled = (DWORD)result != 0;
        }
        executor.thread_leave(thread_context);
    }
    RtlFreeHeap(GetProcessHeap(), 0, addresses);
    if (status) ExitProcess(status);
    return handled;
}

static uint64_t pe_control(wani_pe_context* context, const uint64_t* args)
{
    if (!args[0]) return SetConsoleCtrlHandler(NULL, (BOOL)args[1]);
    RtlEnterCriticalSection(&pe_control_lock);
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = &pe_control_lock;
    if (!control_executor.invoke || control_executor.address_bits != context->address_bits) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (!control_bridge_registered) {
        if (!SetConsoleCtrlHandler(pe_control_dispatch, TRUE)) return FALSE;
        control_bridge_registered = TRUE;
    }
    if (args[1]) {
        PeControlHandler* h = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*h));
        if (!h) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        *h = (PeControlHandler){args[0], control_handlers};
        control_handlers = h;
        return TRUE;
    }
    PeControlHandler** link = &control_handlers;
    while (*link && (*link)->address != args[0]) link = &(*link)->next;
    if (!*link) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    PeControlHandler* h = *link;
    *link = h->next;
    RtlFreeHeap(GetProcessHeap(), 0, h);
    return TRUE;
}

static HANDLE pe_handle(const wani_pe_context* context, uint64_t value)
{
    return (HANDLE)(uintptr_t)wani_pe_decode_handle(context->address_bits, value);
}

extern void* wani_pe_pool(unsigned, HANDLE, uint64_t, void*, const wani_pe_control_executor*);

static uint64_t pe_pool(wani_pe_context* c, const uint64_t* a, unsigned argc)
{
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    const BOOL io = argc == 6;
    if (a[io + 2] || !executor.invoke || executor.address_bits != c->address_bits ||
        (io && c->address_bits != sizeof(void*) * 8)) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return 0;
    }
    return (uintptr_t)wani_pe_pool(argc, io ? pe_handle(c, a[0]) : NULL, a[io],
        (void*)(uintptr_t)a[io + 1], &executor);
}

static uint64_t pe_open_osfhandle(const wani_pe_context* context, const uint64_t* arguments)
{
    return (uint32_t)_open_osfhandle((intptr_t)pe_handle(context, arguments[0]), (int)arguments[1]);
}

/* Dispatch through the waiting thread's current machine. Never keep the
 * issuing import's stack context across a pending request. */
void wani_call_pe_apc(uint64_t address, const uint64_t* args, unsigned count, BOOL io)
{
    wani_pe_context* c = active_pe_context;
    if (!c || !c->callback || c->callback_status) return;
    const uint8_t width = c->address_bits / 8;
    const uint8_t widths[] = {io ? 4 : width, io ? 4 : width, width};
    uint64_t result;
    c->callback_status = c->callback(c->context, address, args, widths, count, &result);
}

static void WINAPI pe_io_apc(void* fn, IO_STATUS_BLOCK* io, ULONG reserved)
{
    (void)reserved;
    const uint64_t args[] = {RtlNtStatusToDosError(io->Status), io->Information, (uintptr_t)io};
    wani_call_pe_apc((uintptr_t)fn, args, 3, TRUE);
}

static uint64_t pe_transfer_ex(wani_pe_context* c, const uint64_t* a, BOOL writing)
{
    if (!a[3] || !a[4]) return set_ntstatus(STATUS_INVALID_PARAMETER);
    if (!c->callback || c->address_bits != sizeof(void*) * 8) return set_ntstatus(STATUS_NOT_SUPPORTED);
    OVERLAPPED* op = (void*)(uintptr_t)a[3];
    LARGE_INTEGER at = {.QuadPart = ((uint64_t)op->OffsetHigh << 32) | op->Offset};
    IO_STATUS_BLOCK* io = (IO_STATUS_BLOCK*)op;
    HANDLE handle = pe_handle(c, a[0]);
    void* data = (void*)(uintptr_t)a[1];
    void* fn = (void*)(uintptr_t)a[4];
    NTSTATUS status = writing ? NtWriteFile(handle, NULL, pe_io_apc, fn, io, data, a[2], &at, NULL) :
        NtReadFile(handle, NULL, pe_io_apc, fn, io, data, a[2], &at, NULL);
    return status == STATUS_PENDING || set_ntstatus(status);
}

static uint64_t pe_nt_transfer(wani_pe_context* c, const uint64_t* a, BOOL writing)
{
    if (a[2] || c->address_bits != sizeof(void*) * 8) return (uint32_t)STATUS_NOT_SUPPORTED;
    HANDLE file = pe_handle(c, a[0]), event = (HANDLE)(uintptr_t)a[1];
    void* context = (void*)(uintptr_t)a[3];
    IO_STATUS_BLOCK* io = (void*)(uintptr_t)a[4];
    void* data = (void*)(uintptr_t)a[5];
    LARGE_INTEGER* offset = (void*)(uintptr_t)a[7];
    ULONG* key = (void*)(uintptr_t)a[8];
    return (uint32_t)(writing ? NtWriteFile(file, event, NULL, context, io, data, a[6], offset, key) :
        NtReadFile(file, event, NULL, context, io, data, a[6], offset, key));
}

static uint64_t pe_transfer(wani_pe_context* context, const uint64_t* a, BOOL write)
{
    OVERLAPPED temporary, *overlapped = (void*)(uintptr_t)a[4];
    uint32_t* source = (void*)(uintptr_t)a[4];
    if (overlapped && sizeof(void*) == 8 && context->address_bits == 32) {
        temporary.Internal = source[0];
        temporary.InternalHigh = source[1];
        temporary.Offset = source[2];
        temporary.OffsetHigh = source[3];
        temporary.hEvent = pe_handle(context, source[4]);
        overlapped = &temporary;
    }
    const BOOL result = write
        ? WriteFile(pe_handle(context, a[0]), (const void*)(uintptr_t)a[1], (DWORD)a[2], (DWORD*)(uintptr_t)a[3], overlapped)
        : ReadFile(pe_handle(context, a[0]), (void*)(uintptr_t)a[1], (DWORD)a[2], (DWORD*)(uintptr_t)a[3], overlapped);
    if (overlapped && sizeof(void*) == 8 && context->address_bits == 32) {
        source[0] = (uint32_t)temporary.Internal;
        source[1] = (uint32_t)temporary.InternalHigh;
    }
    return result;
}

static uint64_t pe_overlapped_result(wani_pe_context* context, const uint64_t* args, BOOL extended)
{
    HANDLE file = pe_handle(context, args[0]);
    OVERLAPPED* op = (void*)(uintptr_t)args[1];
    DWORD* bytes = (void*)(uintptr_t)args[2];
    if (context->address_bits == 64)
        return extended ? GetOverlappedResultEx(file, op, bytes, args[3], args[4]) :
            GetOverlappedResult(file, op, bytes, args[3]);

    uint32_t* words = (void*)op;
    DWORD timeout = extended ? args[3] : args[3] ? INFINITE : 0;
    if (__atomic_load_n(words, __ATOMIC_ACQUIRE) == STATUS_PENDING && timeout) {
        HANDLE event = words[4] ? pe_handle(context, words[4] & ~1u) : file;
        DWORD wait = WaitForSingleObjectEx(event, timeout, extended && args[4]);
        if (wait) {
            if (wait != WAIT_FAILED) SetLastError(wait);
            return FALSE;
        }
    }
    NTSTATUS status = __atomic_load_n(words, __ATOMIC_ACQUIRE);
    if (status == STATUS_PENDING) { SetLastError(ERROR_IO_INCOMPLETE); return FALSE; }
    *bytes = words[1];
    return set_ntstatus(status);
}

static uint64_t pe_create_file(wani_pe_context* context, const uint64_t* a, BOOL wide)
{
    SECURITY_ATTRIBUTES temporary, *attributes = (void*)(uintptr_t)a[3];
    if (attributes && context->address_bits == 32) {
        const uint32_t* source = (const void*)(uintptr_t)a[3];
        if (source[0] != 12) { SetLastError(ERROR_INVALID_PARAMETER); return UINT64_MAX; }
        temporary.nLength = sizeof(temporary);
        temporary.lpSecurityDescriptor = (void*)(uintptr_t)source[1];
        temporary.bInheritHandle = source[2];
        attributes = &temporary;
    }
    const HANDLE result = wide
        ? CreateFileW((const WCHAR*)(uintptr_t)a[0], (DWORD)a[1], (DWORD)a[2], attributes, (DWORD)a[4], (DWORD)a[5], pe_handle(context, a[6]))
        : CreateFileA((const char*)(uintptr_t)a[0], (DWORD)a[1], (DWORD)a[2], attributes, (DWORD)a[4], (DWORD)a[5], pe_handle(context, a[6]));
    return (uintptr_t)result;
}

static uint64_t pe_allocate(wani_pe_context* context, const uint64_t* a)
{
    if (context->address_bits == 64 || a[0] || !(a[2] & (MEM_RESERVE | MEM_COMMIT)))
        return (uintptr_t)VirtualAlloc((void*)(uintptr_t)a[0], (SIZE_T)a[1], (DWORD)a[2], (DWORD)a[3]);
    /* Allocation placement is owned by the WANI VM, including the PE32 limit. */
    wani_vm_range range = {0, a[1]};
    const NTSTATUS status = (NTSTATUS)wani_vm_allocate(&range, (DWORD)a[2] | WANI_VM_ADDRESS32, (DWORD)a[3]);
    if (status) { SetLastError(RtlNtStatusToDosError(status)); return 0; }
    return range.address;
}

static uint64_t pe_allocate_ex(wani_pe_context* context, const uint64_t* a)
{
    const NTSTATUS status = wani_check_process_access(pe_handle(context, a[0]), PROCESS_VM_OPERATION);
    if (status) { SetLastError(RtlNtStatusToDosError(status)); return 0; }
    return pe_allocate(context, a + 1);
}

static uint64_t pe_query(wani_pe_context* context, const uint64_t* a, BOOL extended)
{
    const unsigned first = extended ? 1 : 0;
    const HANDLE process = extended ? pe_handle(context, a[0]) : GetCurrentProcess();
    const void* address = (void*)(uintptr_t)a[first];
    void* output = (void*)(uintptr_t)a[first + 1];
    if (context->address_bits != 32) return VirtualQueryEx(process, address, output, (SIZE_T)a[first + 2]);
    if (a[first + 2] < 28) { SetLastError(ERROR_BAD_LENGTH); return 0; }
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQueryEx(process, address, &info, sizeof(info))) return 0;
    if ((uintptr_t)info.BaseAddress > UINT32_MAX || (uintptr_t)info.AllocationBase > UINT32_MAX || info.RegionSize > UINT32_MAX) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return 0;
    }
    const uint32_t words[] = {(uint32_t)(uintptr_t)info.BaseAddress, (uint32_t)(uintptr_t)info.AllocationBase,
        info.AllocationProtect, (uint32_t)info.RegionSize, info.State, info.Protect, info.Type};
    memcpy(output, words, sizeof(words));
    return sizeof(words);
}

typedef struct { wani_pe_context* context; uint64_t address, argument; } Progress;
static DWORD CALLBACK pe_progress(LARGE_INTEGER total, LARGE_INTEGER transferred,
    LARGE_INTEGER stream_size, LARGE_INTEGER stream_transferred, DWORD stream,
    DWORD reason, HANDLE source, HANDLE target, void* opaque)
{
    Progress* progress = opaque;
    uint64_t source_handle, target_handle;
    uint32_t status = wani_pe_encode_handle(progress->context->address_bits, (uintptr_t)source, &source_handle);
    if (!status) status = wani_pe_encode_handle(progress->context->address_bits, (uintptr_t)target, &target_handle);
    if (status) { progress->context->callback_status = status; return PROGRESS_CANCEL; }
    const uint64_t args[] = {(uint64_t)total.QuadPart, (uint64_t)transferred.QuadPart,
        (uint64_t)stream_size.QuadPart, (uint64_t)stream_transferred.QuadPart,
        stream, reason, source_handle, target_handle, progress->argument};
    const uint8_t widths[] = {8, 8, 8, 8, 4, 4, 0, 0, 0};
    uint64_t result = PROGRESS_CANCEL;
    wani_pe_context* context = progress->context;
    context->callback_status = context->callback(context->context, progress->address, args, widths, 9, &result);
    return context->callback_status ? PROGRESS_CANCEL : (DWORD)result;
}

extern NTSTATUS wani_create_factory(HANDLE*, ACCESS_MASK, OBJECT_ATTRIBUTES*, HANDLE, HANDLE,
    PRTL_THREAD_START_ROUTINE, void*, ULONG, SIZE_T, SIZE_T, uint64_t, const wani_pe_control_executor*);

static uint64_t pe_create_factory(wani_pe_context* c, const uint64_t* a)
{
    if (!a[0]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    if (a[2]) return (uint32_t)STATUS_NOT_SUPPORTED;
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (!executor.worker || executor.address_bits != c->address_bits) return (uint32_t)STATUS_NOT_SUPPORTED;
    HANDLE result;
    NTSTATUS status = wani_create_factory(&result, a[1], NULL, pe_handle(c, a[3]), pe_handle(c, a[4]),
        NULL, (void*)(uintptr_t)a[6], a[7], a[8], a[9], a[5], &executor);
    if (!status) {
        uint64_t encoded;
        if (wani_pe_encode_handle(c->address_bits, (uintptr_t)result, &encoded)) {
            NtClose(result);
            return (uint32_t)STATUS_NO_MEMORY;
        }
        memcpy((void*)(uintptr_t)a[0], &encoded, c->address_bits / 8);
    }
    return (uint32_t)status;
}

static uint64_t pe_notify_key(wani_pe_context* c, const uint64_t* a)
{
    if (!a[1] || a[2] || a[3] || a[7] || a[8] || !a[9]) return (uint32_t)STATUS_NOT_SUPPORTED;
    return (uint32_t)wani_watch_key(pe_handle(c, a[0]), pe_handle(c, a[1]), (void*)(uintptr_t)a[4],
        a[5], a[6], c->address_bits / 8);
}

static void pe_io_status(wani_pe_context* c, uint64_t address, const IO_STATUS_BLOCK* io)
{
    if (c->address_bits == 32) {
        const uint32_t words[] = {(uint32_t)io->Status, (uint32_t)io->Information};
        memcpy((void*)(uintptr_t)address, words, sizeof(words));
    } else {
        const uint64_t words[] = {(uint32_t)io->Status, io->Information};
        memcpy((void*)(uintptr_t)address, words, sizeof(words));
    }
}

static UNICODE_STRING* pe_string(wani_pe_context* c, uint64_t address, UNICODE_STRING* copy)
{
    if (!address || c->address_bits == 64) return (void*)(uintptr_t)address;
    struct { USHORT length, capacity; uint32_t data; } narrow;
    memcpy(&narrow, (void*)(uintptr_t)address, sizeof(narrow));
    *copy = (UNICODE_STRING){narrow.length, narrow.capacity, (WCHAR*)(uintptr_t)narrow.data};
    return copy;
}

static uint64_t pe_directory(wani_pe_context* c, const uint64_t* a, BOOL extended)
{
    if (a[1] || a[2] || a[3]) return (uint32_t)STATUS_NOT_SUPPORTED;
    if (!a[4]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    IO_STATUS_BLOCK io = {0};
    UNICODE_STRING copy;
    UNICODE_STRING* mask = pe_string(c, a[9], &copy);
    HANDLE handle = pe_handle(c, a[0]);
    void* data = (void*)(uintptr_t)a[5];
    NTSTATUS status = extended ?
        NtQueryDirectoryFileEx(handle, NULL, NULL, NULL, &io, data, a[6], a[7], a[8], mask) :
        NtQueryDirectoryFile(handle, NULL, NULL, NULL, &io, data, a[6], a[7], a[8], mask, a[10]);
    pe_io_status(c, a[4], &io);
    return (uint32_t)status;
}

static uint64_t pe_by_name(wani_pe_context* c, const uint64_t* a)
{
    if (!a[0] || !a[1]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    if (c->address_bits == 32) {
        uint32_t fields[6];
        memcpy(fields, (void*)(uintptr_t)a[0], sizeof(fields));
        if (fields[0] != sizeof(fields)) return (uint32_t)STATUS_INVALID_PARAMETER;
        InitializeObjectAttributes(&attributes, pe_string(c, fields[2], &name), fields[3],
            pe_handle(c, fields[1]), (void*)(uintptr_t)fields[4]);
        attributes.SecurityQualityOfService = (void*)(uintptr_t)fields[5];
    } else memcpy(&attributes, (void*)(uintptr_t)a[0], sizeof(attributes));
    IO_STATUS_BLOCK io = {0};
    NTSTATUS status = NtQueryInformationByName(&attributes, &io, (void*)(uintptr_t)a[2], a[3], a[4]);
    pe_io_status(c, a[1], &io);
    return (uint32_t)status;
}

static uint64_t pe_device_control(wani_pe_context* c, const uint64_t* a)
{
    if (!a[4]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    if (a[2]) return (uint32_t)STATUS_NOT_SUPPORTED;
    if (c->address_bits == sizeof(void*) * 8)
        return (uint32_t)NtDeviceIoControlFile(pe_handle(c, a[0]), (HANDLE)(uintptr_t)a[1], NULL,
            (void*)(uintptr_t)a[3], (void*)(uintptr_t)a[4], a[5], (void*)(uintptr_t)a[6], a[7],
            (void*)(uintptr_t)a[8], a[9]);
    if (a[1] || a[3] || a[5] == 0x500016 || a[5] == 0x500023) return (uint32_t)STATUS_NOT_SUPPORTED;
    IO_STATUS_BLOCK io = {0};
    NTSTATUS status = NtDeviceIoControlFile(pe_handle(c, a[0]), NULL, NULL, NULL, &io,
        a[5], (void*)(uintptr_t)a[6], a[7], (void*)(uintptr_t)a[8], a[9]);
    pe_io_status(c, a[4], &io);
    return (uint32_t)status;
}

static uint64_t pe_nt_thread(wani_pe_context* c, const uint64_t* a)
{
    if (!a[0]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    if (!a[4]) return (uint32_t)STATUS_INVALID_PARAMETER;
    if (c->address_bits != 8 * sizeof(void*) && (a[2] || a[10])) return (uint32_t)STATUS_NOT_SUPPORTED;
    RtlEnterCriticalSection(&pe_control_lock);
    const wani_pe_control_executor executor = control_executor;
    RtlLeaveCriticalSection(&pe_control_lock);
    if (!executor.worker || executor.address_bits != c->address_bits) return (uint32_t)STATUS_NOT_SUPPORTED;
    PeThreadStart* start = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*start));
    if (!start) return (uint32_t)STATUS_NO_MEMORY;
    *start = (PeThreadStart){executor, a[4], a[5]};
    InterlockedIncrement(&application_threads);
    HANDLE thread;
    NTSTATUS status = NtCreateThreadEx(&thread, a[1], (void*)(uintptr_t)a[2], pe_handle(c, a[3]),
        (PRTL_THREAD_START_ROUTINE)pe_thread_start, start, a[6], a[7], a[8], a[9], (void*)(uintptr_t)a[10]);
    if (status) {
        wani_pe_complete_thread();
        RtlFreeHeap(GetProcessHeap(), 0, start);
        return (uint32_t)status;
    }
    uint64_t encoded;
    if (wani_pe_encode_handle(c->address_bits, (uintptr_t)thread, &encoded)) {
        NtClose(thread);
        return (uint32_t)STATUS_NO_MEMORY;
    }
    memcpy((void*)(uintptr_t)a[0], &encoded, c->address_bits / 8);
    return 0;
}

static uint64_t pe_cancel_sync(wani_pe_context* c, const uint64_t* a)
{
    if (!a[2]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    IO_STATUS_BLOCK io = {0};
    NTSTATUS status = NtCancelSynchronousIoFile(pe_handle(c, a[0]), (void*)(uintptr_t)a[1], &io);
    if (!status || status == STATUS_NOT_FOUND) pe_io_status(c, a[2], &io);
    return (uint32_t)status;
}

static uint64_t pe_remove_completion(wani_pe_context* c, const uint64_t* a)
{
    if (!a[3]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    IO_STATUS_BLOCK io;
    ULONG_PTR key, context;
    NTSTATUS status = NtRemoveIoCompletion(pe_handle(c, a[0]), &key, &context, &io, (void*)(uintptr_t)a[4]);
    if (!status) {
        if (a[1]) memcpy((void*)(uintptr_t)a[1], &key, c->address_bits / 8);
        if (a[2]) memcpy((void*)(uintptr_t)a[2], &context, c->address_bits / 8);
        pe_io_status(c, a[3], &io);
    }
    return (uint32_t)status;
}

static uint64_t pe_wait_completion(wani_pe_context* c, const uint64_t* a, BOOL factory)
{
    if (!a[1] || !a[3]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    if (!a[2]) return (uint32_t)STATUS_INVALID_PARAMETER;
    FILE_IO_COMPLETION_INFORMATION batch[16];
    const BOOL narrow = c->address_bits == 32 && sizeof(void*) == 8;
    FILE_IO_COMPLETION_INFORMATION* entries = narrow ? batch : (void*)(uintptr_t)a[1];
    ULONG count = UINT32_MAX, capacity = narrow ? min(a[2], ARRAYSIZE(batch)) : a[2];
    HANDLE handle = pe_handle(c, a[0]);
    void* deferred = (void*)(uintptr_t)a[4];
    WANI_WORKER_FACTORY_DEFERRED_WORK work;
    if (factory && c->address_bits == 32 && deferred) {
        uint32_t fields[4];
        memcpy(fields, deferred, sizeof(fields));
        if (narrow && fields[0]) return (uint32_t)STATUS_NOT_SUPPORTED;
        work = (WANI_WORKER_FACTORY_DEFERRED_WORK){(void*)(uintptr_t)fields[0],
            pe_handle(c, fields[1]), fields[2], fields[3]};
        deferred = &work;
    }
    NTSTATUS status = factory ?
        NtWaitForWorkViaWorkerFactory(handle, entries, capacity, &count, deferred) :
        NtRemoveIoCompletionEx(handle, entries, capacity, &count, (void*)(uintptr_t)a[4], a[5]);
    if (count != UINT32_MAX) {
        if (narrow) for (ULONG i = 0; i < count; ++i) {
            const uint32_t item[] = {(uint32_t)batch[i].CompletionKey, (uint32_t)batch[i].CompletionValue,
                (uint32_t)batch[i].IoStatusBlock.Status, (uint32_t)batch[i].IoStatusBlock.Information};
            memcpy((BYTE*)(uintptr_t)a[1] + i * sizeof(item), item, sizeof(item));
        }
        memcpy((void*)(uintptr_t)a[3], &count, sizeof(count));
    }
    return (uint32_t)status;
}

static uint64_t pe_fs_control(wani_pe_context* c, const uint64_t* a)
{
    if (a[2]) return (uint32_t)STATUS_NOT_SUPPORTED;
    if (!a[4]) return (uint32_t)STATUS_ACCESS_VIOLATION;
    if (c->address_bits == sizeof(void*) * 8)
        return (uint32_t)NtFsControlFile(pe_handle(c, a[0]), (HANDLE)(uintptr_t)a[1], NULL, (void*)(uintptr_t)a[3],
            (void*)(uintptr_t)a[4], a[5], (void*)(uintptr_t)a[6], a[7], (void*)(uintptr_t)a[8], a[9]);
    if (a[1]) return (uint32_t)STATUS_NOT_SUPPORTED;
    IO_STATUS_BLOCK io = {0};
    NTSTATUS status = NtFsControlFile(pe_handle(c, a[0]), NULL, NULL, NULL, &io, a[5],
        (void*)(uintptr_t)a[6], a[7], (void*)(uintptr_t)a[8], a[9]);
    pe_io_status(c, a[4], &io);
    return (uint32_t)status;
}

static uint64_t pe_copy(wani_pe_context* context, const uint64_t* a)
{
    if (a[2] && !context->callback) { context->callback_status = 1; return FALSE; }
    Progress progress = {context, a[2], a[3]};
    return CopyFileExW((const WCHAR*)(uintptr_t)a[0], (const WCHAR*)(uintptr_t)a[1],
        a[2] ? pe_progress : NULL, &progress, (BOOL*)(uintptr_t)a[4], (DWORD)a[5]);
}

static uint64_t pe_format(wani_pe_context* context, const uint64_t* a, BOOL wide)
{
    const DWORD flags = (DWORD)a[0];
    if ((flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) && !a[4]) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    void* allocated = NULL;
    void* output = flags & FORMAT_MESSAGE_ALLOCATE_BUFFER ? &allocated : (void*)(uintptr_t)a[4];
    const DWORD result = wani_format_message_pe(flags, (void*)(uintptr_t)a[1],
        (DWORD)a[2], (DWORD)a[3], output, (DWORD)a[5], (uintptr_t)a[6], context->address_bits, wide);
    if (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
        if (context->address_bits == 32) {
            if ((uintptr_t)allocated > UINT32_MAX) { LocalFree(allocated); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            const uint32_t pointer = (uint32_t)(uintptr_t)allocated;
            memcpy((void*)(uintptr_t)a[4], &pointer, sizeof(pointer));
        } else memcpy((void*)(uintptr_t)a[4], &allocated, sizeof(allocated));
    }
    return result;
}

_Static_assert(sizeof(INPUT_RECORD) == 20 && offsetof(INPUT_RECORD, Event) == 4, "PE console record layout");
_Static_assert(sizeof(KEY_EVENT_RECORD) == 16 && offsetof(KEY_EVENT_RECORD, uChar) == 10 &&
    offsetof(KEY_EVENT_RECORD, dwControlKeyState) == 12, "PE keyboard record layout");

#define WANI_PE_LOCAL(name, result, parameters, operation) WANI_PE_EXPORT(name, result, local, parameters, 0)
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) \
    static uint64_t pe_call_##name(wani_pe_context* c, const uint64_t* a) \
    { (void)c; (void)a; return (uint64_t)(expression); }
#include "../sdk/pe/exports.inc"
#undef WANI_PE_EXPORT

typedef struct {
    const char* name;
    const char* result;
    const char* behavior;
    const char* parameters;
    uint64_t (*invoke)(wani_pe_context*, const uint64_t*);
} Export;
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) \
    {#name, #result, #behavior, #parameters, pe_call_##name},
static const Export exports[] = {
#include "../sdk/pe/exports.inc"
};
#undef WANI_PE_EXPORT

#undef WANI_PE_LOCAL

extern uint64_t wani_pe_auto_abi(void);
extern uint32_t wani_pe_auto_invoke(uint32_t bits, uint32_t id, const uint64_t* arguments,
    uint32_t count, uint64_t* result);
extern uint32_t wani_pe_export_domain(uint32_t id);
extern uint32_t wani_pe_export_target(uint32_t id);
static void wani_pe_restore_domain(uint32_t* previous)
{
    active_crt_domain = *previous;
}

static void pe_restore_heap_width(BOOL* previous)
{
    wani_heap_address32(*previous);
}

static void restore_pe_width(unsigned* previous)
{
    wani_pe_address_bits = *previous;
}

uint64_t wani_pe_abi(void)
{
    return wani_pe_auto_abi();
}

uint32_t wani_pe_invoke(wani_pe_context* context, uint32_t id, const uint64_t* arguments, uint32_t count, uint64_t* result)
{
    if (context->address_bits != 32 && context->address_bits != 64) return 1;
    __attribute__((cleanup(pe_restore_heap_width))) BOOL previous_heap_width = wani_heap_address32(context->address_bits == 32);
    /* Nested SDK calls must use the active PE width for I/O and section views. */
    __attribute__((cleanup(restore_pe_width))) unsigned previous_width = wani_pe_address_bits;
    wani_pe_address_bits = context->address_bits;
    const uint32_t domain = wani_pe_export_domain(id);
    if (domain >= WANI_CRT_DOMAIN_COUNT) return 1;
    const uint32_t previous = active_crt_domain;
    if (domain != WANI_CRT_SHARED && !(domain == WANI_CRT_APPLICATION && previous == WANI_CRT_SYSTEM))
        active_crt_domain = domain;
    __attribute__((cleanup(wani_pe_restore_domain))) uint32_t restore_domain = previous;
    context->callback_status = 0;
    const uint32_t target = wani_pe_export_target(id);
    if (target >= sizeof(exports) / sizeof(exports[0]))
        return wani_pe_auto_invoke(context->address_bits, id, arguments, count, result);
    const Export* item = &exports[target];
    unsigned expected = 0;
    for (const char* p = item->parameters; *p; ++p) if (*p == ',' || (*p == '(' && p[1] != ')')) ++expected;
    if (count != expected || item->behavior[0] != 's') return 1;
    *result = item->invoke(context, arguments);
    if (item->result[0] == 'h') return wani_pe_encode_handle(context->address_bits, *result, result);
    if (context->address_bits == 32 && item->result[0] == 'p' && *result > UINT32_MAX) return 1;
    return context->callback_status;
}

uint64_t wani_pe_open_file(const uint16_t* path)
{
    return (uintptr_t)CreateFileW((const WCHAR*)path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}
uint32_t wani_pe_file_size(uint64_t handle, uint64_t* size)
{
    LARGE_INTEGER value;
    if (!GetFileSizeEx((HANDLE)(uintptr_t)handle, &value)) return GetLastError();
    *size = (uint64_t)value.QuadPart;
    return 0;
}
uint32_t wani_pe_read_file(uint64_t handle, void* bytes, uint32_t capacity, uint32_t* actual)
{
    return ReadFile((HANDLE)(uintptr_t)handle, bytes, capacity, (DWORD*)actual, NULL) ? 0 : GetLastError();
}
uint32_t wani_pe_close_file(uint64_t handle)
{
    return CloseHandle((HANDLE)(uintptr_t)handle) ? 0 : GetLastError();
}
