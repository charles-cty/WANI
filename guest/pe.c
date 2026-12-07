/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "pe.h"

static HANDLE pe_handle(const wani_pe_context* context, uint64_t value)
{
    if (context->address_bits == 32 && value >= UINT32_MAX - 5 && value <= UINT32_MAX)
        value = (uint64_t)(int64_t)(int32_t)value;
    return (HANDLE)(uintptr_t)value;
}

static uint64_t pe_set_error(const uint64_t* arguments)
{
    SetLastError((DWORD)arguments[0]);
    return 0;
}

static uint64_t pe_sleep(const uint64_t* arguments)
{
    Sleep((DWORD)arguments[0]);
    return 0;
}

static uint64_t pe_transfer(wani_pe_context* context, const uint64_t* a, BOOL write)
{
    OVERLAPPED temporary, *overlapped = (void*)(uintptr_t)a[4];
    uint32_t* source = (void*)(uintptr_t)a[4];
    if (overlapped && context->address_bits == 32) {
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
    if (overlapped && context->address_bits == 32) {
        source[0] = (uint32_t)temporary.Internal;
        source[1] = (uint32_t)temporary.InternalHigh;
    }
    return result;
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

static uint64_t pe_file_position(wani_pe_context* context, const uint64_t* a)
{
    LARGE_INTEGER distance, position;
    distance.QuadPart = (LONGLONG)a[1];
    const BOOL result = SetFilePointerEx(pe_handle(context, a[0]), distance, a[2] ? &position : NULL, (DWORD)a[3]);
    if (result && a[2]) memcpy((void*)(uintptr_t)a[2], &position, sizeof(position));
    return result;
}

static uint64_t pe_file_size(wani_pe_context* context, const uint64_t* a)
{
    LARGE_INTEGER value;
    const BOOL result = GetFileSizeEx(pe_handle(context, a[0]), &value);
    if (result) memcpy((void*)(uintptr_t)a[1], &value, sizeof(value));
    return result;
}

static uint64_t pe_counter(wani_pe_context* context, const uint64_t* a, BOOL frequency)
{
    (void)context;
    LARGE_INTEGER value;
    const BOOL result = frequency ? QueryPerformanceFrequency(&value) : QueryPerformanceCounter(&value);
    if (result) memcpy((void*)(uintptr_t)a[0], &value, sizeof(value));
    return result;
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

static uint64_t pe_protect(wani_pe_context* context, const uint64_t* a)
{
    (void)context;
    DWORD previous;
    const BOOL result = VirtualProtect((void*)(uintptr_t)a[0], (SIZE_T)a[1], (DWORD)a[2], &previous);
    if (result) memcpy((void*)(uintptr_t)a[3], &previous, sizeof(previous));
    return result;
}

typedef struct { wani_pe_context* context; uint64_t address, argument; } Progress;
static DWORD CALLBACK pe_progress(LARGE_INTEGER total, LARGE_INTEGER transferred,
    LARGE_INTEGER stream_size, LARGE_INTEGER stream_transferred, DWORD stream,
    DWORD reason, HANDLE source, HANDLE target, void* opaque)
{
    Progress* progress = opaque;
    const uint64_t args[] = {(uint64_t)total.QuadPart, (uint64_t)transferred.QuadPart,
        (uint64_t)stream_size.QuadPart, (uint64_t)stream_transferred.QuadPart,
        stream, reason, (uintptr_t)source, (uintptr_t)target, progress->argument};
    const uint8_t widths[] = {8, 8, 8, 8, 4, 4, 0, 0, 0};
    uint64_t result = PROGRESS_CANCEL;
    wani_pe_context* context = progress->context;
    context->callback_status = context->callback(context->context, progress->address, args, widths, 9, &result);
    return context->callback_status ? PROGRESS_CANCEL : (DWORD)result;
}

static uint64_t pe_copy(wani_pe_context* context, const uint64_t* a)
{
    if (a[2] && !context->callback) { context->callback_status = 1; return FALSE; }
    Progress progress = {context, a[2], a[3]};
    return CopyFileExW((const WCHAR*)(uintptr_t)a[0], (const WCHAR*)(uintptr_t)a[1],
        a[2] ? pe_progress : NULL, &progress, (BOOL*)(uintptr_t)a[4], (DWORD)a[5]);
}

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

static uint64_t hash_text(uint64_t hash, const char* text)
{
    do { hash = (hash ^ (unsigned char)*text) * UINT64_C(1099511628211); } while (*text++);
    return hash;
}

uint64_t wani_pe_abi(void)
{
    uint64_t result = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < sizeof(exports) / sizeof(exports[0]); ++i) {
        result = hash_text(result, exports[i].name);
        result = hash_text(result, exports[i].result);
        result = hash_text(result, exports[i].behavior);
        result = hash_text(result, exports[i].parameters);
    }
    return result;
}

uint32_t wani_pe_invoke(wani_pe_context* context, uint32_t id, const uint64_t* arguments, uint32_t count, uint64_t* result)
{
    if (context->version != 1 || (context->address_bits != 32 && context->address_bits != 64) || id >= sizeof(exports) / sizeof(exports[0])) return 1;
    const Export* item = &exports[id];
    unsigned expected = 0;
    for (const char* p = item->parameters; *p; ++p) if (*p == ',' || (*p == '(' && p[1] != ')')) ++expected;
    if (count != expected || item->behavior[0] != 's') return 1;
    context->callback_status = 0;
    *result = item->invoke(context, arguments);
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
