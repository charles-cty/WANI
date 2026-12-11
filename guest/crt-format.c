/* SPDX-License-Identifier: Apache-2.0 */
#include "crt-platform.h"
#include "winternl.h"
#include "wtypes.h"
#include <float.h>
#include <limits.h>
#include <string.h>

enum { FORMAT_LIMIT = 1024 * 1024,
    ARGUMENT_LIMIT = 100 };
enum { PE_CAPABILITY = 2,
    PE_LIMIT = 3,
    PE_MEMORY_FAULT = 7,
    PE_OUT_OF_MEMORY = 8 };

typedef struct FormatAllocation {
    struct FormatAllocation* next;
    void* bytes;
} FormatAllocation;

void* wani_crt_allocate_streams(size_t count, size_t size)
{
    size_t bytes;
    if (__builtin_mul_overflow(count, size, &bytes))
        return NULL;
    wani_vm_range range = { 0, bytes };
    if (wani_vm_allocate(&range, MEM_RESERVE | MEM_COMMIT | WANI_VM_ADDRESS32, PAGE_READWRITE))
        return NULL;
    return (void*)(uintptr_t)range.address;
}

void wani_crt_free_streams(void* pointer)
{
    if (!pointer)
        return;
    wani_vm_range range = { (uintptr_t)pointer, 0 };
    if (wani_vm_free(&range, MEM_RELEASE))
        __builtin_trap();
}

typedef struct {
    wani_pe_context* pe;
    uint64_t cursor;
    FormatAllocation* allocations;
    int types[ARGUMENT_LIMIT + 1];
    uint64_t values[ARGUMENT_LIMIT + 1];
    unsigned maximum_position;
    unsigned output_units;
    BOOL collect, positional, sequential, invalid_positions, forbid_count;
} FormatArguments;

typedef struct {
    FormatArguments arguments;
    unsigned options;
    BOOL stopped;
} ScanArguments;
static _Thread_local ScanArguments* active_scan;

int wani_crt_scan_active(void) { return active_scan != NULL; }
int wani_crt_scan_failed(void) { return active_scan && (active_scan->stopped || active_scan->arguments.pe->callback_status); }
int wani_crt_scan_narrow_default(void)
{
    return active_scan && !(active_scan->options & _CRT_INTERNAL_SCANF_LEGACY_WIDE_SPECIFIERS);
}
unsigned wani_crt_scan_bits(void) { return active_scan->arguments.pe->address_bits; }

static void fail(FormatArguments* arguments, uint32_t status)
{
    if (!arguments->pe->callback_status)
        arguments->pe->callback_status = status;
}

void wani_crt_printf_unsupported(void* context) { fail(context, PE_CAPABILITY); }
void wani_crt_printf_limit(void* context) { fail(context, PE_LIMIT); }
int wani_crt_printf_rounding(void* context)
{
    if ((_controlfp(0, 0) & _MCW_RC) == _RC_NEAR)
        return 0;
    fail(context, PE_CAPABILITY);
    return -1;
}
int wani_crt_printf_output(void* context, int count)
{
    FormatArguments* arguments = context;
    if (arguments->pe->callback_status)
        return -1;
    if (count < 0 || (unsigned)count > FORMAT_LIMIT - arguments->output_units) {
        fail(arguments, PE_LIMIT);
        return -1;
    }
    arguments->output_units += count;
    return count;
}
unsigned wani_crt_printf_bits(void* context) { return ((FormatArguments*)context)->pe->address_bits; }

static BOOL read_bytes(FormatArguments* arguments, uint64_t address, void* output, unsigned count)
{
    wani_pe_context* pe = arguments->pe;
    if (pe->callback_status)
        return FALSE;
    if (!count)
        return TRUE;
    if (!pe->read_memory) {
        fail(arguments, PE_CAPABILITY);
        return FALSE;
    }
    const uint64_t maximum = pe->address_bits == 32 ? UINT32_MAX : UINT64_MAX;
    if (address > maximum || (count && count - 1 > maximum - address)) {
        fail(arguments, PE_MEMORY_FAULT);
        return FALSE;
    }
    const uint32_t status = pe->read_memory(pe->context, address, output, count);
    if (status)
        fail(arguments, status);
    return !status;
}

static uint64_t read_argument(FormatArguments* arguments, int position, int type)
{
    if (arguments->collect) {
        if (position == -1)
            arguments->sequential = TRUE;
        else if (position < 1 || position > ARGUMENT_LIMIT)
            arguments->invalid_positions = TRUE;
        else {
            if (arguments->types[position] && arguments->types[position] != type)
                arguments->invalid_positions = TRUE;
            arguments->types[position] = type;
            if ((unsigned)position > arguments->maximum_position)
                arguments->maximum_position = position;
        }
        return 0;
    }
    if (arguments->positional) {
        if (position < 1 || position > ARGUMENT_LIMIT) {
            fail(arguments, PE_CAPABILITY);
            return 0;
        }
        return arguments->values[position];
    }
    const unsigned bytes = type == VT_INT ? 4 : type == VT_PTR ? arguments->pe->address_bits / 8
                                                               : 8;
    uint64_t value = 0;
    if (!read_bytes(arguments, arguments->cursor, &value, bytes))
        return 0;
    const unsigned slot = arguments->pe->address_bits == 64 ? 8 : bytes;
    if (arguments->cursor > UINT64_MAX - slot)
        fail(arguments, PE_MEMORY_FAULT);
    else
        arguments->cursor += slot;
    return value;
}

uint64_t wani_crt_scan_argument(int pointer)
{
    const uint64_t value = read_argument(&active_scan->arguments, -1, pointer ? VT_PTR : VT_INT);
    if (pointer && !value && !active_scan->arguments.pe->callback_status &&
        (active_scan->options & _CRT_INTERNAL_SCANF_SECURECRT)) {
        MSVCRT_INVALID_PMT(0, EINVAL);
        active_scan->stopped = TRUE;
    }
    return value;
}

void wani_crt_scan_limit(void) { fail(&active_scan->arguments, PE_LIMIT); }
unsigned wani_crt_scan_character(unsigned value, int converting)
{
    if (active_scan && converting && value > 0x7f)
        fail(&active_scan->arguments, PE_CAPABILITY);
    return value;
}
int wani_crt_scan_rounding(void)
{
    return !active_scan || wani_crt_printf_rounding(&active_scan->arguments) == 0;
}

void wani_crt_scan_store(void* pointer, const void* bytes, unsigned count)
{
    FormatArguments* arguments = &active_scan->arguments;
    wani_pe_context* pe = arguments->pe;
    if (pe->callback_status)
        return;
    const uint64_t address = (uintptr_t)pointer;
    const uint64_t maximum = pe->address_bits == 32 ? UINT32_MAX : UINT64_MAX;
    if (address > maximum || (count && count - 1 > maximum - address)) {
        fail(arguments, PE_MEMORY_FAULT);
        return;
    }
    if (!pe->write_memory) {
        fail(arguments, PE_CAPABILITY);
        return;
    }
    if (wani_crt_printf_output(arguments, count) < 0)
        return;
    const uint32_t status = pe->write_memory(pe->context, address, bytes, count);
    if (status)
        fail(arguments, status);
}

static FormatAllocation* allocate(FormatArguments* arguments, unsigned size)
{
    FormatAllocation* allocation = malloc(sizeof(*allocation));
    void* bytes = malloc(size);
    if (!allocation || !bytes) {
        free(allocation);
        free(bytes);
        fail(arguments, PE_OUT_OF_MEMORY);
        return NULL;
    }
    allocation->bytes = bytes;
    allocation->next = arguments->allocations;
    arguments->allocations = allocation;
    return allocation;
}

static void* copy_string(FormatArguments* arguments, uint64_t address, BOOL wide, int precision)
{
    const unsigned unit = wide ? 2 : 1;
    unsigned capacity = 128, used = 0;
    if (!address || arguments->pe->callback_status)
        return NULL;
    if (precision > FORMAT_LIMIT) {
        fail(arguments, PE_LIMIT);
        return NULL;
    }
    FormatAllocation* allocation = allocate(arguments, capacity);
    if (!allocation)
        return NULL;
    while (precision < 0 || used / unit < (unsigned)precision) {
        unsigned short character = 0;
        if (used == FORMAT_LIMIT) {
            fail(arguments, PE_LIMIT);
            return NULL;
        }
        if (used + 2 * unit > capacity) {
            capacity *= 2;
            void* bytes = realloc(allocation->bytes, capacity);
            if (!bytes) {
                fail(arguments, PE_OUT_OF_MEMORY);
                return NULL;
            }
            allocation->bytes = bytes;
        }
        if (address > UINT64_MAX - used || !read_bytes(arguments, address + used, &character, unit))
            return NULL;
        if (!character)
            break;
        memcpy((char*)allocation->bytes + used, &character, unit);
        used += unit;
    }
    memset((char*)allocation->bytes + used, 0, unit);
    return allocation->bytes;
}

static void* copy_counted_string(FormatArguments* arguments, uint64_t address)
{
    unsigned char header[16] = { 0 };
    if (!address || arguments->pe->callback_status)
        return NULL;
    const unsigned pointer_offset = arguments->pe->address_bits == 32 ? 4 : 8;
    const unsigned pointer_bytes = arguments->pe->address_bits / 8;
    if (!read_bytes(arguments, address, header, pointer_offset + pointer_bytes))
        return NULL;
    uint64_t buffer = 0;
    unsigned short length;
    memcpy(&length, header, 2);
    memcpy(&buffer, header + pointer_offset, pointer_bytes);
    FormatAllocation* allocation = allocate(arguments, sizeof(UNICODE_STRING) + length + 2);
    if (!allocation)
        return NULL;
    UNICODE_STRING* string = allocation->bytes;
    string->Length = string->MaximumLength = length;
    string->Buffer = (void*)(string + 1);
    if (!read_bytes(arguments, buffer, string->Buffer, length))
        return NULL;
    memset((char*)string->Buffer + length, 0, 2);
    return string;
}

printf_arg wani_crt_printf_arg(void* context, int position, int type, int format, int wide, int precision)
{
    FormatArguments* arguments = context;
    uint64_t value = read_argument(arguments, position, type);
    printf_arg result = { 0 };
    if (arguments->collect || arguments->pe->callback_status)
        return result;
    if (type == VT_INT)
        result.get_int = (int)value;
    else if (type == VT_I8)
        result.get_longlong = value;
    else if (type == VT_R8)
        memcpy(&result.get_double, &value, 8);
    else if (type == VT_PTR) {
        if (format == 's' || format == 'S')
            result.get_ptr = copy_string(arguments, value, wide, precision);
        else if (format == 'Z')
            result.get_ptr = copy_counted_string(arguments, value);
        else
            result.get_ptr = (void*)(uintptr_t)value;
    } else
        fail(arguments, PE_CAPABILITY);
    return result;
}

int wani_crt_printf_count(void* context, int position, int written, unsigned bytes)
{
    FormatArguments* arguments = context;
    if (arguments->forbid_count) {
        MSVCRT_INVALID_PMT(0, EINVAL);
        return -1;
    }
    const uint64_t address = read_argument(arguments, position, VT_PTR);
    if (arguments->collect)
        return 0;
    if (arguments->pe->callback_status)
        return -1;
    if (!arguments->pe->write_memory) {
        fail(arguments, PE_CAPABILITY);
        return -1;
    }
    const int64_t value = written;
    const uint32_t status = arguments->pe->write_memory(arguments->pe->context, address, &value, bytes);
    if (status)
        fail(arguments, status);
    return status ? -1 : 0;
}

static int discard_a(void* context, int count, const char* bytes)
{
    (void)bytes;
    return wani_crt_printf_output(context, count);
}
static int discard_w(void* context, int count, const wchar_t* bytes)
{
    (void)bytes;
    return wani_crt_printf_output(context, count);
}

uint64_t wani_pe_vfprintf(wani_pe_context* pe, const uint64_t* values, int wide, int mode)
{
    FormatArguments arguments = { .pe = pe, .cursor = values[4], .forbid_count = mode != 0 };
    unsigned options = values[0] & UCRTBASE_PRINTF_MASK;
    if (mode == 1)
        options |= MSVCRT_PRINTF_POSITIONAL_PARAMS | MSVCRT_PRINTF_INVOKE_INVALID_PARAM_HANDLER;
    if (mode == 2)
        options |= MSVCRT_PRINTF_INVOKE_INVALID_PARAM_HANDLER;
    int result = -1;
    if (!MSVCRT_CHECK_PMT(values[1] != 0) || !MSVCRT_CHECK_PMT(values[2] != 0))
        goto done;
    /* Default and thread locales use Wine's existing domain-owned locale.
     * Explicit guest locale records need a registered SDK object identity. */
    if (values[3]) {
        fail(&arguments, PE_CAPABILITY);
        goto done;
    }
    const void* format = copy_string(&arguments, values[2], wide, -1);
    if (pe->callback_status)
        goto done;
    if (mode == 1) {
        arguments.collect = TRUE;
        int status = wide ? pf_printf_w(discard_w, &arguments, format, NULL, options, NULL, &arguments, NULL) : pf_printf_a(discard_a, &arguments, format, NULL, options, NULL, &arguments, NULL);
        arguments.collect = FALSE;
        arguments.output_units = 0;
        if (status < 0)
            goto done;
        if (arguments.invalid_positions || (arguments.maximum_position && arguments.sequential)) {
            MSVCRT_INVALID_PMT(0, EINVAL);
            goto done;
        }
        if (arguments.maximum_position) {
            for (unsigned position = 1; position <= arguments.maximum_position; ++position) {
                if (!arguments.types[position]) {
                    MSVCRT_INVALID_PMT(0, EINVAL);
                    goto done;
                }
                arguments.values[position] = read_argument(&arguments, -1, arguments.types[position]);
            }
            arguments.positional = TRUE;
        } else
            options &= ~MSVCRT_PRINTF_POSITIONAL_PARAMS;
    }
    if (!pe->callback_status)
        result = wani_crt_printf_file(options, (FILE*)(uintptr_t)values[1], format, NULL, wide, &arguments);
done:
    while (arguments.allocations) {
        FormatAllocation* allocation = arguments.allocations;
        arguments.allocations = allocation->next;
        free(allocation->bytes);
        free(allocation);
    }
    return (uint32_t)result;
}

uint64_t wani_pe_vsscanf(wani_pe_context* pe, const uint64_t* values, int wide)
{
    ScanArguments scan = { .arguments = { .pe = pe, .cursor = values[5] }, .options = values[0] };
    FormatArguments* arguments = &scan.arguments;
    int result = -1;
    if (!MSVCRT_CHECK_PMT(values[1] != 0) || !MSVCRT_CHECK_PMT(values[3] != 0))
        goto done;
    if (values[0] & ~UINT64_C(3)) {
        fail(arguments, PE_CAPABILITY);
        goto done;
    }
    if (values[4]) {
        fail(arguments, PE_CAPABILITY);
        goto done;
    }
    const uint64_t maximum = pe->address_bits == 32 ? UINT32_MAX : UINT64_MAX;
    if (values[2] != maximum && values[2] > FORMAT_LIMIT) {
        fail(arguments, PE_LIMIT);
        goto done;
    }
    const int precision = values[2] == maximum ? -1 : (int)values[2];
    const void* input = copy_string(arguments, values[1], wide, precision);
    const void* format = copy_string(arguments, values[3], wide, -1);
    if (pe->callback_status)
        goto done;
    ScanArguments* previous = active_scan;
    active_scan = &scan;
    result = wani_crt_scan_string(scan.options, input, precision < 0 ? SIZE_MAX : values[2], format, wide);
    active_scan = previous;
done:
    while (arguments->allocations) {
        FormatAllocation* allocation = arguments->allocations;
        arguments->allocations = allocation->next;
        free(allocation->bytes);
        free(allocation);
    }
    return (uint32_t)result;
}

typedef struct {
    FormatArguments* arguments;
    uint64_t address;
    unsigned capacity, written, unit;
    BOOL truncated, legacy, standard, sizing;
} FormatBuffer;

static BOOL write_bytes(FormatArguments* arguments, uint64_t address, const void* bytes, unsigned count)
{
    wani_pe_context* pe = arguments->pe;
    if (pe->callback_status)
        return FALSE;
    const uint64_t maximum = pe->address_bits == 32 ? UINT32_MAX : UINT64_MAX;
    if (address > maximum || (count && count - 1 > maximum - address)) {
        fail(arguments, PE_MEMORY_FAULT);
        return FALSE;
    }
    if (!count)
        return TRUE;
    if (!pe->write_memory) {
        fail(arguments, PE_CAPABILITY);
        return FALSE;
    }
    const uint32_t status = pe->write_memory(pe->context, address, bytes, count);
    if (status)
        fail(arguments, status);
    return !status;
}

static int put_buffer(FormatBuffer* buffer, int count, const void* bytes)
{
    if (wani_crt_printf_output(buffer->arguments, count) < 0)
        return -1;
    if (buffer->sizing)
        return count;
    const unsigned limit = buffer->legacy ? buffer->capacity : buffer->capacity ? buffer->capacity - 1
                                                                                : 0;
    const unsigned remaining = limit - buffer->written;
    const unsigned copied = min((unsigned)count, remaining);
    const uint64_t offset = (uint64_t)buffer->written * buffer->unit;
    if (buffer->address > UINT64_MAX - offset || !write_bytes(buffer->arguments, buffer->address + offset, bytes, copied * buffer->unit)) {
        fail(buffer->arguments, PE_MEMORY_FAULT);
        return -1;
    }
    buffer->written += copied;
    if (copied < (unsigned)count) {
        buffer->truncated = TRUE;
        return buffer->standard ? count : -1;
    }
    return count;
}
static int put_buffer_a(void* context, int count, const char* bytes) { return put_buffer(context, count, bytes); }
static int put_buffer_w(void* context, int count, const wchar_t* bytes) { return put_buffer(context, count, bytes); }

uint64_t wani_pe_vsprintf(wani_pe_context* pe, const uint64_t* values, int wide, int secure)
{
    FormatArguments arguments = { .pe = pe, .cursor = values[5], .forbid_count = secure };
    int result = -1;
    const unsigned short zero = 0;
    if (!MSVCRT_CHECK_PMT(values[1] != 0 || (!secure && !values[2])) || (secure && !MSVCRT_CHECK_PMT(values[2] != 0)))
        goto done;
    if (values[2] > FORMAT_LIMIT) {
        fail(&arguments, PE_LIMIT);
        goto done;
    }
    FormatBuffer buffer = { .arguments = &arguments, .address = values[1], .capacity = values[2], .unit = wide ? 2 : 1 };
    buffer.sizing = !values[1];
    buffer.legacy = !secure && (values[0] & _CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION);
    buffer.standard = !secure && !buffer.legacy && (values[0] & _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR);
    if (!MSVCRT_CHECK_PMT(values[3] != 0)) {
        if (buffer.capacity && buffer.address)
            write_bytes(&arguments, buffer.address, &zero, buffer.unit);
        goto done;
    }
    if (values[4]) {
        fail(&arguments, PE_CAPABILITY);
        goto done;
    }
    const void* format = copy_string(&arguments, values[3], wide, -1);
    if (pe->callback_status)
        goto done;
    const unsigned options = (values[0] & UCRTBASE_PRINTF_MASK) | (secure ? MSVCRT_PRINTF_INVOKE_INVALID_PARAM_HANDLER : 0);
    result = wide ? pf_printf_w(put_buffer_w, &buffer, format, NULL, options, NULL, &arguments, NULL) : pf_printf_a(put_buffer_a, &buffer, format, NULL, options, NULL, &arguments, NULL);
    if (!pe->callback_status && !buffer.sizing) {
        const uint64_t offset = (uint64_t)buffer.written * buffer.unit;
        if (buffer.address > UINT64_MAX - offset)
            fail(&arguments, PE_MEMORY_FAULT);
        else if (buffer.written < buffer.capacity)
            write_bytes(&arguments, buffer.address + offset, &zero, buffer.unit);
        if (secure && result < 0)
            write_bytes(&arguments, buffer.address, &zero, buffer.unit);
        if (secure && buffer.truncated)
            MSVCRT_INVALID_PMT(0, ERANGE);
        if (!secure && buffer.truncated && !buffer.standard)
            result = !buffer.capacity || buffer.legacy ? -1 : -2;
    }
done:
    while (arguments.allocations) {
        FormatAllocation* allocation = arguments.allocations;
        arguments.allocations = allocation->next;
        free(allocation->bytes);
        free(allocation);
    }
    return (uint32_t)result;
}
