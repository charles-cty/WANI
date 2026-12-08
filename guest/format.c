/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Message formatting adapted from Wine dlls/ntdll/rtlstr.c.
 * Copyright (C) 1996-1998 Marcus Meissner
 * Copyright (C) 2000 Alexandre Julliard
 * Copyright (C) 2003 Thomas Mertes
 */
#define _NO_CRT_STDIO_INLINE
#include "wine-host.h"
#include "wine-debug.h"
#include "winnls.h"
#include "common/text_service.h"
#include <wchar.h>
#include <stdio.h>
#define ARRAY_SIZE(x) ARRAYSIZE(x)

struct format_message_args
{
    int           last;         /* last used arg */
    ULONG_PTR    *array;        /* args array */
    va_list      *list;         /* args va_list */
    UINT64        arglist[102]; /* arguments fetched from va_list */
    unsigned char kinds[102];
    const unsigned char *machine;
    SIZE_T machine_offset;
    unsigned machine_bits;
    BOOL machine_array;
};

/* Wasm variadic arguments retain their scalar width. Dispatch with the actual
 * value type so width and precision ints do not acquire pointer-sized slots. */
#define FORMAT_VALUE(value) \
    (stars == 0 ? _snwprintf_s(*buffer, end - *buffer, end - *buffer - 1, fmt, (value)) : \
     stars == 1 ? _snwprintf_s(*buffer, end - *buffer, end - *buffer - 1, fmt, (int)args[0], (value)) : \
                  _snwprintf_s(*buffer, end - *buffer, end - *buffer - 1, fmt, (int)args[0], (int)args[1], (value)))

static NTSTATUS add_chars( WCHAR **buffer, WCHAR *end, const WCHAR *str, ULONG len )
{
    if (len > end - *buffer) return STATUS_BUFFER_OVERFLOW;
    memcpy( *buffer, str, len * sizeof(WCHAR) );
    *buffer += len;
    return STATUS_SUCCESS;
}

static UINT64 get_arg( int nr, struct format_message_args *args_data, BOOL is64 )
{
    (void)is64;
    if (nr == -1) nr = args_data->last + 1;
    if (!nr) return 0;
    if (args_data->machine && args_data->machine_array) {
        UINT64 value = 0;
        const unsigned width = args_data->kinds[nr - 1] == 2 ? 8 : args_data->machine_bits / 8;
        memcpy(&value, args_data->machine + (nr - 1) * (args_data->machine_bits / 8), width);
        return value;
    }
    while (nr > args_data->last) {
        const unsigned i = args_data->last++;
        if (args_data->machine) {
            const unsigned width = args_data->kinds[i] == 2 ? 8 : args_data->machine_bits / 8;
            UINT64 value = 0;
            memcpy(&value, args_data->machine + args_data->machine_offset, width);
            args_data->arglist[i] = value;
            args_data->machine_offset += width;
        }
        else if (args_data->kinds[i] == 2) args_data->arglist[i] = va_arg(*args_data->list, UINT64);
        else if (args_data->kinds[i] == 1) args_data->arglist[i] = va_arg(*args_data->list, unsigned int);
        else args_data->arglist[i] = va_arg(*args_data->list, ULONG_PTR);
    }
    return args_data->arglist[nr - 1];
}

static NTSTATUS argument_kinds(const WCHAR* source, unsigned char* kinds)
{
    memset(kinds, 0, 102);
    while (*source) {
        if (*source++ != '%') continue;
        if (*source == '0') break;
        if (*source < '1' || *source > '9') { if (*source) ++source; continue; }
        unsigned index = *source++ - '1';
        if (*source >= '0' && *source <= '9') index = (index + 1) * 10 + *source++ - '0' - 1;
        if (*source != '!') continue;
        const WCHAR* format = ++source;
        const WCHAR* end = wcschr(format, '!');
        if (!end || end == format || end - format > 29 || !wcschr(L"cCsSdiouxXp", end[-1]))
            return STATUS_INVALID_PARAMETER;
        unsigned stars = 0;
        for (const WCHAR* p = format; p < end; ++p) {
            if (*p == '*') {
                if (++stars > 2) return STATUS_INVALID_PARAMETER;
                kinds[index++] = 1;
            }
        }
        const WCHAR type = end[-1];
        if (type != 's' && type != 'S' && type != 'p') {
            kinds[index] = 1;
            for (const WCHAR* p = format; p < end; ++p) {
                if ((*p == 'I' && p + 2 < end && p[1] == '6' && p[2] == '4') ||
                    (*p == 'l' && p + 1 < end && p[1] == 'l')) { kinds[index] = 2; break; }
                if (*p == 'I' || *p == 'z' || *p == 't') kinds[index] = 0;
            }
        }
        source = end + 1;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS add_format( WCHAR **buffer, WCHAR *end, const WCHAR **src, int insert, BOOLEAN ansi,
                            struct format_message_args *args_data )
{
    const WCHAR *format = *src;
    WCHAR *p, fmt[34];
    ULONG_PTR args[5] = { 0 };
    BOOL is_64 = FALSE;
    UINT64 val;
    int len, stars = 0, nb_args = 0;

    p = fmt;
    *p++ = '%';

    if (*format++ == '!')
    {
        const WCHAR *end = wcschr( format, '!' );

        if (!end || end - format > 29) return STATUS_INVALID_PARAMETER;
        *src = end + 1;

        while (*format && format < end && wcschr( L"0123456789 +-*#.", *format ))
        {
            if (*format == '*') stars++;
            *p++ = *format++;
        }
        if (stars > 2) return STATUS_INVALID_PARAMETER;

        switch (*format)
        {
        case 'c': case 'C':
        case 's': case 'S':
            if (ansi) *p++ = *format++ ^ ('s' - 'S');
            break;
        case 'I':
            if (sizeof(void *) == sizeof(int) && format[1] == '6' && format[2] == '4') is_64 = TRUE;
            break;
        }
        while (format != end) *p++ = *format++;
    }
    else *p++ = ansi ? 'S' : 's'; /* simple string */

    *p = 0;
    if (args_data->machine)
    {
        for (int i = 0; i < stars; ++i) args[i] = get_arg(insert + i, args_data, FALSE);
        val = get_arg(insert + stars, args_data, is_64);
    }
    else if (args_data->list)
    {
        get_arg( insert - 1, args_data, is_64 );  /* make sure previous args have been fetched */
        for (int i = 0; i < stars; ++i)
        {
            args[nb_args++] = get_arg( insert, args_data, FALSE );
            insert = -1;
        }
        /* replicate MS bug: drop an argument when using va_list with width/precision */
        if (insert == -1) args_data->last--;
        val = get_arg( insert, args_data, is_64 );
        args[nb_args++] = val;
        args[nb_args] = val >> 32;
    }
    else if (args_data->array)
    {
        args[nb_args++] = args_data->array[insert - 1];
        if (args_data->last < insert) args_data->last = insert;
        /* replicate MS bug: first arg is considered 64-bit, even if it's actually width or precision */
        if (is_64) nb_args++;
        for (int i = 0; i < stars; ++i) args[nb_args++] = args_data->array[args_data->last++];
    }
    else return STATUS_INVALID_PARAMETER;

    if (end <= *buffer) return STATUS_BUFFER_OVERFLOW;
    const WCHAR conversion = p[-1];
    if (args_data->array) {
        val = args_data->array[insert - 1 + stars];
        for (int i = 0; i < stars; ++i) args[i] = args_data->array[insert - 1 + i];
        if (is_64) val = args_data->array[insert - 1] | ((UINT64)args_data->array[insert] << 32);
    }
    if (conversion == 's' || conversion == 'S') {
        WCHAR* type = p - 1;
        if (type == fmt + 1 || (type[-1] != 'l' && type[-1] != 'h' && type[-1] != 'w')) {
            *type++ = conversion == 'S' ? 'h' : 'l';
            *type++ = 's';
            *type = 0;
        }
        len = FORMAT_VALUE((void*)(uintptr_t)val);
    } else if (conversion == 'p') len = FORMAT_VALUE((void*)(uintptr_t)val);
    else if (wcsstr(fmt, L"I64") || wcsstr(fmt, L"ll")) len = FORMAT_VALUE(val);
    else if (wcsstr(fmt, L"I") || wcsstr(fmt, L"z") || wcsstr(fmt, L"t")) len = FORMAT_VALUE((ULONG_PTR)val);
    else len = FORMAT_VALUE((unsigned int)val);
    if (len == -1) return STATUS_BUFFER_OVERFLOW;
    *buffer += len;
    return STATUS_SUCCESS;
}

#undef FORMAT_VALUE


/**********************************************************************
 *	RtlFormatMessage  (NTDLL.@)
 */
NTSTATUS WINAPI RtlFormatMessage( const WCHAR *src, ULONG width, BOOLEAN ignore_inserts,
                                  BOOLEAN ansi, BOOLEAN is_array, va_list *args,
                                  WCHAR *buffer, ULONG size, ULONG *retsize )
{
    return RtlFormatMessageEx( src, width, ignore_inserts, ansi, is_array, args, buffer, size, retsize, 0 );
}


/**********************************************************************
 *	RtlFormatMessageEx  (NTDLL.@)
 */
static NTSTATUS render_message( const WCHAR *src, ULONG width, BOOLEAN ignore_inserts,
                                    BOOLEAN ansi, BOOLEAN is_array, va_list *args,
                                    WCHAR *buffer, ULONG size, ULONG *retsize, ULONG flags,
                                    const unsigned char *machine, unsigned machine_bits )
{
    static const WCHAR spaceW = ' ';
    static const WCHAR crW    = '\r';
    static const WCHAR tabW   = '\t';
    static const WCHAR crlfW[] = {'\r','\n'};

    struct format_message_args args_data = {0};
    NTSTATUS status = STATUS_SUCCESS;

    WCHAR *start = buffer;                         /* start of buffer */
    WCHAR *end   = buffer + size / sizeof(WCHAR);  /* end of buffer */
    WCHAR *line  = buffer;                         /* start of last line */
    WCHAR *space = NULL;                           /* last space */

    if (flags || !src || !buffer || !retsize) return STATUS_INVALID_PARAMETER;

    args_data.last  = 0;
    args_data.array = !machine && is_array ? (ULONG_PTR *)args : NULL;
    args_data.list  = machine || is_array ? NULL : args;
    args_data.machine = machine;
    args_data.machine_bits = machine_bits;
    args_data.machine_array = is_array;
    if (!ignore_inserts && (status = argument_kinds(src, args_data.kinds))) return status;

    for ( ; *src; src++)
    {
        switch (*src)
        {
        case '\r':
            if (src[1] == '\n') src++;
            /* fall through */
        case '\n':
            if (!width)
            {
                status = add_chars( &buffer, end, crlfW, 2 );
                line = buffer;
                space = NULL;
                break;
            }
            /* fall through */
        case ' ':
            space = buffer;
            status = add_chars( &buffer, end, &spaceW, 1 );
            break;
        case '\t':
            if (space == buffer - 1) space = buffer;
            status = add_chars( &buffer, end, &tabW, 1 );
            break;
        case '%':
            src++;
            switch (*src)
            {
            case 0:
                return STATUS_INVALID_PARAMETER;
            case 't':
                if (!width)
                {
                    status = add_chars( &buffer, end, &tabW, 1 );
                    break;
                }
                /* fall through */
            case 'n':
                status = add_chars( &buffer, end, crlfW, 2 );
                line = buffer;
                space = NULL;
                break;
            case 'r':
                status = add_chars( &buffer, end, &crW, 1 );
                line = buffer;
                space = NULL;
                break;
            case '0':
                while (src[1]) src++;
                break;
            case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
                if (!ignore_inserts)
                {
                    int nr = *src++ - '0';

                    if (*src >= '0' && *src <= '9') nr = nr * 10 + *src++ - '0';
                    status = add_format( &buffer, end, &src, nr, ansi, &args_data );
                    src--;
                    break;
                }
                /* fall through */
            default:
                if (ignore_inserts) status = add_chars( &buffer, end, src - 1, 2 );
                else status = add_chars( &buffer, end, src, 1 );
                break;
            }
            break;
        default:
            status = add_chars( &buffer, end, src, 1 );
            break;
        }

        if (status) return status;

        if (width && buffer - line >= width)
        {
            LONG_PTR diff = 2;
            WCHAR *next;

            if (space)  /* split line at the last space */
            {
                next = space + 1;
                while (space > line && (space[-1] == ' ' || space[-1] == '\t')) space--;
                diff -= next - space;
            }
            else space = next = buffer;  /* split at the end of the buffer */

            if (diff > 0 && end - buffer < diff) return STATUS_BUFFER_OVERFLOW;
            memmove( space + 2, next, (buffer - next) * sizeof(WCHAR) );
            buffer += diff;
            memcpy( space, crlfW, sizeof(crlfW) );
            line = space + 2;
            space = NULL;
        }
    }

    if ((status = add_chars( &buffer, end, L"", 1 ))) return status;

    *retsize = (buffer - start) * sizeof(WCHAR);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI RtlFormatMessageEx(const WCHAR* source, ULONG width, BOOLEAN ignore,
    BOOLEAN ansi, BOOLEAN array, va_list* args, WCHAR* output, ULONG bytes, ULONG* actual, ULONG flags)
{
    return render_message(source, width, ignore, ansi, array, args, output, bytes, actual, flags, NULL, 0);
}

static WCHAR* message_template(DWORD flags, const void* source, DWORD id, DWORD language, BOOL ansi)
{
    if (flags & FORMAT_MESSAGE_FROM_STRING) {
        if (!source) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
        const int units = ansi ? MultiByteToWideChar(CP_ACP, 0, source, -1, NULL, 0) :
            (int)wcslen(source) + 1;
        if (!units || units > 32767) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
        WCHAR* result = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)units * sizeof(WCHAR));
        if (!result) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        if (ansi) {
            if (!MultiByteToWideChar(CP_ACP, 0, source, -1, result, units)) {
                RtlFreeHeap(GetProcessHeap(), 0, result);
                return NULL;
            }
        } else memcpy(result, source, (SIZE_T)units * sizeof(WCHAR));
        return result;
    }
    if (!(flags & (FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    const DWORD capacity = (WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result)) / sizeof(WCHAR);
    WCHAR* result = RtlAllocateHeap(GetProcessHeap(), 0, capacity * sizeof(WCHAR));
    if (!result) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    DWORD count = 0;
    if (flags & FORMAT_MESSAGE_FROM_HMODULE) {
        const DWORD module = wani_message_module(source ? (HMODULE)source : GetModuleHandleW(NULL));
        if (module != UINT32_MAX) count = wani_system_message(module, id, language, result, capacity);
        else count = wani_image_message((HMODULE)source, id, language, result, capacity);
    }
    if (!count && (flags & FORMAT_MESSAGE_FROM_SYSTEM)) {
        if ((id & 0xffff0000u) == 0x80070000u) id &= 0xffffu;
        count = wani_system_message(0, id, language, result, capacity);
    }
    if (!count) { RtlFreeHeap(GetProcessHeap(), 0, result); return NULL; }
    return result;
}

static DWORD format_message(DWORD flags, const void* source, DWORD id, DWORD language,
    void* output, DWORD capacity, va_list* arguments, BOOL ansi,
    const unsigned char* machine, unsigned machine_bits)
{
    const DWORD allowed = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS |
        FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_ARGUMENT_ARRAY | FORMAT_MESSAGE_MAX_WIDTH_MASK;
    if (!output || (flags & ~allowed)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) *(void**)output = NULL;
    WCHAR* text = message_template(flags, source, id, language, ansi);
    if (!text) return 0;
    WCHAR* formatted = RtlAllocateHeap(GetProcessHeap(), 0, 65536);
    if (!formatted) { RtlFreeHeap(GetProcessHeap(), 0, text); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    ULONG bytes = 0;
    const ULONG width = (flags & FORMAT_MESSAGE_MAX_WIDTH_MASK) == 255 ? UINT32_MAX :
        flags & FORMAT_MESSAGE_MAX_WIDTH_MASK;
    va_list copy;
    va_list* values = arguments;
    if (arguments && !(flags & FORMAT_MESSAGE_ARGUMENT_ARRAY)) { va_copy(copy, *arguments); values = &copy; }
    const NTSTATUS status = render_message(text, width, !!(flags & FORMAT_MESSAGE_IGNORE_INSERTS), ansi,
        !!(flags & FORMAT_MESSAGE_ARGUMENT_ARRAY), values, formatted, 65536, &bytes, 0, machine, machine_bits);
    if (arguments && !(flags & FORMAT_MESSAGE_ARGUMENT_ARRAY)) va_end(copy);
    RtlFreeHeap(GetProcessHeap(), 0, text);
    DWORD result = 0;
    if (status) SetLastError(status == STATUS_BUFFER_OVERFLOW ? ERROR_INSUFFICIENT_BUFFER : RtlNtStatusToDosError(status));
    else {
        const DWORD length = ansi ? WideCharToMultiByte(CP_ACP, 0, formatted, bytes / 2, NULL, 0, NULL, NULL) : bytes / 2;
        if (length <= 1) SetLastError(ERROR_NO_WORK_DONE);
        else {
            void* destination = output;
            if (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
                const SIZE_T units = max(capacity, length), unit_bytes = ansi ? 1 : sizeof(WCHAR);
                destination = units > SIZE_MAX / unit_bytes ? NULL : LocalAlloc(LMEM_ZEROINIT, units * unit_bytes);
                if (!destination) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                else *(void**)output = destination;
            } else if (length > capacity) { destination = NULL; SetLastError(ERROR_INSUFFICIENT_BUFFER); }
            if (destination) {
                if (ansi) {
                    if (WideCharToMultiByte(CP_ACP, 0, formatted, bytes / 2, destination, length, NULL, NULL)) result = length - 1;
                } else { memcpy(destination, formatted, bytes); result = length - 1; }
            }
        }
    }
    RtlFreeHeap(GetProcessHeap(), 0, formatted);
    return result;
}

DWORD WINAPI FormatMessageW(DWORD flags, const void* source, DWORD id, DWORD language,
    WCHAR* output, DWORD capacity, va_list* arguments)
{
    return format_message(flags, source, id, language, output, capacity, arguments, FALSE, NULL, 0);
}

DWORD WINAPI FormatMessageA(DWORD flags, const void* source, DWORD id, DWORD language,
    char* output, DWORD capacity, va_list* arguments)
{
    return format_message(flags, source, id, language, output, capacity, arguments, TRUE, NULL, 0);
}

DWORD wani_format_message_pe(DWORD flags, const void* source, DWORD id, DWORD language,
    void* output, DWORD capacity, uintptr_t arguments, unsigned bits, BOOL wide)
{
    if (arguments && !(flags & (FORMAT_MESSAGE_ARGUMENT_ARRAY | FORMAT_MESSAGE_IGNORE_INSERTS))) {
        uint64_t pointer = 0;
        memcpy(&pointer, (const void*)arguments, bits / 8);
        if (pointer > UINTPTR_MAX) { SetLastError(ERROR_NOACCESS); return 0; }
        arguments = (uintptr_t)pointer;
    }
    return format_message(flags, source, id, language, output, capacity, NULL, !wide,
        flags & FORMAT_MESSAGE_IGNORE_INSERTS ? NULL : (const unsigned char*)arguments, bits);
}

